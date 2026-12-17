// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/dcache.h>
#include <linux/percpu.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/string_choices.h>
#include <linux/uaccess.h>
#include <linux/atomic.h>
#include <linux/inet.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/uio.h>
#include <linux/timekeeping.h>
#include <linux/compat.h>
#include <linux/cred.h>
#include <linux/audit.h>
#include <linux/magic.h>
#include <linux/nsproxy.h>
#include <linux/user_namespace.h>
#include <linux/utsname.h>
#include <linux/io_uring_types.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/bsearch.h>
#include <linux/workqueue.h>
#include <linux/hashtable.h>
#include <linux/hrtimer.h>
#include <linux/tracepoint.h>
#include <linux/binfmts.h>
#include <linux/resource.h>
#include <linux/hex.h>
#include <linux/version.h>
#if __has_include(<linux/unaligned.h>)
#include <linux/unaligned.h>
#else
#include <asm/unaligned.h>	/* before 6.12 */
#endif
#include <crypto/chacha.h>
#include <crypto/blake2s.h>
#include <net/sock.h>
#include <net/ipv6.h>
#include <net/net_namespace.h>

/*
 * Older kernels, down to 6.8 (Ubuntu 24.04). The code below is written
 * against the current API; this fills in what an older kernel names
 * differently. Each version is the release that made the change.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)	/* struct fd held the file */
#define fd_file(f)	((f).file)
#define fd_empty(f)	(!(f).file)
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)
static inline void hrtimer_setup(struct hrtimer *timer,
				 enum hrtimer_restart (*function)(struct hrtimer *),
				 clockid_t clock_id, enum hrtimer_mode mode)
{
	hrtimer_init(timer, clock_id, mode);
	timer->function = function;
}
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 16, 0)
/* The ChaCha state was a bare u32 array: these call the old functions on it. */
struct chacha_state { u32 x[CHACHA_STATE_WORDS]; };
#define chacha_init(st, key, iv)	chacha_init((st)->x, (key), (iv))
#define chacha20_block(st, out)		chacha20_block((st)->x, (out))
#define chacha_zeroize_state(st)	memzero_explicit((st), sizeof(*(st)))
#endif
#ifndef CHACHA_KEY_WORDS
#define CHACHA_KEY_WORDS	(CHACHA_KEY_SIZE / sizeof(u32))
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0)
#define blake2s_ctx	blake2s_state	/* renamed in 6.19 */
#endif
/* Flags that older kernels reject; they are still named if a caller passes them. */
#ifndef AT_EXECVE_CHECK
#define AT_EXECVE_CHECK	0x10000
#endif
#ifndef MAP_DROPPABLE
#define MAP_DROPPABLE	0x08
#endif


#define SIZE_OF_KERNEL_SPACE_BUFFER 128

/*
 * The walk goes up to the root: the task whose parent is swapper (pid 0),
 * i.e. init, or kthreadd for kernel-spawned helpers. EDR_MAX_DEPTH is only
 * a guard: an unprivileged user can build a fork chain thousands deep, and
 * walking all of it on every execve with preemption off would stall the
 * CPU. Stopping there sets "root_reached":false.
 */
#define EDR_MAX_DEPTH 64

/* printk keeps at most 1024 bytes of a record; past that the JSON would be cut. */
#define EDR_JSON_MAX 1000

/*
 * Longest output, in bytes, of each string field (escaping included).
 * filename is at most SIZE_OF_KERNEL_SPACE_BUFFER - 1 = 127 raw bytes, so
 * 200 cuts only a name with 15 or more escaped (non-ASCII or control)
 * bytes. filename and exe were cut from 256 to make room for the uid
 * fields and the user name, and exe again, to 192, for the uuid (see
 * edr_emit_node()). A user name is at most 32 bytes (useradd's limit).
 * execveat's "dirfd_path" keeps the last 160. "host" (see edr_host): 64
 * is the longest hostname sethostname() takes, so one that needs no
 * escaping is never cut.
 */
#define EDR_CAP_FILENAME 200
#define EDR_CAP_COMM 64
#define EDR_CAP_EXE 192
#define EDR_CAP_USER 32
#define EDR_CAP_DIRFD 160
#define EDR_CAP_HOST 64

/* Leading bytes of each write's buffer copied into the event, printed as hex. */
#define EDR_WRITE_PEEK 32

/*
 * read/write "path". The rest of a write line is at most 557 bytes (139,
 * 74 for "host", 78 for a 32-byte "data_hex" and 266 for "uuid"), so the
 * line stays under EDR_JSON_MAX; a longer path keeps its tail. It was 512
 * until "host" took 72 of it.
 */
#define EDR_CAP_PATH 440

/*
 * Every process has a "uuid" of 256 hex characters (128 bytes): the same
 * on every line about that process, and different for every process.
 * A process is a thread group from fork to exit: its threads share one,
 * and it keeps it across execve, as it keeps its pid.
 *
 * It is ChaCha20, keyed with 32 bytes from the kernel's random pool, over
 * the process's tgid and its start time. The pool is what /dev/random
 * reads; a handler can't open a file, so the key comes from
 * get_random_bytes_wait(), which waits as /dev/random does until the pool
 * is ready. A pid that is used again belongs to a process with a later
 * start time, so its uuid differs. Deriving the uuid means there is
 * nothing to store per process and nothing to look up, and processes
 * that started before the module was loaded have one too. The key is new
 * at each load, so after a reload the same process has a new uuid.
 */
#define EDR_UUID_BYTES 128

/*
 * Reads of user memory (argv) are done this many bytes at a time, never
 * across a page boundary.
 */
#define EDR_CHUNK 512

/*
 * Most argv bytes execve takes (see bprm_stack_limits()): beyond this the
 * call fails with E2BIG, so reading on would be pointless.
 */
#define EDR_ARGV_CEIL (_STK_LIM / 4 * 3)

static char *comm = "cat";
module_param(comm, charp, 0444);
MODULE_PARM_DESC(comm, "only log read/write/mmap from this process name");

static unsigned int exec_wait_us = 1000;
module_param(exec_wait_us, uint, 0444);
MODULE_PARM_DESC(exec_wait_us, "execve/execveat: microseconds the new program has to start before it is reported as failed (default 1000 = 1 ms)");

static unsigned int argv_max;
module_param(argv_max, uint, 0444);
MODULE_PARM_DESC(argv_max, "execve/execveat: most argv bytes logged per call, 0 for all of it (default)");

/* x86_64: __x64_sys_*(const struct pt_regs *regs) -> real args live in *regs->di */
#define UREGS(r) ((struct pt_regs *)(r)->di)



static bool my_strscpy_kernel(void* pdst_str, const void* psrc_str, size_t size_of_buffer){
	unsigned char* dst_str = pdst_str;
	const unsigned char* src_str = psrc_str;
	size_t i;

	if (size_of_buffer == 0x00){
		return false;
	}

	for (i = 0x00; i < size_of_buffer - 1 && src_str[i] != 0x00; i++){
		dst_str[i] = src_str[i];
	}

	dst_str[i] = 0x00;

	return true;
}

/*
 * The user a task runs as. The kernel only knows numbers: names come from
 * /etc/passwd (or LDAP, ...) in userspace. Values are in the host's user
 * namespace, so root in a rootless container shows as its mapped uid
 * (e.g. 100000), not 0.
 */
struct edr_ids {
	kuid_t uid;			/* real uid: the user the process belongs to */
	kuid_t euid;			/* effective uid: whose rights it uses; differs after a setuid exec */
	kuid_t auid;			/* loginuid: who logged in. Set once by pam_loginuid
					 * and kept across su and sudo; unset (null) for tasks
					 * no login set it on, such as system services. */
};

/*
 * One node of the branch. The first group is read straight off the
 * task_struct chain (current -> real_parent -> ...). The proc_*
 * group is what /proc/<tgid> reports for the same tgid. The two should
 * agree; when they don't, the JSON shows both side by side.
 */
struct edr_node {
	int depth;			/* 0 = task calling execve, 1 = parent, ... */
	pid_t pid;			/* thread id of the task in the chain */
	pid_t tgid;			/* process id */
	pid_t ppid;			/* real_parent->tgid */
	u64 start;			/* its process's start time, for the uuid */
	struct edr_ids ids;		/* this thread's credentials */
	const char *user;		/* ids.uid's name in /etc/passwd, or "Unknown" */
	char comm[TASK_COMM_LEN];	/* this thread's name: a process can set its own */
	const char *exe;		/* path of mm->exe_file, the binary actually mapped */

	bool proc_listed;		/* `ls /proc` would show this tgid */
	bool proc_same_task;		/* /proc/<tgid> is this task's thread group */
	bool proc_mm;			/* ... with the same address space */
	pid_t proc_ppid;		/* PPid: in /proc/<tgid>/status */
	struct edr_ids proc_ids;	/* Uid: in /proc/<tgid>/status, /proc/<tgid>/loginuid */
	char proc_comm[TASK_COMM_LEN];	/* /proc/<tgid>/comm */
};

/*
 * Per-CPU scratch so the handler never allocates. Kprobe handlers run with
 * preemption disabled and kprobes do not nest, so one buffer per CPU is
 * enough. The tracepoint probes disable preemption themselves to use it.
 * The exec-wait timer runs in hard interrupt context, which can interrupt
 * any of those halfway through a line, so it has a json buffer of its own.
 */
struct edr_scratch {
	char path[PATH_MAX];
	char exe[PATH_MAX];		/* the caller's binary, on a line that also has a path */
	char json[EDR_JSON_MAX + 1];
	u8 chunk[EDR_CHUNK];		/* argv being read */
	char irq_json[EDR_JSON_MAX + 1];	/* the timer's */
};
static struct edr_scratch __percpu *edr_scratch;

/* Ties together the lines of one event. Counts from 1 at module load. */
static atomic64_t edr_seq = ATOMIC64_INIT(0);

/*
 * Path of @t's executable, or NULL (kernel thread, or exiting and its mm is
 * already gone). get_task_exe_file() is no longer exported, so this is its
 * body: task_lock() keeps t->mm alive (exit_mm() clears it under that lock)
 * and get_file_rcu() only takes a reference on a file that isn't being
 * freed. Caller holds rcu_read_lock().
 */
static const char *edr_exe_path(struct task_struct *t, char *buf)
{
	struct file *exe = NULL;
	const char *path;

	if (t->flags & PF_KTHREAD)
		return NULL;

	task_lock(t);
	if (t->mm)
		exe = get_file_rcu(&t->mm->exe_file);
	task_unlock(t);
	if (!exe)
		return NULL;

	path = d_path(&exe->f_path, buf, PATH_MAX);
	fput(exe);
	return IS_ERR(path) ? NULL : path;
}

/*
 * @t's ids. __task_cred() is real_cred, the objective credentials: what
 * /proc/<pid>/status shows and what other tasks are checked against
 * (->cred, the subjective set, differs only while the kernel briefly
 * overrides it on the task's own behalf). Credentials are per thread: a
 * raw setuid syscall changes only the calling thread, so a thread can run
 * as a different user than the /proc/<tgid> it belongs to. The cred is
 * freed via RCU like the task, so it stays valid here. Caller holds
 * rcu_read_lock().
 */
static void edr_task_ids(struct task_struct *t, struct edr_ids *ids)
{
	const struct cred *c = __task_cred(t);

	ids->uid = c->uid;
	ids->euid = c->euid;
	ids->auid = audit_get_loginuid(t);
}

static bool edr_ids_eq(const struct edr_ids *a, const struct edr_ids *b)
{
	return uid_eq(a->uid, b->uid) && uid_eq(a->euid, b->euid) &&
	       uid_eq(a->auid, b->auid);
}

/*
 * uid -> user name, from /etc/passwd. A kprobe handler can't read a file
 * (that can sleep), so the file is read into a table on the heap at load
 * and every EDR_PW_REFRESH after, from a workqueue; handlers only look
 * names up in it, under RCU. A reload swaps in a new table and frees the
 * old one once no handler can still be reading it, so handlers never
 * wait. If a reload fails, the old table stays and it is retried after
 * EDR_PW_RETRY.
 *
 * The names are the host's, as the uids printed are. A user that isn't in
 * this file (LDAP or SSSD, systemd DynamicUser=) shows as "Unknown", and a
 * change to the file shows at the next reload.
 */
#define EDR_PW_PATH	"/etc/passwd"
#define EDR_PW_REFRESH	(24UL * 60 * 60 * HZ)
#define EDR_PW_RETRY	(5UL * 60 * HZ)
#define EDR_PW_MAX_SIZE	(8 << 20)	/* a larger file is refused, not cut */

struct edr_pw_ent {
	uid_t uid;
	u32 line;		/* the first line for a uid wins, as with getpwuid() */
	const char *name;	/* into edr_pw_table.buf */
};

struct edr_pw_table {
	char *buf;		/* the file, split in place into names */
	unsigned int n;
	struct edr_pw_ent ent[];	/* sorted by uid, one per uid */
};

static struct edr_pw_table __rcu *edr_pw;

static void edr_pw_free(struct edr_pw_table *t)
{
	if (t) {
		kvfree(t->buf);
		kvfree(t);
	}
}

/*
 * The whole file, NUL-terminated. If it grows while being read (an
 * in-place append), the last line could be cut and a cut uid would map a
 * name to the wrong number, so that read fails and is retried.
 */
static char *edr_pw_read(size_t *len)
{
	struct file *f = filp_open(EDR_PW_PATH, O_RDONLY, 0);
	loff_t size, pos = 0;
	ssize_t n = 0;
	char *buf, c;

	if (IS_ERR(f))
		return ERR_CAST(f);

	size = i_size_read(file_inode(f));
	buf = size <= EDR_PW_MAX_SIZE ? kvmalloc(size + 1, GFP_KERNEL) : NULL;
	if (!buf) {
		filp_close(f, NULL);
		return ERR_PTR(size > EDR_PW_MAX_SIZE ? -EFBIG : -ENOMEM);
	}

	while (pos < size) {
		n = kernel_read(f, buf + pos, size - pos, &pos);
		if (n <= 0)	/* error, or the file shrank */
			break;
	}
	if (n >= 0 && pos == size && kernel_read(f, &c, 1, &pos))
		n = -EAGAIN;
	filp_close(f, NULL);

	if (n < 0) {
		kvfree(buf);
		return ERR_PTR(n);
	}
	buf[pos] = '\0';
	*len = pos;
	return buf;
}

static int edr_pw_cmp(const void *a, const void *b)
{
	const struct edr_pw_ent *x = a, *y = b;

	if (x->uid != y->uid)
		return x->uid < y->uid ? -1 : 1;
	return x->line < y->line ? -1 : x->line > y->line;
}

static int edr_pw_key(const void *key, const void *elt)
{
	uid_t uid = *(const uid_t *)key;
	const struct edr_pw_ent *e = elt;

	return uid < e->uid ? -1 : uid > e->uid;
}

/*
 * name:password:uid:gid:gecos:home:shell, one per line. Lines without a
 * numeric uid are skipped, as are NIS "+"/"-" entries, which aren't
 * users. Takes ownership of @buf.
 */
static struct edr_pw_table *edr_pw_parse(char *buf, size_t len)
{
	struct edr_pw_table *t;
	unsigned int max = 1, n = 0, line = 0, i;
	char *cur = buf, *l;

	for (i = 0; i < len; i++)
		max += buf[i] == '\n';

	t = kvmalloc(struct_size(t, ent, max), GFP_KERNEL);
	if (!t) {
		kvfree(buf);
		return NULL;
	}
	t->buf = buf;

	while ((l = strsep(&cur, "\n"))) {
		char *name = strsep(&l, ":"), *uid_s;
		unsigned int uid;

		line++;
		strsep(&l, ":");		/* password */
		uid_s = strsep(&l, ":");
		if (!uid_s || !*name || *name == '+' || *name == '-' ||
		    kstrtouint(uid_s, 10, &uid) || uid == (uid_t)-1)
			continue;
		t->ent[n++] = (struct edr_pw_ent){ .uid = uid, .line = line, .name = name };
	}

	sort(t->ent, n, sizeof(*t->ent), edr_pw_cmp, NULL);
	t->n = 0;
	for (i = 0; i < n; i++)
		if (!t->n || t->ent[t->n - 1].uid != t->ent[i].uid)
			t->ent[t->n++] = t->ent[i];
	return t;
}

/* Process context only: it sleeps. One caller at a time (init, then the work). */
static int edr_pw_load(void)
{
	struct edr_pw_table *t, *old;
	size_t len;
	char *buf = edr_pw_read(&len);

	if (IS_ERR(buf))
		return PTR_ERR(buf);
	t = edr_pw_parse(buf, len);
	if (!t)
		return -ENOMEM;

	old = rcu_replace_pointer(edr_pw, t, true);
	if (old) {
		synchronize_rcu();	/* a handler may still hold a name from it */
		edr_pw_free(old);
	}
	return 0;
}

static void edr_pw_refresh(struct work_struct *work);
static DECLARE_DELAYED_WORK(edr_pw_work, edr_pw_refresh);

static void edr_pw_refresh(struct work_struct *work)
{
	int err = edr_pw_load();

	if (err)
		pr_warn("reading %s failed (%d): keeping the names read before\n",
			EDR_PW_PATH, err);
	schedule_delayed_work(&edr_pw_work, err ? EDR_PW_RETRY : EDR_PW_REFRESH);
}

/* Caller holds rcu_read_lock(); the name stays valid until it drops it. */
static const char *edr_pw_name(kuid_t kuid)
{
	const struct edr_pw_table *t = rcu_dereference(edr_pw);
	uid_t uid = from_kuid_munged(&init_user_ns, kuid);
	const struct edr_pw_ent *e;

	if (!t)
		return "Unknown";
	e = bsearch(&uid, t->ent, t->n, sizeof(*t->ent), edr_pw_key);
	return e ? e->name : "Unknown";
}

/*
 * Fill the proc_* fields the way procfs computes them. Reading the files
 * themselves would sleep, which a kprobe handler can't do, so this makes
 * the same lookups procfs makes. Host /proc is mounted in init_pid_ns.
 *  - listed:    proc_pid_readdir() only lists a pid whose PIDTYPE_TGID task
 *               exists. A task unlinked from the pid hash (DKOM hiding)
 *               still sits in our real_parent chain but fails this lookup.
 *  - same_task: the task found for that tgid is the walked task's group
 *               leader (false on pid reuse, or tampering).
 *  - comm:      /proc/<tgid>/comm is the group leader's name, which differs
 *               from the walked task's when a renamed non-leader thread is
 *               the one in the chain.
 *  - ppid:      task_ppid_nr(), the same rule /proc/<tgid>/status uses.
 *  - ids:       Uid: in /proc/<tgid>/status and /proc/<tgid>/loginuid are
 *               the group leader's, which differ from the walked task's
 *               when that thread changed its own uid.
 */
static void edr_proc_view(struct edr_node *e, struct task_struct *t)
{
	struct pid *pid = find_pid_ns(e->tgid, &init_pid_ns);
	struct task_struct *leader = pid ? pid_task(pid, PIDTYPE_TGID) : NULL;

	if (!leader)
		return;

	e->proc_listed = true;
	e->proc_same_task = leader == READ_ONCE(t->group_leader);
	e->proc_mm = READ_ONCE(leader->mm) == READ_ONCE(t->mm);
	get_task_comm(e->proc_comm, leader);
	e->proc_ppid = task_ppid_nr(leader);
	edr_task_ids(leader, &e->proc_ids);
}

static bool edr_proc_match(const struct edr_node *e)
{
	return e->proc_listed && e->proc_same_task && e->proc_mm &&
	       e->proc_ppid == e->ppid && edr_ids_eq(&e->proc_ids, &e->ids) &&
	       !strcmp(e->proc_comm, e->comm);
}

/*
 * Minimal JSON writer into a fixed buffer. filename and comm are chosen by
 * userspace, so every byte outside printable ASCII is escaped as \u00XX:
 * a crafted name can't end the line, forge a second record, or be mangled
 * by /dev/kmsg's own \xNN escaping. Non-ASCII bytes come out as
 * U+0080..U+00FF; s.encode("latin-1") gives back the raw bytes.
 */
struct jw {
	char *buf;
	size_t len;
	bool overflow;
};

static void jw_putc(struct jw *w, char c)
{
	if (w->len < EDR_JSON_MAX)
		w->buf[w->len++] = c;
	else
		w->overflow = true;
}

static __printf(2, 3) void jw_printf(struct jw *w, const char *fmt, ...)
{
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(w->buf + w->len, EDR_JSON_MAX + 1 - w->len, fmt, ap);
	va_end(ap);

	if (w->len + n > EDR_JSON_MAX) {
		w->len = EDR_JSON_MAX;
		w->overflow = true;
	} else {
		w->len += n;
	}
}

static size_t jw_esc_len(unsigned char c)
{
	if (c == '"' || c == '\\')
		return 2;
	return (c < 0x20 || c >= 0x7f) ? 6 : 1;
}

static void jw_esc(struct jw *w, unsigned char c)
{
	switch (jw_esc_len(c)) {
	case 1:
		jw_putc(w, c);
		break;
	case 2:
		jw_putc(w, '\\');
		jw_putc(w, c);
		break;
	default:
		jw_printf(w, "\\u%04x", c);
	}
}

/* Bytes jw_str() writes for @s when it isn't cut, quotes left out. */
static size_t jw_str_len(const char *s)
{
	size_t used = 0;

	while (*s)
		used += jw_esc_len(*s++);
	return used;
}

/*
 * Quoted string of at most @cap output bytes. If it doesn't fit, keep the
 * tail as "...tail": the end of a path is the part worth seeing.
 */
static void jw_str(struct jw *w, const char *s, size_t cap)
{
	size_t n = strlen(s), start = 0, used = jw_str_len(s), i;

	jw_putc(w, '"');
	if (used > cap) {
		used = 3;
		start = n;
		while (start && used + jw_esc_len(s[start - 1]) <= cap)
			used += jw_esc_len(s[--start]);
		jw_printf(w, "...");
	}
	for (i = start; i < n; i++)
		jw_esc(w, s[i]);
	jw_putc(w, '"');
}

/*
 * ,"host":"<name>", which every line has right after "event": the
 * machine's hostname, so that machines sending to one webhook can be told
 * apart. It is init_uts_ns's nodename, what `hostname` prints outside any
 * container, and not current's: a container has a UTS namespace of its
 * own, and with its name each container would look like a machine of its
 * own.
 *
 * It is read once, at load, and every line after has the same value. The
 * SIEM puts the lines of one execve together by host, so they must agree,
 * and a handler couldn't read it safely anyway: sethostname() writes it
 * under uts_sem, which sleeps and isn't exported. A hostname set after
 * the module is loaded shows after a reload. At most EDR_HOST_FIELD bytes.
 */
#define EDR_HOST_FIELD (10 + EDR_CAP_HOST)
static char edr_host[EDR_HOST_FIELD + 1];

/*
 * Before any probe. sethostname() could be rewriting the name right now,
 * so it is copied until two copies in a row agree. @buf is scratch for
 * the writer, EDR_JSON_MAX + 1 bytes.
 */
static void __init edr_host_init(char *buf)
{
	char name[sizeof(init_uts_ns.name.nodename)], prev[sizeof(name)];
	struct jw w = { .buf = buf };
	int tries = 0;

	memcpy(name, init_uts_ns.name.nodename, sizeof(name));
	do {
		memcpy(prev, name, sizeof(name));
		barrier();	/* read it again, not the copy just made */
		memcpy(name, init_uts_ns.name.nodename, sizeof(name));
	} while (memcmp(name, prev, sizeof(name)) && ++tries < 8);
	name[sizeof(name) - 1] = '\0';

	jw_printf(&w, ",\"host\":");
	jw_str(&w, name, EDR_CAP_HOST);
	memcpy(edr_host, buf, w.len);
	edr_host[w.len] = '\0';
}

/* {"event":"<event>","host":"<name>" -- 11 + strlen(@event) + EDR_HOST_FIELD bytes at most */
static void jw_event(struct jw *w, const char *event)
{
	jw_printf(w, "{\"event\":\"%s\"%s", event, edr_host);
}

/*
 * Print one finished line. Each line's longest form is worked out in the
 * comments here, so a line that overflowed means one of those sums is
 * wrong: print a line saying so rather than cut JSON.
 */
static void jw_emit(struct jw *w)
{
	if (w->overflow) {
		pr_warn("{\"event\":\"error\"%s,\"error\":\"line too long\"}\n", edr_host);
		return;
	}
	w->buf[w->len] = '\0';
	pr_info("%s\n", w->buf);
}

static u32 edr_uuid_key[CHACHA_KEY_WORDS];

/*
 * ,"uuid":"<256 hex>" -- 266 bytes. The two ChaCha20 blocks for nonce
 * (tgid, start): block counter in the first word, then the tgid and the
 * 64-bit start time.
 */
static void jw_uuid(struct jw *w, pid_t tgid, u64 start)
{
	struct chacha_state st;
	u8 iv[CHACHA_IV_SIZE], raw[EDR_UUID_BYTES];
	size_t i;

	BUILD_BUG_ON(EDR_UUID_BYTES != 2 * CHACHA_BLOCK_SIZE);
	put_unaligned_le32(0, iv);
	put_unaligned_le32(tgid, iv + 4);
	put_unaligned_le64(start, iv + 8);
	chacha_init(&st, edr_uuid_key, iv);
	chacha20_block(&st, raw);			/* advances the counter */
	chacha20_block(&st, raw + CHACHA_BLOCK_SIZE);
	chacha_zeroize_state(&st);

	jw_printf(w, ",\"uuid\":\"");
	for (i = 0; i < sizeof(raw); i++) {
		jw_putc(w, hex_asc_hi(raw[i]));
		jw_putc(w, hex_asc_lo(raw[i]));
	}
	jw_putc(w, '"');
}

/*
 * A process's start time: its group leader's start_boottime, what
 * /proc/<pid>/stat calls starttime. When a thread other than the leader
 * execs, it takes the leader's place and copies this (de_thread()), so a
 * process keeps its uuid across execve whichever thread ran it.
 */
static u64 edr_start(struct task_struct *t)
{
	u64 start;

	rcu_read_lock();	/* the leader a de_thread() just replaced stays valid */
	start = READ_ONCE(t->group_leader)->start_boottime;
	rcu_read_unlock();
	return start;
}

static void jw_task_uuid(struct jw *w, struct task_struct *t)
{
	jw_uuid(w, t->tgid, edr_start(t));
}

/*
 * Flag words decoded into names, for execveat's flags and mmap's prot and
 * flags. Bits with no name come last as one "0x..." string, so every bit
 * set is accounted for.
 */
struct edr_bit {
	unsigned long bit;
	const char *name;
};
#define EDR_BIT(b) { b, #b }

/* One element of a JSON array: a comma before all but the first. */
static void jw_elem(struct jw *w, bool *first)
{
	if (!*first)
		jw_putc(w, ',');
	*first = false;
}

/*
 * The names in @tbl of the bits set in *@v, cleared from *@v as named. A
 * name that would end past @limit is left out and its bit stays in *@v,
 * for the "0x..." rest.
 */
static void jw_bits(struct jw *w, unsigned long *v, const struct edr_bit *tbl,
		    size_t n, bool *first, size_t limit)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (!(*v & tbl[i].bit) || w->len + strlen(tbl[i].name) + 3 > limit)
			continue;
		jw_elem(w, first);
		jw_printf(w, "\"%s\"", tbl[i].name);
		*v &= ~tbl[i].bit;
	}
}

/* The bits nothing named, as one "0x..." string, then the array's end. */
static void jw_bits_end(struct jw *w, unsigned long rest, bool *first)
{
	if (rest) {
		jw_elem(w, first);
		jw_printf(w, "\"0x%lx\"", rest);
	}
	jw_putc(w, ']');
}

/*
 * ,"uid":N[,"user":"name"],"euid":N,"auid":N|null -- at most 53 bytes,
 * plus 10 + EDR_CAP_USER with @user (NULL: no "user").
 */
static void jw_ids(struct jw *w, const struct edr_ids *ids, const char *user)
{
	jw_printf(w, ",\"uid\":%u", from_kuid_munged(&init_user_ns, ids->uid));
	if (user) {
		jw_printf(w, ",\"user\":");
		jw_str(w, user, EDR_CAP_USER);
	}
	jw_printf(w, ",\"euid\":%u,\"auid\":",
		  from_kuid_munged(&init_user_ns, ids->euid));
	if (uid_valid(ids->auid))
		jw_printf(w, "%u", from_kuid(&init_user_ns, ids->auid));
	else
		jw_printf(w, "null");
}

/* ,"proc":{"match":true}} and the longest ,"proc":{"match":false,...}} */
#define EDR_PROC_MATCH_LEN 23
#define EDR_PROC_DIFF_LEN 214

/*
 * At most 726 + EDR_CAP_EXE = 918 bytes: 68 to "ppid", 266 "uuid", 95
 * for the ids with "user", 74 "comm", 9 + EDR_CAP_EXE "exe", and
 * EDR_PROC_DIFF_LEN for a "proc" that doesn't match. @alone: the node is
 * the first on a line of its own (see edr_emit_node()), and "exe" is cut
 * to what the rest of the node and the line's "]}" leave, if that is
 * less than EDR_CAP_EXE: 128 at the least.
 */
static void edr_node_json(struct jw *w, const struct edr_node *e, bool comma,
			  bool alone)
{
	bool match = edr_proc_match(e);

	jw_printf(w, "%s{\"depth\":%d,\"pid\":%d,\"tgid\":%d,\"ppid\":%d",
		  comma ? "," : "", e->depth, e->pid, e->tgid, e->ppid);
	jw_uuid(w, e->tgid, e->start);
	jw_ids(w, &e->ids, e->user);
	jw_printf(w, ",\"comm\":");
	jw_str(w, e->comm, EDR_CAP_COMM);

	jw_printf(w, ",\"exe\":");
	if (e->exe) {
		size_t cap = EDR_CAP_EXE;

		/* exe's quotes, the "proc" below, and "]}" */
		if (alone)
			cap = min_t(size_t, cap, EDR_JSON_MAX - w->len - 2 - 2 -
				    (match ? EDR_PROC_MATCH_LEN : EDR_PROC_DIFF_LEN));
		jw_str(w, e->exe, cap);
	} else {
		jw_printf(w, "null");
	}

	/* On a match every /proc value equals the one above: don't repeat them. */
	if (match) {
		jw_printf(w, ",\"proc\":{\"match\":true}}");
		return;
	}

	jw_printf(w, ",\"proc\":{\"match\":false,\"listed\":%s,\"same_task\":%s,\"mm\":%s,\"ppid\":%d",
		  str_true_false(e->proc_listed),
		  str_true_false(e->proc_same_task),
		  str_true_false(e->proc_mm), e->proc_ppid);
	jw_ids(w, &e->proc_ids, NULL);	/* the name is a lookup, not a /proc value */
	jw_printf(w, ",\"comm\":");
	jw_str(w, e->proc_comm, EDR_CAP_COMM);
	jw_printf(w, "}}");
}

/*
 * One execve or execveat becomes several lines of at most EDR_JSON_MAX
 * bytes, all with "event":"execve", the machine's "host" and the same
 * "seq", numbered by "part". In order:
 *
 *  1. part 0, the call: "ts_ns", "syscall" ("execve" or "execveat"),
 *     "abi", the caller's "uuid", for execveat "dirfd", "dirfd_path" and
 *     "flags" (see edr_execveat_json()), then "filename".
 *  2. "argv" as the caller passed it, read at entry, starting on part 0
 *     (on part 1 if an execveat's long names leave part 0 no room).
 *     It goes on over as many lines as it needs. Each line's "argv_i" is
 *     the index of the first element of its "argv", and a full line can
 *     end inside an element, which the next line goes on with. Joined:
 *     argv[argv_i + j] += line.argv[j]. After the last element come
 *     "argv_count", "argv_bytes" (the strings with their NULs: what the
 *     kernel copies) and "argv_status": "complete", "truncated" (at
 *     argv_max), "too_long" (more than execve takes, so it fails with
 *     E2BIG) or "unreadable" (see below).
 *  3. "tree": the caller and its ancestors, each with its "uuid", then
 *     "nodes", "root_reached" and "proc_match".
 *  4. Later, once the result is known, one line with the "uuid" and
 *     "started". It marks the event complete.
 *       true:  the new program started within exec_wait_us (1 ms by
 *              default): "latency_ns", the "pid" it runs as (a thread
 *              other than the leader that execs takes the tgid), its
 *              "exe" and "argv_match" (below).
 *       false: it didn't. "reason": "timeout" (the wait ran out),
 *              "exit" (the caller exited first) or "new_exec" (the
 *              caller called execve again, which it only does once this
 *              one has failed). "waited_ns": the time until then.
 *       null:  the result is unknown. "reason": "no_memory" (no record
 *              could be kept for it) or "unloaded".
 *  5. Only if the program starts after all, past the wait: a line with
 *     "started_late":true and the fields "started":true has. 1 ms is short
 *     for an exec that has to read the binary from disk, a network
 *     filesystem or FUSE, so under load this is not rare. Without it a
 *     program would be logged as never started while it runs.
 *
 * argv at entry is read from the caller's memory without faulting (a
 * handler can't wait for a page to be read in), so a page that isn't
 * resident makes it "unreadable". Another thread could also rewrite it
 * before the kernel copies it. So when the program starts, its own argv,
 * the kernel's copy on its new stack, is hashed (BLAKE2s) and compared
 * with the bytes logged: "argv_match":true means they are the same.
 * Otherwise the kernel's copy is printed too, before the "started" line,
 * as "exec_argv" with the same layout ("exec_argv_i", "exec_argv_count",
 * ...). Besides a race, it differs for a #! script: the kernel puts the
 * interpreter (and its argument) first and the script's path in place of
 * argv[0].
 *
 * Every successful exec reaches sched_process_exec, also one the entry
 * probes never saw: kernel_execve() of a usermode helper (modprobe, a
 * core_pattern pipe, ...), or one that was already under way at load.
 * That is an event of its own: "syscall":null, the "filename" the kernel
 * ran, "exec_argv", the tree as it is after the exec, and "started":true
 * with "latency_ns":null.
 */
struct edr_out {
	struct jw w;
	s64 seq;
	int part;
	int nodes_in_line;
	bool tree_open;		/* this line has its ,"tree":[ */
};

/* {"event":"execve","host":"<name>","seq":N,"part":N -- at most 136 bytes */
static void edr_line_start(struct edr_out *o)
{
	o->w.len = 0;
	o->w.overflow = false;
	o->tree_open = false;
	jw_event(&o->w, "execve");
	jw_printf(&o->w, ",\"seq\":%lld,\"part\":%d", o->seq, o->part);
}

static void edr_line_end(struct edr_out *o)
{
	jw_putc(&o->w, '}');
	jw_emit(&o->w);
	o->part++;
}

static void edr_tree_open(struct edr_out *o)
{
	if (!o->tree_open) {
		jw_printf(&o->w, ",\"tree\":[");
		o->tree_open = true;
		o->nodes_in_line = 0;
	}
}

/*
 * Nodes are packed onto a line until the next one doesn't fit; then the
 * line ends and the next one starts. Any node fits on a line of its own:
 * there 136 go to the line's start, 9 to ,"tree":[ and 2 to "]}", which
 * leave 853 for the node. With all of EDR_CAP_EXE a node is at most 917
 * (918 less the comma it doesn't have), 64 too many, so one alone on a
 * line takes for "exe" only what is left (see edr_node_json()). Only a
 * node whose "proc" doesn't match and whose other fields are near their
 * longest gets less than all of it. Adding a field to a node means
 * taking its bytes from one of the caps.
 */
static void edr_emit_node(struct edr_out *o, const struct edr_node *e)
{
	struct jw *w = &o->w;
	size_t mark = w->len;

	edr_tree_open(o);
	edr_node_json(w, e, o->nodes_in_line > 0, false);
	if (w->overflow || w->len + 2 > EDR_JSON_MAX) {
		/* Doesn't fit: end this line without it and start the next. */
		w->len = mark;
		w->overflow = false;
		if (o->nodes_in_line)
			jw_putc(w, ']');
		edr_line_end(o);
		edr_line_start(o);
		edr_tree_open(o);
		edr_node_json(w, e, false, true);
	}
	o->nodes_in_line++;
}

/*
 * Walk current -> real_parent -> ... until the root, emitting each node as
 * it is read, then the summary, and end the line. real_parent is what
 * /proc calls PPid (->parent is the ptrace tracer). The whole walk is one
 * RCU read section: task_structs are freed via RCU, so the chain stays
 * valid even if an ancestor exits meanwhile. Only one node is in flight
 * at a time, so one path buffer is enough.
 */
static void edr_walk(struct edr_out *o, char *path)
{
	struct task_struct *t = current;
	bool all_match = true, root = false;
	struct jw *w = &o->w;
	size_t mark;
	int n = 0;

	rcu_read_lock();
	while (n < EDR_MAX_DEPTH) {
		struct edr_node e = { .depth = n };
		struct task_struct *parent = NULL;

		e.pid = t->pid;
		e.tgid = t->tgid;
		e.start = edr_start(t);
		edr_task_ids(t, &e.ids);
		e.user = edr_pw_name(e.ids.uid);
		get_task_comm(e.comm, t);
		e.exe = edr_exe_path(t, path);

		/* A reaped task's pointers may be stale (see pid_alive()). */
		if (pid_alive(t)) {
			parent = rcu_dereference(t->real_parent);
			e.ppid = parent->tgid;
		}
		edr_proc_view(&e, t);
		all_match &= edr_proc_match(&e);
		edr_emit_node(o, &e);
		n++;

		if (!parent)
			break;
		if (!e.ppid) {		/* parent is swapper: t is the root */
			root = true;
			break;
		}
		t = parent;
	}
	rcu_read_unlock();

	/* The summary goes after the last node, or on a line of its own. */
	mark = w->len;
	jw_printf(w, "],\"nodes\":%d,\"root_reached\":%s,\"proc_match\":%s",
		  n, str_true_false(root), str_true_false(all_match));
	if (w->overflow || w->len + 1 > EDR_JSON_MAX) {
		w->len = mark;
		w->overflow = false;
		jw_putc(w, ']');
		edr_line_end(o);
		edr_line_start(o);
		jw_printf(w, ",\"tree\":[],\"nodes\":%d,\"root_reached\":%s,\"proc_match\":%s",
			  n, str_true_false(root), str_true_false(all_match));
	}
	edr_line_end(o);
}

/*
 * An argv array spread over lines (see struct edr_out): "<key>_i" and
 * "<key>" on each line, and after the last element "<key>_count",
 * "<key>_bytes" and "<key>_status".
 */
enum edr_av_status { EDR_AV_COMPLETE, EDR_AV_TRUNCATED, EDR_AV_TOO_LONG, EDR_AV_UNREADABLE };

static const char *const edr_av_status_name[] = {
	[EDR_AV_COMPLETE]	= "complete",
	[EDR_AV_TRUNCATED]	= "truncated",
	[EDR_AV_TOO_LONG]	= "too_long",
	[EDR_AV_UNREADABLE]	= "unreadable",
};

struct edr_av {
	struct edr_out *o;
	const char *key;	/* "argv" or "exec_argv" */
	int idx;		/* the element being written, or the next one */
	bool in_elem;		/* its opening quote is out */
	bool any;		/* this line's array has an element */
	size_t bytes;		/* taken so far, each string with its NUL */
};

/*
 * ,"exec_argv_i":N,"exec_argv":[ is at most 40 bytes. With a reopened
 * quote, one byte (6 escaped) and the "]} that ends a line: 50.
 */
#define EDR_AV_OPEN 50

/* The array's start on this line, or on a new one if this one is too full. */
static void edr_av_open(struct edr_av *a)
{
	struct jw *w = &a->o->w;

	if (w->len + EDR_AV_OPEN > EDR_JSON_MAX) {
		edr_line_end(a->o);
		edr_line_start(a->o);
	}
	jw_printf(w, ",\"%s_i\":%d,\"%s\":[", a->key, a->idx, a->key);
	a->any = a->in_elem;
	if (a->in_elem)		/* going on with the element the last line cut */
		jw_putc(w, '"');
}

/* The line is full: end it, and go on in the same element on the next. */
static void edr_av_break(struct edr_av *a)
{
	struct jw *w = &a->o->w;

	if (a->in_elem)
		jw_putc(w, '"');
	jw_putc(w, ']');
	edr_line_end(a->o);
	edr_line_start(a->o);
	edr_av_open(a);
}

static void edr_av_elem(struct edr_av *a)
{
	struct jw *w = &a->o->w;

	/* a comma, the quote, one byte at its longest and "]} */
	if (w->len + 1 + 1 + 6 + 3 > EDR_JSON_MAX)
		edr_av_break(a);
	if (a->any)
		jw_putc(w, ',');
	jw_putc(w, '"');
	a->in_elem = true;
	a->any = true;
}

/* Bytes of the current element. Room is always left for "]}. */
static void edr_av_put(struct edr_av *a, const u8 *p, size_t n)
{
	struct jw *w = &a->o->w;
	size_t i;

	for (i = 0; i < n; i++) {
		if (w->len + jw_esc_len(p[i]) + 3 > EDR_JSON_MAX)
			edr_av_break(a);
		jw_esc(w, p[i]);
	}
}

static void edr_av_elem_end(struct edr_av *a)
{
	jw_putc(&a->o->w, '"');
	a->in_elem = false;
	a->idx++;
}

/*
 * The array's end, closing an element cut short, and the summary (at
 * most 101 bytes): on this line if it fits, else on a line of its own.
 * The line is left open.
 */
static void edr_av_close(struct edr_av *a, enum edr_av_status status)
{
	struct jw *w = &a->o->w;
	size_t mark;

	if (a->in_elem)
		edr_av_elem_end(a);
	jw_putc(w, ']');
	mark = w->len;
	jw_printf(w, ",\"%s_count\":%d,\"%s_bytes\":%zu,\"%s_status\":\"%s\"",
		  a->key, a->idx, a->key, a->bytes, a->key,
		  edr_av_status_name[status]);
	if (w->overflow || w->len + 1 > EDR_JSON_MAX) {
		w->len = mark;
		w->overflow = false;
		edr_line_end(a->o);
		edr_line_start(a->o);
		jw_printf(w, ",\"%s_i\":%d,\"%s\":[]", a->key, a->idx, a->key);
		jw_printf(w, ",\"%s_count\":%d,\"%s_bytes\":%zu,\"%s_status\":\"%s\"",
			  a->key, a->idx, a->key, a->bytes, a->key,
			  edr_av_status_name[status]);
	}
}

/*
 * read/write by a task named @comm: one JSON line per call. read(2) and
 * write(2) take an fd, not a path, so "path" is what the fd refers to,
 * as readlink /proc/<pid>/fd/<fd> shows it: a file's full path (with
 * " (deleted)" once unlinked), or "pipe:[ino]", "socket:[ino]",
 * "anon_inode:[eventfd]" and the like. null: the fd isn't open (or is
 * O_PATH), so the call fails with EBADF.
 *
 * fdget() is the lookup read() itself starts with. While the fd table
 * isn't shared it takes no reference, and nothing can close the fd under
 * us. With threads, another one could still dup2() a different file onto
 * the fd between here and the syscall's own lookup.
 *
 * A write also has "data_hex": the first EDR_WRITE_PEEK bytes of its
 * buffer (fewer if count is smaller), read at entry, so another thread
 * could change them before the kernel copies them. null: the buffer
 * couldn't be read without faulting (a bad pointer, so the call fails
 * with EFAULT, or a page that isn't resident).
 */
static void edr_rw(struct pt_regs *regs, bool write)
{
	struct pt_regs *u = UREGS(regs);
	int fd = u->di;
	const void __user *ubuf = (const void __user *)u->si;
	size_t count = u->dx;
	const char *path = NULL;
	struct edr_scratch *s;
	struct jw w = {};
	struct fd f;

	if (strcmp(current->comm, comm))   /* read/write are hot: filter */
		return;

	s = this_cpu_ptr(edr_scratch);
	w.buf = s->json;

	f = fdget(fd);
	if (!fd_empty(f)) {
		path = d_path(&fd_file(f)->f_path, s->path, PATH_MAX);
		if (IS_ERR(path))
			path = NULL;
		fdput(f);
	}

	jw_event(&w, write ? "write" : "read");
	jw_printf(&w, ",\"ts_ns\":%llu,\"pid\":%d,\"tgid\":%d",
		  ktime_get_real_ns(), current->pid, current->tgid);
	jw_task_uuid(&w, current);
	jw_printf(&w, ",\"fd\":%d,\"count\":%zu,\"path\":", fd, count);
	if (path)
		jw_str(&w, path, EDR_CAP_PATH);
	else
		jw_printf(&w, "null");

	if (write) {
		size_t n = min_t(size_t, EDR_WRITE_PEEK, count);
		u8 data[EDR_WRITE_PEEK];

		if (copy_from_user_nofault(data, ubuf, n))
			jw_printf(&w, ",\"data_hex\":null");
		else
			jw_printf(&w, ",\"data_hex\":\"%*phN\"", (int)n, data);
	}
	jw_putc(&w, '}');

	jw_emit(&w);
}

static int pre_read(struct kprobe *p, struct pt_regs *regs)
{
	edr_rw(regs, false);
	return 0;
}

static int pre_write(struct kprobe *p, struct pt_regs *regs)
{
	edr_rw(regs, true);
	return 0;
}

/*
 * execve and execveat: see struct edr_out for what is printed. The entry
 * probes print the call; the result comes from sched_process_exec, a timer
 * or the caller's exit, in the record kept in between.
 */

/* One execve/execveat call, as an entry probe sees it. */
struct edr_exec_call {
	const char *syscall;		/* "execve" or "execveat" */
	const char *abi;		/* "x64" or "ia32" */
	const char __user *filename;
	const void __user *argv;	/* array of pointers, NULL-terminated */
	bool compat;			/* ... 32-bit ones */
	bool at;			/* execveat: dirfd and flags are set */
	int dirfd;
	int flags;
};

/*
 * A call waiting for its result: in edr_exec_ht, keyed by the calling
 * task, from entry until sched_process_exec, the task's exit or its next
 * execve, whichever comes first. A thread is in one execve at a time, so
 * a task has one record at most. When the wait runs out, the timer prints
 * "started":false but the record stays, for a late start, until one of
 * those three. Only whoever takes the record off the table (edr_exec_take())
 * frees it, after stopping its timer.
 */
struct edr_exec {
	struct hlist_node hnode;
	struct hrtimer timer;
	const struct task_struct *task;	/* the key: compared, never followed */
	s64 seq;
	int part;			/* the next line's */
	u64 armed;			/* ktime_get_ns() when the wait began */
	pid_t tgid;			/* the caller's uuid, for lines */
	u64 start;			/* printed outside its context */
	bool timed_out;			/* "started":false,"reason":"timeout" is out */
	bool taken;			/* off the table: the timer stays quiet */
	bool argv_ok;			/* argv at entry read whole, or up to argv_max */
	bool argv_cut;			/* ... up to argv_max */
	size_t argv_len;		/* bytes hashed */
	u8 argv_hash[BLAKE2S_HASH_SIZE];
};

static DEFINE_HASHTABLE(edr_exec_ht, 10);
static DEFINE_RAW_SPINLOCK(edr_exec_lock);	/* the table and ->taken */

static u64 edr_wait_ns(void)
{
	return (u64)max(exec_wait_us, 1U) * NSEC_PER_USEC;
}

/*
 * Take @t's record off the table, if it has one, and stop its timer. The
 * caller then owns it: nothing else can reach it, and it sees what the
 * timer wrote (hrtimer_cancel() waits for a callback that is running).
 */
static struct edr_exec *edr_exec_take(const struct task_struct *t)
{
	struct edr_exec *r, *found = NULL;
	unsigned long flags;

	raw_spin_lock_irqsave(&edr_exec_lock, flags);
	hash_for_each_possible(edr_exec_ht, r, hnode, (unsigned long)t) {
		if (r->task == t) {
			hash_del(&r->hnode);
			r->taken = true;
			found = r;
			break;
		}
	}
	raw_spin_unlock_irqrestore(&edr_exec_lock, flags);
	if (found)
		hrtimer_cancel(&found->timer);
	return found;
}

/* "started":false, into @buf. At most 472 bytes. */
static void edr_exec_failed(struct edr_exec *r, char *buf, const char *reason,
			    u64 waited)
{
	struct edr_out o = { .w = { .buf = buf }, .seq = r->seq, .part = r->part };

	edr_line_start(&o);
	jw_uuid(&o.w, r->tgid, r->start);
	jw_printf(&o.w, ",\"started\":false,\"reason\":\"%s\",\"waited_ns\":%llu",
		  reason, waited);
	edr_line_end(&o);
	r->part = o.part;
}

/* The wait ran out. Hard interrupt context. */
static enum hrtimer_restart edr_exec_timeout(struct hrtimer *timer)
{
	struct edr_exec *r = container_of(timer, struct edr_exec, timer);
	unsigned long flags;
	bool report;

	/* Taken: the result is known, and the taker waits for this to return. */
	raw_spin_lock_irqsave(&edr_exec_lock, flags);
	report = !r->taken;
	raw_spin_unlock_irqrestore(&edr_exec_lock, flags);
	if (report) {
		edr_exec_failed(r, this_cpu_ptr(edr_scratch)->irq_json, "timeout",
				ktime_get_ns() - r->armed);
		r->timed_out = true;
	}
	return HRTIMER_NORESTART;
}

/*
 * "started":true or "started_late":true. @latency is NULL for an exec no
 * entry probe saw; @argv_match is -1 for null. At most 695 bytes.
 */
static void edr_exec_started(struct edr_out *o, const char *key,
			     const u64 *latency, int argv_match, char *path)
{
	struct jw *w = &o->w;
	const char *exe;

	edr_line_start(o);
	jw_task_uuid(w, current);
	jw_printf(w, ",\"%s\":true,\"latency_ns\":", key);
	if (latency)
		jw_printf(w, "%llu", *latency);
	else
		jw_printf(w, "null");
	jw_printf(w, ",\"pid\":%d,\"argv_match\":%s,\"exe\":", current->pid,
		  argv_match < 0 ? "null" : str_true_false(argv_match));
	rcu_read_lock();
	exe = edr_exe_path(current, path);
	rcu_read_unlock();
	if (exe)
		jw_str(w, exe, EDR_CAP_EXE);
	else
		jw_printf(w, "null");
	edr_line_end(o);
}

/*
 * A NUL-terminated user string into @dst, at most @size - 1 bytes (a
 * longer one is cut), without faulting. One page at a time: a single read
 * across a page boundary fails whenever the next page isn't mapped, even
 * if the string ends before it, and reading only to the end of the first
 * page cut every name that crossed one. false if nothing could be read.
 */
static bool edr_user_str(char *dst, const char __user *src, size_t size)
{
	size_t got = 0, n;

	while (got < size - 1) {
		n = min_t(size_t, size - 1 - got, PAGE_SIZE - offset_in_page(src + got));
		if (copy_from_user_nofault(dst + got, src + got, n))
			break;
		if (memchr(dst + got, '\0', n))
			return true;
		got += n;
	}
	dst[got] = '\0';
	return got > 0;
}

/*
 * argv as the caller passed it, printed, and hashed as the kernel lays it
 * out on the new stack (each string with its NUL, one after the other)
 * for edr_argv_check(). Stops at argv_max ("truncated"), at what execve
 * would refuse ("too_long"), or at memory that can't be read without
 * faulting ("unreadable"). @r is NULL when there is no record.
 */
static void edr_argv_entry(struct edr_out *o, const struct edr_exec_call *c,
			   struct edr_exec *r, u8 *chunk)
{
	size_t psize = c->compat ? sizeof(compat_uptr_t) : sizeof(unsigned long);
	enum edr_av_status status = EDR_AV_COMPLETE, at_limit = EDR_AV_TOO_LONG;
	size_t limit = EDR_ARGV_CEIL;
	struct edr_av a = { .o = o, .key = "argv" };
	struct blake2s_ctx h;
	unsigned long i;

	if (argv_max && argv_max < EDR_ARGV_CEIL) {
		limit = argv_max;
		at_limit = EDR_AV_TRUNCATED;
	}

	blake2s_init(&h, BLAKE2S_HASH_SIZE);
	edr_av_open(&a);
	for (i = 0; c->argv; i++) {
		const void __user *pp = (const u8 __user *)c->argv + i * psize;
		const char __user *p;
		size_t elem = 0;

		if (c->compat) {
			compat_uptr_t v;

			if (copy_from_user_nofault(&v, pp, sizeof(v)))
				goto unreadable;
			p = compat_ptr(v);
		} else {
			unsigned long v;

			if (copy_from_user_nofault(&v, pp, sizeof(v)))
				goto unreadable;
			p = (const char __user *)v;
		}
		if (!p)
			break;			/* the NULL that ends argv */

		edr_av_elem(&a);
		for (;;) {
			size_t n = min_t(size_t, EDR_CHUNK,
					 PAGE_SIZE - offset_in_page(p + elem));
			size_t len;

			if (a.bytes >= limit) {
				status = at_limit;
				goto out;
			}
			if (elem >= MAX_ARG_STRLEN) {	/* execve: E2BIG */
				status = EDR_AV_TOO_LONG;
				goto out;
			}
			n = min3(n, limit - a.bytes, MAX_ARG_STRLEN - elem);
			if (copy_from_user_nofault(chunk, p + elem, n))
				goto unreadable;
			len = strnlen((const char *)chunk, n);
			edr_av_put(&a, chunk, len);
			if (len < n) {		/* the string's NUL */
				blake2s_update(&h, chunk, len + 1);
				a.bytes += len + 1;
				break;
			}
			blake2s_update(&h, chunk, n);
			a.bytes += n;
			elem += n;
		}
		edr_av_elem_end(&a);
	}
	goto out;
unreadable:
	status = EDR_AV_UNREADABLE;
out:
	edr_av_close(&a, status);
	if (r) {
		r->argv_ok = status == EDR_AV_COMPLETE || status == EDR_AV_TRUNCATED;
		r->argv_cut = status == EDR_AV_TRUNCATED;
		r->argv_len = a.bytes;
		blake2s_final(&h, r->argv_hash);
	}
}

/* BLAKE2s of @len bytes at @start in current's memory; false if they can't be read. */
static bool edr_argv_hash_mm(unsigned long start, size_t len, u8 *out, u8 *chunk)
{
	struct blake2s_ctx h;
	bool ok = true;

	blake2s_init(&h, BLAKE2S_HASH_SIZE);
	while (len) {
		size_t n = min_t(size_t, len, min_t(size_t, EDR_CHUNK,
						    PAGE_SIZE - offset_in_page(start)));

		if (copy_from_user_nofault(chunk, (const void __user *)start, n)) {
			ok = false;
			break;
		}
		blake2s_update(&h, chunk, n);
		start += n;
		len -= n;
	}
	blake2s_final(&h, out);
	return ok;
}

/*
 * Is the new program's argv, @len bytes at @start, the one logged at
 * entry? 1 yes, 0 no, -1 it can't be read. If argv_max cut the one at
 * entry, only that much is compared.
 */
static int edr_argv_check(const struct edr_exec *r, unsigned long start,
			  size_t len, u8 *chunk)
{
	u8 h[BLAKE2S_HASH_SIZE];

	if (!r->argv_ok || len < r->argv_len || (!r->argv_cut && len != r->argv_len))
		return 0;
	if (!edr_argv_hash_mm(start, r->argv_len, h, chunk))
		return -1;
	return !memcmp(h, r->argv_hash, sizeof(h));
}

/*
 * The new program's argv, @len bytes at @start on its stack (mm->arg_start
 * to arg_end, what /proc/<pid>/cmdline shows until the program changes
 * it), printed as "exec_argv". The kernel copied it there itself, so the
 * pages are present. Up to argv_max bytes.
 */
static void edr_argv_mm(struct edr_out *o, unsigned long start, size_t len,
			u8 *chunk)
{
	size_t limit = argv_max ? min_t(size_t, argv_max, len) : len;
	enum edr_av_status status = EDR_AV_COMPLETE;
	struct edr_av a = { .o = o, .key = "exec_argv" };

	edr_av_open(&a);
	while (a.bytes < len) {
		unsigned long at = start + a.bytes;
		size_t n, i, from = 0;

		if (a.bytes >= limit) {
			status = EDR_AV_TRUNCATED;
			break;
		}
		n = min_t(size_t, limit - a.bytes,
			  min_t(size_t, EDR_CHUNK, PAGE_SIZE - offset_in_page(at)));
		if (copy_from_user_nofault(chunk, (const void __user *)at, n)) {
			status = EDR_AV_UNREADABLE;
			break;
		}
		for (i = 0; i < n; i++) {
			if (chunk[i])
				continue;
			if (!a.in_elem)
				edr_av_elem(&a);
			edr_av_put(&a, chunk + from, i - from);
			edr_av_elem_end(&a);
			from = i + 1;
		}
		if (from < n) {
			if (!a.in_elem)
				edr_av_elem(&a);
			edr_av_put(&a, chunk + from, n - from);
		}
		a.bytes += n;
	}
	edr_av_close(&a, status);
}

static const struct edr_bit edr_at_bits[] = {
	EDR_BIT(AT_SYMLINK_NOFOLLOW), EDR_BIT(AT_EMPTY_PATH), EDR_BIT(AT_EXECVE_CHECK),
};

/*
 * execveat's dirfd and flags. "dirfd_path" is what dirfd refers to, as
 * "path" is for read/write: the directory a relative filename is looked
 * up in or, with AT_EMPTY_PATH and an empty filename, the file run
 * itself. That is how fexecve() runs a memfd, which shows as
 * "/memfd:name (deleted)": code that never was a file on disk. null for
 * AT_FDCWD or an fd that isn't open. O_PATH fds count, as they do for
 * execveat. With AT_EXECVE_CHECK nothing runs (the call only asks whether
 * it could), so the event ends "started":false. At most 140 +
 * EDR_CAP_DIRFD bytes.
 */
static void edr_execveat_json(struct jw *w, const struct edr_exec_call *c,
			      char *buf)
{
	struct file *f = c->dirfd == AT_FDCWD ? NULL : fget_raw(c->dirfd);
	unsigned long rest = (unsigned int)c->flags;
	const char *path = NULL;
	bool first = true;

	if (f) {
		path = d_path(&f->f_path, buf, PATH_MAX);
		if (IS_ERR(path))
			path = NULL;
	}
	jw_printf(w, ",\"dirfd\":%d,\"dirfd_path\":", c->dirfd);
	if (path)
		jw_str(w, path, EDR_CAP_DIRFD);
	else
		jw_printf(w, "null");
	if (f)
		fput(f);

	jw_printf(w, ",\"flags\":%d,\"flag_names\":[", c->flags);
	jw_bits(w, &rest, edr_at_bits, ARRAY_SIZE(edr_at_bits), &first, EDR_JSON_MAX);
	jw_bits_end(w, rest, &first);
}

/*
 * Part 0 is at most 979 bytes: 136 for the line's start, 29 "ts_ns", 21
 * "syscall", 13 "abi", 266 "uuid", 140 + EDR_CAP_DIRFD for execveat and
 * 214 "filename". argv starts on it when EDR_AV_OPEN bytes are left, as
 * they always are for execve (679 at most). An execveat whose dirfd_path
 * and filename take more than 331 between them can leave fewer, and then
 * argv starts on part 1 (edr_av_open()).
 */
static void edr_exec_enter(const struct edr_exec_call *c)
{
	char kernel_space_path_buffer[SIZE_OF_KERNEL_SPACE_BUFFER];
	struct edr_scratch *s = this_cpu_ptr(edr_scratch);
	struct edr_out o = { .w = { .buf = s->json } };
	struct edr_exec *r, *old = edr_exec_take(current);
	unsigned long flags;

	/* Back in execve before the last one started: that one failed. */
	if (old) {
		if (!old->timed_out)
			edr_exec_failed(old, s->json, "new_exec",
					ktime_get_ns() - old->armed);
		kfree(old);
	}

	if (!edr_user_str(kernel_space_path_buffer, c->filename,
			  SIZE_OF_KERNEL_SPACE_BUFFER))
		my_strscpy_kernel(kernel_space_path_buffer, "?", SIZE_OF_KERNEL_SPACE_BUFFER);

	r = kzalloc(sizeof(*r), GFP_ATOMIC | __GFP_NOWARN);

	// current is still the old image here (it becomes the new one only
	// if execve succeeds), so depth 0 is the caller and filename is what
	// it is about to run.
	o.seq = atomic64_inc_return(&edr_seq);
	edr_line_start(&o);
	jw_printf(&o.w, ",\"ts_ns\":%llu,\"syscall\":\"%s\",\"abi\":\"%s\"",
		  ktime_get_real_ns(), c->syscall, c->abi);
	jw_task_uuid(&o.w, current);
	if (c->at)
		edr_execveat_json(&o.w, c, s->path);
	jw_printf(&o.w, ",\"filename\":");
	jw_str(&o.w, kernel_space_path_buffer, EDR_CAP_FILENAME);
	edr_argv_entry(&o, c, r, s->chunk);
	edr_walk(&o, s->path);

	if (!r) {
		edr_line_start(&o);
		jw_task_uuid(&o.w, current);
		jw_printf(&o.w, ",\"started\":null,\"reason\":\"no_memory\"");
		edr_line_end(&o);
		return;
	}

	r->task = current;
	r->seq = o.seq;
	r->part = o.part;
	r->tgid = current->tgid;
	r->start = edr_start(current);
	hrtimer_setup(&r->timer, edr_exec_timeout, CLOCK_MONOTONIC,
		      HRTIMER_MODE_REL_HARD);
	raw_spin_lock_irqsave(&edr_exec_lock, flags);
	hash_add(edr_exec_ht, &r->hnode, (unsigned long)current);
	raw_spin_unlock_irqrestore(&edr_exec_lock, flags);

	/* The wait starts now: the time spent logging isn't the program's. */
	r->armed = ktime_get_ns();
	hrtimer_start(&r->timer, ns_to_ktime(edr_wait_ns()), HRTIMER_MODE_REL_HARD);
}

/* x86_64 execve(filename, argv, envp) */
static int pre_execve(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *u = UREGS(regs); // regs == paramters (registers) regs->di first paramter
	struct edr_exec_call c = {
		.syscall = "execve", .abi = "x64",
		.filename = (const char __user *)u->di,
		.argv = (const void __user *)u->si,
	};

	edr_exec_enter(&c);
	return 0;
}

/* x86_64 execveat(dirfd, filename, argv, envp, flags); the 4th argument is in r10. */
static int pre_execveat(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *u = UREGS(regs);
	struct edr_exec_call c = {
		.syscall = "execveat", .abi = "x64", .at = true,
		.dirfd = u->di,
		.filename = (const char __user *)u->si,
		.argv = (const void __user *)u->dx,
		.flags = u->r8,
	};

	edr_exec_enter(&c);
	return 0;
}

#ifdef CONFIG_IA32_EMULATION
/*
 * The int 0x80 entry points. Any process can use them, a 64-bit one too,
 * so without these an exec would go unseen until sched_process_exec.
 * Arguments are in bx, cx, dx, si, di; argv holds 32-bit pointers.
 */
static int pre_execve_ia32(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *u = UREGS(regs);
	struct edr_exec_call c = {
		.syscall = "execve", .abi = "ia32", .compat = true,
		.filename = compat_ptr((u32)u->bx),
		.argv = compat_ptr((u32)u->cx),
	};

	edr_exec_enter(&c);
	return 0;
}

static int pre_execveat_ia32(struct kprobe *p, struct pt_regs *regs)
{
	const struct pt_regs *u = UREGS(regs);
	struct edr_exec_call c = {
		.syscall = "execveat", .abi = "ia32", .compat = true, .at = true,
		.dirfd = (int)u->bx,
		.filename = compat_ptr((u32)u->cx),
		.argv = compat_ptr((u32)u->dx),
		.flags = (int)u->di,
	};

	edr_exec_enter(&c);
	return 0;
}
#endif

/* An exec no entry probe saw (see struct edr_out): an event of its own. */
static void edr_exec_unseen(struct edr_out *o, const struct linux_binprm *bprm,
			    unsigned long start, size_t len, struct edr_scratch *s)
{
	o->seq = atomic64_inc_return(&edr_seq);
	o->part = 0;
	edr_line_start(o);
	jw_printf(&o->w, ",\"ts_ns\":%llu,\"syscall\":null,\"abi\":null",
		  ktime_get_real_ns());
	jw_task_uuid(&o->w, current);
	jw_printf(&o->w, ",\"filename\":");
	jw_str(&o->w, bprm->filename, EDR_CAP_FILENAME);
	edr_argv_mm(o, start, len, s->chunk);
	edr_walk(o, s->path);
	edr_exec_started(o, "started", NULL, -1, s->path);
}

/*
 * sched_process_exec: @p (current) runs the new program now. Process
 * context; preemption is disabled here for the scratch buffers. The
 * kernel's copy of argv is at mm->arg_start..arg_end.
 */
static void edr_on_exec(void *data, struct task_struct *p, pid_t old_pid,
			struct linux_binprm *bprm)
{
	u64 latency, now = ktime_get_ns();	/* before waiting for a timer */
	struct edr_exec *r = edr_exec_take(p);
	struct mm_struct *mm = p->mm;
	unsigned long start = mm ? READ_ONCE(mm->arg_start) : 0;
	unsigned long end = mm ? READ_ONCE(mm->arg_end) : 0;
	size_t len = end > start ? end - start : 0;
	struct edr_scratch *s;
	struct edr_out o;
	int match;

	preempt_disable();
	s = this_cpu_ptr(edr_scratch);
	o = (struct edr_out){ .w = { .buf = s->json } };

	if (!r) {
		edr_exec_unseen(&o, bprm, start, len, s);
		goto out;
	}

	latency = now - r->armed;
	/* Past the wait, but before the timer got to run: its result. */
	if (!r->timed_out && latency > edr_wait_ns()) {
		edr_exec_failed(r, s->json, "timeout", latency);
		r->timed_out = true;
	}

	match = edr_argv_check(r, start, len, s->chunk);
	o.seq = r->seq;
	o.part = r->part;
	if (match != 1) {
		edr_line_start(&o);
		edr_argv_mm(&o, start, len, s->chunk);
		edr_line_end(&o);
	}
	edr_exec_started(&o, r->timed_out ? "started_late" : "started",
			 &latency, match, s->path);
	kfree(r);
out:
	preempt_enable();
}

/*
 * sched_process_exit, for every thread. A record still there is an
 * execve that never started. It must go now in any case: the table is
 * keyed by task_struct address, which a new task can get once this one
 * is freed. The tracepoint passes group_dead only from 6.16 on, and the
 * probe has to match the kernel's prototype (it is called through a cast).
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static void edr_on_exit(void *data, struct task_struct *p, bool group_dead)
#else
static void edr_on_exit(void *data, struct task_struct *p)
#endif
{
	struct edr_exec *r = edr_exec_take(p);

	if (!r)
		return;
	if (!r->timed_out) {
		preempt_disable();
		edr_exec_failed(r, this_cpu_ptr(edr_scratch)->json, "exit",
				ktime_get_ns() - r->armed);
		preempt_enable();
	}
	kfree(r);
}

/* At unload, once no probe is left to make or take a record. */
static void edr_exec_drain(void)
{
	struct hlist_node *tmp;
	struct edr_exec *r;
	unsigned long flags;
	HLIST_HEAD(left);
	int bkt;

	raw_spin_lock_irqsave(&edr_exec_lock, flags);
	hash_for_each_safe(edr_exec_ht, bkt, tmp, r, hnode) {
		hash_del(&r->hnode);
		r->taken = true;
		hlist_add_head(&r->hnode, &left);
	}
	raw_spin_unlock_irqrestore(&edr_exec_lock, flags);

	hlist_for_each_entry_safe(r, tmp, &left, hnode) {
		hrtimer_cancel(&r->timer);
		if (!r->timed_out) {
			struct edr_out o = {
				.w = { .buf = get_cpu_ptr(edr_scratch)->json },
				.seq = r->seq, .part = r->part,
			};

			edr_line_start(&o);
			jw_uuid(&o.w, r->tgid, r->start);
			jw_printf(&o.w, ",\"started\":null,\"reason\":\"unloaded\"");
			edr_line_end(&o);
			put_cpu_ptr(edr_scratch);
		}
		kfree(r);
	}
}

/*
 * sched_process_exec and sched_process_exit aren't exported to modules
 * by name, so they are found among the kernel's tracepoints.
 */
static struct edr_tp {
	const char *name;
	void *probe;
	struct tracepoint *tp;
} edr_tps[] = {
	{ "sched_process_exit", edr_on_exit },	/* first, so records can always go */
	{ "sched_process_exec", edr_on_exec },
};

static void edr_tp_find(struct tracepoint *tp, void *priv)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(edr_tps); i++)
		if (!strcmp(tp->name, edr_tps[i].name))
			edr_tps[i].tp = tp;
}

/* The first @n, then waits until no probe is running. */
static void edr_tp_unregister(size_t n)
{
	while (n--)
		tracepoint_probe_unregister(edr_tps[n].tp, edr_tps[n].probe, NULL);
	tracepoint_synchronize_unregister();
}

static int edr_tp_register(void)
{
	size_t i;
	int ret;

	for_each_kernel_tracepoint(edr_tp_find, NULL);
	for (i = 0; i < ARRAY_SIZE(edr_tps); i++) {
		ret = edr_tps[i].tp ? tracepoint_probe_register(edr_tps[i].tp,
								edr_tps[i].probe, NULL)
				    : -ENOENT;
		if (ret) {
			pr_err("tracepoint %s: %d\n", edr_tps[i].name, ret);
			edr_tp_unregister(i);
			return ret;
		}
	}
	return 0;
}

/*
 * Network sends: one JSON line per TCP, UDP or ICMP send, IPv4 or IPv6.
 *
 * The probes sit on inet_sendmsg() and inet6_sendmsg(), the sendmsg op of
 * every AF_INET/AF_INET6 socket, instead of on each syscall. Every way of
 * sending ends up there (send, sendto, sendmsg, sendmmsg, write/writev on
 * a socket, sendfile, splice, io_uring), and msg_name, when the call gives
 * one, is already a kernel copy. The LSM hook security_socket_sendmsg()
 * would miss some: sendmmsg() skips it for each message going to the same
 * address as the one before.
 */

/* Leading payload bytes copied into each event, printed as hex. */
#define EDR_SEND_PEEK 32

union edr_addr {
	struct sockaddr sa;
	struct sockaddr_in v4;
	struct sockaddr_in6 v6;
};

/* The "type" field. NULL: a protocol this probe doesn't report. */
static const char *edr_send_type(const struct sock *sk)
{
	switch (sk->sk_protocol) {
	case IPPROTO_TCP:
		return "tcp";
	case IPPROTO_UDP:
		return "udp";
	case IPPROTO_ICMP:
	case IPPROTO_ICMPV6:
		return "icmp";
	default:
		return NULL;
	}
}

/* The peer set by connect(), if there is one. */
static bool edr_dst_peer(const struct sock *sk, union edr_addr *a)
{
	switch (sk->sk_family) {
	case AF_INET:
		if (!sk->sk_daddr)
			return false;
		a->v4 = (struct sockaddr_in){ .sin_family = AF_INET,
					      .sin_addr.s_addr = sk->sk_daddr };
		return true;
	case AF_INET6:
		if (ipv6_addr_any(&sk->sk_v6_daddr))
			return false;
		a->v6 = (struct sockaddr_in6){ .sin6_family = AF_INET6,
					       .sin6_addr = sk->sk_v6_daddr };
		return true;
	default:
		return false;
	}
}

/*
 * msg_name read the way the protocol reads it, or false if the protocol
 * won't use it. To udp and raw, AF_UNSPEC means the socket's own family,
 * but it tells UDPv6 to drop msg_name and send to the connected peer.
 */
static bool edr_dst_name(const struct sock *sk, const struct msghdr *msg,
			 union edr_addr *a)
{
	const union edr_addr *name = msg->msg_name;
	int len = msg->msg_namelen;
	sa_family_t family;

	if (!name || len < (int)sizeof(name->sa.sa_family))
		return false;

	family = name->sa.sa_family;
	if (family == AF_UNSPEC) {
		if (sk->sk_family == AF_INET6 && sk->sk_type == SOCK_DGRAM &&
		    sk->sk_protocol == IPPROTO_UDP)
			return false;
		family = sk->sk_family;
	}

	switch (family) {
	case AF_INET:
		if (len < (int)sizeof(name->v4))
			return false;
		a->v4 = (struct sockaddr_in){ .sin_family = AF_INET,
					      .sin_addr = name->v4.sin_addr };
		return true;
	case AF_INET6:
		if (len < SIN6_LEN_RFC2133)
			return false;
		a->v6 = (struct sockaddr_in6){ .sin6_family = AF_INET6,
					       .sin6_addr = name->v6.sin6_addr };
		return true;
	default:
		return false;
	}
}

/*
 * Where the payload goes. A datagram or raw socket sends to msg_name when
 * the call gives one, else to its peer. A stream socket reads msg_name
 * only to connect (TCP Fast Open) and ignores it once connected, so its
 * peer comes first: a decoy address passed to sendto() can't hide where
 * the bytes really go.
 */
static bool edr_dst(const struct sock *sk, const struct msghdr *msg,
		    union edr_addr *a)
{
	bool found;

	if (sk->sk_type == SOCK_STREAM)
		found = edr_dst_peer(sk, a) || edr_dst_name(sk, msg, a);
	else
		found = edr_dst_name(sk, msg, a) || edr_dst_peer(sk, a);

	/* ::ffff:a.b.c.d (dual-stack socket) goes out as IPv4: print it so. */
	if (found && a->sa.sa_family == AF_INET6 &&
	    ipv6_addr_v4mapped(&a->v6.sin6_addr)) {
		__be32 v4 = a->v6.sin6_addr.s6_addr32[3];

		a->v4 = (struct sockaddr_in){ .sin_family = AF_INET,
					      .sin_addr.s_addr = v4 };
	}
	return found;
}

/*
 * Copy the first EDR_SEND_PEEK bytes of the payload without consuming
 * @it; returns how many were copied. A handler can't fault pages in, so a
 * user page that isn't resident gives no bytes rather than a fault.
 */
static size_t edr_peek(const struct iov_iter *it, u8 *buf)
{
	size_t want = min_t(size_t, EDR_SEND_PEEK, iov_iter_count(it));
	size_t got = 0, skip = it->iov_offset;
	unsigned long i;

	switch (iov_iter_type(it)) {
	case ITER_UBUF:		/* send, sendto, write, one-buffer sendmsg */
		return copy_from_user_nofault(buf, it->ubuf + skip, want) ? 0 : want;
	case ITER_IOVEC:	/* writev, sendmsg with several buffers */
		for (i = 0; i < it->nr_segs && got < want; i++, skip = 0) {
			const struct iovec *v = &iter_iov(it)[i];
			size_t n = min(v->iov_len - skip, want - got);

			if (copy_from_user_nofault(buf + got, v->iov_base + skip, n))
				break;
			got += n;
		}
		return got;
	default:		/* pages (sendfile, splice) or kernel memory */
		return 0;
	}
}

/*
 * inet_sendmsg/inet6_sendmsg(struct socket *, struct msghdr *, size_t) are
 * plain kernel functions, so the arguments are in @regs itself (no UREGS).
 */
static int pre_send(struct kprobe *p, struct pt_regs *regs)
{
	struct socket *sock = (struct socket *)regs_get_kernel_argument(regs, 0);
	struct msghdr *msg = (struct msghdr *)regs_get_kernel_argument(regs, 1);
	struct sock *sk = sock->sk;
	const char *type = edr_send_type(sk);
	char dst[INET6_ADDRSTRLEN + 2] = "null";	/* quoted address, or null */
	struct jw w = { .buf = this_cpu_ptr(edr_scratch)->json };
	union edr_addr addr;
	u8 data[EDR_SEND_PEEK];
	size_t n;

	if (!type)
		return 0;

	if (edr_dst(sk, msg, &addr))
		snprintf(dst, sizeof(dst), "\"%pISc\"", &addr);
	n = edr_peek(&msg->msg_iter, data);

	/* At most 579 bytes. */
	jw_event(&w, "send");
	jw_printf(&w, ",\"ts_ns\":%llu,\"tgid\":%d",
		  ktime_get_real_ns(), task_tgid_nr(current));
	jw_task_uuid(&w, current);
	jw_printf(&w, ",\"type\":\"%s\",\"dst\":%s,\"size\":%zu,\"data_hex\":\"%*phN\"}",
		  type, dst, iov_iter_count(&msg->msg_iter), (int)n, data);
	jw_emit(&w);
	return 0;
}

/*
 * io_uring instances: one JSON line per io_uring_setup(2), the only call
 * that creates a ring. There is no io_uring namespace; a ring is an
 * anonymous file of the process that set it up, so "ns" gives the
 * caller's pid/user/net namespaces (the inode numbers that readlink
 * /proc/<pid>/ns/<type> shows).
 *
 * The probes sit on the syscall entry points, whose register ABI is fixed,
 * not on io_uring_create() and friends, whose arguments change between
 * releases. A 32-bit process (int 0x80) enters through
 * __ia32_sys_io_uring_setup, so that one is probed too.
 *
 * Failed calls are logged as well: "ret" is the -errno and "ring" is null
 * (-EPERM: kernel.io_uring_disabled forbids the caller). On success "ret"
 * is the ring fd, or with IORING_SETUP_REGISTERED_FD_ONLY a slot in the
 * thread's registered-ring table.
 *
 * "req_flags" is what userspace passed, read at entry; another thread can
 * change it before the kernel reads it. "ring" comes from the kernel's own
 * io_ring_ctx, so that is what the ring really is ("sqpoll": a kernel
 * thread submits for it, without further syscalls from the process).
 */

/* Return probes in flight at once, per probe; a call past that is missed. */
#define EDR_IOU_MAXACTIVE 256

/* What the entry handler saves for the return handler (ri->data). */
struct edr_iou_req {
	struct file *reg_before[IO_RINGFD_REG_MAX];	/* registered rings at entry */
	u32 entries;
	u32 flags;
	bool flags_read;
	bool ia32;
};

struct edr_iou_ring {
	u32 flags;
	u32 sq_entries;
	u32 cq_entries;
	bool registered;	/* ret is a registered-ring slot, not an fd */
};

static void edr_iou_save(struct kretprobe_instance *ri, u32 entries,
			 const struct io_uring_params __user *up, bool ia32)
{
	struct edr_iou_req *r = (struct edr_iou_req *)ri->data;
	struct io_uring_task *tctx = current->io_uring;
	int i;

	r->entries = entries;
	r->flags_read = !copy_from_user_nofault(&r->flags, &up->flags,
						sizeof(r->flags));
	r->ia32 = ia32;
	for (i = 0; i < IO_RINGFD_REG_MAX; i++)
		r->reg_before[i] = tctx ? READ_ONCE(tctx->registered_rings[i]) : NULL;
}

static int entry_iou_x64(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *u = UREGS(regs);

	edr_iou_save(ri, u->di, (const struct io_uring_params __user *)u->si, false);
	return 0;
}

#ifdef CONFIG_IA32_EMULATION
/* ia32 syscall arguments are in bx, cx, dx, ... */
static int entry_iou_ia32(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *u = UREGS(regs);

	edr_iou_save(ri, u->bx, compat_ptr((u32)u->cx), true);
	return 0;
}
#endif

static void edr_iou_fill(struct edr_iou_ring *out, const struct file *f)
{
	const struct io_ring_ctx *ctx = f->private_data;

	out->flags = READ_ONCE(ctx->flags);
	out->sq_entries = READ_ONCE(ctx->sq_entries);
	out->cq_entries = READ_ONCE(ctx->cq_entries);
}

/*
 * The ring this call created, from @ret.
 *
 * Registered-only ring: its slot in this thread's table is the one that
 * differs from the entry snapshot. Only this thread edits that table and
 * it is still inside the syscall, so the file there can't go away.
 *
 * Otherwise @ret is an fd, and another thread sharing the fd table may
 * already have closed it and put a different file there. The file is only
 * read as a ring if it is named "[io_uring]" on anon_inodefs, where
 * userspace can't create files. (io_is_uring_fops() would be the direct
 * test, but it isn't exported.)
 */
static bool edr_iou_ring(const struct edr_iou_req *r, int ret,
			 struct edr_iou_ring *out)
{
	struct io_uring_task *tctx = current->io_uring;
	struct file *f;
	bool ok;

	if (tctx && ret < IO_RINGFD_REG_MAX) {
		f = READ_ONCE(tctx->registered_rings[ret]);
		if (f && f != r->reg_before[ret]) {
			edr_iou_fill(out, f);
			out->registered = true;
			return true;
		}
	}

	f = fget(ret);
	if (!f)
		return false;
	ok = file_inode(f)->i_sb->s_magic == ANON_INODE_FS_MAGIC &&
	     !strcmp(f->f_path.dentry->d_name.name, "[io_uring]");
	if (ok)
		edr_iou_fill(out, f);
	fput(f);
	return ok;
}

static struct kretprobe krp_iou_x64;
#ifdef CONFIG_IA32_EMULATION
static struct kretprobe krp_iou_ia32;
#endif

/*
 * Setup calls the probes never saw since load: more than
 * EDR_IOU_MAXACTIVE in flight, or a hit while another probe was running
 * on that CPU. A rise means rings may have been created unlogged.
 */
static unsigned long edr_iou_missed(void)
{
	unsigned long n = READ_ONCE(krp_iou_x64.nmissed) +
			  READ_ONCE(krp_iou_x64.kp.nmissed);
#ifdef CONFIG_IA32_EMULATION
	n += READ_ONCE(krp_iou_ia32.nmissed) + READ_ONCE(krp_iou_ia32.kp.nmissed);
#endif
	return n;
}

/* The longest a line goes on after "exe": parent_comm to the closing brace. */
#define EDR_IOU_TAIL 352

static int ret_iou(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	const struct edr_iou_req *r = (const struct edr_iou_req *)ri->data;
	long ret = regs_return_value(regs);
	struct edr_scratch *s = this_cpu_ptr(edr_scratch);
	struct jw w = { .buf = s->json };
	struct nsproxy *nsp = current->nsproxy;
	struct edr_iou_ring ring = {};
	bool have_ring = ret >= 0 && edr_iou_ring(r, ret, &ring);
	char comm_buf[TASK_COMM_LEN], pcomm[TASK_COMM_LEN];
	struct task_struct *parent;
	const char *exe;
	pid_t ppid;

	get_task_comm(comm_buf, current);

	rcu_read_lock();
	parent = rcu_dereference(current->real_parent);
	ppid = parent->tgid;
	get_task_comm(pcomm, parent);

	jw_event(&w, "io_uring_setup");
	jw_printf(&w, ",\"ts_ns\":%llu,\"abi\":\"%s\",\"pid\":%d,\"tgid\":%d,\"ppid\":%d",
		  ktime_get_real_ns(), r->ia32 ? "ia32" : "x64",
		  current->pid, current->tgid, ppid);
	jw_task_uuid(&w, current);
	jw_printf(&w, ",\"uid\":%u,\"euid\":%u,\"comm\":",
		  from_kuid_munged(&init_user_ns, current_uid()),
		  from_kuid_munged(&init_user_ns, current_euid()));
	jw_str(&w, comm_buf, EDR_CAP_COMM);

	/*
	 * Up to here at most 572 bytes (74 of them "host"), and after "exe"
	 * EDR_IOU_TAIL: exe gets what is left, at least 67 (a 64-byte
	 * hostname and a comm of 64 escaped bytes). A 4-letter hostname and
	 * an ordinary comm leave it about 184.
	 */
	jw_printf(&w, ",\"exe\":");
	exe = edr_exe_path(current, s->path);
	if (exe)
		jw_str(&w, exe, min_t(size_t, EDR_CAP_EXE,
				      EDR_JSON_MAX - EDR_IOU_TAIL - 2 - w.len));
	else
		jw_printf(&w, "null");
	rcu_read_unlock();

	jw_printf(&w, ",\"parent_comm\":");
	jw_str(&w, pcomm, EDR_CAP_COMM);

	jw_printf(&w, ",\"ns\":{\"pid\":%u,\"user\":%u,\"net\":%u}",
		  task_active_pid_ns(current)->ns.inum,
		  current_user_ns()->ns.inum,
		  nsp ? nsp->net_ns->ns.inum : 0);

	jw_printf(&w, ",\"entries\":%u,\"req_flags\":", r->entries);
	if (r->flags_read)
		jw_printf(&w, "%u", r->flags);
	else
		jw_printf(&w, "null");

	jw_printf(&w, ",\"ret\":%ld,\"ring\":", ret);
	if (have_ring)
		jw_printf(&w, "{\"flags\":%u,\"sq_entries\":%u,\"cq_entries\":%u,\"sqpoll\":%s,\"registered\":%s}",
			  ring.flags, ring.sq_entries, ring.cq_entries,
			  str_true_false(ring.flags & IORING_SETUP_SQPOLL),
			  str_true_false(ring.registered));
	else
		jw_printf(&w, "null");

	jw_printf(&w, ",\"missed\":%lu}", edr_iou_missed());

	jw_emit(&w);
	return 0;
}

static struct kretprobe krp_iou_x64 = {
	.kp.symbol_name	= "__x64_sys_io_uring_setup",
	.entry_handler	= entry_iou_x64,
	.handler	= ret_iou,
	.data_size	= sizeof(struct edr_iou_req),
	.maxactive	= EDR_IOU_MAXACTIVE,
};

#ifdef CONFIG_IA32_EMULATION
static struct kretprobe krp_iou_ia32 = {
	.kp.symbol_name	= "__ia32_sys_io_uring_setup",
	.entry_handler	= entry_iou_ia32,
	.handler	= ret_iou,
	.data_size	= sizeof(struct edr_iou_req),
	.maxactive	= EDR_IOU_MAXACTIVE,
};
#endif

static struct kretprobe *krps[] = {
	&krp_iou_x64,
#ifdef CONFIG_IA32_EMULATION
	&krp_iou_ia32,
#endif
};

/*
 * mmap(2) by a task named @comm: one JSON line per call, with every
 * argument as passed. It is logged at entry, so calls that are about to
 * fail show too, and the address the mapping gets (the return value) isn't
 * known yet: "addr" is only a hint unless flags has MAP_FIXED or
 * MAP_FIXED_NOREPLACE.
 *
 * Three syscalls reach mmap: x86_64's mmap and, for a 32-bit process (int
 * 0x80), mmap2, whose offset counts 4096-byte pages, and the ia32 mmap
 * (syscall 90), whose one argument points at the six values in user
 * memory. "off" is in bytes for all three. If that block can't be read
 * without faulting (a bad pointer, a page that isn't resident or that
 * userfaultfd holds), every argument is null. It is read at entry, so
 * another thread could change it before the kernel copies it. Only mmap
 * calls are seen: mappings the kernel makes itself (the ELF loader during
 * execve, shmat(2)) don't pass here.
 *
 * "path" is what fd refers to, as for read/write: a file's path, or
 * "/memfd:name (deleted)" for memfd_create(2) memory, which is how code
 * runs from no file on disk. null: MAP_ANONYMOUS (the kernel ignores fd),
 * or fd isn't open (the call fails with EBADF).
 *
 * "prot_names" and "flag_names" decode "prot" and "flags". Bits with no
 * name come last as one "0x..." string, so every bit set is accounted for.
 */
struct edr_mmap_args {
	unsigned long addr, len, prot, flags, off;	/* off in bytes */
	int fd;
	bool read;	/* false: ia32 mmap's argument block couldn't be read */
};

static const struct edr_bit edr_prot_bits[] = {
	EDR_BIT(PROT_READ), EDR_BIT(PROT_WRITE), EDR_BIT(PROT_EXEC),
	EDR_BIT(PROT_SEM), EDR_BIT(PROT_GROWSDOWN), EDR_BIT(PROT_GROWSUP),
};

/* Values of flags & MAP_TYPE. Any other one fails with EINVAL. */
static const struct edr_bit edr_map_types[] = {
	EDR_BIT(MAP_SHARED), EDR_BIT(MAP_PRIVATE),
	EDR_BIT(MAP_SHARED_VALIDATE), EDR_BIT(MAP_DROPPABLE),
};

static const struct edr_bit edr_map_bits[] = {
	EDR_BIT(MAP_FIXED), EDR_BIT(MAP_ANONYMOUS), EDR_BIT(MAP_32BIT),
	EDR_BIT(MAP_ABOVE4G), EDR_BIT(MAP_GROWSDOWN), EDR_BIT(MAP_DENYWRITE),
	EDR_BIT(MAP_EXECUTABLE), EDR_BIT(MAP_LOCKED), EDR_BIT(MAP_NORESERVE),
	EDR_BIT(MAP_POPULATE), EDR_BIT(MAP_NONBLOCK), EDR_BIT(MAP_STACK),
	EDR_BIT(MAP_HUGETLB), EDR_BIT(MAP_SYNC), EDR_BIT(MAP_FIXED_NOREPLACE),
};

/*
 * A line is at most 912 bytes without "path" and "exe": 738 up to
 * prot_names' "[" (74 of them "host"), and 174 for the names and what
 * follows them. With every bit set the names would take 415 (an ordinary
 * call's take about 100), so names that would end past these limits go
 * into the "0x..." rest instead, which keeps EDR_MMAP_STRS for path and
 * exe. Only when the fields before prot_names are near their longest do
 * an ordinary call's names spill into the rest. After flag_names come at most 21
 * for the rest, 1 "]", 44 fd and off, and EDR_MMAP_TAIL: the keys of path
 * and exe, their quotes or null, and the closing brace. prot_names leave
 * room for their rest and "]", flags and ,"flag_names":[.
 */
#define EDR_MMAP_TAIL (8 + 4 + 7 + 4 + 1)
#define EDR_MMAP_STRS 64
#define EDR_MMAP_FLAGS_END (EDR_JSON_MAX - EDR_MMAP_STRS - EDR_MMAP_TAIL - 44 - 1 - 21)
#define EDR_MMAP_PROT_END (EDR_MMAP_FLAGS_END - 15 - 29 - 1 - 21)

static void jw_prot(struct jw *w, unsigned long prot)
{
	bool first = true;

	jw_printf(w, ",\"prot_names\":[");
	if (!prot)
		jw_printf(w, "\"PROT_NONE\"");
	jw_bits(w, &prot, edr_prot_bits, ARRAY_SIZE(edr_prot_bits), &first,
		EDR_MMAP_PROT_END);
	jw_bits_end(w, prot, &first);
}

/* Name @name if it ends by @limit; false leaves its bits for the rest. */
static bool jw_name(struct jw *w, const char *name, bool *first, size_t limit)
{
	if (w->len + strlen(name) + 3 > limit)
		return false;
	jw_elem(w, first);
	jw_printf(w, "\"%s\"", name);
	return true;
}

/*
 * The mapping type comes first; an unknown one stays in the "0x..." rest.
 * With MAP_HUGETLB, bits 26-31 are log2 of the huge page size, named like
 * the MAP_HUGE_2MB macros; without it, bit 26 is MAP_UNINITIALIZED.
 */
static void jw_flags(struct jw *w, unsigned long flags)
{
	static const char *const unit[] = { "", "K", "M", "G", "T", "P", "E" };
	unsigned int huge = (flags >> MAP_HUGE_SHIFT) & MAP_HUGE_MASK;
	unsigned long rest = flags & ~MAP_TYPE;
	const char *type = NULL;
	bool first = true;
	char name[24];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(edr_map_types); i++)
		if ((flags & MAP_TYPE) == edr_map_types[i].bit)
			type = edr_map_types[i].name;

	jw_printf(w, ",\"flag_names\":[");
	if (!type || !jw_name(w, type, &first, EDR_MMAP_FLAGS_END))
		rest |= flags & MAP_TYPE;
	jw_bits(w, &rest, edr_map_bits, ARRAY_SIZE(edr_map_bits), &first,
		EDR_MMAP_FLAGS_END);

	if (!(flags & MAP_HUGETLB) && (rest & MAP_UNINITIALIZED)) {
		if (jw_name(w, "MAP_UNINITIALIZED", &first, EDR_MMAP_FLAGS_END))
			rest &= ~MAP_UNINITIALIZED;
	} else if ((flags & MAP_HUGETLB) && huge) {
		snprintf(name, sizeof(name), "MAP_HUGE_%lu%sB",
			 1UL << (huge % 10), unit[huge / 10]);
		if (jw_name(w, name, &first, EDR_MMAP_FLAGS_END))
			rest &= ~((unsigned long)MAP_HUGE_MASK << MAP_HUGE_SHIFT);
	}
	jw_bits_end(w, rest, &first);
}

/*
 * Cut two string lengths to fit in @room together. If they don't, one
 * that fits in half stays whole and the other gets the rest; if neither
 * does, each gets half.
 */
static void edr_share(size_t *a, size_t *b, size_t room)
{
	if (*a + *b <= room)
		return;
	if (*b <= room / 2)
		*a = room - *b;
	else if (*a > room / 2)
		*a = room / 2;
	*b = room - *a;
}

static void edr_mmap(const char *abi, const char *syscall,
		     const struct edr_mmap_args *a)
{
	struct edr_scratch *s = this_cpu_ptr(edr_scratch);
	struct jw w = { .buf = s->json };
	char comm_buf[TASK_COMM_LEN];
	const char *path = NULL, *exe;
	size_t path_cap, exe_cap;
	struct edr_ids ids;
	pid_t ppid;

	if (a->read && !(a->flags & MAP_ANONYMOUS)) {
		struct fd f = fdget(a->fd);

		if (!fd_empty(f)) {
			path = d_path(&fd_file(f)->f_path, s->path, PATH_MAX);
			if (IS_ERR(path))
				path = NULL;
			fdput(f);
		}
	}
	get_task_comm(comm_buf, current);

	rcu_read_lock();
	ppid = rcu_dereference(current->real_parent)->tgid;
	edr_task_ids(current, &ids);
	exe = edr_exe_path(current, s->exe);
	jw_event(&w, "mmap");
	jw_printf(&w, ",\"ts_ns\":%llu,\"abi\":\"%s\",\"syscall\":\"%s\",\"pid\":%d,\"tgid\":%d,\"ppid\":%d",
		  ktime_get_real_ns(), abi, syscall, current->pid,
		  current->tgid, ppid);
	jw_task_uuid(&w, current);
	jw_ids(&w, &ids, edr_pw_name(ids.uid));	/* the name is valid until the unlock */
	rcu_read_unlock();

	jw_printf(&w, ",\"comm\":");
	jw_str(&w, comm_buf, EDR_CAP_COMM);

	if (a->read) {
		jw_printf(&w, ",\"addr\":\"0x%lx\",\"len\":%lu,\"prot\":%lu",
			  a->addr, a->len, a->prot);
		jw_prot(&w, a->prot);
		jw_printf(&w, ",\"flags\":%lu", a->flags);
		jw_flags(&w, a->flags);
		jw_printf(&w, ",\"fd\":%d,\"off\":%lu", a->fd, a->off);
	} else {
		jw_printf(&w, ",\"addr\":null,\"len\":null,\"prot\":null,\"prot_names\":null,\"flags\":null,\"flag_names\":null,\"fd\":null,\"off\":null");
	}

	path_cap = path ? min_t(size_t, jw_str_len(path), EDR_CAP_PATH) : 0;
	exe_cap = exe ? min_t(size_t, jw_str_len(exe), EDR_CAP_EXE) : 0;
	edr_share(&path_cap, &exe_cap, EDR_JSON_MAX - EDR_MMAP_TAIL - w.len);

	jw_printf(&w, ",\"path\":");
	if (path)
		jw_str(&w, path, path_cap);
	else
		jw_printf(&w, "null");
	jw_printf(&w, ",\"exe\":");
	if (exe)
		jw_str(&w, exe, exe_cap);
	else
		jw_printf(&w, "null");
	jw_putc(&w, '}');

	jw_emit(&w);
}

/* x86_64: mmap(addr, len, prot, flags, fd, off); the 4th argument is in r10. */
static int pre_mmap(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *u = UREGS(regs);
	struct edr_mmap_args a = {
		.addr = u->di, .len = u->si, .prot = u->dx, .flags = u->r10,
		.fd = u->r8, .off = u->r9, .read = true,
	};

	if (!strcmp(current->comm, comm))	/* mmap is hot too: same filter */
		edr_mmap("x64", "mmap", &a);
	return 0;
}

#ifdef CONFIG_IA32_EMULATION
/* ia32 mmap2: the same six arguments in bx, cx, dx, si, di, bp; off in pages. */
static int pre_mmap2_ia32(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *u = UREGS(regs);
	struct edr_mmap_args a = {
		.addr = (u32)u->bx, .len = (u32)u->cx, .prot = (u32)u->dx,
		.flags = (u32)u->si, .fd = (u32)u->di,
		.off = (unsigned long)(u32)u->bp << PAGE_SHIFT, .read = true,
	};

	if (!strcmp(current->comm, comm))
		edr_mmap("ia32", "mmap2", &a);
	return 0;
}

/* ia32 mmap (syscall 90): bx points at this; off in bytes. */
struct edr_mmap_arg32 {
	u32 addr, len, prot, flags, fd, off;
};

static int pre_mmap_ia32(struct kprobe *p, struct pt_regs *regs)
{
	const void __user *up = compat_ptr((u32)UREGS(regs)->bx);
	struct edr_mmap_args a = {};
	struct edr_mmap_arg32 v;

	if (strcmp(current->comm, comm))
		return 0;
	if (!copy_from_user_nofault(&v, up, sizeof(v)))
		a = (struct edr_mmap_args){
			.addr = v.addr, .len = v.len, .prot = v.prot,
			.flags = v.flags, .fd = v.fd, .off = v.off, .read = true,
		};
	edr_mmap("ia32", "mmap", &a);
	return 0;
}
#endif

static struct kprobe kp_read     = { .symbol_name = "__x64_sys_read",     .pre_handler = pre_read };
static struct kprobe kp_write    = { .symbol_name = "__x64_sys_write",    .pre_handler = pre_write };
static struct kprobe kp_execve   = { .symbol_name = "__x64_sys_execve",   .pre_handler = pre_execve };
static struct kprobe kp_execveat = { .symbol_name = "__x64_sys_execveat", .pre_handler = pre_execveat };
static struct kprobe kp_send4    = { .symbol_name = "inet_sendmsg",       .pre_handler = pre_send };
static struct kprobe kp_send6    = { .symbol_name = "inet6_sendmsg",      .pre_handler = pre_send };
static struct kprobe kp_mmap     = { .symbol_name = "__x64_sys_mmap",     .pre_handler = pre_mmap };
#ifdef CONFIG_IA32_EMULATION
static struct kprobe kp_mmap_ia32     = { .symbol_name = "__ia32_compat_sys_ia32_mmap", .pre_handler = pre_mmap_ia32 };
static struct kprobe kp_mmap2_ia32    = { .symbol_name = "__ia32_sys_mmap_pgoff",       .pre_handler = pre_mmap2_ia32 };
static struct kprobe kp_execve_ia32   = { .symbol_name = "__ia32_compat_sys_execve",    .pre_handler = pre_execve_ia32 };
static struct kprobe kp_execveat_ia32 = { .symbol_name = "__ia32_compat_sys_execveat",  .pre_handler = pre_execveat_ia32 };
#endif

static struct kprobe *kps[] = {
	&kp_read, &kp_write, &kp_execve, &kp_execveat, &kp_send4, &kp_send6,
	&kp_mmap,
#ifdef CONFIG_IA32_EMULATION
	&kp_mmap_ia32, &kp_mmap2_ia32, &kp_execve_ia32, &kp_execveat_ia32,
#endif
};

static int __init kp_init(void)
{
	int ret, pw_err;

	edr_scratch = alloc_percpu(struct edr_scratch);
	if (!edr_scratch)
		return -ENOMEM;

	/* The uuid key. Waits, as /dev/random does, until the pool is ready. */
	ret = get_random_bytes_wait(edr_uuid_key, sizeof(edr_uuid_key));
	if (ret) {
		free_percpu(edr_scratch);
		return ret;
	}

	/* Before the probes: every line has it. */
	edr_host_init(get_cpu_ptr(edr_scratch)->json);
	put_cpu_ptr(edr_scratch);

	/* Before the probes, so the first events already have names. */
	pw_err = edr_pw_load();
	if (pw_err)
		pr_warn("reading %s failed (%d): users show as Unknown until a reload works\n",
			EDR_PW_PATH, pw_err);

	/* Before the execve probes, which leave records for these to resolve. */
	ret = edr_tp_register();
	if (ret)
		goto err_free;

	ret = register_kprobes(kps, ARRAY_SIZE(kps));
	if (ret) {
		pr_err("register_kprobes failed: %d\n", ret);
		goto err_tp;
	}

	ret = register_kretprobes(krps, ARRAY_SIZE(krps));
	if (ret) {
		pr_err("register_kretprobes failed: %d\n", ret);
		unregister_kprobes(kps, ARRAY_SIZE(kps));
		goto err_tp;
	}

	schedule_delayed_work(&edr_pw_work, pw_err ? EDR_PW_RETRY : EDR_PW_REFRESH);
	return 0;

err_tp:
	/* An execve probe may have run before the failure. */
	edr_tp_unregister(ARRAY_SIZE(edr_tps));
	edr_exec_drain();
err_free:
	edr_pw_free(rcu_dereference_protected(edr_pw, true));
	memzero_explicit(edr_uuid_key, sizeof(edr_uuid_key));
	free_percpu(edr_scratch);
	return ret;
}

static void __exit kp_exit(void)
{
	/* All three wait for running handlers. */
	unregister_kretprobes(krps, ARRAY_SIZE(krps));
	unregister_kprobes(kps, ARRAY_SIZE(kps));
	edr_tp_unregister(ARRAY_SIZE(edr_tps));
	/* No probe can make or take a record now; stops their timers. */
	edr_exec_drain();
	/* Waits for a reload in progress and stops it from rearming. */
	cancel_delayed_work_sync(&edr_pw_work);
	edr_pw_free(rcu_dereference_protected(edr_pw, true));
	memzero_explicit(edr_uuid_key, sizeof(edr_uuid_key));
	free_percpu(edr_scratch);
}

module_init(kp_init);
module_exit(kp_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("kprobe read/write/mmap logger, execve/execveat with argv, process tree and start result, network sends and io_uring setup as JSON, each line with the host and each process with a uuid");
