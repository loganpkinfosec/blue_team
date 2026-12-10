// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/uaccess.h>


#define SIZE_OF_KERNEL_SPACE_BUFFER 128

static char *comm = "cat";
module_param(comm, charp, 0444);
MODULE_PARM_DESC(comm, "only log read/write from this process name");

/* x86_64: __x64_sys_*(const struct pt_regs *regs) -> real args live in *regs->di */
#define UREGS(r) ((struct pt_regs *)(r)->di)



bool my_strscpy_kernel(void* pdst_str, void* psrc_str, size_t size_of_buffer){
	unsigned char* dst_str = pdst_str;
	unsigned char* src_str = psrc_str;
	size_t i;
	
	if (size_of_buffer == 0x00){
		return false; 
	}

	for (i = 0x00; i < size_of_buffer - 1 && src_str[i] != 0x00; i++){
		dst_str[i] = src_str[i];
	}
	
	src_str[i] = 0x00;
	dst_str[i] = 0x00;

	return true;
}

static int pre_rw(struct kprobe *p, struct pt_regs *regs)
{
	struct pt_regs *u = UREGS(regs);

	if (strcmp(current->comm, comm))   /* read/write are hot: filter */
		return 0;

	pr_info("%s pid=%d fd=%d count=%lu\n",
		p->symbol_name + 10,       /* skip "__x64_sys_" */
		current->pid, (int)u->di, u->dx);
	return 0;
}

static int pre_execve(struct kprobe *p, struct pt_regs *regs)
{
	size_t how_many_bytes_are_left_utill_we_hit_the_end_of_the_page, len;

	const char __user *ufn = (const char __user *)UREGS(regs)->di; // regs == paramters (registers) regs->di first paramter  
	
	char kernel_space_path_buffer[SIZE_OF_KERNEL_SPACE_BUFFER] = {0x00};
	bool return_value_of_no_fault;
	len = min_t(size_t, SIZE_OF_KERNEL_SPACE_BUFFER - 1, PAGE_SIZE - offset_in_page(ufn));


	return_value_of_no_fault = copy_from_user_nofault(kernel_space_path_buffer, ufn, len); // Copy user space buffer to kernel space buffer ; len is distance from page OR kernel_space_path_buffer_size
	if (return_value_of_no_fault){
		my_strscpy_kernel(kernel_space_path_buffer, "?", SIZE_OF_KERNEL_SPACE_BUFFER);
	}
	
	// Resolve ppid, ppid_fullpath, pid, pid_name, full_path to  (Creating a branch) to append to a tree
	// current->comm == orginal process that is about to be forked by the fullpath 

	pr_info("execve pid=%d comm=%s path=%s\n", current->pid, current->comm, kernel_space_path_buffer); // Put in dmesg? 
	return 0;
}

static struct kprobe kp_read   = { .symbol_name = "__x64_sys_read",   .pre_handler = pre_rw };
static struct kprobe kp_write  = { .symbol_name = "__x64_sys_write",  .pre_handler = pre_rw };
static struct kprobe kp_execve = { .symbol_name = "__x64_sys_execve", .pre_handler = pre_execve };

static struct kprobe *kps[] = { &kp_read, &kp_write, &kp_execve };

static int __init kp_init(void)
{
	int ret = register_kprobes(kps, ARRAY_SIZE(kps));

	if (ret)
		pr_err("register_kprobes failed: %d\n", ret);
	return ret;
}

static void __exit kp_exit(void)
{
	unregister_kprobes(kps, ARRAY_SIZE(kps));
}

module_init(kp_init);
module_exit(kp_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("kprobe read/write/execve logger");
