# M15-A crew-1 — schema registry (C), schema files, fixtures, email tree link
Read docs/briefs/m15-common.md first.

Objective: implement D68 and the Q-M15 decisions for your part.

You own (create or edit only these):
- server/src/schema.c (new). It implements server/include/schema.h exactly. Fro wrote that header and it is the
  contract crew-2 is building against in parallel; ask Fro before changing it.
- server/src/config.c/h: new keys
  - schema_dir (default web/schemas);
  - proctree_events_max 2000, proctree_sib_max 50, proctree_act_max 200, proctree_window_s 600 (crew-2 reads these
    through config).
- server/src/main.c:
  - schema_registry_init at start (fail closed if the dir is unreadable);
  - --check runs schema_registry_check and prints its report;
  - shutdown.
  - Do NOT create indexes; that is crew-2's job.
- web/schemas/: index.json, linux-kp.json (enabled), windows.json, android.json, ios.json (enabled:false templates
  that show where detect and process paths go), README.md (the format, with a worked example of changing a field name).
- tests/schema_test.c (new), tests/config_test.c.
- tests/fixtures/linux_kp/*.jsonl and tests/replay_kp.sh: replays the fixtures over WebSocket to a webhook URL given
  as an argument. Don't run it against the live SIEM (it is down); bash -n and a dry-run mode are enough now.
- server/src/notify.c + tests/notify_test.c: per alert line, add "Process tree: <base_url>/#tree/<event_id>" only
  when the alert's category is endpoint.
  - Unit-test the digest body. ZERO real emails.

Specifics:
- linux-kp.json must match kp.c field names exactly. Read kp.c, especially the struct edr_out comment around
  line 750 and the jw_printf calls.
  - "host": "host", a top-level path. The user will add a hostname field named host to every kp line; today's lines
    don't have it. Detection must NOT require host.
  - detect: event in [execve, mmap, send, read, write, io_uring_setup] and the kp shape (seq for execve; ts_ns for
    the others). Every part of a multi-line execve must detect, including middle argv-only parts and the final
    started line.
  - process.model "chain"; exec_match event==execve; parts group seq / index part; complete = started exists.
  - activity kinds: mmap, network (event send), file (read/write), io_uring.
  - index_paths: ["tree.uuid","uuid","seq","host"].
  - icons: basename_in / prefix_in only.
- The cond evaluator is shared semantics with crew-3's JS (web/schemas.js), so README.md is the single spec. Write
  it precisely, including the numeric comparison rules, missing-path behaviour and the array-index segment.
  - Caps: cond nesting ≤ 16, in-list ≤ 256, path ≤ 256 bytes and ≤ 16 segments, schema file ≤ 256 KiB, ≤ 32 schemas.
  - Reject unknown keys, bad types, duplicate ids, and format_version ≠ 1.
- The registry is an immutable snapshot with refcounts:
  - a reload swaps the snapshot atomically;
  - an old snapshot is freed when its last reader releases it;
  - maybe_reload is rate-limited to 1/s.
  - Test concurrency with threads: readers acquire/release while reloads run, then run under ASan if the Makefile
    supports it (or a separate -fsanitize build of the test).
- Fixtures: realistic kp.c lines, at most 1000 bytes each. Cover:
  - a 3-level ancestry (systemd → sshd → bash → children), and 2 hosts sharing one webhook (host field) plus
    legacy lines with no host;
  - multi-part argv, including an element split across lines;
  - execveat with dirfd_path, a started:false reason timeout, a started_late line, an exec_argv mismatch (#! script),
    and a syscall:null usermode helper;
  - mmap/send/read/write/io_uring_setup activity carrying the matching uuids;
  - a 256-hex uuid per process (deterministic fake values are fine);
  - the seq-reset-after-reload case: the same seq on one host, ≥ 15 min apart.
  - crew-2 (tests) and crew-3 (mock) will both consume these, so document each file in a fixtures README.

Verify:
- schema_test covers every cond operator, every validation rejection, detect on every fixture line (all detect as
  linux-kp, and non-kp JSON detects as unknown), reload-on-mtime, and concurrent acquire/reload;
- siemd --check -c deploy/siemd.conf reports the schemas OK (this does not start the server);
- the standard done checks.
