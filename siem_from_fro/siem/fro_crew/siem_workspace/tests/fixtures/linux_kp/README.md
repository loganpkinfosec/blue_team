# linux_kp fixtures (M15)

Lines in the output format of the user's kp EDR module (`/home/user/behemoth/linux_edr/src/kp.c`, read only),
with fake but well-formed values. They feed `tests/schema_test.c` (every line must detect as `linux-kp`) and,
in M15-B, `tests/replay_kp.sh URL` (one WebSocket text frame per line, in file order).

Regenerate with `bash tests/fixtures/linux_kp/gen.sh`. The output is deterministic and every line is ≤ 1000 bytes
(kp.c's EDR_JSON_MAX); gen.sh refuses to write a longer one. A uuid is 256 hex chars made from a label
(`sha256(label)` ×4), so a process has the same uuid in every file and every activity line.

| file | what it covers |
|---|---|
| 01_host_a_tree.jsonl | host `web-01`: systemd(1) → sshd(812) → bash(2201) → `ls` (seq 101) and `curl` (seq 102). The tree is one node per line (a 256-hex uuid makes a node ~400 bytes). curl's 4th argv element is cut over parts 0, 1 and 2; part 1 is argv only (`argv_i` 3, no `argv_count`) |
| 02_host_b.jsonl | host `db-01` on the same webhook: its own systemd → sshd → bash → `psql`, reusing seq 101; one `send` |
| 03_legacy_nohost.jsonl | no `host` field at all: systemd → cron → `sh -c run-parts` (seq 7); an `ia32` exec whose result is `started:null`, `reason:no_memory` (seq 8) |
| 04_special.jsonl | host `web-01`: `execveat` with `dirfd_path` and `AT_EMPTY_PATH`, `started:false` `reason:timeout` then a `started_late` line (seq 103); a `#!` script whose kernel argv (`exec_argv`) differs, `argv_match:false` (seq 104); a usermode helper (`syscall:null`, `abi:null`, `exec_argv` only, parent kthreadd, `latency_ns:null`) (seq 105) |
| 05_activity.jsonl | `read`, `send` (tcp and udp), `write` (with and without `data_hex`), `mmap` (full and all-null), `io_uring_setup`, all with the uuids of curl and the `#!` python process above |
| 06_seq_reset.jsonl | host `web-01` again, seq 101 again, 20 minutes after 01 (module reloaded): `id` under the same bash |

Times: `ts_ns` is wall clock in ns from 1765900800000000000 (2025-12-16 16:00:00 UTC) plus an offset.
