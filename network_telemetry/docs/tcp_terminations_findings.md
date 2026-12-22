# TCP tracking vs. the Leviathan tcp_terminations dataset

*2026-12-16. Written by Claude. The fixes are now in `src/tcp_track.c`. The status section below covers what changed. Everything after it is the original analysis, kept for the record.*

## Status: fixed. All 49 scenarios now come out as their label says.

These were your decisions or mine:

| Question | Decision | Whose |
|---|---|---|
| 16 (a RST after a completed close) | Folded into `fin_then_reset`, with no outcome of its own. | yours |
| RST checking | Both the TTL check and the behaviour check. | yours |
| 32 (backscatter) | Counted under the host that **sent** the SYN/ACK, which is the flood target, never under the host whose address was spoofed. | mine |
| 28 (a retried connect()) | One `rejected` per connect(), not one per SYN. | mine |
| 25 and 39 (long idle) | Tombstones, 2 MiB at the default table size. | mine |
| 24 (both sides reset) | `reset_by_both`. | mine |

### Before and after (the 12 that changed; the other 37 are identical)

| # | Before | After |
|---|---|---|
| 15 | `closed_fin` | `fin_then_reset` |
| 16 | `closed_fin` | `fin_then_reset` |
| 24 | `reset_by_orig` | `reset_by_both` |
| 25 | `idle_timeout`, then a separate midstream fragment | `idle_timeout`, then a `reset_by_resp` record with `resumed:1` and the same `time_started` |
| 28 | `rejected: 3` | `rejected: 1` |
| 32 | `half_open_reset` against the spoofed host | `unsolicited_synack` under the SYN/ACK's sender |
| 33 | `no_reply: 2` | `no_reply: 1` |
| 39 | `idle_timeout`, 9 × `stealth_probe` against the client, final RST lost | `idle_timeout`, then a resumed record ending `reset_by_orig`. No stealth probes. |
| 43 | `reset_by_resp` | `reset_injected`, with `rst_spoofed:1` and `rst_ttl_mismatch:1` |
| 44 | `reset_by_resp` | `closed_fin`, with `rst_spoofed:1` and `rst_ttl_mismatch:1` |
| 45 | `reset_by_resp` | `closed_fin`, with `rst_spoofed:1` and `rst_ttl_mismatch:1` |
| 49 | `idle_timeout`, 300 s late | `reset_by_orig`, with `invalid_flags:1` |

No other scenario gained a flag. The combined pcap gives exactly the same records and summaries as the 49 run separately.

### What changed in tcp_track.c

**Memory:**
- `tcp_conn` is still 80 bytes; a `_Static_assert` enforces it. The new `ttl[2]` and `bits` fields went into the 3 bytes of padding after `history`.
- The tombstones add 2 MiB: `TT_TOMBSTONES` defaults to `TT_MAX_CONNS / 4` slots of 8 bytes, and `-DTT_TOMBSTONES=` sets a different size.
- The new backscatter counter adds 16 KiB across the 4097 sources.

**Timeouts:**
- SYN_SEEN, SYNACK_SEEN and PROBE go from 30 s to 35 s, to outlast Linux's 32 s final SYN retry.
- A new state, RESET_SUSPECT, holds a RST whose TTL is off for 60 s.

**New outcomes:**
- `unsolicited_synack`: a failure, so it appears in summaries.
- `reset_by_both` and `reset_injected`: these appear on connection records.

**New fields on every connection record**, each 0 or 1: `resumed`, `rst_spoofed`, `rst_ttl_mismatch`, `invalid_flags`. The record buffer grew from 512 to 640 bytes; the longest possible record is under 500.

**How a RST is now judged.** Every RST on an established or closing connection is held while the connection lingers. Then:
- If its supposed sender sends anything other than another RST, the RST was forged. The connection goes back to ESTABLISHED or CLOSING with `rst_spoofed`. If the other side's first packet after that is a RST, it believed the forgery, and the outcome becomes `reset_injected`.
- If the other side sends its own RST while the first is held, the outcome is `reset_by_both`.
- A RST whose TTL differs from its sender's last non-RST packet by more than `TT_TTL_SLACK` (2) is flagged and held 60 s instead of 10 s.

**Smaller changes:**
- FIN+RST and SYN+RST on a live connection are treated as a RST, with `invalid_flags`.
- A RST that arrives during the 10 s after a FIN close turns `closed_fin` into `fin_then_reset`.
- A SYN on a just-rejected tuple re-arms the same entry instead of opening a new one.
- `connect_then_reset` now requires the handshake to have been seen.

### Testing done

- `make test-tcp` gained 21 checks, one per new behaviour. All pass. Run against the original `tcp_track.c`, every new check fails, so each one really tests the change.
- `python3 -I src/test_tcp_terminations.py` gives the results above.
- A randomized stress run sent 6 M packets through a 64-entry table under ASan and UBSan. There were no errors, every per-state list stayed consistent, the live count matched, and the table drained to empty.
- `make test-loss --only rate_20k,rate_50k` loses heavily both **with and without** this change. At 20k packets per second: about 78% of frames are dropped in the kernel, 0 connections are exact, and about 15.7k of 17k are missing. Almost all the drops are the capture thread blocking while it sends the per-packet flows (`network_telemtry_injestor.c:480-482`). This is not caused by the tracker, but it is the biggest reason endings get missed live: the FIN or RST never reaches it.

### Things to know when you review

1. **Resumed records start their counts fresh.** Their packets and bytes are only the traffic since the connection came back. Join a resumed record to the earlier one on 4-tuple + `time_started`.
2. **Keep-alives on a resumed connection produce `active` records.** Scenario 39 gets 8 of them, one per probe, because its probes are 75 s apart, over the 60 s interim interval. This is the existing interim behaviour for any connection whose packets are more than 60 s apart.
3. **Tombstones are 4-way and drop the oldest first.** Survival depends on how many connections idle out per second, so size them for your network. A resumed entry doesn't remember TTLs, so the first RST after it resumes can't be TTL-checked.
4. **False TTL positives.** A host whose real RSTs carry a different TTL from its data gets `rst_ttl_mismatch:1`. Examples are an application that sets `IP_TTL`, or a load balancer or firewall that resets on a server's behalf. The record then arrives 60 s later instead of 10 s, but the outcome only changes if behaviour proves a forgery.
5. **`reset_injected` needs proof:** the sender kept talking and the target then sent a RST. A forgery that kills both ends quietly ends as an ordinary reset, plus `rst_ttl_mismatch:1` if the TTL was off.
6. **One gap needs sequence numbers (Tier 2):** a spoofer who copies the TTL, against a connection that stays quiet for more than 10 s after the forged RST, is not caught.
7. **Asymmetric taps.** On a tap that only sees server→client traffic, outbound connections now count as `unsolicited_synack` against the server. Before, they counted as `half_open_abandoned` against the client. Both are wrong on such a tap.
8. **A merged connect() retry keeps the RST letter.** If the retry then succeeds, the record's history still contains the rejection's `r`.

## How it was tested

`src/test_tcp_terminations.c` replays a pcap through the same path the injestor uses:

1. The `handle_packets()` checks: IPv4 only, a sane `ihl`, TCP and ICMP only.
2. `set_current_packet()`, which stops at the IP total length.
3. `post_packet()`'s malloc'd copy.
4. `tcp_track_worker_packet()`.
5. A tick after every packet, plus one per quiet second.

The clock is the pcap's own timestamp rather than `time(NULL)`. That lets 2-hour scenarios run in milliseconds and keeps every timeout honest.

```
cd ~/behemoth/network_telemetry && python3 -I src/test_tcp_terminations.py
```

All 49 per-scenario pcaps were replayed one at a time, and then `tcp_terminations_all.pcap` was replayed as a whole. In the combined pcap the scenarios overlap in time. It produced exactly the same 44 records and summary counts, so the failures are not caused by interference between connections. `make test-tcp` still passes.

## Results: 37 of 49 correct, 6 missed, 6 partly right

### Missed: the real ending is not reported, or the wrong host is blamed

| # | Scenario | What the tracker reported | Why (tcp_track.c line) |
|---|---|---|---|
| 39 | rst_after_keepalive_timeout | `idle_timeout` at 300 s, then **9 × `stealth_probe` against the client**. The final RST/ACK never shows up. | The connection was idle 7200 s, longer than ESTABLISHED's 300 s (58). Each keep-alive is a bare ACK on a forgotten tuple, so it opens a PROBE (344). PROBE lasts 30 s, but the probes are 75 s apart, so each one expires as a stealth probe. The last RST arrives for an unknown tuple and is dropped (341). **An innocent client ends up looking like an ACK scanner.** |
| 44 | rst_spoofed_in_window_challenge_ack | `reset_by_resp` | Every RST is believed (384), including a spoofed one: TTL 151 vs the server's real 114, seq 14 KB off. Everything after it lands in CLOSED, where it changes nothing (386, 391): the challenge ACK, more data, and FINs from both sides. The connection really closed with FIN. |
| 45 | rst_spoofed_out_of_window_ignored | `reset_by_resp` | Same cause. Here the RST had TTL 26 vs 56 and was 114 MB out of window. Had the connection run more than 10 s past the spoof, the rest would also have become a second, midstream record. |
| 43 | rst_injected_middlebox | `reset_by_resp` (the server is blamed) | The injected RST/ACKs have TTL 250, while the server's is 54 and the client's is 64. The first fake RST is believed. Afterwards the real server sends data (after "its" RST) and the client answers with a bare RST. Nothing records that the RSTs were injected. |
| 49 | anomalous_rst_fin_combined | `idle_timeout`, 300 s later | `[FR.]` is marked `invalid`, and the function returns before RST handling (359). The connection the receiver tore down stays ESTABLISHED. `invalid_flags` only exists for a connection's first packet (340), so the anomaly appears nowhere except the `F` and `R` in history. |
| 32 | rst_to_unsolicited_synack | `half_open_reset` against 192.168.1.168 | A SYN/ACK with no SYN before it makes its receiver the originator (343). That host's RST then counts as a half-open reset (382), which is the nmap `-sS` signature. **A backscatter victim ends up looking like a SYN scanner.** `midstream=1` is set, but summaries don't carry it. |

### Partly right: the ending is seen, but split, miscounted or mislabelled

| # | Scenario | Reported | Why |
|---|---|---|---|
| 25 | rst_half_open_peer_reboot | `idle_timeout`, plus a second record `reset_by_resp h=Dr midstream=1` | The connection was idle 808 s, longer than 300 s. The RST is caught, but on a midstream fragment, and the first record wrongly says idle. |
| 15 | fin_wait2_timeout_rst | `closed_fin` (expected `fin_then_reset`) | The server's FIN came 65 s after the client's, so both FINs were seen and the state went to CLOSED (392). The client's RST, sent because its FIN_WAIT_2 timer had already fired, is ignored in CLOSED (386). |
| 16 | rst_in_time_wait | `closed_fin`. The TIME-WAIT RST is only an `r` in history. | Ignored in CLOSED (386). It arrived 5.8 s after the close. After 10 s it would have vanished entirely (341), and Linux TIME_WAIT lasts 60 s. |
| 33 | syn_timeout_no_response | `no_reply: 2` for one connect() | The SYNs went out at 0, 1, 3, 7, 15, 31 and 63 s. The 32 s gap between the last two is longer than SYN_SEEN's 30 s (58), so the attempt is counted twice. |
| 28 | rst_ack_to_syn_with_retries | `rejected: 3` for one connect() | Windows retries the SYN twice after a RST on the same tuple, and each retry counts as port reuse (334). This is a judgment call: per SYN this is right, per connect() it is triple. |
| 24 | rst_simultaneous | `reset_by_orig` | The first RST wins. History shows both (`Rr`). Cosmetic. |

### Correct, with notes

These are right, but worth knowing about:

- **40 (retransmission give-up):** `reset_by_orig`. Without sequence numbers it cannot be told apart from a user abort.
- **41 (silent give-up):** `idle_timeout`. The retransmissions produce 7 `active` interim records for a dead connection.
- **29 vs 30 (RST right after the handshake):** the client-side one becomes a `connect_then_reset` summary, and the server-side one becomes a full `reset_by_resp` record. Both are reasonable.
- **46/48 vs 47 (FIN probes):** a FIN probe to a closed port and one to an open port are both `stealth_probe`. This is by design.

## Root causes

| | Cause | Where | Scenarios |
|---|---|---|---|
| A | Every RST is believed | 378–389 | 43, 44, 45 |
| B | Nothing that arrives in CLOSED can change the outcome | 386 | 15, 16 |
| C | Crafted flags on an existing connection are ignored | 359 | 49 |
| D | The timeouts are shorter than the TCP timers they race. SYN_SEEN 30 s vs Linux's 32 s last SYN gap. PROBE 30 s vs the 75 s keep-alive interval. ESTABLISHED 300 s vs the 2 h keep-alive idle. CLOSED 10 s vs the 60 s TIME_WAIT. | 58 | 33, 25, 39, (16) |
| E | Packets for a tuple the tracker has forgotten are dropped (a RST) or become probes (an ACK) | 341, 344 | 39, 25 |
| F | An entry that starts from a SYN/ACK blames the host that received it | 343, 382 | 32 |

## Fix plan, cheapest first (Tier 0 and 1.1 now implemented)

### Tier 0: no new memory

`tcp_conn` has **3 bytes of padding** at offsets 29–31: history ends at 29 and `pkts` starts at 32. That was measured with `offsetof`. Everything in this tier fits there, so the struct stays 80 bytes and the table stays 80 MiB.

**0.1: let CLOSED amend its outcome (B → 15, 16).**
- A CLOSED record isn't sent until its 10 s linger ends: `tcp_track_tick` → `tt_finish(head, outcome)`. So a RST that arrives in CLOSED on a `closed_fin` can still change the outcome to `fin_then_reset`.
- To report 16 separately, add 1 bit, "final ACK seen", and a new outcome such as `reset_after_close`. A RST after the final ACK is RFC 1337 TIME-WAIT assassination, which is worth flagging.
- Cost: one `if`, 1 bit.

**0.2: a RST is a RST even with crafted flags (C → 49).**
- On an existing connection, process RST+FIN and SYN+RST as a RST. Linux checks RST before FIN and SYN, which is why the receiver honoured it.
- Add 1 bit that becomes `"invalid_flags":1` in the record.
- SYN+FIN still doesn't move the connection, but it sets the bit.
- Cost: 1 bit.

**0.3: check a RST before believing it, without sequence numbers (A → 43, 44, 45).** Two checks:
- **TTL.** Save each side's TTL from its first packet (2 of the 3 bytes). In this dataset the spoofed RSTs are 250 vs 54/64, 151 vs 114 and 26 vs 56. A RST off by more than a small margin goes to a new state, `TT_RESET_SUSPECT`, with its own list and timeout (say 60 s), instead of CLOSED.
- **Behaviour.** After a RST from side X, a non-RST packet carrying data or a FIN *from X* proves X's stack didn't send that RST. Two facts make this safe: X's own packets reach the tap in order, and a host that really reset answers everything with RSTs (scenarios 21 and 23 show this). When it happens, go back to ESTABLISHED or CLOSING (which one follows from `flags_seen`) and set 1 bit, `rst_spoofed`. If the *other* side starts answering with RSTs, it believed the fake one, and the outcome is a new `reset_injected`.
- Result: 43 → `reset_injected`. 44 and 45 → `closed_fin` with `"rst_spoofed":1`.
- Cost: 2 bytes, 2 bits, one state and one outcome.
- The behaviour check alone also gets all three right, but only while the entry lingers (10 s).
- Caveat: a firewall that really kills a session also has its own TTL. That session lands in RESET_SUSPECT, and then either the far side's RSTs or silence decide it.

**0.4: backscatter isn't a SYN scan (F → 32).**
- An entry that started from a SYN/ACK (`midstream=1`, SYNACK_SEEN) and ends with its receiver's RST gets a new failure outcome, `unsolicited_synack`, not `half_open_reset`.
- Cost: one `uint32` in `tt_source`, which is 16 KiB across all 4097 sources, plus one summary field.

**0.5: timeouts that outlast the real retries (D → 33; 28).**
- Raise SYN_SEEN from 30 to 35 s. Linux's `tcp_syn_retries=6` waits 32 s before its last retry.
- Raise SYNACK_SEEN and PROBE to 35 s as well, so that `tt_new`'s half-open eviction ("the three share one timeout") stays true.
- No memory cost: half-open entries are already capped at `TT_HALF_OPEN_CAP`; they just live 5 s longer.
- For 28: a SYN on a CLOSED entry whose outcome is `rejected` re-arms that entry as SYN_SEEN instead of opening a new one, so one connect() counts once.

**0.6 (optional): `reset_by_both` (24).** When both sides sent a RST, report `reset_by_both` at finish. Zero cost.

### Tier 1: a small fixed-size table (25, 39)

**1.1: tombstones for connections that idle out (D/E → 25, 39).**
- When an ESTABLISHED or CLOSING entry times out, write `{32-bit tuple fingerprint, first_seen}` (8 bytes) into a direct-mapped array. Collisions just overwrite, so the table never grows.
- A non-SYN packet for an untracked tuple checks the array: one hash and one load. SYNs skip the check.
- On a hit, open the entry straight into ESTABLISHED, not PROBE, with `"resumed":1` and `time_started` set to the original `first_seen`. RSTs get the same treatment; today they are dropped at line 341.
- Result: 39 → `idle_timeout` at 300 s, then a resumed record that ends `reset_by_orig`, and no stealth-probe counts at all. 25 → `idle_timeout`, then a resumed record that ends `reset_by_resp`. The server can join each pair on 4-tuple + `time_started`.
- Size: 2^18 slots is 2 MiB (2.5% of the main table), and 2^20 slots is 8 MiB.
- Retention: a tombstone survives T seconds with probability e^(−R·T/slots), where R is how many connections per second idle out. At 2^20 slots and T = 2 h (a keep-alive), that is 90% when R is about 15 per second, and only 37% when R is about 145 per second. Size the array for your network's idle-out rate.

**1.2: the alternative, longer timeouts (not recommended).**
- Set ESTABLISHED to about 7900 s (Linux's 7200 s keep-alive idle plus 9 × 75 s probes) and PROBE to at least 76 s.
- That means no new code and no new memory, but there are two costs. Every connection that dies silently holds an entry 26× longer, which on a busy network fills the 1 M-entry table and comes out as `evicted`. And `idle_timeout` records arrive up to 2 h late.

### Tier 2: not needed for this dataset

**2.1: sequence tracking.**
- Store the next expected sequence number in each direction: +8 bytes per connection, so 88 bytes and 8 MiB more at 1 M entries (+10%).
- It gives exact RFC 5961 RST checks, which catch a spoofer who copies the TTL. It also recognises keep-alives (seq = next − 1) and retransmissions, which is the cause behind 40 and 41.
- This is the only option that really adds per-connection memory, and it adds about 10%.

## Outside this dataset: endings lost before the tracker sees them

- `network_telemtry_injestor.c:387` only accepts `ETH_P_IP`. 802.1Q-tagged mirror traffic (0x8100) never reaches the tracker, and many SPAN ports keep their VLAN tags.
- IPv6 is not tracked at all.
- A FIN or RST can be dropped by a full worker queue (`WORKER_QUEUE_SIZE` 4096) or while the flows send blocks capture (`network_telemtry_injestor.c:480–482`). The connection then reports `idle_timeout`. `sensor_stats` already counts these drops.

## Decisions (all answered: see the status section at the top)

1. **16:** give it its own outcome (`reset_after_close`), or fold it into `fin_then_reset`?
2. **0.3:** TTL plus behaviour, or behaviour only? How long should RESET_SUSPECT last, and what is it reported as when the connection then goes silent?
3. **32:** count backscatter under the host that received the SYN/ACK (whose address was spoofed), or under the host that sent it (the flood target)?
4. **28:** one `rejected` per connect(), or one per SYN?
5. **25/39:** tombstones (at what size), longer timeouts, or accept the split records and join them on the server?
6. **24:** add `reset_by_both`, or leave it as it is?

All of Tier 0 and 1.1 are implemented. Tier 2 (sequence tracking) is not.
