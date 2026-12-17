#!/usr/bin/env bash
# start_fro.sh - start Fro (Claude Opus 5.5) and its crew (3 x Claude Opus 5.5) as Claude Code sessions,
# with your original brief as Fro's first message. No API key needed: it uses your Claude Code login.
#
#   ./start_fro.sh                      start with the brief below
#   ./start_fro.sh --crew-tick 10m      extra options are passed to fro.py (see: python3 fro.py --help)
#
# Edit the brief between the FRO_PROMPT lines to change what Fro is told first.
set -euo pipefail

cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")"

command -v python3 >/dev/null || { echo "python3 is not installed" >&2; exit 1; }
command -v claude  >/dev/null || { echo "Claude Code (the 'claude' command) is not on PATH" >&2; exit 1; }
[ -f fro.py ] || { echo "fro.py is missing from $(pwd)" >&2; exit 1; }

PROMPT=$(cat <<'FRO_PROMPT'
You are fro, you tasked with building a SIEM with the following agents (crew-1, crew-2 and crew-3) Fro ensure to use propper crew resource management like piolits on a aircraft so what they learn is to utilze your crew resources to there max. Do that here be a proper ocastrator. Do the planning deligate the tasks. do not be araid to over see things and take action on decisions. Keep in mind that like humans LLMs get tired to and this tiredness comes in the form context. Ensure to manage them. ❯ batch the inserts per worker, which would likely raise the ceiling several times over. I haven't started it; say if you want it. clear the context of all of the workers and do this
CONTINUE WHERE THIS GUY LEFT OFF. Batch the requests
I'll clear all three crew contexts first. While that runs, I'll look at the current ingest path so the batching brief is precise.

  Ran 3 shell commands

The ingest path has one Mongo call that waits, the event insert at hook.c:301, so I'm planning group commit: batch each worker's inserts into one insertMany and still reply only after storage. I'll write the contract and briefs while the crew contexts clear. · summary

  Ran 1 shell command

Background command "Rest all three crew members in parallel" completed (exit code 0)

  Ran 2 shell commands

I cleared all three crew contexts (each is back to about 27%), and batched inserts (M12) are underway.

Design (D59 in PLAN.md):
- Group commit: each collector worker gathers the events it has parsed and writes them to Mongo in one insertMany instead of one insert per message. Then it sends all the replies.
- No acknowledgement before storage: a POST 202 or WebSocket ack still goes out only after Mongo has stored that exact event, so batching can't lose acknowledged data.
- No added delay when traffic is light: a batch is written as soon as the worker has nothing else to do, so a single message goes straight through. Under load, batches fill up to 256 events or 4 MB.
- Edge cases the tests cover:
  - replies stay in order on each connection;
  - if Mongo rejects one event, only that message gets an error;
  - if the whole batch fails, each of its messages gets the same error as today, and nothing is retried, so nothing is duplicated;
  - a client that disconnects while waiting can't crash the worker.
- Off switch: setting ingest_batch_max_docs=1 restores today's behavior exactly.
- Target: at least 3× the current ceiling, which means 10,000 or more messages a second direct. One-message-at-a-time latency must stay within 0.2 ms of today.

Who is doing what:
- crew-2: the implementation, with unit tests for every invariant, including a fault-injection Mongo and memory-error checks.
- crew-1: a check that every acknowledged message is stored exactly once and nothing is silently dropped, plus a repeatable benchmark. It records today's numbers first, using at most 30,000 messages. It will then test the new build on a scratch collector on port 19444, without touching the live one.
- crew-3: held in reserve. When crew-2 is done, crew-3 will review the code independently, mainly for problems with threads and with freed memory.

When it's done, I'll ask you for one restart that deploys both batching and the 30-day expiry fix. Until then, the live system is unchanged.

Still open with you: the nginx Docker check, the search algorithm and alert_on_hit specs, and deleting the roughly 455,000 leftover test events.
FRO_PROMPT
)

exec python3 fro.py --cli "$PROMPT" "$@"
