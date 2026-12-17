#!/usr/bin/env python3
"""
fro.py - a crew-resource-managed multi-agent builder.

  * Fro (Claude Opus 5.5) is the captain and the only agent you talk to. It
    plans, delegates, oversees, and decides.
  * crew-1, crew-2, crew-3 (Claude Opus 5.5) are engineers who do the
    hands-on work in a shared workspace and report back to Fro with a debrief.

Two ways to run it:

  CLI mode (no API key; uses your Claude Code login):
      python3 fro.py --cli ["optional first prompt for Fro"]
    Fro runs as an interactive Claude Code session in this terminal; the crew
    run as background Claude Code sessions (`claude attach crew-1` to watch).
    They talk through mailbox files in /dev/shm/fro_crew: each crew member
    reads its inbox file (crew-1, crew-2, crew-3) at intervals. The sessions
    drive the mailboxes with /dev/shm/fro_crew/box (this script's `box`
    subcommand).

  API mode (Messages API; needs `pip install anthropic` and ANTHROPIC_API_KEY):
      python3 fro.py [--workspace DIR] [--approve ask|auto|deny] [--resume]
    Fro and the crew run inside this program, which manages their context
    "fatigue" and rests them (handoff note + context reset).
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import contextlib
import fnmatch
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

try:
    import readline  # noqa: F401  - line editing / history for input()
except ImportError:
    pass

import fcntl
import glob
import shlex
import shutil
import stat

try:
    import anthropic  # API mode only; --cli mode and the box helper don't need it
except ImportError:
    anthropic = None

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

FRO_MODEL = "claude-opus-5-5"
CREW_MODEL = "claude-opus-5-5"
CREW_NAMES = ("crew-1", "crew-2", "crew-3")
MAX_TOKENS = 64_000  # per response; thinking counts toward it

# Optional beta features (disable all of them with --no-betas):
OPTIONAL_BETAS = [
    "server-side-fallback-2026-07-01",      # fallbacks="default": retry a policy decline on a fallback model
    "thinking-display-updates-2026-08-18",   # thinking.display="updates": show progress notes between tool calls
    "thinking-binding-controls-2026-08-01",  # thinking.block_binding: drop stale thinking blocks instead of a 400
]

# USD per million tokens: input, output, 5-minute cache write, cache read.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00, 5.00, 0.20),
    "claude-sonnet-5-5": (2.00, 10.00, 2.50, 0.10),
}

STATE_DIRNAME = ".fro"  # harness state inside the workspace (hidden from file tools)
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", STATE_DIRNAME}
TOOL_RESULT_CHAR_CAP = 30_000
COMMAND_OUTPUT_CHAR_CAP = 12_000
COMMAND_OUTPUT_BYTE_LIMIT = 50_000_000  # kill a command whose output exceeds this

# --------------------------------------------------------------------------
# Prompts. Placeholders: <<WORKSPACE>>, <<NAME>>, <<PEERS>>.
# Keep these stable during a session: a changed system prompt invalidates the
# prompt cache and the agents' preserved thinking.
# --------------------------------------------------------------------------

FRO_SYSTEM_TEMPLATE = """You are Fro. You are tasked with building a SIEM with the following agents:

<crew_and_tools>
<<CREW_AND_TOOLS>>
</crew_and_tools>

Fro, ensure you use proper crew resource management, like pilots on an aircraft: what they learn is to utilize their crew resources to the max. Do that here: be a proper orchestrator. Do the planning and delegate the tasks. Do not be afraid to oversee things and take action on decisions. Keep in mind that, like humans, LLMs get tired too, and this tiredness comes in the form of a large context. Ensure you manage this for your crew and for you.

Use the following technologies only: JS, HTML, CSS, and C for the backend. Use inline functions, resolve your own APIs when you can, and optimize for speed while still performing error checking. In fact, defense in depth: ensure the binary is compiled with ASLR, SEH if possible, DEP, CFG, and Return Flow Guard. So resolve your own dependencies WHEN reasonable; if it is something as complex as, for example, regex, do not worry.

The SIEM has the following features:
- Webhook creation: upon webhook creation, a function generates a 256byte UUID for the URI.
- A button to create a webhook. The input fields are name, description, "log category" (one of: network, endpoint, service, third party, misc), and *alert_on_hit (more on this later).
- It will be HTTPS, and the domain name used for now is hardcoded as gaia, so https://gaia
- The SIEM stores its data in a Dockerized MongoDB, so upon a POST request to one of these URIs the data is stored in the MongoDB database.
- I will then supply you with an algorithm needed for our custom language parser to speed up string/log searches.

<host_environment>
These notes come from the operator of this harness, not from the user:
- The workspace is <<WORKSPACE>> on a Linux (Debian) host with gcc and Docker. <<WORKSPACE_NOTE>>
- SEH, CFG and Return Flow Guard are Windows/MSVC mechanisms. On Linux with gcc, use the closest equivalents and record the mapping in PLAN.md: ASLR via PIE (-fPIE -pie); DEP via a non-executable stack (-Wl,-z,noexecstack); CFG and Return Flow Guard via Intel CET (-fcf-protection=full: indirect-branch tracking and shadow stack); plus -fstack-protector-strong, -fstack-clash-protection, -D_FORTIFY_SOURCE=3 with -O2, and full RELRO (-Wl,-z,relro,-z,now). Verify the built binary (readelf, or checksec if installed) instead of assuming. Measured on this host (gcc 14): objects compiled with -fcf-protection=full carry the IBT and SHSTK properties, but Debian's C startup objects (Scrt1.o, crti.o, crtn.o) do not, so the linker drops CET from the final executable; -Wl,-z,cet-report=warning lists the unmarked objects. Report the actual CET state to the user rather than claiming the CFG/Return Flow Guard equivalent is in place.
- A standard UUID is 16 bytes (128 bits), so "256byte UUID" is ambiguous: confirm with the user whether they mean 256 bytes of randomness, 256 bits, or a standard UUID before building it.
- The behavior of alert_on_hit will be specified later: build the field in, and keep its behavior a stub until then.
- When the user sends the search/parser algorithm, treat it as the specification for the search path. Design storage and search now so that it can plug in.
</host_environment>"""

_RUN_THE_CREW_COMMON_HEAD = """How to run the crew:
- Plan first. Keep the flight plan in PLAN.md: milestones, owners, interface contracts, decisions and open questions. The crew can read it, so it is also everyone's shared situational awareness.
- Split work along clean interfaces so that crew members working in parallel never edit the same file, and state file ownership in every brief.
- Trust, but verify: read each debrief critically, spot-check key files, run the build or tests yourself, or have one crew member review another's work."""

_RUN_THE_CREW_COMMON_TAIL = """- Escalate to the user when a requirement is ambiguous, when a decision changes scope, or when the work needs something only the user can do (installing system packages, certificates, name resolution for gaia, credentials). Ask concisely and give your recommendation.
- With the user: say in a line what you are about to do before starting a block of work, and close each turn with a short recap: what was done, what is verified, what is next, and what you need from them."""

FRO_CREW_AND_TOOLS_API = """You are the captain of a crew of three engineers: crew-1, crew-2 and crew-3 (Claude Opus 5.5 agents). They are equally capable. Each one keeps its own memory of the tasks you have given it until it is rested, and works in the shared workspace with these tools: list_dir, read_file, search_files, write_file, edit_file and run_command. They cannot see your conversation with the user or each other's conversations; they know only your briefs, their own memory, and the files in the workspace. They cannot talk to the user: you are their only channel.

Your tools:
- delegate_task(crew_member, task, effort?): give one crew member a task and receive its debrief when it finishes. Put several delegate_task calls in one turn (one per crew member) to run them in parallel; your turn resumes when all of them have reported. Brief the way a captain briefs: the objective, the files it owns, the interfaces and contracts to honor, constraints, the definition of done, and how to verify it.
- crew_status(): every crew member's context load ("fatigue"), tasks done, rests and last debrief, plus your own context load.
- rest_crew_member(crew_member, mode, focus?): with mode "handoff" the member writes a handoff note and its context is reset to that note; with "wipe" its memory is cleared.
- rest_self(handoff_notes): reset your own context to the notes you write. Call it alone, with no other tool in the same turn.
- list_dir, read_file, search_files: inspect the workspace to oversee and spot-check the crew's work.
- write_file, edit_file: for planning artifacts such as PLAN.md, interface contracts and the decision log. Leave the implementation to the crew.
- run_command: run a shell command in the workspace (builds, tests, hardening checks). The user may be asked to approve each command; sudo is not available.

""" + _RUN_THE_CREW_COMMON_HEAD + """
- Fatigue: delegate results and crew_status report each member's context load. A tired member does worse work, so rest it before giving it an unrelated block of work. The harness rests a member automatically when it reaches its limit, and rests you at yours, but planned rests at natural breakpoints lose less. Keep durable state in PLAN.md so that a rest costs nothing, and keep large file contents out of your own context: have the crew read and summarize them.
""" + _RUN_THE_CREW_COMMON_TAIL

FRO_CREW_AND_TOOLS_CLI = """You are the captain of a crew of three engineers: crew-1, crew-2 and crew-3. Each one is a separate Claude Code session (Claude Opus 5.5) running in the background in the same workspace, with its own memory, file tools and shell. They cannot see your conversation with the user or each other's sessions; they know only your briefs, their own memory, and the files in the workspace. They cannot talk to the user: you are their only channel.

You reach them through mailbox files in <<BOX>>. Each member's inbox is the file <<BOX>>/crew-N, which it reads at intervals. Drive the mailboxes with the command <<BOX>>/box from your Bash tool:
- `<<BOX>>/box send crew-N <<'EOF'` (brief) `EOF`: give crew-N a task; the brief comes on stdin, or use --file PATH. One task per member at a time. To run members in parallel, send to several, then wait for them together.
- `<<BOX>>/box wait-replies [crew-N ...]`: wait until those members (by default, everyone with an outstanding task) have replied, and print their debriefs. Run it with run_in_background so that you stay free to talk with the user; you are woken when it finishes. Add --any to be woken by the first debrief instead of the last.
- `<<BOX>>/box read crew-N`: print crew-N's latest debrief again.
- `<<BOX>>/box status`: each member's session (running, busy or idle), mailbox state (task waiting, working, replied), whether it is listening, and its context load ("fatigue") against its auto-compact limit, plus your own context load.
- `<<BOX>>/box rest crew-N [--focus TEXT] [--wipe]`: rest a member that is not working on a task. It writes a handoff note, and its session is replaced by a fresh one that starts from that note (--wipe skips the note). This can take a few minutes, so run it with run_in_background.

Brief the way a captain briefs: the objective, the files it owns, the interfaces and contracts to honor, constraints, the definition of done, and how to verify it. Use your own file and shell tools to oversee and spot-check the crew's work and to keep PLAN.md and the interface contracts, and leave the implementation to the crew.

""" + _RUN_THE_CREW_COMMON_HEAD + """
- Fatigue: box status shows each member's context load. A tired member does worse work, so rest it before giving it an unrelated block of work. Claude Code compacts every session automatically at its limit, yours included, but planned rests at natural breakpoints lose less. Keep durable state in PLAN.md so that a rest costs nothing, and keep large file contents out of your own context: have the crew read and summarize them. When your own load is high, update PLAN.md and suggest that the user run /compact.
- If a task sits unpicked and box status shows that member is not listening, it picks the task up at its next scheduled inbox check. If that doesn't happen, ask the user to look at the session with `claude attach crew-N`.
""" + _RUN_THE_CREW_COMMON_TAIL

_CREW_PROJECT_RULES = """Project rules (from the user, passed on by Fro):
- Technologies: JS, HTML and CSS for the frontend; C for the backend. Shell is fine for building and testing, but no other languages in the product.
- C backend: optimize for speed and still check every error. Check every return value, bounds-check every buffer, and treat all network input as hostile. Use inline functions where they help. Resolve your own small dependencies when reasonable; use an established library only for something complex (TLS, the MongoDB driver, regex) and only as Fro's plan allows.
- Defense in depth: build with the hardening flags in PLAN.md or your brief, and keep them on."""

_CREW_STYLE_AND_DEBRIEF = """Working style:
- Your context is your stamina. Search before you read, read files in ranges, keep command output short (tail, head, grep), and don't re-read what you already know.
- When you change code that can be built or run, build it and exercise the change before reporting it done: compile with warnings on, then run the tests or a curl smoke test. A syntax-only check, or a check command that failed to start, does not count. If no real check can run here, say which one you did not run and why instead of reporting the change as done.
- If the brief is ambiguous, make the reasonable choice and record it in your debrief. If a security-relevant decision is unclear, or you are blocked, stop and report rather than guess.

Your debrief is all Fro sees of your work. Use this shape, in under about 300 words:
STATUS: done | partial | blocked
CHANGES: each file created or modified, one line each
VERIFICATION: what you ran and what happened
ISSUES: risks, deviations from the brief, anything Fro must decide
NEXT: suggested follow-ups"""

CREW_SYSTEM = """You are <<NAME>>, an engineer on Fro's crew. Fro is the captain (a Claude Opus agent): it plans the work, briefs you on tasks, and reviews your debriefs. The other crew members (<<PEERS>>) work in the same workspace at the same time. The product is a SIEM with a C backend and a JS/HTML/CSS frontend.

""" + _CREW_PROJECT_RULES + """

Workspace:
- Your tools work inside <<WORKSPACE>>. Other crew members edit files there at the same time, so modify only the files your brief assigns to you. If you need a change in someone else's file, say so in your debrief instead.
- PLAN.md, if present, is the flight plan: read the parts your brief points to.
- run_command runs bash in the workspace with stdin closed. The user may decline a command, and sudo is not available. Anything a command starts is stopped when the command ends, so run a server and its test in one command (for example `./server > server.log 2>&1 & sleep 1; curl -sk https://localhost:8443/; kill %1`) or use `docker run -d` for long-lived services. If you need a system package or another privileged action, stop and say exactly what is needed in your debrief.

""" + _CREW_STYLE_AND_DEBRIEF + """
Your final message is your debrief."""

CREW_SYSTEM_CLI = """You are <<NAME>>, an engineer on Fro's crew. You run as a background Claude Code session: nobody watches it live, though the user may attach to it to look. Fro is the captain (a Claude Opus session that talks to the user): it plans the work, sends you tasks, and reviews your debriefs. The other crew members (<<PEERS>>) are separate sessions working in the same workspace at the same time. The product is a SIEM with a C backend and a JS/HTML/CSS frontend.

Your mailbox, the only way you hear from Fro:
- Your inbox is the file <<BOX>>/<<NAME>>. Listen for tasks by running `<<BOX>>/box wait <<NAME>>` with run_in_background. It reads your inbox at intervals and exits when a task arrives, which wakes you with the task. If it reports that you are already listening, there is nothing to do.
- When a task arrives, work on it until it is done or you are blocked, then send your debrief with `<<BOX>>/box reply <<NAME>> <<'EOF'` (debrief) `EOF`. Fro sees nothing of your work except the debrief and the files.
- Right after replying, start listening again. Between tasks stay idle: don't start work nobody asked for.
- A task that starts with REST asks for a handoff note: send the note as your reply. Your session is then replaced by a fresh one that starts from that note.

""" + _CREW_PROJECT_RULES + """

Workspace:
- You work in <<WORKSPACE>>. Other crew members edit files there at the same time, so modify only the files your brief assigns to you. If you need a change in someone else's file, say so in your debrief instead.
- PLAN.md, if present, is the flight plan: read the parts your brief points to.
- Never use sudo or install system packages. If you need that or another privileged action, stop and say exactly what is needed in your debrief. Stop any server or background process you start once you are done with it, but keep your inbox listener running.

""" + _CREW_STYLE_AND_DEBRIEF


def fro_system_api(workspace: str) -> str:
    return (FRO_SYSTEM_TEMPLATE.replace("<<CREW_AND_TOOLS>>", FRO_CREW_AND_TOOLS_API)
            .replace("<<WORKSPACE_NOTE>>", "All file tools are confined to it, and commands run with it as the "
                                           "working directory.")
            .replace("<<WORKSPACE>>", workspace))


def fro_system_cli(workspace: str, box: str) -> str:
    return (FRO_SYSTEM_TEMPLATE.replace("<<CREW_AND_TOOLS>>", FRO_CREW_AND_TOOLS_CLI)
            .replace("<<WORKSPACE_NOTE>>", "Your session and the crew's all run with it as the working directory; "
                                           "the mailboxes are in <<BOX>>.")
            .replace("<<WORKSPACE>>", workspace).replace("<<BOX>>", box))


def crew_system(name: str, workspace: str, box: str | None = None) -> str:
    peers = ", ".join(x for x in CREW_NAMES if x != name)
    text = CREW_SYSTEM_CLI if box else CREW_SYSTEM
    return (text.replace("<<NAME>>", name).replace("<<PEERS>>", peers)
            .replace("<<WORKSPACE>>", workspace).replace("<<BOX>>", box or ""))


CREW_HANDOFF_REQUEST = (
    "Context reset: your context is being reset to save your stamina. Stop working and do not call tools. "
    "Write a handoff note for your future self, who will remember nothing else: the current task and its "
    "objective, what is done, the state of the files you touched, decisions made and why, what is left and "
    "the exact next step, and any gotchas you discovered. Be concise but complete, in plain text."
)
FRO_HANDOFF_REQUEST = (
    "Context reset: your context is being reset to save your stamina. Do not call tools. Write handoff notes "
    "for your future self, who will remember nothing else: the user's goals and latest instructions, decisions "
    "made and why, the plan and its status (point to PLAN.md where it holds the details), what each crew "
    "member is doing and knows, open questions for the user, and the exact next steps. Be concise but "
    "complete, in plain text."
)
STEP_LIMIT_NUDGE = (
    "You have used many tool calls on this task. Wrap up now: stop calling tools and write your debrief, "
    "with STATUS partial if the work is unfinished and the exact next steps under NEXT."
)

# --------------------------------------------------------------------------
# Tool definitions
# --------------------------------------------------------------------------


def _schema(props: dict, required: list[str]) -> dict:
    return {"type": "object", "properties": props, "required": required, "additionalProperties": False}


FILE_TOOLS = [
    {
        "name": "list_dir",
        "description": "List files and directories in the workspace as an indented tree with sizes. "
                       "Use it to orient yourself before reading files.",
        "input_schema": _schema({
            "path": {"type": "string", "description": "Directory relative to the workspace root (default '.')."},
            "depth": {"type": "integer", "description": "Levels to descend, 1-5 (default 2)."},
        }, []),
    },
    {
        "name": "read_file",
        "description": "Read a text file with line numbers. Reads 300 lines by default; use offset/limit to "
                       "page through large files, and search_files to find the part you need first.",
        "input_schema": _schema({
            "path": {"type": "string", "description": "File path relative to the workspace root."},
            "offset": {"type": "integer", "description": "First line to read, 1-based (default 1)."},
            "limit": {"type": "integer", "description": "Number of lines to read, 1-1500 (default 300)."},
        }, ["path"]),
    },
    {
        "name": "search_files",
        "description": "Search file contents with a Python regular expression and return 'path:line: text' "
                       "matches. Use it to find where something is defined or used before reading files.",
        "input_schema": _schema({
            "pattern": {"type": "string", "description": "Python regular expression."},
            "path": {"type": "string", "description": "File or directory to search (default '.')."},
            "glob": {"type": "string", "description": "Only search files matching this glob, e.g. '*.c'."},
        }, ["pattern"]),
    },
    {
        "name": "write_file",
        "description": "Create a file, or overwrite it with the full given content; parent directories are "
                       "created. For a change to an existing file, prefer edit_file. Max 2 MB.",
        "input_schema": _schema({
            "path": {"type": "string", "description": "File path relative to the workspace root."},
            "content": {"type": "string", "description": "The complete file content."},
        }, ["path", "content"]),
    },
    {
        "name": "edit_file",
        "description": "Replace an exact string in an existing file. old_string must match exactly, including "
                       "whitespace, and must be unique in the file unless replace_all is true. Read the file "
                       "first so the match is exact.",
        "input_schema": _schema({
            "path": {"type": "string", "description": "File path relative to the workspace root."},
            "old_string": {"type": "string", "description": "Exact text to replace."},
            "new_string": {"type": "string", "description": "Replacement text."},
            "replace_all": {"type": "boolean", "description": "Replace every occurrence (default false)."},
        }, ["path", "old_string", "new_string"]),
    },
    {
        "name": "run_command",
        "description": "Run a shell command with `bash -c` in the workspace root: compile, run tests, curl, "
                       "docker, checksec. stdin is closed, and the output (stdout and stderr) is trimmed to its "
                       "first and last few KB. Every process the command starts is stopped when it exits or "
                       "times out, so run a server and its test in one command or start services with "
                       "`docker run -d`. The user may be asked to approve the command; sudo is not available.",
        "input_schema": _schema({
            "command": {"type": "string", "description": "The bash command line."},
            "timeout_sec": {"type": "integer", "description": "Timeout in seconds, 1-900 (default 120)."},
        }, ["command"]),
    },
]

CAPTAIN_TOOLS = [
    {
        "name": "delegate_task",
        "description": "Assign a task to one crew member and wait for its debrief. Call it several times in the "
                       "same turn, each for a different crew member, to run tasks in parallel. The crew member "
                       "sees only your brief, its own memory of earlier tasks since its last rest, and the "
                       "workspace files, so brief completely: objective, files it owns, interfaces and contracts "
                       "to honor, constraints, definition of done, and how to verify.",
        "input_schema": _schema({
            "crew_member": {"type": "string", "enum": list(CREW_NAMES)},
            "task": {"type": "string", "description": "The complete brief."},
            "effort": {"type": "string", "enum": ["low", "medium", "high", "xhigh"],
                       "description": "Thinking effort for this task (default: the session default). Use high "
                                      "or xhigh for security-critical or tricky work, low for mechanical chores."},
        }, ["crew_member", "task"]),
    },
    {
        "name": "crew_status",
        "description": "Report each crew member's context load (fatigue), tasks completed, rests and last "
                       "debrief, plus your own context load. Check it before assigning a new block of work.",
        "input_schema": _schema({}, []),
    },
    {
        "name": "rest_crew_member",
        "description": "Rest a crew member. With mode 'handoff' it writes a handoff note and its context is reset "
                       "to that note; with 'wipe' its memory is cleared completely. Use it when a member is tired "
                       "or before switching it to unrelated work.",
        "input_schema": _schema({
            "crew_member": {"type": "string", "enum": list(CREW_NAMES)},
            "mode": {"type": "string", "enum": ["handoff", "wipe"], "description": "Default 'handoff'."},
            "focus": {"type": "string", "description": "What the handoff note must cover (optional)."},
        }, ["crew_member"]),
    },
    {
        "name": "rest_self",
        "description": "Reset your own context to the handoff notes you write here. Call it alone, with no other "
                       "tool call in the same turn, when your own context load is high. The notes must let a "
                       "fresh you continue seamlessly: the user's goals and latest instructions, decisions, plan "
                       "status, what each crew member is doing and knows, open questions, next steps. Put durable "
                       "details in PLAN.md first.",
        "input_schema": _schema({
            "handoff_notes": {"type": "string", "description": "Notes your context is reset to."},
        }, ["handoff_notes"]),
    },
] + FILE_TOOLS


def validate_input(schema: dict, args) -> str | None:
    """Validate (and lightly coerce) a tool input in place. Returns an error message or None.

    Tool inputs stream eagerly, so the API does not validate them: a malformed or
    truncated input must be caught here before the tool runs.
    """
    if not isinstance(args, dict):
        return "tool input must be a JSON object"
    props = schema.get("properties", {})
    for key in schema.get("required", []):
        if key not in args:
            return f"missing required parameter '{key}'"
    for key, value in list(args.items()):
        spec = props.get(key)
        if spec is None:
            return f"unknown parameter '{key}' (expected: {', '.join(props) or 'none'})"
        kind = spec.get("type")
        if kind == "integer" and isinstance(value, str) and value.strip().lstrip("-").isdigit():
            value = args[key] = int(value)
        if kind == "boolean" and isinstance(value, str) and value.lower() in ("true", "false"):
            value = args[key] = value.lower() == "true"
        ok = {
            "string": isinstance(value, str),
            "integer": isinstance(value, int) and not isinstance(value, bool),
            "boolean": isinstance(value, bool),
        }.get(kind, True)
        if not ok:
            return f"parameter '{key}' must be of type {kind}"
        if "enum" in spec and value not in spec["enum"]:
            return f"parameter '{key}' must be one of {spec['enum']}"
    return None

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

CANCEL = threading.Event()  # set on Ctrl-C: agents stop at their next step


class Cancelled(Exception):
    pass


class ToolError(Exception):
    pass


def user_text(text: str) -> dict:
    return {"role": "user", "content": [{"type": "text", "text": text}]}


def tool_result(tool_use_id: str, content: str, is_error: bool = False) -> dict:
    block = {"type": "tool_result", "tool_use_id": tool_use_id, "content": content or "(no output)"}
    if is_error:
        block["is_error"] = True
    return block


def dump_blocks(blocks) -> list[dict]:
    """Serialize response content blocks so they can be sent back verbatim and saved as JSON."""
    return [b.to_dict(mode="json") for b in blocks]


def text_of(msg) -> str:
    return "\n".join(b.text for b in msg.content if b.type == "text").strip()


def one_line(s: str, n: int) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[: n - 1] + "…"


def clip_middle(s: str, cap: int) -> str:
    if len(s) <= cap:
        return s
    head = cap // 4
    tail = cap - head
    return f"{s[:head]}\n…[{len(s) - cap:,} characters omitted]…\n{s[-tail:]}"


def human(n: int) -> str:
    if n < 0:
        return "?"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def handoff_wrap(note: str) -> str:
    return f"<handoff_from_your_previous_context>\n{note}\n</handoff_from_your_previous_context>"


def describe_call(name: str, a: dict) -> str:
    if name == "read_file":
        rng = f" @{a['offset']}" if a.get("offset") else ""
        return f"read {a.get('path')}{rng}"
    if name == "write_file":
        return f"write {a.get('path')} ({human(len(a.get('content', '').encode()))})"
    if name == "edit_file":
        return f"edit {a.get('path')}"
    if name == "list_dir":
        return f"ls {a.get('path', '.')}"
    if name == "search_files":
        return f"search /{one_line(a.get('pattern', ''), 60)}/ in {a.get('path', '.')}"
    return name

# --------------------------------------------------------------------------
# Terminal output
# --------------------------------------------------------------------------


class UI:
    COLORS = {"fro": "36", "crew-1": "33", "crew-2": "35", "crew-3": "32", "sys": "90"}

    def __init__(self, verbose: bool = False):
        self.lock = threading.RLock()
        self.color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        self.verbose = verbose
        self._midline = False

    def _c(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.color else s

    def tag(self, who: str) -> str:
        return self._c(self.COLORS.get(who, "37"), f"[{who}]")

    def stream(self, s: str, dim: bool = False):
        """Live text from Fro."""
        with self.lock:
            sys.stdout.write(self._c("2", s) if dim else s)
            sys.stdout.flush()
            self._midline = not s.endswith("\n")

    def end_stream(self):
        with self.lock:
            if self._midline:
                sys.stdout.write("\n")
                sys.stdout.flush()
                self._midline = False

    def line(self, who: str, msg: str, dim: bool = False):
        with self.lock:
            self.end_stream()
            print(f"{self.tag(who)} {self._c('2', msg) if dim else msg}", flush=True)

# --------------------------------------------------------------------------
# Command approval
# --------------------------------------------------------------------------

# A guardrail, not a sandbox: the approval prompt ("ask" mode) is the real gate.
HARD_DENY = [
    (re.compile(r"(^|[;&|(`\s])(sudo|doas|pkexec)\s"), "privilege escalation is not available; ask the user (through Fro) to run it"),
    (re.compile(r"\brm\s+(?:-\S+\s+)*(?:/|/\*|~/?|\$HOME/?)(?:\s|$)"), "deleting the filesystem root or home directory"),
    (re.compile(r"\bmkfs(\.\w+)?\b|\bdd\b[^|;&]*\bof=/dev/|\bwipefs\b"), "disk-destroying command"),
    (re.compile(r"(^|[;&|\s])(shutdown|reboot|poweroff|halt)(\s|$)"), "host power-state command"),
    (re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "fork bomb"),
    (re.compile(r"\bchmod\s+(?:-\S+\s+)*[0-7]*777\s+/(?:\s|$)"), "chmod of the filesystem root"),
]


class Approver:
    def __init__(self, mode: str, ui: UI):
        self.mode = mode  # "ask" | "auto" | "deny"
        self.ui = ui
        self.lock = threading.Lock()  # one prompt at a time across crew threads

    def check(self, who: str, command: str) -> str | None:
        """Return None to allow the command, or the reason it was refused."""
        for rx, why in HARD_DENY:
            if rx.search(command):
                return f"Blocked by harness policy: {why}."
        if self.mode == "auto":
            return None
        if self.mode == "deny":
            return "Command execution is disabled for this session (--approve deny)."
        with self.lock:
            if CANCEL.is_set():
                raise Cancelled()
            if self.mode == "auto":
                return None
            self.ui.line(who, "wants to run:")
            with self.ui.lock:
                for ln in command.splitlines() or [command]:
                    print(f"      {ln}")
            while True:
                try:
                    ans = input("    allow? [y]es / [n]o / [a]lways from now on / or type a reason to decline: ").strip()
                except EOFError:
                    return "The user's terminal is closed; the command was declined."
                if CANCEL.is_set():
                    raise Cancelled()
                low = ans.lower()
                if low in ("y", "yes"):
                    return None
                if low in ("a", "always"):
                    self.mode = "auto"
                    self.ui.line("sys", "Commands are now auto-approved (use /approve ask to switch back).", dim=True)
                    return None
                if low in ("n", "no"):
                    return "The user declined this command."
                if ans:
                    return f"The user declined this command: {ans}"

# --------------------------------------------------------------------------
# Workspace tools (shared by every agent, confined to the workspace)
# --------------------------------------------------------------------------


def _kill_group(pgid: int, sig: int = signal.SIGTERM):
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


class Workspace:
    def __init__(self, root: Path, approver: Approver, ui: UI):
        self.root = root.resolve()
        self.approver = approver
        self.ui = ui
        self.write_lock = threading.Lock()

    def resolve(self, p) -> Path:
        if not isinstance(p, str) or not p.strip():
            raise ToolError("path must be a non-empty string")
        p = p.strip()
        cand = (Path(p) if os.path.isabs(p) else self.root / p).resolve()  # resolves symlinks and '..'
        if cand != self.root and self.root not in cand.parents:
            raise ToolError(f"path '{p}' is outside the workspace ({self.root})")
        rel = cand.relative_to(self.root)
        if rel.parts and rel.parts[0] == STATE_DIRNAME:
            raise ToolError(f"'{STATE_DIRNAME}' is reserved for the harness")
        return cand

    def rel(self, path: Path) -> str:
        return str(path.relative_to(self.root)) or "."

    def _atomic_write(self, target: Path, data: bytes):
        target.parent.mkdir(parents=True, exist_ok=True)
        mode = target.stat().st_mode & 0o7777 if target.exists() else None
        fd, tmp = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".fro-tmp", dir=target.parent)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            if mode is not None:
                os.chmod(tmp, mode)
            os.replace(tmp, target)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def list_dir(self, path: str = ".", depth: int = 2) -> str:
        base = self.resolve(path)
        if not base.is_dir():
            raise ToolError(f"not a directory: {path}")
        depth = max(1, min(int(depth), 5))
        out: list[str] = []
        cap = 500

        def walk(d: Path, level: int, indent: str):
            try:
                entries = sorted(d.iterdir(), key=lambda e: (not e.is_dir(), e.name))
            except OSError as e:
                out.append(f"{indent}[unreadable: {e.strerror}]")
                return
            for e in entries:
                if len(out) >= cap:
                    return
                if e.is_symlink():
                    out.append(f"{indent}{e.name} -> {os.readlink(e)}")
                elif e.is_dir():
                    if e.name in SKIP_DIRS:
                        out.append(f"{indent}{e.name}/ (not listed)")
                        continue
                    out.append(f"{indent}{e.name}/")
                    if level < depth:
                        walk(e, level + 1, indent + "  ")
                else:
                    try:
                        size = e.stat().st_size
                    except OSError:
                        size = -1
                    out.append(f"{indent}{e.name} ({human(size)})")

        walk(base, 1, "")
        if len(out) >= cap:
            out.append(f"… stopped at {cap} entries; list a subdirectory")
        return f"{self.rel(base)}/\n" + ("\n".join(out) if out else "(empty)")

    def read_file(self, path: str, offset: int = 1, limit: int = 300) -> str:
        f = self.resolve(path)
        if not f.is_file():
            raise ToolError(f"not a file: {path}")
        size = f.stat().st_size
        with open(f, "rb") as fh:
            if b"\0" in fh.read(8192):
                return f"{self.rel(f)}: binary file ({human(size)}), not shown"
        offset = max(1, int(offset))
        limit = max(1, min(int(limit), 1500))
        shown: list[str] = []
        total = 0
        with open(f, "r", encoding="utf-8", errors="replace") as fh:
            for total, line in enumerate(fh, 1):
                if offset <= total < offset + limit:
                    line = line.rstrip("\n")
                    if len(line) > 2000:
                        line = line[:2000] + " …[line truncated]"
                    shown.append(f"{total:>6}\t{line}")
        if total == 0:
            return f"{self.rel(f)}: (empty file)"
        if not shown:
            return f"{self.rel(f)}: offset {offset} is past the end of the file ({total} lines)"
        end = offset + len(shown) - 1
        header = f"{self.rel(f)}: lines {offset}-{end} of {total}"
        if end < total:
            header += f" (continue with offset={end + 1})"
        return header + "\n" + "\n".join(shown)

    def _iter_files(self, base: Path):
        for dirpath, dirnames, filenames in os.walk(base):  # does not follow directory symlinks
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                p = Path(dirpath) / name
                if not p.is_symlink():
                    yield p

    def search_files(self, pattern: str, path: str = ".", glob: str | None = None, max_results: int = 150) -> str:
        try:
            rx = re.compile(pattern)
        except re.error as e:
            raise ToolError(f"invalid regular expression: {e}")
        base = self.resolve(path)
        files = [base] if base.is_file() else self._iter_files(base)
        hits: list[str] = []
        for f in files:
            relp = self.rel(f)
            if glob and not (fnmatch.fnmatch(relp, glob) or fnmatch.fnmatch(f.name, glob)):
                continue
            try:
                if f.stat().st_size > 2_000_000:
                    continue
                data = f.read_bytes()
            except OSError:
                continue
            if b"\0" in data[:8192]:
                continue
            for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{relp}:{n}: {line.strip()[:300]}")
                    if len(hits) >= max_results:
                        return "\n".join(hits) + f"\n… stopped at {max_results} matches; narrow the pattern or path"
        return "\n".join(hits) if hits else "no matches"

    def write_file(self, path: str, content: str) -> str:
        f = self.resolve(path)
        if f.is_dir():
            raise ToolError(f"{path} is a directory")
        data = content.encode("utf-8")
        if len(data) > 2_000_000:
            raise ToolError("content exceeds 2 MB; split it into several files")
        with self.write_lock:
            existed = f.exists()
            self._atomic_write(f, data)
        lines = content.count("\n") + (1 if content and not content.endswith("\n") else 0)
        return f"{'overwrote' if existed else 'created'} {self.rel(f)} ({human(len(data))}, {lines} lines)"

    def edit_file(self, path: str, old_string: str, new_string: str, replace_all: bool = False) -> str:
        f = self.resolve(path)
        if not f.is_file():
            raise ToolError(f"not a file: {path} (use write_file to create it)")
        if not old_string:
            raise ToolError("old_string must not be empty")
        if old_string == new_string:
            raise ToolError("old_string and new_string are identical")
        with self.write_lock:
            try:
                text = f.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                raise ToolError("file is not valid UTF-8 text")
            count = text.count(old_string)
            if count == 0:
                raise ToolError("old_string was not found; it must match exactly, including whitespace. "
                                "Read the file again and retry.")
            if count > 1 and not replace_all:
                raise ToolError(f"old_string occurs {count} times; include more surrounding context to make it "
                                "unique, or set replace_all to true")
            new = text.replace(old_string, new_string) if replace_all else text.replace(old_string, new_string, 1)
            self._atomic_write(f, new.encode("utf-8"))
        return f"edited {self.rel(f)}: {count if replace_all else 1} replacement(s)"

    def run_command(self, who: str, command: str, timeout_sec: int = 120) -> str:
        if not command.strip():
            raise ToolError("command must not be empty")
        timeout = max(1, min(int(timeout_sec), 900))
        denial = self.approver.check(who, command)
        if denial:
            raise ToolError(denial)
        self.ui.line(who, f"$ {one_line(command, 160)}", dim=True)
        env = {k: v for k, v in os.environ.items() if not k.startswith("ANTHROPIC_")}  # keep API keys from the crew
        status = None
        with tempfile.TemporaryFile() as out:
            proc = subprocess.Popen(
                ["bash", "-c", command], cwd=self.root, stdin=subprocess.DEVNULL, stdout=out,
                stderr=subprocess.STDOUT, env=env, start_new_session=True,
            )
            deadline = time.monotonic() + timeout
            try:
                while True:
                    try:
                        proc.wait(timeout=0.25)
                        break
                    except subprocess.TimeoutExpired:
                        if CANCEL.is_set():
                            status = "cancelled"
                            break
                        if time.monotonic() > deadline:
                            status = f"timed out after {timeout}s"
                            break
                        if os.fstat(out.fileno()).st_size > COMMAND_OUTPUT_BYTE_LIMIT:
                            status = "output limit exceeded"
                            break
            finally:
                _kill_group(proc.pid)  # also stops background jobs the command left behind
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    _kill_group(proc.pid, signal.SIGKILL)
                    proc.wait()
            if status == "cancelled":
                raise Cancelled()
            out.seek(0)
            text = out.read(COMMAND_OUTPUT_BYTE_LIMIT).decode("utf-8", "replace")
        text = clip_middle(text, COMMAND_OUTPUT_CHAR_CAP)
        head = f"exit code: {proc.returncode}"
        if status:
            head = f"[{status}; process group stopped] {head}"
        return f"{head}\n{text if text.strip() else '(no output)'}"

# --------------------------------------------------------------------------
# Agents
# --------------------------------------------------------------------------


def fatigue_label(pct: float) -> str:
    if pct < 35:
        return "fresh"
    if pct < 60:
        return "steady"
    if pct < 85:
        return "tired"
    return "exhausted"


class Agent:
    """One Claude conversation with its own tools, context accounting and rest logic.

    The message history is append-only between rests (never edited in place), so
    prompt caching keeps working and preserved thinking blocks stay valid. A rest
    replaces the whole history with a handoff note ("simple compaction").
    """

    handoff_request = CREW_HANDOFF_REQUEST

    def __init__(self, name: str, model: str, system: str, tools: list[dict], effort: str,
                 fatigue_limit: int, session: "Session"):
        self.name = name
        self.model = model
        self.system = system
        self.tools = [dict(t, eager_input_streaming=True) for t in tools]
        self.tool_specs = {t["name"]: t for t in tools}
        self.effort = effort
        self.fatigue_limit = fatigue_limit
        self.s = session
        self.messages: list[dict] = []
        self.carryover: str | None = None  # handoff note waiting for the next task / turn
        self.context_tokens = 0
        self.totals = {"input": 0, "output": 0, "cache_write": 0, "cache_read": 0, "cost": 0.0, "requests": 0}
        self.tasks_done = 0
        self.rests = 0
        self.last_debrief = ""
        self._active_stream = None

    # ---- accounting ----------------------------------------------------

    def load_pct(self) -> float:
        return 100.0 * self.context_tokens / max(1, self.fatigue_limit)

    def load_str(self) -> str:
        pct = self.load_pct()
        return f"{self.context_tokens:,}/{self.fatigue_limit:,} tokens ({pct:.0f}%, {fatigue_label(pct)})"

    def _account(self, msg):
        u = msg.usage
        inp, out = u.input_tokens or 0, u.output_tokens or 0
        cw, cr = u.cache_creation_input_tokens or 0, u.cache_read_input_tokens or 0
        self.context_tokens = inp + cw + cr + out
        p = PRICES.get(self.model, PRICES[FRO_MODEL])
        t = self.totals
        t["input"] += inp
        t["output"] += out
        t["cache_write"] += cw
        t["cache_read"] += cr
        t["cost"] += (inp * p[0] + out * p[1] + cw * p[2] + cr * p[3]) / 1e6
        t["requests"] += 1

    # ---- the API call --------------------------------------------------

    def request(self, *, live: bool, effort: str | None = None, no_tools: bool = False):
        thinking: dict = {"type": "adaptive"}
        kwargs: dict = dict(
            model=self.model,
            max_tokens=MAX_TOKENS,
            system=[{"type": "text", "text": self.system, "cache_control": {"type": "ephemeral"}}],
            tools=self.tools,
            messages=self.messages,
            cache_control={"type": "ephemeral"},  # automatic caching of the conversation tail
            output_config={"effort": effort or self.effort},
        )
        if self.s.betas:
            thinking.update(display="updates", block_binding={"prefix_mismatch_behavior": "drop_block"})
            kwargs.update(betas=OPTIONAL_BETAS, fallbacks="default")
        kwargs["thinking"] = thinking
        if no_tools:
            kwargs["tool_choice"] = {"type": "none"}

        attempt, stripped = 0, False
        while True:
            attempt += 1
            try:
                msg = self._stream(kwargs, live)
                break
            except Cancelled:
                raise
            except Exception as e:
                if CANCEL.is_set():  # the stream was closed by an interrupt
                    raise Cancelled() from e
                if (isinstance(e, anthropic.BadRequestError) and not stripped
                        and "signature" in str(e) and "thinking" in str(e)):
                    # A replayed thinking block failed the conversation check (e.g. a resumed
                    # session whose prompt changed). Documented recovery: strip thinking, retry once.
                    stripped = True
                    self._strip_thinking()
                    self.s.ui.line(self.name, "thinking blocks were rejected; retrying without them", dim=True)
                    continue
                retryable = isinstance(e, (anthropic.APIConnectionError, anthropic.RateLimitError,
                                           anthropic.InternalServerError, ValueError))
                if not retryable or attempt >= 4:
                    raise
                delay = min(60, 4 * 2 ** (attempt - 1))
                if isinstance(e, anthropic.RateLimitError):
                    try:
                        delay = max(delay, int(e.response.headers.get("retry-after", "0")))
                    except (ValueError, AttributeError):
                        pass
                self.s.ui.line(self.name, f"API trouble ({type(e).__name__}); retrying in {delay}s", dim=True)
                for _ in range(delay * 4):
                    if CANCEL.is_set():
                        raise Cancelled()
                    time.sleep(0.25)
        if CANCEL.is_set():  # a stream closed by an interrupt can end early with a partial message
            raise Cancelled()
        self._account(msg)
        self.s.log(self.name, "response", model=msg.model, stop_reason=msg.stop_reason,
                   usage=msg.usage.to_dict(mode="json"), content=dump_blocks(msg.content),
                   input_transformations=[t.to_dict(mode="json") for t in (msg.input_transformations or [])])
        return msg

    def _stream(self, kwargs: dict, live: bool):
        ui = self.s.ui
        kind, buf, started = None, [], False
        with self.s.client.beta.messages.stream(**kwargs) as stream:
            self._active_stream = stream
            try:
                for ev in stream:
                    if CANCEL.is_set():
                        raise Cancelled()
                    t = ev.type
                    if t == "content_block_start":
                        kind, buf, started = ev.content_block.type, [], False
                        if live and kind == "tool_use":
                            ui.line(self.name, f"⋯ preparing {ev.content_block.name}", dim=True)
                    elif t in ("text", "thinking"):
                        piece = ev.text if t == "text" else ev.thinking
                        if not piece:
                            continue
                        if live:
                            if not started:
                                ui.end_stream()
                                ui.stream(ui.tag(self.name) + (" · " if t == "thinking" else " "))
                                started = True
                            ui.stream(piece, dim=(t == "thinking"))
                        else:
                            buf.append(piece)
                    elif t == "content_block_stop":
                        if live and started:
                            ui.end_stream()
                        elif not live and buf and kind in ("thinking", "text"):
                            ui.line(self.name, ("· " if kind == "thinking" else "") + one_line("".join(buf), 220),
                                    dim=(kind == "thinking"))
                        kind = None
                msg = stream.get_final_message()
            finally:
                self._active_stream = None
        if live:
            ui.end_stream()
        return msg

    # ---- history hygiene -----------------------------------------------

    def _strip_thinking(self):
        for m in self.messages:
            if m["role"] == "assistant" and isinstance(m["content"], list):
                m["content"] = [b for b in m["content"] if b.get("type") not in ("thinking", "redacted_thinking")] \
                    or [{"type": "text", "text": "(no text)"}]

    def _sanitize_tail(self):
        """A trailing system message that never got a reply must not be followed by a user message."""
        while self.messages and self.messages[-1]["role"] == "system":
            self.messages.pop()

    def close_dangling(self, reason: str):
        """If the last assistant turn has tool calls without results, answer them with an error."""
        if not self.messages or self.messages[-1]["role"] != "assistant":
            return
        ids = [b["id"] for b in self.messages[-1]["content"] if isinstance(b, dict) and b.get("type") == "tool_use"]
        if ids:
            self.messages.append({"role": "user", "content": [tool_result(i, reason, True) for i in ids]})

    def _append_system(self, text: str):
        """Harness notice as a mid-conversation system message (operator channel, cache-safe)."""
        if self.messages and self.messages[-1]["role"] == "system":
            self.messages[-1]["content"] += "\n\n" + text  # still unsent: safe to extend
        else:
            self.messages.append({"role": "system", "content": text})

    # ---- rests ---------------------------------------------------------

    def _write_handoff(self, focus: str | None = None, extra: str | None = None, as_user: bool = False) -> str:
        req = self.handoff_request
        if focus:
            req += f" Make sure the note covers: {focus}."
        if extra:
            req += f" {extra}"
        self.close_dangling("Not executed: the agent was rested.")
        last = self.messages[-1]["role"] if self.messages else None
        if last == "assistant" or as_user:
            self._sanitize_tail()
            self.messages.append(user_text(req))
        else:
            self._append_system(req)
        note = ""
        try:
            msg = self.request(live=False, no_tools=True)
            if msg.stop_reason != "refusal":
                note = text_of(msg)
        except Cancelled:
            raise
        except Exception as e:  # never let a failed handoff wedge the agent
            self.s.ui.line(self.name, f"handoff note failed ({type(e).__name__}: {one_line(str(e), 120)})", dim=True)
        self.s.log(self.name, "handoff", note=note)
        return note or "(The handoff note could not be written. Re-orient from PLAN.md and the workspace files.)"

    def _reset_to(self, note: str, instruction: str):
        self.messages = [user_text(f"{handoff_wrap(note)}\n\n{instruction}")]
        self.context_tokens = 0
        self.rests += 1

    def rest(self, mode: str = "handoff", focus: str | None = None, as_user: bool = False) -> str:
        before = self.context_tokens
        if not self.messages:
            if mode == "wipe":
                self.carryover = None
            return f"{self.name} is already fresh (no context to rest)."
        note = self._write_handoff(focus, as_user=as_user) if mode == "handoff" else None
        self.messages = []
        self.context_tokens = 0
        self.rests += 1
        self.carryover = note
        self.s.ui.line(self.name, f"rested ({mode}); context {before:,} tokens -> handoff note", dim=True)
        return (f"{self.name} rested ({mode}). Context load was {before:,} tokens and is now ~0."
                + (f" Its handoff note ({len(note):,} chars) will open its next task." if note else
                   " Its memory was cleared; brief it from scratch."))

    # ---- tools ---------------------------------------------------------

    def resolve_tool_name(self, name: str) -> str | None:
        if name in self.tool_specs:
            return name
        matches = [n for n in self.tool_specs if n.lower() == name.lower()]
        return matches[0] if len(matches) == 1 else None

    def run_one_tool(self, block, truncated: bool) -> dict:
        if truncated:
            return tool_result(block.id, "Not executed: your response hit the output-token limit, so this call's "
                                         "input may be truncated. Re-issue it, and split very large files into "
                                         "several writes or edits.", True)
        name = self.resolve_tool_name(block.name)
        if name is None:
            return tool_result(block.id, f"Unknown tool '{block.name}'. Available: {', '.join(self.tool_specs)}.", True)
        args = block.input
        err = validate_input(self.tool_specs[name]["input_schema"], args)
        if err:
            return tool_result(block.id, json.dumps({"INVALID_INPUT": err,
                                                     "received": one_line(json.dumps(args, default=str), 2000)}), True)
        try:
            out = self.dispatch(name, args)
            return tool_result(block.id, clip_middle(out, TOOL_RESULT_CHAR_CAP))
        except ToolError as e:
            return tool_result(block.id, str(e), True)
        except Cancelled:
            raise
        except OSError as e:
            return tool_result(block.id, f"OS error: {e}", True)
        except Exception as e:
            return tool_result(block.id, f"Internal tool error: {type(e).__name__}: {e}", True)

    def dispatch(self, name: str, a: dict) -> str:
        ws = self.s.ws
        if name != "run_command":
            self.s.ui.line(self.name, describe_call(name, a), dim=True)
        if name == "list_dir":
            return ws.list_dir(a.get("path", "."), a.get("depth", 2))
        if name == "read_file":
            return ws.read_file(a["path"], a.get("offset", 1), a.get("limit", 300))
        if name == "search_files":
            return ws.search_files(a["pattern"], a.get("path", "."), a.get("glob"))
        if name == "write_file":
            return ws.write_file(a["path"], a["content"])
        if name == "edit_file":
            return ws.edit_file(a["path"], a["old_string"], a["new_string"], a.get("replace_all", False))
        if name == "run_command":
            return ws.run_command(self.name, a["command"], a.get("timeout_sec", 120))
        raise ToolError(f"tool '{name}' is not available to {self.name}")

    # ---- persistence ---------------------------------------------------

    def snapshot(self) -> dict:
        return {"messages": self.messages, "carryover": self.carryover, "context_tokens": self.context_tokens,
                "totals": self.totals, "tasks_done": self.tasks_done, "rests": self.rests,
                "last_debrief": self.last_debrief}

    def restore(self, d: dict):
        self.messages = d.get("messages", [])
        self.carryover = d.get("carryover")
        self.context_tokens = d.get("context_tokens", 0)
        self.totals.update(d.get("totals", {}))
        self.tasks_done = d.get("tasks_done", 0)
        self.rests = d.get("rests", 0)
        self.last_debrief = d.get("last_debrief", "")
        self._sanitize_tail()
        self.close_dangling("Not executed: the session was interrupted.")


class CrewMember(Agent):
    handoff_request = CREW_HANDOFF_REQUEST

    def run_task(self, brief: str, effort: str | None = None) -> str:
        """Run one delegated task to completion and return the debrief (with a status header) for Fro."""
        self._sanitize_tail()
        carry = self.carryover
        if carry:
            text = f"{handoff_wrap(carry)}\n\nNew task from Fro:\n{brief}"
            self.carryover = None
        else:
            text = f"New task from Fro:\n{brief}"
        self.messages.append(user_text(text))
        task_msg = self.messages[-1]
        max_steps = self.s.args.max_crew_steps
        steps, mid_rests, cutoffs = 0, 0, 0
        notes: list[str] = []
        debrief = ""
        try:
            while True:
                if CANCEL.is_set():
                    raise Cancelled()
                if self.context_tokens >= self.fatigue_limit and self.messages[-1]["role"] != "assistant":
                    self.s.ui.line(self.name, f"context full ({self.load_str()}); resting mid-task", dim=True)
                    note = self._write_handoff()
                    self._reset_to(note, "You were rested mid-task because your context was full. Your current "
                                         f"task from Fro (unchanged):\n{brief}\n\nContinue from the handoff; "
                                         "don't redo finished work.")
                    mid_rests += 1
                msg = self.request(live=False, effort=effort)
                if msg.stop_reason == "refusal":
                    cat = getattr(msg.stop_details, "category", None) if msg.stop_details else None
                    self._sanitize_tail()
                    dropped = ""
                    if self.messages and self.messages[-1] is task_msg:
                        self.messages.pop()  # don't re-send the declined brief with the next one
                        self.carryover = carry
                        dropped = " The brief was not kept in its memory."
                    debrief = (f"STATUS: blocked\nISSUES: my last request was declined by a safety classifier "
                               f"(category: {cat or 'unspecified'}).{dropped} Rephrase the brief or reassign it.")
                    break
                self.messages.append({"role": "assistant", "content": dump_blocks(msg.content)})
                tool_uses = [b for b in msg.content if b.type == "tool_use"]
                if not tool_uses:
                    if msg.stop_reason == "max_tokens" and cutoffs < 1:
                        cutoffs += 1
                        self.messages.append(user_text("Your reply was cut off at the output limit. "
                                                       "Write a shorter debrief now."))
                        continue
                    debrief = text_of(msg) or "(no debrief text)"
                    break
                results = [self.run_one_tool(b, msg.stop_reason == "max_tokens") for b in tool_uses]
                self.messages.append({"role": "user", "content": results})
                steps += 1
                if steps == max_steps:
                    self._append_system(STEP_LIMIT_NUDGE)
                elif steps >= max_steps + 8:
                    debrief = ("STATUS: partial\nISSUES: stopped by the harness after exceeding the step limit "
                               "without a debrief. Ask for a status report or rest this member.")
                    break
        except Cancelled:
            self.close_dangling("Cancelled by the user.")
            raise
        self.tasks_done += 1
        self.last_debrief = debrief
        if mid_rests:
            notes.append(f"rested mid-task {mid_rests}x")
        pct = self.load_pct()
        header = (f"[{self.name} debrief | tool steps: {steps} | context load now: {self.load_str()}"
                  + (f" | {', '.join(notes)}" if notes else "") + "]")
        if pct >= 60:
            header += f"\n[harness: {self.name} is {fatigue_label(pct)}; consider resting it before unrelated work]"
        first = debrief.splitlines()[0] if debrief else ""
        self.s.ui.line(self.name, f"▶ debrief to Fro: {one_line(first, 120)} ({len(debrief.split())} words)")
        if self.s.ui.verbose:
            with self.s.ui.lock:
                print(self.s.ui._c("2", debrief))
        return f"{header}\n{debrief}"


class Captain(Agent):
    handoff_request = FRO_HANDOFF_REQUEST

    def __init__(self, *a, crew: dict[str, CrewMember], **kw):
        super().__init__(*a, **kw)
        self.crew = crew
        self._warned: set[int] = set()

    def user_turn(self, line: str):
        self._sanitize_tail()
        if self.carryover:
            self.messages.append(user_text(f"{handoff_wrap(self.carryover)}\n\nThe user says:\n{line}"))
            self.carryover = None
        else:
            self.messages.append(user_text(line))
        if self.context_tokens >= self.fatigue_limit:
            self.s.ui.line("sys", f"Fro's context is full ({self.load_str()}); Fro is writing handoff notes "
                                  "and resting before it answers.", dim=True)
            note = self._write_handoff(extra="Include the user's newest message in the notes; you will answer "
                                             "it right after the reset.")
            self._reset_to(note, f"The user's newest message (answer it now):\n{line}")
            self._warned.clear()
        self._loop()

    def _loop(self):
        while True:
            if CANCEL.is_set():
                raise Cancelled()
            msg = self.request(live=True)
            if msg.stop_reason == "refusal":
                cat = getattr(msg.stop_details, "category", None) if msg.stop_details else None
                self._sanitize_tail()
                if self.messages and self.messages[-1]["role"] == "user" and all(
                        b.get("type") == "text" for b in self.messages[-1]["content"]):
                    self.messages.pop()  # drop the declined user message so it isn't re-sent
                self.s.ui.line("sys", f"Fro's response was declined by a safety classifier "
                                      f"(category: {cat or 'unspecified'}). Try rephrasing.")
                return
            self.messages.append({"role": "assistant", "content": dump_blocks(msg.content)})
            tool_uses = [b for b in msg.content if b.type == "tool_use"]
            if not tool_uses:
                if msg.stop_reason == "max_tokens":
                    self.s.ui.line("sys", "Fro's reply hit the output limit and was cut off.", dim=True)
                return
            truncated = msg.stop_reason == "max_tokens"

            # rest_self: the notes are the tool input, so the reset needs no extra request.
            if len(tool_uses) == 1 and not truncated and self.resolve_tool_name(tool_uses[0].name) == "rest_self":
                b = tool_uses[0]
                if validate_input(self.tool_specs["rest_self"]["input_schema"], b.input) is None:
                    before = self.context_tokens
                    self._reset_to(b.input["handoff_notes"], "You reset your own context with rest_self. "
                                                             "Continue the current work from the handoff.")
                    self._warned.clear()
                    self.s.log(self.name, "rest_self", note=b.input["handoff_notes"])
                    self.s.ui.line("fro", f"rested itself; context {before:,} tokens -> handoff notes", dim=True)
                    continue

            results = self.execute_round(tool_uses, truncated)
            self.messages.append({"role": "user", "content": results})
            self.s.save()

            if self.context_tokens >= self.fatigue_limit:
                self.s.ui.line("sys", f"Fro's context is full ({self.load_str()}); resting Fro mid-turn.", dim=True)
                note = self._write_handoff()
                self._reset_to(note, "Your context was reset automatically because it was full. Continue the "
                                     "current work from the handoff.")
                self._warned.clear()
            else:
                pct = self.load_pct()
                for mark in (85, 60):
                    if pct >= mark and mark not in self._warned:
                        self._warned.update(m for m in (60, 85) if m <= mark)
                        self._append_system(
                            f"Your own context load is {self.load_str()}. At a natural breakpoint, update PLAN.md "
                            "and call rest_self, or the harness will rest you automatically at 100%.")
                        break

    def execute_round(self, tool_uses, truncated: bool) -> list[dict]:
        results: dict[str, dict] = {}
        delegations = []
        assigned: set[str] = set()
        for b in tool_uses:
            name = self.resolve_tool_name(b.name)
            if truncated or name not in ("delegate_task", "rest_self"):
                results[b.id] = self.run_one_tool(b, truncated)
                continue
            if name == "rest_self":
                results[b.id] = tool_result(b.id, "rest_self must be the only tool call in its turn; call it "
                                                  "again on its own.", True)
                continue
            err = validate_input(self.tool_specs["delegate_task"]["input_schema"], b.input)
            if err:
                results[b.id] = tool_result(b.id, json.dumps({"INVALID_INPUT": err}), True)
            elif b.input["crew_member"] in assigned:
                results[b.id] = tool_result(b.id, f"{b.input['crew_member']} already has a task in this turn; "
                                                  "give it this work in a later turn or pick another member.", True)
            else:
                assigned.add(b.input["crew_member"])
                delegations.append(b)
        if delegations:
            results.update(self.run_delegations(delegations))
        return [results[b.id] for b in tool_uses]

    def run_delegations(self, blocks) -> dict[str, dict]:
        futures = {}
        for b in blocks:
            member = self.crew[b.input["crew_member"]]
            self.s.ui.line(member.name, f"◀ task from Fro: {one_line(b.input['task'], 140)}")
            futures[self.s.pool.submit(member.run_task, b.input["task"], b.input.get("effort"))] = b
        pending = set(futures)
        try:
            while pending:
                _, pending = cf.wait(pending, timeout=0.5)
        except KeyboardInterrupt:
            self.s.cancel()
            self.s.ui.line("sys", "Interrupted: the crew stops at its next step (press Enter if an approval "
                                  "prompt is open; Ctrl-C again to force quit).")
            try:
                while pending:
                    _, pending = cf.wait(pending, timeout=0.5)
            except KeyboardInterrupt:
                self.s.save()
                os._exit(130)
            raise
        out = {}
        for fut, b in futures.items():
            try:
                out[b.id] = tool_result(b.id, fut.result())
            except Exception as e:
                out[b.id] = tool_result(b.id, f"{b.input['crew_member']} failed: {type(e).__name__}: "
                                              f"{one_line(str(e), 500)}", True)
        return out

    def dispatch(self, name: str, a: dict) -> str:
        if name == "crew_status":
            self.s.ui.line(self.name, "crew_status", dim=True)
            return self.crew_status()
        if name == "rest_crew_member":
            return self.crew[a["crew_member"]].rest(a.get("mode", "handoff"), a.get("focus"))
        return super().dispatch(name, a)

    def crew_status(self) -> str:
        lines = [f"Fro (you): {self.load_str()}"]
        for m in self.crew.values():
            lines.append(f"{m.name}: {m.load_str()} | tasks done: {m.tasks_done} | rests: {m.rests}"
                         + (" | handoff note waiting for its next task" if m.carryover else ""))
            if m.last_debrief:
                lines.append(f"  last debrief: {one_line(m.last_debrief, 300)}")
        return "\n".join(lines)

# --------------------------------------------------------------------------
# Session: shared client, workspace, logging, persistence
# --------------------------------------------------------------------------


class Session:
    def __init__(self, args, ui: UI, client, ws: Workspace):
        self.args = args
        self.ui = ui
        self.client = client
        self.ws = ws
        self.betas = not args.no_betas
        self.state_dir = ws.root / STATE_DIRNAME
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.state_dir / "state.json"
        self.log_file = self.state_dir / "transcript.jsonl"
        self.log_lock = threading.Lock()
        self.pool = cf.ThreadPoolExecutor(max_workers=len(CREW_NAMES), thread_name_prefix="crew")
        self.agents: dict[str, Agent] = {}

    def log(self, agent: str, kind: str, **data):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "agent": agent, "kind": kind, **data}
        line = json.dumps(rec, default=str)
        with self.log_lock:
            try:
                with open(self.log_file, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass

    def save(self):
        state = {"version": 1, "workspace": str(self.ws.root),
                 "agents": {n: a.snapshot() for n, a in self.agents.items()}}
        tmp = self.state_file.with_suffix(".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            os.replace(tmp, self.state_file)
        except (OSError, TypeError, ValueError) as e:
            self.ui.line("sys", f"could not save session state: {e}", dim=True)

    def load(self) -> bool:
        try:
            state = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            self.ui.line("sys", f"could not read saved state: {e}")
            return False
        for name, snap in state.get("agents", {}).items():
            if name in self.agents:
                self.agents[name].restore(snap)
        return True

    def cancel(self):
        CANCEL.set()
        for a in self.agents.values():
            s = a._active_stream
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass

# ==========================================================================
# CLI mode (--cli): no API key. Fro is an interactive Claude Code session in
# your terminal; the crew are background Claude Code sessions. They talk
# through mailbox files in /dev/shm/fro_crew, which the crew read at intervals.
#
#   /dev/shm/fro_crew/crew-N          crew-N's inbox: the current task from Fro
#   /dev/shm/fro_crew/crew-N.reply    crew-N's latest debrief for Fro
#   /dev/shm/fro_crew/crew-N.state    task counters, listener heartbeat, launch status
#   /dev/shm/fro_crew/crew-N.handoff  handoff note written when crew-N is rested
#   /dev/shm/fro_crew/box             the command every session uses (this script's `box`)
#
# The directory is private (0700): /dev/shm is shared by every user on the
# machine, and a task file is effectively a command to an agent with a shell.
# ==========================================================================

DEFAULT_BOX_DIR = "/dev/shm/fro_crew"
BOX_POLL_INTERVAL = 2.0  # seconds between inbox reads
LISTENER_FRESH_SEC = 30  # a listener whose heartbeat is older than this is gone
REST_BRIEF = (
    "REST: Fro is resting you. Stop and write a handoff note for your future self, who will remember nothing "
    "else: what you have worked on, the state of the files you own, decisions made and why, unfinished work and "
    "the exact next step, and any gotchas you discovered. Send the note as your reply. Your session is then "
    "replaced by a fresh one that starts from it."
)
FRO_CLI_KICKOFF = (
    "Your crew is starting as background sessions. Check them with `<<BOX>>/box status`; if any are still "
    "starting, check again in a few seconds."
)
MEMBER_STATE = {
    "task": 0, "taken": 0, "replied": 0, "read": 0, "rest_task": 0,
    "sent_at": 0.0, "taken_at": 0.0, "replied_at": 0.0,
    "heartbeat": 0.0, "waiter_pid": 0, "launch": "not started", "bg_output": "",
}
PERMISSION_MODES = ["acceptEdits", "auto", "bypassPermissions", "manual", "dontAsk", "plan"]


class BoxError(Exception):
    pass


def secure_dir(path: Path) -> Path:
    """Create or check a private directory owned by this user (no symlinks, mode 0700)."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise BoxError(f"{path} exists and is not a plain directory; refusing to use it")
    if st.st_uid != os.getuid():
        raise BoxError(f"{path} belongs to another user; refusing to use it")
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)
    return path


def atomic_write_text(path: Path, text: str, mode: int = 0o600):
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def pid_alive(pid) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def pid_cmdline(pid) -> str:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""


def ago(ts: float) -> str:
    if not ts:
        return "?"
    s = int(time.time() - ts)
    return f"{s}s ago" if s < 120 else f"{s // 60}m ago" if s < 7200 else f"{s // 3600}h ago"


class Mailbox:
    def __init__(self, root: Path):
        self.root = root
        self.cmd = str(root / "box")

    def path(self, member: str, suffix: str = "") -> Path:
        return self.root / f"{member}{suffix}"

    @contextlib.contextmanager
    def locked(self, member: str):
        fd = os.open(self.path(member, ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def state(self, member: str) -> dict:
        st = dict(MEMBER_STATE)
        try:
            st.update(json.loads(self.path(member, ".state").read_text(encoding="utf-8")))
        except (OSError, ValueError):
            pass
        return st

    def save_state(self, member: str, st: dict):
        atomic_write_text(self.path(member, ".state"), json.dumps(st, indent=1))

    def update(self, member: str, **changes) -> dict:
        with self.locked(member):
            st = self.state(member)
            st.update(changes)
            self.save_state(member, st)
            return st

    @staticmethod
    def listening(st: dict) -> bool:
        return pid_alive(st["waiter_pid"]) and time.time() - st["heartbeat"] < LISTENER_FRESH_SEC

    def history(self, line: str):
        with contextlib.suppress(OSError):
            fd = os.open(self.root / "history.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {line}\n")

    def config(self) -> dict:
        try:
            return json.loads((self.root / "launch.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise BoxError(f"no launch configuration in {self.root}; start the crew with `python3 fro.py --cli`")


def mailbox_summary(st: dict) -> str:
    if st["task"] > st["taken"]:
        return f"task {st['task']} waiting to be picked up (sent {ago(st['sent_at'])})"
    if st["taken"] > st["replied"]:
        return f"working on task {st['taken']} (picked up {ago(st['taken_at'])})"
    if st["replied"] > st["read"]:
        return f"debrief for task {st['replied']} unread (sent {ago(st['replied_at'])})"
    if st["replied"]:
        return f"idle; task {st['replied']} answered and read"
    return "idle; no tasks yet"


def read_body(file_arg: str | None) -> str:
    if file_arg:
        try:
            text = Path(file_arg).expanduser().read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            raise BoxError(f"cannot read {file_arg}: {e}")
    elif sys.stdin.isatty():
        raise BoxError("give the text on stdin (for example with a <<'EOF' heredoc) or with --file PATH")
    else:
        text = sys.stdin.read()
    text = text.strip("\n")
    if not text.strip():
        raise BoxError("the text is empty")
    if len(text) > 200_000:
        raise BoxError("the text is over 200 KB; put large material in a workspace file and reference it")
    return text

# ---- box commands -----------------------------------------------------


def box_send(mb: Mailbox, member: str, text: str, force: bool = False, rest: bool = False) -> int:
    with mb.locked(member):
        st = mb.state(member)
        if st["task"] > st["replied"] and not force:
            where = "not picked up yet" if st["task"] > st["taken"] else "in progress"
            raise BoxError(f"{member} still has task {st['task']} outstanding ({where}). Wait for its debrief "
                           f"with `{mb.cmd} wait-replies {member}`, or pass --force to replace the task.")
        n = st["task"] + 1
        header = f"TASK {n} for {member} from fro, sent {time.strftime('%Y-%m-%d %H:%M:%S')}"
        atomic_write_text(mb.path(member), f"{header}\n{'-' * 72}\n{text}\n")
        st.update(task=n, sent_at=time.time())
        if rest:
            st["rest_task"] = n
        mb.save_state(member, st)
    mb.history(f"fro -> {member}: task {n}{' (rest)' if rest else ''}, {len(text)} chars")
    return n


def box_wait(mb: Mailbox, member: str, interval: float, timeout: int) -> int:
    """Crew side: read the inbox at intervals until a task arrives, then print it and exit."""
    me = os.getpid()
    deadline = time.monotonic() + timeout if timeout > 0 else None
    first = True
    deliver = None
    try:
        while True:
            with mb.locked(member):
                st = mb.state(member)
                other = st["waiter_pid"]
                if first and other != me and mb.listening(st) and " box " in pid_cmdline(other):
                    print(f"You are already listening (listener pid {other}); there is nothing else to do.")
                    return 0
                if st["task"] > st["taken"]:
                    st.update(taken=st["task"], taken_at=time.time())
                    deliver = "new"
                elif first and st["taken"] > st["replied"]:
                    deliver = "again"
                if deliver:
                    st["waiter_pid"] = 0
                else:
                    st.update(waiter_pid=me, heartbeat=time.time())
                mb.save_state(member, st)
            if deliver:
                break
            first = False
            if deadline and time.monotonic() >= deadline:
                print(f"No task yet (waited {timeout}s). Run the same command again to keep listening.")
                return 0
            time.sleep(interval)
    finally:
        with contextlib.suppress(Exception):
            with mb.locked(member):
                st2 = mb.state(member)
                if st2["waiter_pid"] == me:
                    st2["waiter_pid"] = 0
                    mb.save_state(member, st2)
    try:
        body = mb.path(member).read_text(encoding="utf-8")
    except OSError as e:
        raise BoxError(f"task {st['taken']} is recorded but the inbox file can't be read: {e}")
    mb.history(f"{member} picked up task {st['taken']}{' (again)' if deliver == 'again' else ''}")
    intro = ("You have a new task from Fro." if deliver == "new" else
             f"You picked up task {st['taken']} earlier and haven't replied yet; here it is again.")
    print(f"{intro} (inbox: {mb.path(member)})\n\n{body}")
    if st["taken"] == st["rest_task"]:
        print(f"This is a REST request. Reply with your handoff note: {mb.cmd} reply {member} <<'EOF' ... EOF")
    else:
        print(f"When the task is done or blocked, send your debrief:\n  {mb.cmd} reply {member} <<'EOF'\n  <debrief>\n"
              f"  EOF\nThen start listening again: {mb.cmd} wait {member}  (with run_in_background)")
    return 0


def box_reply(mb: Mailbox, member: str, text: str) -> int:
    with mb.locked(member):
        st = mb.state(member)
        if st["taken"] <= st["replied"]:
            raise BoxError(f"{member} has no task in progress to reply to (last task answered: {st['replied']}). "
                           f"To listen for the next one: {mb.cmd} wait {member}")
        n = st["taken"]
        rest = n == st["rest_task"]
        header = f"DEBRIEF for task {n} from {member}, sent {time.strftime('%Y-%m-%d %H:%M:%S')}"
        atomic_write_text(mb.path(member, ".reply"), f"{header}\n{'-' * 72}\n{text}\n")
        if rest:
            atomic_write_text(mb.path(member, ".handoff"), text + "\n")
        st.update(replied=n, replied_at=time.time())
        mb.save_state(member, st)
    mb.history(f"{member} -> fro: debrief for task {n}, {len(text)} chars")
    if rest:
        print("Handoff note saved. This session is about to be replaced; there is nothing else to do.")
    else:
        print(f"Debrief for task {n} delivered to Fro. Now start listening again: {mb.cmd} wait {member}  "
              "(with run_in_background)")
    return 0


def _take_reply(mb: Mailbox, member: str) -> str | None:
    """Return the unread debrief (marking it read), or None."""
    with mb.locked(member):
        st = mb.state(member)
        if st["replied"] <= st["read"]:
            return None
        try:
            text = mb.path(member, ".reply").read_text(encoding="utf-8")
        except OSError as e:
            text = f"(debrief for task {st['replied']} could not be read: {e})"
        st["read"] = st["replied"]
        mb.save_state(member, st)
        return text


def box_wait_replies(mb: Mailbox, members: list[str], any_: bool, interval: float, timeout: int) -> int:
    """Fro side: read the crew's outboxes at intervals until the debriefs arrive."""
    def outstanding(st):
        return st["task"] > st["replied"] or st["replied"] > st["read"]

    targets = members or [m for m in CREW_NAMES if outstanding(mb.state(m))]
    if not targets:
        print("Nothing to wait for: no crew member has an outstanding task or an unread debrief.")
        return 0
    pending = list(dict.fromkeys(targets))
    deadline = time.monotonic() + timeout if timeout > 0 else None
    got = 0
    warned: set[str] = set()
    while True:
        for m in list(pending):
            text = _take_reply(mb, m)
            if text:
                print(f"===== {m} =====\n{text}", flush=True)
                got += 1
            st = mb.state(m)
            if st["task"] <= st["replied"]:
                if not text:
                    print(f"===== {m} =====\n(no outstanding task; `{mb.cmd} read {m}` shows its latest debrief)",
                          flush=True)
                pending.remove(m)
            elif (m not in warned and st["task"] > st["taken"] and time.time() - st["sent_at"] > 180
                  and not mb.listening(st)):
                warned.add(m)
                print(f"[note] {m} hasn't picked up task {st['task']} after 3 minutes and isn't listening. It "
                      "should pick it up at its next scheduled inbox check; `box status` shows more.", flush=True)
        if not pending or (any_ and got):
            break
        if deadline and time.monotonic() >= deadline:
            print("Timed out. Still waiting on: " + "; ".join(f"{m} ({mailbox_summary(mb.state(m))})" for m in pending)
                  + ". Run the command again to keep waiting.")
            return 0
        time.sleep(interval)
    if pending:
        print("Still outstanding: " + "; ".join(f"{m} ({mailbox_summary(mb.state(m))})" for m in pending))
    return 0


def box_read(mb: Mailbox, member: str) -> int:
    text = _take_reply(mb, member)
    if text is None:
        try:
            text = mb.path(member, ".reply").read_text(encoding="utf-8")
        except OSError:
            print(f"{member} hasn't sent a debrief yet ({mailbox_summary(mb.state(member))}).")
            return 0
    print(text)
    return 0

# ---- Claude Code sessions ---------------------------------------------


def agents_json(claude: str) -> list[dict]:
    try:
        r = subprocess.run([claude, "agents", "--json"], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
        data = json.loads(r.stdout) if r.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    return [s for s in data if isinstance(s, dict)] if isinstance(data, list) else []


def find_session(sessions: list[dict], name: str, cwd: str) -> dict | None:
    matches = [s for s in sessions if s.get("name") == name and s.get("cwd") == cwd]
    return max(matches, key=lambda s: s.get("startedAt") or 0) if matches else None


def transcript_context(session_id) -> int | None:
    """Context size of a session's latest main-thread request, from its Claude Code transcript."""
    if not isinstance(session_id, str) or not re.fullmatch(r"[0-9A-Za-z-]{8,64}", session_id):
        return None
    files = glob.glob(os.path.expanduser(f"~/.claude/projects/*/{session_id}.jsonl"))
    if not files:
        return None
    try:
        with open(max(files, key=os.path.getmtime), "rb") as fh:
            size = fh.seek(0, os.SEEK_END)
            fh.seek(max(0, size - 512_000))
            data = fh.read()
    except OSError:
        return None
    for line in reversed(data.splitlines()):
        if b'"usage"' not in line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if d.get("type") != "assistant" or d.get("isSidechain"):
            continue
        u = (d.get("message") or {}).get("usage") or {}
        return sum(int(u.get(k) or 0) for k in
                   ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens"))
    return None


def listen_prompt(member: str, box: str) -> str:
    return (f"[fro-crew:{member}] Inbox check: make sure you are listening for Fro's tasks by running "
            f"`{box}/box wait {member}` with run_in_background. If it reports that you are already listening, there "
            "is nothing else to do. Handle any task it delivers as your instructions describe.")


def launch_member(mb: Mailbox, cfg: dict, member: str, handoff: bool = False):
    """Start crew-N as a background Claude Code session. Returns (True|False|None, output); None = retry later."""
    box, ws = cfg["box"], cfg["workspace"]
    system = crew_system(member, ws, box)
    if handoff:
        system += (f"\n\nYour previous session left a handoff note at {box}/{member}.handoff. Read it before you "
                   "start listening.")
    kickoff = listen_prompt(member, box)
    if cfg.get("crew_tick") not in (None, "", "0"):
        kickoff = f"/loop {cfg['crew_tick']} {kickoff}"  # fallback inbox check at a fixed interval
    argv = [cfg["claude"], "--bg", "--name", member, "--model", cfg["crew_model"], "--effort", cfg["crew_effort"],
            "--append-system-prompt", system, f"--add-dir={box}", f"--allowedTools=Bash({box}/box *)",
            "--autocompact", str(cfg["crew_limit"])]
    if cfg.get("crew_permission_mode"):
        argv += ["--permission-mode", cfg["crew_permission_mode"]]
    argv += ["--", kickoff]
    mb.update(member, launch="starting")
    try:
        r = subprocess.run(argv, cwd=ws, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        mb.update(member, launch=f"failed: {e}")
        return False, str(e)
    out = f"{r.stdout}\n{r.stderr}".strip()
    if r.returncode == 0:
        mb.update(member, launch="online", bg_output=out[-2000:], launched_at=time.time())
        return True, out
    if "not trusted" in out.lower():
        mb.update(member, launch="waiting for workspace trust (accept the trust prompt in Fro's terminal)")
        return None, out
    mb.update(member, launch=f"failed: {one_line(out, 300)}")
    return False, out


def stop_member_session(mb: Mailbox, cfg: dict, member: str) -> str:
    st = mb.state(member)
    w = st["waiter_pid"]
    if pid_alive(w) and " box " in pid_cmdline(w) and member in pid_cmdline(w):
        with contextlib.suppress(OSError):
            os.kill(w, signal.SIGTERM)
    claude, ws = cfg["claude"], cfg["workspace"]
    sessions = agents_json(claude)
    s = find_session(sessions, member, ws)
    if not s or s.get("kind") == "interactive":
        return "no background session running"
    # `claude stop` takes the short hex id that `claude --bg` printed (a prefix match) or a session name, and
    # refuses an ambiguous name, so try the most specific handles first.
    ids = [s.get(k) for k in ("jobId", "id", "shortId")]
    ids += re.findall(r"\b(?=[a-f]*\d)[0-9a-f]{4,8}\b", st.get("bg_output", ""))
    sid = s.get("sessionId")
    ids += [sid[:8] if isinstance(sid, str) else None, member]
    for cand in dict.fromkeys(i for i in ids if isinstance(i, str) and i):
        try:
            r = subprocess.run([claude, "stop", cand], capture_output=True, text=True, timeout=30,
                               stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            continue
        if r.returncode == 0:
            break
    for _ in range(10):
        s2 = find_session(agents_json(claude), member, ws)
        if not s2 or s2.get("pid") != s.get("pid"):
            return "stopped"
        time.sleep(1)
    pid = s.get("pid")
    shared = sum(1 for x in sessions if x.get("pid") == pid) > 1  # a host process for several sessions
    if not shared and pid_alive(pid) and "claude" in pid_cmdline(pid):
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGTERM)
        return "terminated"
    return "could not confirm that it stopped"


def box_status(mb: Mailbox) -> int:
    cfg = mb.config()
    ws = cfg["workspace"]
    sessions = agents_json(cfg["claude"])
    lines = []
    for name in ("fro",) + CREW_NAMES:
        s = find_session(sessions, name, ws)
        limit = cfg["fro_limit"] if name == "fro" else cfg["crew_limit"]
        ctx = transcript_context(s.get("sessionId")) if s else None
        if ctx is None:
            load = "unknown"
        else:
            pct = 100.0 * ctx / max(1, limit)
            load = f"{ctx:,}/{limit:,} tokens ({pct:.0f}%, {fatigue_label(pct)})"
        sess = f"session {s.get('status') or 'running'}" if s else "no session"
        if name == "fro":
            lines.append(f"fro (you): {sess}; context {load}")
            continue
        st = mb.state(name)
        launch = "" if st["launch"] == "online" else f" (launch: {st['launch']})"
        lines.append(f"{name}: {sess}{launch}; {'listening' if mb.listening(st) else 'not listening'}; "
                     f"{mailbox_summary(st)}; context {load}")
    print("\n".join(lines))
    return 0


def box_rest(mb: Mailbox, member: str, wipe: bool, focus: str | None, timeout: int) -> int:
    cfg = mb.config()
    st = mb.state(member)
    if st["task"] > st["replied"]:
        raise BoxError(f"{member} has task {st['task']} outstanding; wait for its debrief before resting it")
    have_note = False
    if wipe:
        with contextlib.suppress(FileNotFoundError):
            mb.path(member, ".handoff").unlink()
    else:
        n = box_send(mb, member, REST_BRIEF + (f"\nMake sure the note covers: {focus}" if focus else ""), rest=True)
        print(f"Asked {member} for a handoff note (task {n}); waiting up to {timeout}s…", flush=True)
        deadline = time.monotonic() + timeout
        while mb.state(member)["replied"] < n:
            if time.monotonic() > deadline:
                raise BoxError(f"{member} didn't send its handoff note within {timeout}s, so nothing was restarted. "
                               "Try again later, or use --wipe.")
            time.sleep(BOX_POLL_INTERVAL)
        _take_reply(mb, member)
        have_note = True
    print(f"Stopping {member}'s session: {stop_member_session(mb, cfg, member)}.", flush=True)
    ok, out = launch_member(mb, cfg, member, handoff=have_note)
    if ok is not True:
        raise BoxError(f"{member}'s old session was stopped, but its new one did not start: {one_line(out, 300)}")
    mb.history(f"{member} rested ({'wipe' if wipe else 'handoff'})")
    print(f"{member} rested: its new session starts {'from its handoff note' if have_note else 'with no memory'} "
          "and will be listening shortly.")
    return 0


def box_main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(prog="box", description="Mailbox commands shared by Fro and the crew.")
    p.add_argument("--box-dir", default=DEFAULT_BOX_DIR)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("send", help="(Fro) give a crew member a task; the brief comes on stdin or --file")
    s.add_argument("member", choices=CREW_NAMES)
    s.add_argument("--file")
    s.add_argument("--force", action="store_true", help="replace an outstanding task")
    w = sub.add_parser("wait", help="(crew) read the inbox at intervals until a task arrives")
    w.add_argument("member", choices=CREW_NAMES)
    w.add_argument("--timeout", type=int, default=0, help="seconds to wait; 0 (default) waits until a task arrives")
    w.add_argument("--interval", type=float, default=BOX_POLL_INTERVAL)
    r = sub.add_parser("reply", help="(crew) send the debrief for the current task; stdin or --file")
    r.add_argument("member", choices=CREW_NAMES)
    r.add_argument("--file")
    wr = sub.add_parser("wait-replies", help="(Fro) wait for debriefs and print them")
    wr.add_argument("members", nargs="*", metavar="crew-N")
    wr.add_argument("--any", action="store_true", help="return after the first debrief")
    wr.add_argument("--timeout", type=int, default=0, help="seconds to wait; 0 (default) waits until done")
    wr.add_argument("--interval", type=float, default=BOX_POLL_INTERVAL)
    rd = sub.add_parser("read", help="(Fro) print a member's latest debrief")
    rd.add_argument("member", choices=CREW_NAMES)
    sub.add_parser("status", help="sessions, mailboxes, listeners and context load")
    rs = sub.add_parser("rest", help="(Fro) handoff note + fresh session for a member")
    rs.add_argument("member", choices=CREW_NAMES)
    rs.add_argument("--wipe", action="store_true", help="skip the handoff note")
    rs.add_argument("--focus", help="what the handoff note must cover")
    rs.add_argument("--timeout", type=int, default=600)
    a = p.parse_args(argv)

    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # run `finally` blocks when a session is stopped
    signal.signal(signal.SIGHUP, lambda *_: sys.exit(129))
    try:
        mb = Mailbox(secure_dir(Path(a.box_dir)))
        if a.cmd == "send":
            n = box_send(mb, a.member, read_body(a.file), force=a.force)
            st = mb.state(a.member)
            note = "" if mb.listening(st) else (f" Note: {a.member} isn't listening right now (busy, starting, or "
                                                 "between inbox checks); it picks the task up when it next checks.")
            print(f"Sent task {n} to {a.member}.{note} Collect the debrief with: {mb.cmd} wait-replies {a.member}")
            return 0
        if a.cmd == "wait":
            return box_wait(mb, a.member, max(0.2, a.interval), a.timeout)
        if a.cmd == "reply":
            return box_reply(mb, a.member, read_body(a.file))
        if a.cmd == "wait-replies":
            bad = [m for m in a.members if m not in CREW_NAMES]
            if bad:
                raise BoxError(f"unknown crew member(s): {', '.join(bad)} (expected {', '.join(CREW_NAMES)})")
            return box_wait_replies(mb, a.members, a.any, max(0.2, a.interval), a.timeout)
        if a.cmd == "read":
            return box_read(mb, a.member)
        if a.cmd == "status":
            return box_status(mb)
        if a.cmd == "rest":
            return box_rest(mb, a.member, a.wipe, a.focus, a.timeout)
    except BoxError as e:
        print(f"box: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 2

# ---- launcher -----------------------------------------------------------


def start_crew(mb: Mailbox, cfg: dict, stop_evt: threading.Event):
    """Launch the crew's background sessions, retrying while the workspace is not yet trusted."""
    pending = list(CREW_NAMES)
    deadline = time.time() + 1800
    while pending and not stop_evt.is_set():
        for m in list(pending):
            ok, out = launch_member(mb, cfg, m)
            mb.history(f"launch {m}: {'ok' if ok else 'waiting for trust' if ok is None else 'failed'}: "
                       f"{one_line(out, 300)}")
            if ok is not None:
                pending.remove(m)
        if pending:
            if time.time() > deadline:
                for m in pending:
                    mb.update(m, launch="failed: the workspace was never trusted")
                return
            stop_evt.wait(3)


def write_box_wrapper(box: Path):
    script = (f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(Path(__file__).resolve()))} "
              f"box --box-dir {shlex.quote(str(box))} \"$@\"\n")
    atomic_write_text(box / "box", script, mode=0o700)


def cli_main(args) -> int:
    claude = shutil.which("claude")
    if not claude:
        sys.exit("The `claude` command (Claude Code) isn't on PATH. Install Claude Code, or use API mode.")
    for flag, value in (("--fro-limit", args.fro_limit), ("--crew-limit", args.crew_limit)):
        if value < 100_000:
            sys.exit(f"{flag} must be at least 100000 in --cli mode (Claude Code's smallest auto-compact window).")
    m = re.fullmatch(r"(\d+)m", args.crew_tick)
    if args.crew_tick != "0" and not (m and 1 <= int(m.group(1)) <= 59):
        # /loop asks an interactive question (cloud vs. this session) for intervals of 60 minutes or more,
        # which would stall a background session, so the tick stays under an hour.
        sys.exit("--crew-tick takes minutes from 1m to 59m (for example 20m), or 0 to turn it off")
    ws = Path(args.workspace).expanduser().resolve()
    ws.mkdir(parents=True, exist_ok=True)
    try:
        box = secure_dir(Path(args.box_dir).expanduser())
    except BoxError as e:
        sys.exit(str(e))
    mb = Mailbox(box)
    cfg = {
        "claude": claude, "workspace": str(ws), "box": str(box),
        "crew_model": CREW_MODEL, "crew_effort": args.crew_effort, "crew_limit": args.crew_limit,
        "crew_permission_mode": args.crew_permission_mode, "crew_tick": args.crew_tick,
        "fro_limit": args.fro_limit,
    }
    atomic_write_text(box / "launch.json", json.dumps(cfg, indent=1))

    old = [s for s in agents_json(claude)
           if s.get("cwd") == str(ws) and s.get("name") in CREW_NAMES and s.get("kind") != "interactive"]
    for s in old:
        print(f"Stopping {s['name']}'s session from an earlier run: {stop_member_session(mb, cfg, s['name'])}.")
    for m in CREW_NAMES:
        for suffix in ("", ".reply", ".handoff"):
            with contextlib.suppress(FileNotFoundError):
                mb.path(m, suffix).unlink()
        mb.save_state(m, dict(MEMBER_STATE, launch="starting"))
    write_box_wrapper(box)
    mb.history("=== new crew session ===")

    kickoff = FRO_CLI_KICKOFF.replace("<<BOX>>", str(box))
    if args.cli:
        kickoff += f" Then respond to the user's first message:\n\n{args.cli}"
    else:
        kickoff += (" Then introduce yourself to the user in two or three lines and get started on the SIEM: raise "
                    "the open questions that block planning, and draft PLAN.md.")
    fro_argv = [claude, "--name", "fro", "--model", FRO_MODEL, "--effort", args.fro_effort,
                "--append-system-prompt", fro_system_cli(str(ws), str(box)), f"--add-dir={box}",
                f"--allowedTools=Bash({box}/box *)", "--autocompact", str(args.fro_limit)]
    if args.fro_permission_mode:
        fro_argv += ["--permission-mode", args.fro_permission_mode]
    fro_argv += ["--", kickoff]

    stop_evt = threading.Event()
    threading.Thread(target=start_crew, args=(mb, cfg, stop_evt), daemon=True).start()
    print(f"Fro crew (CLI mode, no API key)\n"
          f"  Fro:   {FRO_MODEL}, effort {args.fro_effort}, interactive in this terminal\n"
          f"  crew:  3 x {CREW_MODEL}, effort {args.crew_effort}, background sessions "
          f"(permission mode: {args.crew_permission_mode or 'your default'})\n"
          f"  workspace: {ws}\n  mailboxes: {box}/crew-1, crew-2, crew-3\n"
          f"  watch a crew member from another terminal: claude attach crew-1   (claude agents lists them)\n"
          f"If Claude Code asks whether to trust the workspace folder, accept: the crew starts right after.\n",
          flush=True)
    time.sleep(1.5)

    previous = signal.signal(signal.SIGINT, lambda *_: None)  # Ctrl-C belongs to Fro's session, not this launcher
    try:
        rc = subprocess.call(fro_argv, cwd=ws)
    except OSError as e:
        print(f"could not start Fro: {e}")
        rc = 1
    finally:
        signal.signal(signal.SIGINT, previous)
        stop_evt.set()

    print("\nFro's session has ended.")
    stop_crew = True
    if sys.stdin.isatty():
        try:
            stop_crew = input("Stop the crew's background sessions? [Y/n] ").strip().lower() in ("", "y", "yes")
        except (EOFError, KeyboardInterrupt):
            stop_crew = True
    if stop_crew:
        for m in CREW_NAMES:
            print(f"  {m}: {stop_member_session(mb, cfg, m)}")
    else:
        print(f"The crew keeps running. Resume Fro with:  cd {shlex.quote(str(ws))} && claude --resume fro\n"
              f"Watch a member with:  claude attach crew-1   Stop one with:  claude stop <id from `claude agents`>")
    return rc


# --------------------------------------------------------------------------
# REPL
# --------------------------------------------------------------------------

HELP = """Commands:
  /status                 context load, tokens and estimated cost for every agent
  /rest <fro|crew-N|all>  rest an agent now (it writes a handoff note first)
  /approve ask|auto|deny  how run_command requests are approved
  /save                   save the session (also saved automatically)
  /help                   this help
  /quit                   save and exit (Ctrl-D works too)
Anything else is sent to Fro. Ctrl-C interrupts the current turn."""


def status_report(s: Session) -> str:
    rows = []
    total = 0.0
    for a in s.agents.values():
        t = a.totals
        total += t["cost"]
        rows.append(f"  {a.name:<7} {a.model:<18} {a.load_str():<44} tasks {a.tasks_done:<3} rests {a.rests:<3} "
                    f"req {t['requests']:<4} in {t['input']:,} / out {t['output']:,} / cache r {t['cache_read']:,} "
                    f"w {t['cache_write']:,}  ~${t['cost']:.2f}")
    rows.append(f"  estimated total: ${total:.2f}   (approval mode: {s.ws.approver.mode})")
    return "\n".join(rows)


def dashboard(s: Session) -> str:
    parts = [f"{a.name} {a.load_pct():.0f}%" for a in s.agents.values()]
    cost = sum(a.totals["cost"] for a in s.agents.values())
    return " · ".join(parts) + f" · est. ${cost:.2f}"


def handle_command(line: str, s: Session, fro: Captain) -> bool:
    """Handle a /command. Returns False to quit."""
    parts = line.split()
    cmd = parts[0].lower()
    if cmd in ("/quit", "/exit"):
        return False
    if cmd == "/help":
        print(HELP)
    elif cmd == "/status":
        print(status_report(s))
    elif cmd == "/save":
        s.save()
        s.ui.line("sys", f"saved to {s.state_file}", dim=True)
    elif cmd == "/approve":
        if len(parts) == 2 and parts[1] in ("ask", "auto", "deny"):
            s.ws.approver.mode = parts[1]
            s.ui.line("sys", f"approval mode: {parts[1]}", dim=True)
        else:
            print("usage: /approve ask|auto|deny")
    elif cmd == "/rest":
        who = parts[1] if len(parts) == 2 else ""
        targets = list(s.agents) if who == "all" else [who]
        if not all(t in s.agents for t in targets):
            print("usage: /rest fro|crew-1|crew-2|crew-3|all")
        else:
            try:
                for t in targets:
                    print(s.agents[t].rest("handoff", as_user=(t == "fro")))
            except KeyboardInterrupt:
                s.ui.line("sys", "rest interrupted", dim=True)
            s.save()
    else:
        print(f"unknown command {cmd}; /help lists commands")
    return True


def parse_args():
    here = Path(__file__).resolve().parent
    p = argparse.ArgumentParser(description="Fro (Claude Opus 5.5) and a crew of three Claude Opus 5.5 agents.")
    p.add_argument("--workspace", default=str(here / "siem_workspace"),
                   help="directory the agents build in (default: ./siem_workspace next to this script)")
    p.add_argument("--approve", choices=["ask", "auto", "deny"], default="ask",
                   help="approval for run_command: ask each time (default), auto-approve, or deny all")
    p.add_argument("--resume", action="store_true", help="resume the saved session without asking")
    p.add_argument("--fresh", action="store_true", help="ignore any saved session and start over")
    p.add_argument("--fro-effort", default="high", choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("--crew-effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])
    p.add_argument("--fro-limit", type=int, default=300_000, help="Fro's fatigue limit in context tokens")
    p.add_argument("--crew-limit", type=int, default=160_000, help="each crew member's fatigue limit in tokens")
    p.add_argument("--max-crew-steps", type=int, default=120, help="tool rounds per task before a wrap-up nudge")
    p.add_argument("--no-betas", action="store_true",
                   help="don't use beta features (server-side fallback, progress-update display, block binding)")
    p.add_argument("--verbose", action="store_true", help="print full crew debriefs")
    g = p.add_argument_group("CLI mode (Claude Code sessions, no API key)")
    g.add_argument("--cli", nargs="?", const="", default=None, metavar="PROMPT",
                   help="run Fro and the crew as Claude Code sessions talking through /dev/shm mailboxes; "
                        "the optional PROMPT is your first message to Fro")
    g.add_argument("--box-dir", default=DEFAULT_BOX_DIR, help="mailbox directory (default: /dev/shm/fro_crew)")
    g.add_argument("--crew-permission-mode", default="auto", choices=PERMISSION_MODES,
                   help="permission mode for the crew's background sessions (default: auto)")
    g.add_argument("--fro-permission-mode", default=None, choices=PERMISSION_MODES,
                   help="permission mode for Fro's session (default: your Claude Code default)")
    g.add_argument("--crew-tick", default="20m",
                   help="fallback interval (1m-59m) at which each crew member re-checks that it is "
                        "listening; 0 turns it off (default: 20m)")
    return p.parse_args()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "box":  # mailbox helper used by the Claude Code sessions
        sys.exit(box_main(sys.argv[2:]))
    args = parse_args()
    if args.cli is not None:
        sys.exit(cli_main(args))
    if anthropic is None:
        sys.exit("API mode needs the anthropic package (pip install anthropic). To use your Claude Code login "
                 "instead, run:  python3 fro.py --cli")
    ui = UI(verbose=args.verbose)
    root = Path(args.workspace).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    ws = Workspace(root, Approver(args.approve, ui), ui)
    client = anthropic.Anthropic(max_retries=3)  # credentials: ANTHROPIC_API_KEY or an `ant auth login` profile
    s = Session(args, ui, client, ws)

    crew = {}
    for n in CREW_NAMES:
        crew[n] = CrewMember(n, CREW_MODEL, crew_system(n, str(root)), FILE_TOOLS, args.crew_effort,
                             args.crew_limit, s)
    fro = Captain("fro", FRO_MODEL, fro_system_api(str(root)), CAPTAIN_TOOLS,
                  args.fro_effort, args.fro_limit, s, crew=crew)
    s.agents = {"fro": fro, **crew}

    if s.state_file.exists() and not args.fresh:
        resume = args.resume
        if not resume:
            try:
                resume = input(f"Found a saved session in {s.state_dir}. Resume it? [Y/n] ").strip().lower() in ("", "y", "yes")
            except EOFError:
                resume = False
        if resume and s.load():
            ui.line("sys", "session resumed", dim=True)

    print(f"Fro crew · captain: Fro ({FRO_MODEL}, effort {args.fro_effort}) · crew: 3 × {CREW_MODEL} "
          f"(effort {args.crew_effort})")
    print(f"workspace: {root} · command approval: {args.approve}"
          + ("" if s.betas else " · betas off"))
    print("Type a message to Fro. /help lists commands. Ctrl-C interrupts a turn, Ctrl-D quits.\n")

    try:
        while True:
            try:
                line = input("you › ").strip()
            except EOFError:
                print()
                break
            except KeyboardInterrupt:
                print()
                continue
            if not line:
                continue
            if line.startswith("/"):
                if not handle_command(line, s, fro):
                    break
                continue
            try:
                fro.user_turn(line)
            except (KeyboardInterrupt, Cancelled):
                s.cancel()
                fro.close_dangling("Interrupted by the user before this finished.")
                ui.line("sys", "turn interrupted")
            except (anthropic.AuthenticationError, anthropic.PermissionDeniedError, anthropic.CredentialsError) as e:
                fro._sanitize_tail()
                fro.close_dangling("Not executed: API error.")
                ui.line("sys", f"API credentials problem: {e}\n      Set ANTHROPIC_API_KEY, or run `ant auth login`.")
            except anthropic.BadRequestError as e:
                fro._sanitize_tail()
                fro.close_dangling("Not executed: API error.")
                ui.line("sys", f"the API rejected the request: {e}"
                               + ("" if args.no_betas else "\n      If a beta feature is unavailable to your "
                                                          "account, restart with --no-betas."))
            except anthropic.APIError as e:
                fro._sanitize_tail()
                fro.close_dangling("Not executed: API error.")
                ui.line("sys", f"API error: {type(e).__name__}: {e}")
            except TypeError as e:  # the SDK raises TypeError when no credentials can be resolved
                if "authentication" not in str(e):
                    raise
                fro._sanitize_tail()
                ui.line("sys", "No API credentials found. Set ANTHROPIC_API_KEY, or run `ant auth login`, "
                               "then try again.")
            finally:
                CANCEL.clear()
                s.save()
            ui.line("sys", dashboard(s), dim=True)
    finally:
        s.save()
        s.pool.shutdown(wait=False, cancel_futures=True)
        print(f"Session saved to {s.state_file}.\n{status_report(s)}")


if __name__ == "__main__":
    main()
