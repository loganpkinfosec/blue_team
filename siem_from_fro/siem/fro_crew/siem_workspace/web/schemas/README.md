# Log schemas (PLAN.md M15, D68)

A schema tells the SIEM how to recognise one sender's events and where the process-tree fields are in them.
It holds no detection and no verdicts: it only names fields. The server (`server/src/schema.c`) and the UI
(`web/schemas.js`) both read these files and **must evaluate them identically**. This file is the single spec for
both: if you change a rule here, change both implementations.

Files: `index.json` lists the schema files to load, in order. Each schema is one JSON file in this directory.
siemd loads them at start (it refuses to start if this directory or `index.json` is unreadable or malformed),
checks for changes at most once a second, and swaps a fully validated new set in atomically. At start a file
that fails validation is skipped (logged) and the others still load. A reload keeps the whole previous set (and
logs why) when `index.json` is unreadable or invalid, or when a file that loaded before now fails; a new file that
fails is just skipped. Removing a file from `index.json` removes its schema. Check your edits without starting anything: `server/build/siemd --check -c deploy/siemd.conf`
(run from the repo root) prints one line per schema file and exits non-zero if any file is bad.

## index.json

```json
{"schemas": ["linux-kp.json", "windows.json", "android.json", "ios.json"]}
```

Exactly one key, `schemas`: an array of at most 32 file names. A name is 6..64 bytes of `[A-Za-z0-9._-]`, does not
start with `.`, ends in `.json`, and is not `index.json`; no name may appear twice. Files must be regular files
(no symlinks) of at most 256 KiB.

## Detection order

For each event, schemas are tried **in index.json order**; the first **enabled** schema whose `detect` matches
wins. If none matches, the event's schema is unknown (no process tree). If two files have the same `id`, the first
one listed is loaded and the later one is skipped as an error. Disabled schemas are validated but never detect and
cannot be looked up by id.

## Schema file

Every object in a schema file accepts only the keys listed here: an unknown key, a wrong type or a value outside
its range makes the whole file invalid. JSON itself is strict (no duplicate keys, no comments, no trailing commas).
"path" below means a field path string (see Paths); a path that is "optional" may be omitted or `null`.

| key | type | rule |
|---|---|---|
| `format_version` | number | must be `1` |
| `id` | string | 1..64 of `[a-z0-9_-]`, unique |
| `version` | number | integer 1..2147483647; bump it when you change the file |
| `os` | string | 1..32 of `[a-z0-9_-]` (linux, windows, android, ios, ...) |
| `label` | string | 1..128 bytes, shown in the UI |
| `description` | string | optional, 1..4096 bytes, free text |
| `enabled` | bool | required |
| `detect` | cond | required |
| `event_type` | path | required: the field that names the event's kind |
| `host` | path | optional: the field that names the sending host. Events without it still detect; they group as "no host" |
| `process` | object | optional (no process tree without it) |
| `activity` | array | optional, at most 16 entries, each `kind` unique |
| `icons` | array | optional, at most 64 entries |
| `index_paths` | array of paths | optional, at most 16, unique. Mongo indexes the union over enabled schemas |

`process`:

| key | rule |
|---|---|
| `model` | `"chain"` (each exec event carries its ancestry, like kp.c's `tree`) or `"parent_link"` (each exec event names its own key and its parent's) |
| `exec_match` | cond, required: which events are process executions |
| `parts` | optional object, for events split over several lines: `group` (path, required: lines with the same value, per host, form one event), `index` (optional path: the line's position), `complete` (optional cond: the line that ends the event) |
| `chain` | object, required when model is chain: `path` (path to the ancestry array), `depth` (optional path inside a node), `order` (`"self_first"` default, or `"root_first"`), `root_reached` (optional path, on the exec event, of a bool: false when the sender stopped before the root, so the ancestry is partial) |
| `node` | object: `key` (path, required: the process's unique id), and optional paths `pid`, `ppid`, `name`, `image`, `user`, `uid`, `euid`, `auid`. With model chain they are relative to one element of the chain array; with parent_link they are relative to the event |
| `exec` | optional object: optional paths `time`, `filename`, `syscall`, `result`, `result_image` (the image the process runs after the exec, e.g. `"exe"` on kp.c's `started` line; used only from a line whose `result` is `true`, or from any line when `result` is not mapped; shown as "exe (after exec)" in the details of the focus process); `time_unit` (`"ns"` default, `"us"`, `"ms"`, `"s"`); `argv` (optional object: `path` required, `index` optional path, `join` `"none"` default or `"continue_last"`: when a line's argv starts at `index` = i, its first element continues element i of the previous line; the elements are concatenated); `exec_argv` (optional object, the same shape and rules as `argv`: the argv the process really ran with, when the sender reports it separately from the requested one); `result_detail` (optional array of at most 16 unique paths shown next to the result) |
| `parent_link` | `null`, or (required when model is parent_link) an object with `key` and `parent_key` (paths) |

The process's own key (the server's `SCHEMA_P_SELF_KEY`) is `parent_link.key` for model parent_link and `node.key`
for model chain.

`activity[i]`: `kind` (1..32 of `[a-z0-9_-]`), `match` (cond, required), `key` (path, required: the field holding
the same value as the process's `node.key`), `time` (optional path), `time_unit` (optional, `"ns"`, `"us"`, `"ms"` or `"s"`; default: `process.exec.time_unit`, else `"ns"`), `summary` (optional array of at most 32 paths
shown for the row).

`icons[i]`: `{"when": {"field": F, "basename_in": [...]}, "icon": I}` or the same with `prefix_in`: exactly one of
the two lists, 1..256 strings of 1..256 bytes. `F` is one of the `node` fields (`key`, `pid`, `ppid`, `name`, `image`,
`user`, `uid`, `euid`, `auid`). `basename_in` matches when the part of the field's string after its last `/` equals
an entry; `prefix_in` when the string starts with an entry. Icons are tried in order; the first match wins; none
means `unknown`. `I` is one of `shell`, `interpreter`, `network`, `system`, `kernel`, `container`, `package`,
`editor`, `unknown`. Icons are cosmetic: they say what a program is, never whether it is good or bad.

## Paths

A path names a field by its keys joined with `.`: `tree`, `EventData.ProcessGuid`, `ns.pid`.

- 1..256 bytes and 1..16 segments. Every segment is non-empty, contains no control byte (0x00–0x1f, 0x7f), and
  does not start with `$`. (Stored events never have keys that are empty, start with `$` or contain `.`.)
- A segment of digits only is an **array index**: `argv.0` is the first argv element. It has no leading zero
  (`0`, `7`, `12` are indexes; `07` is rejected) and at most 9 digits.
- Resolving walks the event one segment at a time:
  - on an **object**: the member with exactly that key (a digits-only segment also names an object member called,
    say, `"0"`). Only the object's own members count: in JS use `Object.prototype.hasOwnProperty.call`, never `in`
    or plain indexing, so `constructor`, `__proto__` or `toString` are found only if the event really has them.
  - on an **array**: a digits-only segment selects that element (missing if out of range); **any other segment is
    missing** (`argv.length` does not exist).
  - on anything else (string, number, bool, null): missing.
- A path never fans out over an array: `tree.uuid` resolves to nothing in a cond (use `tree.0.uuid`). As an
  `index_paths` entry it is still useful, because Mongo indexes every element's `uuid` (multikey).

## Conds

A cond is one JSON object of one of these shapes. Nothing else is a cond: any other key, or two of the operator
keys in one object, makes the file invalid.

| cond | true when |
|---|---|
| `{"all": [c, ...]}` | every child is true (1..256 children) |
| `{"any": [c, ...]}` | at least one child is true (1..256 children) |
| `{"not": c}` | the child is false |
| `{"path": P, "exists": true}` | P resolves to a value, **including `null`** |
| `{"path": P, "exists": false}` | P does not resolve |
| `{"path": P, "eq": V}` | P resolves to a value equal to V |
| `{"path": P, "in": [V, ...]}` | P resolves to a value equal to one of the Vs (1..256 values) |
| `{"path": P, "type": T}` | P resolves to a value of type T: `string`, `number`, `array`, `object`, `bool` or `null` |

- Nesting: the top cond is depth 1; each `all`/`any`/`not` child is one deeper; at most depth 16. At most 4096 cond
  objects in one file.
- `V` must be a string, number, bool or `null` (not an array or object). Strings are at most 1024 bytes and contain
  no NUL.
- Equality never converts between types: `"1"` ≠ `1`, `true` ≠ `1`, `null` equals only `null`.
  - strings: byte-for-byte (UTF-8), case-sensitive, no normalisation.
  - numbers: both sides as IEEE-754 doubles, compared with `==` (so `1` equals `1.0`; integers above 2^53 compare
    by their nearest double, the same in C and JS).
  - bools: same value.
- A missing path makes `eq`, `in` and `type` false and `exists:false` true; `not` simply inverts its child.
- Arrays and objects in the event never equal a `V`; use `type` or `exists` for them.
- The server sees events as stored (BSON). Numbers there may be int32, int64 or double: all are `number`. Any other
  stored type (dates, ids) is none of the six types and equals no `V`. If an event's bytes are malformed the server
  treats every cond as false.

## Worked example: a sender renames a field

Say a new kp build sends the parent ancestry as `"ancestry"` instead of `"tree"`, and the process id inside each
node as `"proc_uuid"` instead of `"uuid"`. Edit `linux-kp.json`:

1. In `process.chain`, change `"path": "tree"` to `"path": "ancestry"`.
2. In `process.node`, change `"key": "uuid"` to `"key": "proc_uuid"` (paths in `node` are relative to one chain
   element). The event-level `"uuid"` used by `activity[*].key` is unchanged, so leave those.
3. In `index_paths`, change `"tree.uuid"` to `"ancestry.proc_uuid"`.
4. Bump `"version"` (1 → 2).
5. Run `server/build/siemd --check -c deploy/siemd.conf` from the repo root. Expect
   `schema linux-kp.json: ok (linux-kp v2, ...)` and `schemas ok`.

A running siemd picks the file up within about a second (it compares the size, inode and mtime of `index.json`
and every listed file); if the new file is invalid it logs why and keeps serving the old version. If old and new
senders run side by side, copy the file to `linux-kp-v2.json` instead, give it a new `id`, make its `detect`
require the new field (`{"path": "ancestry", "type": "array"}` for execve lines), and list it **before**
`linux-kp.json` in `index.json` so it wins for new events.

## Templates

`windows.json`, `android.json` and `ios.json` are disabled templates that show where a parent_link sender's
fields go. Their field names are examples; replace them with what your agent really sends, then set
`"enabled": true`.
