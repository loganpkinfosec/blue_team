# M16-S pending schema edit (apply at the next siemd restart)

Apply only once the siemd built on or after 2026-12-17 10:22 is running: the older validator rejects
`process.exec.result_image` as an unknown key (it would log the error and keep serving version 1).
web/schemas.js already accepts the key.

File: `web/schemas/linux-kp.json`, two changes, in one save:

```diff
-  "version": 1,
+  "version": 2,
```
(the top-level `version`, not `format_version`, which stays 1)

```diff
       "result": "started",
+      "result_image": "exe",
       "result_detail": ["reason", "latency_ns", "waited_ns", "argv_match", "started_late", "dirfd_path", "argv_status"]
```
(inside `process.exec`)

Check: `server/build/siemd --check -c deploy/siemd.conf` should print `schema linux-kp.json: ok (linux-kp v2, ...)` and `schemas ok`.
Effect: the process tree's details panel shows "exe (after exec)" for the focus process of a started exec.
