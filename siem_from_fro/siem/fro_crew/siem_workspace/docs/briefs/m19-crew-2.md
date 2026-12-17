# M19-H — restore the m17-target harness secrets (crew-2)

M19 (see PLAN.md) needs the disposable target again. Fro's target-up.sh failed: docker build can't find
/dev/shm/fro_crew/crew-2-m17/target/authorized_keys (you deleted harness secrets in M17-Z, correctly).

Objective: regenerate ONLY throwaway test material so `target-up.sh` builds and the harness (env.sh, run.sh,
inventory.ini, group_vars, vault pass file if any) can run the playbook against 127.0.0.1:42932 again.
New keys, new passwords; nothing reused, nothing written into the repo workspace (keep all of it under
/dev/shm/fro_crew/crew-2-m17). You have no docker: do not build; tell Fro when target-up.sh is ready.
Don't change target-up.sh semantics (only m17-* objects). Files owned: /dev/shm/fro_crew/crew-2-m17/** only.

Done = list of files you created, a dry check (e.g. `docker build` context files all present per Dockerfile,
`ssh -G` with the harness config), and the one line crew-1 should use to run the playbook + ssh into the target.
crew-1 will run M19's playbook tests with it; after M19, delete the secrets again (M19-Z later).
