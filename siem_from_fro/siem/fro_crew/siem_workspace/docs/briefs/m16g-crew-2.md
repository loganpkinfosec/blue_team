# M16-G crew-2 — wire crew-1's ensure retry into siemd's worker_tick (main.c)
Standing rules: docs/briefs/m16-common.md. File: server/src/main.c only.
crew-1 made api_worker_tick() (api.h) retry the D72 default-webhook ensure with backoff (5→60 s); siemd's worker_tick
is a no-op today. In worker_tick's siemd (#else) branch replace `(void)w; (void)final;` with crew-1's proposal:
    if (!w || w->idx != 0 || final) return;
    if (!w->c && mono_ms() >= w->next_try_ms) wdb_try_connect(w);
    api_worker_tick(w->c, mono_ms());
Check it against the real code (names, that worker_tick is actually called periodically in siemd mode and how often,
that wdb_try_connect honours its own backoff so a down Mongo cannot make worker 0 retry every tick, and that
api_worker_tick tolerates w->c == NULL). Adapt as needed; report anything that would block worker 0 for long.
Done: make all clean, make test ALL TESTS PASSED, verify-hardening passes, `server/build/siemd -c deploy/siemd.conf --check`
ok (run from repo root). Do NOT start siemd. Debrief: the diff + the tick period + worst-case block on worker 0.
