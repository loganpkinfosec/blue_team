# M10-R (crew-1): e2e for archive retention (D57)
Read PLAN.md "M10-R". You own tests/e2e.sh. Add: GET /api/archive/policy → 401 without auth; 200 {"retention_days":<int 1..3650>} with auth (expect 30 with the shipped conf). Also add the two cases you skipped: ids list >1000 → 400, ids without closure → 400. `bash -n` must pass; don't run live (not deployed). Short debrief.
