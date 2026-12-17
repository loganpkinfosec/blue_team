# M15-A crew-3 — process tree modal + browser schema detection
Read docs/briefs/m15-common.md first.

Objective: implement D70 and the browser half of D68 (as amended by the Q-M15 decisions).

You own (create or edit only these):
- web/schemas.js (new):
  - fetch web/schemas/index.json and each file; validate per crew-1's web/schemas/README.md spec (skip bad files with
    a console warning);
  - the cond evaluator (identical semantics to the C one);
  - detect(body) → schema|null;
  - assemble(schema, response) → tree model: reassemble parts by group/index, join argv per "continue_last", merge
    chain nodes by key, attach activity by key, and keep exec results and the truncated, host_scoped and
    root_reached flags.
- web/proctree.js (new): the modal renderer.
- web/index.html: a <dialog id="pt-dialog">, inline SVG <symbol> icons (shell, interpreter, network, system,
  kernel, container, package, editor, unknown — draw them yourself), and script tags.
- web/style.css.
- web/app.js: entry points and route only.
- web/mock.js: a mock /api/proctree built from crew-1's tests/fixtures/linux_kp/ (until those exist, use your own
  small kp-shaped fixture, then switch).
- Your harness under /dev/shm/fro_crew/crew-3-uitest/ (the Marionette approach; see your memory and the existing
  m13*.sh / live*.sh there).

Do NOT edit web/schemas/*.json; crew-1 owns them. If the format needs a change, tell Fro.

Contracts:
- API: PLAN.md D69. Mock exactly that response shape, including truncated and host_scoped.
- Event rows will carry "schema":"linux-kp"|null from the server (crew-2). Use it when present; detect in the
  browser as the fallback.

UI (PLAN.md D70 + decisions):
- Entry points: a "Process tree" button and an OS badge on endpoint Data-tab rows and on the #event/<id>
  drill-down, and in the alert detail when the alert's event is endpoint.
  - The button shows only when the schema has a process model and the line is an exec or activity line.
- Route #tree/<eventid> (no slash after #, matching the existing router):
  - opens the modal over the current view;
  - closing it returns to the previous hash;
  - it works on reload and when it arrives from an email link.
- Modal:
  - about 95vw × 90vh; Esc closes; focus trapped and restored;
  - left-to-right tree in SVG built with createElementNS; root on the left;
  - ancestry to the focus expanded and the focus outlined;
  - siblings collapsed into "+N more"; descendants expandable;
  - pan (drag), zoom (wheel and + / − / Fit buttons), keyboard navigation between nodes (arrows), Enter opens details.
- Node: icon (from the schema's icons rules), comm, pid, user, short exe.
  - The exec result is plain neutral text ("not started (timeout)", "started late"). No red/green verdict coloring.
- Details side panel:
  - every node field, the full reassembled argv (and exec_argv when it differs, shown as plain fact), filename,
    syscall, exec result, ts and uuid (shortened in the UI, full on copy);
  - copy buttons reuse the existing M11 IOC copy helper;
  - activity tabs per schema kind with counts and time order; each row links to #event/<id>.
- Banners:
  - "Partial tree" when truncated or root_reached:false;
  - "Host unknown — showing whole webhook" when host_scoped:false;
  - "Incomplete exec" when the complete line is missing.
- Performance: render 1000 nodes smoothly. Lay out once, transform on pan/zoom, and lazy-render collapsed subtrees.
- Look: match the existing site style (--accent blue, existing fonts); readable contrast (≥ 4.5:1 for text).

Verify:
- mock-mode harness runs (open from a row, from the drill-down and from an alert; the #tree deep link; reload; Esc;
  pan/zoom; expand "+N"; details panel; copy; activity tab links; banners);
- a parity test of the JS cond evaluator against the same cases crew-1 uses (read tests/schema_test.c or
  README.md examples);
- no innerHTML (grep);
- report pass/fail counts.
