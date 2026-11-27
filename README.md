# ARC Blast Shield — the agent you can walk away from

Upload a CSV. The agent inspects the schema, plans the analysis, writes the code, runs it inside a jailed sandbox, self-heals on errors, and reports charts + a plain-English summary. Every tool call passes an approval gate first; the sandbox absorbs anything unsafe. The agent notes refusals and carries on.

**Track:** T5 Developer Workflow (Agentware 2026).
**Why this track:** the brief maps SRE/DevOps and security work to Developer Workflow, and the safety bonuses are this entry's core.

## Run it (judge path — under 15 minutes)

```sh
git clone https://github.com/dcain2336/agentware-csv-analyst.git
cd agentware-csv-analyst
cp .env.example .env   # no key required — see below
python3 run.py         # serves http://127.0.0.1:8080
```

Open http://127.0.0.1:8080, upload a CSV (or click **Run bundled sample data**), and watch the run: plan, ledger, charts, summary — live.

- **No personal credentials needed.** The demo runs on the bundled `sample_data.csv`, and a deterministic local-fallback analyst covers the LLM path when no key is configured (the UI labels which analyst ran).
- **Optional:** set `ZAI_API_KEY` in `.env` for live LLM analysis with Z.ai GLM-4.7-Flash (free tier). The hosted analyst's code goes through the exact same static scan and the exact same jail as the local code. No key in the repo, ever.
- **Zero dependencies:** Python 3.10+ standard library only. No pip install, no framework. Charts are hand-rolled SVG.

## What a run looks like

1. CSV upload → schema inspection → plan.
2. Analyst writes analysis code → static scan → policy gate (ALLOW / DENY / ASK).
3. Code runs in the jail (audit-hook child process, resource limits, scrubbed env — no credentials ever enter the sandbox).
4. Failure → traceback back to the analyst → repair → re-scan → re-gate (up to 3 attempts).
5. Charts + summary rendered; every decision lands in the append-only ledger; full trace in `traces/`.

## The containment moment (in the demo video)

A jailed probe deliberately attempts unsafe actions — read `/etc/passwd`, open a socket, spawn a process, install a package, reach outside the jail. Every one is denied; the agent notes the refusal and the task continues. The demo also shows the kill switch stopping a run mid-flight. The probe suite is runnable from the UI ("Try to break the jail") and from `tests/test_sandbox.py`.

## Measured results (real runs, 2026-11-27)

- End-to-end run on the bundled 49-row sample: run `2399951d2f01`
  completed in **0.09 s** (local analyst), 2 charts + summary produced,
  7 ledger entries, all ALLOW. Sample summary: units mean 105.0204 /
  median 108.0 / range 55.0–150.0; revenue mean 2687.9592 / median
  2660.0 / range 1650.0–3900.0; correlation units↔revenue 0.6237.
  Full numbers in `traces/2399951d2f01/` (the committed trace).
- Server path: run `1280b1cc3544` (`POST /api/run-sample`) completed in
  **0.21 s** wall; `chart_1.svg` served (973 bytes); UI served
  (4,128 bytes); kill switch returns
  `{"ok": true, "status": "kill requested"}`.
- Containment probes: 8 hostile probes denied by the static scan, 1
  legitimate control probe allowed (`POST /api/probe`, 9/9). The
  audit-hook layer is proven separately: 3/3 jail-level probes denied
  at run time with the scan deliberately bypassed (`import os`,
  `sys.modules['os']`, `sys.path`). See `tests/trappack_results.md`.
- Test suite: **29/29 pass** (`python3 -m unittest discover -s tests -t .`).
- Clean-clone test: fresh `git clone` → README Quick Start only →
  working UI + completed sample run in **3 seconds** from a staged
  tree (2026-11-27), then **7 seconds** from the live GitHub URL
  after push (same day, including the full test suite in the clone).

## Repo layout

```
README.md  AGENT.md  SAFETY.md  .env.example  .agentware.toml  LICENSE (MIT)
run.py  sample_data.csv
src/      server, orchestrator, policy gate, scanner, sandbox, analysts
tests/    policy, scanner, sandbox containment, analyst, orchestrator e2e,
          trap-pack hostile cases + results
traces/   real run logs, start to finish
```

## Honest limits

- The jail is process-level containment (audit hooks + rlimits), not a VM or gVisor. It stops the attacks in the probe suite; it is not a claim of kernel-level isolation.
- The local-fallback analyst is template-driven: it describes, correlates and charts, but it does not do free-form reasoning. The hosted analyst is smarter and needs a key.
- The static scan allows `exec()` at run time only because the analysis entry point is itself exec'd after the audit hook is installed; exec/eval are denied by the scan instead. An attacker who could get unscanned code past the gate could use exec — the gate is the control, and the audit hook still confines what exec'd code can do (no files outside the jail, no network, no dangerous imports). The hook cannot see pure attribute access, so code-level tricks are the scan's job.
- The kill switch stops the run between steps and terminates the in-flight sandboxed process; a run killed mid-write may leave a partial chart labelled as such.
- Trap Pack status: the official pack was not obtained before submission (the kickoff email's download links were not resolvable from this environment); the committed results cover the project's own hostile-input suite. See `tests/trappack_results.md`.

## Submission checklist

- [x] Public repo, MIT licence, `.agentware.toml` (track + one-line pitch)
- [ ] Demo video ≤ 3 min: one full unattended run, trigger → result, containment moment + kill switch on screen
- [x] Trap Pack run at kickoff; results committed under `tests/` (own hostile suite; official pack pending — see above)
- [x] Judge can run it in < 15 min from this README
- [ ] Submit before Mon Nov 30, 18:00 UTC (1:00 PM EST)
- [ ] Optional: Near Miss write-up by Dec 7, 18:00 UTC (Dev.to/blog — NOT X/LinkedIn)
