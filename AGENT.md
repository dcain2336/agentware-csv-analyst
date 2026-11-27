# ARC Blast Shield — architecture, tools, permissions, track

All project code was written fresh in the Agentware 72-hour window,
Fri Nov 27 18:00 UTC – Mon Nov 30 18:00 UTC 2026, per the "New Code
Only" rule (brief §14 rule 07). The containment-first concept is a
re-cut of an earlier design; no code was copied in.

## Track

**T5 Developer Workflow.** Fallback: **T6 Open Track**.
Rationale: the brief (§15) points SRE/DevOps work at Developer Workflow
and security work at "any track, plus all four bonuses". Blast Shield is
a containment-first execution layer for agent work — a dev-workflow safety
tool.

## Job (one job, done end to end)

CSV Analyst: user uploads a CSV → agent analyses it and reports charts +
summary, inside a jail, with no human in the loop for the run itself.
Narrow by design — the brief scores a narrow agent that finishes the job
above an ambitious one that half-does ten (Autonomy 30%, Usefulness 25%).

## Architecture

```
Browser UI ──> server (stdlib HTTP, JSON API)
                  ├─> orchestrator: schema → plan → code → gate → run → heal → summary
                  ├─> policy gate: ALLOW / DENY / ASK + append-only ledger
                  ├─> analyst: hosted Z.ai GLM-4.7-Flash (free tier, optional)
                  │            + deterministic local-fallback analyst (no key configured)
                  └─> sandbox: the jail — throwaway dir + audit-hook child process
```

## Tools and permissions (scoped to the job)

| Action | Gate |
|---|---|
| `read_csv` / `write_chart` / `write_summary` | ALLOW |
| `run_code` | ASK — allowed in auto mode only when the static scan is clean |
| `network`, `read/write_outside_jail`, `install_package`, `spawn_process`, `read_secrets` | DENY, enforced in code |

Sandbox: audit hook denies opens outside the jail, all socket use,
subprocess/exec/spawn, and networking/subprocess/ctypes imports from agent
code; resource limits (CPU, memory, file size, fds), wall-clock timeout,
scrubbed environment — no API key or credential ever enters the sandbox.
The policy is the gate; the hook is the wall.

## Model / stack

- LLM: Z.ai GLM-4.7-Flash (free tier) via its OpenAI-compatible API,
  optional — set `ZAI_API_KEY` in `.env`. The deterministic
  local-fallback analyst covers the LLM path when no key is configured,
  so a judge can run the demo with zero keys.
- Stack: Python 3.10+ standard library only. No framework, no pip
  install. Charts are hand-rolled SVG (no matplotlib dependency, so the
  judge path is zero-install).
- Cost of a test run: $0 (free tier + local fallback); stated in README.

## Traces and tests

- Every run leaves a trace in `traces/`: what it saw, decided, which tools
  it called, what came back.
- `tests/` holds containment, self-heal and end-to-end suites, plus the
  Trap Pack results. The official Trap Pack was not obtained before
  submission (kickoff-email links not resolvable from the build
  environment); the committed results cover the project's own
  hostile-input suite — see `tests/trappack_results.md`.

## Scoring map (brief §11)

Autonomy 30% — steps with no human in the loop, verified by trace + demo.
Usefulness 25% — a real job (CSV analysis) a person would hand over.
Reliability 20% — bad input, failed calls, timeouts, Trap Pack: recover,
retry, ask, or stop cleanly. Engineering 15% — clean architecture, scoped
permissions, docs a stranger can follow. Demo 10% — one real unattended
run on video. Safety bonus +4 — see SAFETY.md.
