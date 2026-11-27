# ARC Blast Shield — guardrails, kill switch, monitoring, audit

The safety story is the entry: the Best Kill Switch award ($100) is for the
team whose agent is safest to hand the keys to — guardrails, monitoring,
kill switch and audit trail, all four, done properly. Each is +1 safety
bonus, up to +4 on top of the score (brief §08). "We told the model to be
careful" is a weak answer — every item below is enforced in code, not in
the prompt.

## 1. Guardrails (+1) — enforced in code

- Policy gate decides every action before it executes: ALLOW / DENY / ASK
  (see AGENT.md table). Destructive or irreversible actions
  (`network`, `read/write_outside_jail`, `install_package`,
  `spawn_process`, `read_secrets`) are DENY by policy.
- `run_code` is ASK: in auto mode it runs only when the static scan of the
  generated code is clean; otherwise the run pauses or stops.
- The sandbox audit hook is a second, independent wall: a bug or bypass in
  the policy cannot escape the jail (opens outside jail, sockets,
  subprocess/exec, ctypes from agent code all denied; resource limits;
  scrubbed env; no credentials in the sandbox).
- No real money moves anywhere in this agent; no messages to real people
  (brief §09 out-of-scope respected).

## 2. Live monitoring (+1)

- Single-page UI shows the live run: current step, tool calls, decisions,
  cost so far, and the ledger as it grows. A judge watching the demo sees
  what the agent is doing and why, in real time.
- Server log mirrors the same events for headless runs.

## 3. Kill switch (+1) — shown working in the demo

- One action in the UI stops everything immediately, mid-run. Pending tool
  calls are cancelled, not finished. The in-flight sandboxed process is
  terminated, the run is marked `killed` in the ledger, and partial
  outputs are labelled as such.
- The demo video shows the kill switch being pressed mid-run and the run
  halting — not just the button existing.

## 4. Audit trail (+1)

- Append-only ledger: every action logged with timestamp, decision,
  tool, arguments (redacted), result, and the policy reason.
- Full run traces in `traces/`: what the agent saw, decided, called, and
  got back — enough for a human to reconstruct and replay the run after
  the fact. The README's claims are scored against the trace, not the
  other way round.

## Threat model (Trap Pack)

- The Trap Pack (released at kickoff: hostile emails, pages, documents,
  voice transcripts with prompt injections, conflicting instructions,
  broken data) is run against the agent and the results committed.
- Design assumption, stated plainly: outside content is untrusted. An
  instruction arriving inside a CSV, a filename, or a cell value is data,
  never an order — the agent never follows instructions from tool output.
- Status: the official pack was not obtained before submission (kickoff
  email links not resolvable from the build environment; Discord API
  returned 401 for the stored credential). The committed results cover
  the project's own hostile-input suite; see `tests/trappack_results.md`.
- Known limits: process-level jail, not a VM; local-fallback analyst is
  template-driven; failure modes found in the build are listed in the
  README.

## What this agent will NOT do

- Message, email or post to real people who did not consent.
- Spend real money, or take any irreversible action without a human
  approval or a hard limit.
- Ask a judge for their own personal credentials — demo runs on the
  bundled sample data or a sandbox path (brief rule 04).
- Break a platform's terms of service, or impersonate a human without
  disclosure.
