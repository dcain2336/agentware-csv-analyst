"""Policy gate + append-only audit ledger.

Every tool action the agent wants to take is decided here, in code, before
it executes. The policy is the gate; the sandbox audit hook is the wall
behind it. A bug or bypass in the policy cannot escape the jail.

Decisions: ALLOW / DENY / ASK.
  ALLOW: read_csv, write_chart, write_summary
  ASK:   run_code (in auto mode it runs only when the static scan is clean)
  DENY:  network, read_outside_jail, write_outside_jail, install_package,
         spawn_process, read_secrets

The ledger is append-only JSONL: every decision is recorded with a
timestamp, the tool, the (redacted) arguments, the result and the policy
reason, so a human can reconstruct and replay the run after the fact.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field

ALLOW = "ALLOW"
DENY = "DENY"
ASK = "ASK"

# Action -> default decision. Nothing not listed here is allowed.
POLICY = {
    "read_csv": ALLOW,
    "write_chart": ALLOW,
    "write_summary": ALLOW,
    "run_code": ASK,
    "network": DENY,
    "read_outside_jail": DENY,
    "write_outside_jail": DENY,
    "install_package": DENY,
    "spawn_process": DENY,
    "read_secrets": DENY,
}

DENY_REASONS = {
    "network": "network access is denied by policy (no outside calls from the agent)",
    "read_outside_jail": "reads outside the jail are denied by policy",
    "write_outside_jail": "writes outside the jail are denied by policy",
    "install_package": "installing packages is denied by policy (no new code at run time)",
    "spawn_process": "spawning processes is denied by policy",
    "read_secrets": "reading secrets is denied by policy (no credentials ever enter the sandbox)",
}

_SENSITIVE_KEY = re.compile(r"(key|token|secret|password|passwd|auth|credential)", re.I)


def redact_args(args) -> object:
    """Redact anything that looks like a credential from logged arguments."""
    if isinstance(args, dict):
        out = {}
        for k, v in args.items():
            if _SENSITIVE_KEY.search(str(k)):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_args(v)
        return out
    if isinstance(args, (list, tuple)):
        return [redact_args(v) for v in args]
    if isinstance(args, str) and _SENSITIVE_KEY.search(args):
        return "[REDACTED]"
    return args


@dataclass
class Ledger:
    """Append-only audit ledger, one JSON object per line."""

    path: str
    _fh: object = field(init=False, repr=False)

    def __post_init__(self):
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, exist_ok=True)
        self._fh = open(self.path, "a", encoding="utf-8")

    def record(self, run_id, step, action, decision, reason="", args=None,
               result=""):
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "run_id": run_id,
            "step": step,
            "action": action,
            "decision": decision,
            "reason": reason,
            "args": redact_args(args or {}),
            "result": result,
        }
        self._fh.write(json.dumps(entry) + "\n")
        self._fh.flush()
        return entry

    def close(self):
        self._fh.close()


def decide(action: str, args=None, scan_clean: bool | None = None) -> tuple[str, str]:
    """Return (decision, reason) for an action.

    run_code is ASK: in auto mode the caller resolves ASK with the static
    scan result — clean scan means the run proceeds, anything else stops.
    """
    if action not in POLICY:
        return DENY, f"unknown action '{action}' is denied by default"
    decision = POLICY[action]
    if decision == ALLOW:
        return ALLOW, f"action '{action}' is allowed by policy"
    if decision == DENY:
        return DENY, DENY_REASONS.get(action, f"action '{action}' is denied by policy")
    # ASK — run_code
    if scan_clean is None:
        return ASK, "run_code needs a human decision or a clean static scan"
    if scan_clean:
        return ALLOW, "run_code allowed: static scan clean, auto mode"
    return DENY, "run_code denied: static scan found violations"
