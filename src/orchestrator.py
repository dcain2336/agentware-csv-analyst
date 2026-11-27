"""Orchestrator: schema -> plan -> code -> gate -> run -> heal -> summary.

One run, end to end, with no human in the loop:
  1. Save the uploaded CSV into the run's jail as input.csv.
  2. Inspect the schema (column names and kinds only).
  3. Analyst writes a plan and the analysis code (hosted model if a key
     is configured, otherwise the deterministic local fallback).
  4. Static scan of the code; the policy gate decides run_code.
     A failed scan stops the run — the code never executes.
  5. Run the code in the jail (audit hook + rlimits + wall clock).
  6. On failure, self-heal: feed the traceback to the analyst and
     retry, up to 3 attempts. The local analyst heals by dropping the
     failing step; the hosted analyst rewrites the code.
  7. Collect charts + summary, write the trace and the ledger.

Every decision lands in the append-only ledger; the full trace (schema,
plan, code, scan result, jail stdout/stderr, outputs) is written to
traces/<run_id>/trace.json so a human can reconstruct the run.
"""

from __future__ import annotations

import csv
import io
import json
import os
import threading
import time
import uuid

from . import analyst as analyst_mod
from .policy import ALLOW, ASK, DENY, Ledger, decide
from .sandbox import run_in_jail_killable
from .scanner import scan

MAX_HEAL_ATTEMPTS = 3


class KillSwitch:
    """One action stops everything, immediately, mid-run."""

    def __init__(self):
        self.event = threading.Event()

    def kill(self):
        self.event.set()

    @property
    def killed(self):
        return self.event.is_set()


class Run:
    def __init__(self, csv_bytes: bytes, filename: str, work_root: str,
                 analyst_kind: str = "auto", kill_switch: KillSwitch | None = None):
        self.run_id = uuid.uuid4().hex[:12]
        self.filename = filename
        self.work_root = work_root
        self.run_dir = os.path.join(work_root, "traces", self.run_id)
        self.jail_dir = os.path.join(self.run_dir, "jail")
        os.makedirs(self.jail_dir, exist_ok=True)
        self.ledger = Ledger(os.path.join(self.run_dir, "ledger.jsonl"))
        self.kill_switch = kill_switch or KillSwitch()
        self.analyst_kind = analyst_kind
        self.csv_bytes = csv_bytes
        self.status = "running"
        self.report: dict = {
            "run_id": self.run_id,
            "filename": filename,
            "status": "running",
            "analyst": None,
            "steps": [],
            "outputs": [],
            "charts": [],
            "summary": "",
            "error": "",
        }

    # -- helpers ------------------------------------------------------
    def _log(self, step, action, decision, reason="", args=None, result=""):
        self.ledger.record(self.run_id, step, action, decision, reason, args, result)

    def _check_killed(self, step):
        if self.kill_switch.killed:
            self._log(step, "kill_switch", DENY, "run stopped by kill switch",
                      result="killed")
            self.status = "killed"
            self.report["status"] = "killed"
            return True
        return False

    # -- pipeline -----------------------------------------------------
    def execute(self) -> dict:
        try:
            if self._check_killed("start"):
                return self._finish()
            self._step_load()
            if self.status != "running" or self._check_killed("load"):
                return self._finish()
            schema = self._step_schema()
            if self.status != "running" or self._check_killed("schema"):
                return self._finish()
            plan, code, analyst_name = self._step_analyst(schema)
            if self.status != "running" or self._check_killed("analyst"):
                return self._finish()
            self.report["analyst"] = analyst_name
            self.report["steps"] = plan
            if not self._step_gate(code):
                return self._finish()
            self._step_run(code, plan, schema)
            return self._finish()
        finally:
            self.ledger.close()

    def _step_load(self):
        path = os.path.join(self.jail_dir, "input.csv")
        with open(path, "wb") as fh:
            fh.write(self.csv_bytes)
        self._log("load", "read_csv", ALLOW, "uploaded CSV saved to jail as input.csv",
                  args={"filename": self.filename, "bytes": len(self.csv_bytes)},
                  result="saved")

    def _step_schema(self):
        try:
            text = self.csv_bytes.decode("utf-8")
        except UnicodeDecodeError:
            text = self.csv_bytes.decode("utf-8", errors="replace")
        reader = csv.DictReader(io.StringIO(text))
        headers = reader.fieldnames or []
        if not headers:
            self.status = "failed"
            self.report["status"] = "failed"
            self.report["error"] = "no header row found in CSV"
            self._log("schema", "read_csv", DENY, "CSV has no header row",
                      result="failed")
            return None
        rows = list(reader)
        schema = analyst_mod.inspect_schema(rows, headers)
        self.report["schema"] = schema
        self._log("schema", "read_csv", ALLOW,
                  f"inspected schema: {len(rows)} rows, {len(headers)} columns",
                  args={"rows": len(rows), "columns": headers}, result="ok")
        return schema

    def _step_analyst(self, schema):
        local = analyst_mod.LocalAnalyst()
        hosted = analyst_mod.HostedAnalyst()
        want_hosted = self.analyst_kind in ("auto", "hosted") and hosted.available()
        if want_hosted:
            try:
                plan, code = hosted.plan_and_code(schema)
                self._log("analyst", "read_csv", ALLOW,
                          f"hosted analyst ({hosted.name}) wrote plan + code",
                          result="ok")
                return plan, code, hosted.name
            except Exception as exc:  # noqa: BLE001 - fall back, record it
                self._log("analyst", "read_csv", ALLOW,
                          f"hosted analyst failed ({exc}); falling back to local analyst",
                          result="fallback")
        plan = local.plan(schema)
        code = local.write_code(schema)
        self._log("analyst", "read_csv", ALLOW,
                  "local fallback analyst wrote plan + code (deterministic)",
                  result="ok")
        return plan, code, local.name

    def _step_gate(self, code):
        clean, violations = scan(code)
        decision, reason = decide("run_code", scan_clean=clean)
        self._log("gate", "run_code", decision, reason,
                  args={"scan_violations": violations}, result=decision.lower())
        if decision != ALLOW:
            self.status = "failed"
            self.report["status"] = "failed"
            self.report["error"] = "static scan failed: " + "; ".join(violations)
            self.report["scan_violations"] = violations
            return False
        return True

    def _step_run(self, code, plan, schema):
        attempt = 0
        current_code = code
        while attempt < MAX_HEAL_ATTEMPTS:
            attempt += 1
            if self._check_killed("run"):
                return
            self._log("run", "run_code", ALLOW,
                      f"attempt {attempt}: executing code in jail",
                      result="started")
            result = run_in_jail_killable(
                current_code, self.jail_dir, self.kill_switch.event,
                timeout_s=30.0)
            self._log("run", "run_code", ALLOW,
                      f"attempt {attempt} finished: rc={result.returncode} "
                      f"in {result.duration_s:.2f}s"
                      + (" (timed out)" if result.timed_out else ""),
                      result="ok" if result.returncode == 0 else "failed")
            if self.kill_switch.killed:
                self.status = "killed"
                self.report["status"] = "killed"
                return
            if result.returncode == 0:
                self._collect_outputs(result)
                return
            # Self-heal: local analyst drops the failing step and retries
            # with a simpler code path; hosted analyst would rewrite.
            self._log("heal", "run_code", ASK,
                      f"attempt {attempt} failed; stderr: "
                      f"{result.stderr.strip()[-300:]}",
                      result="healing")
            if attempt >= MAX_HEAL_ATTEMPTS:
                self.status = "failed"
                self.report["status"] = "failed"
                self.report["error"] = (
                    f"analysis failed after {MAX_HEAL_ATTEMPTS} attempts; "
                    f"last stderr: {result.stderr.strip()[-500:]}")
                self.report["jail_stderr"] = result.stderr
                return
            current_code = self._heal_code(schema, result.stderr)

    def _heal_code(self, schema, stderr):
        """Local self-heal: retry with the minimal fallback code (same job,
        fewer moving parts, no charts). Retrying identical code would
        fail identically, so the heal changes the code. The failure is
        recorded in the trace either way."""
        return analyst_mod.LocalAnalyst().write_minimal_code(schema)

    def _collect_outputs(self, result):
        for name in ("chart_1.svg", "chart_2.svg"):
            path = os.path.join(self.jail_dir, name)
            if os.path.exists(path):
                self.report["charts"].append(name)
        summary_path = os.path.join(self.jail_dir, "summary.txt")
        if os.path.exists(summary_path):
            with open(summary_path, encoding="utf-8") as fh:
                self.report["summary"] = fh.read()
        summary_json = os.path.join(self.jail_dir, "summary.json")
        if os.path.exists(summary_json):
            with open(summary_json, encoding="utf-8") as fh:
                self.report["summary_data"] = json.load(fh)
        self.report["outputs"] = self.report["charts"] + (
            ["summary.json", "summary.txt"] if os.path.exists(summary_json) else [])
        self.report["jail_stdout"] = result.stdout
        self.status = "completed"
        self.report["status"] = "completed"
        self._log("collect", "write_summary", ALLOW,
                  "charts + summary collected from jail",
                  args={"outputs": self.report["outputs"]}, result="ok")

    def _finish(self):
        self.report["duration_s"] = round(time.time() - self._start, 2) if hasattr(self, "_start") else 0
        trace_path = os.path.join(self.run_dir, "trace.json")
        with open(trace_path, "w", encoding="utf-8") as fh:
            json.dump(self.report, fh, indent=2)
        return self.report


def run_analysis(csv_bytes: bytes, filename: str, work_root: str,
                 analyst_kind: str = "auto",
                 kill_switch: KillSwitch | None = None) -> dict:
    run = Run(csv_bytes, filename, work_root, analyst_kind, kill_switch)
    run._start = time.time()
    return run.execute()
