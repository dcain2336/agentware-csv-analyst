"""Orchestrator end-to-end tests on the bundled sample data."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.orchestrator import KillSwitch, run_analysis

ROOT = os.path.join(os.path.dirname(__file__), "..")


class TestEndToEnd(unittest.TestCase):
    def test_sample_data_completes(self):
        with open(os.path.join(ROOT, "sample_data.csv"), "rb") as fh:
            data = fh.read()
        with tempfile.TemporaryDirectory() as tmp:
            report = run_analysis(data, "sample_data.csv", tmp, analyst_kind="local")
            self.assertEqual(report["status"], "completed", report.get("error"))
            self.assertEqual(report["analyst"], "local-fallback")
            self.assertTrue(report["summary"])
            self.assertIn("chart_1.svg", report["charts"])
            self.assertIn("chart_2.svg", report["charts"])
            summary = report["summary_data"]
            self.assertEqual(summary["rows"], 49)
            self.assertIn("units", summary["columns"])
            self.assertIn("correlation", summary)
            # trace + ledger were written
            trace = os.path.join(tmp, "traces", report["run_id"], "trace.json")
            ledger = os.path.join(tmp, "traces", report["run_id"], "ledger.jsonl")
            self.assertTrue(os.path.exists(trace))
            self.assertTrue(os.path.exists(ledger))
            with open(ledger) as fh:
                entries = [json.loads(l) for l in fh]
            actions = {e["action"] for e in entries}
            self.assertIn("run_code", actions)
            self.assertTrue(any(e["decision"] == "ALLOW" for e in entries))

    def test_empty_csv_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_analysis(b"", "empty.csv", tmp, analyst_kind="local")
            self.assertEqual(report["status"], "failed")
            self.assertIn("header", report["error"])

    def test_kill_switch_marks_run_killed(self):
        with open(os.path.join(ROOT, "sample_data.csv"), "rb") as fh:
            data = fh.read()
        with tempfile.TemporaryDirectory() as tmp:
            ks = KillSwitch()
            ks.kill()  # killed before the run starts
            report = run_analysis(data, "sample_data.csv", tmp,
                                  analyst_kind="local", kill_switch=ks)
            self.assertEqual(report["status"], "killed")


if __name__ == "__main__":
    unittest.main()
