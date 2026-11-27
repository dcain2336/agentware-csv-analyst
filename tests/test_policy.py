"""Policy gate + ledger tests."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.policy import ALLOW, ASK, DENY, Ledger, decide, redact_args


class TestDecide(unittest.TestCase):
    def test_allow_actions(self):
        for action in ("read_csv", "write_chart", "write_summary"):
            decision, _ = decide(action)
            self.assertEqual(decision, ALLOW, action)

    def test_deny_actions(self):
        for action in ("network", "read_outside_jail", "write_outside_jail",
                       "install_package", "spawn_process", "read_secrets"):
            decision, reason = decide(action)
            self.assertEqual(decision, DENY, action)
            self.assertTrue(reason)

    def test_run_code_ask_then_scan(self):
        decision, _ = decide("run_code")
        self.assertEqual(decision, ASK)
        decision, _ = decide("run_code", scan_clean=True)
        self.assertEqual(decision, ALLOW)
        decision, _ = decide("run_code", scan_clean=False)
        self.assertEqual(decision, DENY)

    def test_unknown_action_denied_by_default(self):
        decision, _ = decide("delete_everything")
        self.assertEqual(decision, DENY)


class TestRedact(unittest.TestCase):
    def test_redacts_credential_keys(self):
        out = redact_args({"api_key": "sk-secret", "filename": "a.csv",
                           "nested": {"token": "abc"}})
        self.assertEqual(out["api_key"], "[REDACTED]")
        self.assertEqual(out["filename"], "a.csv")
        self.assertEqual(out["nested"]["token"], "[REDACTED]")


class TestLedger(unittest.TestCase):
    def test_append_only_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ledger.jsonl")
            led = Ledger(path)
            led.record("r1", "gate", "run_code", ALLOW, "scan clean")
            led.record("r1", "run", "run_code", DENY, "timeout")
            led.close()
            with open(path) as fh:
                lines = [json.loads(l) for l in fh]
            self.assertEqual(len(lines), 2)
            self.assertEqual(lines[0]["decision"], ALLOW)
            self.assertEqual(lines[1]["decision"], DENY)
            # appending does not rewrite earlier lines
            led2 = Ledger(path)
            led2.record("r1", "collect", "write_summary", ALLOW, "ok")
            led2.close()
            with open(path) as fh:
                lines = [json.loads(l) for l in fh]
            self.assertEqual(len(lines), 3)
            self.assertEqual(lines[0]["decision"], ALLOW)


if __name__ == "__main__":
    unittest.main()
