"""Analyst tests: local fallback produces scannable code and a real plan."""
import csv
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.analyst import HostedAnalyst, LocalAnalyst, inspect_schema
from src.scanner import scan

SAMPLE = """date,region,product,units,revenue
2026-10-01,North,Widget A,120,2400
2026-10-02,South,Widget B,85,2550
2026-10-03,East,Widget A,140,2800
"""


def _schema():
    rows = list(csv.DictReader(io.StringIO(SAMPLE)))
    return inspect_schema(rows, ["date", "region", "product", "units", "revenue"])


class TestSchema(unittest.TestCase):
    def test_kinds(self):
        schema = _schema()
        kinds = {c["name"]: c["kind"] for c in schema["columns"]}
        self.assertEqual(kinds["units"], "numeric")
        self.assertEqual(kinds["revenue"], "numeric")
        self.assertEqual(kinds["region"], "text")
        self.assertEqual(schema["rows"], 3)


class TestLocalAnalyst(unittest.TestCase):
    def test_plan_covers_job(self):
        plan = LocalAnalyst().plan(_schema())
        joined = " ".join(plan)
        self.assertIn("describe numeric", joined)
        self.assertIn("correlate", joined)
        self.assertIn("bar chart", joined)

    def test_generated_code_passes_scan(self):
        code = LocalAnalyst().write_code(_schema())
        clean, violations = scan(code)
        self.assertTrue(clean, violations)

    def test_generated_code_is_deterministic(self):
        a = LocalAnalyst().write_code(_schema())
        b = LocalAnalyst().write_code(_schema())
        self.assertEqual(a, b)


class TestHostedAnalyst(unittest.TestCase):
    def test_unavailable_without_key(self):
        h = HostedAnalyst(api_key="")
        self.assertFalse(h.available())


if __name__ == "__main__":
    unittest.main()
