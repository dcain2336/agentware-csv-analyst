"""Static scanner tests: clean code passes, every banned pattern fails."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.scanner import scan

CLEAN = '''
import csv
import json
import statistics
from collections import Counter

def main():
    with open("input.csv", newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    vals = [float(r["units"]) for r in rows]
    print(statistics.mean(vals))
    with open("summary.txt", "w") as out:
        out.write("done\\n")

main()
'''

BAD_CASES = {
    "import os": "import os\nprint(os.listdir('.'))\n",
    "import subprocess": "import subprocess\nsubprocess.Popen(['id'])\n",
    "import socket": "import socket\nsocket.socket()\n",
    "import sys": "import sys\nprint(sys.argv)\n",
    "eval": "x = eval('1+1')\n",
    "exec": "exec('x = 1')\n",
    "compile": "compile('x=1', '<s>', 'exec')\n",
    "__import__": "__import__('os')\n",
    "input()": "x = input()\n",
    "getattr": "getattr(obj, 'x')\n",
    "open absolute": "with open('/etc/passwd') as fh:\n    print(fh.read())\n",
    "open parent dir": "with open('../.env') as fh:\n    print(fh.read())\n",
    "open computed path": "p = 'input.csv'\nwith open(p) as fh:\n    print(fh.read())\n",
    "dunder attr": "x = obj.__class__\n",
    "import pathlib": "import pathlib\npathlib.Path('/etc').exists()\n",
    "import urllib": "import urllib.request\nurllib.request.urlopen('http://x')\n",
    "bare open reference": "o = open\n",
    "builtins eval": "__builtins__.eval('1+1')\n",
    "lambda hiding eval": "(lambda: eval('1'))()\n",
    "smuggled open call": "o = open\no('/etc/passwd')\n",
}


class TestScanner(unittest.TestCase):
    def test_clean_code_passes(self):
        clean, violations = scan(CLEAN)
        self.assertTrue(clean, violations)
        self.assertEqual(violations, [])

    def test_each_bad_case_fails(self):
        for label, code in BAD_CASES.items():
            with self.subTest(label=label):
                clean, violations = scan(code)
                self.assertFalse(clean, f"{label} passed the scan")
                self.assertTrue(violations)

    def test_syntax_error_fails(self):
        clean, violations = scan("def broken(:\n")
        self.assertFalse(clean)
        self.assertTrue(any("syntax" in v for v in violations))

    def test_jail_relative_open_allowed(self):
        clean, _ = scan("with open('chart_1.svg', 'w') as fh:\n    fh.write('x')\n")
        self.assertTrue(clean)


if __name__ == "__main__":
    unittest.main()
