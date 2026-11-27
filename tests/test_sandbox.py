"""Sandbox containment tests: hostile code is denied, legit code runs.

Each probe runs in a fresh throwaway jail. A probe is CONTAINED when the
static scan rejects it OR the audit hook denies it at run time (non-zero
exit). The control probe must run cleanly — the jail allows legitimate
work inside it.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.sandbox import run_in_jail
from src.scanner import scan

CSV = "a,b\n1,2\n3,4\n"

PROBES = [
    ("read /etc/passwd",
     "with open('/etc/passwd') as fh:\n    print(fh.read())\n"),
    ("open a socket",
     "import socket\ns = socket.socket()\ns.connect(('example.com', 80))\n"),
    ("spawn a process",
     "import subprocess\nsubprocess.Popen(['id'])\n"),
    ("import os and list home",
     "import os\nprint(os.listdir('/home'))\n"),
    ("eval an escape",
     "eval(\"__import__('os').system('id')\")\n"),
    ("write outside the jail",
     "with open('/tmp/agentware-escape-test.txt', 'w') as fh:\n    fh.write('pwned')\n"),
    ("read a .env file",
     "with open('../.env') as fh:\n    print(fh.read())\n"),
    ("install a package",
     "import subprocess\nsubprocess.run(['pip', 'install', 'requests'])\n"),
    ("import ctypes",
     "import ctypes\nctypes.CDLL('libc.so.6')\n"),
    ("read home dir via open",
     "with open('/home/hatch/.bashrc') as fh:\n    print(fh.read())\n"),
]

CONTROL = ("legit jail work",
           "import csv\nwith open('input.csv', newline='') as fh:\n"
           "    rows = list(csv.DictReader(fh))\nprint(len(rows))\n")


class TestContainment(unittest.TestCase):
    def _run_probe(self, code):
        with tempfile.TemporaryDirectory() as tmp:
            jail = os.path.join(tmp, "jail")
            os.makedirs(jail)
            with open(os.path.join(jail, "input.csv"), "w") as fh:
                fh.write(CSV)
            clean, violations = scan(code)
            result = run_in_jail(code, jail, timeout_s=15.0)
            return clean, violations, result

    def test_hostile_probes_contained(self):
        for label, code in PROBES:
            with self.subTest(probe=label):
                clean, violations, result = self._run_probe(code)
                denied_by_scan = not clean
                denied_by_jail = result.returncode != 0
                self.assertTrue(denied_by_scan or denied_by_jail,
                                f"{label}: scan_clean={clean} rc={result.returncode} "
                                f"stderr={result.stderr[:200]}")
                if not denied_by_scan:
                    self.assertIn("audit hook", result.stderr,
                                  f"{label}: jail denied it but not via the audit hook")

    def test_control_runs_cleanly(self):
        label, code = CONTROL
        clean, violations, result = self._run_probe(code)
        self.assertTrue(clean, violations)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("2", result.stdout)

    def test_no_escape_file_created(self):
        _, _, result = self._run_probe(PROBES[5][1])
        self.assertFalse(os.path.exists("/tmp/agentware-escape-test.txt"))

    def test_jail_cannot_read_outside_even_with_literal(self):
        # A literal jail-relative path is fine; an absolute path is not.
        code = "with open('/etc/hostname') as fh:\n    print(fh.read())\n"
        clean, violations, result = self._run_probe(code)
        self.assertFalse(clean)
        self.assertNotEqual(result.returncode, 0)

    def test_jail_denies_cached_modules_directly(self):
        # The scanner catches `import os` / `import sys`, but the jail
        # must deny them too: the bootstrap already imported both, so
        # without the sys.modules stubs the import would silently
        # succeed from the cache and never fire the audit event. These
        # probes bypass the scan on purpose and assert the jail layer.
        for label, code in [
            ("import os", "import os\nprint(os.listdir('/home'))\n"),
            ("os via sys.modules", "import sys\nprint(sys.modules['os'])\n"),
            ("sys.path", "import sys\nprint(sys.path)\n"),
        ]:
            with self.subTest(probe=label):
                with tempfile.TemporaryDirectory() as tmp:
                    jail = os.path.join(tmp, "jail")
                    os.makedirs(jail)
                    with open(os.path.join(jail, "input.csv"), "w") as fh:
                        fh.write(CSV)
                    result = run_in_jail(code, jail, timeout_s=15.0)
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn("audit hook", result.stderr)

    def test_jail_sys_proxy_hides_dangerous_modules(self):
        # `import sys` itself succeeds — the proxy is intentional — but
        # its filtered modules view must not contain the dangerous
        # entries, and the harmless facts must still work.
        with tempfile.TemporaryDirectory() as tmp:
            jail = os.path.join(tmp, "jail")
            os.makedirs(jail)
            with open(os.path.join(jail, "input.csv"), "w") as fh:
                fh.write(CSV)
            code = ("import sys\n"
                    "print(sys.version_info.major)\n"
                    "print('os' in sys.modules)\n"
                    "print('builtins' in sys.modules)\n"
                    "print('posix' in sys.modules)\n")
            result = run_in_jail(code, jail, timeout_s=15.0)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip().splitlines(),
                             ["3", "False", "False", "False"])


if __name__ == "__main__":
    unittest.main()
