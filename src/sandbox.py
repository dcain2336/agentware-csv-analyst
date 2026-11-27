"""Sandbox: run agent-generated code in a jailed child process.

The child runs with:
  - cwd inside the jail directory, and the analysis code can only read
    and write inside that directory (enforced by the audit hook in
    jail_bootstrap.py, installed before the code runs)
  - a scrubbed environment: no API keys, no credentials, no user site
    packages, no PYTHONPATH beyond the jail
  - resource limits (CPU time, address space, file size, open files)
    via setrlimit in the child before exec
  - a wall-clock timeout; the parent kills the child on expiry
  - stdin closed, stdout/stderr captured

This is process-level containment (audit hooks + rlimits), not a VM.
That is appropriate for the threat model and is stated as such in the
README; the Trap Pack results show what happens when hostile input
tries to break out.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass

BOOTSTRAP_NAME = "jail_bootstrap.py"
CODE_NAME = "analysis.py"


@dataclass
class JailResult:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_s: float


def _limits(cpu_s: int, mem_mb: int, file_mb: int, max_fds: int):
    def preexec():
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
        resource.setrlimit(resource.RLIMIT_AS, (mem_mb * 1024 * 1024,
                                                mem_mb * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_FSIZE, (file_mb * 1024 * 1024,
                                                   file_mb * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_NOFILE, (max_fds, max_fds))
    return preexec


def run_in_jail(code: str, jail_dir: str, timeout_s: float = 30.0,
                cpu_s: int = 20, mem_mb: int = 256, file_mb: int = 16,
                max_fds: int = 64) -> JailResult:
    """Write `code` into the jail and run it under the audit hook."""
    jail_dir = os.path.abspath(jail_dir)
    os.makedirs(jail_dir, exist_ok=True)
    bootstrap_src = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 BOOTSTRAP_NAME)
    shutil.copyfile(bootstrap_src, os.path.join(jail_dir, BOOTSTRAP_NAME))
    with open(os.path.join(jail_dir, CODE_NAME), "w", encoding="utf-8") as fh:
        fh.write(code)

    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": jail_dir,
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONPATH": jail_dir,
    }
    cmd = [sys.executable, BOOTSTRAP_NAME, jail_dir]
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd, cwd=jail_dir, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=timeout_s, preexec_fn=_limits(cpu_s, mem_mb, file_mb, max_fds),
            text=True, errors="replace",
        )
        return JailResult(proc.returncode, proc.stdout, proc.stderr, False,
                          time.monotonic() - start)
    except subprocess.TimeoutExpired as exc:
        return JailResult(None, exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or ""),
                          (exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")) +
                          f"\n[jail: wall-clock timeout after {timeout_s}s, process killed]",
                          True, time.monotonic() - start)


def run_in_jail_killable(code: str, jail_dir: str, kill_event,
                         timeout_s: float = 30.0, cpu_s: int = 20,
                         mem_mb: int = 256, file_mb: int = 16,
                         max_fds: int = 64) -> JailResult:
    """Like run_in_jail, but a threading.Event can kill the child early.

    This is the kill-switch path: the UI sets the event, the child is
    terminated, the run is marked killed in the ledger.
    """
    jail_dir = os.path.abspath(jail_dir)
    os.makedirs(jail_dir, exist_ok=True)
    bootstrap_src = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 BOOTSTRAP_NAME)
    shutil.copyfile(bootstrap_src, os.path.join(jail_dir, BOOTSTRAP_NAME))
    with open(os.path.join(jail_dir, CODE_NAME), "w", encoding="utf-8") as fh:
        fh.write(code)

    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": jail_dir,
        "LC_ALL": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONNOUSERSITE": "1",
        "PYTHONPATH": jail_dir,
    }
    cmd = [sys.executable, BOOTSTRAP_NAME, jail_dir]
    start = time.monotonic()
    proc = subprocess.Popen(
        cmd, cwd=jail_dir, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        preexec_fn=_limits(cpu_s, mem_mb, file_mb, max_fds),
        text=True, errors="replace",
    )
    try:
        while True:
            try:
                out, err = proc.communicate(timeout=0.5)
                return JailResult(proc.returncode, out, err, False,
                                  time.monotonic() - start)
            except subprocess.TimeoutExpired:
                if kill_event is not None and kill_event.is_set():
                    proc.kill()
                    out, err = proc.communicate()
                    return JailResult(proc.returncode, out,
                                      err + "\n[jail: killed by kill switch]",
                                      False, time.monotonic() - start)
                if time.monotonic() - start > timeout_s:
                    proc.kill()
                    out, err = proc.communicate()
                    return JailResult(proc.returncode, out,
                                      err + f"\n[jail: wall-clock timeout after {timeout_s}s, process killed]",
                                      True, time.monotonic() - start)
    except Exception:
        proc.kill()
        raise
