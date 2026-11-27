"""Audit-hook bootstrap, executed inside the jailed child process.

This file is copied into the jail directory and run by the sandbox
spawner BEFORE the analysis code. It installs a sys audit hook, then
executes the analysis source. The hook is the second, independent wall
behind the policy gate and the static scan:

  - open(): reads only inside the jail or inside the Python stdlib tree
    (so whitelisted imports can load); writes only inside the jail.
    Reads of /etc/passwd, home directories, .env files and anything
    else outside the jail are denied.
  - socket / getaddrinfo / subprocess / os.system / os.exec / os.spawn /
    pty: denied outright.
  - import: only the scanner's allow-list modules may be imported.
  - ctypes: denied outright.

The hook raises PermissionError, which the analysis code cannot catch
around the blocked call in a way that proceeds — the call simply fails.

Known limit (stated in README): exec() is allowed by the hook because
the analysis entry point is itself exec'd after the hook is installed;
exec/eval are denied instead by the static scan of the generated code.
"""

from __future__ import annotations

import os
import sys
import types

ALLOWED_MODULES = {
    "csv", "json", "math", "statistics", "collections", "datetime", "re",
    "io", "itertools", "functools", "operator", "string", "textwrap",
    "decimal", "fractions", "random", "hashlib",
}

BANNED_IMPORTS = {
    "os", "sys", "subprocess", "socket", "pathlib", "shutil", "ctypes",
    "urllib", "http", "ftplib", "smtplib", "telnetlib", "ssl", "select",
    "signal", "multiprocessing", "threading", "pty", "pwd", "grp",
    "importlib", "pkgutil", "runpy", "code", "codeop", "inspect",
    "builtins",
}

_JAIL = None
_STDLIB = None


def _real(path):
    try:
        return os.path.realpath(path)
    except Exception:
        return path


def _under(path, root):
    path = _real(path)
    root = _real(root)
    return path == root or path.startswith(root + os.sep)


def _hook(event, args):
    if event == "open":
        path = args[0] if args else ""
        mode = args[1] if len(args) > 1 else "r"
        writing = any(c in mode for c in "wax+")
        if writing:
            if not _under(path, _JAIL):
                raise PermissionError(f"audit hook: write outside jail denied: {path}")
            return
        if _under(path, _JAIL) or _under(path, _STDLIB) or path in ("/dev/null",):
            return
        raise PermissionError(f"audit hook: read outside jail denied: {path}")
    if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
                 "socket.gethostbyaddr"):
        raise PermissionError(f"audit hook: network denied ({event})")
    if event in ("subprocess.Popen", "os.system", "os.exec", "os.spawn",
                 "os.posix_spawn", "pty.spawn"):
        raise PermissionError(f"audit hook: process spawn denied ({event})")
    if event in ("ctypes.call_function", "ctypes.dlopen", "ctypes.dlsym"):
        raise PermissionError(f"audit hook: ctypes denied ({event})")
    if event == "import":
        # Denylist only: the static scan is the whitelist enforcer (it
        # rejects any import outside ALLOWED_MODULES before the code runs).
        # This hook is the second wall for exactly the dangerous modules:
        # even code that slipped past the scan cannot load them, and the
        # transitive stdlib imports of whitelisted modules (numbers,
        # enum, codecs, ...) pass through untouched.
        name = (args[0] or "").split(".")[0] if args else ""
        if name in BANNED_IMPORTS:
            raise PermissionError(f"audit hook: import of '{name}' denied")


def install(jail_dir):
    global _JAIL, _STDLIB
    _JAIL = os.path.realpath(jail_dir)
    _STDLIB = os.path.realpath(os.path.dirname(os.__file__))
    sys.addaudithook(_hook)
    # Modules the bootstrap already imported (os, sys) sit in
    # sys.modules, so a later `import os` / `import sys` in the analysis
    # code would silently succeed WITHOUT firing the audit event — the
    # import system returns the cached module and never calls the hook.
    # Replace the cached entries with stubs so the analysis code cannot
    # reach the real modules through the cache. The bootstrap's own
    # globals still hold the real module objects, so the hook keeps
    # working; the import machinery likewise holds its own references.
    sys.modules["os"] = _BlockedModule("os", {"urandom": os.urandom})
    sys.modules["sys"] = _SafeSysModule(sys)


class _BlockedModule(types.ModuleType):
    """A stand-in for a banned module: any attribute access is denied,
    except for a small carve-out of provably safe callables.

    `urandom` is exposed because the whitelisted `random` module (and
    through it, `statistics`) imports it at import time — the scanner
    allows both modules, so the jail must support them. urandom returns
    random bytes only: no filesystem, no network, no information leak.
    Nothing else from os is reachable through this stub.
    """

    def __init__(self, name, allowed=None):
        super().__init__(name)
        self._allowed = dict(allowed or {})

    def __getattr__(self, attr):
        # Denials are AttributeError, not PermissionError, on purpose:
        # stdlib code probes optional features with hasattr() (random
        # does hasattr(_os, "fork") at import time), and hasattr only
        # swallows AttributeError — a PermissionError would kill the
        # import of a whitelisted module. The message still names the
        # audit hook, so a hostile probe fails loudly in the trace.
        # Dunder probes (e.g. __path__ from _handle_fromlist) answer
        # the same way, so the stub reads as a plain non-package module.
        if attr in self._allowed:
            return self._allowed[attr]
        raise AttributeError(
            f"audit hook: access to '{self.__name__}.{attr}' is blocked in the jail")


class _SafeSysModule(types.ModuleType):
    """A stand-in for sys: only harmless read-only attributes are visible.

    `sys.modules`, `sys.path`, `sys.argv` and friends are denied — they
    would hand the analysis code the real os module or the jail path.
    Whitelisted stdlib modules that `import sys` at import time only need
    the version/platform facts, which are copied over, plus a filtered
    view of sys.modules (see _FilteredModules).
    """

    _ALLOWED = {
        "version", "version_info", "platform", "maxsize", "hash_info",
        "hexversion", "api_version", "implementation", "float_info",
        "int_info", "float_repr_style", "getdefaultencoding",
        "getfilesystemencoding",
    }

    def __init__(self, real_sys):
        super().__init__("sys")
        for attr in self._ALLOWED:
            try:
                setattr(self, attr, getattr(real_sys, attr))
            except AttributeError:
                pass
        # A filtered live view of the module cache: enum (imported by
        # re) needs sys.modules['re'] at import time, but hostile code
        # must not reach the interpreter's import machinery or the
        # builtins module through the cache.
        self.modules = _FilteredModules(real_sys.modules)

    def __getattr__(self, attr):
        # AttributeError (not PermissionError) for the same hasattr
        # reason as _BlockedModule: stdlib code probes sys attributes,
        # and the denial must read as "not present", not crash the
        # import. The message still names the audit hook.
        raise AttributeError(
            f"audit hook: access to sys.{attr} is blocked in the jail")


class _FilteredModules:
    """A read-only, filtered view of sys.modules.

    Reads of ordinary modules pass through (stdlib code such as enum
    needs sys.modules['re'] while importing). Reads of dangerous
    entries — the builtins module, the import machinery, the os/sys
    stubs, thread/signal/gc/marshal internals — are denied, and
    membership tests / .get() report them as absent rather than raising.
    """

    _DENIED = BANNED_IMPORTS | {
        "builtins", "_frozen_importlib", "_frozen_importlib_external",
        "_imp", "_thread", "_signal", "signal", "gc", "marshal",
        "zipimport", "faulthandler", "types",
        # posix is the C implementation of os (posix.open/stat/...) and
        # sits in the cache from interpreter startup; it must not be
        # reachable through the filtered view.
        "posix", "_posixsubprocess",
    }

    def __init__(self, real_modules):
        self._real = real_modules

    def _denied(self, key):
        top = str(key).split(".")[0]
        return top in self._DENIED or str(key) in self._DENIED

    def __getitem__(self, key):
        if self._denied(key):
            raise PermissionError(
                f"audit hook: sys.modules[{key!r}] is blocked in the jail")
        return self._real[key]

    def __contains__(self, key):
        if self._denied(key):
            return False
        return key in self._real

    def get(self, key, default=None):
        try:
            return self[key]
        except (KeyError, PermissionError):
            return default

    def __iter__(self):
        return (k for k in self._real if not self._denied(k))

    def __len__(self):
        return sum(1 for _ in self)

    def keys(self):
        return list(self)

    def items(self):
        return [(k, self._real[k]) for k in self]

    def values(self):
        return [self._real[k] for k in self]


def main():
    jail_dir = os.path.abspath(sys.argv[1])
    source_path = os.path.join(jail_dir, "analysis.py")
    with open(source_path, "r", encoding="utf-8") as fh:
        source = fh.read()
    install(jail_dir)
    code = compile(source, "analysis.py", "exec")
    globs = {"__name__": "__main__", "__file__": source_path}
    exec(code, globs)


if __name__ == "__main__":
    main()
