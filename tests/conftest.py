# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Test-file isolation: many tests stub module attributes (tools._kubectl, memory.get_learned_runbook, perceive, ...) or
swap sys.modules entries and do not put them back. Each file passes on its own, but in one pytest run the stubs leaked
into the next files (2026-10-14: 25 failures in a full run, none per file). Every test FILE starts from the module
state the previous file found, and its environment is restored after it.
"""

from __future__ import annotations

import os as _os
import tempfile as _tempfile

# every test's state (memory, backups, audit) in a folder of its own: never the real one of a server (/var/lib/tossi-anaf),
# which a test may not be allowed to create and must never change
_os.environ.setdefault("AGENT_MEMORY_PATH", _os.path.join(_tempfile.mkdtemp(prefix="tossi-anaf-test-"), "skillhub.db"))

import os
import sys

import pytest

# the test defaults every file runs with (most set them themselves; the others got them from those files' imports until
# each file's import was isolated): no tool gateway service, no master to ask for a lease
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")
os.environ.setdefault("TOSSIANAF_MASTER_LEASE", "off")

# modules that read an on/off switch once, at import: imported here with the defaults, before any test file sets the
# switch in os.environ (2026-11-27: bench/run_bench's AGENT_SEMANTIC_MEMORY=off, first to import semantic, turned it off
# for every later file). A file that wants a switch off sets it on the module (semantic.ENABLED = False).
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
for _m in ("TossiANAF_core.semantic", "TossiANAF_core.investigate", "TossiANAF_core.skillrag"):
    try:
        __import__(_m)
    except Exception:  # noqa: BLE001 - a module that cannot be imported here is imported by its own tests
        pass

# repair-run records (psop_driver.drive) go to a scratch folder, never the agents' state folder
os.environ.setdefault("TOSSIANAF_RUN_RECORDS", __import__("tempfile").mkdtemp(prefix="tossi-anaf-runs-"))

_PKGS = ("TossiANAF_core", "tossicore_cp_agent", "tossicore_upf_agent", "infra_agent", "master_agent",
         "cu_agent", "du_agent", "ran_layers_agent", "common", "workflow_engine")


def _ours(name: str) -> bool:
    return name.split(".")[0] in _PKGS


import importlib.abc as _iabc
import types as _types

_MISSING = object()
_FRESH: dict[str, tuple] = {}       # each of our modules: (module, its attributes the moment its import finished)


class _Watch(_iabc.MetaPathFinder):
    """Records each of our modules' attributes right after it is imported: the clean state of a module a test file
    imports first and then patches (no snapshot before that file's import holds it)."""
    def find_spec(self, name, path, target=None):
        if not _ours(name):
            return None
        for f in sys.meta_path:
            if f is self or not hasattr(f, "find_spec"):
                continue
            spec = f.find_spec(name, path, target)
            if spec is not None:
                break
        else:
            return None
        ld = spec.loader
        if ld is not None and hasattr(ld, "exec_module") and not getattr(ld, "_tossi_watched", False):
            orig = ld.exec_module

            def exec_module(module, _orig=orig):
                _orig(module)
                _FRESH[module.__name__] = (module, dict(vars(module)))
            ld.exec_module, ld._tossi_watched = exec_module, True
        return spec


sys.meta_path.insert(0, _Watch())


def _snap():
    mods = {n: m for n, m in list(sys.modules.items()) if _ours(n) and m is not None}
    attrs = {n: dict(vars(m)) for n, m in mods.items()}
    # module-level dicts changed IN PLACE (checks.CHECKS[name] = stub): their contents too
    tables = {(n, k): dict(v) for n, a in attrs.items() for k, v in a.items() if type(v) is dict}
    return mods, attrs, dict(os.environ), tables


def _restore(snap) -> None:
    mods, attrs, env, tables = snap
    for n in [n for n in list(sys.modules) if _ours(n)]:
        if n in mods:
            if sys.modules[n] is not mods[n]:                     # a module swapped for a stub: the real one back
                sys.modules[n] = mods[n]
        elif not isinstance(sys.modules[n], _types.ModuleType):   # a stub where no real module was: gone again
            del sys.modules[n]
    for n, saved in attrs.items():                                # every attribute a test re-bound: the original back
        cur = vars(mods[n])
        for k in [k for k in cur if k not in saved and not isinstance(cur[k], _types.ModuleType)]:
            delattr(mods[n], k)                                   # one a test added (a stub as a package attribute)
        for k, v in saved.items():
            if cur.get(k, _MISSING) is not v:
                setattr(mods[n], k, v)
    for (n, k), saved in tables.items():
        cur = vars(mods[n]).get(k)
        if type(cur) is dict and cur != saved:
            cur.clear()
            cur.update(saved)
    os.environ.clear()
    os.environ.update(env)


def _delta(before, after) -> dict:
    """What importing one test file changed: its stubs, re-bound attributes and environment."""
    bmods, battrs, benv, btables = before
    amods, aattrs, aenv, atables = after
    return {"tables": {key: v for key, v in atables.items() if key in btables and btables[key] != v},
            "modules": {n: m for n, m in amods.items() if bmods.get(n) is not m},
            "attrs": [(bmods[n], k, v) for n, saved in battrs.items() if n in aattrs
                      for k, v in aattrs[n].items() if saved.get(k, _MISSING) is not v],
            "env": ({k: v for k, v in aenv.items() if benv.get(k) != v}, [k for k in benv if k not in aenv])}


def _apply(d: dict) -> None:
    for n, m in d["modules"].items():
        sys.modules[n] = m
    for mod, k, v in d["attrs"]:
        setattr(mod, k, v)
    for (n, k), v in d.get("tables", {}).items():
        cur = vars(sys.modules[n]).get(k) if n in sys.modules else None
        if type(cur) is dict:
            cur.clear()
            cur.update(v)
    put, gone = d["env"]
    os.environ.update(put)
    for k in gone:
        os.environ.pop(k, None)


# pytest imports EVERY test file before it runs any test: a file's import-time stubs (sys.modules swaps, patched module
# attributes, os.environ) then reached every other file, and the last file imported won (2026-11-27: 49 of 54 failures
# in a full run passed file by file). Each file's import is recorded and undone; its changes come back only while its
# own tests run.
_DELTAS: dict[str, dict] = {}


@pytest.hookimpl(hookwrapper=True)
def pytest_make_collect_report(collector):
    if not isinstance(collector, pytest.Module):
        yield
        return
    before = _snap()
    yield
    after = _snap()
    for n, (mod, fresh) in list(_FRESH.items()):                 # first imported by this file: clean = just imported
        if n not in before[0] and n in after[0]:
            before[0][n], before[1][n] = mod, fresh
            before[3].update({(n, k): dict(v) for k, v in fresh.items() if type(v) is dict})
    _DELTAS[str(collector.path)] = _delta(before, after)
    _restore(before)


# values the modules read from os.environ once, at import: the first file to import them fixed them for every file (each file's own
# memory database, state folder and tokens were another file's). While a file runs, its own settings are put into them.
ENV_ATTRS = {"AGENT_MEMORY_PATH": (("TossiANAF_core.config", "MEMORY_PATH"),),
             "AGENT_STATE_DIR": (("TossiANAF_core.names", "STATE_DIR"), ("TossiANAF_core.config", "STATE_DIR")),
             "TOSSIANAF_OPERATOR_TOKEN": (("TossiANAF_core.config", "OPERATOR_TOKEN"),),
             "TOSSIANAF_AGENT_TOKEN": (("TossiANAF_core.config", "AGENT_TOKEN"),)}


def _env_attrs(put: dict) -> None:
    for var, targets in ENV_ATTRS.items():
        if var in put:
            for mod, attr in targets:
                m = sys.modules.get(mod)
                if isinstance(m, _types.ModuleType) and hasattr(m, attr):
                    setattr(m, attr, put[var])


@pytest.fixture(autouse=True, scope="module")
def _isolate_test_file(request):
    clean = _snap()
    d = _DELTAS.get(str(request.path))
    if d:
        _apply(d)
        _env_attrs(d["env"][0])
    yield
    _restore(clean)
