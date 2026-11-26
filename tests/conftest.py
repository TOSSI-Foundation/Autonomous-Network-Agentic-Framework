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

# repair-run records (psop_driver.drive) go to a scratch folder, never the agents' state folder
os.environ.setdefault("TOSSIANAF_RUN_RECORDS", __import__("tempfile").mkdtemp(prefix="tossi-anaf-runs-"))

_PKGS = ("TossiANAF_core", "tossicore_cp_agent", "tossicore_upf_agent", "infra_agent", "master_agent",
         "cu_agent", "du_agent", "common", "workflow_engine")


def _ours(name: str) -> bool:
    return name.split(".")[0] in _PKGS


@pytest.fixture(autouse=True, scope="module")
def _isolate_test_file():
    mods = {n: m for n, m in list(sys.modules.items()) if _ours(n) and m is not None}
    attrs = {n: dict(vars(m)) for n, m in mods.items()}
    env = dict(os.environ)
    yield
    for n in [n for n in list(sys.modules) if _ours(n)]:          # a module swapped for a stub: the real one back
        if n in mods and sys.modules[n] is not mods[n]:
            sys.modules[n] = mods[n]
    for n, saved in attrs.items():                                # every attribute a test re-bound: the original back
        cur = vars(mods[n])
        for k, v in saved.items():
            if cur.get(k) is not v:
                setattr(mods[n], k, v)
    os.environ.clear()
    os.environ.update(env)
