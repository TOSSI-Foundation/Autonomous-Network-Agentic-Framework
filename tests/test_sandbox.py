# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Addition #6 — the read-only analysis sandbox (TossiANAF_core/sandbox.py): a small stdlib-only program runs over evidence
an investigation already read, and cannot do anything else — no other process, no third-party code, no environment of
the caller, bounded memory, CPU and time, one job at a time. Off by default: no URL, no check. (The pod adds no network
and no cluster token — deploy manifest; these tests are the per-job limits.)"""
from __future__ import annotations

import importlib
import json
import os
import socket
import sys
import threading

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import sandbox  # noqa: E402

LOG = "\n".join(f"2026-10-30T09:{m:02d}:00Z GTP-U teid=0x{m:x} len={100 + m}" for m in range(30))


def test_a_program_computes_over_the_evidence_it_names():
    r = sandbox.run("lines = INPUTS['check:2'].splitlines()\nprint(len(lines), sum(int(l.split('len=')[1]) for l in lines))",
                    {"check:2": LOG})
    assert r["exit"] == 0 and r["out"].split() == ["30", str(sum(100 + m for m in range(30)))]


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores the process limit; the pod runs as non-root")
def test_it_cannot_start_another_process():
    r = sandbox.run("import subprocess\nsubprocess.run(['true'])\nprint('ran')", {})
    assert r["exit"] != 0 and "ran" not in r["out"]


def test_it_has_the_standard_library_only_and_not_the_callers_environment(monkeypatch):
    monkeypatch.setenv("TOSSIANAF_SECRET_TEST", "do-not-leak")
    r = sandbox.run("import os\nprint(sorted(os.environ))\nimport yaml", {})
    assert "TOSSIANAF_SECRET_TEST" not in r["out"] and "do-not-leak" not in r["out"]
    assert r["exit"] != 0 and "ModuleNotFoundError" in r["err"]                    # no site-packages


def test_memory_and_time_are_bounded(monkeypatch):
    r = sandbox.run("x = bytearray(2 * 1024 ** 3)\nprint('got it')", {})
    assert r["exit"] != 0 and "got it" not in r["out"]
    monkeypatch.setattr(sandbox, "CPU_S", 1)
    monkeypatch.setattr(sandbox, "WALL_S", 3)
    r = sandbox.run("while True:\n    pass", {})
    assert r["exit"] != 0 and r["took_s"] < 4


def test_one_job_at_a_time_and_oversized_requests_are_refused():
    assert sandbox._JOB.acquire()
    try:
        assert "busy" in sandbox.run("print(1)", {})["err"]
    finally:
        sandbox._JOB.release()
    assert "refused" in sandbox.run("x" * (sandbox.CODE_MAX + 1), {})["err"]
    assert "refused" in sandbox.run("", {})["err"]


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_the_check_runs_through_the_sandbox_pod_and_a_failing_program_says_why(monkeypatch):
    port = _free_port()
    threading.Thread(target=sandbox.serve, args=(port,), daemon=True).start()
    import time
    time.sleep(0.3)
    monkeypatch.setattr(sandbox, "URL", f"http://127.0.0.1:{port}")
    from TossiANAF_core import checks
    out = checks.analyze({"code": "print(INPUTS['f'].count('teid'))", "inputs": {"f": LOG}})
    assert out == "30"
    bad = checks.analyze({"code": "print(1/0)", "inputs": {"f": LOG}})
    assert "[stderr] exit 1" in bad and "ZeroDivisionError" in bad
    with pytest.raises(checks.CheckError):
        checks.analyze({"code": "print(1)", "inputs": ["check:9"]})               # ids the investigation did not hold


def test_off_by_default_there_is_no_analyze_check(monkeypatch):
    from TossiANAF_core import checks
    monkeypatch.delenv("TOSSIANAF_SANDBOX_URL", raising=False)
    importlib.reload(sandbox)
    checks.CHECKS.pop("analyze", None)
    checks._sandbox_check()
    assert "analyze" not in checks.CHECKS
    monkeypatch.setenv("TOSSIANAF_SANDBOX_URL", "http://tossi-anaf-sandbox:8099")
    importlib.reload(sandbox)
    checks._sandbox_check()
    assert "analyze" in checks.CHECKS and "analyze" in checks.catalog("tossicore-cp-agent")
    checks.CHECKS.pop("analyze", None)
    monkeypatch.delenv("TOSSIANAF_SANDBOX_URL")
    importlib.reload(sandbox)
