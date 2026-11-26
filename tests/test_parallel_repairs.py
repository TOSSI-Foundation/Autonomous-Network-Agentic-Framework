# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Parallel repairs (operator 2026-10-16: "not every problem needs an LLM — why can't the agent handle things in
parallel?"). Live 2026-10-16: two measured lost sessions waited 30 min behind one unmeasured bess-drops investigation,
the master blocked their repair as "a consequence of bess-drops", and a radio restart cut a UE's re-registration.
  * a lost session explains the drops of its own packets: bess-drops is never a rival root
  * every OTHER measured root is ready to repair at once (the fast lane), without a model
  * the loop runs repairs in workers, in parallel, and never blocks on one
  * two repairs of the same UE claim the same object, so one waits for the other
Run:  python3 -m pytest tests/test_parallel_repairs.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

from TossiANAF_core import actgate, causality, diagnosis, remediation  # noqa: E402
from TossiANAF_core.model import Diagnosis  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


def _lost(ue, supi):
    return fact(f"bess-session:{ue}", False, "upf", "the session exists in the SMF only", cause_measured=True,
                smf_only=True, supi=supi, ue_ip=ue)


FACTS = [_lost("192.168.100.9", "imsi-001010000000001"), _lost("192.168.100.10", "imsi-001010000000002"),
         fact("bess-drops", False, "upf", "pdrLookupFail +18, tunnels with no session [3, 4]"),
         fact("bess-uplink:192.168.100.9", False, "upf", "BESS dropped them")]


def test_lost_sessions_are_the_roots_and_the_drops_their_symptom():
    roots = [r["fact"]["id"] for r in causality.analyze([dict(f) for f in FACTS])["roots"]]
    assert sorted(roots) == ["bess-session:192.168.100.10", "bess-session:192.168.100.9"]


def test_every_other_measured_root_is_ready_to_repair_without_a_model():
    from TossiANAF_core import investigate
    real = investigate.start
    investigate.start = lambda domain, facts, r, fid, seed: {"status": "proven", "phase": "finished",
                                                             "cause": "measured by perception"}
    try:
        s = SimpleNamespace(facts=[dict(f) for f in FACTS], causal=None)
        dom = SimpleNamespace(name="tossicore-upf-agent")
        out = diagnosis.measured_roots(s, dom, skip={"bess-session:192.168.100.9"})
    finally:
        investigate.start = real
    assert [d.fault_id for d in out] == ["fact:bess-session:192.168.100.10"]
    assert out[0].method == "causal-measured" and out[0].rca.startswith("PROVEN")


def test_the_loop_runs_repairs_in_parallel_and_never_blocks():
    from TossiANAF_core import config, perception, server
    os.environ["SELF_MONITOR_INTERVAL_S"] = "1"
    os.environ["SELF_MONITOR_COOLDOWN_S"] = "300"
    ran: list[tuple[str, float, float]] = []

    def slow_repair(diag, domain):
        t0 = time.time()
        time.sleep(2)
        ran.append((diag.fault_id, t0, time.time()))
        return remediation.RemediationResult(True, reason="fixed")
    main = Diagnosis("fact:bess-session:192.168.100.9", "lost", 0.95, [], [], "causal")
    other = Diagnosis("fact:bess-session:192.168.100.10", "lost", 0.95, [], [], "causal-measured")
    saved = (perception.perceive, diagnosis.diagnose, diagnosis.measured_roots, diagnosis.awaiting_diagnosis,
             remediation.remediate, config.report_action)
    perception.perceive = lambda domain, deep=True: SimpleNamespace(facts=[])
    diagnosis.diagnose = lambda s, domain: main
    diagnosis.measured_roots = lambda s, domain, skip=(): [other]
    diagnosis.awaiting_diagnosis = lambda d, domain: ""
    remediation.remediate = slow_repair
    config.report_action = lambda *a, **k: None
    try:
        server._start_self_monitor(SimpleNamespace(name="tossicore-upf-agent"))
        deadline = time.time() + 10
        while len(ran) < 2 and time.time() < deadline:
            time.sleep(0.2)
    finally:
        (perception.perceive, diagnosis.diagnose, diagnosis.measured_roots, diagnosis.awaiting_diagnosis,
         remediation.remediate, config.report_action) = saved
    assert sorted(r[0] for r in ran) == ["fact:bess-session:192.168.100.10", "fact:bess-session:192.168.100.9"]
    (a, a0, a1), (b, b0, b1) = ran
    assert a0 < b1 and b0 < a1                          # the two repairs overlapped in time: parallel


def test_two_repairs_of_one_ue_claim_the_same_object():
    du_ue = fact("du-ue:ocudu-ue", False, "du", "data path dead", ue_ip="192.168.100.9", data_dead=True)
    actgate._XI.update(t=time.time(), facts=[dict(f) for f in FACTS] + [du_ue])
    a = set(remediation._ue_objects("bess-session:192.168.100.9"))
    b = set(remediation._ue_objects("du-ue:ocudu-ue"))
    assert "ue:192.168.100.9" in a & b and "ue:imsi-001010000000001" in a
    assert remediation._ue_objects("bess-drops") == []
    threading.Thread                                     # (the master's lease refuses overlapping claims: test_master)
