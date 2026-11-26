# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The operator's rule for lost sessions (2026-10-17, after TossiANAF restarted the pfcp-agent, bessd and routectl and two UEs
stayed without data — the signature's own text said "restart the pfcp-agent", which on TossiCore brings nothing back):
"sessions the SMF holds and BESS lost are re-established by re-registering those UEs, together; a soft UE that has not
come back ~2 min after the release gets its radio restarted."
  * the infra agent's operator rule matches every measured lost session and re-registers them all at once
  * a fault handed over by its fact (fact:bess-session:<ip>) gets the operator's rule, not the model
  * the DU agent restarts the radio of a soft UE left on a released session for 2 min — not before
Run:  python3 -m pytest tests/test_operator_lost_sessions.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

from TossiANAF_core import actgate, remediation  # noqa: E402
from TossiANAF_core.model import ActionResult, Diagnosis, Signals  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


T = 1792176217.0
LOST = [fact(f"bess-session:192.168.100.{i}", False, "upf", "programmed earlier, but bessd restarted at 18:43:37 — BESS "
             "lost this session's rules", cause_measured=True, flushed_at=T, peer="bessd-restart",
             ue_ip=f"192.168.100.{i}", supi=sup) for i, sup in ((7, "imsi-001010000000002"), (9, "imsi-001010000000001"))]


def _signals(facts) -> Signals:
    s = Signals()
    s.facts = [fact("gnb-n2", True, "ran", "gNB connected"), *facts]
    return s


def test_the_operator_rule_matches_measured_lost_sessions():
    from infra_agent import domain as infra
    sig = next(x for x in infra.ONTOLOGY if x.id == "ue-sessions-lost")
    m = sig.detector(_signals([dict(x) for x in LOST]))
    assert m.score >= 0.9 and m.evidence[0].startswith("bess-session:192.168.100.7 FAILED [")
    rb = infra.RUNBOOKS["ue-sessions-lost"]
    assert rb.source == "operator-proven" and rb.steps[0].action == "reregister-ue" and rb.steps[0].args == {"all_lost": True}
    old = next(x for x in infra.ONTOLOGY if x.id == "bess-session-lost")
    assert "does NOT bring it back" in old.root_cause and "Fix: restart the pfcp-agent" not in old.root_cause
    assert sig.detector(_signals([{**LOST[0], "cause_measured": False}])).score == 0.0      # a guess is not the rule's


def test_every_ue_lost_is_re_registered_together():
    actgate._XI.update(t=time.time(), facts=[dict(x) for x in LOST])
    seen, real = [], remediation._reregister_one
    remediation._reregister_one = lambda s, dry: seen.append(s) or ActionResult(True, f"{s} back", dry)
    try:
        r = remediation._reregister_ue({"all_lost": True}, True, False)
    finally:
        remediation._reregister_one = real
        actgate._XI.update(t=0.0, facts=None)
    assert r.ok and sorted(seen) == ["imsi-001010000000001", "imsi-001010000000002"]


def test_a_fault_handed_over_by_its_fact_gets_the_operator_s_rule_not_the_model():
    from infra_agent import domain as infra
    real = remediation.perceive
    remediation.perceive = lambda domain, deep=True: _signals([dict(x) for x in LOST])
    try:
        rb = remediation._operator_rule_on(Diagnosis("fact:bess-session:192.168.100.9", "x", 0.95, ["e"]), infra.DOMAIN)
        none = remediation._operator_rule_on(Diagnosis("fact:host-ue-pool-nat", "x", 0.95, ["e"]), infra.DOMAIN)
    finally:
        remediation.perceive = real
    assert rb is not None and rb.name == "re-register the UEs whose sessions BESS lost"
    assert none is None                                   # another kind of fact: no operator rule of this kind


def test_a_soft_ue_left_on_a_released_session_gets_its_radio_restarted_after_two_minutes():
    from du_agent import domain as du
    now = time.time()
    rel = lambda age: fact("du-ue:ocudu-ue", False, "du", "has its PDU session but its DATA path is dead — the core's "   # noqa: E731
                           "SMF holds NO session for its address", session_released=True, data_dead=True, du="ocudu-du",
                           first_failed_at=now - age)
    s = Signals()
    s.facts = [rel(30)]
    assert du._soft_ue_released(s).score == 0.0                                            # a real UE: seconds
    s.facts = [rel(du.RELEASED_WAIT_S + 5)]
    assert du._soft_ue_released(s).score >= 0.9
    assert du.RUNBOOKS["soft-ue-session-released"].steps[0].args == {"released": True}
    calls = []
    real = (du.instances, du.ocudu.restart_radio_primitive)
    du.instances = lambda: [type("D", (), {"name": "ocudu-du", "peers": ["ocudu-ue"]})(),
                            type("D", (), {"name": "ocudu-du-2", "peers": ["ocudu-ue-2"]})()]
    du.ocudu.restart_radio_primitive = lambda name, peers: (lambda a, z, d: calls.append(name) or
                                                            ActionResult(True, f"{name} restarted", d))
    du._RELEASED.clear()
    du._RELEASED["ocudu-du"] = now
    try:
        r = du._restart_radio({"released": True}, True, False)
    finally:
        du.instances, du.ocudu.restart_radio_primitive = real
        du._RELEASED.clear()
    assert r.ok and calls == ["ocudu-du"]                                                 # only the released one


def test_a_soft_ue_released_to_rrc_idle_by_the_cu_is_covered_by_the_same_rule():
    from du_agent import domain as du
    s = Signals()
    s.facts = [fact("du-ue:ocudu-ue-2", False, "du", "the soft UE was RELEASED to RRC idle at 02:02:29Z and srsUE cannot "
                    "leave RRC idle", cause_measured=True, released_at="2026-10-17T02:02:29", du="ocudu-du-2",
                    first_failed_at=time.time() - du.RELEASED_WAIT_S - 5)]
    assert du._soft_ue_released(s).score >= 0.9
