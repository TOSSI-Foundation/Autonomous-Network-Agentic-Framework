# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The LAN between the RAN server and the core server cut (live test 2026-10-21, three <-> five, 5 min): TossiANAF must name
the link, restart nothing for it, and tell the operator at once — a cable is not fixed by a better diagnosis.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import causality, model, servers  # noqa: E402


def _link(loss):
    return servers.link_facts("192-168-1-113", "", {"192.168.1.115": {"loss": loss, "rtt_ms": None}},
                              {"192.168.1.115": "192-168-1-115"}, model.fact)[0]


def test_a_cut_link_is_measured_and_carries_what_only_the_operator_can_do():
    f = _link(100)
    assert f["status"] == "fail" and f["cause_measured"]
    assert "check the cable / switch port" in f["operator_action"]
    lossy = _link(40)
    assert lossy["status"] == "fail" and "operator_action" not in lossy        # degraded: worth investigating
    assert "operator_action" not in _link(0)


def test_the_cut_link_explains_the_cus_n2_and_the_user_plane():
    facts = [_link(100),
             model.fact("cu-n2:ocudu-cu", False, "cu", "no N2", source="t", scope="t", cu="ocudu-cu"),
             model.fact("hop:uplink-on-wire", False, "upf", "no uplink", source="t", scope="t")]
    ca = causality.analyze(facts)
    roots = [r["fact"]["id"] for r in ca["roots"]]
    assert roots == ["site-link:192-168-1-113~192-168-1-115"]


def test_the_operator_is_told_at_once_without_a_model_session(monkeypatch):
    from TossiANAF_core import remediation
    asked, researched = [], []
    monkeypatch.setattr(remediation, "_operator_only", lambda d: "check the cable / switch port")
    monkeypatch.setattr(remediation, "_ask_operator", lambda dom, fid, what: asked.append((fid, what)))
    monkeypatch.setattr(remediation, "_research", lambda *a, **k: researched.append(1))
    monkeypatch.setitem(remediation._NEEDS_OP, "x", {})
    d = model.Diagnosis("fact:site-link:192-168-1-113~192-168-1-115", "rc", 0.95,
                        ["site-link:192-168-1-113~192-168-1-115 FAILED [x]: 100% loss"], [], "causal-measured", {}, "",
                        {"investigation": {}})
    r = remediation._autonomous_heal(d, model.Domain(name="infra-agent", org="x", description="", kpis=[],
                                                     log_foci=None, ready_nfs=[], probes=None, facts=None,
                                                     ontology=[], runbooks={}), dry_run=False)
    assert asked and not researched and not r.escalate and "needs the operator" in r.reason


def test_the_card_never_waits_behind_the_action_gate(monkeypatch):
    """Live 2026-10-21: a 2-min cut got its card at +123 s (the gate's 120 s hold on link faults), after the cable was
    back. Telling the operator changes nothing: it goes before the gate."""
    from TossiANAF_core import actgate, remediation
    asked, gated = [], []
    monkeypatch.setattr(remediation, "_operator_only", lambda d: "check the cable / switch port")
    monkeypatch.setattr(remediation, "_ask_operator", lambda dom, fid, what: asked.append(fid))
    monkeypatch.setattr(remediation, "exhausted_hold", lambda d, *_: "")
    monkeypatch.setattr(actgate, "check", lambda *a, **k: gated.append(1) or "held for 120 s")
    d = model.Diagnosis("fact:site-link:192-168-1-113~192-168-1-115", "rc", 0.95,
                        ["site-link:192-168-1-113~192-168-1-115 FAILED [x]: 100% loss"], [], "causal-measured", {}, "",
                        {"investigation": {}})
    dom = model.Domain(name="infra-agent", org="x", description="", kpis=[], log_foci=None, ready_nfs=[], probes=None,
                       facts=None, ontology=[], runbooks={})
    r = remediation._remediate_gated(d, dom)
    assert asked and not gated and "needs the operator" in r.reason


def test_the_link_incident_tells_the_whole_story_until_the_service_is_back(monkeypatch):
    from master_agent import incidents, known_good
    incidents._STATE.clear()
    incidents._STATE.update({"incidents": {}, "leases": {}, "settle": {}, "lease": None, "last_change": 0.0, "seq": 0})
    monkeypatch.setattr(incidents, "_load", lambda: None)
    monkeypatch.setattr(incidents, "_save", lambda: None)
    served = [False]
    monkeypatch.setattr(known_good, "now_view", lambda: {"serving": served[0]})
    fid = "site-link:192-168-1-113~192-168-1-115"
    inc = incidents._incident(fid, "infra", "infra-agent")
    inc["opened"] -= 120
    inc["symptoms"] = ["cu-n2:ocudu-cu"]
    merged = {fid: {"id": fid, "status": "ok"}, "cu-n2:ocudu-cu": {"id": "cu-n2:ocudu-cu", "status": "fail"}}
    assert not incidents._after_physical(inc, fid, merged)                          # link back, the CU's N2 not yet
    assert inc["status"] == "recovering" and "waiting for: ['cu-n2:ocudu-cu']" in inc["problem"]
    merged["cu-n2:ocudu-cu"]["status"] = "ok"
    assert not incidents._after_physical(inc, fid, merged)                          # N2 back, no UE served yet
    served[0] = True
    assert incidents._after_physical(inc, fid, merged)
    kinds = [e["kind"] for e in inc["events"]]
    assert kinds[-3:] == ["link-back", "symptom-back", "service-back"]
    assert "The link was cut for 120 s; the service was back" in inc["problem"]
    row = [r for r in incidents.problems({}) if r["root"] == fid][0]
    assert [t["title"] for t in row["timeline"]][-3:] == ["Link back", "Back", "Service back"]


def test_an_investigation_never_runs_for_hours_it_becomes_the_operators(monkeypatch):
    from master_agent import incidents
    incidents._STATE.clear()
    incidents._STATE.update({"incidents": {}, "leases": {}, "settle": {}, "lease": None, "last_change": 0.0, "seq": 0})
    monkeypatch.setattr(incidents, "_load", lambda: None)
    monkeypatch.setattr(incidents, "_save", lambda: None)
    inc = incidents._incident("bess-drops", "upf", "tossicore-upf-agent")
    incidents._event(inc, "diagnosing", "x", "probable: no rule for these packets' TEID is installed")
    assert [r for r in incidents.problems({}) if r["root"] == "bess-drops"][0]["status"] == "diagnosing"
    inc["opened"] -= incidents.STALL_S + 60
    row = [r for r in incidents.problems({}) if r["root"] == "bess-drops"][0]
    assert row["status"] == "needs-you" and "without a fix TossiANAF can make" in row["needs"]
    assert "no rule for these packets' TEID" in row["needs"]
