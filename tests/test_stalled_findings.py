# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Operator 2026-10-21: a stalled investigation asks "is it affecting our stack?". Not affecting: find what can be found,
save it, stop (the operator may ask for a deep investigation). Affecting: say so, keep at it. When it comes again,
TossiANAF knows it was researched, checks whether it affects the stack NOW, and only then proceeds — with that context.
"""
from __future__ import annotations

import io
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import model  # noqa: E402


def _fresh(monkeypatch, serving=True):
    from master_agent import incidents, known_good, status_api
    incidents._STATE.clear()
    incidents._STATE.update({"incidents": {}, "leases": {}, "settle": {}, "lease": None, "last_change": 0.0, "seq": 0})
    monkeypatch.setattr(incidents, "_load", lambda: None)
    monkeypatch.setattr(incidents, "_save", lambda: None)
    srv = [serving]
    monkeypatch.setattr(known_good, "now_view", lambda: {"serving": srv[0]})
    cards = []
    monkeypatch.setattr(status_api, "_add_approval", lambda e: cards.append(e))
    return incidents, srv, cards


def _stalled(incidents, root="bess-drops", lead="probable: replies to released sessions"):
    inc = incidents._incident(root, "upf", "tossicore-upf-agent")
    incidents._event(inc, "diagnosing", "tossicore-upf-agent", lead)
    inc["opened"] -= incidents.STALL_S + 30
    return inc


def test_not_affecting_is_researched_saved_and_parked_with_a_choice(monkeypatch):
    incidents, srv, cards = _fresh(monkeypatch, serving=True)
    inc = _stalled(incidents)
    incidents._stall_pass({"bess-drops": {"id": "bess-drops", "status": "fail"}}, {"up": {}})
    assert inc.get("parked") and incidents.parked("bess-drops")
    fnd = incidents.findings()[0]
    assert fnd["root"] == "bess-drops" and not fnd["affecting"] and "replies to released sessions" in fnd["cause"]
    assert cards and cards[0]["action"] == "continue-research" and "Not affecting" in cards[0]["detail"]
    assert cards[0]["args"]["research_key"] == "tossicore-upf-agent:fact:bess-drops"
    row = [r for r in incidents.problems({}) if r["root"] == "bess-drops"][0]
    assert row["noise"] and row["parked"] and "parked, not affecting the service" in row["problem"]


def test_affecting_is_said_and_kept_open_with_a_choice(monkeypatch):
    incidents, srv, cards = _fresh(monkeypatch, serving=False)
    inc = _stalled(incidents, "ue-ip-pool", "probable: the SMF instance counter shifted the pool")
    inc["services"] = ["ue-internet"]
    incidents._stall_pass({"ue-ip-pool": {"id": "ue-ip-pool", "status": "fail"}}, {"up": {}})
    assert not inc.get("parked") and inc["assessed"] == "affecting"
    assert any(e["kind"] == "assessed" and "AFFECTING" in e["detail"] for e in inc["events"])
    assert not cards                       # affecting: worked on autonomously, never behind an approval


def test_it_comes_again_it_is_recognised_and_parked_in_a_minute_or_woken_when_it_hurts(monkeypatch):
    incidents, srv, cards = _fresh(monkeypatch, serving=True)
    inc = _stalled(incidents)
    merged = {"bess-drops": {"id": "bess-drops", "status": "fail"}}
    incidents._stall_pass(merged, {"up": {}})
    inc["status"], inc["closed"] = "resolved", time.time()                     # it cleared
    cards.clear()
    again = incidents._incident("bess-drops", "upf", "tossicore-upf-agent")       # it comes again
    again["opened"] -= incidents.KNOWN_DECIDE_S + 5
    incidents._stall_pass(merged, {"up": {}})
    assert any(e["kind"] == "seen-before" for e in again["events"])
    assert again.get("parked") and not cards                                   # known, not affecting: no new question
    srv[0] = False                                                             # now it hurts
    again["services"] = ["ue-internet"]
    incidents._stall_pass(merged, {"up": {}})
    assert not again.get("parked") and any(e["kind"] == "unparked" for e in again["events"])


def test_a_parked_root_gets_no_model_time(monkeypatch):
    from master_agent import a2a_skills, incidents
    monkeypatch.setattr(a2a_skills, "_merged", lambda now: {})
    monkeypatch.setattr(incidents, "upstream_of", lambda root, merged: [])
    monkeypatch.setattr(incidents, "parked", lambda root: "parked — not affecting the service (x); its findings are saved")
    r = a2a_skills.investigation_lease({"op": "acquire", "holder": "tossicore-upf-agent", "root": "bess-drops"})
    assert r["granted"] is False and "parked" in r["reason"]


def test_the_agents_research_starts_from_what_was_found(monkeypatch):
    from TossiANAF_core import remediation
    fnd = {"root": "bess-drops", "cause": "replies to released sessions", "times": 2, "researched_min": 16}
    monkeypatch.setattr(remediation.urllib.request, "urlopen",
                        lambda url, timeout=5: io.BytesIO(json.dumps(fnd).encode()))
    d = model.Diagnosis("fact:bess-drops", "rc", 0.9, ["bess-drops FAILED [x]: drops"], [], "causal", {}, "", {})
    prior = remediation._finding_prior(d, None)
    assert prior["observations"][0]["step"] == "researched-before"
    assert prior["observations"][0]["finding"]["cause"] == "replies to released sessions"


def test_the_users_service_the_radio_path_and_outage_preventers_are_never_parked(monkeypatch):
    """Live 2026-10-21: ue-journey (the phone's registration), kpi:cells_on_air (cell off air) and
    amf-ue-context-unreadable were parked 'not affecting' and hidden while the phone had no network for an hour."""
    incidents, srv, cards = _fresh(monkeypatch, serving=False)
    for root in ("ue-journey:001010100007489", "kpi:cells_on_air", "amf-ue-context-unreadable", "cu-n2:ocudu-cu"):
        inc = _stalled(incidents, root)
        inc["parked"] = {"since": 0, "why": "wrongly parked by 1.87"}          # an old wrong parking wakes up
        incidents._stall_pass({root: {"id": root, "status": "fail"}}, {"up": {}})
        assert not inc.get("parked"), root
