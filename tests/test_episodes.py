# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
An outage and its recovery remembered as ONE linked episode, replayed at once when it recurs (operator 2026-10-22: "if
this problem has occurred before its related context should be saved in memory ... it should take 1-2 min at most, fix
everything, don't try anything unnecessary"). The patterns below are the live PFCP-agent crash of 2026-10-22: N4
refused, bessd crashed with it, routes empty, routectl down, the phone's session dropped.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))

from TossiANAF_core import actgate, episodes  # noqa: E402
from TossiANAF_core.model import ActionResult  # noqa: E402

PFCP = ["n4-accept", "n4-association-stable", "routectl-connected", "bess-access-routes", "bess-core-routes",
        "restart:bessd", "restart:pfcp-agent", "bess-session:192.168.64.4", "bess-uplink:192.168.64.4"]


def _facts(ids, extra=()):
    return [{"id": i, "status": "fail"} for i in [*ids, *extra]] + [{"id": "ue:001010100007489", "status": "ok"}]


def _fresh(monkeypatch):
    monkeypatch.setattr(episodes, "_ST", {"s": {}})
    episodes._OPEN.clear()
    episodes._REPLAY.clear()
    actgate.LEDGER.clear()


def _learn(monkeypatch, t0):
    """The first outage: per-fault repairs found the recovery; a preventive AMF repair ran in between."""
    episodes.track("infra-agent-192-168-1-115", _facts(PFCP[:3]), False, now=t0)
    episodes.track("infra-agent-192-168-1-115", _facts(PFCP), False, now=t0 + 60)
    actgate.LEDGER.extend([
        {"t": t0 + 100, "action": "restart-upf-container", "fault": "fact:n4-accept",
         "args": {"container": "pfcp-agent", "upf": "upf-0"}},
        {"t": t0 + 280, "action": "restart-amf-fresh", "fault": "amf-ue-context-unreadable", "args": {}},
        {"t": t0 + 310, "action": "restart-upf-container", "fault": "fact:routectl-connected",
         "args": {"container": "routectl"}},
        {"t": t0 + 320, "action": "restart-upf-container", "fault": "fact:n4-accept",
         "args": {"container": "pfcp-agent", "upf": "upf-0"}}])          # a repeat of the same step
    return episodes.track("infra-agent-192-168-1-115", _facts([]), True, now=t0 + 435)


def test_a_verified_recovery_is_remembered_as_one_linked_episode(monkeypatch):
    _fresh(monkeypatch)
    rec = _learn(monkeypatch, 1000.0)
    assert rec and rec["score"] == 1 and rec["took_s"] == 435.0
    assert [(a["action"], a["args"].get("container")) for a in rec["actions"]] == \
        [("restart-upf-container", "pfcp-agent"), ("restart-upf-container", "routectl")]   # no AMF, no repeat
    assert "bess-session:*" in rec["onset"] and "n4-accept" in rec["onset"]


def test_the_same_outage_again_is_recognised_while_another_is_not(monkeypatch):
    _fresh(monkeypatch)
    _learn(monkeypatch, 1000.0)
    again = ["n4-accept", "routectl-connected", "bess-core-routes", "bess-access-routes", "restart:bessd",
             "restart:pfcp-agent", "bess-session:192.168.64.9"]          # another UE address, same pattern
    assert episodes.match(_facts(again), now=5000.0)
    assert episodes.match(_facts(["host-ue-pool-route", "n4-accept"]), now=5000.0) is None


def test_a_replay_runs_the_whole_recovery_at_once_and_holds_the_per_fault_repairs(monkeypatch):
    _fresh(monkeypatch)
    rec = _learn(monkeypatch, 1000.0)
    from TossiANAF_core import remediation, toolgateway
    ran = []
    monkeypatch.setitem(remediation.PRIMITIVES, "restart-upf-container",
                        lambda a, authz, dry: ran.append(a["container"]) or ActionResult(True, f"{a['container']} ok"))
    monkeypatch.setattr(toolgateway, "check", lambda **kw: toolgateway.Verdict(True, "allow", "ok"))
    monkeypatch.setattr(toolgateway, "report_outcome", lambda *a, **k: None)
    monkeypatch.setattr(actgate, "_report_change", lambda *a, **k: None)
    monkeypatch.setattr(actgate, "_path", lambda: os.path.join(tempfile.mkdtemp(), "ledger.json"))

    class D:
        name, extra_primitives = "infra-agent-192-168-1-115", {}
    out = episodes.replay(rec, D(), now=time.time())
    assert ran == ["pfcp-agent", "routectl"] and all(o["ok"] for o in out)
    assert episodes.suppressed("fact:routectl-connected") and episodes.suppressed("fact:bess-session:192.168.64.9")
    assert not episodes.suppressed("amf-ue-context-unreadable")


def test_a_replay_is_credited_when_the_service_comes_back_and_debited_when_it_does_not(monkeypatch):
    _fresh(monkeypatch)
    rec = _learn(monkeypatch, 1000.0)
    t = 9000.0
    episodes._REPLAY.update(key=rec["key"], at=t + 70, onset=rec["onset"], judged=False)
    episodes.track("x", _facts(PFCP), False, now=t)
    episodes.track("x", _facts([]), True, now=t + 120)
    assert episodes._store()[rec["key"]]["score"] == 2
    episodes._OPEN.clear()
    episodes._REPLAY.update(key=rec["key"], at=t + 1000, onset=rec["onset"], judged=False)
    episodes.track("x", _facts(PFCP), False, now=t + 1000)
    episodes.track("x", _facts(PFCP), False, now=t + 1000 + episodes.REPLAY_VERIFY_S + 5)
    assert episodes._store()[rec["key"]]["score"] == 1                   # did not bring it back: scored down


def test_a_verified_fix_gives_its_budget_back(monkeypatch):
    from TossiANAF_core import toolgateway_service as g
    g._changes["infra-agent-192-168-1-115"].clear()
    for _ in range(6):
        g._changes["infra-agent-192-168-1-115"].append(time.time())
    assert g._blast_count("infra-agent-192-168-1-115") == 6
    for _ in range(2):
        g.refund("infra-agent-192-168-1-115")
    assert g._blast_count("infra-agent-192-168-1-115") == 4


def test_a_problem_about_a_sim_that_is_not_on_the_network_does_not_affect_the_service():
    from master_agent import incidents
    merged = {"bess-session:192.168.64.7": {"id": "bess-session:192.168.64.7", "status": "fail",
                                            "evidence": "the SMF holds an active session for UE imsi-001010100007488"},
              "ue:001010100007489": {"id": "ue:001010100007489", "status": "ok"}}
    aff, why = incidents._impact({"root": "bess-session:192.168.64.7"}, merged, {}, serving=False)
    assert not aff and "imsi-001010100007488" in why
    merged["ue:001010100007488"] = {"id": "ue:001010100007488", "status": "ok"}
    _, why = incidents._impact({"root": "bess-session:192.168.64.7"}, merged, {}, serving=False)
    assert "not on the network" not in why                               # that phone is online: judged as usual


def test_a_stale_path_reading_never_decides_served():
    """Live 2026-10-22 06:20: upf-route-to-gnb, read while routectl restarted (routes empty), was not refreshed for 150 s
    and kept 'not served' after the phone's data was back."""
    from TossiANAF_core import service_truth
    service_truth._DATA_SEEN.clear()
    now = time.time()
    ue = [{"id": "ue:001010100007489", "status": "ok"}, {"id": "pdu:001010100007489", "status": "ok"},
          {"id": "hop:uplink-on-wire", "status": "ok", "collected_at": now - 5},
          {"id": "hop:downlink-to-gnb", "status": "ok", "collected_at": now - 5}]
    assert service_truth.serving(ue, now=now)[0]
    stale = {"id": "upf-route-to-gnb", "status": "fail", "collected_at": now - 153, "evidence": "access routes: []"}
    assert service_truth.serving(ue[:2] + [stale], now=now + 10)[0]
    fresh = {**stale, "collected_at": now + 5}
    assert not service_truth.serving(ue[:2] + [fresh], now=now + 10)[0]


def test_the_damage_of_a_past_event_is_repaired_not_the_event():
    """Live 2026-10-22: 'restart:bessd' (a crash that already happened) stayed the verdict for 5 min while the routectl
    it disconnected — failing, not flagged as measured — was never acted on."""
    from TossiANAF_core import diagnosis
    facts = [{"id": "restart:bessd", "status": "fail", "event": True, "evidence": "bessd restarted 4x"},
             {"id": "routectl-connected", "status": "fail", "evidence": "routectl lost bessd"},
             {"id": "bess-core-routes", "status": "fail", "evidence": "coreRoutes EMPTY"}]
    r = {"fact": facts[0], "explains": ["routectl-connected", "bess-core-routes"]}
    ca = {"explained": {"routectl-connected": ["restart:bessd"], "bess-core-routes": ["restart:bessd", "routectl-connected"]}}
    got = diagnosis._actionable(r, ca, facts)
    assert got["fact"]["id"] == "routectl-connected" and got["fact"]["after_event"] == "restart:bessd"


def test_a_stale_session_of_a_sim_that_left_is_last_in_line():
    from TossiANAF_core import diagnosis
    facts = [{"id": "ue:001010100007489", "status": "ok"}]
    other = {"id": "bess-session:192.168.64.7", "evidence": "the SMF holds a session for UE imsi-001010100007488"}
    mine = {"id": "bess-session:192.168.64.4", "evidence": "the SMF holds a session for UE imsi-001010100007489"}
    assert diagnosis._off_network(other, facts) and not diagnosis._off_network(mine, facts)


def test_during_an_outage_model_time_goes_to_the_outage(monkeypatch):
    from master_agent import a2a_skills, known_good
    monkeypatch.setattr(known_good, "now_view", lambda: {"serving": False})
    merged = {"kpi:ul_bler": {"id": "kpi:ul_bler", "status": "fail", "owner": "du", "evidence": "BLER 12%"},
              "routectl-connected": {"id": "routectl-connected", "status": "fail", "owner": "upf", "evidence": "x"}}
    assert "outage first" in a2a_skills._outage_first("kpi:ul_bler", merged)
    assert a2a_skills._outage_first("routectl-connected", merged) == ""
    monkeypatch.setattr(known_good, "now_view", lambda: {"serving": True})
    assert a2a_skills._outage_first("kpi:ul_bler", merged) == ""          # served: side issues get their turn


def test_a_root_the_judge_names_for_a_failing_service_gets_model_time(monkeypatch):
    """Live 2026-11-18 (ntn-pos): the judge named du-cell:? the first failure of registration, PDU session and internet;
    the gate held it back as a side issue (layer ran-radio is not in its list) and no agent concluded for 14 min."""
    from master_agent import a2a_skills, known_good, status_api
    monkeypatch.setattr(known_good, "now_view", lambda: {"serving": False})
    monkeypatch.setattr(status_api, "verdict", lambda: {"services": {
        "registration": {"health": "fail", "first_failure": {"id": "du-cell:?", "agent": "du-agent"}},
        "ran-n2": {"health": "ok", "first_failure": None}}})
    merged = {"du-cell:?": {"id": "du-cell:?", "status": "fail", "owner": "du", "evidence": "no cell on air"},
              "kpi:ul_bler": {"id": "kpi:ul_bler", "status": "fail", "owner": "du", "evidence": "BLER 12%"}}
    assert a2a_skills._outage_first("du-cell:?", merged) == ""
    assert "outage first" in a2a_skills._outage_first("kpi:ul_bler", merged)     # not named: still waits


def test_radio_quality_alone_never_reads_as_f1_failing():
    """Live 2026-10-22: during a core outage the phone's retries raised HARQ/BLER; the dashboard tile 'CU-DU link (F1)'
    read failing while F1, N2 and the cell were up."""
    from master_agent import judge
    now = time.time()
    du = [{"id": "du-f1c:ocudu-du", "status": "ok", "owner": "du", "evidence": "F1 up", "collected_at": now},
          {"id": "du-cell:1", "status": "ok", "owner": "du", "evidence": "on air", "collected_at": now},
          {"id": "du-harq:1", "status": "fail", "owner": "du", "evidence": "UL HARQ 80%", "collected_at": now},
          {"id": "kpi:ul_bler", "status": "fail", "owner": "du", "evidence": "BLER 12%", "collected_at": now}]
    v = judge.judge({"du-agent": {"ts": now, "facts": du}}, now=now, expected={"du-agent"})
    assert v["services"]["ran-cu-du"]["health"] == "degraded"
    du[1] = {**du[1], "status": "fail", "evidence": "cell off air"}
    v = judge.judge({"du-agent": {"ts": now, "facts": du}}, now=now, expected={"du-agent"})
    assert v["services"]["ran-cu-du"]["health"] == "fail"                 # the cell off air IS the RAN failing


def test_background_model_work_waits_while_the_operator_waits():
    from master_agent import llm_budget
    llm_budget._POOL.clear()
    llm_budget._WAITING.clear()
    llm_budget.operator_waiting("IR-1", True)
    r = llm_budget.slot({"op": "acquire", "id": "a", "model": "m", "lane": "background", "holder": "du-agent"})
    assert not r["granted"] and "operator is waiting" in r["reason"]
    assert llm_budget.slot({"op": "acquire", "id": "b", "model": "m", "lane": "live", "holder": "x"})["granted"]
    assert llm_budget.slot({"op": "acquire", "id": "c", "model": "m", "lane": "operator", "holder": "master"})["granted"]
    llm_budget.operator_waiting("IR-1", False)
    for sid in ("b", "c"):
        llm_budget.slot({"op": "release", "id": sid, "model": "m"})
    assert llm_budget.slot({"op": "acquire", "id": "d", "model": "m", "lane": "background", "holder": "du-agent"})["granted"]
