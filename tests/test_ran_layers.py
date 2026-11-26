# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The TOSSI RAN layer agents (the RAN team's ran-agents service) as agents of this TossiANAF (master_agent/ran_layers.py):
each one's state becomes facts like every agent's, a silent service is "unknown" (never healthy), each gets a Registry
card with no skill; their gateway takes the master's repair lease over REST before every change."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))
os.environ.setdefault("TOSSIANAF_AGENT_TOKEN", "agent-tok")
import TossiANAF_core  # noqa: E402
sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=lambda *a, **k: None)
from master_agent import ran_layers  # noqa: E402
from master_agent import status_api as sa  # noqa: E402
from TossiANAF_core import config  # noqa: E402
# config reads these once, at its first import, which another test file may have made (see test_approvals.py)
config.AGENT_TOKEN = "agent-tok"
config.MEMORY_PATH = os.path.join(tempfile.mkdtemp(), "skillhub.db")

VIEW = {"killed": False, "agents": [
    {"name": "phy", "title": "PHY agent", "layer": "phy", "status": "idle", "grant": "act", "error": "",
     "description": "Watches the radio. Acts on PHY settings."},
    {"name": "mac", "title": "MAC agent", "layer": "mac", "status": "error", "error": "kubectl timed out"},
]}
FULL = {"killed": False, "agents": [{"name": n, "title": t, "layer": l, "status": "idle"} for n, t, l in (
    ("phy", "PHY agent", "phy"), ("mac", "MAC / scheduler agent", "mac"), ("rlc", "RLC agent", "rlc"),
    ("pdcp", "PDCP / SDAP agent", "pdcp"), ("rrc", "RRC / mobility agent", "rrc"), ("slice", "Slice / SLA agent", "mac"),
    ("ru", "RU / fronthaul agent", "ru"), ("healer", "Healer agent", "ops"), ("supervisor", "Supervisor", "all"))]}


def facts_of(out, name):
    return out[name]["facts"][0]


def test_each_layer_agent_publishes_one_running_fact_in_its_own_name():
    out = ran_layers.published(VIEW, [], 100.0)
    assert set(out) == {"ran-phy-agent", "ran-mac-agent"}
    phy, mac = facts_of(out, "ran-phy-agent"), facts_of(out, "ran-mac-agent")
    assert phy["id"] == "ran-phy-agent-running" and phy["ok"] is True and out["ran-phy-agent"]["health"] == "ok"
    assert mac["ok"] is False and "kubectl timed out" in mac["evidence"] and out["ran-mac-agent"]["health"] == "degraded"
    assert out["ran-phy-agent"]["org"] == "ran" and out["ran-phy-agent"]["layer"] == "phy"
    assert out["ran-phy-agent"]["role"] == "Watches the radio" and out["ran-phy-agent"]["title"] == "PHY agent"


def test_the_kill_switch_is_a_fault_for_every_layer_agent():
    out = ran_layers.published({**VIEW, "killed": True}, [], 100.0)
    assert all(facts_of(out, n)["ok"] is False and "kill switch" in facts_of(out, n)["evidence"] for n in out)


def test_a_silent_service_is_unknown_for_the_agents_seen_before_never_healthy():
    out = ran_layers.published(None, ["ran-phy-agent"], 100.0)
    f = facts_of(out, "ran-phy-agent")
    assert list(out) == ["ran-phy-agent"] and f["ok"] is None and f["status"] == "unknown"
    assert out["ran-phy-agent"]["health"] == "unknown"
    assert ran_layers.published(None, [], 100.0) == {}           # never seen: nothing invented


def test_its_card_is_found_by_name_and_routes_nothing_over_a2a():
    c = ran_layers.card(VIEW["agents"][0], url="http://ran-agents:8100")
    assert c["name"] == "ran-phy-agent" and c["provider"]["organization"] == "ran" and c["skills"] == []
    assert c["supportedInterfaces"][0]["url"] == "http://ran-agents:8100"


def test_nothing_runs_without_the_service_address():
    assert ran_layers.read(url="") is None


def test_a_round_keeps_the_facts_and_registers_each_card_once(monkeypatch):
    sent = []
    monkeypatch.setattr(ran_layers, "read", lambda: VIEW)
    monkeypatch.setattr(ran_layers, "_register", sent.append)
    state: dict = {}
    ran_layers._round(state)
    ran_layers._round(state)                                     # the second round: cards are fresh, nothing sent
    assert [c["name"] for c in sent] == ["ran-phy-agent", "ran-mac-agent"]
    assert sa._facts["ran-mac-agent"]["facts"][0]["ok"] is False
    assert sa._kpis["ran-mac-agent"]["kpis"]["running"]["healthy"] is False          # listed on the Agents page
    monkeypatch.setattr(ran_layers, "read", lambda: None)        # then the service stops answering
    ran_layers._round(state)
    assert sa._facts["ran-phy-agent"]["facts"][0]["status"] == "unknown"
    for n in ("ran-phy-agent", "ran-mac-agent"):
        sa._facts.pop(n, None)
        sa._kpis.pop(n, None)


def test_the_lease_over_rest_takes_the_agent_token_and_one_holder_at_a_time():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), sa._Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def post(body, tok="agent-tok"):
        req = urllib.request.Request(base + "/api/v1/agents/lease", json.dumps(body).encode(),
                                     {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as x:
            return x.code, json.loads(x.read() or b"{}")
    try:
        root = "ran-test-root-lease"
        assert post({"op": "acquire", "holder": "ran-x", "root": root}, tok="wrong")[0] == 401
        assert post({"holder": "ran-x", "root": root})[0] == 400                 # no op: refused, never "report"
        code, r = post({"op": "acquire", "holder": "ran-x", "root": root, "fault": "t"})
        assert code == 200 and r["granted"] is True
        code, r = post({"op": "acquire", "holder": "cu-agent", "root": root})
        assert code == 200 and r["granted"] is False and "ran-x" in r["reason"]  # the other holder waits
        code, r = post({"op": "release", "holder": "ran-x", "root": root, "changed": False})
        assert code == 200 and r.get("released") is True
        assert post({"op": "acquire", "holder": "cu-agent", "root": root})[1]["granted"] is True
        post({"op": "release", "holder": "cu-agent", "root": root})
    finally:
        srv.shutdown()


def test_the_layer_agents_sit_under_the_du_cu_and_ran_supervisor_by_their_own_layer():
    out = ran_layers.published(FULL, [], 1.0)
    up = {n.removeprefix("ran-").removesuffix("-agent"): b["parents"] for n, b in out.items()}
    sup = "ran-supervisor-agent"
    assert up["supervisor"] == ["master"] and out[sup]["adopts"] == ["cu-agent", "du-agent"]
    assert out[sup]["title"] == "RAN supervisor"
    assert up["phy"] == up["mac"] == up["rlc"] == up["slice"] == ["du-agent", sup, "master"]     # the DU's layers
    assert up["pdcp"] == up["rrc"] == ["cu-agent", sup, "master"]                                 # the CU's (PDCP/SDAP)
    assert up["ru"] == up["healer"] == [sup, "master"]
    no_sup = ran_layers.published({"agents": [a for a in FULL["agents"] if a["layer"] != "all"]}, [], 1.0)
    assert no_sup["ran-phy-agent"]["parents"] == ["du-agent", "master"]


def test_the_agents_page_lists_them_from_their_snapshot_with_one_real_reading():
    out = ran_layers.published(VIEW, [], 5.0)
    s = ran_layers.snapshot(out["ran-mac-agent"])
    assert s["kpis"]["running"] == {"value": 0.0, "healthy": False, "detail": out["ran-mac-agent"]["facts"][0]["evidence"]}
    assert s["parents"] == ["du-agent", "master"] and s["ts"] == 5.0 and s["title"] == "MAC agent"
    unknown = ran_layers.snapshot(ran_layers.published(None, ["ran-mac-agent"], 6.0)["ran-mac-agent"])
    assert unknown["kpis"]["running"]["healthy"] is None and unknown["kpis"]["running"]["value"] is None


def test_without_a_ran_to_read_the_layer_agents_are_not_shown_at_all(monkeypatch):
    """Live 2026-11-13: their service had one test gNB with no control link and 0 cells: its nine agents read nothing,
    yet the Agents page showed each as "ok". Not shown until a cell or a live link feeds them."""
    assert ran_layers.watching({"cells": [], "links": [], "procs": [{"state": "running"}]}) is False
    assert ran_layers.watching({"cells": [], "links": [{"endpoint": "gnb", "up": True}]}) is True
    assert ran_layers.watching({"cells": [{"pci": 1}], "links": []}) is True
    assert ran_layers.watching(None) is False
    monkeypatch.setattr(ran_layers, "_register", lambda c: None)
    state: dict = {}
    monkeypatch.setattr(ran_layers, "read", lambda: {**VIEW, "watching": True})
    ran_layers._round(state)
    assert "ran-phy-agent" in sa._kpis and "ran-phy-agent" in sa._facts
    monkeypatch.setattr(ran_layers, "read", lambda: {**VIEW, "watching": False})
    ran_layers._round(state)
    assert "ran-phy-agent" not in sa._kpis and "ran-mac-agent" not in sa._facts and state["known"] == []
    assert ran_layers.STATUS["answering"] is True and ran_layers.STATUS["watching"] is False   # what the NMS shows
    monkeypatch.setattr(ran_layers, "read", lambda: None)
    ran_layers._round(state)
    assert ran_layers.STATUS["answering"] is False and ran_layers.STATUS["watching"] is None



def test_what_a_layer_agent_finds_is_one_fault_of_its_cu_or_du(monkeypatch):
    """Operator 2026-11-14: his CU agent and their PDCP agent may see the same problem and solve it different ways. What
    a layer agent's last run found becomes a failing fact the master's incidents carry, owned by it, on its CU or DU;
    an old run's findings are not kept; a count that changes stays the same fault."""
    a = {"name": "pdcp", "title": "PDCP / SDAP agent", "layer": "pdcp", "status": "idle", "last_run": 1000.0,
         "last_triggers": ["PDCP DL latency 6200 us over 5000 us"]}
    f = ran_layers.findings(a, 1100.0)
    assert len(f) == 1 and f[0]["ok"] is False and f[0]["scope"].startswith("the CU") and "6200" in f[0]["evidence"]
    again = ran_layers.findings({**a, "last_triggers": ["PDCP DL latency 7400 us over 5000 us"]}, 1100.0)
    assert again[0]["id"] == f[0]["id"]                                             # the same fault, new numbers
    assert ran_layers.findings(a, 1000.0 + ran_layers.FINDING_S + 1) == []          # too old
    assert ran_layers.findings({**a, "layer": "mac"}, 1100.0)[0]["scope"].startswith("the DU")
    out = ran_layers.published({"agents": [a]}, [], 1100.0)["ran-pdcp-agent"]
    assert out["facts"][0]["id"] == "ran-pdcp-agent-running" and out["facts"][1]["id"] == f[0]["id"]


def test_tossis_cu_agent_and_their_pdcp_agent_never_change_the_cu_at_once(monkeypatch):
    """One lock per element: the CU agent and the RAN team's PDCP / RRC agents share the CU, the DU agent and their PHY,
    MAC, RLC, slice and RU agents the DU; a gNB restart takes both. After a change the element settles for everyone."""
    from master_agent import incidents
    monkeypatch.setattr(incidents, "_load", lambda: None)
    monkeypatch.setattr(incidents, "_save", lambda: None)
    monkeypatch.setattr(incidents, "MAX_REPAIRS", 4)          # room for parallel repairs: only the elements decide here
    incidents._STATE.clear()
    incidents._STATE.update({"incidents": {}, "leases": {}, "settle": {}, "lease": None, "last_change": 0.0, "seq": 0})
    assert incidents.ran_elements("cu-agent") == {incidents.RAN_CU} and incidents.ran_elements("ran-mac") == {incidents.RAN_DU}
    assert incidents.ran_elements("ran-pdcp") == {incidents.RAN_CU} and incidents.ran_elements("infra-agent") == set()
    assert incidents.ran_elements("ran-mac", "set_gnb_config") == {incidents.RAN_CU, incidents.RAN_DU}
    assert incidents.lease({"op": "acquire", "holder": "cu-agent", "root": "cu-n2:x"}, {})["granted"] is True
    r = incidents.lease({"op": "acquire", "holder": "ran-pdcp", "root": "ran:cu-up", "fault": "set_x"}, {})
    assert r["granted"] is False and "the CU" in r["reason"] and "cu-agent" in r["reason"]
    assert incidents.lease({"op": "acquire", "holder": "ran-mac", "root": "ran:cell:1", "fault": "set_ue_sched"}, {})["granted"]
    incidents.lease({"op": "release", "holder": "cu-agent", "root": "cu-n2:x", "changed": True}, {})
    r = incidents.lease({"op": "acquire", "holder": "ran-rrc", "root": "ran:cell:1/ho", "fault": "handover_ue"}, {})
    assert r["granted"] is False and "settling" in r["reason"] and "the CU" in r["reason"]      # the first fix shows first
    assert not [k for k in incidents._STATE["incidents"] if k.startswith("ran:")]               # their changes: their ledger
    incidents._STATE["leases"].clear()
    incidents._STATE["settle"].clear()



def test_a_layer_problem_of_tossis_cu_agent_goes_to_the_ran_teams_agent_once(monkeypatch):
    """Operator 2026-11-14: one owner per problem. TOSSI's CU/DU agents keep the process, links, PTP, VF and config;
    a layer problem (RRC, PDCP, scheduler...) is handed to the RAN team's supervisor once, the incident says so, and
    TOSSI's agent leaves it. Without their agents able to act (silent, no RAN, kill switch) TOSSI's agents go on."""
    from master_agent import incidents, ran_handoff
    asked = []
    monkeypatch.setattr(ran_handoff, "_ask", lambda goal: asked.append(goal) or True)
    monkeypatch.setattr(incidents, "_load", lambda: None)
    monkeypatch.setattr(incidents, "_save", lambda: None)
    incidents._STATE.clear()
    incidents._STATE.update({"incidents": {}, "leases": {}, "settle": {}, "lease": None, "last_change": 0.0, "seq": 0})
    ran_handoff._SENT.clear()
    assert ran_handoff.layer_of("RRC setup success rate 62% below 95%") == "rrc"
    assert ran_handoff.layer_of("DL BLER 23% on cell 1") == "mac" and ran_handoff.layer_of("PDCP DL latency high") == "pdcp"
    assert ran_handoff.layer_of("N2 to the AMF failing") is None and ran_handoff.layer_of("cu pod not ready") is None
    root = "cu-rrc-setup-rate"
    merged = {root: {"id": root, "ok": False, "evidence": "RRC setup success rate 62% below 95%"}}
    incidents._incident(root, agent="cu-agent")
    monkeypatch.setitem(ran_layers.STATUS, "answering", True)
    monkeypatch.setitem(ran_layers.STATUS, "watching", True)
    monkeypatch.setitem(ran_layers.STATUS, "killed", False)
    r = incidents.lease({"op": "acquire", "holder": "cu-agent", "root": root}, merged)
    assert r["granted"] is False and "RRC" in r["reason"] and "RAN team" in r["reason"]
    assert len(asked) == 1 and "RRC" in asked[0] and "62%" in asked[0]
    assert any(e.get("kind") == "handed-off" for e in incidents._STATE["incidents"][root].get("events") or [])
    incidents.lease({"op": "acquire", "holder": "cu-agent", "root": root}, merged)
    assert len(asked) == 1                                                     # handed over once
    n2 = {"cu-n2": {"id": "cu-n2", "ok": False, "evidence": "N2 to the AMF failing"}}
    assert incidents.lease({"op": "acquire", "holder": "cu-agent", "root": "cu-n2"}, n2)["granted"]   # TOSSI's own
    incidents._STATE["leases"].clear()
    monkeypatch.setitem(ran_layers.STATUS, "killed", True)                     # their kill switch: TOSSI acts
    assert incidents.lease({"op": "acquire", "holder": "cu-agent", "root": root}, merged)["granted"]
    incidents._STATE["leases"].clear()
    incidents._STATE["incidents"].clear()



def test_an_intent_about_ran_layers_goes_to_their_supervisor_and_its_reply_comes_back(monkeypatch):
    """The operator gives one intent on TOSSI's Intent page; one about RAN layer tuning reaches the RAN team's
    supervisor too, and its reply is one more step of the answer. Others, or with their agents unable to act, do not."""
    from master_agent import ran_handoff
    asked = []
    monkeypatch.setattr(ran_handoff, "_ask", lambda goal: asked.append(goal) or "q1")
    monkeypatch.setitem(ran_layers.STATUS, "answering", True)
    monkeypatch.setitem(ran_layers.STATUS, "watching", True)
    monkeypatch.setitem(ran_layers.STATUS, "killed", False)
    assert ran_handoff.ask_intent("lower the handover hysteresis on cell 1") == "q1" and "hysteresis" in asked[0]
    assert ran_handoff.ask_intent("how many network functions run?") == ""          # not a RAN layer: theirs never
    monkeypatch.setitem(ran_layers.STATUS, "watching", False)
    assert ran_handoff.ask_intent("raise the DL throughput of slice 2") == ""       # no RAN feeds them
    monkeypatch.setattr(ran_layers, "URL", "http://ran-agents:8100")
    monkeypatch.setattr(ran_layers, "_get", lambda url, tok, path, timeout: {"chat": [
        {"id": "q1", "status": "answered", "answer": "set a3 offset 2 dB: approved and applied"},
        {"id": "q2", "status": "working", "answer": ""}]})
    assert ran_handoff.supervisor_reply("q1").startswith("set a3 offset")
    assert ran_handoff.supervisor_reply("q2") == "" and ran_handoff.supervisor_reply("") == ""
