# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The master seen as the Multi-Domain Orchestrator (MDO) and the Multi-Agent Orchestrator (MAO), and the TMF921-style
door to the Intent Management Function (operator decision 2026-11-19): every agent gets its tier and domain; the two
views are read from the state the master already keeps and carry no key; an intent sent the TMF921 way enters the same
flow as the NMS Intent page; the new routes need the operator's token. Nothing here changes what the agents do.
Run:  cd src && python -m pytest -q ../tests/test_architecture.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))

from TossiAN_core import architecture as arch  # noqa: E402


def test_every_agent_has_its_tier_and_domain():
    cases = {
        "master": ("orchestrator", "e2e", "MDO and MAO (Cross-Domain Agent)"),
        "infra-agent": ("domain", "cloud", "Cloud Domain Agent"),
        "infra-agent-192-168-1-113": ("domain", "cloud", "Cloud Domain Agent"),
        "ran-supervisor-agent": ("domain", "ran", "RAN Domain Agent"),
        "ran-pdcp-agent": ("specialist", "ran", "PDCP Agent"),
        "ran-healer-agent": ("specialist", "ran", "Healer Agent"),
        "tossicore-cp-agent": ("specialist", "core", "CP Agent"),
        "tossicore-upf-agent@five": ("specialist", "core", "UP Agent"),
        "cu-agent": ("specialist", "ran", "CU Agent"),
        "du-agent": ("specialist", "ran", "DU Agent"),
        "deploy-agent": ("deployment", "platform", "Core Deployment Agent"),
        "ran-deploy-agent": ("deployment", "platform", "RAN Deployment Agent"),
    }
    for agent, (tier, dom, role) in cases.items():
        t = arch.tier_of(agent)
        assert (t["tier"], t["domain"], t["role"]) == (tier, dom, role), (agent, t)
    assert arch.tier_of("something-else")["tier"] == "other"


def test_the_domain_layer_groups_agents_facts_and_incidents():
    agents = ["master", "tossicore-cp-agent", "tossicore-upf-agent", "infra-agent", "cu-agent", "ran-supervisor-agent"]
    out = arch.domains(agents, failing_by_agent={"tossicore-upf-agent": 2, "cu-agent": 1},
                       facts_by_agent={"tossicore-cp-agent": 10, "tossicore-upf-agent": 5, "cu-agent": 4},
                       open_incidents=[{"id": "INC-1", "agent": "tossicore-upf-agent", "root": "upf-route-to-gnb"},
                                       {"id": "INC-2", "agent": "master", "root": "service:ue-internet"}])
    assert [s["role"] for s in out["core"]["specialists"]] == ["CP Agent", "UP Agent"]
    assert out["core"]["played_by"] == "held by the MDO" and out["core"]["domain_agent"] == "Core Domain Agent"
    assert out["core"]["facts"] == 15 and out["core"]["failing"] == 2
    assert out["ran"]["agents"] == [{"agent": "ran-supervisor-agent", "role": "RAN Domain Agent"}]
    assert out["cloud"]["agents"][0]["role"] == "Cloud Domain Agent"
    assert [i["id"] for i in out["core"]["incidents"]] == ["INC-1"]
    assert [i["id"] for i in out["e2e"]["incidents"]] == ["INC-2"]       # the master's own cross-domain root


def test_every_named_component_maps_to_todays_code():
    names = {c["name"] for c in arch.COMPONENTS.values()}
    for must in ("Intent Management Function", "Cross-Domain Agent", "Service Orchestrator", "Network Inventory",
                 "Agent Registry", "Action Coordinator", "AI Gateway", "Agent Manager", "Action Gateway",
                 "Audit Trail", "Experience Store", "Knowledge Base", "Telemetry & Analytics"):
        assert must in names, must
    assert set(arch.components("mdo")) == {"intent-management-function", "cross-domain-agent", "service-orchestrator",
                                           "network-inventory"}
    assert all(c["today"] for c in arch.COMPONENTS.values())


def _stub_master(monkeypatch):
    import time as _t
    from master_agent import (incidents, inventory, journal, known_good, models_api, servers_api, status_api,
                              supervisor, understand)
    monkeypatch.setattr(status_api, "_facts", {
        "tossicore-upf-agent": {"ts": _t.time(), "facts": [{"id": "upf-route-to-gnb", "status": "fail"},
                                                           {"id": "nf-ready:upf", "status": "ok"}]},
        "tossicore-cp-agent": {"ts": _t.time(), "facts": [{"id": "nf-ready:amf", "status": "ok"},
                                                          {"id": "nf-ready:smf", "status": "ok"}]},
        "cu-agent": {"ts": _t.time() - 900, "facts": [{"id": "cu-n2", "status": "ok"}]}})
    monkeypatch.setattr(servers_api, "listing", lambda: {"servers": [
        {"name": "192-168-1-113", "address": "192.168.1.113", "connected": True, "user": "three"}]})
    monkeypatch.setattr(status_api, "_verdict", {"overall": {"health": "degraded"}})
    monkeypatch.setattr(status_api, "_intent_list", lambda: [
        {"execution_id": "local-abc12345", "intent": "why is UE-7488 slow?", "status": "done", "started": 1.0,
         "psop_name": "", "answer": "radio"}])
    monkeypatch.setattr(status_api, "_llm_budget", lambda: {
        "models": {"http://m:8084/v1": {"role": "primary", "name": "qwen3"}}, "running": [{"root": "r"}], "waiting": []})
    monkeypatch.setattr(supervisor, "instances", lambda: {"infra-agent": {"server": "one", "stack": "", "role": "infra"}})
    monkeypatch.setattr(supervisor, "snapshot", lambda: {"instances": {
        "infra-agent": {"server": "one", "stack": "", "role": "infra", "deploy": "x"}}})
    monkeypatch.setattr(incidents, "snapshot", lambda: {
        "incidents": [{"id": "INC-9", "root": "upf-route-to-gnb", "agent": "tossicore-upf-agent", "status": "open",
                       "opened": 5.0},
                      {"id": "INC-8", "root": "old", "agent": "cu-agent", "status": "resolved"}],
        "leases": [{"holder": "infra-agent", "root": "upf-route-to-gnb", "fault": "f", "since": 6.0,
                    "addresses": ["upf"], "priority": 3}]})
    monkeypatch.setattr(inventory, "snapshot", lambda: {"instances": [{"key": "upf-0"}, {"key": "amf-0"}]})
    monkeypatch.setattr(known_good, "listing", lambda: [{"last_seen": 9.0, "times": 4, "servers": {"one": {}}}])
    monkeypatch.setattr(understand, "pending", lambda: [{"id": "IR-1234567890", "intent": "scale the UPF",
                                                        "status": "confirm", "created": 2.0}])
    monkeypatch.setattr(journal, "snapshot", lambda limit=50: {"changes": [{"id": 1}, {"id": 2}]})
    monkeypatch.setattr(models_api, "current", lambda: {"main": {"url": "http://m:8084/v1", "model": "qwen3",
                                                                 "kind": "local", "key": "sk-SECRET-42"},
                                                        "rca": None})
    return status_api, understand


def test_the_mdo_view_is_read_from_the_masters_state(monkeypatch):
    _stub_master(monkeypatch)
    from master_agent import architecture_api as api
    v = api.mdo_view()
    assert v["short"] == "MDO"
    assert v["intent_management_function"]["component"] == "Intent Management Function"
    assert v["intent_management_function"]["readings_pending"] == 1
    assert v["cross_domain_agent"]["overall"] == "degraded" and v["cross_domain_agent"]["open_incidents"] == 1
    assert v["handles"].startswith("every domain")
    assert v["network_inventory"]["network_functions"] == ["amf", "smf", "upf"]
    assert v["network_inventory"]["servers"] == [{"name": "192-168-1-113", "address": "192.168.1.113", "connected": True}]
    assert v["network_inventory"]["known_good"] == [{"last_seen": 9.0, "times": 4, "servers": ["one"]}]
    assert v["cross_domain_agent"]["incidents"][0]["domain"] == "core"
    assert v["domains"]["core"]["failing"] == 1 and [i["id"] for i in v["domains"]["core"]["incidents"]] == ["INC-9"]
    assert v["domains"]["cloud"]["agents"] == [{"agent": "infra-agent", "role": "Cloud Domain Agent"}]


def test_the_mao_view_names_its_parts_and_carries_no_key(monkeypatch):
    _stub_master(monkeypatch)
    from master_agent import architecture_api as api
    v = api.mao_view()
    assert v["short"] == "MAO"
    assert v["handles"] == "every agent, in every domain"
    ac = v["action_coordinator"]
    assert ac["component"] == "Action Coordinator" and ac["leases"] == 1 and ac["held"][0]["holder"] == "infra-agent"
    assert set(ac["rules"]) == {"max_parallel", "lease_expires_s", "settle_s"}
    assert v["ai_gateway"]["models"] == {"primary": "qwen3"} and v["ai_gateway"]["running"] == [{"root": "r",
                                                                                                "holder": None,
                                                                                                "for_s": None}]
    assert v["ai_gateway"]["configured"] is True
    reg = {a["agent"]: a for a in v["agent_registry"]["agents"]}
    assert set(reg) >= {"master", "infra-agent", "tossicore-upf-agent", "cu-agent"}
    assert reg["tossicore-upf-agent"]["reporting"] and not reg["cu-agent"]["reporting"]     # cu-agent: 15 min silent
    assert reg["infra-agent"]["server"] == "one" and reg["cu-agent"]["role"] == "CU Agent"
    assert v["agent_manager"]["component"] == "Agent Manager"
    assert v["agent_manager"]["instances"] == [{"agent": "infra-agent", "server": "one", "stack": "", "role": "infra"}]
    assert v["audit_trail"]["recent_changes"] == 2 and len(v["audit_trail"]["changes"]) == 2
    assert "sk-SECRET-42" not in json.dumps(v)                       # a model key never leaves the master


def test_a_tmf921_intent_enters_the_same_flow_as_the_intent_page(monkeypatch):
    status_api, _ = _stub_master(monkeypatch)
    seen = {}

    def create(body):
        seen.update(body)
        return {"ok": True, "status": "understanding", "reading_id": "IR-aaaa111122"}
    monkeypatch.setattr(status_api, "_create_intent", create)
    from master_agent import architecture_api as api
    code, out = api.tmf_create({"name": "slow UE", "expression": {"@type": "TextExpression",
                                                                   "expressionValue": "why is UE-7488 slow?"},
                                "_by": "alice"})
    assert code == 201 and seen == {"intent": "why is UE-7488 slow?", "name": "slow UE", "_by": "alice"}
    assert out["id"] == "IR-aaaa111122" and out["href"].endswith("/IR-aaaa111122")
    assert out["lifecycleStatus"] == "feasibilityCheck" and out["@type"] == "Intent"
    assert api.tmf_create({"name": "nothing"})[0] == 400
    rows = api.tmf_list()
    assert [r["lifecycleStatus"] for r in rows] == ["awaitingApproval", "completed"]


def test_the_new_routes_need_the_operator_token(monkeypatch):
    status_api, understand = _stub_master(monkeypatch)
    from TossiAN_core import config
    monkeypatch.setattr(config, "OPERATOR_TOKEN", "op-tok")
    monkeypatch.setattr(config, "operator_identity",
                        lambda hdr: "operator" if hdr == "Bearer op-tok" else None)
    monkeypatch.setattr(understand, "get", lambda rid: {"intent": "scale the UPF", "status": "confirm",
                                                       "created": 2.0, "reading": {"reading": "add one UPF"}}
                        if rid == "IR-1234567890" else None)
    monkeypatch.setattr(status_api, "_intent_run", lambda eid: {"ok": False, "error": "no such execution"})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), status_api._Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def get(path, tok=None):
        req = urllib.request.Request(base + path, headers={"Authorization": f"Bearer {tok}"} if tok else {})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as x:
            return x.code, json.loads(x.read() or b"{}")
    try:
        assert get("/api/v1/agents/mdo")[0] == 401 and get("/api/v1/agents/mao", "wrong")[0] == 401
        assert get("/api/v1/agents/mdo", "op-tok")[1]["short"] == "MDO"
        assert get("/api/v1/agents/mao", "op-tok")[1]["short"] == "MAO"
        assert get("/tmf-api/intentManagement/v5/intent")[0] == 401
        code, one = get("/tmf-api/intentManagement/v5/intent/IR-1234567890", "op-tok")
        assert code == 200 and one["lifecycleStatus"] == "awaitingApproval" and one["tossi"]["reading"] == "add one UPF"
        assert get("/api/v1/agents/tmf-api/intentManagement/v5/intent/IR-0000000000", "op-tok")[0] == 404
        assert get("/api/v1/agents/status")[0] == 200                     # the existing routes are unchanged
    finally:
        srv.shutdown()
