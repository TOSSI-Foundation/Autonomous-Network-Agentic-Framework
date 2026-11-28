# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Coordination scorecard (offline), 2026-09-29: the master sees every change and every NF instance, relates a fault to
the change that preceded it, assigns new instances to the agent that owns them, and hands the lead agent's
investigation that context as evidence.
Run:  python3 tests/test_coordination.py   (or pytest)
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"

import TossiANAF_core  # noqa: E402

CALLS: list = []
REPLY: dict = {}
sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(
    call=lambda agent, skill, params, timeout_s=60: CALLS.append((agent, skill, params)) or REPLY.get(skill))
from TossiANAF_core import actgate, config, investigate, model, toolbox  # noqa: E402
from master_agent import a2a_skills, incidents, inventory, journal, status_api  # noqa: E402

config.report_action = lambda *a, **k: None


def _reset():
    journal._STATE.update(changes=[], seq=0); journal._LOADED["done"] = True
    inventory._STATE.update(instances={}, llm_assigned={}); inventory._LOADED["done"] = True
    incidents._STATE.update(incidents={}, lease=None, last_change=0.0, seq=0); incidents._LOADED["done"] = True
    CALLS.clear(); REPLY.clear()


def F(fid, ok, owner="cp", **kw):
    return model.fact(fid, ok, owner, "e", source="t", scope="s", **kw)


# ---- the change journal + the correlator ----------------------------------------------------------------------------
def test_a_fault_is_related_to_the_change_that_touched_its_part_of_the_core_just_before():
    _reset()
    onset = time.time() - 60
    scale = journal.record({"by": "infra-agent", "action": "scale-nf", "target": "upf2", "ts": onset - 30,
                            "touches": toolbox.touches("scale-nf", {"nf": "upf", "action": "out"}),
                            "detail": "scaled out upf2 — PFCP association VERIFIED"})
    journal.record({"by": "infra-agent", "action": "set-upf-route", "ts": onset - 20, "touches": ["upf"]})
    journal.record({"by": "infra-agent", "action": "restart-amf-gated", "ts": onset - 7200, "touches": ["amf"]})
    nrf_fault = F("sbi-dead-peer", False, callers=["nrf"], first_failed_at=onset)
    rel = journal.related(nrf_fault)
    assert [r["id"] for r in rel] == [scale["id"]]                 # the config push, not the route, not 2 h ago
    assert rel[0]["seconds_before_fault"] == 30 and "30 s before" in journal.describe(rel[0])
    assert journal.related(F("bess-drops", False, owner="upf", first_failed_at=onset))   # the UPF side too


def test_what_each_change_touches_is_declared_with_the_action():
    assert set(toolbox.touches("scale-nf", {"nf": "upf"})) >= {"upf", "smf", "cp-config"}
    assert "smf" in toolbox.touches("rollout-restart", {"deploy": "smf"})
    assert "amf" in toolbox.touches("restart-sandbox", {"pod": "amf-55566dc759-7kwvc"})
    assert "nrf" in toolbox.touches("delete-records", {"db": "aether", "collection": "Subscriptions"})


def test_every_change_an_agent_makes_is_reported_to_the_master():
    _reset()
    actgate.changed("infra-agent", "set-upf-route", "192.168.1.119/32", "fact:upf-route-to-gnb",
                    args={"dst": "192.168.1.119/32", "dev": "access"}, detail="route replaced")
    for _ in range(40):
        if CALLS:
            break
        time.sleep(0.05)
    agent, skill, params = CALLS[-1]
    assert skill == "change-event" and params["touches"] == ["upf"] and params["detail"] == "route replaced"


def test_the_master_relates_it_in_the_incident_and_gives_the_context_to_the_investigation():
    _reset()
    onset = time.time() - 100
    journal.record({"by": "infra-agent", "action": "scale-nf", "target": "upf2", "ts": onset - 40,
                    "touches": ["upf", "smf", "simapp", "cp-config"], "detail": "scaled out upf2"})
    dead = F("sbi-dead-peer", False, callers=["nrf"], first_failed_at=onset)
    upf = F("upf-instance:aether-upf2", True, owner="upf")
    status_api._facts.clear()
    status_api._facts.update({"tossicore-cp-agent": {"ts": time.time(), "facts": [dead]},
                              "tossicore-upf-agent": {"ts": time.time(), "facts": [upf]}})
    incidents.update({"tossicore-cp-agent": {"roots": [{"fact": "sbi-dead-peer", "owner": "cp"}]}},
                     {"sbi-dead-peer": dead, "upf-instance:aether-upf2": upf}, {"services": {}})
    inc = incidents.snapshot()["incidents"][0]
    assert inc["related_changes"][0]["action"] == "scale-nf"
    assert any(e["kind"] == "correlated" and "40 s before" in e["detail"] for e in inc["events"])
    ctx = a2a_skills.incident_context({"root": "sbi-dead-peer", "from": "tossicore-cp-agent"})
    assert ctx["related_changes"] and any(p["fact"] == "upf-instance:aether-upf2" for p in ctx["peer_evidence"])
    REPLY["incident-context"] = ctx                                 # the lead agent's investigation pulls it
    ev = investigate.master_context("tossicore-cp-agent", {"fact": dead, "explains": []})
    chg = next(v for k, v in ev.items() if k.startswith("master:change:"))
    assert chg["role"] == "chain" and "40 s BEFORE this fault began" in chg["text"]     # citable evidence
    assert any(k == "master:peer:upf-instance:aether-upf2" for k in ev)


# ---- the inventory ----------------------------------------------------------------------------------------------------
def test_new_upfs_are_assigned_to_the_upf_agent_and_journalled_the_first_look_is_not_a_change():
    _reset()
    inventory.event({"op": "sync", "kind": "upf", "by": "infra-agent",
                     "instances": [{"namespace": "aether-5gc", "name": "tossi-core", "ready": "1/1"}]})
    assert not journal.recent()                                     # already running when we looked: not a change
    inventory.event({"op": "add", "kind": "upf", "namespace": "aether-upf2", "name": "upf2", "by": "infra-agent"})
    mine = inventory.for_owner("tossicore-upf-agent")
    assert {r["namespace"] for r in mine} == {"aether-5gc", "aether-upf2"}
    assert journal.recent()[-1]["action"] == "instance-added"
    inventory.event({"op": "sync", "kind": "upf", "by": "infra-agent", "instances": []})   # a failed look
    assert len(inventory.for_owner("tossicore-upf-agent")) == 2
    inventory.event({"op": "sync", "kind": "upf", "by": "infra-agent",
                     "instances": [{"namespace": "aether-5gc", "name": "tossi-core"}]})         # upf2 is gone
    assert [r["namespace"] for r in inventory.for_owner("tossicore-upf-agent")] == ["aether-5gc"]
    assert journal.recent()[-1]["action"] == "instance-removed"


def test_a_kind_no_agent_owns_is_assigned_once_by_the_llm():
    _reset()
    real = config.chat
    asked = []
    config.chat = lambda *a, **k: asked.append(1) or "infra"
    try:
        inventory.event({"op": "add", "kind": "ptp4l", "namespace": "kube-system", "name": "ptp", "by": "infra-agent"})
        inventory.event({"op": "add", "kind": "ptp4l", "namespace": "other", "name": "ptp2", "by": "infra-agent"})
        assert {r["owner"] for r in inventory.snapshot()["instances"]} == {"infra-agent"} and len(asked) == 1
    finally:
        config.chat = real


# ---- the UPF agent watches every UPF it owns ---------------------------------------------------------------------------
def test_the_upf_agent_watches_every_upf_it_owns():
    """Every UPF it owns IN DEPTH (2026-10-14): a scaled-out UPF gets the primary's facts, named '<kind>:<instance>'
    with attribute upf; an unobservable one says why; the primary keeps its own (unsuffixed) facts."""
    import json as _json
    import time as _time
    from TossiANAF_core import tools
    from tossicore_upf_agent import domain as upf
    real = (tools.pods_in, tools.exec_in, tools.kubectl_in, tools.pods_with_container, tools.pod_with_container,
            upf._assigned_upfs)
    upf._INSTANCE_VIEW["t"] = 0
    upf._INST_LOGS.clear()
    upf._assigned_upfs = lambda: [{"kind": "upf", "namespace": "aether-5gc", "name": "tossi-core"},
                                  {"kind": "upf", "namespace": "aether-upf2", "name": "upf2"},
                                  {"kind": "upf", "namespace": "aether-upf3", "name": "upf3"}]
    tools.pods_in = lambda ns: (([{"name": "upf-0", "phase": "Running", "ready": ["bessd", "pfcp-agent"],
                                   "containers": ["bessd", "pfcp-agent"]}], "") if ns == "aether-upf2"
                                else ([], "Forbidden: pods is forbidden"))
    tools.pod_with_container = lambda c, s="": "upf-0"
    tools.pods_with_container = lambda c, s="", running=False: ["upf-0"]          # only the primary in its namespace
    tools.exec_in = lambda ns, pod, c, cmd: ("  accessQ0FastPI::PMDPort()\n  pdrLookup::WildcardMatch(x, 3 rules)\n"
                                             if cmd[:2] == ["bessctl", "show"] else
                                             '{"gtppsc": true}@@SPLIT@@{"gtppsc": true}')
    started = _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(_time.time() - 600))
    now = _time.strftime("%Y-%m-%dT%H:%M:%S", _time.gmtime(_time.time() - 30))

    def kin(ns, args, timeout=30):
        if args[:2] == ["get", "pod"] and args[-1] == "json":
            return _json.dumps({"metadata": {"name": "upf-0", "uid": "u"}, "status": {"phase": "Running",
                                "containerStatuses": [{"name": c, "ready": True, "restartCount": 0,
                                                       "state": {"running": {"startedAt": started}}}
                                                      for c in ("bessd", "pfcp-agent", "routectl")]}})
        if args[:2] == ["get", "pod"]:
            return "u/0"
        if args[0] == "logs" and "pfcp-agent" in args:
            return f"{now}.0Z created PFCPConn from: 10.42.0.178:8805 to: 10.43.108.154:8805\n"   # from: itself, to: the SMF side
        return ""
    tools.kubectl_in = kin
    try:
        facts, summary = upf._instance_facts()
        by = {f["id"]: f for f in facts}
        assert not any(i.endswith(":aether-5gc/upf-0") for i in by)          # the primary has its own facts
        i2 = "aether-upf2/upf-0"
        assert by[f"upf-datapath-pod:{i2}"]["status"] == "ok" and by[f"bess-pipeline:{i2}"]["status"] == "ok"
        assert by[f"bess-pdr-rules:{i2}"]["rules"] == 3
        assert by[f"pfcp-peer:{i2}"]["status"] == "ok" and "10.43.108.154" in by[f"pfcp-peer:{i2}"]["evidence"]
        assert all(f.get("upf") for f in facts)                              # every instance fact names its UPF
        u3 = by["upf-datapath-pod:aether-upf3/upf3"]
        assert u3["status"] == "unknown" and "observer role" in u3["evidence"]
        assert {s["namespace"] for s in summary} == {"aether-upf2", "aether-upf3"}
    finally:
        (tools.pods_in, tools.exec_in, tools.kubectl_in, tools.pods_with_container, tools.pod_with_container,
         upf._assigned_upfs) = real
        upf._INSTANCE_VIEW["t"] = 0
        upf._INST_LOGS.clear()


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted((k, v) for k, v in dict(globals()).items() if k.startswith("test_")):
        try:
            fn()
            print(f"PASS {name}")
        except Exception as e:  # noqa: BLE001
            fails += 1
            import traceback
            traceback.print_exc()
            print(f"FAIL {name}: {type(e).__name__}: {e}")
    print("ALL PASS" if not fails else f"{fails} FAILED")
    sys.exit(1 if fails else 0)
