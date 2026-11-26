# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Action-gate scorecard (offline): the 2026-09-26 restart cascade replayed through the gate every repair passes.
Run:  python3 tests/test_actgate.py   (or pytest)
"""
from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"          # local gate tests (the master has tests/test_master.py)
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"          # no gateway in unit tests (production fails closed)
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))

from TossiANAF_core import actgate, causality, model  # noqa: E402

actgate._published_actions = lambda: []

try:                                            # tests that stub the learned memory put the real one back
    import pytest

    @pytest.fixture(autouse=True)
    def _real_memory():
        from TossiANAF_core import memory
        real = memory.get_learned_runbook
        yield
        memory.get_learned_runbook = real
except ImportError:                             # plain `python3 tests/test_actgate.py`
    pass


def F(fid, ok, owner, ev="e", **kw):
    return model.fact(fid, ok, owner, ev, source="test", scope=kw.pop("scope", "y"), **kw)


def D(fault_id, evidence, inv=None):
    return model.Diagnosis(fault_id, "rc", 0.95, evidence, [], "causal", {}, "", {"investigation": inv or {}})


def _reset():
    actgate.LEDGER.clear()
    actgate._inflight.clear()                  # bounded-parallel repairs (2026-10-01): what is in flight, per object
    actgate._settle.clear()                    # per-object settle windows
    actgate._loaded["done"] = True             # never pick up a ledger file left by another run


# 05:08: the agents restarted pfcp-agent; N4 dropped; the UE's sessions are rejected
def live(now):
    return [F("gnb-n2", True, "ran"),
            F("restart:pfcp-agent", True, "upf", "pfcp-agent restarted 3x", scope="upf-0/pfcp-agent",
              finished_at=now - 60),
            F("n4-association-stable", False, "cp", "recovery timestamp changed x49"),
            F("pdu:001010100007488", False, "cp", "rejected by SMF: upf not associated", at=now - 20),
            F("ue-service:001010100007488", False, "cp", "registered UE has NO session for ['internet']"),
            F("bess-drops", False, "upf", "drops on 0 orphan teids")]


def test_own_restart_is_not_a_root_what_it_broke_is():
    _reset()
    now = time.time()
    actgate.changed("infra-agent", "restart-upf-container", "upf-0/pfcp-agent", "fact:bess-drops")
    actgate.LEDGER[-1]["t"] = now - 62
    facts = live(now)
    actgate.mark_own(facts)
    pf = {f["id"]: f for f in facts}["restart:pfcp-agent"]
    assert pf.get("self_caused") and "our own restart-upf-container" in pf["evidence"]
    roots = [r["fact"]["id"] for r in causality.analyze(facts)["roots"]]
    assert "restart:pfcp-agent" not in roots and "n4-association-stable" in roots


def test_a_restart_nobody_made_is_still_a_root():
    _reset()
    now = time.time()
    facts = live(now)
    actgate.mark_own(facts)
    roots = [r["fact"]["id"] for r in causality.analyze(facts)["roots"]]
    assert "restart:pfcp-agent" in roots                  # a real crash stays the cause it is


def test_gate_lets_the_cause_of_a_failing_ue_through():
    _reset()
    facts = live(time.time())
    assert actgate.check(D("smf-pfcp-reassociation-loop", ["n4-association-stable FAILED [x]: loop"]), facts) == ""
    assert actgate.check(D("smf-upf-not-associated", ["pdu:001010100007488 FAILED [x]: rejected"]), facts) == ""


def test_gate_refuses_a_root_that_explains_no_failing_service():
    _reset()
    why = actgate.check(D("fact:bess-drops", ["bess-drops FAILED [x]: drops"]), live(time.time()))
    assert "explains none of the failing services" in why        # the 04:36 cascade started here


def test_gate_refuses_when_no_ue_or_gnb_is_failing():
    _reset()
    facts = [F("gnb-n2", True, "ran"), F("n4-association-stable", False, "cp", "recovery timestamp changed")]
    why = actgate.check(D("smf-pfcp-reassociation-loop", ["n4-association-stable FAILED [x]: loop"]), facts)
    assert why.startswith("no live service is failing")          # operator: only while a UE is trying


def test_stale_ue_failure_is_not_impact():
    _reset()
    now = time.time()
    facts = [F("n4-association-stable", False, "cp"), F("pdu:1", False, "cp", at=now - 3600)]
    assert actgate.check(D("x", ["n4-association-stable FAILED [x]: y"]), facts).startswith("no live service")


def test_parallel_repairs_on_different_objects_and_per_object_settle():
    # operator 2026-10-01: repairs run in parallel unless their blast radius overlaps; only a changed object settles
    _reset()
    assert actgate.claim("a", addresses=["upf-0/routectl"]) == ""
    assert "in flight" in actgate.claim("b", addresses=["upf-0/routectl"])     # same object: waits
    assert actgate.claim("c", addresses=["amf"]) == ""                          # another object: runs at once
    actgate.release("a")
    actgate.release("c")
    actgate.changed("infra-agent", "rollout-restart", "deploy/upf-adapter", "f")
    assert "settling" in actgate.claim("b", addresses=["deploy/upf-adapter"])  # the changed object settles
    assert actgate.claim("d", addresses=["nrf"]) == ""                          # ...nothing else does
    actgate.release("d")
    actgate._settle["deploy/upf-adapter"] = time.time() - actgate.SETTLE_S - 1
    assert actgate.claim("b", addresses=["deploy/upf-adapter"]) == ""
    actgate.release("b")


def test_verified_means_the_root_cleared_not_the_diagnosis_changed():
    now = time.time()
    d = D("fact:n4-association-stable", ["n4-association-stable FAILED [x]: y"])
    still = [F("n4-association-stable", False, "cp")]
    assert not actgate.cleared(d, ["pdu:1"], still, now)
    fixed = [F("n4-association-stable", True, "cp"), F("pdu:1", False, "cp", at=now - 30)]
    assert actgate.cleared(d, ["pdu:1"], fixed, now)             # not retried since: not a failure
    again = [F("n4-association-stable", True, "cp"), F("pdu:1", False, "cp", at=now + 5)]
    assert not actgate.cleared(d, ["pdu:1"], again, now)         # failed AGAIN after the change


def test_a_root_that_reads_unknown_is_not_proof():
    # live 2026-10-14: mid-restart a soft UE's fact read unknown (no pod) and the repair was credited before it attached
    now = time.time()
    d = D("fact:du-ue:ocudu-ue-2", ["du-ue:ocudu-ue-2 FAILED [x]: released"])
    assert not actgate.cleared(d, [], [F("du-ue:ocudu-ue-2", None, "du")], now)
    assert not actgate.cleared(d, [], [F("du-ue:ocudu-ue-2", None, "du", na="attaching")], now)
    assert actgate.cleared(d, [], [F("du-ue:ocudu-ue-2", True, "du")], now)
    assert actgate.cleared(d, [], [], now)                          # gone: a fact published only while failing


def test_a_root_gone_while_its_nf_restarts_is_not_proof():
    # live 2026-10-14: du-hung:ocudu-du-2 vanished while the new DU pod was ContainerCreating — credited too early
    now = time.time()
    d = D("fact:du-hung:ocudu-du-2", ["du-hung:ocudu-du-2 FAILED [x]: stopped"])
    assert not actgate.cleared(d, [], [F("nf-ready:ocudu-du-2", False, "du")], now)
    assert actgate.cleared(d, [], [F("nf-ready:ocudu-du-2", True, "du")], now)


def test_llm_restart_must_be_named_by_the_proven_cause():
    from TossiANAF_core import remediation
    inv = {"status": "proven", "cause": "upf-adapter kept the association of the old pfcp-agent", "proof": "p"}
    d = D("fact:n4-association-stable", ["n4-association-stable FAILED [x]: y"], inv)
    assert remediation._named_by_diagnosis(d, "deploy/upf-adapter")
    assert not remediation._named_by_diagnosis(d, "deploy/amf")
    assert not remediation._named_by_diagnosis(d, "upf-0/bessd")


def test_probable_is_not_enough_to_act():
    from types import SimpleNamespace
    from TossiANAF_core import diagnosis
    dom = SimpleNamespace(runbooks={})
    d = D("fact:bess-drops", ["bess-drops FAILED [x]: y"], {"phase": "finished", "status": "probable"})
    assert "not proven" in diagnosis.awaiting_diagnosis(d, dom)
    d = D("fact:bess-drops", ["bess-drops FAILED [x]: y"], {"phase": "finished", "status": "proven"})
    assert diagnosis.awaiting_diagnosis(d, dom) == ""


def test_typed_actions_are_state_changes():
    from TossiANAF_core import remediation
    from TossiANAF_core.model import Step
    for a in ("restart-upf-container", "purge-amf-ue-context", "set-upf-route", "fix-upf-neighbor", "set-upf-config"):
        assert remediation._destructive(Step(a, {}, "", "")), a            # verified, recorded, learnable
    for a in ("lookup", "prom", "logs"):
        assert not remediation._destructive(Step(a, {}, "", "")), a


def test_set_upf_route_refuses_bad_input():
    from infra_agent import domain as infra
    assert "dev must be" in infra._set_upf_route({"dst": "192.168.1.113", "via": "192.168.252.1", "dev": "eth0"}, True, True).detail
    assert "dev must be" in infra._set_upf_route({"dst": "0.0.0.0/0", "via": "192.168.252.1", "dev": "access"}, True, True).detail
    assert "refused" in infra._set_upf_route({"dst": "x", "via": "192.168.252.1", "dev": "access"}, True, True).detail
    assert "BLOCKED" in infra._set_upf_route({"dst": "192.168.1.113", "via": "192.168.252.1", "dev": "access"}, False, True).detail


def test_datapath_playbook_one_hypothesis_per_drop_sink():
    from TossiANAF_core import checks, playbooks
    checks._pods = lambda: [{"metadata": {"name": "upf-0"}, "spec": {
        "containers": [{"name": "bessd"}, {"name": "routectl"}, {"name": "pfcp-agent"}],
        "volumes": [{"configMap": {"name": "upf"}}]}}]
    ran = []
    run = lambda tool, args, why: ran.append((tool, args)) or (True, "")          # noqa: E731
    root = {"fact": F("upf-route-to-gnb", False, "upf", "BESS has no access route to gNB N3 ['192.168.1.113'] — "
                      "downlink toward it hits accessbad_route", missing=["192.168.1.113"]), "explains": []}
    facts = [root["fact"], F("bess-drops", False, "upf", "pdrLookup:gate2->pdrLookupFail +8"),
             F("bess-uplink:192.168.100.31", False, "upf", "3 in, 0 out")]
    hyps = [h["cause"] for h in playbooks.datapath("tossicore-upf-agent", root, facts, run)]
    tools = [t for t, _ in ran]
    assert {"bess_modules", "pod_routes", "configmap", "log_search"} <= set(tools)
    assert any("accessRoutes has no route" in h and "192.168.1.113" in h for h in hyps)
    assert not any("pdrLookupFail" in h for h in hyps)                  # the route root's own sink only
    root2 = {"fact": facts[1], "explains": []}
    hyps2 = [h["cause"] for h in playbooks.datapath("tossicore-upf-agent", root2, facts, run)]
    assert any("pdrLookupFail" in h for h in hyps2) and any("gtppsc" in h for h in hyps2)
    assert playbooks.for_root(root) is playbooks.datapath


def test_a_known_fault_goes_to_the_executor_at_once_without_an_llm_wait():
    import TossiANAF_core
    from TossiANAF_core import config, remediation
    from types import SimpleNamespace
    _reset()
    sent = []
    sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(
        call=lambda agent, skill, params, timeout_s=60: sent.append((agent, skill)) or {"resolved": True})
    facts = live(time.time())
    remediation.perceive = lambda d, deep=False: model.Signals(facts=[dict(f) for f in facts])
    ev = "n4-association-stable FAILED [SMF log]: recovery timestamp changed x49 at {t}"
    stored = {"steps": [{"action": "restart-upf-container"}], "score": 2,
              "context": {"problem": {"evidence": [ev.format(t="2026-09-26T09:24:10Z")]}}}
    real = remediation.memory.get_learned_runbook
    remediation.memory.get_learned_runbook = lambda f, **_kw: stored
    dom = SimpleNamespace(name="tossicore-upf-agent", runbooks={})
    config.ACTIONS_FROZEN = True                                  # the owner itself never acts
    try:
        running = {"phase": "asking the LLM", "status": "running"}   # its investigation has not finished
        remediation._HANDOFFS.pop("fact:n4-association-stable", None)
        d = D("fact:n4-association-stable", [ev.format(t="2026-09-28T11:02:33Z")], running)
        assert "handed" in remediation.remediate(d, dom).reason        # same fault, same object: go now
        for _ in range(50):
            if sent:
                break
            time.sleep(0.05)
        assert sent and sent[0][1] == "drive-incident"
        remediation._HANDOFFS.pop("fact:n4-association-stable", None)
        other = D("fact:n4-association-stable", ["n4-association-stable FAILED [SMF log]: recovery timestamp changed x3"],
                  running)                                              # different evidence: not the known fault
        assert "still running" in remediation.remediate(other, dom).reason
        remediation.memory.get_learned_runbook = lambda f, **_kw: None       # no verified fix: no fast path
        assert remediation.known_fix_matches(d) == ""
    finally:
        remediation.memory.get_learned_runbook = real
        config.ACTIONS_FROZEN = False


def test_n4_and_empty_pipeline_faults_gather_their_standard_evidence_first():
    from TossiANAF_core import checks, playbooks
    checks._pods = lambda: [{"metadata": {"name": "smf-abc"}, "spec": {"containers": [{"name": "smf"}]}},
                            {"metadata": {"name": "upf-0"}, "spec": {"containers": [{"name": "bessd"},
                                                                                    {"name": "pfcp-agent"}]}}]
    for fid in ("n4-association-stable", "pfcp-association"):
        assert playbooks.for_root({"fact": {"id": fid}, "explains": []}) is playbooks.n4
    assert playbooks.for_root({"fact": {"id": "bess-pipeline"}, "explains": []}) is playbooks.pipeline
    ran = []
    run = lambda tool, args, why: ran.append((tool, args.get("pod"), args.get("container") or args.get("name"))) or (True, "")  # noqa: E731
    hyps = playbooks.n4("tossicore-cp-agent", {"fact": {"id": "n4-association-stable"}, "explains": []}, [], run)
    assert ran == [("log_search", "smf-abc", "smf"), ("configmap", None, "smf"), ("log_search", "upf-0", "pfcp-agent")]
    assert all("(predicts:" in h["cause"] for h in hyps) and len(hyps) == 3
    ran.clear()
    hyps = playbooks.pipeline("tossicore-upf-agent", {"fact": {"id": "bess-pipeline"}, "explains": []}, [], run)
    assert ran[0] == ("log_search", "upf-0", "bessd") and all("(predicts:" in h["cause"] for h in hyps)
    assert playbooks.for_root({"fact": {"id": "ue-ip-pool"}, "explains": []}) is playbooks.ip_pool
    ran.clear()
    hyps = playbooks.ip_pool("tossicore-cp-agent", {"fact": {"id": "ue-ip-pool"}, "explains": []}, [], run)
    assert [t for t, _, _ in ran] == ["configmap", "log_search", "mongo_find"] and ran[1][1] == "smf-abc"
    assert all("(predicts:" in h["cause"] for h in hyps) and len(hyps) == 3


def test_owner_hands_a_proven_cause_to_the_executor_once_over_a2at():
    import TossiANAF_core
    from TossiANAF_core import config, remediation
    from types import SimpleNamespace
    _reset()
    sent = []
    stub = SimpleNamespace(call=lambda agent, skill, params, timeout_s=60: sent.append((agent, skill, params))
                           or {"resolved": True})                            # the A2A-T transport
    sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = stub
    facts = live(time.time())
    remediation.perceive = lambda d, deep=False: model.Signals(facts=[dict(f) for f in facts])
    remediation.memory.get_learned_runbook = lambda f, **_kw: None
    dom = SimpleNamespace(name="tossicore-upf-agent", runbooks={})
    inv = {"phase": "finished", "status": "proven", "cause": "c", "proof": "p"}
    d = D("fact:n4-association-stable", ["n4-association-stable FAILED [x]: loop"], inv)
    config.ACTIONS_FROZEN = False
    r = remediation.remediate(d, dom)
    assert "handed" in r.reason
    def handoffs():                    # an earlier test's change report may land here late, from its own thread
        return [x for x in sent if x[1] != "change-event"]
    for _ in range(50):
        if len(handoffs()) >= 1:
            break
        time.sleep(0.05)
    # the MASTER drives the repair: one drive-incident call carrying the proven diagnosis for the executor
    assert [(a, k) for a, k, _ in handoffs()] == [("master-agent", "drive-incident")]
    drv = handoffs()[0][2]
    assert drv["executor"] == "infra-agent" and drv["from"] == "tossicore-upf-agent"
    assert drv["payload"]["diagnosis"]["investigation"]["status"] == "proven"
    assert "n4-association-stable" in {f["id"] for f in drv["payload"]["facts"]}
    remediation._HANDOFFS["fact:n4-association-stable"] = time.time()     # still in flight
    assert "with the executor" in remediation.remediate(d, dom).reason


def test_the_repair_does_not_depend_on_the_master_being_up():
    import TossiANAF_core
    from TossiANAF_core import config, remediation
    from types import SimpleNamespace
    _reset()
    sent = []
    stub = SimpleNamespace(call=lambda agent, skill, params, timeout_s=60: sent.append((agent, skill))
                           or (None if agent == "master-agent" else {"resolved": True}))
    sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = stub
    facts = live(time.time())
    remediation.perceive = lambda d, deep=False: model.Signals(facts=[dict(f) for f in facts])
    remediation.memory.get_learned_runbook = lambda f, **_kw: None
    remediation._HANDOFFS.pop("fact:n4-association-stable", None)
    dom = SimpleNamespace(name="tossicore-upf-agent", runbooks={})
    d = D("fact:n4-association-stable", ["n4-association-stable FAILED [x]: loop"],
          {"phase": "finished", "status": "proven", "cause": "c", "proof": "p"})
    config.ACTIONS_FROZEN = False
    assert "handed" in remediation.remediate(d, dom).reason
    def asked():                              # the change journal (a background thread, maybe an earlier test's) is not
        return [s for s in sent if s[1] != "change-event"]   # what this test is about
    for _ in range(50):
        if len(asked()) >= 2:
            break
        time.sleep(0.05)
    assert asked() == [("master-agent", "drive-incident"), ("infra-agent", "remediate")]


def test_model_action_shapes_are_understood():
    from TossiANAF_core import remediation
    prims = {"set-upf-route": None, "kubectl": None}
    want = {"tool": "set-upf-route", "args": {"dst": "1.2.3.4"}}
    assert remediation._norm_action({"tool": "set-upf-route", "args": {"dst": "1.2.3.4"}}, {}, prims) == want
    assert remediation._norm_action({"name": "set-upf-route", "parameters": {"dst": "1.2.3.4"}}, {}, prims) == want
    assert remediation._norm_action({"set-upf-route": {"dst": "1.2.3.4"}}, {}, prims) == want
    assert remediation._norm_action("set-upf-route", {"args": {"dst": "1.2.3.4"}}, prims) == want
    assert remediation._norm_action(None, {}, prims) is None


def test_a_broken_thought_does_not_lose_the_action():
    from TossiANAF_core import remediation
    txt = ('{"thought": "the route is via "eth0" not access", "action": {"tool": "set-upf-route", "args": '
           '{"dst": "192.168.1.119/32", "dev": "access"}}, "expect": {"facts": ["upf-route-to-gnb"], "because": '
           '"routectl installs "access" routes"}, "done": false, "resolved": false}')
    d = remediation._parse_decision(txt)
    assert d["action"] == {"tool": "set-upf-route", "args": {"dst": "192.168.1.119/32", "dev": "access"}}
    assert d["expect"]["facts"] == ["upf-route-to-gnb"] and "routectl" in d["expect"]["because"]
    assert d["done"] is False
    assert remediation._parse_decision('{"thought": "ok", "action": null, "done": true}')["done"] is True


def test_a_worked_fix_carries_problem_diagnosis_result_and_what_ran():
    from TossiANAF_core import memory, remediation
    inv = {"status": "proven", "cause": "gNB N3 routed via eth0", "proof": "check:3 ip route get", "from_agent": "upf"}
    d = D("fact:upf-route-to-gnb", ["upf-route-to-gnb FAILED [x]: no access route"], inv)
    trail = [{"action": {"tool": "set-upf-route", "args": {"dst": "192.168.1.119/32", "dev": "access"}}, "ok": False,
              "detail": "upf-0: ip route replace ... applied (was: none) but routectl did not program it"},
             {"action": {"tool": "kubectl", "args": ["get", "pods"]}, "ok": True, "detail": "read"},
             {"action": {"tool": "restart-upf-container", "args": {"container": "routectl"}}, "ok": True,
              "detail": "routectl restarted"}]
    steps = remediation._winning_steps(trail)
    assert [s["action"] for s in steps] == ["set-upf-route", "restart-upf-container"]   # the applied route counts
    ctx = remediation.fix_context(d, trail, ["upf-route-to-gnb"], "upf-route-to-gnb cleared")
    assert ctx["problem"]["root"] == "upf-route-to-gnb" and ctx["diagnosis"]["cause"] == "gNB N3 routed via eth0"
    assert ctx["result"] == "upf-route-to-gnb cleared"
    assert [r["action"] for r in ctx["ran"]] == ["set-upf-route", "restart-upf-container"]
    assert memory.save_learned_runbook("fact:upf-route-to-gnb", steps, True, "verified", ctx)
    got = memory.get_learned_runbook("fact:upf-route-to-gnb")
    assert got and got["context"]["diagnosis"]["proof"] == "check:3 ip route get"


def test_a_transient_is_not_harm():
    from TossiANAF_core import remediation
    saved = (remediation.perceive, remediation.HARM_SETTLE_S, remediation.HARM_POLL_S)
    remediation.HARM_SETTLE_S, remediation.HARM_POLL_S = 5, 0
    remediation._BEFORE["f"] = {"bess-access-routes": "ok"}
    seq = iter([[F("bess-access-routes", False, "upf")], [F("bess-access-routes", True, "upf")]])
    remediation.perceive = lambda d, deep=False: model.Signals(facts=next(seq))
    assert remediation._harm("f", None, []) == ""                          # back within the settle window
    remediation.HARM_SETTLE_S = 0
    remediation._BEFORE["g"] = {"bess-access-routes": "ok"}
    remediation.perceive = lambda d, deep=False: model.Signals(facts=[F("bess-access-routes", False, "upf")])
    assert "still broken" in remediation._harm("g", None, [])
    remediation.perceive, remediation.HARM_SETTLE_S, remediation.HARM_POLL_S = saved


def test_native_tool_calls_become_decisions():
    from TossiANAF_core import remediation
    tools = remediation._react_tools({"set-upf-route": None, "restart-upf-container": None, "kubectl": None,
                                      "bessctl": None, "rollout-restart": None, "sbi": None, "lookup": None})
    names = {t["function"]["name"] for t in tools}
    assert {"set-upf-route", "restart-upf-container", "rollout-restart", "kubectl", "bessctl", "conclude"} <= names
    route = next(t for t in tools if t["function"]["name"] == "set-upf-route")["function"]["parameters"]
    assert "expect" in route["required"] and route["properties"]["dev"]["enum"] == ["access", "core"]
    d = remediation._decision_from_call({"content": "", "tool_calls": [{"function": {"name": "set-upf-route",
            "arguments": '{"dst": "192.168.1.119/32", "dev": "access", "expect": {"facts": ["upf-route-to-gnb"], '
                         '"because": "routectl installs access routes"}}'}}]})
    assert d["action"] == {"tool": "set-upf-route", "args": {"dst": "192.168.1.119/32", "dev": "access"}}
    assert d["expect"]["facts"] == ["upf-route-to-gnb"] and d["done"] is False
    c = remediation._decision_from_call({"tool_calls": [{"function": {"name": "conclude",
            "arguments": {"resolved": False, "conclusion": "needs node", "handoff_agent": "infra-agent"}}}]})
    assert c["done"] and c["handoff"]["agent"] == "infra-agent"
    r = remediation._decision_from_call({"tool_calls": [{"function": {"name": "kubectl",
            "arguments": '{"args": ["get", "pods"]}'}}]})
    assert r["action"] == {"tool": "kubectl", "args": ["get", "pods"]} and r["expect"] is None


def test_every_llm_call_is_recorded_and_bounded():
    import json
    from TossiANAF_core import config
    path = os.path.join(tempfile.mkdtemp(), "llm.jsonl")
    os.environ["TOSSIANAF_LLM_IO_LOG"] = path

    class R:
        def __init__(self, body): self.b = body
        def read(self): return self.b
        def __enter__(self): return self
        def __exit__(self, *a): return False
    real = config.urllib.request.urlopen
    config.urllib.request.urlopen = lambda req, timeout=0: R(json.dumps({"choices": [{"message": {"content": "{}"}}],
                                                                           "usage": {"prompt_tokens": 42},
                                                                           "timings": {"prompt_ms": 70.0}}).encode())
    try:
        with config.correlation("inc-7"):
            assert config.chat("http://x", "m", "k", "hello") == "{}"
    finally:
        config.urllib.request.urlopen = real
        os.environ.pop("TOSSIANAF_LLM_IO_LOG")
    rec = json.loads(open(path).read().splitlines()[-1])
    assert rec["corr"] == "inc-7" and rec["usage"]["prompt_tokens"] == 42 and rec["prefill_ms"] == 70.0
    assert rec["prompt_version"] and rec["purpose"]


def test_investigation_prompt_stays_within_budget():
    from TossiANAF_core import investigate, prompts
    ev = {f"ctx:{i}": {"role": "context", "kind": "fact", "text": "x" * 900, "label": "c"} for i in range(80)}
    ev["root"] = {"role": "chain", "kind": "fact", "text": "the root", "label": "r"}
    saved = investigate.PROMPT_BUDGET_TOKENS
    investigate.PROMPT_BUDGET_TOKENS = 9000
    try:
        p = investigate._prompt("tossicore-upf-agent", {"fact": {"id": "root"}, "explains": []}, ev, [], {}, [], [], "")
    finally:
        investigate.PROMPT_BUDGET_TOKENS = saved
    assert prompts.tokens(p) <= 9000 and "the root" in p


def test_guard_state_survives_a_restart():
    import time as _t
    from TossiANAF_core.state import PersistentDict
    b = PersistentDict("t-backoff")
    b["fact:x"] = _t.time() + 1800
    assert PersistentDict("t-backoff")["fact:x"] == b["fact:x"]          # a new process reads it back
    _reset()
    actgate.changed("infra-agent", "rollout-restart", "deploy/upf-adapter", "f")
    actgate._settle.clear()                                               # "restart": memory forgotten
    actgate._inflight.clear()
    actgate._loaded["done"] = False
    actgate.LEDGER.clear()
    assert "settling" in actgate.claim("next", addresses=["deploy/upf-adapter"])   # the settle clock came back from disk
    _reset()


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as e:  # noqa: BLE001
                fails += 1
                print(f"FAIL {name}: {type(e).__name__}: {e}")
    print(f"\n{'ALL PASS' if not fails else f'{fails} FAILED'}")
    sys.exit(1 if fails else 0)


def test_a_deleted_ue_pool_route_under_an_idle_phone_is_repaired_not_held_as_noise(monkeypatch):
    """Live 2026-10-22 01:51: the UE-pool route was deleted on five while the phone sat idle. The idle hold kept the
    service 'served', the gate refused the repair ("the service is delivered ... a degraded check") and the dashboard
    hid it as noise; the route came back only by hand 3 min later. A measured break of the path ends the hold."""
    from TossiANAF_core import service_truth
    _reset()
    service_truth._DATA_SEEN.clear()
    now = time.time()
    ue = [F("ue:001010100007489", True, "cp"), F("pdu:001010100007489", True, "cp"), F("gnb-n2", True, "ran")]
    hops = [F("hop:uplink-on-wire", True, "infra", collected_at=now - 5), F("hop:downlink-to-gnb", True, "infra")]
    assert service_truth.serving(ue + hops, now=now)[0]                                  # data both ways
    assert service_truth.serving(ue, now=now + 120)[0]                                   # idle, held: still served
    route = F("host-ue-pool-route", False, "infra", "route 192.168.64.0/19 -> none (expected via UPF N6)",
              fix="fix-ue-pool-route", cause_measured=True)
    ok, why = service_truth.serving(ue + [route], now=now + 130)
    assert not ok and "the user plane is broken: host-ue-pool-route" in why
    monkeypatch.setattr(service_truth, "serving_now", lambda ttl=20: {"serving": ok, "evidence": why})
    d = D("host-ue-pool-route-missing", ["host-ue-pool-route FAILED [high, host ip route]: route -> none"])
    d.root = "host-ue-pool-route"
    monkeypatch.setattr(actgate, "root_of", lambda diag: "host-ue-pool-route")
    assert actgate.check(d, ue + [route]) == ""                                          # repaired at once
    # a proxy check (not on the path) under the same idle phone still changes nothing
    service_truth._DATA_SEEN.clear()
    service_truth.serving(ue + hops, now=now)
    ok2, why2 = service_truth.serving(ue + [F("kpi:ul_bler", False, "ran", "BLER 12%")], now=now + 60)
    assert ok2
