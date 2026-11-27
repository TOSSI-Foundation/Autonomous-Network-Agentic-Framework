# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Diagnosis scorecard (offline): today's REAL incidents replayed as the facts perception produced, graded on the
root cause, its owner, and what each agent concludes (its own root / an operator rule / "not ours").
Run:  python3 tests/test_diagnosis.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"          # local gate tests (the master has tests/test_master.py)
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"          # no gateway in unit tests (production fails closed)
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))
os.environ["AGENT_INVESTIGATE"] = "off"          # stage 3 has its own scorecard (tests/test_investigation.py)

from TossiANAF_core import causality, diagnosis, model  # noqa: E402
# the switch these modules read once, at import: set on the module (conftest undoes it after this file)
from TossiANAF_core import investigate as _sw_investigate  # noqa: E402
_sw_investigate.ENABLED = False

diagnosis.semantic.recall_similar = lambda *a, **k: []
diagnosis._llm_pick = lambda *a, **k: None


def F(fid, ok, owner, ev="e", **kw):
    return model.fact(fid, ok, owner, ev, source="test", scope="y", **kw)


def agents():
    from tossicore_cp_agent.domain import DOMAIN as CP
    from infra_agent import domain as infra
    from tossicore_upf_agent.domain import DOMAIN as UPF
    return CP, UPF, infra


def diag(facts, domain):
    return diagnosis.diagnose(model.Signals(facts=[dict(f) for f in facts], service_active=True), domain)


# --------------------------------------------------------------------------- incident 1: UPF on the wrong NIC
NIC = [F("gnb-n2", True, "ran"),
       F("l2-adjacency-n3", False, "infra", "UPF pod access is a macvlan on eno1 but the host's subnet is on enp24s0f0",
         fix="fix-upf-l2-adjacency"),
       F("l2-adjacency-n6", False, "infra", "UPF pod core on eno1 vs host core on enp24s0f0", fix="fix-upf-l2-adjacency"),
       F("hop:uplink-on-wire", True, "ran", hop="uplink-on-wire"), F("hop:l2-to-upf", True, "infra", hop="l2-to-upf"),
       F("hop:upf-ingress", False, "infra", "0 of 13 session frames arrived", hop="upf-ingress"),
       F("hop:upf-uplink-forward", None, "upf", hop="upf-uplink-forward")]


def test_d1_wrong_nic_root_is_the_adjacency_not_the_symptom():
    a = causality.analyze([dict(f) for f in NIC])
    assert [r["fact"]["id"] for r in a["roots"]] == ["l2-adjacency-n3", "l2-adjacency-n6"]
    assert "hop:upf-ingress" in a["roots"][0]["explains"]
    CP, UPF, infra = agents()
    d = diag(NIC, infra.DOMAIN)
    assert d.fault_id == "host-upf-l2-adjacency" and d.method == "causal"
    assert diag(NIC, UPF).method == "causal-not-ours"                    # the UPF does not blame itself


# --------------------------------------------------------------------------- incident 2: bessd crash on churn
UE = "192.168.100.45"
CRASH = [F("gnb-n2", True, "ran"),
         F("restart:bessd", False, "upf", "bessd restarted 3x; SIGSEGV; session-release -1.1s, session-add -0.6s"),
         F("routectl-connected", False, "upf", "routectl lost bessd"),
         F("bess-access-routes", False, "upf", "EMPTY"), F("bess-core-routes", False, "upf", "EMPTY"),
         F(f"bess-session:{UE}", False, "upf", "programmed before bessd restarted — lost"),
         F(f"bess-uplink:{UE}", False, "upf", "3 in, 0 out, pdrLookupFail"),
         F("hop:upf-uplink-forward", False, "upf", "0 left BESS", hop="upf-uplink-forward"),
         F("log:pfcp-agent", False, "upf", "pdrLookup method failed ... Unavailable"),
         F("upf-route-to-gnb", False, "upf", "no access route to 192.168.1.119"),
         F("subscriber:001010100007489", False, "cp", "UDR has no auth keys"),
         F("ue:001010100007489", None, "cp", na="not attached")]


def test_d2_bessd_crash_is_the_root_of_every_upf_failure():
    a = causality.analyze([dict(f) for f in CRASH])
    roots = [r["fact"]["id"] for r in a["roots"]]
    assert roots[0] == "restart:bessd" and "subscriber:001010100007489" in roots
    fx = a["roots"][0]["explains"]
    for eff in ("routectl-connected", "bess-access-routes", "bess-core-routes", f"bess-session:{UE}",
                f"bess-uplink:{UE}", "hop:upf-uplink-forward", "log:pfcp-agent", "upf-route-to-gnb"):
        assert eff in fx, eff
    CP, UPF, infra = agents()
    d = diag(CRASH, UPF)
    assert d.fault_id == "fact:restart:bessd" and d.confidence >= 0.6 and "root of 8" in d.root_cause
    assert diag(CRASH, CP).fault_id == "fact:subscriber:001010100007489"   # independent root, CP's own
    assert diag(CRASH, infra.DOMAIN).method == "causal-not-ours"        # the UPF agent hands it over A2A-T


def test_d2b_a_past_crash_stays_the_root_while_its_damage_persists():
    # 18 min after the crash: restart:bessd reads ok again, but routes are still empty and a session is lost
    now = time.time()
    facts = [F("gnb-n2", True, "ran"),
             F("restart:bessd", True, "upf", "bessd restarted 3x; SIGSEGV", finished_at=now - 1080),
             F("routectl-connected", False, "upf", "routectl lost bessd"),
             F("bess-access-routes", False, "upf", "EMPTY"), F("bess-core-routes", False, "upf", "EMPTY"),
             F(f"bess-session:{UE}", False, "upf", "programmed before bessd restarted — lost"),
             F("hop:upf-uplink-forward", False, "upf", "0 left BESS", hop="upf-uplink-forward")]
    a = causality.analyze([dict(f) for f in facts])
    assert [r["fact"]["id"] for r in a["roots"]] == ["restart:bessd"]
    assert {"routectl-connected", f"bess-session:{UE}", "bess-core-routes"} <= set(a["roots"][0]["explains"])
    CP, UPF, infra = agents()
    d = diag(facts, UPF)
    # the crash stays the EXPLANATION (the causal root above); what is acted on is the damage it left — a crash that
    # already happened cannot be repaired (live 2026-10-22: the verdict sat on 'restart:bessd' for 5 min while routectl,
    # disconnected by it, had a remembered fix)
    assert d.fault_id == "fact:routectl-connected" and "began with the past event restart:bessd" in " ".join(d.evidence)
    old = [dict(f, finished_at=now - 7200) if f["id"] == "restart:bessd" else f for f in facts]
    assert causality.analyze(old)["roots"][0]["fact"]["id"] != "restart:bessd"   # > 1 h ago: no longer a cause


def test_d2d_an_old_crash_explains_damage_that_began_in_its_wake():
    # 2 h after the crash: the failures SAY when they began (`since`) -> linked by time, not by a window
    now = time.time()
    crash = now - 7200
    facts = [F("restart:bessd", True, "upf", "SIGSEGV", finished_at=crash),
             F("routectl-connected", False, "upf", "lost bessd", since=crash + 10),
             F("bess-access-routes", False, "upf", "EMPTY", since=crash + 2),
             F(f"bess-session:{UE}", False, "upf", "lost", since=crash + 2),
             F("bess-session:192.168.100.46", False, "upf", "lost", since=crash + 1800)]   # began later: not it
    a = causality.analyze([dict(f) for f in facts])
    roots = [r["fact"]["id"] for r in a["roots"]]
    assert roots[0] == "restart:bessd" and "bess-session:192.168.100.46" in roots
    assert {"routectl-connected", "bess-access-routes", f"bess-session:{UE}"} <= set(a["roots"][0]["explains"])
    assert "bess-session:192.168.100.46" not in a["roots"][0]["explains"]


def test_d2c_an_unrelated_earlier_event_is_not_a_second_root():
    now = time.time()
    facts = [F("restart:bessd", True, "upf", "SIGSEGV", finished_at=now - 1080),
             F("rollouts:upf-adapter", True, "cp", "1 new pod generation", last_at=now - 1500),
             F(f"bess-session:{UE}", False, "upf", "lost"), F("routectl-connected", False, "upf", "lost bessd")]
    assert [r["fact"]["id"] for r in causality.analyze([dict(f) for f in facts])["roots"]] == ["restart:bessd"]


# --------------------------------------------------------------------------- incident 3: adapter restart loop
def churn(adapter_age, rollouts_ok):
    CP, UPF, infra = agents()
    now = time.time()
    infra._adapter_started = lambda: now - adapter_age
    facts = [F("gnb-n2", True, "ran"),
             F("rollouts:upf-adapter", rollouts_ok, "cp", "4 new pod generations in the last hour — FLAPPING"),
             F("n4-association-stable", False, "cp", "SMF keeps re-associating"),
             F("pdu:001010100007488", False, "cp", "PDU session establishment FAILED: data path error: UPF not "
               "associated in DataPath", at=now - 20, cause="data path error: UPF not associated in DataPath")]
    return facts, CP, infra


def test_d3_adapter_flapping_is_the_root_and_no_further_restart():
    facts, CP, infra = churn(adapter_age=200, rollouts_ok=False)
    a = causality.analyze([dict(f) for f in facts])
    assert a["roots"][0]["fact"]["id"] == "rollouts:upf-adapter"
    assert diag(facts, CP).fault_id == "fact:rollouts:upf-adapter"
    d = diag(facts, infra.DOMAIN)
    assert d.fault_id != "smf-upf-not-associated"               # restarted 200 s ago: never restart it again


def test_d4_operator_rule_restarts_the_adapter_once():
    facts, CP, infra = churn(adapter_age=3600, rollouts_ok=True)
    d = diag(facts, infra.DOMAIN)
    assert d.fault_id == "smf-upf-not-associated" and d.method == "operator-rule"
    assert diag(facts, CP).fault_id in ("smf-pfcp-reassociation-loop", "fact:n4-association-stable")


# --------------------------------------------------------------------------- incident 3b: AMF handler panic
def amf_case(amf_age, gnb=True):
    CP, UPF, infra = agents()
    infra._amf_started = lambda: time.time() - amf_age
    t = time.time() - 120
    facts = [F("gnb-n2", gnb, "ran", "SCTP up"),
             F("amf-panics", False, "cp", "3 recovered panic(s) in the AMF in 30 min; latest at 10:36:47 in "
               "producer.HandleN1N2MessageTransferRequest: nil pointer", since=t, func="producer.HandleN1N2MessageTransferRequest"),
             F("pdu:001010100007488", False, "cp", "PDU session failed", at=t,
               cause="the SMF could not hand the session to the AMF (send N1N2Transfer failed) — the UE never received it"),
             F("sbi:amf", False, "cp", "3 5xx on n1-n2-messages", since=t)]
    return facts, infra


def test_d4b_amf_handler_panic_is_repaired_by_the_infra_agent_once():
    facts, infra = amf_case(amf_age=3000)
    d = diag(facts, infra.DOMAIN)
    assert d.fault_id == "amf-ue-context-corrupt" and d.method == "causal"      # named; the LLM diagnoses + fixes
    assert "amf-ue-context-corrupt" not in infra.DOMAIN.runbooks                   # no hand-written fix
    facts, infra = amf_case(amf_age=200)                                 # restarted 200 s ago and still panics
    assert diag(facts, infra.DOMAIN).fault_id != "amf-ue-context-corrupt"   # no second restart
    facts, infra = amf_case(amf_age=3000, gnb=False)                     # no gNB: nothing to repair for
    assert diag(facts, infra.DOMAIN).fault_id != "amf-ue-context-corrupt"


def test_d4c_stale_ue_context_is_purged_only_while_it_harms():
    CP, UPF, infra = agents()
    now = time.time()
    stale = lambda n, last: F("amf-stale-ue-context", False, "cp",  # noqa: E731
                              f"the AMF used UE contexts bound to a gNB connection that no longer exist {n}x in 10 min",
                              since=now - 300, last_at=last, gutis=["00101cafe000082fbaa"])
    ue_fail = F("pdu:001010100007488", False, "cp", "failed", at=now - 30)
    ok = [F("gnb-n2", True, "ran", "SCTP up")]
    infra._LAST_PURGE.clear()
    d = diag(ok + [stale(4, now - 20), ue_fail], infra.DOMAIN)
    assert d.fault_id == "amf-stale-ue-context" and d.method == "causal"
    assert diag(ok + [stale(1, now - 20), ue_fail], infra.DOMAIN).fault_id != "amf-stale-ue-context"    # one blip
    assert diag(ok + [stale(4, now - 20)], infra.DOMAIN).fault_id != "amf-stale-ue-context"             # UE fine


def test_d4d_bessd_crash_loop_root_fix_only_for_the_proven_cause():
    CP, UPF, infra = agents()
    loop = lambda n, fr: F("bessd-crash-loop", False, "upf", f"the pfcp-agent lost bessd {n}x in 24 h",  # noqa: E731
                           losses=n, flow_read=fr, since=time.time() - 70000)
    crash = F("restart:bessd", True, "upf", "restarted 9x; crash: [...] crashed in FlowMeasure::CommandReadStats",
              finished_at=time.time() - 50000)
    infra._upf_flag = lambda key: True
    d = diag([loop(9, 9), crash], infra.DOMAIN)
    assert d.fault_id == "bessd-flowmeasure-crash-loop" and d.method == "causal"
    assert diag([loop(9, 2), crash], infra.DOMAIN).fault_id != "bessd-flowmeasure-crash-loop"   # other cause
    infra._upf_flag = lambda key: False
    assert diag([loop(9, 9), crash], infra.DOMAIN).fault_id != "bessd-flowmeasure-crash-loop"   # already off
    r = infra._set_upf_config({"key": "gtppsc", "value": False}, True, True)
    assert not r.ok and "not an allowed" in r.detail                                         # only allowed flags


def test_d4e_lost_session_restart_pfcp_agent_then_escalate():
    CP, UPF, infra = agents()
    ue = "192.168.100.59"
    facts = [F("gnb-n2", True, "ran", "SCTP up"),
             F(f"bess-session:{ue}", False, "upf", "programmed at 10:58:41 (TEID 138), but bessd restarted at "
               "10:58:50 — BESS lost this session's rules and the pfcp-agent did not re-program them"),
             F(f"bess-uplink:{ue}", False, "upf", "9 GTP-U packets entered, 0 left")]
    infra._upf_container_started = lambda name: time.time() - 3000
    d = diag(facts, infra.DOMAIN)
    assert d.fault_id == "bess-session-lost" and d.method == "causal" and d.fault_id not in infra.DOMAIN.runbooks
    infra._upf_container_started = lambda name: time.time() - 300       # restarted 5 min ago, still lost
    assert diag(facts, infra.DOMAIN).fault_id == "bess-session-lost-persists"
    infra._upf_container_started = lambda name: time.time() - 60        # still settling: wait
    assert diag(facts, infra.DOMAIN).fault_id not in ("bess-session-lost", "bess-session-lost-persists")
    idle = [f for f in facts if not f["id"].startswith("bess-uplink")]   # UE not sending: nothing to restore
    infra._upf_container_started = lambda name: time.time() - 3000
    assert diag(idle, infra.DOMAIN).fault_id != "bess-session-lost"


def test_d4f_each_container_restart_is_its_own_action_for_the_guardian():
    from TossiANAF_core import remediation
    from TossiANAF_core.model import Step
    ids = {remediation._skill_id(Step("restart-upf-container", {"container": c})) for c in ("bessd", "pfcp-agent", "routectl")}
    assert len(ids) == 3                  # live: bessd + pfcp-agent shared one id -> cooldown stopped the runbook


def test_d4g_cp_agent_sees_a_stale_amf_registration_and_the_smf_calling_it():
    from TossiANAF_core import restarts
    from tossicore_cp_agent import domain as cpd, live
    pods = [{"metadata": {"name": "amf-d78"}, "status": {"podIP": "10.42.0.123"}},
            {"metadata": {"name": "smf-657"}, "status": {"podIP": "10.42.0.64"}}]
    restarts.fetch = lambda kind: pods if kind == "pods" else [{"spec": {"clusterIP": "10.43.88.46",
                                                                          "externalIPs": ["192.168.1.113"]}}]
    prof = [{"type": "AMF", "id": "2768cc19-478b", "ips": ["10.42.0.73"], "status": "REGISTERED"},
            {"type": "AMF", "id": "3e023eb9-468e", "ips": ["10.42.0.123"], "status": "REGISTERED"},
            {"type": "UDM", "id": "u1", "ips": ["udm"], "status": "REGISTERED"}]          # a name: not judged
    live.SOURCES["smf"].state["dials"] = [(time.time() - 30, "10.42.0.73", 29518, "send N1N2Transfer failed ... dial tcp")]
    live.SOURCES["nrf"].state["hb_src"] = {}
    f = {x["id"]: x for x in cpd._address_facts(model.Signals(probes={"nrf_profiles": prof}))}
    assert f["nrf-stale-profiles"]["status"] == "fail" and "10.42.0.73" in f["nrf-stale-profiles"]["evidence"]
    assert [x["id"] for x in f["nrf-stale-profiles"]["stale"]] == ["2768cc19-478b"]
    assert f["sbi-dead-peer"]["status"] == "fail" and "smf called 10.42.0.73:29518" in f["sbi-dead-peer"]["evidence"]
    assert "AMF 2768cc19" in f["sbi-dead-peer"]["evidence"]
    CP, UPF, infra = agents()
    d = diag([F("gnb-n2", True, "ran", "up"), dict(f["nrf-stale-profiles"])], infra.DOMAIN)
    assert d.fault_id == "nrf-stale-profiles" and d.method == "causal"


def test_d4h_a_repair_that_failed_verification_lets_the_next_root_go_first():
    CP, UPF, infra = agents()
    facts = [F("gnb-n2", True, "ran", "up"),
             F("nrf-stale-profiles", False, "cp", "AMF 2768cc19 at 10.42.0.73", stale=[{"id": "2768cc19"}]),
             F("amf-stale-ue-context", False, "cp", "the AMF used UE contexts bound to a gNB connection that no longer "
               "exist 11x in 10 min", since=time.time() - 300, gutis=[]),
             F("pdu:001010100007488", False, "cp", "failed", at=time.time() - 60)]
    infra._LAST_PURGE.clear()
    first = diag(facts, infra.DOMAIN)
    assert first.fault_id in ("nrf-stale-profiles", "amf-stale-ue-context") and first.method == "causal"
    diagnosis.BACKOFF[f"fact:{first.fault_id}"] = time.time() + 1800     # its repair did not verify
    diagnosis.BACKOFF[first.fault_id] = time.time() + 1800
    second = diag(facts, infra.DOMAIN).fault_id
    assert second != first.fault_id
    diagnosis.BACKOFF.clear()


def test_d4i_llm_repairs_are_typed_only_no_shell_writes():
    from TossiANAF_core import config, remediation
    from TossiANAF_core.model import ActionResult, Diagnosis
    CP, UPF, infra = agents()
    ran = []
    prims = {"node": lambda a, z, d: ran.append(("node", a)) or ActionResult(True, "done"),
             "kubectl": lambda a, z, d: ran.append(("kubectl", a)) or ActionResult(True, "done"),
             "restart-upf-container": lambda a, z, d: ran.append(("typed", a)) or ActionResult(True, "done")}
    diag_ = Diagnosis("fact:x", "x", 0.9, ["e"])
    frozen, config.ACTIONS_FROZEN = config.ACTIONS_FROZEN, False
    try:
        ok, out = remediation._apply_action({"tool": "node", "args": {"cmd": "ip route del 192.168.252.0/24 dev access"}},
                                            diag_, infra.DOMAIN, prims, dry_run=False)
        # the 09-24 command (a model deleted host routes on its own): now it waits for the operator — dangerous
        assert not ok and "[tool-gateway: propose]" in out and "dangerous" in out and not ran
        ok, out = remediation._apply_action({"tool": "kubectl", "args": {"args": ["delete", "pod", "upf-0"]}},
                                            diag_, infra.DOMAIN, prims, dry_run=False)
        assert not ok and "[tool-gateway: propose]" in out and not ran
    finally:
        config.ACTIONS_FROZEN = frozen


def test_d4j_a_moved_nf_is_repointed_not_deleted():
    from TossiANAF_core import restarts
    from tossicore_cp_agent import domain as cpd, live
    pods = [{"metadata": {"name": "amf-d78"}, "status": {"podIP": "10.42.0.123"}}]
    restarts.fetch = lambda kind: pods if kind == "pods" else []
    prof = [{"type": "AMF", "id": "2768cc19-478b-4de3-8034-906cf3213d11", "ips": ["10.42.0.73"], "status": "REGISTERED"},
            {"type": "AMF", "id": "3e023eb9-468e-4c0f-b048-cca0302c221e", "ips": ["10.42.0.123"], "status": "REGISTERED"}]
    live._nrf(live.SOURCES["nrf"], time.time() - 20, "2026-09-26T02:10:41.114Z\tINFO\tlogger/logger.go:91\t| 200 |"
              "     10.42.0.123 | PATCH   | /nnrf-nfm/v1/nf-instances/2768cc19-478b-4de3-8034-906cf3213d11 | \t{}")
    f = {x["id"]: x for x in cpd._address_facts(model.Signals(probes={"nrf_profiles": prof}))}["nrf-stale-profiles"]
    assert f["status"] == "fail" and f["stale"][0]["moved_to"] == "10.42.0.123" and "heartbeats from 10.42.0.123" in f["evidence"]


def test_d4k_repoint_rewrites_every_address_field_and_nothing_else():
    from TossiANAF_core.checks import nf_addresses, repoint_nf
    p = {"nfInstanceId": "2768cc19", "ipv4Addresses": ["10.42.0.73"],
         "nfServices": [{"serviceName": "namf-comm", "apiPrefix": "https://10.42.0.73:29518",
                         "ipEndPoints": [{"ipv4Address": "10.42.0.73", "port": 29518}]}],
         "smfInfo": {"ueIpRange": {"start": "192.168.100.1", "end": "192.168.100.254"}}}
    assert nf_addresses(p) == {"10.42.0.73"}                              # the pool range is not an address
    q = repoint_nf(p, {"10.42.0.73"}, "10.42.0.123")
    assert q["ipv4Addresses"] == ["10.42.0.123"] and q["nfServices"][0]["apiPrefix"] == "https://10.42.0.123:29518"
    assert q["nfServices"][0]["ipEndPoints"][0]["ipv4Address"] == "10.42.0.123"
    assert q["smfInfo"] == p["smfInfo"]                                   # untouched


def test_d4l_one_target_is_not_restarted_twice_in_10_min_by_any_path():
    from TossiANAF_core import config, remediation
    from TossiANAF_core.model import ActionResult, Diagnosis
    CP, UPF, infra = agents()
    remediation._TARGET_LAST.clear()
    ran = []
    prims = {"rollout-restart": lambda a, z, d: ran.append(a) or ActionResult(True, "restarted")}
    frozen, config.ACTIONS_FROZEN = config.ACTIONS_FROZEN, False
    try:
        remediation.target_done("reset-smf-ip-allocator", {})             # a rule restarted the SMF just now
        ok, out = remediation._apply_action({"tool": "rollout-restart", "args": {"deploy": "smf"}},
                                            Diagnosis("fact:x", "x", 0.9, ["e"]), infra.DOMAIN, prims, dry_run=False)
        assert not ok and "SKIPPED" in out and not ran                     # the LLM may not restart it again
        ok, _ = remediation._apply_action({"tool": "rollout-restart", "args": {"deploy": "amf"}},
                                          Diagnosis("fact:x", "x", 0.9, ["e"]), infra.DOMAIN, prims, dry_run=False)
        assert ran == [{"deploy": "amf"}]                                  # another target is fine
    finally:
        config.ACTIONS_FROZEN = frozen
        remediation._TARGET_LAST.clear()


def test_l1_learned_fixes_are_scored_typed_only_and_removed_on_harm():
    from TossiANAF_core import memory
    fx = [{"action": "rollout-restart", "args": {"deploy": "smf"}}]
    fault = "fact:test-score-" + str(int(time.time() * 1000))
    assert memory.save_learned_runbook(fault, fx, worked=True)
    assert memory.get_learned_runbook(fault)["score"] == 1                  # +1
    memory.save_learned_runbook(fault, fx, worked=True)
    assert memory.get_learned_runbook(fault)["score"] == 2                  # worked again: 2
    memory.save_learned_runbook(fault, fx, worked=False)
    memory.save_learned_runbook(fault, fx, worked=False)
    assert memory.get_learned_runbook(fault) is None                        # net 0: not replayed
    memory.save_learned_runbook(fault, fx, worked=True)
    memory.harm_learned(fault, fx, "broke host-upf-route-n3")
    memory.save_learned_runbook(fault, fx, worked=True)
    assert memory.get_learned_runbook(fault) is None                        # harmed once: never again
    shell = [{"action": "node", "args": {"cmd": "ip neigh del 192.168.252.3 dev access"}}]
    # a model's command that verifiably fixed it IS learned now (operator 2026-10-28) — a destroy-anything one never
    assert memory.save_learned_runbook("fact:x-shell", shell, worked=True)
    wipe = [{"action": "node", "args": {"cmd": "rm -rf /var/lib/bess"}}]
    assert not memory.save_learned_runbook("fact:x-wipe", wipe, worked=True)
    con = memory._learned_db()
    con.execute("INSERT INTO learned(ts, fault, steps, worked, proof) VALUES(?,?,?,?,?)", (int(time.time()), memory._learn_key("fact:old"),
                json.dumps(wipe), 1, "shell era"))
    con.commit(); con.close()
    assert memory.purge_untyped_learned() >= 1 and memory.get_learned_runbook("fact:old") is None
    assert memory.get_learned_runbook("fact:x-shell") is not None              # kept across restarts


def test_l2_the_executor_acts_only_on_a_finished_clear_diagnosis():
    from TossiANAF_core.model import Diagnosis
    CP, UPF, infra = agents()
    running = Diagnosis("fact:bess-drops", "x", 0.9, [], method="causal",
                        rca_struct={"investigation": {"phase": "collecting evidence", "status": "running"}})
    assert "still running" in diagnosis.awaiting_diagnosis(running, infra.DOMAIN)
    unclear = Diagnosis("fact:bess-drops", "x", 0.9, [], method="causal",
                        rca_struct={"investigation": {"phase": "finished", "status": "undetermined"}})
    assert "not proven" in diagnosis.awaiting_diagnosis(unclear, infra.DOMAIN)
    guess = Diagnosis("fact:bess-drops", "x", 0.9, [], method="causal",
                      rca_struct={"investigation": {"phase": "finished", "status": "probable"}})
    assert "not proven" in diagnosis.awaiting_diagnosis(guess, infra.DOMAIN)  # the 04:36 cascade acted on this
    clear = Diagnosis("fact:bess-drops", "x", 0.9, [], method="causal",
                      rca_struct={"investigation": {"phase": "finished", "status": "proven"}})
    assert diagnosis.awaiting_diagnosis(clear, infra.DOMAIN) == ""
    rule = Diagnosis("upf-routes-lost", "x", 0.95, [], method="operator-rule")
    assert diagnosis.awaiting_diagnosis(rule, infra.DOMAIN) == ""           # a stored fix does not wait


# --------------------------------------------------------------------------- incident 4: RAN down
def test_d5_gnb_down_is_nobody_in_the_core():
    facts = [F("gnb-n2", False, "ran", "no gNB holds an N2 association"),
             F("ue:001010100007488", None, "cp", na="no gNB"), F("hop:uplink-on-wire", None, "ran", hop="uplink-on-wire")]
    CP, UPF, infra = agents()
    for dom in (CP, UPF, infra.DOMAIN):
        assert diag(facts, dom).method == "causal-not-ours"


def test_d6_no_failed_facts_falls_back_to_the_signature_path():
    assert causality.analyze([dict(F("gnb-n2", True, "ran"))])["roots"] == []


# --------------------------------------------------------------------------- stage 2: LLM + knowledge, validated
def _llm(reply):
    from TossiANAF_core import config, diagnose_llm
    diagnose_llm._cache.clear()
    diagnose_llm.semantic.recall_similar = lambda *a, **k: [{"fault_id": "upf-uplink-pdr-miss", "worked": False}]
    diagnose_llm.memory.load_research = lambda k: None
    config.llm_enabled = lambda: True
    calls = []
    config.chat = lambda *a, **k: calls.append(a[3]) or reply
    return diagnose_llm, calls


def _root():
    return {"fact": dict(F("restart:bessd", True, "upf", "SIGSEGV; session-release -1.1s", finished_at=time.time() - 60),
                         event=True),
            "explains": ["routectl-connected", f"bess-session:{UE}"]}


def test_s2_valid_explanation_is_kept_and_cached():
    import json as _j
    reply = _j.dumps({"why": "bessd segfaulted during session churn [restart:bessd]; routes are gone [routectl-connected]",
                      "hypotheses": [{"cause": "bessd race on rapid rule add/delete", "supported_by": ["restart:bessd"],
                                      "contradicted_by": [], "likelihood": 0.7}],
                      "best": 0, "confidence": 0.7, "known_fix_applies": None,
                      "next_check": "bessd previous log at the next crash", "owner": "upf"})
    dl, calls = _llm(reply)
    CP, UPF, infra = agents()
    facts = [dict(F("routectl-connected", False, "upf")), dict(F(f"bess-session:{UE}", False, "upf"))]
    out = dl.explain(UPF, facts, _root(), "fact:restart:bessd")
    assert out["valid"] and out["confidence"] == 0.7 and "restart:bessd" in calls[0] and "SIMILAR PAST" in calls[0]
    assert dl.explain(UPF, facts, _root(), "fact:restart:bessd").get("cached") and len(calls) == 1   # once per root


def test_s2_invented_fact_is_rejected():
    import json as _j
    reply = _j.dumps({"why": "memory leak [oom-killed]", "hypotheses": [{"cause": "OOM", "supported_by": ["oom-killed"],
                      "contradicted_by": [], "likelihood": 0.9}], "best": 0, "confidence": 0.9,
                      "known_fix_applies": None, "next_check": "x", "owner": "upf"})
    dl, _ = _llm(reply)
    CP, UPF, infra = agents()
    out = dl.explain(UPF, [dict(F("routectl-connected", False, "upf"))], _root(), "fact:restart:bessd")
    assert not out["valid"] and "do not exist" in out["rejected"]


def test_s2_stored_fix_is_offered_to_the_llm():
    import json as _j
    dl, calls = _llm(_j.dumps({"why": "x [l2-adjacency-n3]", "hypotheses": [{"cause": "nad drift",
                     "supported_by": ["l2-adjacency-n3"], "contradicted_by": [], "likelihood": 0.9}], "best": 0,
                     "confidence": 0.9, "known_fix_applies": True, "next_check": "x", "owner": "infra"}))
    CP, UPF, infra = agents()
    from TossiANAF_core import memory
    memory.save_learned_runbook("host-upf-l2-adjacency", [{"action": "rollout-restart", "args": {"deploy": "upf"}}],
                                worked=True, proof="learned+verified")          # it really worked once -> memory
    root = {"fact": dict(F("l2-adjacency-n3", False, "infra", "eno1 vs enp24s0f0")), "explains": []}
    dl._cache.clear()                                                     # not an earlier test's answer
    out = dl.explain(infra.DOMAIN, [root["fact"]], root, "host-upf-l2-adjacency")
    assert out["valid"] and out["known_fix"]["source"] == "learned" and "STORED FIX exists" in calls[0]


def test_s2_ids_in_one_bracket_and_claims_outside_the_chain():
    from TossiANAF_core import diagnose_llm as dl
    ids = {"restart:bessd", "routectl-connected", "bess-access-routes", "hop:upf-uplink-forward", "subscriber:9"}
    chain = {"restart:bessd", "routectl-connected", "bess-access-routes"}
    ok = {"why": "wiped [restart:bessd]; routes gone [routectl-connected, bess-access-routes]",
          "hypotheses": [{"cause": "c", "supported_by": ["restart:bessd"], "contradicted_by": ["subscriber:9"]}],
          "confidence": 0.8}
    assert dl._validate(ok, ids, chain) == ""                            # two ids in one bracket are fine
    bad = dict(ok, why="missing subscriber drops the packets [subscriber:9, hop:upf-uplink-forward]")
    assert "outside this root" in dl._validate(bad, ids, chain)           # the CP hallucination we saw live
    fine = dict(ok, why="not provisioned [restart:bessd]. The uplink failure [hop:upf-uplink-forward] is independent.")
    assert dl._validate(fine, ids, chain) == ""                          # naming it as unrelated is correct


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
