# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Live 2026-10-22: the portal said 'PDU sessions failing' while the phone browsed, and showed NOTHING for 13 minutes while
the core had refused the phone's service. Each reading is judged by what the user has, not by log noise.
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import service_truth  # noqa: E402
from TossiANAF_core.model import fact  # noqa: E402
from tossicore_cp_agent import live  # noqa: E402


class Src:
    def __init__(self):
        self.state = {}


AMF = ('{ts}\tINFO\tgmm/handler.go:1903\thandle Service Request\t{{"component": "AMF", "category": "GMM", '
       '"amf_ue_ngap_id": "AMF_UE_NGAP_ID:8916962"}}')


def _line(ts, lvl, msg, **ctx):
    import json
    return f"{ts}\t{lvl}\tx/y.go:1\t{msg}\t" + json.dumps({"component": "AMF", **ctx})


def test_a_service_reject_means_the_phone_has_no_service_and_says_what_to_do():
    s = Src()
    t = time.time()
    ng = "AMF_UE_NGAP_ID:8916962"
    live._amf(s, t - 30, _line("2026-10-22T01:56:56.086Z", "INFO", "send Registration Accept", amf_ue_ngap_id=ng,
                               supi="SUPI:imsi-001010100007489"))
    assert s.state["ues"]["001010100007489"]["state"] == "registered"
    live._amf(s, t - 10, _line("2026-10-22T01:57:13.417Z", "WARN", "no security context: SUPI[imsi-001010100007489]",
                               amf_ue_ngap_id=ng))
    live._amf(s, t - 10, _line("2026-10-22T01:57:13.417Z", "INFO", "send Service Reject", amf_ue_ngap_id=ng))
    u = s.state["ues"]["001010100007489"]
    assert u["state"] == "service-rejected" and "no security context" in u["cause"]


def test_a_registration_accept_that_never_reached_the_phone_is_not_registered():
    """Live 2026-10-22 03:33: the SMF answered the AMF's session update after 30 s; the Accept went out after the CU had
    released the phone, T3550 expired 4x — and TossiANAF said 'registered'."""
    s = Src()
    t = time.time()
    ng = "AMF_UE_NGAP_ID:8916964"
    live._amf(s, t - 40, _line("2026-10-22T03:33:27.963Z", "INFO", "handle Registration Request", amf_ue_ngap_id=ng,
                               supi="SUPI:imsi-001010100007489"))
    live._amf(s, t - 10, _line("2026-10-22T03:33:57.996Z", "ERROR",
                               'update SmContext Error[Post "https://smf:29502/nsmf-pdusession/v1/sm-contexts/x": '
                               'context deadline exceeded]', amf_ue_ngap_id=ng))
    live._amf(s, t - 10, _line("2026-10-22T03:33:57.996Z", "INFO", "send Registration Accept", amf_ue_ngap_id=ng,
                               supi="SUPI:imsi-001010100007489"))
    live._amf(s, t, _line("2026-10-22T03:34:27.999Z", "WARN",
                          "T3550 Expires 4 times, abort retransmission of Registration Accept", amf_ue_ngap_id=ng))
    u = s.state["ues"]["001010100007489"]
    assert u["state"] == "registration-lost" and "update SmContext Error" in u["cause"]


def test_warnings_of_an_attempt_that_left_the_phone_served_are_not_a_failure():
    out = [fact("ue-journey:7489", False, "cp", "latest attempt hit 3 WARN/ERROR line(s) across ['smf']: DNN not matched",
                source="x", scope="y"),
           fact("ue:7489", True, "cp", "registered", source="x", scope="y"),
           fact("ue-service:7489", True, "cp", "a session for every offered DNN; also asks for ['ims'] (not offered)",
                source="x", scope="y")]
    live.judge_journeys(out)
    assert out[0]["status"] == "ok" and out[0]["degraded"] and "did not cost it the service" in out[0]["evidence"]
    rejected = [fact("ue-journey:7489", False, "cp", "Service Reject", source="x", scope="y"),
                fact("ue:7489", False, "cp", "the core REFUSED this phone's service", source="x", scope="y")]
    live.judge_journeys(rejected)
    assert rejected[0]["status"] == "fail"                         # a phone without service stays a failure


def test_the_upfs_per_ue_counters_count_as_data_both_ways():
    service_truth._DATA_SEEN.clear()
    now = time.time()
    ue = [{"id": "ue:7489", "status": "ok"}, {"id": "pdu:7489", "status": "ok"},
          {"id": "hop:uplink-on-wire", "status": "unknown", "collected_at": now},
          {"id": "bess-uplink:192.168.64.16", "status": "ok", "collected_at": now - 20},
          {"id": "bess-downlink:192.168.64.16", "status": "ok", "collected_at": now - 20}]
    ok, why = service_truth.serving(ue, now=now)
    assert ok and "bess-uplink:192.168.64.16" in why
    assert not service_truth.serving([f for f in ue if f["id"] != "ue:7489"] + [
        {"id": "ue:7489", "status": "fail"}], now=now)[0]          # refused service: not served


def test_stale_contexts_used_during_an_outage_are_history_once_the_phone_registered_again():
    """Live 2026-10-22 09:05 IST: 5 stale-context uses during a phone's failed re-registration kept '5G core fault —
    Investigating' on the dashboard (and the LLM busy) for 10 min after the phone was back online."""
    from TossiANAF_core import gnb_state
    from TossiANAF_core.livelog import Source
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    gnb_state.truth_connected, gnb_state.connected_gnbs = (lambda: True), (lambda: [])
    now = time.time()
    amf = live.SOURCES["amf"]
    amf.state["stale_ctx"] = [(now - 200 + i, "radio14", "") for i in range(5)]
    amf.state["ues"] = {"001010100007489": {"state": "registered", "since": "03:33:57", "t": now - 210}}
    f = {x["id"]: x for x in live.facts()}["amf-stale-ue-context"]
    assert f["status"] == "fail"                                   # nothing registered after the last use yet
    amf.state["ues"]["001010100007489"] = {"state": "registered", "since": "03:35:04", "t": now - 150}
    f = {x["id"]: x for x in live.facts()}["amf-stale-ue-context"]
    assert f["status"] == "ok" and f["evidence"].startswith("recovered:")
    amf.state["stale_ctx"].append((now - 5, "radio14", ""))        # used again: live again
    assert {x["id"]: x for x in live.facts()}["amf-stale-ue-context"]["status"] == "fail"


def test_a_background_check_alone_never_turns_registration_or_pdu_sessions_red():
    """Live 2026-10-22 09:12 IST: 'UE registration: failing / PDU sessions: failing' from an AUSF 4xx and AMF/SMF log
    patterns while the phone was registered, in session and browsing."""
    from master_agent import judge
    service_truth._DATA_SEEN.clear()
    now = time.time()
    cp = [fact("ue:7489", True, "cp", "registered", source="x", scope="y"),
          fact("pdu:7489", True, "cp", "established", source="x", scope="y"),
          fact("sbi:ausf", False, "cp", "2 4xx", source="x", scope="y"),
          fact("log:amf", False, "cp", "pattern spiking", source="x", scope="y"),
          fact("log:smf", False, "cp", "pattern spiking", source="x", scope="y")]
    v = judge.judge({"tossicore-cp-agent": {"ts": now, "facts": cp}}, now=now, expected={"tossicore-cp-agent"})
    assert v["services"]["registration"]["health"] == "degraded"
    assert v["services"]["pdu-session"]["health"] == "degraded"
    cp[0] = fact("ue:7489", False, "cp", "the core REFUSED this phone's service", source="x", scope="y")
    v = judge.judge({"tossicore-cp-agent": {"ts": now, "facts": cp}}, now=now, expected={"tossicore-cp-agent"})
    assert v["services"]["registration"]["health"] == "fail"           # a phone that cannot register is red


def test_ue_sessions_lost_while_the_upf_refuses_pfcp_is_a_consequence_not_a_root():
    """Live 2026-10-22 04:52: after a pfcp-agent restart the UPF refused every PFCP association; the UEs' lost sessions
    were repaired first (re-registering a phone cannot help while N4 is down) and the N4 repair waited as 'priority 2'."""
    from TossiANAF_core import causality
    n4 = {"id": "n4-accept", "status": "fail", "owner": "upf",
          "evidence": "the UPF REFUSES every PFCP Association Setup Request of the SMF side"}
    lost = {"id": "bess-session:192.168.64.7", "status": "fail", "owner": "upf", "cause_measured": True,
            "smf_only": True, "evidence": "the SMF holds an active session ... BESS was never programmed with it"}
    pdu = {"id": "pdu:001010100007489", "status": "fail", "owner": "cp", "evidence": "no data"}
    a = causality.analyze([n4, lost, pdu])
    roots = {r["fact"]["id"]: r["explains"] for r in a["roots"]}
    assert set(roots) == {"n4-accept"} and set(roots["n4-accept"]) >= {"bess-session:192.168.64.7"}


def test_only_actions_that_touch_credentials_ask_the_operator():
    from TossiANAF_core import toolgateway_service as g
    base = {"principal": "infra-agent-192-168-1-115", "resource": "x", "context": {"confidence": 0.95}}
    for _ in range(6):
        g.record_outcome("infra-agent-192-168-1-115", False)            # a run of failures: 0 % self-success
    d, why = g.decide({**base, "tool": "reregister-ue", "attributes": {"tier": "api", "destructive": True}})
    assert d == "allow" and "not security-related, so not asked" in why
    d, why = g.decide({**base, "tool": "purge-amf-ue-context",
                       "attributes": {"tier": "namespace", "destructive": True, "needs_approval": True}})
    assert d == "allow"
    d, why = g.decide({**base, "tool": "provision-subscriber",
                       "attributes": {"tier": "namespace", "destructive": True, "needs_approval": True}})
    assert d == "propose"                                                  # SIM keys: the operator decides


def test_an_idle_phone_is_not_served_while_its_data_path_is_measured_broken():
    """Live 2026-10-22 05:20: the UPF refused PFCP and dropped the phone's uplink; the idle hold kept 'served' for 5 min,
    every row was noise and the repair gate refused. A stale session of ANOTHER SIM must not end the service."""
    service_truth._DATA_SEEN.clear()
    now = time.time()
    ue = [{"id": "ue:001010100007489", "status": "ok"}, {"id": "pdu:001010100007489", "status": "ok"},
          {"id": "hop:uplink-on-wire", "status": "ok", "collected_at": now - 5},
          {"id": "hop:downlink-to-gnb", "status": "ok", "collected_at": now - 5}]
    assert service_truth.serving(ue, now=now)[0]
    idle = ue[:2]
    stale = {"id": "bess-session:192.168.64.7", "status": "fail",
             "evidence": "the SMF holds an active session for UE imsi-001010100007488 192.168.64.7 but BESS was never"}
    assert service_truth.serving(idle + [stale], now=now + 60)[0]               # another SIM's stale session
    ok, why = service_truth.serving(idle + [stale, {"id": "n4-accept", "status": "fail",
                                                    "evidence": "the UPF REFUSES every PFCP Association"}], now=now + 70)
    assert not ok and "n4-accept" in why
    ok, why = service_truth.serving(idle + [{"id": "bess-uplink:192.168.64.2", "status": "fail",
                                             "evidence": "12 GTP-U packets from UE 192.168.64.2 entered BESS; dropped"}],
                                    now=now + 80)
    assert not ok and "bess-uplink" in why


def test_only_an_agent_watching_tossicore_counts_gnbs_for_it(monkeypatch):
    """Another server's AMF (three runs its own core) must not put its gNBs on TossiCore's count: the master takes the
    N2 truth only from an agent whose target is a TossiCore stack, and only such an agent reads and publishes it."""
    from TossiANAF_core import gnb_state
    from TossiANAF_core.names import CORE
    truth = {"source": "amf-kernel-sctp", "gnbs": [{"addr": "10.8.0.4"}], "ts": 1.0}
    assert gnb_state.accept_truth({**truth, "target": f"192-168-1-111/{CORE}"})
    assert gnb_state.accept_truth({**truth, "target": f"192-168-1-111/ocudu+{CORE}"})
    assert not gnb_state.accept_truth({**truth, "target": "192-168-1-113/ocudu"})
    assert not gnb_state.accept_truth({**truth, "source": "ngap-log-inferred", "target": f"x/{CORE}"})
    assert gnb_state.accept_truth({**truth, "target": ""})            # a single-core install: its one core
    read = []
    monkeypatch.setattr(gnb_state, "read_kernel_truth", lambda reader="": read.append(reader) or None)
    monkeypatch.setenv("TOSSIANAF_TARGET", "192-168-1-113/ocudu")
    monkeypatch.setattr(gnb_state, "STATUS_API_URL", "http://127.0.0.1:9")
    gnb_state.refresh("infra-agent-192-168-1-113")
    assert read == []                                               # a RAN server's agent does not read an AMF
    monkeypatch.setenv("TOSSIANAF_TARGET", f"192-168-1-111/{CORE}")
    gnb_state.refresh("tossicore-upf-agent")
    assert read == ["tossicore-upf-agent"]
