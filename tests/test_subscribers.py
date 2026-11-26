# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Subscriber scorecard (offline): only RECENT lookups speak for now (a failed lookup from days ago is history, shown
with its date); a SIM the operator never provisioned is not a network fault but a yes/no question in the portal
that leaves when unanswered; a provisioned SIM whose record is gone stays a fault; provisioning runs only on the
operator's answer, with K/OPc that are never guessed by the LLM and never reach a log, the audit or the portal.
Run:  python3 tests/test_subscribers.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"
os.environ["TOSSIANAF_OPERATOR_TOKEN"] = "op-tok"

import TossiANAF_core  # noqa: E402

sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=lambda *a, **k: None)
from TossiANAF_core import config, gnb_state, remediation, toolbox, toolgateway, tools  # noqa: E402
from TossiANAF_core.livelog import Source  # noqa: E402
from tossicore_cp_agent import live  # noqa: E402
from infra_agent import domain as infra  # noqa: E402
from master_agent import status_api as sa  # noqa: E402

config.report_action = lambda *a, **k: None
SIMAPP = """configuration:
  subscribers:
  - {ueId-start: '001010100007488', ueId-end: '001010100007488', plmnId: '00101', opc: 'x', op: '', key: 'y', sequenceNumber: '16f3b3f70fc2'}
  device-groups:
  - name: gnbsim-user-group1
    imsis: ['001010100007488']
  network-slices:
  - name: default
    site-device-group: [gnbsim-user-group1]
"""
K, OPC = "000102030405060708090a0b0c0d0e0f", "f0e0d0c0b0a090807060504030201000"


def _fresh(simapp=SIMAPP, groups=None):
    live._device_group_imsis = lambda: groups
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    live._CONFIGURED.update(t=0.0, imsis=None)
    tools.configmap_data = lambda name: {"simapp.yaml": simapp} if simapp and name == "simapp" else None
    gnb_state.truth_connected = lambda: False
    gnb_state.connected_gnbs = lambda: []


def _facts():
    return {x["id"]: x for x in live.facts()}


def test_the_nms_device_groups_tell_an_unknown_sim_where_there_is_no_simapp():
    """Live 2026-10-29: TossiCore keeps its SIMs in the NMS's device groups (no simapp, no webui log) — SIM 7489,
    never provisioned, was called 'a provisioned SIM whose record is missing' instead of a provisioning question."""
    _fresh(simapp=None, groups={"001010100007487", "001010100007488"})
    now = time.time()
    live.SOURCES["udr"].state["subs"] = {"001010100007489": {"auth keys": (404, now - 60)},
                                         "001010100007488": {"auth keys": (404, now - 60)}}
    real, live._records_now = live._records_now, lambda imsi, kinds: {}
    try:
        f = _facts()
        assert f["subscriber:001010100007489"]["status"] == "n/a"
        assert f["subscriber:001010100007489"]["provision_request"]["imsi"] == "001010100007489"
        assert f["subscriber:001010100007488"]["status"] == "fail"                   # provisioned, record gone
        _fresh(simapp=None, groups=None)                                             # nothing readable: a fault
        live.SOURCES["udr"].state["subs"] = {"001010100007489": {"auth keys": (404, now - 60)}}
        assert "assumed provisioned" in _facts()["subscriber:001010100007489"]["evidence"]
    finally:
        live._records_now = real


def test_a_failed_lookup_from_days_ago_is_history_not_now():
    _fresh()
    live.SOURCES["udr"].state["subs"] = {"001010100007489": {"auth keys": (404, time.time() - 4 * 86400)}}
    assert "subscriber:001010100007489" not in _facts()


def test_an_unknown_sim_is_a_question_not_a_fault():
    _fresh()
    now = time.time()
    live.SOURCES["udr"].state["subs"] = {"001010100007489": {"auth keys": (404, now - 60)}}
    live.SOURCES["amf"].state["ues"] = {"001010100007489": {"state": "rejected", "since": "x", "t": now - 60,
                                                            "cause": "AV_GENERATION_PROBLEM"}}
    f = _facts()
    sub, ue = f["subscriber:001010100007489"], f["ue:001010100007489"]
    assert sub["status"] == "n/a" and ue["status"] == "n/a"                         # never counted as a fault
    assert sub["provision_request"]["imsi"] == "001010100007489"
    assert time.strftime("%Y-%m-%d", time.gmtime(now)) in sub["evidence"]           # dated, not just HH:MM:SS


def test_a_provisioned_sim_whose_record_is_gone_is_a_fault():
    _fresh()
    live.SOURCES["udr"].state["subs"] = {"001010100007488": {"auth keys": (404, time.time() - 60)}}
    f = _facts()["subscriber:001010100007488"]
    assert f["status"] == "fail" and "the operator provisioned" in f["evidence"] and "provision_request" not in f


def test_when_the_provisioning_list_cannot_be_read_a_missing_record_stays_a_fault():
    _fresh(simapp=None)
    live.SOURCES["udr"].state["subs"] = {"001010100007489": {"auth keys": (404, time.time() - 60)}}
    f = _facts()["subscriber:001010100007489"]
    assert f["status"] == "fail" and "unreadable" in f["evidence"]


def test_a_proposal_for_another_agents_fault_stays_until_that_fault_clears():
    """Live 2026-09-29: the executor's delete-records proposal for the CP agent's fault (the NRF's dead subscriptions)
    was dropped by the executor's next health ping — its own active fault was a different one."""
    sa._approvals.clear()
    sa._facts.clear()
    sa._facts["tossicore-cp-agent"] = {"facts": [{"id": "nrf-stale-subscriptions", "status": "fail"}]}
    sa._approvals.append({"agent": "infra-agent", "action": "delete-records", "fault_id": "fact:nrf-stale-subscriptions",
                          "id": "x1", "ts": time.time(), "expires_at": time.time() + 900})
    sa.resolve_approvals("infra-agent", "fact:nrf-stale-profiles")        # its own, other, active fault: kept
    sa.resolve_approvals("infra-agent", None)                              # even "healthy" itself: kept
    assert [a["id"] for a in sa._approvals] == ["x1"]
    sa._facts["tossicore-cp-agent"] = {"facts": [{"id": "nrf-stale-subscriptions", "status": "ok"}]}
    sa.resolve_approvals("infra-agent", "fact:nrf-stale-profiles")        # the fault cleared: the card goes
    assert not sa._approvals
    sa._facts.clear()


def test_the_question_expires_on_time_leaves_the_portal_and_is_not_asked_again_at_once():
    sa._approvals.clear(); sa._held.clear(); sa._decisions.clear()
    q = [{"id": "subscriber:001010100007489", "provision_request": {"imsi": "001010100007489", "last_at": time.time()}}]
    sa._provision_questions(q)
    e = sa._approvals[0]
    assert e["kind"] == "provision" and e["agent"] == "infra-agent" and e["args"] == {"imsi": "001010100007489"}
    exp = e["expires_at"]
    sa._provision_questions(q)                                   # the SIM keeps trying: the deadline does not move
    assert len(sa._approvals) == 1 and sa._approvals[0]["expires_at"] == exp
    sa.resolve_approvals("infra-agent", None)                    # the executor's health ping does not clear it
    assert len(sa._approvals) == 1
    sa._approvals[0]["expires_at"] = time.time() - 1             # nobody answered
    st = sa._status()
    assert st["approvals"] == [] and st["approval_decisions"][0]["decision"] == "expired"
    sa._provision_questions(q)
    assert not sa._approvals                                     # held back: not asked again right away


def _cm():
    return json.dumps({"metadata": {"name": "simapp"}, "data": {"simapp.yaml": SIMAPP}})


def test_provisioning_adds_the_sim_like_the_others_and_verifies_the_udr_record():
    calls, patches = [], []

    def hk(args, timeout=40, stdin=None):
        calls.append(args)
        if "--patch-file" in args:
            # on stdin, so it reaches the core's own server when the executor acts on another one over SSH (a file in
            # this pod is not there — five, 2026-10-19)
            assert args[args.index("--patch-file") + 1] == "/dev/stdin" and stdin
            patches.append(json.loads(stdin))
            return "configmap/simapp patched"
        return _cm() if args[-3:] == ["simapp", "-o", "json"] else ""
    real = (infra.datapath._hk, infra._auth_record, infra.time.sleep)
    infra.datapath._hk, infra._auth_record, infra.time.sleep = hk, lambda imsi: True, lambda s: None
    try:
        assert not infra._provision_subscriber({"imsi": "001010100007489", "key": "zz", "opc": OPC}, True, False).ok
        assert "already" in infra._provision_subscriber({"imsi": "001010100007488", "key": K, "opc": OPC}, True, False).detail
        r = infra._provision_subscriber({"imsi": "001010100007489", "key": K, "opc": OPC}, True, False)
        assert r.ok and "auth record" in r.detail
        import yaml
        c = yaml.safe_load(patches[0]["data"]["simapp.yaml"])["configuration"]
        new = c["subscribers"][-1]
        assert new == {"ueId-start": "001010100007489", "ueId-end": "001010100007489", "plmnId": "00101",
                       "opc": OPC, "op": "", "key": K, "sequenceNumber": "16f3b3f70fc2"}
        assert "001010100007489" in c["device-groups"][0]["imsis"]
        assert ["-n", "aether-5gc", "rollout", "restart", "deploy/simapp"] in calls
        assert not any(K in " ".join(a) for a in calls)                          # never on a command line
        assert not [f for f in os.listdir(_DIR) if f.startswith(".simapp-patch")]  # no key file at all
    finally:
        infra.datapath._hk, infra._auth_record, infra.time.sleep = real


def test_the_llm_is_never_offered_provisioning_and_is_refused_if_it_asks():
    prims = {**remediation.PRIMITIVES, **infra.DOMAIN.extra_primitives}
    assert "provision-subscriber" not in {f["function"]["name"] for f in remediation._react_tools(prims)}
    ok, out = remediation._run_action({"tool": "provision-subscriber", "args": {"imsi": "1", "key": K, "opc": OPC}},
                                      SimpleNamespace(fault_id="x"), infra.DOMAIN, prims, False)
    assert not ok and "only by the operator" in out


def test_the_operator_approved_run_never_shows_the_keys():
    logged, audited = [], []
    real = (config.log, toolgateway.check, infra.DOMAIN.extra_primitives["provision-subscriber"])
    config.log = lambda tag, msg, *a, **k: logged.append(msg)
    toolgateway.check = lambda **kw: audited.append(kw["args"]) or SimpleNamespace(allowed=True, reason="")
    infra.DOMAIN.extra_primitives["provision-subscriber"] = lambda a, authz, dry: \
        remediation.ActionResult(True, "imsi-001010100007489 provisioned")
    try:
        out = remediation.run_approved_action("provision-subscriber",
                                              {"imsi": "001010100007489", "key": K, "opc": OPC}, infra.DOMAIN)
        assert out["resolved"]
        blob = json.dumps([logged, audited, out], default=str)
        assert K not in blob and OPC not in blob and "001010100007489" in blob
    finally:
        config.log, toolgateway.check = real[0], real[1]
        infra.DOMAIN.extra_primitives["provision-subscriber"] = real[2]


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


def test_a_record_the_udm_cannot_use_is_named_with_the_udms_reason():
    """Live 2026-10-29: the UDR served SIM 7489's record (200) but the UDM refused it — 'Nil PermanentKey', the key was
    under the NMS's old field name. Measured: the UDM's reason and the record's field names, never a value."""
    _fresh(groups={"001010100007489"})
    now = time.time()
    udm = live.SOURCES["udm"]
    for ln in ("2026-10-29T01:55:28.252Z\tERROR\tproducer/generate_auth_data.go:140\tNil PermanentKey\t{}",
               "2026-10-29T01:55:28.252Z\tINFO\tlogger/logger.go:91\t| 403 |   10.42.166.177 | POST    | "
               "/nudm-ueau/v1/suci-0-001-01-0-0-0-0100007489/security-information/generate-auth-data | \t{}"):
        live._udm(udm, now - 30, ln)
    live.SOURCES["udr"].state["subs"] = {"001010100007489": {"auth keys": (200, now - 30)}}
    real, live._auth_record_shape = live._auth_record_shape, lambda imsi: {
        "fields": ["authenticationMethod", "opc", "permanentKey", "sequenceNumber"], "sqn": "str"}
    try:
        f = _facts()["subscriber:001010100007489"]
    finally:
        live._auth_record_shape = real
    assert f["status"] == "fail" and f.get("cause_measured")
    assert "Nil PermanentKey" in f["evidence"] and "permanentKey" in f["evidence"]
    live._udm(udm, now, "x\tINFO\tl\t| 200 | 1.2.3.4 | POST | /nudm-ueau/v1/imsi-001010100007489/security-information/"
                        "generate-auth-data | \t{}")
    assert _facts()["subscriber:001010100007489"]["status"] == "ok"             # served now: the refusal is over


def test_a_session_record_the_udm_cannot_use_is_the_measured_cause_of_the_failed_pdu_session():
    """Live 2026-10-29 02:37: registered, then every PDU session failed 'SubscriptionError' — the UDR served the SIM's
    session record (200), the UDM answered the SMF 404: ARP preemptCap/preemptVuln were empty in the record."""
    _fresh(groups={"001010100007489"})
    now = time.time()
    live._udm(live.SOURCES["udm"], now - 20, "x\tINFO\tl\t| 404 |   10.42.166.183 | GET     | /nudm-sdm/v2/imsi-"
              "001010100007489/sm-data?dnn=internet&plmn-id[mcc]=001 | \t{}")
    live.SOURCES["udr"].state["subs"] = {"001010100007489": {"SM data": (200, now - 20)}}
    live.SOURCES["smf"].state["pdu"] = {"001010100007489": {"ok": False, "t": now - 20, "ts": "02:37:29",
                                        "cause": "get SessionManagementSubscriptionData error: 404 Not Found"}}

    class _Doc:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def list_database_names(self):
            return ["tossi"]

        def __getitem__(self, d):
            coll = {"subscriptionData.provisionedData.smData": type("C", (), {"find": lambda s, q: [
                {"dnnConfigurations": {"internet": {"5gQosProfile": {"arp": {"priorityLevel": 8, "preemptCap": "",
                                                                             "preemptVuln": ""}}}}}]})()}
            return type("D", (), {"list_collection_names": lambda s: list(coll), "__getitem__": lambda s, k: coll[k]})()
    from TossiANAF_core import checks
    real = checks._mongo
    checks._mongo = lambda *a: _Doc()
    try:
        f = _facts()["pdu:001010100007489"]
    finally:
        checks._mongo = real
    assert f["status"] == "fail" and f.get("cause_measured")
    assert "the UDM answered the SMF HTTP 404" in f["evidence"] and "arp.preemptCap = ''" in f["evidence"]


def test_the_udms_session_query_is_repeated_to_the_udr_with_and_without_the_slice():
    """Live 2026-10-29 02:47: after the ARP repair the UDM still answered 404 — the UDR returned 200 'null' for the
    slice query and the record without it. The agent repeats the UDM's own query both ways and says so."""
    from TossiANAF_core import remediation
    from TossiANAF_core.model import ActionResult
    calls = []

    def sbi(a, authz, dry):
        calls.append(a["path"])
        body = "null" if "single-nssai" in a["path"] else '[{"singleNssai":{"sst":1,"sd":"010203"}}]'
        return ActionResult(True, f"HTTP 200 GET x\n{body}")
    real = remediation._sbi_prim
    remediation._sbi_prim = sbi
    try:
        out = live._udr_sm_probe("001010100007489", "dnn=internet&plmn-id[mcc]=001&plmn-id[mnc]=01&"
                                 "single-nssai[sd]=010203&single-nssai[sst]=1")
    finally:
        remediation._sbi_prim = real
    assert calls[0].startswith("/nudr-dr/v2/subscription-data/imsi-001010100007489/00101/provisioned-data/sm-data?")
    assert "single-nssai[sst]=1" in calls[0] and "?" not in calls[1]
    assert "returns null" in out and "slice query does not match it" in out


def test_the_pools_travel_with_the_session_reading_even_when_the_log_rotated():
    """Live 2026-10-29: the SMF log showed 4 sessions, its gauge 1 — the 'incomplete' reading carried no pools, so the
    infra agent's UE-MSS check (pools + DNN MTU) never ran while speed tests stalled."""
    _fresh(groups={"001010100007489"})
    live._WEBUI_CFG.update(t=time.time(), cfg={"pools": {"internet": ["172.250.0.0/16"]}, "mtu": {"internet": 1460},
                                                "qos": []})
    live.SOURCES["smf"].state["sessions"] = {"u1": {"imsi": "1", "pduid": 1, "ip": "172.250.0.1", "since": "x"}}
    real = tools.prom_query
    tools.prom_query = lambda q: 4.0
    try:
        f = _facts()["smf-sessions"]
    finally:
        tools.prom_query = real
        live._WEBUI_CFG.update(t=0.0, cfg=None)
    assert f["status"] == "unknown" and "incomplete" in f["evidence"]
    assert f["pools"] == {"internet": ["172.250.0.0/16"]} and f["dnn_mtu"] == {"internet": 1460}
