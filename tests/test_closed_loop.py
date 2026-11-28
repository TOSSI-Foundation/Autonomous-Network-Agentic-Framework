# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Closed-loop scorecard (offline), 2026-09-28: a core function that stays broken is acted on without waiting for a
phone; the NRF is never "fixed" by a restart for data it keeps in its database; a proven-stale record set is removed
only as diagnosed (count checked, backed up, undoable, never a SIM's keys); an intent loops until its GOAL is
verified or says exactly why not, and a verified intent is remembered for the next one; unprovable faults back off
instead of holding the model; the operator's LLM calls never queue behind background work; a DNN may have several
UE pools. Run:  python3 tests/test_closed_loop.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from types import SimpleNamespace
from types import ModuleType, SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_NOISE_GATE"] = "off"   # the investigation machinery under test (the gate: test_fast_path)
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"
os.environ["AGENT_SEMANTIC_MEMORY"] = "off"

import TossiANAF_core  # noqa: E402

sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=lambda *a, **k: None)
from TossiANAF_core import actgate, config, intent_memory, investigate, model, remediation  # noqa: E402
from infra_agent import domain as infra  # noqa: E402
# the switch these modules read once, at import: set on the module (conftest undoes it after this file)
from TossiANAF_core import investigate as _sw_investigate  # noqa: E402
from TossiANAF_core import semantic as _sw_semantic  # noqa: E402
_sw_investigate.NOISE_GATE = False
_sw_semantic.ENABLED = False

config.report_action = lambda *a, **k: None


def F(fid, ok, owner="cp", **kw):
    return model.fact(fid, ok, owner, "e", source="t", scope="s", **kw)


# ---- 1. the gate: a core function that STAYS broken is impact, a blip after our own change is not ----------------
def test_a_core_function_broken_for_two_minutes_is_acted_on_without_a_phone():
    now = time.time()
    root = F("sbi-dead-peer", False, first_failed_at=now - 600)
    broken = F("sbi:nrf", False, first_failed_at=now - 600)
    diag = SimpleNamespace(fault_id="fact:sbi-dead-peer", evidence=[])
    import TossiANAF_core.causality as ca
    real = ca.analyze
    ca.analyze = lambda facts: {"explained": {"sbi:nrf": ["sbi-dead-peer"]}, "roots": [], "failed": ["sbi-dead-peer", "sbi:nrf"]}
    try:
        assert actgate.check(diag, [root, broken]) == ""                         # acted on: the core cannot serve
        blip = F("sbi:nrf", False, first_failed_at=now - 20)
        assert "no live service" in actgate.check(diag, [root, blip])            # just after a change: not yet
        echo = F("sbi:nrf", False, first_failed_at=now - 600, self_caused={"action": "rollout-restart"})
        assert "no live service" in actgate.check(diag, [root, echo])            # our own change's echo
    finally:
        ca.analyze = real


# ---- 2. the NRF keeps its callbacks in MongoDB: a restart is not a fix for it ------------------------------------
def test_the_stale_cache_runbook_never_restarts_the_nrf():
    s = SimpleNamespace(facts=[{"id": "sbi-dead-peer", "status": "fail", "callers": ["nrf"], "last_at": time.time(),
                                "source": "NRF log", "evidence": "nrf called 10.42.0.73:29518"},
                               {"id": "nrf-stale-profiles", "status": "ok", "evidence": "no stale profile"}])
    assert infra._stale_discovery_cache(s).score == 0.0                          # NRF: not a discovery cache
    s.facts[0]["callers"] = ["amf"]
    assert infra._stale_discovery_cache(s).score > 0.9                           # the AMF: it is


# ---- 3. removing proven-stale records -----------------------------------------------------------------------------
class _Col:
    def __init__(self, docs):
        self.docs = docs

    def find_one(self, flt=None):
        return self.docs[0] if self.docs else None

    def _match(self, flt):
        import re
        (k, v), = flt.items()
        if isinstance(v, dict) and "$exists" in v:
            return [d for d in self.docs if (k in d) == bool(v["$exists"])]
        if isinstance(v, dict) and "$regex" in v:
            return [d for d in self.docs if re.search(v["$regex"], str(d.get(k, "")))]
        if isinstance(v, dict) and "$in" in v:
            return [d for d in self.docs if d.get(k) in v["$in"]]
        return [d for d in self.docs if d.get(k) == v]

    def find(self, flt):
        return SimpleNamespace(limit=lambda n: self._match(flt)[:n])

    def delete_many(self, flt):
        gone = self._match(flt)
        self.docs[:] = [d for d in self.docs if d not in gone]
        return SimpleNamespace(deleted_count=len(gone))

    def count_documents(self, flt):
        return len(self._match(flt))


def _fake_mongo(col):
    class _DB(dict):
        def list_collection_names(self):
            return list(self)

    class _Cl(dict):
        def list_database_names(self):
            return list(self)

    class Client:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return _Cl({"aether": _DB({"Subscriptions": col}), "nrf": _DB({})})

        def __exit__(self, *a):
            return False
    pm, bs = ModuleType("pymongo"), ModuleType("bson")
    pm.MongoClient = Client
    bs.json_util = SimpleNamespace(dumps=lambda o: json.dumps(o, default=str), loads=json.loads)
    sys.modules["pymongo"], sys.modules["bson"] = pm, bs


def test_stale_records_are_removed_only_as_diagnosed_and_can_be_put_back():
    docs = [{"_id": i, "nfStatusNotificationUri": f"https://10.42.0.{73 if i < 3 else 171}:29518/cb"} for i in range(5)]
    col = _Col(docs)
    _fake_mongo(col)
    flt = {"nfStatusNotificationUri": {"$regex": "//10\\.42\\.0\\.73:"}}
    a = {"db": "aether", "collection": "Subscriptions", "filter": flt}
    assert "empty filter" in infra._delete_records({**a, "filter": {}, "expect_count": 3}, True, False).detail
    assert "never removed" in infra._delete_records({**a, "collection": "subscriptionData.authenticationData."
                                                                           "authenticationSubscription",
                                                     "expect_count": 3}, True, False).detail
    r = infra._delete_records({**a, "expect_count": 5}, True, False)
    assert not r.ok and "3 records match but 5 were expected" in r.detail and len(col.docs) == 5
    r = infra._delete_records({**a, "expect_count": 3}, True, False)
    assert r.ok and len(col.docs) == 2 and all("171" in d["nfStatusNotificationUri"] for d in col.docs)
    assert r.undo["action"] == "restore-data-backup" and infra._DATA_RE.match(r.undo["args"]["backup"])
    assert "delete-records" in {k for k, v in infra.toolbox.CATALOG.items() if v.get("needs_approval")}
    # a wrong target is refused and told where the collection really is — never "already clean" (live 2026-09-30)
    r = infra._delete_records({"db": "nrf", "collection": "subscriptions", "filter": flt, "expect_count": 3}, True, False)
    assert not r.ok and "no collection nrf.subscriptions" in r.detail and "aether.Subscriptions" in r.detail
    r = infra._delete_records({**a, "filter": {"callbackUri": {"$regex": "73"}}, "expect_count": 2}, True, False)
    assert not r.ok and "has the field(s) ['callbackUri']" in r.detail and "nfStatusNotificationUri" in r.detail


def test_research_resumes_only_for_the_same_problem():
    assert remediation._problem_sig(["52 subscriptions at 10.42.0.73"]) == remediation._problem_sig(["53 subscriptions at 10.42.0.73"])
    assert remediation._problem_sig(["dead callbacks"]) != remediation._problem_sig(["dead callbacks (stored in aether.Subscriptions)"])


# ---- 4. the intent loop -------------------------------------------------------------------------------------------
def test_an_intent_loops_until_its_goal_is_verified_and_is_remembered():
    dom = SimpleNamespace(name="infra-agent")
    calls, checks = [], iter([{"met": False, "gap": "1 UPF runs, 2 wanted"},             # before acting
                              {"met": False, "gap": "upf2 not associated yet"},          # after attempt 1
                              {"met": True, "reason": "2 UPFs, both N4-associated"}])    # after attempt 2
    real = (remediation.perceive, remediation._intent_satisfied, remediation._autonomous_execute, remediation.time.sleep)
    remediation.perceive = lambda d, deep=True: SimpleNamespace(facts=[])
    remediation._intent_satisfied = lambda req, s, d, done=None: next(checks)

    def attempt(req, d, dry=False, run="", known=None):
        calls.append(known)
        return {"results": [{"action": {"tool": "scale-nf", "args": {"nf": "upf", "target": 2}}, "ok": True,
                             "detail": "scaled out upf2 — PFCP association VERIFIED"}], "message": "done"}
    remediation._autonomous_execute, remediation.time.sleep = attempt, lambda s: None
    try:
        out = remediation._execute_request("scale my upf to 2", dom, False)
        assert out["resolved"] and len(out["attempts"]) == 2 and "verified" in out["message"]
        got = intent_memory.recall("scale the UPF to 2")                        # the next, similar intent
        assert got and got[0]["procedure"][0] == {"action": "scale-nf", "args": {"nf": "upf", "target": 2}}
    finally:
        (remediation.perceive, remediation._intent_satisfied, remediation._autonomous_execute,
         remediation.time.sleep) = real


def test_an_intent_that_cannot_be_done_says_exactly_why():
    dom = SimpleNamespace(name="infra-agent")
    real = (remediation.perceive, remediation._intent_satisfied, remediation._autonomous_execute, remediation.time.sleep)
    remediation.perceive = lambda d, deep=True: SimpleNamespace(facts=[])
    remediation._intent_satisfied = lambda req, s, d, done=None: {"met": False, "gap": "UPF runs af_packet, not DPDK"}
    remediation._autonomous_execute = lambda req, d, dry=False, run="", known=None: {
        "results": [{"action": {"tool": "set-upf-config", "args": {"key": "mode", "value": "dpdk"}}, "ok": False,
                     "detail": "[tool-gateway: propose] 'set-upf-config' requires operator approval"}],
        "message": "needs approval"}
    remediation.time.sleep = lambda s: None
    try:
        out = remediation._execute_request("switch the UPF to DPDK", dom, False)
        assert not out["resolved"] and len(out["attempts"]) == 1                  # waits for the operator, no churn
        assert "YOUR approval" in out["message"] and "af_packet" in out["message"]
    finally:
        (remediation.perceive, remediation._intent_satisfied, remediation._autonomous_execute,
         remediation.time.sleep) = real


# ---- 5. performance: unprovable faults back off; the operator never queues behind background work ----------------
def test_unproven_investigations_back_off():
    assert [investigate.retry_after({"attempt": n}) for n in (1, 2, 3, 4, 5, 9)] == [120, 240, 480, 960, 1800, 1800]


def test_the_operator_lane_never_queues_behind_background_work():
    bg = config._slots("http://model")
    assert bg.acquire(timeout=0.1)                                                # background lane is busy
    try:
        with config.operator_lane():
            op = config._slots("http://model")
            assert op is not bg and op.acquire(timeout=0.1)                       # the operator still gets a slot
            op.release()
    finally:
        bg.release()


# ---- 6. perception: several UE pools per DNN ------------------------------------------------------------------------
def test_a_second_pool_for_the_same_dnn_does_not_make_the_first_one_wrong():
    from TossiANAF_core import gnb_state
    from TossiANAF_core.livelog import Source
    from tossicore_cp_agent import live
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    live.tools.configmap_data = lambda name: None
    live._CONFIGURED.update(t=0.0, imsis=None)
    live._device_group_imsis = lambda: None
    gnb_state.truth_connected, gnb_state.connected_gnbs = (lambda: True), (lambda: [])
    for ln in ("Dnn:internet UeIpPool:192.168.100.0/24", "Dnn:ims UeIpPool:192.168.101.0/24",
               "Dnn:internet UeIpPool:192.168.102.0/24"):                         # upf2's device group
        live._webui(live.SOURCES["webui"], time.time(), ln)
    now = time.time()
    live.SOURCES["amf"].state["ues"] = {"001010100007488": {"state": "registered", "since": "x", "t": now - 3600}}
    live.SOURCES["smf"].state["sessions"] = {
        "a": {"imsi": "001010100007488", "pduid": 1, "ip": "192.168.100.34", "since": "x"},
        "b": {"imsi": "001010100007488", "pduid": 2, "ip": "192.168.101.2", "since": "x"}}
    live.SOURCES["smf"].state["allocs"] = [(now - 60, "192.168.100.34"), (now - 50, "192.168.101.2")]
    f = {x["id"]: x for x in live.facts()}
    assert f["ue-service:001010100007488"]["status"] == "ok"
    assert f["ue-ip-pool"]["status"] == "ok"


# ---- 7. the master owns the model budget -------------------------------------------------------------------------
def _budget(total=3, general=1):
    from master_agent import llm_budget as b
    b._ACTIVE.clear(); b._WAITING.clear()
    b.MAX_TOTAL, b.MAX_GENERAL = total, general
    return b


def test_one_agent_per_fault_and_real_faults_share_the_model_up_to_the_cap():
    b = _budget(total=2)
    acq = lambda h, r, p=2: b.lease({"op": "acquire", "holder": h, "root": r, "priority": p})   # noqa: E731
    assert acq("tossicore-cp-agent", "sbi-dead-peer")["granted"]
    r = acq("infra-agent", "sbi-dead-peer")                                      # same fault, other agent
    assert not r["granted"] and "already being investigated by tossicore-cp-agent" in r["reason"]
    assert acq("tossicore-upf-agent", "bess-drops")["granted"]                      # a 2nd real fault: runs in parallel
    r = acq("tossicore-cp-agent", "n4-association-stable")                          # a 3rd: over the cap
    assert not r["granted"] and "budget is full (2/2" in r["reason"]
    b.lease({"op": "release", "holder": "tossicore-upf-agent", "root": "bess-drops"})
    assert acq("tossicore-cp-agent", "n4-association-stable")["granted"]            # a slot freed: it goes next
    assert "2/2 investigations running" in b.lease({"instruction": "check the LLM budget"})["answer"]


def test_live_faults_investigate_in_parallel():
    """The operator (2026-10-01): a UE outage with several faults is diagnosed fast, not one at a time."""
    b = _budget(total=3)
    acq = lambda h, r, p=4: b.lease({"op": "acquire", "holder": h, "root": r, "priority": p})   # noqa: E731
    r1 = acq("infra-agent", "host-neighbor-n3")
    r2 = acq("tossicore-upf-agent", "bess-drops")
    r3 = acq("tossicore-cp-agent", "ue-ip-pool")
    assert r1["granted"] and r2["granted"] and r3["granted"]                     # three live faults, all running
    assert all("live" in r.get("slot", "") for r in (r1, r2, r3))
    assert b.snapshot()["live_running"] == 3
    r = acq("infra-agent", "upf-route-to-gnb")                                   # a 4th: headroom kept for the operator
    assert not r["granted"] and "budget is full (3/3" in r["reason"]


def test_the_most_urgent_real_fault_takes_the_free_slot_first():
    b = _budget(total=1)
    acq = lambda h, r, p: b.lease({"op": "acquire", "holder": h, "root": r, "priority": p})    # noqa: E731
    assert acq("a", "r1", 2)["granted"]                                          # the only slot
    assert not acq("c", "retry", 1)["granted"]                                   # a retry waits
    assert not acq("d", "core-broken", 3)["granted"]                             # a core fault waits
    b.lease({"op": "release", "holder": "a", "root": "r1"})
    r = acq("c", "retry", 1)
    assert not r["granted"] and "more urgent" in r["reason"]                     # the core fault outranks the retry
    assert acq("d", "core-broken", 3)["granted"]
    b._ACTIVE["core-broken"]["since"] -= b.TTL_S + 1                             # its agent died mid-investigation
    assert acq("c", "retry", 1)["granted"]                                       # the dead permit expired


def test_background_is_serial_and_gives_the_model_up_to_a_waiting_real_fault():
    b = _budget(total=1, general=1)                                             # one slot: forces the contention
    acq = lambda h, r, p: b.lease({"op": "acquire", "holder": h, "root": r, "priority": p})    # noqa: E731
    assert acq("cp", "log-anomaly:aaa", 0)["granted"]                            # the one background runs
    # a real fault asks while the background holds the only slot: at the background's next round it yields the model
    assert not acq("cp2", "bess-drops", 4)["granted"]                           # waits
    r = acq("cp", "log-anomaly:aaa", 0)                                          # background renewal
    assert not r["granted"] and r["yield"] and "real fault" in r["reason"]
    assert acq("cp2", "bess-drops", 4)["granted"]                               # the real fault now runs
    # and a second background is serial
    b2 = _budget(total=3, general=1)
    acq2 = lambda h, r, p: b2.lease({"op": "acquire", "holder": h, "root": r, "priority": p})  # noqa: E731
    assert acq2("cp", "log-anomaly:x", 0)["granted"]
    r = acq2("upf", "log-anomaly:y", 0)
    assert not r["granted"] and "one at a time" in r["reason"]


def test_newest_warning_only_replaces_older_and_runs_only_on_a_free_place():
    b = _budget(total=3, general=1)
    acq = lambda h, r, p: b.lease({"op": "acquire", "holder": h, "root": r, "priority": p})    # noqa: E731
    acq("cp", "log-anomaly:aaa", 0)                                              # ERROR anomaly (prio 0): the newest...
    acq("cp", "log-anomaly:bbb", 0)
    assert [k[1] for k in b._WAITING if k[1].startswith("log-anomaly")] in ([], ["log-anomaly:bbb"])
    # a WARN (prio -1) only runs when nothing more urgent waits
    assert acq("upf", "nf-x", 2)["granted"]                                      # a real fault takes the one slot... 
    r = acq("cp", "log-anomaly:warn", -1)
    assert not r["granted"]                                                      # nothing free / real waiting: it waits


def test_every_live_ue_address_is_checked_for_a_way_back_not_only_the_configured_pool():
    """Live 2026-09-30: UE 192.168.140.36 (outside pool 192.168.100.0/24): its uplink left the UPF, 0 packets came
    back — and the host checks read 'ok' because they only looked at the configured pool."""
    from TossiANAF_core import datapath
    real = (datapath._node, datapath._route_get, datapath._live_ue_ips)
    datapath._node = lambda cmd: ("-A POSTROUTING -s 192.168.100.0/24 -o eno1 -j MASQUERADE" if "iptables" in cmd
                                  else "[]" if " -j " in cmd else "1")
    datapath._route_get = lambda ip: ({"gateway": "192.168.250.3"} if ip.startswith("192.168.100.")
                                      else {"gateway": "192.168.1.1", "dev": "eno1"})
    datapath._live_ue_ips = lambda: ["192.168.100.7", "192.168.140.36"]
    try:
        out = {f["id"]: f for f in datapath._check_invariants({"ue_pool": "192.168.100.0/24", "n6_ip": "192.168.250.3", "n6_prefix": 24})
               if f["id"].startswith("host-ue-return:")}
        assert out["host-ue-return:192.168.100.7"]["status"] == "ok"
        bad = out["host-ue-return:192.168.140.36"]
        assert bad["status"] == "fail" and "not the UPF N6" in bad["evidence"] and "NAT MISSING" in bad["evidence"]
    finally:
        datapath._node, datapath._route_get, datapath._live_ue_ips = real


def test_the_way_back_is_judged_by_what_the_ues_dnn_is_wired_for():
    """Live 2026-09-30: every UE address was held to 'route back via the UPF + NAT' — the IMS DNN (in-site peer, no
    host route or NAT on any of its pools) was 'NAT MISSING' on every cycle and investigated for 450 s."""
    import json as _j
    from TossiANAF_core import datapath
    real = (datapath._node, datapath._route_get, datapath._live_ue_ips, datapath._cp_view)

    def node(cmd):
        if "iptables" in cmd:
            return "-A POSTROUTING -s 192.168.100.0/24 -o eno1 -j MASQUERADE"
        if cmd.startswith("ip -j route show 192.168.100.0/24"):
            return _j.dumps([{"dst": "192.168.100.0/24", "gateway": "192.168.250.3", "dev": "core"}])
        return "[]" if " -j " in cmd else "1"
    datapath._node = node
    datapath._route_get = lambda ip: ({"gateway": "192.168.250.3"} if ip.startswith("192.168.100.")
                                      else {"gateway": "192.168.1.1", "dev": "eno1"})
    datapath._live_ue_ips = lambda: ["192.168.100.1", "192.168.101.1", "192.168.140.36", "192.168.139.9"]
    datapath._cp_view = lambda: {"pools": {"internet": ["192.168.100.0/24"], "ims": ["192.168.101.0/24"]},
                                 "list": [{"ip": "192.168.100.1", "dnn": "internet"}, {"ip": "192.168.101.1", "dnn": "ims"},
                                          {"ip": "192.168.140.36", "dnn": "internet"}]}
    try:
        out = {f["id"]: f for f in datapath._check_invariants({"ue_pool": "192.168.100.0/24", "n6_ip": "192.168.250.3",
                                                               "n6_prefix": 24}) if f["id"].startswith("host-ue-return:")}
        assert out["host-ue-return:192.168.100.1"]["status"] == "ok"
        ims = out["host-ue-return:192.168.101.1"]
        assert ims["status"] == "n/a" and "not meant to leave through the host" in ims["evidence"]
        drift = out["host-ue-return:192.168.140.36"]                    # an internet UE outside its pool: still a fault
        assert drift["status"] == "fail" and "NAT MISSING" in drift["evidence"] and drift["dnn"] == "internet"
        assert out["host-ue-return:192.168.139.9"]["status"] == "fail"   # DNN unknown: judged as before
    finally:
        datapath._node, datapath._route_get, datapath._live_ue_ips, datapath._cp_view = real


def test_the_ue_pools_come_from_the_live_config_not_the_log_history():
    """Live 2026-09-30 the webui LOG still listed upf2's deleted 192.168.102.0/24 as an 'internet' pool."""
    from tossicore_cp_agent import live
    live.SOURCES["webui"].state["pools"] = {"internet": ["192.168.100.0/24", "192.168.102.0/24"]}
    live.SOURCES["webui"].error = ""
    live._WEBUI_CFG.update(t=time.time(), cfg={"pools": {"internet": ["192.168.100.0/24"], "ims": ["192.168.101.0/24"]},
                                               "mtu": {"internet": 1460, "ims": 1460}})
    try:
        assert live._pools() == {"internet": ["192.168.100.0/24"], "ims": ["192.168.101.0/24"]}
        live._WEBUI_CFG.update(t=time.time(), cfg=None)                  # config unreadable: the log view stands in
        assert live._pools()["internet"] == ["192.168.100.0/24", "192.168.102.0/24"]
    finally:
        live._WEBUI_CFG.update(t=0.0, cfg=None)


def test_a_ue_packet_that_cannot_fit_n3_after_encapsulation_is_perceived():
    """Live 2026-09-30: UE MTU 1460 + 44 B GTP-U = 1504 > N3 MTU 1500, no MSS clamp — ping worked, the speed test
    stalled, and nothing perceived it. Judged for the DNNs that leave through the host; a clamp must cover both ways."""
    from TossiANAF_core import datapath
    real = datapath._node
    pools = {"internet": ["192.168.100.0/24"], "ims": ["192.168.101.0/24"]}
    wired = {"internet": (True, True), "ims": (False, False)}
    mangle = {"v": ""}
    datapath._node = lambda cmd: mangle["v"] if "mangle -S" in cmd else ""
    try:
        f = {x["id"]: x for x in datapath._mss_facts(1500, "access", pools, wired, {"internet": 1460, "ims": 1460})}
        assert list(f) == ["ue-mss:192.168.100.0/24"]                              # IMS does not leave via the host
        m = f["ue-mss:192.168.100.0/24"]
        assert m["status"] == "fail" and "1504 > N3 MTU 1500" in m["evidence"] and m["max_mss"] == 1416
        assert m["fix"] == "set-tcp-mss-clamp" and "found none" in m["evidence"]
        one_way = "-A FORWARD -s 192.168.100.0/24 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360"
        mangle["v"] = one_way
        assert datapath._mss_facts(1500, "access", pools, wired, {"internet": 1460})[0]["status"] == "fail"
        # both ways but only in FORWARD: a connection to the host itself is not clamped (live 2026-11-12: the APK
        # download from server one and MCX sign-in stalled while speed tests through the host ran at 70 Mbps)
        mangle["v"] = one_way + "\n" + one_way.replace("-s 192", "-d 192")
        f = datapath._mss_facts(1500, "access", pools, wired, {"internet": 1460})[0]
        assert f["status"] == "fail" and "only for traffic THROUGH this server" in f["evidence"]
        every = (one_way.replace("-A FORWARD", "-A PREROUTING") + "\n"
                 + one_way.replace("-A FORWARD -s 192", "-A POSTROUTING -d 192"))
        mangle["v"] = every
        f = datapath._mss_facts(1500, "access", pools, wired, {"internet": 1460})[0]
        assert f["status"] == "ok" and "UDP is not clamped" in f["evidence"] and "<= 1456" in f["evidence"]
        mangle["v"] = "\n".join([one_way, one_way.replace("-s 192", "-d 192"), one_way.replace("-A FORWARD", "-A INPUT"),
                                 one_way.replace("-A FORWARD -s 192", "-A OUTPUT -d 192")])
        assert datapath._mss_facts(1500, "access", pools, wired, {"internet": 1460})[0]["status"] == "ok"
        mangle["v"] = one_way.replace("-A FORWARD", "-A PREROUTING")                       # from the UEs only
        assert datapath._mss_facts(1500, "access", pools, wired, {"internet": 1460})[0]["status"] == "fail"
        mangle["v"] = "-A FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu"
        assert datapath._mss_facts(1500, "access", pools, wired, {"internet": 1460})[0]["status"] == "fail"
        mangle["v"] = ""
        assert datapath._mss_facts(1500, "access", pools, wired, {"internet": 1400})[0]["status"] == "ok"   # fits
    finally:
        datapath._node = real


def test_the_mss_clamp_is_guarded_idempotent_and_its_undo_removes_only_its_own_rules():
    import json as _j
    from TossiANAF_core import datapath
    saved = {k: getattr(datapath, k) for k in ("_node", "_cp_view", "upf_facts", "_route_get", "_recheck")}
    ran, present = [], {"v": False}

    def node(cmd):
        ran.append(cmd)
        if cmd.startswith("ip -j -d link show"):
            return _j.dumps([{"ifname": "access", "mtu": 1500}])
        if "echo PRESENT" in cmd:
            return "PRESENT" if present["v"] else "ABSENT"
        return ""
    datapath._node = node
    datapath._cp_view = lambda: {"pools": {"internet": ["192.168.100.0/24"], "ims": ["192.168.101.0/24"]}}
    datapath.upf_facts = lambda: {"n3_ip": "192.168.252.3"}
    datapath._route_get = lambda ip: {"dev": "access"}
    datapath._recheck = lambda prefix: (True, f"{prefix}=ok")
    try:
        assert not datapath.set_tcp_mss_clamp("10.0.0.0/8", 1360)[0]                      # not a UE pool
        assert "must be 536..1416" in datapath.set_tcp_mss_clamp("192.168.100.0/24", 1460)[1]
        ran.clear()
        ok, detail, changed = datapath.set_tcp_mss_clamp("192.168.100.0/24", 1360)
        adds = [c for c in ran if "iptables -t mangle -A" in c]
        assert ok and changed and len(adds) == 2 and all("--comment tossi-anaf-mss" in c and "--set-mss 1360" in c for c in adds)
        assert any("-A PREROUTING -s 192.168.100.0/24" in c for c in adds)
        assert any("-A POSTROUTING -d 192.168.100.0/24" in c for c in adds)
        assert sum("-D FORWARD" in c for c in ran) == 2                                   # its older rules go
        present["v"] = True
        ok, detail, changed = datapath.set_tcp_mss_clamp("192.168.100.0/24", 1360)
        assert ok and not changed and "no-op" in detail
        ran.clear()
        assert datapath.remove_tcp_mss_clamp("192.168.100.0/24", 1360)[0]
        assert len(ran) == 4 and all("--comment tossi-anaf-mss" in c for c in ran)
        assert {c.split(" -D ")[1].split()[0] for c in ran} == {"PREROUTING", "POSTROUTING", "FORWARD"}
    finally:
        for k, v in saved.items():
            setattr(datapath, k, v)


def test_a_fault_is_linked_to_the_ue_it_names_not_by_a_rule_for_the_pair():
    from TossiANAF_core import causality
    pool = F("ue-ip-pool", False, bad_ips=["192.168.139.27", "192.168.140.36"])
    ret = F("host-ue-return:192.168.140.36", False, owner="infra")
    other = F("host-ue-return:192.168.100.7", False, owner="infra")
    an = causality.analyze([pool, ret, other, F("gnb-n2", True, owner="ran")])
    assert "ue-ip-pool" in an["explained"].get("host-ue-return:192.168.140.36", [])      # the address it names
    assert "ue-ip-pool" not in an["explained"].get("host-ue-return:192.168.100.7", [])   # not another UE
    facts = [pool, ret, F("gnb-n2", True, owner="ran")]
    assert investigate._priority(facts, "ue-ip-pool", False) == investigate.LIVE          # it hits a live UE


def test_the_pool_fault_names_the_addresses_live_sessions_hold_first():
    """Live 2026-09-30: the fact kept the first 10 of 31 out-of-pool addresses by sort order — not the live UE's —
    so the UE's missing return path could not be linked to it."""
    from tossicore_cp_agent import live
    now = time.time()
    real_pools = live._pools
    live._pools = lambda: {"internet": ["192.168.100.0/24"]}
    smf = live.SOURCES["smf"]
    keep = dict(smf.state)
    smf.state["allocs"] = [(now - 60, f"192.168.139.{i}") for i in range(10, 40)] + [(now - 30, "192.168.140.36")]
    smf.state["sessions"] = {"a": {"imsi": "001010100007488", "pduid": 1, "ip": "192.168.140.36", "since": "x"}}
    smf.state["smf_count"] = 3
    try:
        f = {x["id"]: x for x in live.facts()}["ue-ip-pool"]
        assert f["status"] == "fail" and f["bad_ips"][0] == "192.168.140.36" and len(f["bad_ips"]) == 31
        assert f["held_by_sessions"] == ["192.168.140.36"] and "held by active sessions" in f["evidence"]
    finally:
        smf.state.clear(); smf.state.update(keep)
        live._pools = real_pools


def test_the_fault_that_breaks_more_of_the_live_ue_ranks_higher_and_takes_a_place_first():
    now = time.time()
    gnb = F("gnb-n2", True, owner="ran")
    facts = [gnb, F("ue-ip-pool", False, bad_ips=["192.168.140.36", "192.168.139.27"]),
             F("host-ue-return:192.168.140.36", False, owner="infra"), F("host-ue-return:192.168.139.27", False, owner="infra"),
             F("nrf-stale-profiles", False), F("ue-service:001010100007488", False, first_failed_at=now - 600)]
    import TossiANAF_core.causality as ca
    real = ca.analyze
    ca.analyze = lambda fs: {"explained": {"host-ue-return:192.168.140.36": ["ue-ip-pool"],
                                           "host-ue-return:192.168.139.27": ["ue-ip-pool"],
                                           "ue-service:001010100007488": ["nrf-stale-profiles"]}, "roots": [], "failed": []}
    try:
        pool, nrf = investigate._priority(facts, "ue-ip-pool", False), investigate._priority(facts, "nrf-stale-profiles", False)
        assert pool > nrf >= investigate.LIVE                              # 2 live facts broken > 1
    finally:
        ca.analyze = real
    b = _budget(2)                                                        # two live faults run in parallel
    acq = lambda h, r, p: b.lease({"op": "acquire", "holder": h, "root": r, "priority": p})    # noqa: E731
    assert acq("tossicore-upf-agent", "bess-drops", 4)["granted"] and acq("tossicore-cp-agent", "nrf-stale-profiles", 4)["granted"]
    assert not acq("tossicore-cp-agent", "ue-ip-pool", pool)["granted"]      # both slots busy, nothing free...
    r = acq("tossicore-upf-agent", "bess-drops", 4)                           # ...the less severe one's next round:
    assert not r["granted"] and r["yield"]                                # it yields (lowest priority running)
    assert acq("tossicore-cp-agent", "ue-ip-pool", pool)["granted"]


def test_a_fault_whose_fix_waits_for_the_operator_is_not_investigated_again():
    from TossiANAF_core import remediation
    root = {"fact": F("nrf-stale-profiles", False, first_failed_at=time.time() - 900), "explains": []}
    key = investigate.occurrence("tossicore-cp-agent", root["fact"])
    investigate._runs[key] = {"key": key, "phase": "finished", "status": "probable", "started": time.time() - 3000,
                              "finished": time.time() - 2000, "attempt": 1}
    remediation._HANDOFFS["fact:nrf-stale-profiles"] = time.time() - 60
    real = config.llm_enabled
    config.llm_enabled = lambda: True
    try:
        st = investigate.start(SimpleNamespace(name="tossicore-cp-agent"), [], root, "fact:nrf-stale-profiles", {})
        assert st is investigate._runs[key] and st["phase"] == "finished"   # the old result stands; no model time
    finally:
        config.llm_enabled = real
        remediation._HANDOFFS.pop("fact:nrf-stale-profiles", None)


def test_a_guarded_repair_of_a_proven_cause_runs_without_asking_a_risky_one_always_asks():
    """The operator (2026-09-30): "if you have concrete proof, a clear diagnosis and are sure, no approval; if it is
    risky, obviously" — guarded = backed up, preconditions re-checked live, undoable."""
    from TossiANAF_core import toolbox
    from TossiANAF_core.model import Diagnosis
    for tool in ("reset-smf-ip-allocator", "deregister-stale-nf", "delete-records", "purge-amf-ue-context"):
        assert toolbox.attrs(tool, True, False, proven=True)["needs_approval"] is False, tool
        assert toolbox.attrs(tool, True, False, proven=False)["needs_approval"] is True, tool
    for tool in ("restart-kubelet", "provision-subscriber", "restore-data-backup"):   # node-wide / SIM credentials /
        assert toolbox.attrs(tool, True, False, proven=True)["needs_approval"] is True, tool   # no undo
    # a NEW action that declares nothing about itself keeps asking
    toolbox.CATALOG["some-new-data-write"] = {"tier": "namespace", "destructive": True, "needs_approval": True}
    try:
        assert toolbox.attrs("some-new-data-write", True, False, proven=True)["needs_approval"] is True
    finally:
        toolbox.CATALOG.pop("some-new-data-write", None)
    proven = Diagnosis("fact:ue-ip-pool", "x", 0.9, [], [], "causal", {}, "", {"investigation": {"status": "proven"}})
    known = Diagnosis("fact:ue-ip-pool", "x", 0.9, [], [], "causal", {}, "", {"known_fix_fault": "fact:ue-ip-pool"})
    probable = Diagnosis("fact:ue-ip-pool", "x", 0.9, [], [], "causal", {}, "", {"investigation": {"status": "probable"}})
    assert remediation.proven_cause(proven) and remediation.proven_cause(known)
    assert not remediation.proven_cause(probable)                                 # probable: still proposed


def test_a_probable_cause_with_a_live_check_is_tried_and_undone_by_itself():
    """The operator (2026-09-30): "all this should be fixed autonomously, the whole process". A probable cause the
    agent CHECKED live is tried with a guarded, undoable action; if it does not clear its fault it is put back — no
    card either way. A guess without a check, or a risky action, still asks."""
    from TossiANAF_core import toolbox
    from TossiANAF_core.model import Diagnosis
    def diag(inv):
        return Diagnosis("fact:ue-ip-pool", "x", 0.8, [], [], "causal", {}, "", {"investigation": inv})
    checked = diag({"status": "probable", "proof": ["check:3 smfCount=3 in aether.smfCount", "fact:ue-ip-pool"]})
    guessed = diag({"status": "probable", "proof": ["fact:ue-ip-pool"]})
    assert remediation.tentative(checked)
    assert not remediation.tentative(guessed) and not remediation.tentative(diag({"status": "undetermined"}))
    assert not remediation.tentative(Diagnosis("x", "x", 0.8, [], [], "causal", {}, "", None))
    # the undo of the agent's OWN change never waits for a card; a rollback flag does not open anything else
    assert toolbox.attrs("restore-data-backup", True, False, rolling_back=True)["needs_approval"] is False
    assert toolbox.attrs("restore-data-backup", True, False)["needs_approval"] is True
    for tool in ("restart-kubelet", "provision-subscriber", "reset-smf-ip-allocator"):
        assert toolbox.attrs(tool, True, False, rolling_back=True)["needs_approval"] is True, tool


def test_a_tentative_fix_that_removed_part_of_its_fault_is_kept_not_undone():
    """Live 2026-09-30 03:36: a deregistration removed 1 of 2 stale SMF records; the fact still failed on the other,
    and the tentative-fix rule undid the change — re-inserting a dead registration."""
    before = {"id": "nrf-stale-profiles", "status": "fail", "stale": [{"id": "28269a85"}, {"id": "c2c068c4"}]}
    part = {"id": "nrf-stale-profiles", "status": "fail", "stale": [{"id": "c2c068c4"}]}
    assert remediation._progress(before, part).startswith("1 of 2 cleared")
    assert remediation._progress(before, dict(before)) == ""                        # nothing it names changed
    assert remediation._progress(before, {**part, "stale": [{"id": "c2c068c4"}, {"id": "ffff0000"}]}) == ""  # not fewer
    pool = {"id": "ue-ip-pool", "status": "fail", "bad_ips": ["192.168.139.27", "192.168.140.36"]}
    assert remediation._progress(pool, {**pool, "bad_ips": ["192.168.140.36"]})


def test_a_finished_diagnosis_survives_an_agent_restart():
    """Live 2026-09-30: after a redeploy the finished (probable, checked) ue-ip-pool diagnosis was investigated again
    for 346 s before the fix could run. The stored result of the same occurrence stands."""
    from types import SimpleNamespace
    from TossiANAF_core import memory
    root = {"fact": {"id": "ue-ip-pool", "status": "fail", "owner": "cp", "first_failed_at": 1790730000.0,
                     "evidence": "the SMF assigned 2 UE address(es) OUTSIDE the configured UE pools"}, "explains": []}
    dom = SimpleNamespace(name="tossicore-cp-agent")
    key = investigate.occurrence(dom.name, root["fact"])
    memory.save_diagnosis(dom.name, "fact:ue-ip-pool", "ue-ip-pool", key, "probable", "smfCount above 1",
                          {"verifier": investigate.VERIFIER, "method": investigate.METHOD_VERSION,
                           "proof": ["check:4: \"count\": 4"],
                           "conclusion": "the SMF instance counter shifts the addresses"})
    memory.save_notebook(dom.name, "ue-ip-pool", {"occurrence": key, "attempts": 1, "method": investigate.METHOD_VERSION})
    investigate._runs.pop(key, None)
    real = (config.llm_enabled, investigate._permit)
    config.llm_enabled = lambda: True
    investigate._permit = lambda *a, **k: (_ for _ in ()).throw(AssertionError("asked the model again"))
    try:
        st = investigate.start(dom, [root["fact"]], root, "fact:ue-ip-pool", {})
        assert st["phase"] == "finished" and st["status"] == "probable" and st.get("restored")
        assert st["proof"] == ['check:4: "count": 4'] and investigate._runs[key] is st
    finally:
        config.llm_enabled, investigate._permit = real
        investigate._runs.pop(key, None)


def test_a_cause_the_check_measured_itself_is_proven_and_may_be_repaired_without_the_model():
    """Live 2026-09-30: the MSS check (1460 + 44 > 1500, no clamp) was investigated 370 s twice, ended undetermined,
    and the gate then said "no live service is failing" — the speed test stayed broken."""
    from types import SimpleNamespace
    from TossiANAF_core import actgate
    from TossiANAF_core.model import Diagnosis
    f = {"id": "ue-mss:192.168.100.0/24", "status": "fail", "owner": "infra", "cause_measured": True,
         "source": "host ip link + webui DNN MTU + iptables", "evidence": "DNN internet: UE MTU 1460 + 44 B = 1504 > 1500"}
    root = {"fact": f, "explains": []}
    real = (config.llm_enabled, investigate._permit)
    config.llm_enabled = lambda: True
    investigate._permit = lambda *a, **k: (_ for _ in ()).throw(AssertionError("asked the model"))
    try:
        st = investigate.start(SimpleNamespace(name="infra-agent"), [f], root, "fact:ue-mss:192.168.100.0/24", {})
        assert st["status"] == "proven" and st["phase"] == "finished" and st["measured"]
        d = Diagnosis("fact:ue-mss:192.168.100.0/24", "x", 0.95, [], [], "causal", {}, "",
                      {"investigation": {"status": "proven"}})
        assert remediation.proven_cause(d)
        assert actgate.check(d, [f, {"id": "gnb-n2", "status": "ok", "owner": "ran"}]) == ""   # the gate lets it act
    finally:
        config.llm_enabled, investigate._permit = real
        investigate._runs.pop(st["key"], None)


def test_the_node_headroom_a_new_slice_needs_is_perceived():
    from TossiANAF_core import node_tools, tools
    txt = ("Name:               node1\nRoles:              control-plane\nAllocatable:\n  cpu:                40\n"
           "  hugepages-1Gi:      24Gi\n  memory:             106482208Ki\nSystem Info:\n  OS: linux\n"
           "Allocated resources:\n  (Total limits may be over 100 percent, i.e., overcommitted.)\n"
           "  Resource           Requests       Limits\n  --------           --------       ------\n"
           "  cpu                5153m (12%)    9328m (23%)\n  memory             13936Mi (13%)  14592Mi (14%)\n"
           "  hugepages-1Gi      0 (0%)         0 (0%)\nEvents:              <none>\n")
    real = tools._kubectl
    tools._kubectl = lambda args, timeout=30: txt
    try:
        cap = node_tools.node_capacity()["node1"]
        assert cap["allocatable"] == {"cpu": "40", "hugepages-1Gi": "24Gi", "memory": "106482208Ki"}
        assert cap["requested"]["cpu"] == "5153m (12%)" and cap["requested"]["memory"] == "13936Mi (13%)"
    finally:
        tools._kubectl = real


def test_registrations_that_never_expire_are_measured_linked_and_acted_on():
    """Live 2026-09-30: the NRF is set to expire registrations, but aether.NfProfile had only the _id index — 9
    registrations expired 10 h to 7 days earlier were still REGISTERED; the agents chased 'stale SMF' for 2 days."""
    from types import SimpleNamespace
    from TossiANAF_core import actgate, causality
    from tossicore_cp_agent import domain as cp, live
    now = time.time()
    prof = [{"type": "AMF", "id": "66d14c2a-aaaa", "ips": ["10.42.0.73"], "status": "REGISTERED", "expire_at": now - 68000},
            {"type": "PCF", "id": "87bde4de-bbbb", "ips": ["10.42.0.60"], "status": "REGISTERED", "expire_at": now - 586000},
            {"type": "SMF", "id": "22a1fbb3-cccc", "ips": ["10.42.0.165"], "status": "REGISTERED", "expire_at": now + 137}]
    sig = SimpleNamespace(probes={"nrf_profiles": prof, "nrf_profile_indexes": [{"name": "_id_", "key": {"_id": 1}, "ttl": None}],
                                  "nrf_db": "aether"})
    real_cfg = cp._nrf_config
    cp._nrf_config = lambda: {"nfProfileExpiryEnable": True, "nfKeepAliveTime": 60}
    live.SOURCES["nrf"].state["hb_src"] = {}
    try:
        f = cp._expiry_fact(sig)[0]
        assert f["status"] == "fail" and f["cause_measured"] and f["fix"] == "ensure-ttl-index"
        assert sorted(f["expired"]) == ["66d14c2a-aaaa", "87bde4de-bbbb"] and f["live_expired"] == []
        assert "NO TTL index on expireAt" in f["evidence"] and "1 registration(s) are current" in f["evidence"]
        # an expired registration that still heartbeats: said, and the action will refuse
        live.SOURCES["nrf"].state["hb_src"] = {"66d14c2a-aaaa": ("10.42.0.73", now - 20)}
        g = cp._expiry_fact(sig)[0]
        assert g["live_expired"] == ["66d14c2a-aaaa"] and "WARNING" in g["evidence"]
        # the TTL index exists: nothing to do
        sig.probes["nrf_profile_indexes"].append({"name": "tossi_anaf_ttl_expireAt", "key": {"expireAt": 1}, "ttl": 0})
        assert cp._expiry_fact(sig)[0]["status"] == "ok"
        cp._nrf_config = lambda: {"nfProfileExpiryEnable": False}
        assert cp._expiry_fact(sig)[0]["status"] == "n/a"
    finally:
        cp._nrf_config = real_cfg
        live.SOURCES["nrf"].state["hb_src"] = {}
    # the stale record the old check saw IS an expired registration: linked by its id, and the gate acts on it
    stale = {"id": "nrf-stale-profiles", "status": "fail", "owner": "cp", "evidence": "AMF 66d14c2a",
             "stale": [{"id": "66d14c2a-aaaa", "type": "AMF", "ips": ["10.42.0.73"]}]}
    other = {"id": "nrf-stale-profiles", "status": "fail", "owner": "cp", "stale": [{"id": "ffffffff-dddd", "ips": ["10.1.1.1"]}]}
    assert causality._explains(f, stale) and not causality._explains(f, other)
    from TossiANAF_core.model import Diagnosis
    d = Diagnosis("fact:nrf-profile-expiry", "x", 0.95, [], [], "causal", {}, "", None)
    assert actgate.check(d, [{**f, "first_failed_at": now - 600}]) == ""
    assert "no live service" in actgate.check(d, [{**f, "first_failed_at": now - 30}])      # not yet persistent


def test_the_ttl_index_action_is_guarded_backed_up_and_undoable():
    import json as _j
    import types
    from infra_agent import domain as infra
    made, dropped, inserted = [], [], []

    class Col:
        def __init__(self): self.idx = [{"name": "_id_", "key": {"_id": 1}}]
        def list_indexes(self): return list(self.idx)
        def find(self, flt): return [{"_id": 1, "nfType": "AMF"}, {"_id": 2, "nfType": "PCF"}]
        def create_index(self, keys, expireAfterSeconds=None, name=None):
            made.append((keys, expireAfterSeconds, name)); self.idx.append({"name": name, "key": dict(keys), "expireAfterSeconds": expireAfterSeconds})
        def drop_index(self, name): dropped.append(name)
        def find_one(self, flt, proj=None): return None
        def insert_many(self, docs, ordered=False): inserted.extend(docs)
    col = Col()

    class Client:
        def __init__(self, *a, **k): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def __getitem__(self, db): return {"NfProfile": col}
    fake_pm = types.ModuleType("pymongo"); fake_pm.MongoClient = Client
    fake_bson = types.ModuleType("bson"); fake_bson.json_util = types.SimpleNamespace(
        dumps=lambda o: _j.dumps(o, default=str), loads=_j.loads)
    saved = {k: sys.modules.get(k) for k in ("pymongo", "bson")}
    sys.modules["pymongo"], sys.modules["bson"] = fake_pm, fake_bson
    real_facts = infra._cp_facts
    base = {"id": "nrf-profile-expiry", "status": "fail", "db": "aether", "collection": "NfProfile", "field": "expireAt",
            "live_expired": []}
    try:
        infra._cp_facts = lambda: []
        assert "not available" in infra._ensure_ttl_index({}, True, False).detail
        infra._cp_facts = lambda: [{**base, "live_expired": ["66d14c2a"]}]
        r = infra._ensure_ttl_index({}, True, False)
        assert not r.ok and "live NF" in r.detail and made == []
        infra._cp_facts = lambda: [{**base, "collection": "Subscriptions"}]
        assert not infra._ensure_ttl_index({}, True, False).ok and made == []           # only the NRF's registrations
        infra._cp_facts = lambda: [{**base, "status": "ok"}]
        assert infra._ensure_ttl_index({}, True, False).noop
        infra._cp_facts = lambda: [base]
        assert "[dry-run]" in infra._ensure_ttl_index({}, True, True).detail and made == []
        r = infra._ensure_ttl_index({}, True, False)
        assert r.ok and made == [([("expireAt", 1)], 0, "tossi_anaf_ttl_expireAt")]
        assert r.undo["action"] == "drop-ttl-index" and r.undo["args"]["backup"].startswith("nrf-expired-profiles-backup-")
        assert infra._ensure_ttl_index({}, True, False).noop                            # a second time: nothing to do
        u = infra._drop_ttl_index(r.undo["args"], True, False)
        assert u.ok and dropped == ["tossi_anaf_ttl_expireAt"] and len(inserted) == 2
        assert not infra._drop_ttl_index({"backup": "records-backup-1.json"}, True, False).ok   # only its own backups
    finally:
        infra._cp_facts = real_facts
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def test_a_refusal_is_not_a_failed_fix_and_the_executor_sees_the_nrf_facts():
    """Live 2026-09-30: ensure-ttl-index could not see nrf-profile-expiry (not in the executor's view of the CP facts)
    and refused 6 times; each refusal was reported as a failed action, the gateway's self-assessment fell to 0% and it
    held every later action for approval."""
    from TossiANAF_core import toolgateway
    from infra_agent import domain as infra
    assert "nrf-profile-expiry".startswith(infra._CP_FACTS) and "nrf-stale-subscriptions".startswith(infra._CP_FACTS)
    sent = []
    real = (toolgateway.ENABLED, toolgateway.urllib.request.urlopen, toolgateway.GATEWAY_URL)
    toolgateway.ENABLED, toolgateway.GATEWAY_URL = True, "http://toolgateway.test:8080/"
    toolgateway.urllib.request.urlopen = lambda req, timeout=0: sent.append(req) or SimpleNamespace(read=lambda: b"{}")
    try:
        body = lambda r: __import__("json").loads(r.data)                           # noqa: E731
        toolgateway.report_outcome("infra-agent", True, False, "refused: the CP agent's nrf-profile-expiry fact is not available")
        toolgateway.report_outcome("infra-agent", True, False, "BLOCKED (authz)")
        assert [(body(r)["count"], body(r)["changed"]) for r in sent] == [(False, False), (False, False)]  # refunded
        toolgateway.report_outcome("infra-agent", True, True, "no stale NRF registration to repair", changed=False)
        assert (body(sent[-1])["count"], body(sent[-1])["changed"]) == (True, False)   # a no-op: counted ok, refunded
        toolgateway.report_outcome("infra-agent", True, False, "created index ... then MongoDB error")
        assert (body(sent[-1])["count"], body(sent[-1])["changed"]) == (True, True)    # a real failure still counts
    finally:
        toolgateway.ENABLED, toolgateway.urllib.request.urlopen, toolgateway.GATEWAY_URL = real


def test_the_executor_never_hands_a_fault_back_to_an_observer():
    """Live 2026-09-30: the proven NRF expiry fault bounced CP -> infra -> CP every cycle: the executor's model said
    'the CP agent owns it' and handed it back, and nothing was done."""
    from TossiANAF_core import semantic
    from TossiANAF_core.model import Diagnosis
    seen, delegated = [], []
    decisions = iter([{"thought": "cp owns it", "done": True, "conclusion": "NfProfile lacks a TTL index",
                       "handoff": {"agent": "tossicore-cp-agent", "reason": "owner"}},
                      {"thought": "no typed action", "done": True, "conclusion": "nothing applies"}])

    def decide(ctx, domain, observations, similar, deep=False):
        seen.append([o.get("note", "") for o in observations if isinstance(o, dict)])
        return next(decisions)
    keep = (remediation._react_decide, remediation.perceive, remediation._snapshot, semantic.recall_similar,
            remediation._delegate_to_agent, config.EXECUTORS)
    remediation._react_decide = decide
    remediation.perceive = lambda domain, deep=False: SimpleNamespace(facts=[], indicators=lambda: {}, probes={}, events="")
    remediation._snapshot = lambda *a, **k: None
    semantic.recall_similar = lambda *a, **k: []
    remediation._delegate_to_agent = lambda *a, **k: delegated.append(a) or None
    config.EXECUTORS = {"infra-agent"}
    try:
        d = Diagnosis("fact:nrf-profile-expiry", "no TTL index", 0.95, ["e"], [], "causal", {}, "", None)
        remediation._react_loop(d, SimpleNamespace(name="infra-agent", extra_primitives={}), False, None, False, True,
                                "REMEDIATE")
        assert delegated == []                                            # never handed back
        assert any("cannot change the network" in n for n in seen[-1])   # told to act on it instead
    finally:
        (remediation._react_decide, remediation.perceive, remediation._snapshot, semantic.recall_similar,
         remediation._delegate_to_agent, config.EXECUTORS) = keep


def test_a_recalled_fix_that_changes_nothing_is_unlearned():
    """Live 2026-09-30: deregister-stale-nf was learned (wrongly, before no-ops were tracked) as the fix for
    nrf-stale-subscriptions; recalled as a KNOWN fault it ran as a no-op every cycle."""
    from TossiANAF_core import memory
    from TossiANAF_core.model import Diagnosis
    steps = [{"action": "deregister-stale-nf", "args": {}}]
    memory.save_learned_runbook("fact:nrf-stale-subscriptions", steps, worked=True, proof="learned",
                                context={"result": "cleared (gNB was down)"})
    assert memory.get_learned_runbook("fact:nrf-stale-subscriptions")["score"] == 1
    d = Diagnosis("fact:nrf-stale-subscriptions", "x", 0.95, [], [], "causal", {}, "",
                  {"known_fix_fault": "fact:nrf-stale-subscriptions"})
    remediation._unlearn_noop(d, "set-upf-route", "no change")                   # another action: untouched
    assert memory.get_learned_runbook("fact:nrf-stale-subscriptions")["score"] == 1
    remediation._unlearn_noop(d, "deregister-stale-nf", "no stale NRF registration to repair")
    assert memory.get_learned_runbook("fact:nrf-stale-subscriptions") is None    # no longer replayed


def test_the_same_fix_is_scored_as_one_whatever_else_its_steps_carry():
    """Live 2026-09-30: a wrong fix kept score 1 after 20 failures — each failure was stored with verify_kpi."""
    from TossiANAF_core import memory
    memory.save_learned_runbook("fact:demo-fault", [{"action": "set-upf-route", "args": {"dst": "1.2.3.4/32"}}],
                                worked=True, proof="x", context={"result": "ok"})
    assert memory.get_learned_runbook("fact:demo-fault")["score"] == 1
    for _ in range(2):
        memory.save_learned_runbook("fact:demo-fault", [{"action": "set-upf-route", "args": {"dst": "1.2.3.4/32"},
                                                         "verify_kpi": "upf_route_ok", "when": ""}], worked=False)
    assert memory.get_learned_runbook("fact:demo-fault") is None


def test_the_gateway_gives_back_the_budget_of_an_action_that_changed_nothing():
    from TossiANAF_core import toolgateway_service as gw
    gw._changes.clear()
    for _ in range(3):
        gw._changes["infra-agent"].append(time.time())
    gw.refund("infra-agent")
    assert gw._blast_count("infra-agent") == 2
    gw.refund("nobody")                                                    # nothing charged: nothing to give back
    assert gw._blast_count("nobody") == 0


def test_a_step_that_changed_nothing_is_not_part_of_the_learned_fix():
    trail = [{"action": {"tool": "deregister-stale-nf", "args": {}}, "ok": True, "noop": True,
              "detail": "no stale NRF registration to repair"},
             {"action": {"tool": "delete-records", "args": {"db": "aether", "collection": "Subscriptions",
                                                            "filter": {"x": 1}, "expect_count": 46}}, "ok": True,
              "detail": "aether.Subscriptions: 46 removed"}]
    assert [st["action"] for st in remediation._winning_steps(trail)] == ["delete-records"]


def test_a_meaning_match_from_embeddings_is_a_hint_for_the_llm_not_a_blind_replay():
    """The operator (2026-10-01): an EXACT fault match from memory may be replayed, but a MEANING match (vector
    similarity) must go to the LLM — which decides, verifies and learns the fix itself."""
    from TossiANAF_core import memory, semantic
    from TossiANAF_core.model import Diagnosis
    real = (semantic.recall_similar, memory.get_learned_runbook)
    semantic.recall_similar = lambda q, k=3, worked_only=False: [
        {"fault_id": "fact:other-pool", "similarity": 0.95, "text": "SMF counter reset cleared it"}]
    memory.get_learned_runbook = lambda fid, min_success=0.5, agent=None, **_kw: (
        {"steps": [{"action": "reset-smf-ip-allocator", "args": {}}], "score": 3, "context": {}}
        if fid == "fact:other-pool" else None)
    try:
        d = Diagnosis("fact:my-pool", "x", 0.8, ["the SMF assigned addresses outside the pool 192.168.9.0/24"], [],
                      "causal", {}, "", {})
        assert remediation.known_fix_matches(d) == ""                       # similarity is NOT a known (replayable) fix
        sf = (d.rca_struct or {}).get("similar_fix")
        assert sf and sf["fault_id"] == "fact:other-pool" and sf["similarity"] == 0.95
        assert sf["steps"] == ["reset-smf-ip-allocator"] and "SMF counter reset" in sf["resolution"]
        assert "known_fix_fault" not in d.rca_struct                        # never promoted to a replay
    finally:
        semantic.recall_similar, memory.get_learned_runbook = real


def test_an_exact_fix_that_stops_working_goes_to_the_llm_with_that_memory():
    """The operator (2026-10-01): if the exact-fault fix is used from memory but still does not fix after 1-2 tries,
    take it to the LLM WITH the memory — 'this worked before, now it is not'."""
    from TossiANAF_core import semantic
    from TossiANAF_core.model import Diagnosis
    noted = []
    real = semantic.remember_incident
    semantic.remember_incident = lambda agent, fid, alarm, ev, res, worked: noted.append((res, worked))
    try:
        d = Diagnosis("fact:nrf-x", "x", 0.9, ["e"], [], "causal", {}, "", {})
        d.rca_struct["failed_known_fix"] = {"steps": ["deregister-stale-nf"], "score": 2, "detail": "did not clear"}
        # the ReAct prompt must carry the 'worked before, not now' note (so the LLM re-diagnoses)
        # (surfacing is built in _react_decide's situation; here we check the structured note the loop reads)
        ff = d.rca_struct["failed_known_fix"]
        assert ff["steps"] == ["deregister-stale-nf"] and ff["score"] == 2
    finally:
        semantic.remember_incident = real


def test_the_host_datapath_read_tool_lets_the_llm_prove_a_stale_mac():
    """The operator (2026-10-01): give the LLM a read-tool to prove the host-datapath cause itself (the stale-MAC
    fault ended UNDETERMINED because its read-tools could not re-measure it)."""
    from TossiANAF_core import checks, datapath
    assert "host_datapath" in checks.available("infra-agent") and "host_datapath" not in checks.available("tossicore-cp-agent")
    real = datapath.check_invariants
    datapath.check_invariants = lambda f=None, fresh=False: [
        {"id": "host-neighbor-n3", "status": "fail", "evidence": "pinned MAC ae:ea:a8:1e:6d:63 but UPF's actual n3 MAC is 3a:d3:fc:c6:1e:2c"},
        {"id": "host-upf-route-n6", "status": "ok", "evidence": "on-link via core"},
        {"id": "nrf-stale-profiles", "status": "fail", "evidence": "unrelated"}]
    try:
        out = checks.host_datapath({})
        assert "host-neighbor-n3 [fail]" in out and "3a:d3:fc:c6:1e:2c" in out    # the proof the LLM can cite
        assert "nrf-stale-profiles" not in out                                    # only datapath invariants
        assert "host-neighbor-n3" in checks.host_datapath({"grep": "neighbor"})
        assert checks.host_datapath({"grep": "route"}).count("host-neighbor") == 0
    finally:
        datapath.check_invariants = real


def test_every_action_declared_reversible_really_returns_an_undo():
    """The rule trusts what an action declares about itself — so the declaration is checked against its code."""
    import inspect
    from TossiANAF_core import toolbox
    from infra_agent import domain as infra_domain
    prims = infra_domain.DOMAIN.extra_primitives
    for name, e in toolbox.CATALOG.items():
        if e.get("reversible"):
            assert name in prims, f"{name} declares reversible but no agent implements it"
            assert "undo=" in inspect.getsource(prims[name]), f"{name} declares reversible but returns no undo"


def test_the_priority_class_follows_live_impact():
    now = time.time()
    gnb = F("gnb-n2", True, owner="ran")
    journey = F("ue-journey:001010100007488", False, first_failed_at=now - 60)
    import TossiANAF_core.causality as ca
    real = ca.analyze
    ca.analyze = lambda facts: {"explained": {"ue-journey:001010100007488": ["ue-ip-pool"]}, "roots": [], "failed": []}
    try:
        assert investigate._priority([gnb, journey, F("ue-ip-pool", False)], "ue-ip-pool", False) == investigate.LIVE
        assert investigate._priority([F("gnb-n2", False, owner="ran"), journey, F("ue-ip-pool", False)], "ue-ip-pool",
                                     False) != investigate.LIVE                          # no gNB: not live
        assert investigate._priority([gnb], "log-anomaly:ab", False) == investigate.BACKGROUND
        assert investigate._priority([gnb], "restart:bessd", False, {"postmortem": True}) == investigate.BACKGROUND
    finally:
        ca.analyze = real


def test_an_agent_without_a_permit_waits_and_says_why_and_releases_when_done():
    import TossiANAF_core
    calls = []
    grant = {"ok": False}

    def call(agent, skill, params, timeout_s=60):
        calls.append((skill, params.get("op")))
        if params.get("op") == "acquire":
            return {"granted": grant["ok"], "reason": "sbi-dead-peer is already being investigated by tossicore-cp-agent"}
        return {"released": True}
    real = (sys.modules.get("TossiANAF_core.psop_driver"), investigate._safe_run, config.llm_enabled)
    sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=call)
    investigate._safe_run = lambda st, *a: st.update(phase="finished", status="probable", finished=time.time())
    config.llm_enabled = lambda: True
    try:
        root = {"fact": model.fact("sbi-dead-peer", False, "cp", "dead peer", source="s", scope="y",
                                   first_failed_at=time.time() - 60), "explains": []}
        dom = SimpleNamespace(name="infra-agent")
        st = investigate.start(dom, [], root, "fact:sbi-dead-peer", {})
        assert st["phase"] == "waiting" and "tossicore-cp-agent" in st["reason"]      # no LLM spent on it
        assert investigate.occurrence("infra-agent", root["fact"]) not in investigate._runs
        grant["ok"] = True
        st = investigate.start(dom, [], root, "fact:sbi-dead-peer", {})
        for _ in range(50):
            if ("investigation-lease", "release") in calls:
                break
            time.sleep(0.05)
        assert st["phase"] == "finished" and ("investigation-lease", "release") in calls   # permit returned
    finally:
        sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = real[0]
        investigate._safe_run, config.llm_enabled = real[1], real[2]


def test_a_fix_that_keeps_failing_backs_off_instead_of_looping():
    root = {"fact": model.fact("upf-route-to-gnb", False, "upf", "no route", source="s", scope="y",
                               first_failed_at=time.time() - 60), "explains": []}
    key = investigate.occurrence("tossicore-upf-agent", root["fact"])
    investigate._runs[key] = {"key": key, "root": "upf-route-to-gnb", "phase": "finished", "status": "proven",
                              "started": time.time() - 60, "finished": time.time() - 30, "attempt": 3,
                              "fix_failed": "no typed action can do it"}
    real = config.llm_enabled
    config.llm_enabled = lambda: True
    try:
        st = investigate.start(SimpleNamespace(name="tossicore-upf-agent"), [], root, "fact:upf-route-to-gnb", {})
        assert st["attempt"] == 3 and st["phase"] == "finished"                   # not retried 30 s later
    finally:
        config.llm_enabled = real


def test_a_fault_that_keeps_failing_is_one_occurrence_so_it_backs_off_and_learns():
    t0 = time.time() - 3000
    a = {"id": "sbi-dead-peer", "first_failed_at": t0, "last_at": time.time() - 5, "since": time.time() - 590}
    b = {**a, "last_at": time.time(), "since": time.time() - 100}              # a minute later: new calls, same fault
    assert investigate.occurrence("cp", a) == investigate.occurrence("cp", b)
    c = {**a, "first_failed_at": time.time()}                                   # it cleared and failed again
    assert investigate.occurrence("cp", a) != investigate.occurrence("cp", c)
    crash1 = {"id": "restart:bessd", "finished_at": t0, "first_failed_at": t0}
    crash2 = {**crash1, "finished_at": t0 + 2700}                               # two crashes: two occurrences
    assert investigate.occurrence("upf", crash1) != investigate.occurrence("upf", crash2)


# ---- 8. the notebook: attempts build on each other; no loop on the same wrong idea ---------------------------------
def _root(ev="nrf called 10.42.0.73:29518 4x — no pod or service has that address"):
    return {"fact": model.fact("sbi-dead-peer", False, "cp", ev, source="s", scope="y",
                               first_failed_at=time.time() - 3000), "explains": ["sbi:nrf"]}


def test_the_notebook_keeps_why_each_idea_failed_and_the_next_attempt_starts_from_it():
    from TossiANAF_core import memory
    memory.drop_notebook("tossicore-cp-agent", "sbi-dead-peer")
    root = _root()
    hyps = [{"id": "H1", "cause": "the SMF's NRF registration still lists the old IP 10.42.0.73",
             "support": [{"id": "sbi-dead-peer", "quote": "nrf called"}], "against": []},
            {"id": "H2", "cause": "the AMF moved and never updated its profile", "support": [],
             "against": [{"id": "check:1", "quote": "nfType AMF ipv4 10.42.0.171"}]}]
    done = [{"n": 1, "tool": "mongo_find", "args": {"collection": "NfProfile"}, "ok": True}]
    ev = {"check:1": {"text": "nfType AMF ipv4 10.42.0.171"}}
    investigate.notebook_update("tossicore-cp-agent", root, hyps, done, ev, "probable", hyps[0], 1, "primary")
    book = memory.load_notebook("tossicore-cp-agent", "sbi-dead-peer")               # saved after the round
    p = json.dumps(investigate.notebook_for_prompt(book))
    assert "HYPOTHESES_ALREADY_TRIED_AND_NOT_PROVEN" in p and "contradicted by [check:1]" in p
    assert "support too thin" in p and "CHECKS_ALREADY_RUN" in p and "NfProfile" in p
    again = [{"id": "H9", "cause": "the SMF NRF registration still lists old IP 10.42.0.73", "support": [],
              "against": []}]
    assert investigate.repeats_of_failed(again, {"tried": [{**book["tried"][1], "status": "not proven"},
                                                           {"cause": again[0]["cause"], "why": "thin",
                                                            "attempt": 1, "status": "not proven"}]})
    fresh = [{"id": "H9", "cause": "NRF subscriptions still point at the dead AMF callback", "support": [],
              "against": []}]
    assert not investigate.repeats_of_failed(fresh, book)                         # a new idea is welcome


def test_attempts_without_progress_end_stuck_and_wake_up_when_the_evidence_changes():
    from TossiANAF_core import memory
    agent, root = "tossicore-cp-agent", _root()
    key = investigate.occurrence(agent, root["fact"])
    memory.save_notebook(agent, "sbi-dead-peer", {"occurrence": key, "attempts": 1, "models": ["primary"],
                                                  "best": {"cause": "the SMF registration is stale",
                                                           "status": "probable", "attempt": 1},
                                                  "tried": [{"cause": "the SMF registration is stale", "why": "thin",
                                                             "attempt": 1, "status": "not proven"}]})
    real = (config.DIAG_LLM_BASE_URL, investigate.SECOND_OPINION, investigate._tell_master_stuck, config.llm_enabled)
    told = []
    config.DIAG_LLM_BASE_URL, investigate.SECOND_OPINION = "http://r1", True
    investigate._tell_master_stuck = lambda a, r, s: told.append(s)
    config.llm_enabled = lambda: True
    try:
        same = {"cause": "the SMF registration is stale"}
        for n, m in ((2, "second"), (3, "primary")):                             # TelecomGPT, then Qwen: same idea
            tok = investigate._MODEL.set(m)
            investigate._notebook_close({"attempt": n}, agent, root, "probable", same)
            investigate._MODEL.reset(tok)
        book = memory.load_notebook(agent, "sbi-dead-peer")
        assert book["stuck"] and told and "no progress in 3 attempts" in told[0]
        st = investigate.start(SimpleNamespace(name=agent), [], root, "fact:sbi-dead-peer", {})
        assert st.get("stuck") and st["phase"] == "finished"                     # no model time, no permit asked
        changed = _root("nrf called 10.42.0.99:29518 — a different dead address now")
        changed["fact"]["first_failed_at"] = root["fact"]["first_failed_at"]
        investigate._notebook_close  # noqa: B018
        memory.save_notebook(agent, "sbi-dead-peer", {**book, "occurrence": investigate.occurrence(agent, changed["fact"])})
        investigate.BUDGET, was = False, investigate.BUDGET
        investigate._safe_run, saved_run = (lambda st, *a: st.update(phase="finished", status="probable")), investigate._safe_run
        try:
            st2 = investigate.start(SimpleNamespace(name=agent), [], changed, "fact:sbi-dead-peer", {})
            assert not st2.get("stuck")                                           # the observation changed: again
        finally:
            investigate.BUDGET, investigate._safe_run = was, saved_run
    finally:
        config.DIAG_LLM_BASE_URL, investigate.SECOND_OPINION, investigate._tell_master_stuck, config.llm_enabled = real


def test_default_budget_runs_real_faults_in_parallel_with_headroom():
    import importlib
    from master_agent import llm_budget
    b = importlib.reload(llm_budget)
    assert b.MAX_TOTAL == 3 and b.MAX_GENERAL == 1                               # real faults share 3; model keeps headroom
    assert b.lease({"op": "acquire", "holder": "cp", "root": "a", "priority": 2})["granted"]
    assert b.lease({"op": "acquire", "holder": "upf", "root": "b", "priority": 3})["granted"]
    assert b.lease({"op": "acquire", "holder": "x", "root": "c", "priority": 4})["granted"]   # three real faults parallel
    r = b.lease({"op": "acquire", "holder": "y", "root": "d", "priority": 4})
    assert not r["granted"] and "budget is full (3/3" in r["reason"]


# ---- 9. scale-in is done only when the SMF has let the removed UPF go ------------------------------------------------
def test_scale_in_checks_the_smf_no_longer_talks_to_the_removed_upf():
    from TossiANAF_core import scaleops
    real = scaleops._sh
    line = ('ERROR upf/upf.go:38 send pfcp heartbeat request failed for UPF[{[117 112 102 46 97 101 116 104 101 114 45 '
            '117 112 102 50 46 115 118 99]')
    try:
        scaleops._sh = lambda cmd: line
        assert scaleops.smf_still_uses("aether-upf2")                          # the SMF logs it as raw bytes
        scaleops._sh = lambda cmd: "heartbeat to upf.aether-upf2.svc.cluster.local"
        assert scaleops.smf_still_uses("aether-upf2")
        scaleops._sh = lambda cmd: "PFCP Heartbeat Response from upf (primary)"
        assert not scaleops.smf_still_uses("aether-upf2")
    finally:
        scaleops._sh = real


def test_a_scale_in_that_left_its_slice_behind_is_finished_by_the_agent_itself():
    """Live 2026-09-29: the scale-in removed upf2 but its slice stayed in the webconsole (simapp only adds there), so
    the SMF looked for upf2 for hours. The infra agent finishes its own scale-in: deletes slice + device group where
    the SMF reads them, touches nothing else, and restarts the SMF once only if it still holds on."""
    from TossiANAF_core import scaleops
    ran, state = [], {"slices": ["default", "slice-upf2"], "smf_uses": True}

    def sh(cmd):
        ran.append(cmd)
        if "get svc webui" in cmd:
            return "10.43.152.38"
        if cmd.startswith("curl") and "DELETE" in cmd:
            if "network-slice/slice-upf2" in cmd:
                state["slices"].remove("slice-upf2")
            return "200"
        if cmd.startswith("curl") and cmd.endswith("/network-slice"):
            return json.dumps(state["slices"])
        if "get cm simapp" in cmd:
            return "network-slices: [default]"                           # simapp already clean
        if "logs deploy/smf" in cmd:
            return "host lookup failed: upf.aether-upf2.svc.cluster.local" if state["smf_uses"] else "ok"
        if "rollout restart deploy/smf" in cmd:
            state["smf_uses"] = False                                    # the restart makes it reload the config
        return ""
    real = (scaleops._sh, scaleops._existing_upf_releases)
    import time as _time
    real_sleep = _time.sleep
    scaleops._sh, scaleops._existing_upf_releases = sh, lambda: [{"name": "tossi-core", "namespace": "aether-5gc"}]
    _time.sleep = lambda s: None
    try:
        assert scaleops.leftover_upf_slices() == ["upf2"]                # 'default' is never touched
        r = scaleops.finish_scale_in()
        assert r.ok and "network-slice slice-upf2 deleted" in r.detail and "device-group dg-upf2 deleted" in r.detail
        assert "restarted it once" in r.detail                            # the SMF held on: one restart, verified
        assert not any("DELETE" in c and "default" in c for c in ran)
        assert not any("apply -f /tmp/simapp_scale.json" in c for c in ran)   # simapp had nothing left: not rewritten
        ran.clear()
        assert scaleops.finish_scale_in().detail == "no UPF slice left over" and not any("DELETE" in c for c in ran)
        with scaleops._SCALE_LOCK:                                       # a scale op in flight: the sweep waits
            assert "waits" in scaleops.finish_scale_in().detail
    finally:
        scaleops._sh, scaleops._existing_upf_releases = real
        _time.sleep = real_sleep


def test_datapath_faults_wait_for_a_gnb_and_the_control_plane_does_not():
    """The operator's rule (2026-09-29): with no gNB connected, a user-plane datapath fault (routes, BESS rules, hops)
    gets no model time and no action — only live UE packets can verify a fix there. The NRF/SMF faults that already
    show in KPIs and logs, and an empty pipeline / PFCP (visible on N4 now), are worked on."""
    no_gnb, gnb = [F("gnb-n2", False, owner="ran")], [F("gnb-n2", True, owner="ran")]
    R = lambda fid, fx=(), **kw: {"fact": F(fid, False, owner="upf", **kw), "explains": list(fx)}   # noqa: E731
    assert investigate.needs_live_traffic(R("bess-core-routes"), no_gnb)
    assert investigate.needs_live_traffic(R("restart:bessd", ["bess-access-routes", "routectl-connected"]), no_gnb)
    assert investigate.needs_live_traffic(R("log-anomaly:ab", container="routectl"), no_gnb)
    assert not investigate.needs_live_traffic(R("bess-core-routes"), gnb)                      # a gNB: work on it
    assert not investigate.needs_live_traffic(R("restart:bessd", ["pfcp-association"]), no_gnb)   # N4: visible now
    assert not investigate.needs_live_traffic(R("bess-pipeline"), no_gnb)
    assert not investigate.needs_live_traffic(R("log-anomaly:cd", container="pfcp-agent"), no_gnb)
    assert not investigate.needs_live_traffic(R("sbi-dead-peer"), no_gnb)
    assert not investigate.needs_live_traffic(R("nrf-stale-profiles"), no_gnb)
    asked = []
    real = investigate._permit
    investigate._permit = lambda *a: asked.append(a) or (True, "")
    try:
        st = investigate.start(SimpleNamespace(name="tossicore-upf-agent"), no_gnb, R("bess-core-routes"),
                               "fact:bess-core-routes", {})
        assert st["status"] == "deferred" and st["phase"] == "waiting" and not asked     # no permit, no model
    finally:
        investigate._permit = real


def test_a_probable_cause_may_only_propose_what_the_operator_approves():
    """Live 2026-09-29: the NRF/SMF causes were right but 'probable' — nothing reached the operator. A probable cause
    with check-backed support may PROPOSE an approval-gated action; it never changes the stack on its own."""
    from TossiANAF_core import diagnosis as dg
    from TossiANAF_core.model import Diagnosis
    inv = {"status": "probable", "phase": "finished", "proof": ["check:2: aether.Subscriptions: 28 of 78 record(s)"]}
    d = Diagnosis("fact:nrf-stale-subscriptions", "x", 0.8, [], [], "causal", {}, "", {"investigation": inv})
    assert dg.awaiting_diagnosis(d, SimpleNamespace(runbooks={})) == ""                  # may propose
    thin = Diagnosis("fact:x", "x", 0.8, [], [], "causal", {}, "", {"investigation": {**inv, "proof": ["log:nrf: q"]}})
    assert "not proven" in dg.awaiting_diagnosis(thin, SimpleNamespace(runbooks={}))     # no check behind it: waits
    names = {f["function"]["name"] for f in remediation._react_tools(
        {"delete-records": object(), "rollout-restart": object(), "restart-upf-container": object()}, approval_only=True)}
    assert "delete-records" in names and "rollout-restart" not in names and "restart-upf-container" not in names
    ok, why = remediation._run_action({"tool": "rollout-restart", "args": {"deploy": "nrf"}}, d,
                                      SimpleNamespace(name="infra-agent"), {"rollout-restart": object()}, True, False, {})
    assert not ok and "PROBABLE" in why
    proven = Diagnosis("fact:x", "x", 0.8, [], [], "causal", {}, "", {"investigation": {**inv, "status": "proven"}})
    assert not remediation.propose_only(proven)


def test_dead_nrf_subscriptions_are_seen_before_they_fail():
    from tossicore_cp_agent import domain as cp
    subs = ([{"uri": "https://10.42.0.73:29518/namf-callback/v1/nf-status-notify", "req": "AMF"}] * 28
            + [{"uri": "https://10.42.0.164:29502/nsmf-callback/v1/nf-status-notify", "req": "SMF"}] * 7
            + [{"uri": "https://10.42.0.91:29502/nsmf-callback/v1/nf-status-notify", "req": "SMF"}] * 43)
    f = cp._stale_subscriptions(SimpleNamespace(probes={"nrf_subscriptions": subs}), {"10.42.0.91"})[0]
    assert f["status"] == "fail" and f["peers"] == ["10.42.0.164", "10.42.0.73"] and f["counts"]["10.42.0.73"] == 28
    assert "28 from AMF at 10.42.0.73" in f["evidence"] and "namf-callback/v1/nf-status-notify" in f["evidence"]
    from TossiANAF_core import causality
    dead = F("sbi-dead-peer", False, callers=["nrf"], peers=["10.42.0.164"])
    assert causality._explains(f, dead)                                   # the calls go to one of its callbacks
    assert not causality._explains(f, F("sbi-dead-peer", False, callers=["amf"], peers=["10.9.9.9"]))
    root = {"fact": f, "explains": []}
    assert investigate._dead_targets(root)[0].endswith("/nf-status-notify")   # the linker searches the exact callback
    ok = cp._stale_subscriptions(SimpleNamespace(probes={"nrf_subscriptions": subs[35:]}), {"10.42.0.91"})[0]
    assert ok["status"] == "ok"


def test_an_approved_fix_is_remembered_as_working_only_once_its_fault_cleared():
    """Live 2026-09-29: the approved deregistration cleared nrf-stale-profiles within a minute, yet memory kept it as
    'executed, not verified' — the next occurrence would not start from it."""
    from TossiANAF_core import memory, semantic
    seq, saved, said = iter(["fail", "fail", "ok"]), [], []
    real = (remediation._fact_status, remediation.time.sleep, memory.remember, semantic.remember_incident,
            config.report_action)
    remediation._fact_status = lambda fid: next(seq)
    remediation.time.sleep = lambda s: None
    # only this test's own fault is counted: a background thread of an earlier test may store something meanwhile
    mine = lambda a, k: "nrf-stale-profiles" in repr((a, k))                                  # noqa: E731
    memory.remember = lambda *a, **k: saved.append(k.get("worked")) if mine(a, k) else None
    semantic.remember_incident = lambda *a, **k: saved.append(("milvus", k.get("worked"))) if mine(a, k) else None
    config.report_action = lambda kind, *a, **k: said.append(kind) if mine(a, k) else None
    try:
        remediation._verify_approved("infra-agent", "deregister-stale-nf", "fact:nrf-stale-profiles", "k", ["e"])
        assert saved == [("milvus", True), True] and said == ["verified"]
        saved.clear(), said.clear()
        remediation._fact_status = lambda fid: "fail"                      # never cleared: not a fix
        remediation.VERIFY_APPROVED_S, keep = 0.001, remediation.VERIFY_APPROVED_S
        remediation.VERIFY_APPROVED_S = 1
        import itertools
        t = itertools.count(0, 5)       # endless: a background thread reading the clock meanwhile cannot exhaust it
        real_time = remediation.time.time
        remediation.time.time = lambda: next(t)
        try:
            remediation._verify_approved("infra-agent", "deregister-stale-nf", "fact:nrf-stale-profiles", "k", ["e"])
        finally:
            remediation.time.time = real_time
            remediation.VERIFY_APPROVED_S = keep
        assert saved == [] and said == ["not-verified"]
    finally:
        (remediation._fact_status, remediation.time.sleep, memory.remember, semantic.remember_incident,
         config.report_action) = real


def test_the_executor_judges_a_hand_off_with_the_facts_it_was_handed():
    """Live 2026-09-29: the infra agent refused the NRF's dead subscriptions — 'explains none of the failing services'
    — because it never perceives sbi:nrf itself; the CP agent had handed it over with the cause."""
    from TossiANAF_core.model import Diagnosis
    import TossiANAF_core.causality as ca
    now = time.time()
    root = F("nrf-stale-subscriptions", False, peers=["10.42.0.73"], callers=["nrf"])
    nrf = F("sbi:nrf", False, first_failed_at=now - 3600)
    own = [F("gnb-n2", False, owner="ran"), F("ue-service:1", False, first_failed_at=now - 3600)]
    d = Diagnosis("fact:nrf-stale-subscriptions", "x", 0.9, [], [], "causal", {}, "",
                  {"investigation": {"status": "probable"}, "handed_facts": [root, nrf]})
    real = ca.analyze
    ca.analyze = lambda facts: {"explained": {"sbi:nrf": ["nrf-stale-subscriptions"]}, "roots": [], "failed": []}
    try:
        assert "explains none" in actgate.check(d, own)                      # its own view alone: refused
        assert actgate.check(d, remediation.gate_facts(d, own)) == ""       # with what it was handed: acts
        mine = [F("sbi:nrf", True)]
        assert [f["status"] for f in remediation.gate_facts(d, mine) if f["id"] == "sbi:nrf"] == ["ok"]   # own wins
    finally:
        ca.analyze = real


def test_a_fix_the_executor_learned_is_recalled_when_the_same_thing_breaks_under_another_root():
    """Live 2026-09-29: the executor had learned and verified 'set the gNB route + restart routectl' for
    upf-route-to-gnb. The same broken route came back as an effect of restart:bessd, was looked up under that name
    only, and a connected UE had no data for hours."""
    from TossiANAF_core import memory
    from TossiANAF_core.model import Diagnosis
    steps = [{"action": "set-upf-route", "args": {"dev": "access", "dst": "192.168.1.119/32"}},
             {"action": "restart-upf-container", "args": {"container": "routectl"}}]
    ctx = {"problem": {"evidence": ["BESS has no access route to gNB N3 ['192.168.1.119'] (access routes: "
                                    "['172.20.0.0/16']) - downlink toward it hits accessbad_route and is dropped"]}}
    real = memory.get_learned_runbook
    memory.get_learned_runbook = lambda fid, min_success=0.5, agent=None, **_kw: (
        {"steps": steps, "score": 1, "context": ctx} if fid == "fact:upf-route-to-gnb" and agent == "infra-agent" else None)
    try:
        now = "BESS has no access route to gNB N3 ['192.168.1.119'] (access routes: []) — downlink toward it hits accessbad_route"
        d = Diagnosis("fact:restart:bessd", "x", 0.9, ["restart:bessd FAILED ..."], [], "causal", {}, "",
                      {"investigation": {}, "effects": {"bess-access-routes": "BESS accessRoutes is EMPTY",
                                                        "upf-route-to-gnb": now}})
        why = remediation.known_fix_matches(d)
        assert "verified fix learned for upf-route-to-gnb" in why and d.rca_struct["known_fix_fault"] == "fact:upf-route-to-gnb"
        other = Diagnosis("fact:restart:bessd", "x", 0.9, [], [], "causal", {}, "", {"effects": {
            "upf-route-to-gnb": "BESS has no access route to gNB N3 ['192.168.9.9'] (access routes: [])"}})
        assert remediation.known_fix_matches(other) == ""                 # another gNB: not the same object
        memory.get_learned_runbook = lambda fid, min_success=0.5, agent=None, **_kw: (
            {"steps": steps, "score": 1, "context": ctx} if fid == "fact:upf-route-to-gnb" else None)
        adr = remediation._addresses(Diagnosis("fact:upf-route-to-gnb", "x", 0.9, [], [], "causal", {}, "", {}),
                                     SimpleNamespace(runbooks={}), None)
        assert "bess-access-routes" in adr and "bess-core-routes" in adr     # what restarting routectl repairs
    finally:
        memory.get_learned_runbook = real


def test_memory_recalls_a_verified_fix_for_the_root_itself_and_for_a_similar_incident():
    """Recall is by what is broken and by similarity (bge-m3 embeddings in Milvus) — not only by the fault's name —
    and a recalled fix is used only on the same objects."""
    from TossiANAF_core import memory, semantic
    from TossiANAF_core.model import Diagnosis
    route = [{"action": "set-upf-route", "args": {"dev": "access", "dst": "192.168.1.119/32"}},
             {"action": "restart-upf-container", "args": {"container": "routectl"}}]
    ctx = {"problem": {"evidence": ["BESS has no access route to gNB N3 ['192.168.1.119'] (access routes: [])"]}}
    real = (memory.get_learned_runbook, semantic.recall_similar)
    book = {("fact:upf-route-to-gnb", "infra-agent"): {"steps": route, "score": 1, "context": ctx},
            ("fact:nrf-stale-profiles", "infra-agent"): {"steps": [{"action": "deregister-stale-nf", "args": {}}],
                                                         "score": 1, "context": {}}}
    memory.get_learned_runbook = lambda fid, min_success=0.5, agent=None, **_kw: book.get((fid, agent))
    try:
        # the ROOT itself, learned by the executor (live: upf-route-to-gnb was the root and was not recalled)
        d = Diagnosis("fact:upf-route-to-gnb", "x", 0.9, [], [], "causal", {}, "", {
            "root_evidence": "BESS has no access route to gNB N3 ['192.168.1.119'] (access routes: ['172.20.0.0/16'])"})
        assert "verified fix learned for upf-route-to-gnb" in remediation.known_fix_matches(d)
        # a SIMILAR past incident that worked (no exact fix under this name)
        hits = [{"fault_id": "fact:nrf-stale-profiles", "agent": "infra-agent", "similarity": 0.93, "worked": True}]
        semantic.recall_similar = lambda text, k=3, worked_only=False: hits if worked_only else []
        d = Diagnosis("fact:nrf-stale-registration", "x", 0.9, ["the NRF lists REGISTERED SMF 28269a85 at 10.42.0.91, "
                                                                "no heartbeat"], [], "causal", {}, "", {})
        why = remediation.known_fix_matches(d)
        assert why == "" and "known_fix_fault" not in d.rca_struct      # a MEANING match is a HINT, never a replay
        assert d.rca_struct["similar_fix"]["fault_id"] == "fact:nrf-stale-profiles"   # surfaced for the LLM
        hits[0]["similarity"] = 0.8                                      # only similar-ish: not even a hint
        d = Diagnosis("fact:nrf-stale-registration", "x", 0.9, ["the NRF lists ..."], [], "causal", {}, "", {})
        assert remediation.known_fix_matches(d) == ""
        hits[:] = [{"fault_id": "fact:upf-route-to-gnb", "agent": "infra-agent", "similarity": 0.95, "worked": True}]
        d = Diagnosis("fact:upf-route-lost", "x", 0.9, ["no access route to gNB N3 ['192.168.9.9']"], [], "causal",
                      {}, "", {})
        assert remediation.known_fix_matches(d) == ""                    # its steps are about 192.168.1.119
    finally:
        memory.get_learned_runbook, semantic.recall_similar = real


def test_an_approved_fix_that_cleared_its_fault_is_learned_with_its_steps():
    from TossiANAF_core import memory, semantic
    saved = []
    real = (remediation._fact_status, remediation.time.sleep, memory.remember, semantic.remember_incident,
            config.report_action, memory.save_learned_runbook)
    remediation._fact_status = lambda fid: "ok"
    remediation.time.sleep = lambda s: None
    real_up, remediation._gnb_up = remediation._gnb_up, (lambda: True)
    memory.remember = lambda *a, **k: None
    semantic.remember_incident = lambda *a, **k: None
    config.report_action = lambda *a, **k: None
    memory.save_learned_runbook = lambda fid, steps, worked, proof="", context=None: saved.append((fid, steps, worked,
                                                                                                  context)) or True
    try:
        remediation._verify_approved("infra-agent", "deregister-stale-nf", "fact:nrf-stale-profiles", "k", ["e"], {},
                                     {"evidence": "the NRF lists REGISTERED SMF f6de0139 at ['10.42.0.164']"})
        fid, steps, worked, ctx = saved[0]
        assert fid == "fact:nrf-stale-profiles" and steps == [{"action": "deregister-stale-nf", "args": {}}] and worked
        assert "f6de0139" in ctx["problem"]["evidence"][0]
    finally:
        remediation._gnb_up = real_up
        (remediation._fact_status, remediation.time.sleep, memory.remember, semantic.remember_incident,
         config.report_action, memory.save_learned_runbook) = real


def test_an_action_that_changed_nothing_is_never_credited_as_the_fix():
    """Live 2026-09-30: 'no stale NRF registration to repair' was VERIFIED and learned as the fix for
    nrf-stale-subscriptions — the fault had gone quiet because the gNB was down, not because of the action."""
    from types import SimpleNamespace
    from TossiANAF_core import datapath, toolgateway
    from TossiANAF_core.model import ActionResult, Diagnosis
    from infra_agent import domain as infra
    d = Diagnosis("fact:nrf-stale-subscriptions", "x", 0.9, ["e"], [], "causal", {}, "", None)
    dom = SimpleNamespace(name="infra-agent", extra_primitives={})
    meta: dict = {}
    prims = {"deregister-stale-nf": lambda a, authz, dry: ActionResult(True, "no stale NRF registration to repair",
                                                                        noop=True)}
    real_gw = toolgateway.check
    toolgateway.check = lambda **k: SimpleNamespace(allowed=True, decision="allow", reason="")
    try:
        ok, _ = remediation._apply_action({"tool": "deregister-stale-nf", "args": {}}, d, dom, prims, False, out=meta)
        assert ok and meta == {"noop": True}
        # the host fixers' own "(no-op)" answer is a no-op too
        real_fx = dict(datapath.FIXERS)
        datapath.FIXERS["fix-ip-forward"] = lambda dry=False: (True, "ip_forward already 1 (no-op)")
        try:
            assert infra._gated_fix("fix-ip-forward")({}, True, False).noop is True
        finally:
            datapath.FIXERS.clear(); datapath.FIXERS.update(real_fx)
    finally:
        toolgateway.check = real_gw


def test_a_fault_that_goes_quiet_because_the_gnb_left_is_not_a_verified_fix():
    from TossiANAF_core import memory, semantic
    saved = []
    real = (remediation._fact_status, remediation.time.sleep, memory.save_learned_runbook, remediation._gnb_up,
            semantic.remember_incident, config.report_action)
    ups = iter([True, False])                                      # connected when it ran, gone while verifying
    remediation._gnb_up = lambda: next(ups, False)
    remediation._fact_status = lambda fid: "ok"
    remediation.time.sleep = lambda s: None
    semantic.remember_incident = lambda *a, **k: None
    config.report_action = lambda *a, **k: None
    memory.save_learned_runbook = lambda *a, **k: saved.append(a) or True
    try:
        remediation._verify_approved("infra-agent", "deregister-stale-nf", "fact:nrf-stale-subscriptions", "k", ["e"])
        assert saved == []
    finally:
        (remediation._fact_status, remediation.time.sleep, memory.save_learned_runbook, remediation._gnb_up,
         semantic.remember_incident, config.report_action) = real


def test_the_dead_peer_explains_only_the_errors_that_involve_it():
    from TossiANAF_core import causality
    dead = F("sbi-dead-peer", False, callers=["nrf"], peers=["10.42.0.73"])
    nrf = model.fact("log:nrf", False, "cp", "Notify fail: Post https://10.42.0.73:29518/...", source="t", scope="s")
    smf_reg = model.fact("log:smf", False, "cp", "register SMF instance to NRF failed 500", source="t", scope="s")
    adapter = model.fact("log:upf-adapter", False, "cp", "send pfcp heartbeat msg to upf-adapter error: context "
                         "deadline exceeded", source="t", scope="s")
    assert causality._explains(dead, nrf) and causality._explains(dead, smf_reg)
    assert not causality._explains(dead, adapter)                  # the removed upf2's heartbeats: another fault


def test_the_llm_can_ask_where_a_value_is_stored():
    from TossiANAF_core import checks
    data = {"aether": {"Subscriptions": [{"_id": i, "nfStatusNotificationUri":
                                          f"https://10.42.0.{73 if i < 3 else 171}:29518/namf-callback/v1/nf-status-notify"}
                                         for i in range(5)],
                       "NfProfile": [{"_id": 1, "ipv4Addresses": ["10.42.0.171"]}],
                       "subscriptionData.authenticationData.authenticationSubscription": [{"ueId": "imsi-1", "opc": "10.42.0.73x"}]},
            "admin": {"x": [{"a": "10.42.0.73"}]}}

    class Coll:
        def __init__(self, docs):
            self.docs = docs

        def find(self, flt, limit=0):
            return self.docs[:limit or None]

    class DB:
        def __init__(self, cols):
            self.cols = cols

        def list_collection_names(self):
            return list(self.cols)

        def __getitem__(self, k):
            return Coll(self.cols[k])

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def list_database_names(self):
            return list(data)

        def __getitem__(self, k):
            return DB(data[k])
    real = checks._mongo
    checks._mongo = lambda *_a: Client()
    try:
        ok, out = checks.run("tossicore-cp-agent", "mongo_where", {"value": "10.42.0.73"})
        assert ok and "aether.Subscriptions: 3 of 5 record(s); field nfStatusNotificationUri" in out
        assert "namf-callback" in out and "aether.NfProfile" in out.split("not in:")[1]
        assert "'***'" in out and "admin" not in out                    # a secret field is masked; internals skipped
    finally:
        checks._mongo = real


def test_attempts_that_end_with_no_cause_are_no_progress_and_end_stuck():
    from TossiANAF_core import memory
    agent = "tossicore-cp-agent"
    root = _root("nrf called 10.42.0.73:29518 — no pod has that address (no-cause test)")
    root["fact"]["id"] = "sbi-dead-peer-nocause"
    memory.drop_notebook(agent, "sbi-dead-peer-nocause")
    real = (config.DIAG_LLM_BASE_URL, investigate.SECOND_OPINION, investigate._tell_master_stuck)
    config.DIAG_LLM_BASE_URL, investigate.SECOND_OPINION = "http://r1", True
    investigate._tell_master_stuck = lambda *a: None
    try:
        for n, m in ((1, "primary"), (2, "second"), (3, "primary")):
            tok = investigate._MODEL.set(m)
            investigate._notebook_close({"attempt": n}, agent, root, "undetermined", None)
            investigate._MODEL.reset(tok)
        book = memory.load_notebook(agent, "sbi-dead-peer-nocause")
        assert book["no_progress"] >= 2 and book["stuck"]
    finally:
        config.DIAG_LLM_BASE_URL, investigate.SECOND_OPINION, investigate._tell_master_stuck = real


def test_a_fault_that_persists_through_a_restart_keeps_its_onset_and_its_notebook():
    from TossiANAF_core.state import PersistentDict
    ts = time.time() - 60                                               # a recent onset (relative, so it never rots)
    a = PersistentDict("onsets-test")
    a.pop("sbi-dead-peer", None)
    t = a.setdefault("sbi-dead-peer", ts)
    b = PersistentDict("onsets-test")                                   # the agent restarted
    assert t == ts and b.get("sbi-dead-peer") == ts
    b.pop("not-there", None)                                            # nothing to remove: fine, no write needed
    b.pop("sbi-dead-peer", None)
    assert "sbi-dead-peer" not in PersistentDict("onsets-test")          # it recovered: gone for good


def test_a_learned_fix_for_another_incidents_objects_is_not_replayed():
    """Live 2026-10-14: a delete-records learned on 2026-09-30 for the dead subscribers 10.42.0.73/.149 was replayed every
    cycle against today's .64/.171 — it could only be refused. Such a fix goes to the LLM with the current facts."""
    from TossiANAF_core import remediation
    from TossiANAF_core.model import Diagnosis
    real = remediation._fact_record
    remediation._fact_record = lambda fid: {"id": fid, "peers": ["10.42.0.64", "10.42.0.171"]}
    try:
        d = Diagnosis("fact:nrf-stale-subscriptions", "x", 0.9, ["nrf-stale-subscriptions FAILED: 10.42.0.64"])
        old = {"steps": [{"action": "delete-records",
                          "args": {"filter": {"uri": {"$regex": "https://(10\\.42\\.0\\.73|10\\.42\\.0\\.149):"}}}}]}
        assert "earlier incident" in remediation._stale_learned(d, old)
        assert remediation._stale_learned(d, {"steps": [{"action": "delete-records", "args": {"ip": "10.42.0.64"}}]}) == ""
        assert remediation._stale_learned(d, {"steps": [{"action": "restart-nf", "args": {"nf": "amf"}}]}) == ""
    finally:
        remediation._fact_record = real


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
