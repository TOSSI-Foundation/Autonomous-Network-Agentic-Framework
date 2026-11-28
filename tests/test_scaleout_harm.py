# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The 2026-10-15 UPF scale-out outage, offline: what each agent must perceive, link and be able to do.
  1. the SMF re-provisioned every UPF for the new slice; the primary heard nothing for its read timeout, dropped its
     PFCP connection and DELETED every session on it (the SMF kept them) -> bess-session:<ip> measured, with the SUPI
  2. upf2 ran another pfcp-agent build than the primary and refused every association with 'datapath down' while its
     bessd ran -> n4-accept:<upf2> measured, and it is why the SMF keeps re-associating (by address)
  3. the SMF answered 404 to the NRF's notifications -> every NF registration update got 500 -> nrf-notify measured
  4. a soft UE whose data is dead is explained by the UPF's measurement of THAT UE (its address)
  5. reregister-ue (AMF OAM purge), the rollback that would re-provision the core again is not automatic, scale-out
     copies the primary's images and reports what the SMF wiring did to the UPFs already serving.
Run:  python3 -m pytest tests/test_scaleout_harm.py
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

import TossiANAF_core  # noqa: E402

_EVENTS: list = []
_stub = SimpleNamespace(call=lambda agent, skill, params, timeout_s=0: _EVENTS.append((agent, skill, params)) or {"ok": True})
sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = _stub     # the A2A-T wire is not under test

from TossiANAF_core import causality, config, remediation, scaleops, tools  # noqa: E402
from TossiANAF_core.livelog import Source  # noqa: E402
from TossiANAF_core.model import ActionResult, Diagnosis  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402

config.report_action = lambda *a, **k: None


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), **kw)


def _rt(off=0.0):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=off)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _feed(src, lines):
    out = "\n".join(f"{_rt(o)} {txt}" for o, txt in lines)
    tools._kubectl = lambda args, timeout=30: "uid-1/0" if args[0] == "get" else out
    tools.kubectl_in = lambda ns, args, timeout=30: "uid-1/0" if args[0] == "get" else out
    src.poll()


def _pf(msg):
    return f"2026-10-15T00:00:00.000Z\tINFO\tpfcpiface/conn.go:1\t{msg}\t{{\"component\": \"UPF\"}}"


_PDR = ("PDRs: [PDR(id=81, F-SEID=1, srcIface=1, tunnelIPv4Dst=192.168.252.3/ffffffff, tunnelTEID={teid}/ffffffff, "
        "ueAddress={ue}, applicationID=0)]")


# ---- 1. the primary drops its PFCP connection and the sessions on it -----------------------------------------------
def test_a_dropped_pfcp_connection_takes_its_sessions_with_it():
    from tossicore_upf_agent import live
    src = Source("pfcp-agent", lambda: "upf-0", "pfcp-agent", live._pfcp, sbi=False)
    _feed(src, [(-4000, _pf("created PFCPConn from: 10.42.0.126:8805 to: 10.42.0.5:8805")),
                (-3000, _pf(_PDR.format(teid=40, ue="192.168.100.45"))),
                (-2900, _pf(_PDR.format(teid=41, ue="192.168.100.42"))),
                (-1800, _pf("read timeout for connection 10.42.0.126:8805<->10.42.0.5:8805, is the SMF still alive?")),
                (-1800, _pf("shutdown complete for 10.42.0.5:8805")),
                (-1800, _pf("removed connection to 10.42.0.5:8805")),
                (-1790, _pf("created PFCPConn from: 10.42.0.126:8805 to: 10.42.0.36:8805")),
                (-1000, _pf(_PDR.format(teid=45, ue="192.168.100.2")))])
    st = src.state
    assert sorted(st["flushed"]) == ["192.168.100.42", "192.168.100.45"]           # deleted with the connection
    assert st["flushed"]["192.168.100.45"]["why"] == "read timeout" and st["flushed"]["192.168.100.45"]["peer"] == "10.42.0.5"
    assert list(st["programmed"]) == ["192.168.100.2"]                             # only what was programmed after
    assert list(st["peers"]) == ["10.42.0.36"]                                     # the peer is the SMF side, not itself


def test_a_session_programmed_again_is_no_longer_lost():
    from tossicore_upf_agent import live
    src = Source("pfcp-agent", lambda: "upf-0", "pfcp-agent", live._pfcp, sbi=False)
    _feed(src, [(-400, _pf("created PFCPConn from: 10.42.0.126:8805 to: 10.42.0.5:8805")),
                (-300, _pf(_PDR.format(teid=40, ue="192.168.100.45"))),
                (-200, _pf("removed connection to 10.42.0.5:8805")),
                (-190, _pf("created PFCPConn from: 10.42.0.126:8805 to: 10.42.0.36:8805")),
                (-100, _pf(_PDR.format(teid=46, ue="192.168.100.45")))])
    assert not src.state["flushed"] and src.state["programmed"]["192.168.100.45"]["teid"] == 46
    assert src.state["flushed"] == {} and src.state["drops"][-1]["why"] == "closed"


def test_the_ue_of_a_deleted_session_is_named_with_its_supi():
    from tossicore_upf_agent import bess
    fl = {"192.168.100.45": {"teid": 40, "fseid": "1", "ts": "2026-10-15T06:18:50Z", "t": 1.0,
                             "flushed_at": time.time() - 1800, "peer": "10.42.0.5", "why": "read timeout"}}
    out = bess._per_ue(["192.168.100.45"], {}, {}, {}, "none", [], [], "192.168.252.3", "access", "core", 12, "",
                       ["192.168.100.45"], {"core": 0, "access": 0}, {"core": False, "access": False}, fl,
                       [{"imsi": "001010000000001", "ip": "192.168.100.45", "dnn": "internet"}])
    f = next(x for x in out if x["id"] == "bess-session:192.168.100.45")
    assert f["status"] == "fail" and f["owner"] == "upf" and f.get("cause_measured")
    assert f["supi"] == "imsi-001010000000001" and "DELETED every session" in f["evidence"]


# ---- 2. upf2 refuses the SMF: its own reason, measured against bessd -------------------------------------------
def test_a_upf_refusing_every_association_is_measured_with_its_reason():
    from tossicore_upf_agent import live
    logs = live.UpfLogs(lambda: "upf-0", ns="aether-upf2", inst="aether-upf2/upf-0", suffix=":aether-upf2/upf-0")
    logs.measure_flow = lambda: None
    no = ("error handling PFCP message type Association Setup Request, from: 10.42.0.36:8805, nodeID: , error: Error "
          "during Process: datapath down")
    _feed(logs.sources["pfcp-agent"], [(-2000, _pf("association setup done between nodes local: 10.43.92.141 remote: 10.42.0.5")),
                                       (-30, _pf(no)), (-20, _pf(no)), (-10, _pf(no))])
    for k in ("bessd", "routectl"):
        logs.sources[k].error = "not under test"
    f = {x["id"]: x for x in logs.facts()}["n4-accept:aether-upf2/upf-0"]
    assert f["status"] == "fail" and f["owner"] == "upf" and f["reason"].endswith("datapath down")
    assert f["node"] == "10.43.92.141" and f["upf"] == "aether-upf2/upf-0"
    # put next to bessctl: the pipeline answers and is built -> the datapath runs; the pfcp-agent's link is what is down
    from tossicore_upf_agent import domain as upf
    out = [f, {"id": "bess-observable:aether-upf2/upf-0", "status": "ok"},
           {"id": "bess-pipeline:aether-upf2/upf-0", "status": "ok", "evidence": "BESS pipeline built: 42 modules"}]
    pj = {"spec": {"containers": [{"name": "pfcp-agent", "image": "upf-pfcp:rel-2.4.1"}]},
          "status": {"containerStatuses": [{"name": "pfcp-agent", "state": {"running": {"startedAt": "07:14:47"}}}]}}
    upf._n4_detail(out, ":aether-upf2/upf-0", pj, {"pfcp-agent": "upf-pfcpiface:rel-2.2.0"})
    assert f.get("cause_measured") and f.get("datapath_runs")
    assert f["image_differs"]["pfcp-agent"]["primary"] == "upf-pfcpiface:rel-2.2.0"
    # accepted again afterwards: ok
    _feed(logs.sources["pfcp-agent"], [(-1, _pf("association setup done between nodes local: 10.43.92.141 remote: 10.42.0.36"))])
    assert {x["id"]: x for x in logs.facts()}["n4-accept:aether-upf2/upf-0"]["status"] == "ok"


def test_the_upf_refusing_is_why_the_smf_keeps_reassociating_matched_by_address():
    n4 = fact("n4-association-stable", False, "cp", "the SMF keeps re-associating with NodeID 10.43.92.141 (3x)",
              targets=["10.43.92.141"])
    upf2 = fact("n4-accept:aether-upf2/upf-0", False, "upf", "refuses: datapath down", upf="aether-upf2/upf-0",
                addresses=["10.42.0.32", "10.43.92.141"], reason="datapath down")
    other = fact("n4-accept:aether-upf3/upf-0", False, "upf", "refuses", upf="aether-upf3/upf-0", addresses=["10.43.1.1"])
    assert causality._explains(upf2, n4) and not causality._explains(other, n4)
    a = causality.analyze([n4, upf2])
    assert [r["fact"]["id"] for r in a["roots"]] == ["n4-accept:aether-upf2/upf-0"]


# ---- 3. the NRF refuses registrations because a live subscriber refuses its notifications --------------------------
def test_a_subscriber_refusing_the_nrfs_notifications_is_measured():
    from tossicore_cp_agent import domain as cp, live as cplive
    now = time.time()
    nrf = SimpleNamespace(error="", has_sbi=True, state={"notify_fail": [now - 30, now - 20, now - 10]},
                          sbi=[(now - 20, 500, "PUT", "/nnrf-nfm/v1/nf-instances/e5292446-7280-4c3f-b04d-e77d4a060e0c")])
    smf = SimpleNamespace(error="", has_sbi=True, state={},
                          sbi=[(now - 20, 404, "POST", "/nsmf-callback/v1/nf-status-notify")] * 3)
    adapter = SimpleNamespace(error="", has_sbi=False, state={}, sbi=[])
    saved = cplive.SOURCES
    cplive.SOURCES = {"nrf": nrf, "smf": smf, "upf-adapter": adapter}
    try:
        s = SimpleNamespace(probes={"nrf_db": "aether", "nrf_subscriptions": [
            {"uri": "https://10.42.0.156:29502/nsmf-callback/v1/nf-status-notify", "req": "SMF"}] * 3 + [
            {"uri": "https://pcf:29507/npcf-callback/v1/nf-status-notify", "req": "PCF"}]})
        f = cp._notify_fact(s)[0]
    finally:
        cplive.SOURCES = saved
    assert f["id"] == "nrf-notify" and f["status"] == "fail" and f.get("cause_measured")
    assert f["count"] == 3 and f["refused_by"] == ["smf"] and f["collection"] == "Subscriptions"
    assert f["callbacks"] == ["https://10.42.0.156:29502/nsmf-callback/v1/nf-status-notify"]
    sbi = fact("sbi:nrf", False, "cp", "30 5xx on PUT /nnrf-nfm/v1/nf-instances/e5292446")
    amf = fact("log:amf", False, "cp", "register AMF instance to NRF failed")
    a = causality.analyze([f, sbi, amf])
    assert [r["fact"]["id"] for r in a["roots"]] == ["nrf-notify"]


# ---- 4. a soft UE's dead data, explained by the UPF's measurement of that UE --------------------------------------
def test_a_soft_ues_dead_data_is_the_upfs_deleted_session_of_that_ue():
    ue = fact("du-ue:ocudu-ue", False, "du", "data path dead", data_dead=True, ue_ip="192.168.100.45",
              du="ocudu-du", ue="ocudu-ue")
    sess = fact("bess-session:192.168.100.45", False, "upf", "deleted with the connection", cause_measured=True,
                supi="imsi-001010000000001", upf="upf-0")
    other = fact("bess-session:192.168.100.2", False, "upf", "x", upf="upf-0")
    assert causality._explains(sess, ue) and not causality._explains(other, ue)
    assert [r["fact"]["id"] for r in causality.analyze([ue, sess])["roots"]] == ["bess-session:192.168.100.45"]


# ---- 5. the repair, the rollback guard, scaleops -------------------------------------------------------------------
def test_reregister_ue_purges_through_the_amf_and_watches_it_come_back(monkeypatch):
    from TossiANAF_core import actgate
    monkeypatch.setattr(actgate, "_all_facts", lambda: [])                 # readable; no phone is being served
    calls: list = []
    ctx = {"n": 0}

    def sbi(a, authz, dry):
        calls.append((a["method"], a["path"]))
        if a["method"] == "DELETE":
            return ActionResult(True, "HTTP 200 DELETE x\nnull")
        ctx["n"] += 1
        ref = "urn:a" if ctx["n"] == 1 else "urn:b"
        return ActionResult(True, "HTTP 200 GET x\n" + json.dumps([{"Supi": "imsi-001010000000001", "CmState": "CONNECTED",
                                                                    "PduSessions": [{"SmContextRef": ref}]}]))
    real_sbi, real_sleep = remediation._sbi_prim, remediation.time.sleep
    remediation._sbi_prim, remediation.time.sleep = sbi, (lambda s: None)
    try:
        r = remediation._reregister_ue({"supi": "001010000000001"}, True, False)
        assert r.ok and "registered again" in r.detail and ("DELETE", "/namf-oam/v1/purge-ue-context/imsi-001010000000001") in calls
        assert not remediation._reregister_ue({"supi": "phone-1"}, True, False).ok
        remediation._sbi_prim = lambda a, authz, dry: ActionResult(False, "HTTP Error 404")
        r = remediation._reregister_ue({"supi": "imsi-001010000000009"}, True, False)
        assert not r.ok and "no context" in r.detail
    finally:
        remediation._sbi_prim, remediation.time.sleep = real_sbi, real_sleep
    assert "reregister-ue" in remediation.PRIMITIVES
    assert any(t["function"]["name"] == "reregister-ue" if "function" in t else t.get("name") == "reregister-ue"
               for t in remediation._react_tools(remediation.PRIMITIVES))


def test_a_scale_out_is_not_rolled_back_by_re_provisioning_the_core_again():
    _EVENTS.clear()
    remediation._harm = lambda fid, dom, steps: "n4-association-stable broke"
    ran: list = []
    real = remediation._apply_action
    remediation._apply_action = lambda *a, **k: ran.append(a) or (True, "x")
    try:
        trail = [{"action": {"tool": "scale-nf", "args": {"nf": "upf", "target": 2}}, "ok": True,
                  "undo": {"action": "scale-nf", "args": {"nf": "upf", "action": "in", "count": 1}}}]
        out = remediation._rollback(Diagnosis("intent", "", 0.9, [], "scale"),
                                    SimpleNamespace(name="infra-agent", extra_primitives={}), trail, "n4 broke")
    finally:
        remediation._apply_action = real
    assert not ran and "not automatic" in out["irreversible"][0]


def test_a_new_upf_gets_the_primarys_images_and_its_harm_is_reported():
    sts = {"aether-5gc": {"pfcp-agent": "upf-pfcpiface:rel-2.2.0", "bessd": "upf-bess:rel-2.2.0"},
           "aether-upf2": {"pfcp-agent": "upf-pfcp:rel-2.4.1", "bessd": "upf-bess:rel-2.2.0"}}
    cmds: list = []

    def sh(cmd):
        cmds.append(cmd)
        if "get statefulset -l app=upf" in cmd:
            ns = __import__("re").search(r" -n (\S+) get statefulset", cmd).group(1)
            return json.dumps({"items": [{"spec": {"template": {"spec": {"containers": [
                {"name": n, "image": i} for n, i in sts[ns].items()]}}}}]})
        if "bessctl show module pdrLookup" in cmd:
            return "  pdrLookup::WildcardMatch(8 fields, 0 rules)"
        if "logs upf-0 -c pfcp-agent" in cmd:
            return ("2026-10-15T07:14:46.605Z\tINFO\tpfcpiface/conn.go:233\tread timeout for connection "
                    "10.42.0.126:8805<->10.42.0.5:8805, is the SMF still alive?\n")
        return ""
    real = scaleops._sh
    scaleops._sh = sh
    try:
        msg = scaleops._same_images("aether-5gc", "aether-upf2")
        assert "pfcp-agent upf-pfcp:rel-2.4.1 -> upf-pfcpiface:rel-2.2.0" in msg and "bessd" not in msg
        patch = next(c for c in cmds if "patch statefulset upf" in c)
        assert "upf-pfcpiface:rel-2.2.0" in patch and "-n aether-upf2" in patch
        harm = scaleops._disturbed([{"name": "tossi-core", "namespace": "aether-5gc"}], {"aether-5gc": {"rules": 8}},
                                   time.time() - 60)
        assert harm and "dropped its PFCP connection at 07:14:46" in harm[0] and "8 -> 0" in harm[0]
    finally:
        scaleops._sh = real


def test_a_upf_container_restart_names_the_namespace_of_that_upf():
    from infra_agent import domain as infra
    seen: list = []
    real = infra.node_tools.crictl
    infra.node_tools.crictl = lambda cmd: seen.append(cmd) or ""
    try:
        r = infra._restart_upf_container({"container": "pfcp-agent", "upf": "aether-upf2/upf-0"}, True, True)
        assert r.ok and "io.kubernetes.pod.namespace=aether-upf2" in r.detail
        r = infra._restart_upf_container({"container": "pfcp-agent"}, True, True)
        assert f"io.kubernetes.pod.namespace={infra.TOSSICORE_NS}" in r.detail          # default: the primary UPF
        assert not infra._restart_upf_container({"container": "pfcp-agent", "upf": "x/../y"}, True, True).ok
    finally:
        infra.node_tools.crictl = real


def test_a_deleted_session_is_not_swallowed_by_the_smf_reassociating_with_another_upf():
    """Live 2026-10-15 on 0.97: n4-accept:upf2 -> n4-association-stable -> (type rule) the PRIMARY's deleted session ->
    the dead soft UE: the master pinned the soft UE on upf2. The deleted session is its own measured root."""
    n4 = fact("n4-association-stable", False, "cp", "re-associating with NodeID 10.43.92.141", targets=["10.43.92.141"])
    upf2 = fact("n4-accept:aether-upf2/upf-0", False, "upf", "refuses", upf="aether-upf2/upf-0", addresses=["10.43.92.141"])
    sess = fact("bess-session:192.168.100.45", False, "upf", "deleted with the connection", cause_measured=True,
                flushed_at=time.time() - 3600, upf="upf-0")
    ue = fact("du-ue:ocudu-ue", False, "du", "data dead", data_dead=True, ue_ip="192.168.100.45")
    drops = fact("bess-drops", False, "upf", "dropped", orphan_ues=["192.168.100.45"], upf="upf-0")
    a = causality.analyze([n4, upf2, sess, ue, drops])
    roots = {r["fact"]["id"]: r["explains"] for r in a["roots"]}
    assert {"n4-accept:aether-upf2/upf-0", "bess-session:192.168.100.45"} <= set(roots)
    assert "bess-session:192.168.100.45" not in roots.get("bess-drops", [])
    assert sorted(roots["bess-session:192.168.100.45"]) == ["bess-drops", "du-ue:ocudu-ue"]   # its drops: its symptom
    assert "du-ue:ocudu-ue" not in roots["n4-accept:aether-upf2/upf-0"]


def test_a_conclusion_that_names_an_offered_action_is_pushed_back_to_call_it():
    prims = {**remediation.PRIMITIVES, "delete-records": lambda *a: None}
    c = ("The correct fix is to trigger a network-initiated deregistration and re-registration for the UE "
         "(reregister-ue), which will clear the stale session")
    assert remediation._named_actions(c, prims) == ["reregister-ue"]
    assert remediation._named_actions("use kubectl and sbi to look", prims) == []
    assert remediation._named_actions("no typed action applies", prims) == []


def test_after_the_core_released_the_session_a_ue_still_using_it_is_its_own_fault():
    """Live 2026-10-15 after reregister-ue: srsUE ignored the deregistration and kept sending on the released session —
    its uplink missed BESS, and the master pinned the dead soft UE on upf2 again (through n4-association-stable)."""
    n4 = fact("n4-association-stable", False, "cp", "re-associating with NodeID 10.43.92.141", targets=["10.43.92.141"])
    upf2 = fact("n4-accept:aether-upf2/upf-0", False, "upf", "refuses", upf="aether-upf2/upf-0", addresses=["10.43.92.141"])
    prim = fact("n4-accept", True, "upf", "accepted", upf="upf-0", node="10.43.226.52", scope="x")
    ul = fact("bess-uplink:192.168.100.45", False, "upf", "dropped", upf="upf-0", smf_active=False)
    ue = fact("du-ue:ocudu-ue", False, "du", "data dead", data_dead=True, ue_ip="192.168.100.45")
    a = causality.analyze([n4, upf2, prim, ul, ue])
    roots = {r["fact"]["id"]: r["explains"] for r in a["roots"]}
    assert "du-ue:ocudu-ue" in roots                         # the UE side: its DU agent restarts it
    assert "bess-uplink:192.168.100.45" not in roots.get("n4-accept:aether-upf2/upf-0", [])


def test_a_scale_out_without_the_sites_chart_is_refused_before_anything_changes(monkeypatch):
    """No bess-upf chart named for this site (TOSSIANAF_UPF_CHART): refused with what to set, and no command runs —
    nothing about a server is assumed (the old default was one testbed's folder)."""
    from TossiANAF_core import scaleops
    ran: list[str] = []
    monkeypatch.setattr(scaleops, "_sh", lambda cmd: ran.append(cmd) or "")
    for chart in ("", "/nonexistent/bess-upf"):
        monkeypatch.setattr(scaleops, "CHART", chart)
        r = scaleops.scale_out_upf(dry_run=False)
        assert not r.ok and "TOSSIANAF_UPF_CHART" in r.detail and "nothing was changed" in r.detail
    assert ran == []
