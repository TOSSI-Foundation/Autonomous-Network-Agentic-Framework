# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The N3 path between servers (live 2026-10-29): the CU-UP on three sent GTP-U to the UPF N3 192.168.252.3 on one;
three routed it to the LAN router, one routed the CU-UP's 172.20.0.10 to the router too — no packet ever met."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import actgate, datapath, n3path, target  # noqa: E402

UPF_N3, CU_UP = "192.168.252.3", "172.20.0.10"
ONE, THREE, ROUTER = "192.168.1.111", "192.168.1.113", "192.168.1.1"


def _server(monkeypatch, name, addrs, routes, upf=None, merged=()):
    """A server: its interfaces, `ip route get` answers, its UPF (or none) and the master's merged facts."""
    ran = []
    monkeypatch.setattr(target, "here", lambda: name)
    monkeypatch.setattr(datapath, "upf_facts", lambda: upf or {"error": "no UPF here"})
    monkeypatch.setattr(datapath, "_node", lambda cmd, timeout=25, stdin=None: json.dumps(
        [{"ifname": i, "addr_info": [{"local": a, "scope": "global"}]} for i, a in addrs]) if "addr show" in cmd else (
        ran.append(cmd) or ""))
    monkeypatch.setattr(datapath, "_route_get", lambda ip: dict(routes.get(ip) or routes["default"]))
    monkeypatch.setattr(actgate, "_all_facts", lambda: list(merged))
    return ran


def test_each_end_publishes_what_it_hosts_and_checks_its_route_to_the_other():
    import pytest
    mp = pytest.MonkeyPatch()
    try:
        gnb = {"id": "gnb-n3", "status": "ok", "addrs": [CU_UP]}
        # three: the CU-UP pod is local (cali link, no gateway); the UPF's address goes to the router
        _server(mp, "192-168-1-113", [("eno1", THREE), ("cali8a6", "10.42.0.1")],
                {CU_UP: {"dev": "cali8a6"}, UPF_N3: {"dev": "eno1", "gateway": ROUTER}, ONE: {"dev": "eno1"},
                 "default": {"dev": "eno1", "gateway": ROUTER}},
                merged=[gnb, {"id": f"upf-n3-at:{UPF_N3}", "upf_n3": UPF_N3, "server": "192-168-1-111",
                              "server_addrs": [ONE]}])
        three = {f["id"]: f for f in n3path.facts()}
        assert three[f"gnb-n3-at:{CU_UP}"]["server_addrs"] == [THREE]                 # cali address left out
        r = three[f"n3-route:{UPF_N3}@192-168-1-113"]
        assert r["status"] == "fail" and r["via"] == ONE and r["fix"] == "fix-n3-route" and r.get("cause_measured")
        assert "never reach it" in r["evidence"]
        # one: the UPF is here; the CU-UP's address goes to the router
        upf = {"n3_ip": UPF_N3, "n3_prefix": 24, "n6_ip": "192.168.250.3", "n6_prefix": 24}
        ran = _server(mp, "192-168-1-111", [("enp179s0f1", ONE), ("access", "192.168.252.1")],
                      {CU_UP: {"dev": "enp179s0f1", "gateway": ROUTER}, THREE: {"dev": "enp179s0f1"},
                       "default": {"dev": "enp179s0f1", "gateway": ROUTER}}, upf=upf,
                      merged=[gnb, {"id": f"gnb-n3-at:{CU_UP}", "gnb_n3": CU_UP, "server": "192-168-1-113",
                                    "server_addrs": [THREE]}])
        one = {f["id"]: f for f in n3path.facts()}
        assert one[f"upf-n3-at:{UPF_N3}"]["server_addrs"] == [ONE]                    # the UPF's own subnet left out
        back = one[f"n3-return-route:{CU_UP}"]
        assert back["status"] == "fail" and back["via"] == THREE
        ok, plan = n3path.fix_n3_route(dry=True)
        assert ok and plan == f"[dry-run] ip route replace {CU_UP}/32 via {THREE}" and not ran
    finally:
        mp.undo()


def test_a_correct_route_is_ok_and_nothing_is_published_where_no_n3_endpoint_lives():
    import pytest
    mp = pytest.MonkeyPatch()
    try:
        gnb = {"id": "gnb-n3", "status": "ok", "addrs": [CU_UP]}
        _server(mp, "192-168-1-113", [("eno1", THREE)],
                {CU_UP: {"dev": "cali1"}, UPF_N3: {"dev": "eno1", "gateway": ONE}, ONE: {"dev": "eno1"},
                 "default": {"dev": "eno1", "gateway": ROUTER}},
                merged=[gnb, {"id": f"upf-n3-at:{UPF_N3}", "upf_n3": UPF_N3, "server_addrs": [ONE]}])
        assert {f["id"]: f for f in n3path.facts()}[f"n3-route:{UPF_N3}@192-168-1-113"]["status"] == "ok"
        _server(mp, "192-168-1-115", [("eno1", "192.168.1.115")], {"default": {"dev": "eno1", "gateway": ROUTER}},
                merged=[gnb])
        assert n3path.facts() == []                                                    # no UPF, no local gNB
    finally:
        mp.undo()


def test_the_cu_ups_open_n3_socket_names_its_address_with_no_session_logged():
    """Right after an agent restart the SMF had logged no session (no gnb-n3): the CU agent's cu-gtpu fact names the
    CU-UP's N3 socket (port 2152) — the F1-U one (2153) and loopback are not N3."""
    merged = {"cu-gtpu:ocudu-cu": {"id": "cu-gtpu:ocudu-cu", "bound": ["10.42.0.114:2153", "172.20.0.10:2152",
                                                                       "127.0.0.1:2152"]}}
    assert n3path._gnb_n3_addrs(merged) == ["172.20.0.10"]
    merged["gnb-n3"] = {"id": "gnb-n3", "addrs": ["192.168.40.5"]}
    assert n3path._gnb_n3_addrs(merged) == ["172.20.0.10", "192.168.40.5"]


def test_a_measured_n3_route_break_is_acted_on_while_the_gnb_is_up_with_no_ue_trying(monkeypatch):
    """The gate held three's repair an hour: 'no live service is failing' — the gNB's N2 is another agent's fact."""
    from TossiANAF_core import service_truth
    route = {"id": "n3-route:192.168.252.3@192-168-1-113", "status": "fail", "ok": False, "owner": "infra",
             "cause_measured": True, "datapath": True, "fix": "fix-n3-route", "evidence": "never reach it"}
    monkeypatch.setattr(service_truth, "serving_now", lambda: {})
    monkeypatch.setattr(actgate, "_all_facts", lambda: [route, {"id": "gnb-n2", "status": "ok", "owner": "ran"}])
    monkeypatch.setattr(actgate, "root_of", lambda d: route["id"])
    diag = type("D", (), {"root": route["id"], "fault_id": "n3-route", "evidence": {}})()
    assert actgate.check(diag, [route]) == ""
    monkeypatch.setattr(actgate, "_all_facts", lambda: [route])                 # no gNB up anywhere: held
    actgate._XI.update(t=0.0)
    assert "no live service" in actgate.check(diag, [route])


def test_the_pod_owning_the_gnb_n3_address_must_reach_the_upf_through_that_interface(monkeypatch):
    """Live 2026-10-29: the CU's N3 network routed an old core's UPF subnet only; inside its netns the route to
    TossiCore's UPF left eth0 and three dropped every GTP-U packet (reverse-path check)."""
    ns = "cni-7e56da05"

    def node(cmd, timeout=25, stdin=None):
        if "ip netns list" in cmd:
            return f"{ns} net1\n"
        if cmd.startswith(f"ip -n {ns} -j route get"):
            return json.dumps([{"dst": UPF_N3, "gateway": "169.254.1.1", "dev": "eth0"}])
        if "addr show" in cmd:
            return json.dumps([{"ifname": "gnbaccess", "addr_info": [{"local": "172.20.0.1", "prefixlen": 24}]},
                               {"ifname": "eno1", "addr_info": [{"local": THREE, "prefixlen": 24}]}])
        return ""
    monkeypatch.setattr(datapath, "_node", node)
    f = n3path._pod_route_fact(CU_UP, UPF_N3)
    assert f["status"] == "fail" and f["via"] == "172.20.0.1" and f["netns"] == ns and f["dev"] == "net1"
    assert "reverse-path" in f["evidence"] and f["fix"] == "fix-n3-route" and f["datapath"]
    monkeypatch.setattr(n3path, "facts", lambda: [f])
    ok, plan = n3path.fix_n3_route(dry=True)
    assert ok and plan == f"[dry-run] ip -n {ns} route replace {UPF_N3}/32 via 172.20.0.1 dev net1"


def test_a_ue_pool_whose_full_size_tcp_cannot_cross_n3_is_repaired_while_the_service_is_delivered(monkeypatch):
    """Live 2026-10-29: 'the service is delivered' — the MSS clamp was refused as a degraded check while the phone could
    not run a speed test (UE MTU 1460 + 44 B GTP-U = 1504 > N3 1500)."""
    from TossiANAF_core import service_truth
    mss = {"id": "ue-mss:172.250.0.0/16", "status": "fail", "ok": False, "owner": "infra", "cause_measured": True,
           "fix": "set-tcp-mss-clamp", "evidence": "1504 > N3 MTU 1500"}
    assert service_truth.is_user_level(mss["id"])
    monkeypatch.setattr(service_truth, "serving_now", lambda: {"serving": True, "evidence": "UE registered"})
    monkeypatch.setattr(actgate, "_all_facts", lambda: [mss])
    monkeypatch.setattr(actgate, "root_of", lambda d: mss["id"])
    diag = type("D", (), {"root": mss["id"], "fault_id": "ue-mss", "evidence": {}})()
    assert "the service is delivered" not in actgate.check(diag, [mss])


def test_a_wrapped_cu_counter_is_not_shown_as_a_count(monkeypatch):
    """Live 2026-10-29: the KPI page showed 4294967294 RRC-connected UEs (an unsigned counter at -2)."""
    from cu_agent import domain as cu
    monkeypatch.setattr(cu, "_sum", lambda root, key: 4294967294.0)
    k = cu.rrc_connected_ues()
    assert k.value is None and "wrapped" in str(k.__dict__)
    monkeypatch.setattr(cu, "_sum", lambda root, key: 1.0)
    assert cu.rrc_connected_ues().value == 1.0


def test_a_stable_n4_reads_1_and_a_healthy_upf_with_measure_flow_on_is_stable(monkeypatch):
    """Live 2026-10-29: 'n4_association_stable 0' meant zero re-associations (good) and 'upf_stable 0' meant only that
    measure_flow was on — TossiCore's UPF runs it on by design, up for hours."""
    import time as _t
    from tossicore_cp_agent import domain as cp
    from infra_agent import domain as infra
    monkeypatch.setattr(cp, "_smf_n4_churn", lambda: (0, 0))
    k = cp.n4_association_stable()
    assert k.value == 1.0 and k.healthy and k.detail.startswith("0 PFCP Association Request")
    monkeypatch.setattr(cp, "_smf_n4_churn", lambda: (9, 4))
    assert cp.n4_association_stable().value == 0.0
    ok = [{"id": i, "status": "ok", "collected_at": _t.time()} for i in
          ("routectl-connected", "bess-access-routes", "bess-core-routes")]
    monkeypatch.setattr(infra, "_cp_facts", lambda: ok)
    monkeypatch.setattr(infra, "_upf_flag", lambda name: True)
    monkeypatch.setattr(infra, "_upf_container_started", lambda name: _t.time() - 3 * 3600)
    assert infra.upf_stable().value == 1.0                         # up 3 h with measure_flow on: stable
    monkeypatch.setattr(infra, "_upf_container_started", lambda name: _t.time() - 120)
    monkeypatch.setattr(infra, "_cp_facts", lambda: [dict(f, collected_at=_t.time()) for f in ok])
    assert infra.upf_stable().value == 0.0                         # restarted 2 min ago with it on: not yet
