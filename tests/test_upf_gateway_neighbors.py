# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The UPF's next hops its kernel cannot resolve. In AF_XDP mode every packet on its ports goes to BESS — ARP replies
too — so the gateways' MACs are never learned and routectl adds no route (live 2026-10-29: access and core routes
empty, the phone without 5G data). The agent reads each gateway's MAC where the gateway lives and pins it in the pod."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import datapath  # noqa: E402

ROUTES = [{"dst": "default", "gateway": "169.254.1.1", "dev": "eth0"},
          {"dst": "default", "gateway": "192.168.250.1", "dev": "core"},
          {"dst": "172.20.0.0/16", "gateway": "192.168.252.1", "dev": "access"}]
# as `ip -j -4 addr show` prints it: no MAC (that is in `ip -j link show`)
HOST = [{"ifname": "lan0", "addr_info": [{"local": "10.0.0.5"}, {"local": "192.168.252.1"}, {"local": "192.168.250.1"}]}]
LINKS = [{"ifname": "lan0", "address": "3c:ec:ef:00:00:01"}]


def _upf(monkeypatch, host=HOST):
    neigh, ran = [], []

    def pod(p, container, cmd):
        if cmd[:4] == ["ip", "-j", "-4", "route"]:
            return json.dumps(ROUTES)
        if cmd[:4] == ["ip", "-j", "-4", "neigh"]:
            return json.dumps(neigh)
        if cmd[:3] != ["ip", "neigh", "replace"]:
            return ""                                    # other readings (the AF_XDP queue check): nothing here
        ran.append(cmd)
        neigh.append({"dst": cmd[3], "dev": cmd[7], "lladdr": cmd[5], "state": ["PERMANENT"]})
        return ""
    monkeypatch.setattr(datapath, "_upf_pod", lambda: "upf-0")
    monkeypatch.setattr(datapath, "_pod", pod)
    monkeypatch.setattr(datapath, "_node", lambda cmd, **k: json.dumps(LINKS if "link show" in cmd else host))
    return ran


def test_unresolved_gateways_are_pinned_in_the_upf_pod_from_the_server_that_holds_them(monkeypatch):
    ran = _upf(monkeypatch)
    assert [g["gw"] for g in datapath.upf_gateways("upf-0") if not g["resolved"]] == ["192.168.250.1", "192.168.252.1"]
    ok, why = datapath.fix_upf_gateway_neighbors()
    assert ok, why
    assert ["ip", "neigh", "replace", "192.168.250.1", "lladdr", "3c:ec:ef:00:00:01", "dev", "core", "nud",
            "permanent"] in ran
    assert "every next hop at its gateway MAC" in why
    assert datapath.fix_upf_gateway_neighbors()[1].endswith("(no-op)")


def test_a_gateway_on_another_server_is_named_not_guessed(monkeypatch):
    _upf(monkeypatch, host=[{"ifname": "lan0", "addr_info": [{"local": "10.0.0.5"}]}])
    ok, why = datapath.fix_upf_gateway_neighbors()
    assert not ok and "not on this server" in why and "192.168.252.1" in why


def test_the_infra_agent_measures_the_upfs_gateways_and_owns_the_repair(monkeypatch):
    _upf(monkeypatch)
    out = [x for x in datapath._check_invariants({"pod": "upf-0"}) if x["id"] == "upf-gateway-neighbors"]
    assert out and out[0]["status"] == "fail" and out[0]["fix"] == "fix-upf-gateway-neighbor"
    assert out[0]["cause_measured"] and out[0]["datapath"]


def test_data_path_faults_are_live_service_not_housekeeping():
    """Live 2026-10-29: the UPF's neighbour / L2 repairs waited as priority 1 behind the slot kept for live faults."""
    from master_agent import incidents
    from TossiANAF_core import service_truth
    for root in ("host-neighbor-n6", "l2-adjacency-n3", "upf-gateway-neighbors", "bess-core-routes", "n3-route:1.2.3.4"):
        assert incidents._repair_priority(root) == 3, root
    assert incidents._repair_priority("log:amf") == 1
    assert service_truth.is_user_level("bess-core-routes:upf-1") and service_truth.is_user_level("upf-gateway-neighbors")
