# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Where a gNB reaches the AMF's N2, measured from the AMF Service (external IP, load balancer or node port)."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from tossicore_cp_agent import domain  # noqa: E402


def _svc(spec, status=None):
    return json.dumps({"items": [{"metadata": {"name": "amf"}, "spec": spec, "status": status or {}}]})


def test_an_external_ip_is_where_gnbs_connect(monkeypatch):
    monkeypatch.setattr(domain.tools, "_kubectl", lambda a: _svc({"externalIPs": ["192.168.1.111"], "ports": [
        {"name": "ngapp", "port": 38412, "protocol": "SCTP"}, {"port": 29518, "protocol": "TCP"}]}))
    [f] = domain._n2_endpoint_fact()
    assert f["status"] == "ok" and f["address"] == "192.168.1.111" and f["port"] == 38412
    assert "192.168.1.111:38412" in f["evidence"]


def test_a_node_port_uses_the_nodes_address(monkeypatch):
    def k(a):
        if a[:2] == ["get", "svc"]:
            return _svc({"type": "NodePort", "ports": [{"port": 38412, "protocol": "SCTP", "nodePort": 30412}]})
        return "10.0.0.5"
    monkeypatch.setattr(domain.tools, "_kubectl", k)
    [f] = domain._n2_endpoint_fact()
    assert f["address"] == "10.0.0.5" and f["port"] == 30412


def test_a_cluster_only_amf_says_a_gnb_cannot_reach_it(monkeypatch):
    monkeypatch.setattr(domain.tools, "_kubectl", lambda a: _svc({"ports": [{"port": 38412, "protocol": "SCTP"}]}))
    [f] = domain._n2_endpoint_fact()
    assert f["status"] == "fail" and "cannot reach it" in f["evidence"]
