# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""How the CU/DU agents reach an OCUDU NF's Remote-Control server (TossiANAF_core/ocudu.py: remote_control_target, reach).
A loopback bind (the TOSSI RAN charts' choice on a host-network pod: remote control has no authentication) is valid and
reached through the cluster's API, never reported as a fault the agents would "repair"."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import ocudu, target  # noqa: E402

ON = {"metrics": {"enable_json": True}}


def cfg(bind, enabled=True, json_on=True):
    return {"remote_control": {"enabled": enabled, "bind_addr": bind, "port": 8001},
            "metrics": {"enable_json": json_on}}


def test_a_loopback_bind_is_valid_and_what_is_missing_is_still_said():
    assert ocudu.remote_control_target(cfg("127.0.0.1"), "10.0.0.5") == ("127.0.0.1", 8001, "")
    host, _, why = ocudu.remote_control_target(cfg("127.0.0.1", json_on=False), "10.0.0.5")
    assert host is None and "enable_json" in why
    host, _, why = ocudu.remote_control_target(cfg("0.0.0.0", enabled=False), "10.0.0.5")
    assert host is None and "not enabled" in why
    assert ocudu.remote_control_target(cfg("0.0.0.0"), "10.0.0.5") == ("10.0.0.5", 8001, "")


def test_loopback_is_reached_through_the_cluster_and_a_failure_is_said(monkeypatch):
    asked = []
    monkeypatch.setattr(target, "_forward", lambda ns, ref, port: asked.append((ns, ref, port)) or (40123, ""))
    assert ocudu.reach(cfg("127.0.0.1"), "192.0.2.4", "ran", "gnb-0") == ("127.0.0.1", 40123, "")
    assert asked == [("ran", "pod/gnb-0", 8001)]
    monkeypatch.setattr(target, "_forward", lambda ns, ref, port: (None, "port-forward to ran/pod/gnb-0:8001 failed: Forbidden"))
    host, port, why = ocudu.reach(cfg("127.0.0.1"), "192.0.2.4", "ran", "gnb-0")
    assert host is None and port == 8001 and "Forbidden" in why
    host, _, why = ocudu.reach(cfg("127.0.0.1"), None, "ran", None)
    assert host is None and why


def test_a_network_bind_keeps_its_path(monkeypatch):
    seen = []
    monkeypatch.setattr(target, "endpoint", lambda ns, pod, host, port: seen.append((ns, pod, host, port)) or (host, port, ""))
    assert ocudu.reach(cfg("0.0.0.0"), "10.0.0.5", "ran", "gnb-0") == ("10.0.0.5", 8001, "")
    assert seen == [("ran", "gnb-0", "10.0.0.5", 8001)]


def test_a_bare_service_name_is_the_service_in_a_watched_namespace(monkeypatch):
    """A DU config naming its CU 'cu-tossi-ran-cu-f1c' (no namespace) holds an F1-C association to that Service's address."""
    from TossiANAF_core import ocudu
    monkeypatch.setenv("TOSSIANAF_NAMESPACES", "tossi-ran")
    asked = []
    monkeypatch.setattr(ocudu, "_svc_ips", lambda name, ns: asked.append((name, ns)) or ({"10.43.62.105"} if ns == "tossi-ran" else set()))
    assert ocudu._resolve("cu-tossi-ran-cu-f1c") == {"10.43.62.105"} and asked == [("cu-tossi-ran-cu-f1c", "tossi-ran")]
    ep = {"id": "f1c", "role": "client", "peer": ["cu-tossi-ran-cu-f1c"], "port": 38472}
    assoc = {"established": True, "rport": 38472, "lport": 36861, "remote": ["10.43.62.105"], "local": ["192.168.1.113"]}
    monkeypatch.setattr(ocudu, "_alive", lambda a: True)
    assert ocudu.assoc_state(ep, [assoc])["up"] is True
