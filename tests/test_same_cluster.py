# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A target on the TossiANAF host's own cluster is reached directly (live 2026-10-29: through the target access's forward,
Prometheus in `monitoring` was unreachable — every KPI None), and a TossiCore without an Aether webui still tells the
agents its UE pools and DNN MTU (the NMS config server the NFs poll — the UE-MSS check had never run)."""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import target, tools  # noqa: E402


def test_same_ca_means_same_cluster_and_no_forward(tmp_path, monkeypatch):
    ca = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    kc = tmp_path / "kubeconfig"
    kc.write_text("clusters:\n- cluster:\n    certificate-authority-data: %s\n" % base64.b64encode(ca).decode())
    monkeypatch.setenv("KUBECONFIG", str(kc))
    real_open = open
    monkeypatch.setattr("builtins.open", lambda p, *a, **k: __import__("io").BytesIO(ca + b"\n") if str(p).endswith(
        "serviceaccount/ca.crt") else real_open(p, *a, **k))
    monkeypatch.setattr(target, "_SAME", {})
    monkeypatch.setattr(target, "remote", lambda: True)
    assert target.same_cluster()
    url = "http://prometheus-operated.monitoring:9090/api/v1/query?query=x"
    assert target.http_url(url) == url
    monkeypatch.setattr(target, "_SAME", {"v": False})
    monkeypatch.setattr(target, "_forward", lambda ns, ref, port: (40001, ""))
    assert target.http_url(url).startswith("http://127.0.0.1:40001/")


def test_pools_and_mtu_come_from_the_nfconfig_server_without_a_webui(monkeypatch):
    from tossicore_cp_agent import live
    monkeypatch.setattr(tools, "configmap_data", lambda n: {"smfcfg.yaml": "configuration:\n  webuiUri: "
                        "http://nms-nfconfig.tossi-nms.svc.cluster.local:5001\n"} if n == "smf" else None)
    monkeypatch.setattr(target, "http_url", lambda u: u)
    seen = []

    class R:
        def read(self):
            return json.dumps([{"ipDomain": [{"dnnName": "internet", "ueSubnet": "172.250.0.0/16", "mtu": 1460}]}]).encode()
    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=4: seen.append(req) or R())
    cfg = live.nfconfig_pools()
    assert cfg == {"pools": {"internet": ["172.250.0.0/16"]}, "mtu": {"internet": 1460}, "qos": []}
    assert seen[0].full_url.endswith("/nfconfig/session-management") and seen[0].get_header("Accept") == "application/json"
