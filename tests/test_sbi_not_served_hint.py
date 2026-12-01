# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""After an SBI 404 the model is told which services the NF really serves (its NRF profile). Live 2026-11-18: the
infra agent asked UDR and UDM for /nnrf-nfm/v1/nf-instances (an NRF API) and the AMF for
/namf-comm/v1/ue-contexts — four 404s, then 'session 3/10 unresolved'."""
import json

DISC = {"nfInstances": [{"nfType": "AMF", "nfServices": [
    {"serviceName": "namf-comm", "versions": [{"apiVersionInUri": "v1"}]},
    {"serviceName": "namf-oam", "versions": [{"apiVersionInUri": "v1"}]},
    {"serviceName": "namf-loc"}]}]}


def _fake_nrf(monkeypatch, body, calls):
    from TossiANAF_core import remediation
    from TossiANAF_core.model import ActionResult
    real = remediation._sbi_prim

    def fake(a, authz, dry):
        if a.get("nf") == "nrf":
            calls.append(a["path"])
            return ActionResult(True, "HTTP 200 GET x\n" + json.dumps(body))
        return real(a, authz, dry)
    monkeypatch.setattr(remediation, "_sbi_prim", fake)
    remediation._NF_SERVICES.clear()
    return remediation


def test_services_come_from_nf_discovery_and_are_cached(monkeypatch):
    calls = []
    r = _fake_nrf(monkeypatch, DISC, calls)
    assert r.nf_services("amf") == ["/namf-comm/v1", "/namf-loc", "/namf-oam/v1"]
    assert r.nf_services("AMF") == ["/namf-comm/v1", "/namf-loc", "/namf-oam/v1"]
    assert len(calls) == 1 and "target-nf-type=AMF" in calls[0]


def test_hint_says_the_path_is_not_one_of_the_nf_s_services(monkeypatch):
    r = _fake_nrf(monkeypatch, DISC, [])
    h = r._not_served_hint("amf", "/nnrf-nfm/v1/nf-instances")
    assert "/namf-comm/v1" in h and "not one of them" in h


def test_hint_for_a_missing_resource_of_a_real_service(monkeypatch):
    r = _fake_nrf(monkeypatch, DISC, [])
    h = r._not_served_hint("amf", "/namf-comm/v1/ue-contexts/imsi-001010000000001")
    assert "has no such resource" in h and "knowledge" in h


def test_no_hint_when_the_nrf_cannot_say_or_for_the_nrf_itself(monkeypatch):
    r = _fake_nrf(monkeypatch, {"nfInstances": []}, [])
    assert r._not_served_hint("udm", "/x") == ""
    assert r._not_served_hint("nrf", "/x") == ""
