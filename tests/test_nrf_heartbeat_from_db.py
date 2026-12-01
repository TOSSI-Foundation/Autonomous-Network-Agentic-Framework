# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""NRF heartbeats at DEBUG (2026-11-18: the NFs log at INFO by default): the CP agent's nrf-heartbeat:<NF> facts are
answered from the NRF's NfProfile expireAt, which every heartbeat renews, instead of staying unknown."""
import time
from types import SimpleNamespace


def _setup(monkeypatch, expire_in, expiry=True):
    from tossicore_cp_agent import domain
    from TossiANAF_core.model import fact
    monkeypatch.setattr(domain, "_nrf_config", lambda: {"nfProfileExpiryEnable": expiry, "nfKeepAliveTime": 60})
    now = time.time()
    s = SimpleNamespace(probes={"nrf_profiles": [
        {"type": "AMF", "id": "a1", "ips": [], "status": "REGISTERED", "expire_at": now + expire_in}]})
    unknown = fact("nrf-heartbeat:AMF", None, "cp", "no profile update from AMF since the NRF log starts",
                   source="NRF log", scope="NRF nf profile [AMF] updates")
    other = fact("nrf-heartbeat:SMF", None, "cp", "no profile update", source="NRF log", scope="x")
    return domain._heartbeats_from_db(s, [unknown, other])


def test_a_renewed_registration_means_the_nf_heartbeats(monkeypatch):
    amf, smf = _setup(monkeypatch, expire_in=90)
    assert amf["status"] == "ok" and "renewed until" in amf["evidence"]
    assert smf["status"] == "unknown"                     # no SMF profile in the store: still unknown


def test_an_expired_registration_means_no_heartbeat(monkeypatch):
    amf, _ = _setup(monkeypatch, expire_in=-600)
    assert amf["status"] == "fail" and "expired" in amf["evidence"]


def test_without_registration_expiry_the_store_cannot_say(monkeypatch):
    amf, _ = _setup(monkeypatch, expire_in=90, expiry=False)
    assert amf["status"] == "unknown"
