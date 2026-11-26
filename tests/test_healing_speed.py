# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Healing speed and blast radius (operator 2026-10-16, after TossiANAF's repair of upf2 made the primary UPF delete both UEs'
sessions — 26 and 33 min without data):
  * every UE whose session was deleted in the SAME event is re-registered together, not one per hand-off
  * an action that drops PFCP while UEs are served fine and nothing fails waits for the operator; during an outage it runs
  * a fault that breaks no live service gets model time only once it has lasted (a roll's image pull is not an incident)
Run:  python3 -m pytest tests/test_healing_speed.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"

from TossiANAF_core import actgate, remediation  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


T = 1792121686.0


def _deleted(ue, supi, at=T, peer="10.42.0.82"):
    return fact(f"bess-session:{ue}", False, "upf", f"at {at} the pfcp-agent DELETED every session",
                cause_measured=True, flushed_at=at, peer=peer, supi=supi, ue_ip=ue)


def _with_facts(facts):
    actgate._XI.update(t=time.time(), facts=facts)


def test_every_ue_lost_in_the_same_event_is_re_registered_together():
    _with_facts([_deleted("192.168.100.7", "imsi-001010000000001"), _deleted("192.168.100.8", "imsi-001010000000002"),
                 _deleted("192.168.100.9", "imsi-001010000000003", at=T + 600),            # another event
                 fact("bess-session:192.168.100.10", True, "upf", "programmed", supi="imsi-001010000000004")])
    assert remediation._same_deletion("imsi-001010000000001") == ["imsi-001010000000002"]
    seen = []
    real = remediation._reregister_one
    remediation._reregister_one = lambda s, dry: seen.append(s) or remediation.ActionResult(True, f"{s} back", dry)
    try:
        r = remediation._reregister_ue({"supi": "imsi-001010000000001"}, True, False)
        assert r.ok and sorted(seen) == ["imsi-001010000000001", "imsi-001010000000002"]
        assert "2 UE(s) whose sessions were deleted in the same event" in r.detail
        seen.clear()
        remediation._reregister_ue({"supi": "imsi-001010000000001", "same_event": False}, True, False)
        assert seen == ["imsi-001010000000001"]
    finally:
        remediation._reregister_one = real


def test_an_action_that_drops_pfcp_waits_while_ues_are_served_fine():
    served = [fact("bess-session:192.168.100.7", True, "upf", "programmed"),
              fact("upf-pipeline-config:aether-upf2/upf-0", False, "upf", "built from the image's file")]
    _with_facts(served)
    note = actgate.session_collateral("mount-upf-config", {"upf": "aether-upf2/upf-0"})
    assert "1 phone(s) are being served right now (ip:192.168.100.7)" in note and "approval" in note
    assert actgate.session_collateral("restart-upf-container", {"container": "pfcp-agent"})
    assert not actgate.session_collateral("restart-upf-container", {"container": "routectl"})   # no PFCP restart
    assert actgate.session_collateral("rollout-restart", {"deploy": "upf-adapter"})
    assert not actgate.session_collateral("rollout-restart", {"deploy": "webui"})
    # ANOTHER phone's outage never licenses dropping the one being served (live 2026-10-25) — and a served session
    # whose phone cannot be named is not assumed to be the failing one: it waits
    _with_facts(served + [fact("ue-service:001010000000001", False, "cp", "no internet")])
    assert "being served right now" in actgate.session_collateral("mount-upf-config", {})
    # the failing phone IS the served one (named through the SMF's sessions): its own outage, its repair may run
    named = [{"id": "smf-sessions", "status": "ok", "list": [{"imsi": "001010000000001", "pdu": 1, "ip": "192.168.100.7"}]}]
    _with_facts(served + named + [fact("ue-service:001010000000001", False, "cp", "no internet")])
    assert actgate.session_collateral("mount-upf-config", {}) == ""
    _with_facts([fact("upf-pipeline-config:aether-upf2/upf-0", False, "upf", "x")])
    assert actgate.session_collateral("mount-upf-config", {}) == ""          # nobody to take down


def test_a_young_transient_gets_no_model_time():
    from TossiANAF_core import investigate
    if not investigate.NOISE_GATE:
        return
    now = time.time()
    pods = fact("pods-not-unhealthy", False, "infra", "ImagePullBackOff cu-agent-6d9f5d69b-bxzr6",
                first_failed_at=now - 10)
    real = investigate._priority
    investigate._priority = lambda facts, rid, x, seed: investigate.CORE_FN
    try:
        why = investigate._not_worth_the_model([pods], "pods-not-unhealthy", None)
        assert "failing for 10s" in why
        pods["first_failed_at"] = now - investigate.NOISE_MIN_AGE_S - 5
        assert "failing for" not in investigate._not_worth_the_model([pods], "pods-not-unhealthy", None)
        investigate._priority = lambda facts, rid, x, seed: investigate.LIVE           # a live service: at once
        pods["first_failed_at"] = now - 5
        assert "failing for" not in investigate._not_worth_the_model([pods], "pods-not-unhealthy", None)
    finally:
        investigate._priority = real


def test_ues_whose_sessions_only_the_smf_still_holds_are_re_registered_together():
    """A restarted pfcp-agent forgets every session; the SMF still holds them (no 'deleted at' moment to group by)."""
    lost = lambda ue, supi, upf=None: fact(f"bess-session:{ue}", False, "upf", "the session exists in the SMF only",  # noqa: E731
                                           cause_measured=True, smf_only=True, supi=supi, ue_ip=ue,
                                           **({"upf": upf} if upf else {}))
    _with_facts([lost("192.168.100.7", "imsi-001010000000001"), lost("192.168.100.8", "imsi-001010000000002"),
                 lost("192.168.101.7", "imsi-001010000000009", upf="aether-upf2/upf-0")])
    assert remediation._same_deletion("imsi-001010000000001") == ["imsi-001010000000002"]   # same UPF only


def test_a_new_upf_inherits_the_primary_s_pfcp_read_timeout():
    from TossiANAF_core import scaleops
    real = scaleops._sh
    try:
        scaleops._sh = lambda cmd: '{\n  // PFCP\n  "read_timeout": 300,\n  "cpiface": {"hostname": "upf"}\n}'
        assert scaleops._read_timeout("aether-5gc") == 300
        scaleops._sh = lambda cmd: '{"cpiface": {}}'
        assert scaleops._read_timeout("aether-5gc") is None
    finally:
        scaleops._sh = real


def test_a_session_only_the_smf_holds_is_its_own_root_not_a_consequence_of_the_drops():
    """Live 2026-10-16 06:08: the master refused the lease — 'consequence of bess-drops' — while the drops ARE the missing
    sessions' packets; both UEs stayed down until the attribution was fixed."""
    from TossiANAF_core import causality
    lost = fact("bess-session:192.168.100.10", False, "upf", "the session exists in the SMF only", cause_measured=True,
                smf_only=True, supi="imsi-001010000000002", ue_ip="192.168.100.10")
    drops = fact("bess-drops", False, "upf", "pdrLookupFail 400")
    restart = fact("restart:pfcp-agent", False, "upf", "pfcp-agent restarted")
    assert not causality._explains(drops, lost) and not causality._explains(restart, lost)
    roots = [r["fact"]["id"] for r in causality.analyze([dict(f) for f in (lost, drops, restart)])["roots"]]
    assert "bess-session:192.168.100.10" in roots
