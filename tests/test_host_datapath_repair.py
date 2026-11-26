# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A host networking setting a reboot wipes is repaired at once (operator 2026-10-16: "remove my N3/N2 routing ... see that
TossiANAF perceives it, how fast, diagnoses, fixes, learns — with clear latency"). Live run 1: the UE-pool return route was
deleted; TossiANAF perceived it after 72 s, investigated a wrong cause with the model for 6 min, and its gate refused the fix
("explains none of the failing services ['hop:upf-uplink-forward']") — the trace had captured N6 on the WAN NIC because it
chose the capture point by the very route that was gone. The harness restored the route after 600 s.
  * the trace captures N6 where the host reaches the UPF's own N6 address, never via the UE pool's route
  * a missing UE-pool route explains the replies that never reach N6
  * a measured break of a host datapath setting is repaired while a gNB is connected, whichever hop the trace blamed
  * the sentinel re-reads those settings every few seconds and dispatches the repair without waiting for the cycle
Run:  python3 -m pytest tests/test_host_datapath_repair.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

from TossiANAF_core import actgate, causality, datapath  # noqa: E402
from TossiANAF_core.model import Diagnosis  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


def _route_gone() -> dict:
    return fact("host-ue-pool-route", False, "infra", "route 192.168.100.0/24 -> none (expected via UPF N6 "
                "192.168.250.3)", fix="fix-ue-pool-route", cause_measured=True)


def test_the_trace_captures_n6_where_the_upf_n6_address_is_not_where_the_pool_route_points():
    seen = []
    saved = (datapath._node, datapath._route_get, datapath._pdr_counters)
    datapath._node = lambda cmd, timeout=25: seen.append(cmd) or ""
    datapath._route_get = lambda ip: {"dev": "access"} if ip == "192.168.252.3" else \
        {"dev": "core"} if ip == "192.168.250.3" else {"dev": "eno1", "gateway": "192.168.1.1"}   # the pool route: gone
    datapath._pdr_counters = lambda pod: {}
    try:
        datapath.trace_uplink({"ue_pool": "192.168.100.0/24", "n3_ip": "192.168.252.3", "n6_ip": "192.168.250.3",
                               "n3_ifname": "access", "n6_ifname": "core", "n3_mac": "aa:bb:cc:dd:ee:ff", "pod": "upf-0"})
    finally:
        datapath._node, datapath._route_get, datapath._pdr_counters = saved
    cmd = next(c for c in seen if "tcpdump" in c)
    assert "tcpdump -ni core -c 400 -nn 'net 192.168.100.0/24'" in cmd and "-ni eno1" not in cmd


def test_a_missing_pool_route_explains_the_replies_that_never_reach_n6():
    ret = fact("hop:downlink-return", False, "external", "0 reply packets to UE 192.168.100.7 came back on core")
    assert causality._explains(_route_gone(), ret)
    roots = [r["fact"]["id"] for r in causality.analyze([_route_gone(), ret])["roots"]]
    assert roots == ["host-ue-pool-route"]


def test_a_measured_host_datapath_break_is_repaired_whichever_hop_the_trace_blamed():
    d = Diagnosis("fact:host-ue-pool-route", "x", 0.95, ["host-ue-pool-route FAILED [high, host ip route]: x"])
    misblamed = fact("hop:upf-uplink-forward", False, "upf", "0 packets from UE left BESS (captured on eno1)")
    gnb = fact("gnb-n2", True, "ran", "gNB connected")
    assert actgate.check(d, [_route_gone(), misblamed, gnb]) == ""                    # live 2026-10-16: refused 10 min
    assert actgate.check(d, [_route_gone(), gnb]) == ""                               # before any UE symptom shows
    assert actgate.check(d, [_route_gone()]) != ""                                    # no gNB, no service: not acted on
    guessed = {**_route_gone(), "cause_measured": False}                              # only a measured break qualifies
    assert "explains none" in actgate.check(d, [guessed, misblamed, gnb])


def test_the_sentinel_dispatches_the_repair_without_waiting_for_the_cycle():
    from TossiANAF_core import config, diagnosis, investigate, perception, remediation, server
    os.environ["SELF_MONITOR_INTERVAL_S"] = "60"            # the full cycle: far slower than the sentinel
    os.environ["TOSSIANAF_SENTINEL_S"] = "0.2"
    began, ran = time.time(), []
    reads = {"n": 0}

    def sentinel():
        reads["n"] += 1
        return [_route_gone()] if reads["n"] >= 3 else []    # broken from the third read on

    def cycle(domain, deep=True):
        time.sleep(30)                                     # a slow perception under load
        return SimpleNamespace(facts=[])
    saved = (perception.perceive, diagnosis.diagnose, remediation.remediate, config.report_action, investigate.start)
    perception.perceive = cycle
    remediation.remediate = lambda d, domain: ran.append((d.fault_id, time.time())) or \
        remediation.RemediationResult(True, reason="fixed")
    config.report_action = lambda *a, **k: None
    investigate.start = lambda domain, facts, r, fid, seed: {"status": "proven", "phase": "finished", "cause": "measured"}
    try:
        server._start_self_monitor(SimpleNamespace(name="infra-agent", sentinel=sentinel))
        deadline = time.time() + 8
        while not ran and time.time() < deadline:
            time.sleep(0.1)
    finally:
        (perception.perceive, diagnosis.diagnose, remediation.remediate, config.report_action,
         investigate.start) = saved
        os.environ.pop("TOSSIANAF_SENTINEL_S", None)
    assert ran and ran[0][0] == "fact:host-ue-pool-route" and ran[0][1] - began < 3     # seconds, not a 30 s cycle


def test_a_past_crash_s_measured_damage_is_repaired_not_filed_as_its_symptom():
    """Live 2026-10-16 18:43: bessd restarted, BESS lost both UEs' sessions (measured); the verdict 'restart:bessd' (a past
    event — nothing to undo) ended 'undetermined, no change on a guess' and nothing repaired the sessions for 6 h."""
    from TossiANAF_core import diagnosis, investigate
    now = time.time()
    crash = fact("restart:bessd", True, "upf", "bessd restarted (exit 139)", finished_at=now - 300)
    lost = [fact(f"bess-session:192.168.100.{i}", False, "upf", "programmed earlier, but bessd restarted — BESS lost "
                 "this session's rules", cause_measured=True, first_failed_at=now - 299, ue_ip=f"192.168.100.{i}")
            for i in (7, 9)]
    s = SimpleNamespace(facts=[dict(crash), *[dict(x) for x in lost]], causal=None)
    ca = causality.analyze(s.facts, now)
    assert [r["fact"]["id"] for r in ca["roots"]] == ["restart:bessd"] and ca["roots"][0]["fact"]["event"]
    s.causal = ca
    real = investigate.start
    investigate.start = lambda domain, facts, r, fid, seed: {"status": "proven", "phase": "finished", "cause": "measured"}
    try:
        out = diagnosis.measured_roots(s, SimpleNamespace(name="tossicore-upf-agent"), skip={"restart:bessd"})
    finally:
        investigate.start = real
    assert sorted(d.fault_id for d in out) == ["fact:bess-session:192.168.100.7", "fact:bess-session:192.168.100.9"]


def test_sessions_lost_to_a_bessd_restart_are_measured_and_repaired_together():
    """The overnight variant: programmed, then bessd restarted, the uplink not forwarded — measured, both UEs one event."""
    from TossiANAF_core import remediation
    from tossicore_upf_agent import bess
    prog = {ue: {"teid": t, "fseid": "1", "ts": "2026-10-16T07:27:25Z"} for ue, t in
            (("192.168.100.7", 2), ("192.168.100.9", 4))}
    sess = [{"imsi": "001010000000002", "ip": "192.168.100.7"}, {"imsi": "001010000000001", "ip": "192.168.100.9"}]
    out = bess._per_ue(list(prog), prog, {}, {}, "none", [], [], "192.168.252.3", "access", "core", 12,
                       "2026-10-16T18:43:37Z", list(prog), {"core": 0, "access": 0}, {"core": False, "access": False},
                       {}, sess)
    lost = [x for x in out if x["id"].startswith("bess-session:")]
    assert all(x["status"] == "fail" and x["cause_measured"] and x["peer"] == "bessd-restart" for x in lost)
    assert {x["supi"] for x in lost} == {"imsi-001010000000002", "imsi-001010000000001"}
    crash = fact("restart:bessd", True, "upf", "bessd restarted", finished_at=lost[0]["flushed_at"] + 1)
    assert not causality._explains({**crash, "event": True, "at": crash["finished_at"]}, lost[0])   # damage = a root
    actgate._XI.update(t=time.time(), facts=[dict(x) for x in lost])
    try:
        assert remediation._same_deletion("imsi-001010000000002") == ["imsi-001010000000001"]  # one repair for both
    finally:
        actgate._XI.update(t=0.0, facts=None)


def test_a_peer_s_stale_copy_never_hides_the_agent_s_own_reading():
    """Live 2026-10-17 demo: infra's own gnb-n2 'ok' and a relayed 'unknown' copy; the copy won and the gate refused."""
    from TossiANAF_core import perception
    own = fact("gnb-n2", True, "ran", "1 gNB holds N2", source="AMF kernel SCTP associations")
    copy = fact("gnb-n2", None, "ran", "no fresh read", source="AMF kernel SCTP associations (via tossicore-upf-agent)")
    copy.update(status="unknown")
    assert [f["status"] for f in perception.dedupe([own, copy])] == ["ok"]
    assert [f["status"] for f in perception.dedupe([copy, own])] == ["ok"]
    d = Diagnosis("fact:host-ue-pool-nat", "x", 0.95, ["host-ue-pool-nat FAILED [high]: MASQUERADE missing"])
    nat = fact("host-ue-pool-nat", False, "infra", "MASQUERADE MISSING", fix="fix-ue-pool-nat", cause_measured=True)
    assert actgate.check(d, [nat, own, copy]) == ""                                   # any ok reading of the gNB counts


def test_a_stuck_routectl_is_repaired_while_only_stale_sessions_fail():
    """Live 2026-10-23: routectl lost bessd at 04:12, BESS's route tables stayed empty 2.6 h. The only failing services
    were sessions of phones that were off; the attached UE was idle — refused: 'explains none of the failing services'."""
    d = Diagnosis("fact:routectl-connected", "x", 0.95, ["routectl-connected FAILED [high, routectl log]: x"])
    rc = fact("routectl-connected", False, "upf", "routectl lost bessd at 04:12:16 — it does not reconnect by itself",
              cause_measured=True, datapath=True)
    stale = fact("bess-session:192.168.64.7", False, "upf", "the SMF holds a session for a UE not on the network")
    gnb = fact("gnb-n2", True, "ran", "gNB connected")
    assert actgate.check(d, [rc, stale, gnb]) == ""
    assert actgate.check(d, [rc, gnb]) == ""                                     # before the first packet dies
    assert "explains none" in actgate.check(d, [{**rc, "cause_measured": False}, stale, gnb])  # not yet stuck: waits
    assert actgate.check(d, [rc]) != ""                                          # no gNB, no UE can use it
