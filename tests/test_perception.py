# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Perception scorecard (offline): each case feeds the REAL perception code synthetic node/pod output and
grades what it perceives — first failing hop + owner, or UNKNOWN — the way AIOpsLab/ITBench grade
localization. No cluster needed. Run:  python3 tests/test_perception.py   (or pytest)
"""
from __future__ import annotations

import datetime as dt
import os
import sys
import json
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"          # local gate tests (the master has tests/test_master.py)
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"          # no gateway in unit tests (production fails closed)
import tempfile  # noqa: E402
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))   # never the pod path

from TossiANAF_core import datapath, diagnosis, gnb_state, model, node_tools, perception, tools  # noqa: E402

N3, N6, UE, GNB, TEID = "192.168.252.3", "192.168.250.3", "192.168.100.11", "192.168.1.119", 203
UPF_MAC, HOST_MAC = "5e:93:0d:92:cf:e5", "e6:ca:9e:94:b1:3a"
F = {"pod": "upf-0", "ue_pool": "192.168.100.0/24", "n3_ip": N3, "n3_mac": UPF_MAC, "n3_ifname": "access",
     "n3_prefix": 24, "n6_ip": N6, "n6_mac": "b2:94:49:9f:8d:f8", "n6_ifname": "core", "n6_prefix": 24}
HOST_ADDRS = ('[{"ifname": "eno1", "addr_info": [{"local": "192.168.1.113", "prefixlen": 24}]},'
              ' {"ifname": "access", "addr_info": [{"local": "192.168.252.1", "prefixlen": 24}]},'
              ' {"ifname": "core", "addr_info": [{"local": "192.168.250.1", "prefixlen": 24}]}]')


# --------------------------------------------------------------------------- synthetic packets
def _ip(a: str) -> bytes:
    return bytes(int(x) for x in a.split("."))


def _mac(m: str) -> bytes:
    return bytes.fromhex(m.replace(":", ""))


def _ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    ln = 20 + len(payload)
    return (bytes([0x45, 0, ln >> 8, ln & 0xFF, 0, 0, 0, 0, 64, proto, 0, 0]) + _ip(src) + _ip(dst) + payload)


def gtpu(src: str, dst: str, teid: int, inner_src: str, inner_dst: str, dst_mac=UPF_MAC, psc=True) -> bytes:
    inner = _ipv4(inner_src, inner_dst, 17, bytes(8) + b"q" * 12)
    ext = bytes([0, 0, 0, 0x85, 1, 0x01, 0x01, 0]) if psc else b""   # seq/npdu/next=PSC, PSC(len1, next 0)
    g = bytes([0x34 if psc else 0x30, 0xFF]) + (len(ext) + len(inner)).to_bytes(2, "big") + teid.to_bytes(4, "big")
    udp = (2152).to_bytes(2, "big") * 2 + (8 + len(g) + len(ext) + len(inner)).to_bytes(2, "big") + b"\0\0"
    return _mac(dst_mac) + _mac(HOST_MAC) + b"\x08\x00" + _ipv4(src, dst, 17, udp + g + ext + inner)


def dump(*frames: bytes) -> str:
    """render frames the way `tcpdump -xx` prints them"""
    out = []
    for i, b in enumerate(frames):
        out.append(f"15:20:0{i % 10}.000000 IP x > y: UDP, length {len(b)}")
        for o in range(0, len(b), 16):
            c = b[o:o + 16]
            out.append(f"\t0x{o:04x}:  " + " ".join(c[j:j + 2].hex() for j in range(0, len(c), 2)))
    return "\n".join(out)


UL = gtpu(GNB, N3, TEID, UE, "8.8.8.8")
DL = gtpu(N3, GNB, 0x55, "8.8.8.8", UE, dst_mac=HOST_MAC)
N6_UP = f"15:20:01.0 IP {UE}.40000 > 8.8.8.8.53: UDP, length 30"
N6_DN = f"15:20:01.1 IP 8.8.8.8.53 > {UE}.40000: UDP, length 60"
NAT = "  {n}  900 MASQUERADE  all  --  *  eno1  192.168.100.0/24  0.0.0.0/0"


def run_trace(n3=(UL, DL), pacc=(UL, DL), pcore=(N6_UP, N6_DN), n6=(N6_UP, N6_DN), nat=(10, 12),
              pdr=((5, 0), (9, 0)), pacc_raw=None, logged=None, bess_rx=(None, None)):
    """drive trace_uplink with canned captures (host N3, pod access, pod core, host N6); pdr = unscoped counters"""
    raw = (f"===N3===\n{dump(*n3)}\n===PACC===\n{pacc_raw if pacc_raw is not None else dump(*pacc)}\n"
           f"===PCORE===\n" + ("NO-UPF-NETNS" if pacc_raw == "NO-UPF-NETNS" else "\n".join(pcore)) +
           "\n===N6===\n" + "\n".join(n6) + f"\n===NAT0===\n{NAT.format(n=nat[0])}\n===NAT1===\n{NAT.format(n=nat[1])}")
    it = iter([{"pdr_match": m, "pdr_miss": x} for m, x in pdr])
    datapath._route_get = lambda ip: {"dev": "access" if ip == N3 else "core"}
    datapath._node = lambda cmd, timeout=25: raw
    datapath._pdr_counters = lambda pod: next(it)
    rx, keep = iter(bess_rx), datapath._bess_rx
    datapath._bess_rx = lambda pod, side: next(rx, None)
    datapath.latest_session = lambda f: logged or {"teid": TEID, "ue_ip": UE, "ts": "t"}
    try:
        return datapath.trace_uplink(dict(F))
    finally:
        datapath._bess_rx = keep                     # never leaks into the next test


def first(tr):
    return (tr["first_failure"], tr["owner"]) if not tr["inconclusive"] else ("UNKNOWN", None)


def hop(tr, name):
    return next(h for h in tr["hops"] if h["hop"] == name)


# --------------------------------------------------------------------------- cases
def test_fact_rules():
    assert model.fact("x", True, "infra", "e", source="s")["status"] == "unknown"           # no scope, no OK
    assert model.fact("x", False, "infra", "e", source="s", scope="y", confidence="low", fix="f")["fix"] is None
    assert model.fact("x", False, "infra", "e", source="s", scope="y", fix="f")["fix"] == "f"
    s = model.Signals()
    assert s.health() == "unknown"                                                        # silence != health
    s.facts = [model.fact("a", True, "i", "e", source="s", scope="y")]
    assert s.health() == "ok"
    s.facts[0]["collected_at"] -= 10_000
    assert s.health() == "unknown"                                                        # stale != health
    s.facts.append(model.fact("b", False, "i", "e", source="s", scope="y"))
    assert s.health() == "fail"


def test_parse_gtpu_with_psc():
    fr = datapath._parse_frames(dump(UL))[0]
    assert (fr["teid"], fr["inner_src"], fr["inner_dst"], fr["dst"]) == (TEID, UE, "8.8.8.8", N3)
    fr = datapath._parse_frames(dump(gtpu(GNB, N3, 7, UE, "1.1.1.1", psc=False)))[0]
    assert (fr["teid"], fr["inner_src"]) == (7, UE)


def test_c01_no_fault_control():
    tr = run_trace()
    assert first(tr) == (None, None), tr
    assert all(h["ok"] for h in tr["hops"]) and len(tr["hops"]) == 10


def test_c02_noise_only_control():
    other = gtpu(GNB, N3, 9, "192.168.101.5", "10.0.0.1")
    assert first(run_trace(n3=(other,), pacc=(other,), pcore=(), n6=())) == ("UNKNOWN", None)


def test_c03_nic_mismatch_ingress_never_arrives():
    tr = run_trace(n3=(UL,) * 3, pacc=(), pcore=(), n6=())
    assert first(tr) == ("upf-ingress", "infra")
    assert hop(tr, "upf-uplink-forward")["status"] == "unknown"                         # BESS is not blamed


def test_c03d_a_lone_frame_the_pod_capture_missed_is_no_verdict():
    """Live 2026-10-17: '0 of 1 session frames arrived on the UPF pod's own access' while both UEs had 0 % loss — the
    capture inside the pod starts after the host's and missed the lone frame; ue-internet read FAIL."""
    tr = run_trace(n3=(UL, DL), pacc=())            # the frame went through (N6 saw it, the reply came back)
    # 2026-10-21: the UE's packet leaving the UPF proves it entered — a verdict, not just "no verdict"
    assert hop(tr, "upf-ingress")["status"] == "ok" and "so they entered it" in hop(tr, "upf-ingress")["evidence"]
    assert tr["first_failure"] is None
    tr = run_trace(n3=(UL, DL), pacc=(), pcore=(), n6=())      # nothing seen leaving: still too few to judge
    assert hop(tr, "upf-ingress")["status"] == "unknown" and "too few frames" in hop(tr, "upf-ingress")["evidence"]


def test_c03e_one_of_two_frames_is_no_verdict():
    """Live 2026-10-17 (1.23): '1 of 2 session frames arrived — partial' while both soft UEs passed their data check;
    ue-internet read FAIL and the infra agent spent 123 s of LLM investigation on it. Too few frames: no verdict."""
    tr = run_trace(n3=(UL, UL, DL), pacc=(UL,))
    assert hop(tr, "upf-ingress")["status"] == "ok" and "so they entered it" in hop(tr, "upf-ingress")["evidence"]
    assert tr["first_failure"] is None


def test_c03g_many_frames_the_pod_capture_missed_are_fine_when_they_leave_the_upf():
    """Live 2026-10-21: '1 of 7 session frames arrived — partial' while the phone browsed: 'served' went false."""
    tr = run_trace(n3=(UL,) * 7 + (DL,), pacc=(UL,))
    assert hop(tr, "upf-ingress")["status"] == "ok" and tr["first_failure"] is None


def test_c03f_every_frame_of_a_few_arriving_is_ok():
    tr = run_trace(n3=(UL, UL, DL), pacc=(UL, UL))
    assert hop(tr, "upf-ingress")["status"] == "ok"


def test_c03c_stray_frame_is_not_a_working_path():
    tr = run_trace(n3=(UL,) * 10 + (DL,), pacc=(UL,), pcore=(), n6=())       # 1 of 10 leaked in via switch flood
    assert first(tr) == ("upf-ingress", "infra") and "partial" in hop(tr, "upf-ingress")["evidence"]


def test_c03b_unobservable_upf_never_blames_bess():
    # yesterday's misconception: nothing observed inside the UPF + unscoped "pdrLookup missed" from LAN
    # noise must NOT produce a UPF/PDR fault
    tr = run_trace(pacc_raw="NO-UPF-NETNS", n6=(), nat=(10, 10), pdr=((0, 0), (0, 10)))
    assert hop(tr, "upf-ingress")["status"] == "unknown" and hop(tr, "upf-uplink-forward")["status"] == "unknown"
    assert hop(tr, "n6-to-host")["status"] == "unknown" and "not proven" in hop(tr, "n6-to-host")["evidence"]
    assert tr["first_failure"] is None


def test_c04_stale_mac_on_host():
    bad = gtpu(GNB, N3, TEID, UE, "8.8.8.8", dst_mac="02:2a:37:0e:b3:81")
    assert first(run_trace(n3=(bad,), pacc=())) == ("l2-to-upf", "infra")


def test_c08_pdr_miss_inside_upf():
    tr = run_trace(pacc=(UL,), pcore=(), n6=(), nat=(10, 10), pdr=((5, 0), (5, 7)))
    assert first(tr) == ("upf-uplink-forward", "upf")
    assert "pdrLookup matched 0 " in hop(tr, "upf-uplink-forward")["evidence"]


def test_c08b_non_pdr_drop_inside_upf():
    tr = run_trace(pacc=(UL,), pcore=(), n6=(), nat=(10, 10), pdr=((5, 0), (9, 0)))
    assert first(tr) == ("upf-uplink-forward", "upf")
    assert "pdrLookup matched 4 " in hop(tr, "upf-uplink-forward")["evidence"]


def test_c08c_bess_forwards_but_host_never_gets_n6():
    assert first(run_trace(n6=(), nat=(10, 10))) == ("n6-to-host", "infra")


def test_c06_nat_missing():
    # no translation: the counter does not move AND no reply comes back to the UE's address
    assert first(run_trace(nat=(10, 10), n6=(N6_UP,), pcore=(N6_UP,))) == ("nat-out", "infra")


def test_c06b_an_established_flow_is_translated_without_counting():
    # the nat table counts a flow's first packet only: a UE's running ping does not move it, its replies prove NAT
    # works (live 2026-10-16: 4505->4505 while both UEs browsed — ue-internet flickered to fail)
    assert first(run_trace(nat=(10, 10))) is None or first(run_trace(nat=(10, 10)))[0] != "nat-out"


def test_c11_downlink_never_returns():
    assert first(run_trace(n6=(N6_UP,), pcore=(N6_UP,))) == ("downlink-return", "external")


def test_c11b_downlink_dropped_in_upf():
    assert first(run_trace(pacc=(UL,), n3=(UL,))) == ("upf-downlink-forward", "upf")


def test_c11c_replies_never_reach_the_upf_pod():
    assert first(run_trace(pcore=(N6_UP,))) == ("downlink-into-upf", "infra")


def test_c11e_a_pmd_port_the_pod_capture_cannot_see_is_judged_by_bess_s_own_counter():
    """Live 2026-11-14: BESS's driver took the core port's packets before the kernel; the capture inside the pod read 0,
    the fault went to the host, and the hop that dropped every downlink packet (no route to a gNB on another server)
    was never evaluated."""
    tr = run_trace(pcore=(N6_UP,), pacc=(UL,), n3=(UL,), bess_rx=(103_679, 103_692))
    assert hop(tr, "downlink-into-upf")["status"] == "ok" and "received 13 packets" in hop(tr, "downlink-into-upf")["evidence"]
    assert first(tr) == ("upf-downlink-forward", "upf")
    assert first(run_trace(pcore=(N6_UP,), pacc=(UL,), n3=(UL,), bess_rx=(500, 500))) == ("downlink-into-upf", "infra")


def test_c11d_bess_sends_downlink_but_host_never_sees_it():
    assert first(run_trace(n3=(UL,))) == ("downlink-to-gnb", "infra")


def test_c12_idle_ue_is_unknown_not_healthy():
    tr = run_trace(n3=(), pacc=(), pcore=(), n6=())
    assert first(tr) == ("UNKNOWN", None)
    s = model.Signals(facts=tr["hops"], service_active=True)
    assert s.health() == "unknown" and diagnosis._core_impacted(s)                      # blocks "benign"


def test_session_from_wire_not_log_window():
    tr = run_trace(logged={"teid": 111, "ue_ip": "192.168.100.99", "ts": "old"})
    assert (tr["session"]["teid"], tr["session"]["ue_ip"]) == (TEID, UE)
    assert "differs" in tr["hops"][0]["evidence"] and first(tr) == (None, None)


def test_pod_netns_found_by_netlink_not_sysfs():
    cmd = datapath._pod_netns_cmd("access", UPF_MAC)
    assert "ip -br link show dev access" in cmd and "/sys/class/net" not in cmd


# --------------------------------------------------------------------------- UPF agent: BESS per session
def _mods(pdr_ok, pdr_fail):
    return ("  pdrLookup::WildcardMatch(8 fields, 4 rules)\n    Output gates:\n"
            f"      1: batches 1 packets {pdr_ok} -> 0:gtpuDecap\n      2: batches 1 packets {pdr_fail} -> 0:pdrLookupFail\n"
            "  pdrLookupFail::Sink()\n  gtpuDecap::GtpuDecap()\n")


def _bess(programmed, acc_frames, core_lines, fail_delta):
    from tossicore_upf_agent import bess
    raw = (f"===M0===\n{_mods(10, 5)}===A===\n{dump(*acc_frames)}\n===C===\n" + "\n".join(core_lines)
           + f"\n===M1===\n{_mods(10, 5 + fail_delta)}")
    tools._pod_exec = lambda *a, **k: raw
    return {f["id"]: f for f in bess.session_view("upf-0", dict(F), programmed)}


def test_bess_session_view_teid_mismatch_is_named():
    f = _bess({UE: {"teid": 5, "fseid": "9", "ts": "t"}}, [UL, UL], [], 2)
    assert f[f"bess-session:{UE}"]["status"] == "fail" and "misses pdrLookup" in f[f"bess-session:{UE}"]["evidence"]


def test_bess_session_view_locates_the_dropping_module():
    f = _bess({UE: {"teid": TEID, "fseid": "9", "ts": "t"}}, [UL, UL, UL], [], 3)
    up = f[f"bess-uplink:{UE}"]
    assert up["status"] == "fail" and "pdrLookup:gate2->pdrLookupFail" in up["evidence"] and "exact match" in up["evidence"]
    assert f[f"bess-session:{UE}"]["status"] == "ok"


def test_bess_session_view_forwarding_and_idle():
    f = _bess({UE: {"teid": TEID, "fseid": "9", "ts": "t"}}, [UL, DL], [N6_UP, N6_DN], 0)
    assert f[f"bess-uplink:{UE}"]["status"] == "ok" and f[f"bess-downlink:{UE}"]["status"] == "ok"
    from tossicore_upf_agent import bess
    tools._pod_exec = lambda *a, **k: f"===M0===\n{_mods(1, 1)}===A===\n\n===C===\n\n===M1===\n{_mods(1, 5)}"
    f = {x["id"]: x for x in bess.session_view("upf-0", dict(F), {UE: {"teid": TEID, "fseid": "9", "ts": "t"}}, [UE])}
    assert f[f"bess-uplink:{UE}"]["status"] == "n/a"                    # nothing reached BESS: not a BESS fault


def test_bess_session_view_keeps_only_smf_active_sessions():
    from tossicore_upf_agent import bess
    raw = f"===M0===\n{_mods(1, 1)}===A===\n\n===C===\n\n===M1===\n{_mods(1, 1)}"
    tools._pod_exec = lambda *a, **k: raw
    prog = {UE: {"teid": TEID, "fseid": "9", "ts": "t"}, "192.168.101.9": {"teid": 7, "fseid": "8", "ts": "old"}}
    f = {x["id"]: x for x in bess.session_view("upf-0", dict(F), prog, active=[UE, "192.168.100.50"])}
    assert f"bess-session:{UE}" in f and "bess-session:192.168.101.9" not in f            # stale add dropped
    assert f["bess-session:192.168.100.50"]["status"] == "fail"                          # SMF session never programmed


def test_bess_drops_are_a_signal_with_the_tunnel_evidence():
    f = _bess({}, [UL, UL], [], 2)                       # nothing programmed; the UE sends; pdrLookup drops them
    d = f["bess-drops"]
    assert d["status"] == "fail" and d["orphan_teids"] == [TEID] and "NO session in BESS" in d["evidence"]
    f = _bess({UE: {"teid": TEID, "fseid": "9", "ts": "t"}}, [UL], [N6_UP], 0)
    assert f["bess-drops"]["status"] == "ok"             # nothing dropped: no signal


def test_bess_session_lost_when_bessd_restarted_after_programming():
    from tossicore_upf_agent import bess
    raw = f"===M0===\n{_mods(1, 1)}===A===\n{dump(UL, UL)}\n===C===\n\n===M1===\n{_mods(1, 3)}"
    tools._pod_exec = lambda *a, **k: raw
    prog = {UE: {"teid": TEID, "fseid": "9", "ts": "2026-09-25T04:56:02.959Z"}}
    f = {x["id"]: x for x in bess.session_view("upf-0", dict(F), prog, [UE], "2026-09-25T04:56:20Z")}
    assert f[f"bess-session:{UE}"]["status"] == "fail" and "BESS lost this session" in f[f"bess-session:{UE}"]["evidence"]
    f = {x["id"]: x for x in bess.session_view("upf-0", dict(F), prog, [UE], "2026-09-25T03:28:26Z")}
    assert f[f"bess-session:{UE}"]["status"] == "ok"                     # programmed after bessd started


def _iso(off):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=off)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_recent_container_crash_is_a_fact_with_its_trigger():
    from TossiANAF_core import restarts
    from tossicore_upf_agent import domain as upf, live
    fin = _iso(-60)
    pods = [{"metadata": {"name": "upf-0"}, "status": {"containerStatuses": [
        {"name": "bessd", "restartCount": 2, "state": {"running": {"startedAt": _iso(-45)}},
         "lastState": {"terminated": {"reason": "Error", "exitCode": 1, "finishedAt": fin}}},
        {"name": "routectl", "restartCount": 0}]}}]
    restarts.fetch = lambda kind: pods
    tools._kubectl = lambda args, timeout=30: "F0925 04:56:17.852607 19674 debug.cc:407] A critical error has occured. " \
                                              "Aborting...\nSignal: 11 (Segmentation fault), si_code: 128"
    t_fin = restarts._epoch(fin)
    live.SOURCES["pfcp-agent"].state["events"] = [(t_fin - 1.0, "session-add"), (t_fin - 0.3, "session-release")]
    f = {x["id"]: x for x in upf._restart_facts(model.Signals(probes={"datapath_pod": "upf-0"}))}
    ev = f["restart:bessd"]["evidence"]
    assert f["restart:bessd"]["status"] == "fail" and "Segmentation fault" in ev and "session-release -0.3s" in ev
    assert f["restart:routectl"]["status"] == "ok" and "never restarted" in f["restart:routectl"]["evidence"]


def test_rollout_flapping_is_a_fact():
    from TossiANAF_core import restarts
    rs = [{"metadata": {"creationTimestamp": _iso(-o), "ownerReferences": [{"kind": "Deployment", "name": "upf-adapter"}]}}
          for o in (3000, 2000, 1000, 100)] + \
         [{"metadata": {"creationTimestamp": _iso(-500), "ownerReferences": [{"kind": "Deployment", "name": "amf"}]}}]
    f = {x["id"]: x for x in restarts.rollout_facts(rs, "cp")}
    assert f["rollouts:upf-adapter"]["status"] == "fail" and "FLAPPING" in f["rollouts:upf-adapter"]["evidence"]
    assert f["rollouts:amf"]["status"] == "ok"


def test_bess_routes_only_count_after_bessd_start_and_routectl_disconnect():
    from TossiANAF_core.livelog import Source
    from tossicore_upf_agent import live
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    r = live.SOURCES["routectl"]
    _feed(r, [(-600, "2026-09-25 00:00:00,000 INFO Route entry 172.20.0.0/16 added to accessRoutes"),
              (-600, "2026-09-25 00:00:00,000 INFO Route entry 0.0.0.0/0 added to coreRoutes"),
              (-100, "pybess.bess.BESS.APIError: BESS daemon not connected"),
              (-5, "2026-09-25 00:00:09,000 INFO Missing ARP entries: []")])
    bessd_started = time.time() - 120                       # routes were added BEFORE bessd's restart
    f = {x["id"]: x for x in live.facts(bessd_started)}
    assert f["bess-access-routes"]["status"] == "fail" and "EMPTY" in f["bess-access-routes"]["evidence"]
    assert f["bess-core-routes"]["status"] == "fail" and f["routectl-connected"]["status"] == "fail"
    f = {x["id"]: x for x in live.facts(time.time() - 3600)}     # bessd older than the adds: routes are real
    assert f["bess-access-routes"]["status"] == "ok"


def test_pfcp_session_rejects_are_a_fact():
    from TossiANAF_core.livelog import Source
    from tossicore_upf_agent import live
    p = live.SOURCES["pfcp-agent"] = Source("pfcp-agent", lambda: None, "pfcp-agent", live.SOURCES["pfcp-agent"].handler, sbi=False)
    _feed(p, [(-20, "2026-09-25T04:59:11.502Z\tERROR\tpfcpiface/messages.go:142\terror handling PFCP message type "
                    "Session Establishment Request, from: 10.42.0.13:8805, nodeID: , error: Error during Process: no "
                    "association found\t{}")])
    f = {x["id"]: x for x in live.facts()}
    assert f["pfcp-session-rejects"]["status"] == "fail" and f["pfcp-session-rejects"]["owner"] == "cp"
    assert "no association" in f["pfcp-session-rejects"]["evidence"]


def test_adapter_restart_follows_the_operator_rule():
    from infra_agent import domain as infra
    now = time.time()
    def facts(gnb_ok, fail_at, cause="data path error: UPF not associated in DataPath"):
        return model.Signals(facts=[
            model.fact("gnb-n2", gnb_ok, "ran", "e", source="s", scope="y"),
            model.fact("pdu:001", False, "cp", f"FAILED: {cause}", source="SMF log", scope="y", at=fail_at, cause=cause)])
    def run(adapter_age, gnb_ok=True, fail_ago=30, cause="data path error: UPF not associated in DataPath"):
        infra._adapter_started = lambda: now - adapter_age
        s = facts(gnb_ok, now - fail_ago, cause)
        return infra._upf_not_associated(s).score, infra._upf_not_associated_persists(s).score
    assert run(3600) == (0.95, 0.0)                     # gNB up, fresh failure after a settled, old adapter
    assert run(3600, gnb_ok=False) == (0.0, 0.0)        # no gNB -> never
    assert run(3600, fail_ago=600) == (0.0, 0.0)        # not a fresh attempt
    assert run(3600, cause="pfcp establishment failure") == (0.0, 0.0)   # not this error
    assert run(20, fail_ago=10) == (0.0, 0.0)           # failure predates the adapter settling
    assert run(300, fail_ago=30) == (0.0, 0.9)          # restarted 5 min ago and still failing -> reasoning


def test_bess_session_view_without_smf_list_judges_only_live_traffic():
    from tossicore_upf_agent import bess
    raw = f"===M0===\n{_mods(1, 1)}===A===\n{dump(UL)}\n===C===\n\n===M1===\n{_mods(1, 2)}"
    tools._pod_exec = lambda *a, **k: raw
    prog = {UE: {"teid": TEID, "fseid": "9", "ts": "t"}, "192.168.101.9": {"teid": 7, "fseid": "8", "ts": "t"}}
    f = {x["id"]: x for x in bess.session_view("upf-0", dict(F), prog, None)}
    assert f"bess-session:{UE}" in f and "bess-session:192.168.101.9" not in f


def test_bess_session_live_and_programmed_but_not_in_smf_list_is_ok():
    # the internet DNN's UE IPs are allocated by the UPF: the SMF log never names them, so its list lacks them
    from tossicore_upf_agent import bess
    raw = f"===M0===\n{_mods(1, 1)}===A===\n{dump(UL)}\n===C===\n\n===M1===\n{_mods(1, 2)}"
    tools._pod_exec = lambda *a, **k: raw
    prog = {UE: {"teid": TEID, "fseid": "9", "ts": "t"}}
    f = {x["id"]: x for x in bess.session_view("upf-0", dict(F), prog, active=["192.168.101.9"])}
    assert f[f"bess-session:{UE}"]["status"] == "ok" and "never programmed" not in f[f"bess-session:{UE}"]["evidence"]


# --------------------------------------------------------------------------- L2 adjacency invariant
def _links(host_parent="enp24s0f0", host_kind="macvlan", host_mode="bridge"):
    return {"eno1": {"ifindex": 4, "ifname": "eno1"}, "enp24s0f0": {"ifindex": 2, "ifname": "enp24s0f0"},
            "access": {"ifindex": 9, "ifname": "access", "link": host_parent if host_kind == "macvlan" else None,
                       "linkinfo": {"info_kind": host_kind, "info_data": {"mode": host_mode}}}}


def _adj(pod_parent_index, links, pod_kind="macvlan", pod_mode="bridge", declared=None):
    f = {**F, "n3_kind": pod_kind, "n3_mode": pod_mode, "n3_parent_index": pod_parent_index,
         "n3_nad": "aether-5gc/access-net"}
    datapath._declared_masters = lambda nads: {"aether-5gc/access-net": declared} if declared else {}
    return datapath._adjacency(f, "n3", links, "access")


def test_c03_adjacency_invariant():
    bad = _adj(4, _links())                                   # pod on eno1, host macvlan on enp24s0f0
    assert bad["status"] == "fail" and bad["fix"] == "fix-upf-l2-adjacency" and bad["target_parent"] == "enp24s0f0"
    assert _adj(2, _links())["status"] == "ok"                # same NIC, both bridge
    assert _adj(2, _links(host_mode="private"))["status"] == "fail"
    assert _adj(2, _links(host_kind="physical"))["status"] == "fail"
    assert _adj(99, _links())["status"] == "unknown"          # parent not resolvable
    assert _adj(2, _links(), pod_kind=None) is None           # DPDK VF / not macvlan: not applicable
    drift = _adj(4, _links(), declared="enp24s0f0")           # the live attachment left the deployed NIC
    assert drift["status"] == "fail" and "drifted" in drift["evidence"] and drift["declared_parent"] == "enp24s0f0"


def test_adjacency_fixer_restores_the_deployed_nic_fixes_the_host_side_and_never_moves_the_upf_onto_the_host():
    """Live 2026-10-29: the old repair made the UPF's N3 a macvlan child of the host's own NIC (enp101s0f3v0) — which
    its own check calls impossible — and was killed before it could verify. Now: a drifted attachment goes back to the
    NIC its Helm release declares; a competing host address in the UPF's subnet is removed; nothing else."""
    import json as _j
    nadcfg = _j.dumps({"spec": {"config": _j.dumps({"type": "macvlan", "master": "eno1"})}})

    def pods(users):
        return _j.dumps({"items": [{"metadata": {"name": u, "annotations": {
            "k8s.v1.cni.cncf.io/network-status": '[{"name":"aether-5gc/access-net"}]'}}} for u in users]})

    def run(inv, users=("upf-0",)):
        datapath.check_invariants = lambda f=None, fresh=False: inv
        datapath._hk = lambda args, timeout=40, stdin=None: nadcfg if "network-attachment-definitions" in args else pods(users)
        return datapath.fix_upf_l2_adjacency(dry=True)
    drift = {"id": "l2-adjacency-n3", "ok": False, "nad": "aether-5gc/access-net", "pod": "upf-0",
             "pod_parent": "eno1", "declared_parent": "enp24s0f0", "target_parent": "eno1", "evidence": "drifted"}
    shared = {"id": "host-subnet-shared-n3", "ok": False, "keep": ["access", "192.168.252.1"],
              "drop": [["enp101s0f3v0", "192.168.252.1"]], "prefix": 24, "evidence": "2 host interfaces"}
    ok, plan = run([drift, shared])
    assert ok and "master eno1 -> enp24s0f0 (as deployed)" in plan and "recreate pod upf-0" in plan
    assert "ip addr del 192.168.252.1/24 dev enp101s0f3v0" in plan
    # the host's subnet on a plain NIC, the UPF where it was deployed: the UPF is NOT moved onto the host's NIC
    plain = {"id": "l2-adjacency-n3", "ok": False, "nad": "aether-5gc/access-net", "pod": "upf-0",
             "pod_parent": "enp24s0f0", "declared_parent": "enp24s0f0", "target_parent": "enp101s0f3v0",
             "evidence": "the host's UPF n3 subnet is on enp101s0f3v0, which is not a macvlan"}
    ok, why = run([plain])
    assert not ok and "no safe repair" in why and "enp101s0f3v0" not in why.split("—")[-1]
    ok, why = run([drift], users=("upf-0", "other-pod"))
    assert not ok and "also used by" in why                                     # another pod uses the attachment


# --------------------------------------------------------------------------- host invariants
def _invariants(neigh_mac=UPF_MAC, pool_gw=N6, nat=True, fwd="1", broken_route=False, addrs=HOST_ADDRS):
    def node(cmd, timeout=25):
        if cmd.startswith("ip -j -d link"):
            return "[]"
        if cmd.startswith("ip -j -4 addr"):
            return addrs
        if cmd.startswith("ip -j route get"):
            return '[{"dev": "%s"}]' % ("access" if N3 in cmd else "core" if N6 in cmd else "eno1")
        if cmd.startswith("ip -j neigh"):
            ip = cmd.split()[-1]
            mac = neigh_mac if ip == N3 else F["n6_mac"]
            return '[{"dst": "%s", "dev": "%s", "lladdr": "%s", "state": ["PERMANENT"]}]' % (
                ip, "access" if ip == N3 else "core", mac)
        if cmd.startswith("ip -j route show"):
            return '[{"dst": "192.168.100.0/24", "gateway": "%s", "dev": "core"}]' % pool_gw
        if cmd.startswith("iptables -t nat -S"):
            return "-A POSTROUTING -s 192.168.100.0/24 -o eno1 -j MASQUERADE" if nat else "-P POSTROUTING ACCEPT"
        if cmd.startswith("sysctl"):
            return fwd
        return ""
    datapath._node = node
    datapath._route_get = lambda ip: ({"dev": "eno1", "gateway": "192.168.1.1"} if broken_route and ip in (N3, N6)
                                      else {"dev": "access" if ip == N3 else "core" if ip == N6 else "eno1"})
    return {i["id"]: i for i in datapath._check_invariants(dict(F))}


def test_c04_c05_c06_c07_host_invariants():
    assert all(i["status"] == "ok" for i in _invariants().values())
    assert _invariants(neigh_mac="02:2a:37:0e:b3:81")["host-neighbor-n3"]["fix"] == "fix-upf-neighbor"
    assert _invariants(pool_gw="10.0.0.1")["host-ue-pool-route"]["status"] == "fail"
    assert _invariants(nat=False)["host-ue-pool-nat"]["status"] == "fail"
    assert _invariants(fwd="0")["host-ip-forward"]["status"] == "fail"
    assert _invariants(fwd="")["host-ip-forward"]["status"] == "unknown"


def test_a_broken_host_invariant_measured_its_own_cause():
    """Live 2026-10-16: the deleted UE-pool route was named right, then a model investigation chased a 'locked BESS module'
    for minutes. A host invariant reads the one setting it reports: failing, its cause is measured."""
    broken = _invariants(pool_gw="10.0.0.1")["host-ue-pool-route"]
    assert broken["status"] == "fail" and broken["cause_measured"] and broken["fix"] == "fix-ue-pool-route"
    assert _invariants(nat=False)["host-ue-pool-nat"]["cause_measured"]
    assert not any(f.get("cause_measured") for f in _invariants().values())          # healthy: nothing measured broken


# --------------------------------------------------------------------------- N2 / N4 liveness
def test_c09_pfcp_association_names_the_silent_side():
    def pf(req, resp):
        tools.prom_query = lambda q: req if "Request" in q else resp
        f = perception._pfcp_fact()
        return f["status"], f["owner"]
    assert pf(None, None) == ("unknown", "cp")
    assert pf(0.0, 0.0) == ("fail", "cp")          # SMF sends no heartbeats
    assert pf(18.0, 0.0) == ("fail", "upf")        # UPF does not answer
    assert pf(18.0, 18.0) == ("ok", "upf")


def test_c10_gnb_n2_from_kernel_truth_only():
    def g(t, gnbs=()):
        gnb_state.truth_connected = lambda: t
        gnb_state.connected_gnbs = lambda: list(gnbs)
        return perception._gnb_fact()["status"]
    assert g(None) == "unknown"                    # no fresh kernel read: not guessed from logs/metrics
    assert g(False) == "fail"
    assert g(True, [{"ran": "ocucp01", "addr": "192.168.1.119"}]) == "ok"


def test_c09b_n4_reassociation_loop():
    from tossicore_cp_agent import domain as cp
    def n4(log):
        tools.pod_name = lambda sub: "smf-0"
        tools._kubectl = lambda args, timeout=30: log
        sig = model.Signals(kpis={"n4_association_stable": cp.n4_association_stable()})
        return cp._facts(sig)[0]["status"]
    loop = "\n".join(["sent PFCP Association Request to NodeID[10.43.226.52]",
                       "PFCP Heartbeat Response, upf recovery timestamp changed"] * 3)
    assert n4(loop) == "fail"
    assert n4("sent PFCP Association Request to NodeID[x]\nheartbeat ok") == "ok"      # one setup settles
    assert n4("some lines\n[stderr] error: pods is forbidden") == "unknown"           # failed read != stable


def test_c13_intent_drift_smf_upf_adapter():
    from tossicore_cp_agent import domain as cp
    def drift(intent, cfg):
        cp.INTENT_UPF_ADAPTER = intent
        tools._kubectl = lambda args, timeout=30: cfg
        f = cp._intent_facts()
        return f[0]["status"] if f else None
    assert drift("false", "configuration:\n  enableUPFAdapter: true\n") == "fail"      # reinstall reverted it
    assert drift("false", "configuration:\n  enableUPFAdapter: false\n") == "ok"
    assert drift("false", "x\n[stderr] forbidden") == "unknown"
    assert drift("", "enableUPFAdapter: true") is None                                   # no intent declared


def test_c14_no_gnb_is_not_tai_evidence():
    from tossicore_cp_agent import domain as cp
    s = model.Signals(kpis={"connected_gnb_count": model.Kpi("connected_gnb_count", 0.0, False)})
    assert cp._f1(s).score == 0.0                     # a stopped gNB says nothing about served TAIs


def test_c15_host_subnet_route_deleted():
    inv = _invariants(broken_route=True)                   # what the LLM's `ip route del` left behind
    r = inv["host-upf-route-n3"]
    assert r["status"] == "fail" and r["fix"] == "fix-upf-subnet-route" and r["dev"] == "access"
    assert "connected route missing" in r["evidence"]
    assert inv["host-neighbor-n3"]["status"] == "ok"      # neighbours still judged on access, not the bad route
    assert _invariants()["host-upf-route-n3"]["status"] == "ok"
    no_if = _invariants(addrs='[{"ifname": "eno1", "addr_info": [{"local": "192.168.1.113", "prefixlen": 24}]}]')
    assert no_if["host-upf-route-n3"]["status"] == "fail" and no_if["host-upf-route-n3"]["fix"] is None


# --------------------------------------------------------------------------- master judge
def test_judge_orders_by_dependency_and_names_owner():
    from master_agent import judge
    t = 1_000_000.0
    def f(i, ok, owner):
        x = model.fact(i, ok, owner, "e", source="s", scope="y")
        x["collected_at"] = t
        return x
    good = [f("node:three", True, "infra"), f("pods-not-wedged", True, "infra")]
    store = {"infra-agent": {"ts": t, "facts": good + [f("l2-adjacency-n3", False, "infra"), f("gnb-n2", False, "ran")]},
             "tossicore-cp-agent": {"ts": t, "facts": [f("n4-association-stable", False, "cp"), f("nf-ready:amf", True, "cp")]},
             "tossicore-upf-agent": {"ts": t, "facts": [f("upf-datapath-pod", True, "upf")]}}
    v = judge.judge(store, now=t + 10)
    assert v["overall"]["health"] == "fail"
    assert v["overall"]["first_failure"]["id"] == "gnb-n2"                    # RAN explains downstream
    assert v["services"]["ue-internet"]["first_failure"]["agent"] == "operator (RAN side)"
    assert v["services"]["pdu-session"]["first_failure"]["id"] == "n4-association-stable"
    assert v["services"]["platform"]["health"] == "ok"
    store["tossicore-upf-agent"]["ts"] = t - 1000                                  # UPF agent went silent
    v = judge.judge(store, now=t + 10)
    assert "no facts from tossicore-upf-agent" in v["overall"]["unknown"]
    assert v["agents"]["tossicore-upf-agent"]["stale"]


# --------------------------------------------------------------------------- live logs of every NF
def _rt(off=0.0):
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=off)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _zl(msg, lvl="INFO", **ctx):
    import json as _j
    return f"2026-09-25T00:00:00.000Z\t{lvl}\tx.go:1\t{msg}\t" + _j.dumps({"component": "X", **ctx})


def _sbi(status, method, path):
    return f"2026-09-25T00:00:00.000Z\tINFO\tlogger/logger.go:91\t| {status} |      10.42.0.62 | {method}     | {path} | "


def _feed(src, lines, pod="p-0"):
    """lines: [(offset_s, text)] -> what `kubectl logs --timestamps` prints"""
    out = "\n".join(f"{_rt(o)} {txt}" for o, txt in lines)
    tools._kubectl = lambda args, timeout=30: "uid-1/0" if args[0] == "get" else out
    src.resolve = lambda: pod
    src.poll()


def test_livelog_generic_error_and_sbi_facts():
    from TossiANAF_core.livelog import Source
    src = Source("udr", lambda: "udr-0")
    _feed(src, [(-30, _sbi(200, "GET", "/a")), (-20, _sbi(503, "GET", "/b")), (-10, _zl("boom", "ERROR"))])
    f = {x["id"]: x for x in src.facts("cp")}
    assert f["log:udr"]["status"] == "fail" and "boom" in f["log:udr"]["evidence"]
    assert f["sbi:udr"]["status"] == "fail" and "503" in f["sbi:udr"]["evidence"]
    quiet = Source("nssf", lambda: "nssf-0")
    _feed(quiet, [(-5, _zl("started"))])
    q = {x["id"]: x for x in quiet.facts("cp")}
    assert q["log:nssf"]["status"] == "ok" and q["sbi:nssf"]["status"] == "n/a"      # no requests != healthy
    tools._kubectl = lambda args, timeout=30: "[stderr] forbidden"
    quiet.poll()
    assert quiet.facts("cp")[0]["status"] == "unknown"                                # unreadable != healthy


def test_patterns_mask_variables_so_one_event_is_one_template():
    from TossiANAF_core import logpatterns as lp
    tr = lp.Tracker()
    now = time.time()
    for i, ip in enumerate(("10.42.0.73", "10.42.0.99")):
        tr.add(now - 60 + i, f'2026-09-26T01:06:26.589Z\tWARN\tproducer/pdu_session.go:711\tsend N1N2Transfer failed, '
                             f'Post "https://{ip}:29518/namf-comm/v1/ue-contexts/imsi-00101010000748{i}/n1-n2-messages"\t{{}}')
    assert tr.size() == 1                                   # the IP and the IMSI are variables, not new patterns


def test_patterns_new_spike_and_silence_against_the_nfs_own_history():
    from TossiANAF_core import logpatterns as lp
    tr, now = lp.Tracker(), time.time()
    hb = "2026-09-26T00:00:00.000Z\tINFO\tconsumer/nf_management.go:90\tnf profile [AMF] update success\t{}"
    for k in range(0, 5400, 60):                            # a heartbeat every minute for 90 min ...
        if k < 5400 - 900:                                  # ... that stopped 15 min ago
            tr.add(now - 5400 + k, hb)
    old = "2026-09-26T00:00:00.000Z\tWARN\tngap/handler.go:4709\tCause RadioNetwork[0]\t{}"
    for k in range(0, 3600, 900):                           # a rare warning, 4x in an hour ...
        tr.add(now - 5400 + k, old)
    for k in range(8):                                      # ... now 8x in 5 min
        tr.add(now - 200 + k * 10, old)
    tr.add(now - 30, "2026-09-26T01:06:26.589Z\tERROR\tproducer/n1n2message.go:71\tpanic: runtime error: nil pointer\t{}")
    kinds = {a["kind"]: a for a in tr.anomalies(now)}
    assert kinds["new"]["level"] == "ERROR" and "nil pointer" in kinds["new"]["template"]
    assert kinds["spike"]["recent"] == 8 and "RadioNetwork" in kinds["spike"]["template"]
    assert kinds["silence"]["template"].startswith("consumer/nf_management.go nf profile [AMF] update success")


def test_patterns_go_to_diagnosis_only_when_tied_to_a_failing_service():
    from TossiANAF_core import logpatterns as lp
    now = time.time()
    an = lambda ex, lvl="ERROR", t=now - 60: {"kind": "new", "template": ex, "level": lvl, "first": t, "last": t,  # noqa: E731
                                              "count": 1, "recent": 1, "baseline": 0, "example": ex, "from": t, "to": t}
    log = lambda: model.fact("log:smf", False, "cp", "x", source="smf log", scope="s",  # noqa: E731
                             anomalies=[an("dial tcp 10.42.0.73:29518 refused"), an("disk warning", "WARN", now - 7200)])
    quiet = [log()]
    lp.relevance(quiet)
    assert quiet[0]["status"] == "n/a"                      # no service failing: perceived, not diagnosed
    broken = [log(), model.fact("pdu:001010100007488", False, "cp", "N1N2 to 10.42.0.73 failed", source="smf",
                                scope="s", at=now - 50)]
    lp.relevance(broken)
    kept = [a["template"] for a in broken[0]["anomalies"]]
    assert broken[0]["status"] == "fail" and kept == ["dial tcp 10.42.0.73:29518 refused"]   # the old WARN dropped


def test_ue_journey_starts_the_chain_at_the_first_warning_of_the_latest_attempt():
    from tossicore_cp_agent import live
    live._JOURNEY.clear(); live._NGAP.clear(); live._SMCTX.clear()
    now = time.time()
    z = lambda lvl, file, msg, ctx: f"2026-09-26T01:33:{int(now) % 50:02d}.000Z\t{lvl}\t{file}\t{msg}\t{json.dumps(ctx)}"  # noqa: E731
    amf, smf = live.SOURCES["amf"], live.SOURCES["smf"]
    live._amf(amf, now - 90, z("INFO", "gmm/handler.go:1792", "handle Service Request",
                                {"amf_ue_ngap_id": "AMF_UE_NGAP_ID:10015686", "supi": "SUPI:imsi-001010100007488"}))
    live._amf(amf, now - 88, z("WARN", "ngap/handler.go:111", "known UE [GUTI: 00101cafe000082fbaa]",
                                {"amf_ue_ngap_id": "AMF_UE_NGAP_ID:10015686"}))          # attributed by NGAP id
    live._smf(smf, now - 87, z("WARN", "producer/pdu_session.go:50", "PDUSessionSMContextCreate, old context exist, purging",
                                {"uuid": "urn:uuid:42aa", "id": "imsi-001010100007488", "pduid": 1}))
    f = {x["id"]: x for x in live.journey_facts(now)}["ue-journey:001010100007488"]
    assert f["status"] == "fail" and f["first_error"]["nf"] == "amf" and "known UE" in f["first_error"]["msg"]
    assert "old context exist" in f["evidence"]


def test_ue_service_judges_the_dnns_the_ue_asked_for():
    """0.44-0.46 (operator): ue-service judges the DNNs the UE REQUESTED — a configured DNN it never asked for is not a
    core failure (that is ue-dnns', informational); a requested one without a session is."""
    from TossiANAF_core import gnb_state
    from TossiANAF_core.livelog import Source
    from tossicore_cp_agent import live
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    now = time.time()
    live.SOURCES["webui"].state["pools"] = {"internet": "192.168.100.0/24", "ims": "192.168.101.0/24"}
    live.SOURCES["amf"].state["ues"] = {"001010100007488": {"state": "registered", "since": "02:24:20", "t": now - 3600}}
    live.SOURCES["smf"].state["sessions"] = {"u1": {"imsi": "001010100007488", "pduid": 2, "ip": "192.168.101.1", "since": "03:55:12"}}
    gnb_state.truth_connected = lambda: True
    gnb_state.connected_gnbs = lambda: []
    f = {x["id"]: x for x in live.facts()}["ue-service:001010100007488"]
    assert f["status"] == "ok"                                   # it never asked for internet: not the core's failure
    live.SOURCES["amf"].state["dnn_req"] = {"001010100007488": {"internet": now - 60, "ims": now - 3600}}
    f = {x["id"]: x for x in live.facts()}["ue-service:001010100007488"]
    assert f["status"] == "fail" and f["missing"] == ["internet"] and "requested ['internet']" in f["evidence"]
    live.SOURCES["smf"].state["sessions"]["u2"] = {"imsi": "001010100007488", "pduid": 1, "ip": "192.168.100.7", "since": "04:30:00"}
    assert {x["id"]: x for x in live.facts()}["ue-service:001010100007488"]["status"] == "ok"


def test_a_dnn_the_ue_never_asked_for_is_the_ues_side_and_explains_its_missing_service():
    """Live 2026-09-30: the phone's APN was 'ims' — for 5 h it asked only for 'ims', and the missing internet session was
    pinned on a stale NRF record by fact type. The DNNs a UE asks for are perceived; what it never asked for is the
    UE's own setting (owner "ue": told, not repaired) and explains THAT UE's missing service."""
    from TossiANAF_core import causality, gnb_state
    from TossiANAF_core.livelog import Source
    from tossicore_cp_agent import live
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    gnb_state.truth_connected, gnb_state.connected_gnbs = (lambda: True), (lambda: [])
    now = time.time()
    ctx = {"amf_ue_ngap_id": "AMF_UE_NGAP_ID:11150293", "supi": "SUPI:imsi-001010100007488"}
    z = lambda file, msg: f"2026-09-30T05:24:47.750Z\tINFO\t{file}\t{msg}\t{json.dumps(ctx)}"   # noqa: E731
    amf = live.SOURCES["amf"]
    live._amf(amf, now - 600, z("gmm/handler.go:2359", "Handle Registration Complete"))
    live._amf(amf, now - 599, z("consumer/sm_context.go:76", "Select SMF [snssai: {Sst:1 Sd:010203}, dnn: ims]"))
    live._amf(amf, now - 599, z("gmm/handler.go:225", "create smContext[pduSessionID: 1] Success"))
    assert amf.state["pdu_dnn"] == {"001010100007488/1": "ims"}
    live.SOURCES["webui"].state["pools"] = {"internet": ["192.168.100.0/24"], "ims": ["192.168.101.0/24"]}
    live.SOURCES["smf"].state["sessions"] = {"u1": {"imsi": "001010100007488", "pduid": 1, "ip": "192.168.101.1",
                                                    "since": "05:24:48"}}
    facts = live.facts()
    f = {x["id"]: x for x in facts}
    d = f["ue-dnns:001010100007488"]
    # informational since 0.44-0.46: the UE's own setting, never a core fault (and nothing to repair)
    assert d["status"] == "unknown" and d["owner"] == "ue" and d["asked"] == ["ims"] and d["missing"] == ["internet"]
    assert "NEVER for ['internet']" in d["evidence"] and "Not a core fault" in d["evidence"]
    assert f["ue-service:001010100007488"]["status"] == "ok"     # every DNN it asked for has its session
    # a stale NRF record at the same time: it explains the UE's failure only if that failure names it
    nrf = {"id": "nrf-stale-profiles", "status": "fail", "owner": "cp", "evidence": "SMF 28269a85 at 10.42.0.164",
           "stale": [{"id": "28269a85-4fa9-4f5c-84f9-ed8f5b2344a3", "type": "SMF", "ips": ["10.42.0.164"]}]}
    ca = causality.analyze(facts + [nrf])
    roots = {r["fact"]["id"]: r["explains"] for r in ca["roots"]}
    assert roots["nrf-stale-profiles"] == []                   # the NRF record is not pinned on this UE
    # ...and it does when the UE's failed request went to that dead instance
    pdu = {"id": "pdu:001010100007488", "status": "fail", "owner": "cp",
           "evidence": "PDU session establishment FAILED: dial tcp 10.42.0.164:29502: connect: no route to host"}
    assert causality._explains(nrf, pdu) and not causality._explains(nrf, f["ue-service:001010100007488"])
    # once the UE asks for internet too, nothing is left on its side
    live._amf(amf, now - 30, z("consumer/sm_context.go:76", "Select SMF [snssai: {Sst:1 Sd:010203}, dnn: internet]"))
    assert {x["id"]: x for x in live.facts()}["ue-dnns:001010100007488"]["status"] == "ok"


def test_livelog_reads_only_new_lines_and_resets_on_new_pod():
    from TossiANAF_core.livelog import Source
    seen, ident = [], {"v": "uid-1/0"}
    src = Source("amf", lambda: "amf-0", handler=lambda s, t, ln: seen.append(ln))
    a, b = f"{_rt(-20)} one", f"{_rt(-10)} two"
    kc = lambda out: (lambda args, timeout=30: ident["v"] if args[0] == "get" else out)  # noqa: E731
    tools._kubectl = kc(f"{a}\n{b}")
    src.poll()
    tools._kubectl = kc(f"{b}\n{_rt()} three")                            # --since-time repeats the boundary
    src.poll()
    assert seen == ["one", "two", "three"]
    src.state["x"] = 1
    ident["v"] = "uid-2/0"                        # same pod NAME (StatefulSet), new instance: old state is gone
    tools._kubectl = kc(f"{_rt()} four")
    src.poll()
    assert "x" not in src.state and seen[-1] == "four"


def _cp_live(gnb=True, gauge=1.0):
    from TossiANAF_core.livelog import Source
    from tossicore_cp_agent import live
    for nf in list(live.SOURCES):
        live.SOURCES[nf] = Source(nf, lambda: None, handler=live.SOURCES[nf].handler)
    amf, smf, udr, nrf = (live.SOURCES[k] for k in ("amf", "smf", "udr", "nrf"))
    _feed(amf, [(-60, _zl("send Registration Accept", amf_ue_ngap_id="A:1", supi="SUPI:imsi-001010100007488")),
                (-50, _zl("Nausf_UEAU Authenticate Request Failed: &{Cause:AV_GENERATION_PROBLEM}", "ERROR",
                          amf_ue_ngap_id="A:2", suci="suci-0-001-01-0-0-0-0100007489")),
                (-50, _zl("send Registration Reject", amf_ue_ngap_id="A:2", suci="suci-0-001-01-0-0-0-0100007489"))])
    _feed(udr, [(-55, _sbi(200, "GET", "/nudr-dr/v1/subscription-data/imsi-001010100007488/authentication-data/authentication-subscription")),
                (-51, _sbi(404, "GET", "/nudr-dr/v1/subscription-data/imsi-001010100007489/authentication-data/authentication-subscription"))])
    _feed(smf, [(-60, "PDUAddress: [&{192.168.100.11 false}],"),
                (-60, _zl("context state change, current state[SmStateN1N2TransferPending] next state[SmStateActive]",
                          uuid="u1", id="imsi-001010100007488", pduid=1)),
                (-40, "PDUAddress: [&{192.168.101.9 false}],"),
                (-40, _zl("context state change, current state[SmStateN1N2TransferPending] next state[SmStateActive]",
                          uuid="u2", id="imsi-001010100007488", pduid=2)),
                (-30, _zl("Release IP[192.168.101.9]", uuid="u2", id="imsi-001010100007488", pduid=2)),
                (-29, "] {192.168.1.119 3}}],")])
    _feed(nrf, [(-900, _zl("nf profile [PCF] update success"))]           # logs are in time order
          + [(-30, _zl(f"nf profile [{t}] update success")) for t in live.EXPECTED_NF_TYPES if t != "PCF"])
    tools.prom_query = lambda q: gauge
    gnb_state.truth_connected = lambda: gnb
    return {f["id"]: f for f in live.facts()}


def test_cp_live_state_from_every_nf_log():
    f = _cp_live()
    assert f["ue:001010100007488"]["status"] == "ok"
    assert f["ue:001010100007489"]["status"] == "fail" and "AV_GENERATION_PROBLEM" in f["ue:001010100007489"]["evidence"]
    assert f["subscriber:001010100007489"]["status"] == "fail" and "auth keys" in f["subscriber:001010100007489"]["evidence"]
    assert f["subscriber:001010100007488"]["status"] == "ok"
    assert f["smf-sessions"]["status"] == "ok" and f["smf-sessions"]["sessions"] == 1
    assert "192.168.100.11" in f["smf-sessions"]["evidence"]
    assert f["nrf-heartbeat:AMF"]["status"] == "ok" and f["nrf-heartbeat:PCF"]["status"] == "fail"
    assert f["sbi:udr"]["status"] == "ok"                       # a 404 is a subscriber fact, not a 5xx NF fault
    g = _cp_live(gnb=False)
    assert g["ue:001010100007488"]["status"] == "n/a"          # registered but no RAN: not a fault
    assert g["subscriber:001010100007489"]["status"] == "fail"  # provisioning defect regardless of RAN
    h = _cp_live(gauge=2.0)
    assert h["smf-sessions"]["status"] == "unknown"             # log history incomplete vs the SMF's own gauge
    assert f["pdu:001010100007488"]["status"] == "ok" and f["gnb-n3"]["addrs"] == ["192.168.1.119"]


def test_cp_live_pdu_session_failure_with_smf_cause():
    from TossiANAF_core.livelog import Source
    from tossicore_cp_agent import live
    live.SOURCES["smf"] = smf = Source("smf", lambda: None, handler=live.SOURCES["smf"].handler)
    lines = []
    for k, off in enumerate((-60, -40, -20)):                   # the UE retries every ~20 s
        u = f"u{k}"
        lines += [(off, _zl("PDUSessionSMContextCreate, Policy association create success", uuid=u,
                            id="imsi-001010100007488", pduid=1)),
                  (off, _zl("PDUSessionSMContextCreate, data path error: UPF not associated in DataPath", "ERROR",
                            uuid=u, id="imsi-001010100007488", pduid=1)),
                  (off, _zl(f"Release IP[192.168.101.{220 + k}]", uuid=u, id="imsi-001010100007488", pduid=1))]
    _feed(smf, lines)
    tools.prom_query = lambda q: 0.0
    f = {x["id"]: x for x in live.facts()}
    ev = f["pdu:001010100007488"]["evidence"]
    assert f["pdu:001010100007488"]["status"] == "fail" and "UPF not associated" in ev
    assert "3 establishment attempt(s)" in ev and "192.168.101.x" in ev


def test_upf_live_state_from_its_nf_logs():
    from TossiANAF_core.livelog import Source
    from tossicore_upf_agent import live
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    _feed(live.SOURCES["pfcp-agent"], [(-60, "2026-09-25T00:00:00Z\tINFO\tc.go:1\tcreated PFCPConn from: 10.42.0.99:8805 to: 10.42.0.204:8805")])   # from: the UPF, to: the SMF side
    _feed(live.SOURCES["routectl"], [(-20, "2026-09-25 00:00:00,000 INFO Missing ARP entries: ['192.168.252.1']")])
    _feed(live.SOURCES["bessd"], [(-5, "I0925 00:00:00.000 1 worker.cc:1] ok")])
    f = {x["id"]: x for x in live.facts()}
    assert f["pfcp-peer"]["status"] == "ok"
    assert f["upf-next-hops"]["status"] == "fail" and f["upf-next-hops"]["owner"] == "infra"
    assert f["log:bessd"]["status"] == "ok"
    _feed(live.SOURCES["routectl"], [(-2, "2026-09-25 00:00:01,000 INFO Missing ARP entries: []")])
    _feed(live.SOURCES["pfcp-agent"], [(-1, "2026-09-25T00:00:01Z\tINFO\tc.go:2\tremoved connection to 10.42.0.204:8805")])
    f = {x["id"]: x for x in live.facts()}
    assert f["upf-next-hops"]["status"] == "ok" and f["pfcp-peer"]["status"] == "fail"
    _feed(live.SOURCES["routectl"], [(-1, "2026-09-25 00:00:02,000 INFO Route entry 172.20.0.0/16 added to accessRoutes")])
    f = {x["id"]: x for x in live.facts()}
    assert f["bess-access-routes"]["routes"] == ["172.20.0.0/16"]


def test_judge_route_back_to_gnb_uses_the_smf_n3_address():
    from master_agent import judge
    def m(gnb_ok, routes, n3=("192.168.1.119",)):
        fx = lambda i, ok, **kw: model.fact(i, ok, "x", "e", source="s", scope="y", **kw)   # noqa: E731
        return {"gnb-n2": fx("gnb-n2", gnb_ok), "gnb-n3": fx("gnb-n3", True, addrs=list(n3)),
                "bess-access-routes": fx("bess-access-routes", True, routes=list(routes))}
    r = judge._route_to_gnb(m(True, ["172.20.0.0/16"]))[0]           # the onramp default misses the real gNB
    assert r["status"] == "fail" and "192.168.1.119" in r["evidence"]
    assert judge._route_to_gnb(m(True, ["192.168.1.0/24"]))[0]["status"] == "ok"
    assert judge._route_to_gnb(m(False, ["172.20.0.0/16"]))[0]["status"] == "n/a"


def test_judge_cross_domain_sessions_vs_upf_rules():
    from master_agent import judge
    t = 1_000_000.0
    def f(i, ok, owner, **kw):
        x = model.fact(i, ok, owner, "e", source="s", scope="y", **kw)
        x["collected_at"] = t
        return x
    def v(gnb_ok, rules):
        store = {"tossicore-cp-agent": {"ts": t, "facts": [f("smf-sessions", True, "cp", sessions=2), f("gnb-n2", gnb_ok, "ran")]},
                 "tossicore-upf-agent": {"ts": t, "facts": [f("bess-pdr-rules", True, "upf", rules=rules)]},
                 "infra-agent": {"ts": t, "facts": []}}
        return judge.judge(store, now=t + 5)["services"]["pdu-session"]
    assert "upf-has-smf-sessions" in v(True, 0)["failing"]
    assert "upf-has-smf-sessions" in v(False, 0)["not_applicable"]            # latent while the RAN is down
    assert "upf-has-smf-sessions" not in v(True, 4)["failing"]


def test_mongo_unreadable_is_not_no_primary():
    from tossicore_cp_agent import domain as cp
    cond = cp.DOMAIN.conditions["mongo_no_primary"]
    unread = model.Signals(probes={"mongo_rs_states": None, "mongo_error": "Forbidden"})
    assert cond(unread) is False                                           # never act on "could not look"
    assert cp._mongo_facts(unread)[0]["status"] == "unknown" and "Forbidden" in cp._mongo_facts(unread)[0]["evidence"]
    assert cond(model.Signals(probes={"mongo_rs_states": ["m0=SECONDARY", "m1=SECONDARY"]})) is True
    ok = model.Signals(probes={"mongo_rs_states": ["m0=PRIMARY"], "mongo_context_count": 12})
    assert not cond(ok) and all(f["status"] == "ok" for f in cp._mongo_facts(ok))


def test_upf_not_associated_signature_and_frozen_allowlist():
    from TossiANAF_core import config, remediation
    from TossiANAF_core.model import ActionResult, Diagnosis
    from infra_agent import domain as infra
    sig = next(x for x in infra.ONTOLOGY if x.id == "smf-upf-not-associated")
    bad = model.fact("pdu:001010100007488", False, "cp", "PDU session establishment FAILED: data path error: UPF "
                     "not associated in DataPath", source="SMF log (via tossicore-cp-agent)", scope="y",
                     at=time.time() - 20, cause="data path error: UPF not associated in DataPath")
    gnb = model.fact("gnb-n2", True, "ran", "1 gNB", source="s", scope="y")
    infra._adapter_started = lambda: time.time() - 3600
    assert sig.detector(model.Signals(facts=[gnb, bad])).score >= 0.9
    assert sig.detector(model.Signals(facts=[])).score == 0.0
    calls = []
    remediation.PRIMITIVES["rollout-restart"] = lambda a, authz, dry: calls.append(a) or ActionResult(True, "restarted")
    remediation._autonomous_heal = lambda *a, **k: (_ for _ in ()).throw(AssertionError("LLM fallback while frozen"))
    remediation.perceive = lambda d, deep=False: model.Signals(facts=[gnb, bad])   # a UE is trying and failing
    remediation._verify = lambda k, d: False                         # pretend it did not settle
    remediation.a2at_gates.feasibility_gate = lambda *a, **k: (True, None)
    tools.wait_ready = lambda *a, **k: True
    config.ACTIONS_FROZEN = True
    d = Diagnosis("smf-upf-not-associated", "x", 0.95, sig.detector(model.Signals(facts=[gnb, bad])).evidence)
    config.FREEZE_ALLOW = set()
    assert "frozen" in remediation.remediate(d, infra.DOMAIN).reason and not calls   # frozen: nothing runs
    config.FREEZE_ALLOW = {"smf-upf-not-associated"}
    r = remediation.remediate(d, infra.DOMAIN)                       # allow-listed: restart first, no LLM
    assert calls == [{"deploy": "upf-adapter"}] and not r.resolved and "LLM fallback frozen" in r.reason
    config.ACTIONS_FROZEN, config.FREEZE_ALLOW = False, set()
    from TossiANAF_core import actgate
    changed = [k for k in actgate._settle if "upf-adapter" in k]
    assert changed and "settling" in actgate.claim("next", addresses=changed)   # the changed object settles
    actgate._settle.clear()


def test_concurrent_grounded_faults_are_ordered_not_llm_picked():
    from TossiANAF_core import config, diagnosis
    from TossiANAF_core.model import Domain, FaultSignature, Match
    diagnosis.semantic.recall_similar = lambda *a, **k: []
    diagnosis._llm_pick = lambda *a, **k: (_ for _ in ()).throw(AssertionError("LLM used for grounded faults"))
    dom = Domain("x", "o", "d", kpis=[], ontology=[
        FaultSignature("host-upf-l2-adjacency", "nic", lambda s: Match(0.85, ["l2-adjacency-n3 FAILED [high]: e"])),
        FaultSignature("smf-upf-not-associated", "n4", lambda s: Match(0.95, ["pdu:001 FAILED [SMF log]: e"]))])
    d = diagnosis.diagnose(model.Signals(service_active=True), dom)
    assert d.fault_id == "smf-upf-not-associated" and d.method == "fact-ordered"
    dom.ontology[1] = FaultSignature("smf-upf-not-associated", "n4", lambda s: Match(0.80, ["pdu:001 FAILED [x]: e"]))
    assert diagnosis.diagnose(model.Signals(service_active=True), dom).fault_id == "smf-upf-not-associated"  # upstream wins


# --------------------------------------------------------------------------- wedged pods need persistence
def test_wedged_pod_needs_persistence():
    def at(sec):
        t = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
        tools._kubectl = lambda args, timeout=30: f"infra-agent-x   Running   false   {t}"
        node_tools.crictl = lambda a, timeout=30: ("sb1" if a.startswith("pods") else
                                                   "SANDBOX_READY" if a.startswith("inspectp") else "c1")
        node_tools.TOSSIANAF_NS = {"tossi-anaf"}
        return node_tools.wedged_pods()
    assert at(30) == []                    # starting up during a rollout: NOT wedged
    assert at(400) and at(400)[0]["pod"] == "infra-agent-x"



# --------------------------------------------------------------------------- N4 side + empty BESS pipeline (09-28)
def _prom(values):
    return lambda q: next((v for k, v in values.items() if k in q), 0)


def test_n4_the_silent_side_is_measured_not_assumed():
    real = tools.prom_query
    try:
        tools.prom_query = _prom({"Heartbeat Request": 0, "Association Setup Request": 12, "Association Setup Response": 0})
        f = perception._pfcp_fact()           # the UPF gets association requests and accepts none: the UPF side
        assert f["status"] == "fail" and f["side"] == "upf" and f["owner"] == "upf" and "accepted none" in f["evidence"]
        tools.prom_query = _prom({"Heartbeat Request": 0, "Association Setup Request": 0})
        f = perception._pfcp_fact()           # nothing reaches the UPF: the SMF side (its target, or the path)
        assert f["status"] == "fail" and f["side"] == "cp" and "do not reach this UPF" in f["evidence"]
    finally:
        tools.prom_query = real


def test_n4_causality_follows_the_measured_side():
    from TossiANAF_core import causality
    n4 = model.fact("n4-association-stable", False, "cp", "SMF re-associating", source="SMF log")
    smf_side = model.fact("pfcp-association", False, "cp", "UPF received nothing", source="prom", side="cp")
    upf_side = model.fact("pfcp-association", False, "upf", "UPF rejects associations", source="prom", side="upf")
    roots = lambda fs: [r["fact"]["id"] for r in causality.analyze(fs)["roots"]]   # noqa: E731
    assert roots([n4, smf_side]) == ["n4-association-stable"]       # the SMF sends where no UPF listens
    assert roots([n4, upf_side]) == ["pfcp-association"]           # the UPF will not associate


def test_an_empty_bess_pipeline_is_seen_and_is_upstream_of_n4():
    from TossiANAF_core import causality
    from tossicore_upf_agent import domain as upf
    real = tools.bessctl
    try:
        tools.bessctl = lambda cmd, *a, **k: "" if cmd == "show module" else "W0 RUNNING core 1 (0 ports)"
        assert upf._pipeline_context() == {"bess_pipeline_empty": True}
        tools.bessctl = lambda cmd, *a, **k: "" if cmd == "show module" else "Connection refused (is bessd running?)"
        assert "bess_pipeline_error" in upf._pipeline_context()     # a dead daemon stays "cannot observe"
    finally:
        tools.bessctl = real
    sig = model.Signals()
    sig.probes = {"datapath_pod": "upf-0", "datapath_status": "Running", "bess_pipeline_empty": True}
    pipe = next(f for f in upf._pod_facts(sig) if f["id"] == "bess-pipeline")
    assert pipe["status"] == "fail" and "EMPTY" in pipe["evidence"]
    upf_side = model.fact("pfcp-association", False, "upf", "UPF rejects associations", source="prom", side="upf")
    n4 = model.fact("n4-association-stable", False, "cp", "SMF re-associating", source="SMF log")
    assert [r["fact"]["id"] for r in causality.analyze([pipe, upf_side, n4])["roots"]] == ["bess-pipeline"]

if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as e:  # noqa: BLE001
                fails += 1
                print(f"FAIL {name}: {type(e).__name__}: {e}")
    print(f"\n{'ALL PASS' if not fails else f'{fails} FAILED'}")
    sys.exit(1 if fails else 0)


def test_bess_drops_without_any_session_or_uplink_are_not_a_fault():
    """2026-10-20 on five: no UE attached, BESS held no session, and it dropped LAN broadcast (STP, ARP, UDP) that its
    access/core macvlans see on the office LAN — an incident stayed open while nothing was wrong (operator: 'if no PDU
    session, registration or packets show in the CU/DU, there is no point'). Live uplink with no session still fails."""
    f = _bess({}, [], [], 3)
    assert f["bess-drops"]["status"] == "ok" and "holds no session" in f["bess-drops"]["evidence"]
    f = _bess({}, [UL, UL], [], 2)
    assert f["bess-drops"]["status"] == "fail"
