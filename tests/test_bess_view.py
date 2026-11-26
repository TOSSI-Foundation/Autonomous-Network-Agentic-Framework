# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
BESS view scorecard (offline): the two perception bugs of 2026-09-26 — drops of traffic for RELEASED sessions read
as a fault (seen with the gNB switched off), and "0 left BESS" when BESS's af_packet egress is simply invisible to a
capture inside the pod (seen while the UE browsed). Run:  python3 tests/test_bess_view.py   (or pytest)
"""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"          # local gate tests (the master has tests/test_master.py)
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"

from TossiANAF_core import datapath, tools  # noqa: E402
from tossicore_upf_agent import bess  # noqa: E402

_REAL_PARSE = datapath._parse_frames
_REAL_EXEC = tools._pod_exec

try:                                            # put back what each test stubs (other test files use the real ones)
    import pytest

    @pytest.fixture(autouse=True)
    def _restore():
        yield
        datapath._parse_frames, tools._pod_exec = _REAL_PARSE, _REAL_EXEC
except ImportError:
    pass
F = {"ue_pool": "192.168.100.0/24", "n3_ip": "192.168.252.3", "n3_ifname": "access", "n6_ifname": "core"}
PROG = {"192.168.100.37": {"teid": 5, "fseid": "1", "ts": "2026-09-26T11:00:00Z"}}


def mods(fail: int) -> str:
    return ("  pdrLookup::WildcardMatch(8 fields, 4 rules)\n    Output gates:\n"
            f"        2: batches 1           packets {fail}            -> 0:pdrLookupFail\tTrack::track0\n"
            "  pdrLookupFail::Sink()\n    Input gates:\n")


def ports(core_tx: int, acc_tx: int) -> str:
    return (f"  accessFast   Driver PMDPort    HWaddr aa  MTU 1500\n       Inc/RX  packets: 100   bytes: 1\n"
            f"       Out/TX  packets: {acc_tx}   bytes: 1\n\n"
            f"  coreFast     Driver PMDPort    HWaddr bb  MTU 1500\n       Inc/RX  packets: 100   bytes: 1\n"
            f"       Out/TX  packets: {core_tx}   bytes: 1\n")


def view(core_lines: str, frames: list, fail0: int, fail1: int, tx0: int, tx1: int, active):
    raw = (f"===M0===\n{mods(fail0)}===A===\nframes\n===C===\n{core_lines}\n===P0===\n{ports(tx0, tx0)}"
           f"===P1===\n{ports(tx1, tx1)}===M1===\n{mods(fail1)}")
    tools._pod_exec = lambda *a, **k: raw
    datapath._parse_frames = lambda txt: frames
    return {f["id"]: f for f in bess.session_view("upf-0", F, PROG, active, "")}


def ul(n):   # n uplink GTP-U frames from UE .37 on its programmed tunnel
    return [{"dst": "192.168.252.3", "src": "192.168.1.119", "teid": 5, "inner_src": "192.168.100.37",
             "inner_dst": "8.8.8.8"} for _ in range(n)]


def test_drops_of_traffic_for_released_sessions_are_not_a_fault():
    stale = "\n".join(f"11:00:0{i}.0 IP 142.250.1.1.443 > 192.168.100.36.5555: tcp 40" for i in range(8))
    fs = view(stale, [], 100, 108, 10, 10, active=["192.168.100.37"])
    assert fs["bess-drops"]["status"] == "ok" and "released sessions" in fs["bess-drops"]["evidence"]


def test_drops_on_a_live_session_are_still_a_fault():
    live = "\n".join(f"11:00:0{i}.0 IP 142.250.1.1.443 > 192.168.100.37.5555: tcp 40" for i in range(8))
    fs = view(live, [], 100, 108, 10, 10, active=["192.168.100.37"])
    # uplink drops (pdrLookupFail) while the capture saw no uplink to attribute them: never "ok" (not shown stray),
    # never a proven fault either — unknown (2026-10-14); with the live tunnel on the wire it is a fault (below)
    assert fs["bess-drops"]["status"] == "unknown"


def test_invisible_egress_is_judged_from_bess_counters():
    fs = view("", ul(10), 100, 100, 10, 60, active=["192.168.100.37"])
    u = fs["bess-uplink:192.168.100.37"]
    assert u["status"] == "ok" and "forwarded" in u["evidence"] and "not visible" in u["evidence"]


def test_invisible_egress_with_matching_drops_is_a_fault():
    # the drops are a fault (no stray tunnel on the wire explains them) — carried by bess-drops; the UE's own fact
    # keeps the operator's 2026-10-01 rule: its TEID matches the programmed PDR, so drops are not pinned on it
    fs = view("", ul(10), 100, 110, 10, 60, active=["192.168.100.37"])
    assert fs["bess-drops"]["status"] == "fail" and "192.168.100.37" in fs["bess-drops"]["evidence"]
    assert "matches the programmed PDR" in fs["bess-uplink:192.168.100.37"]["evidence"]


def test_a_visible_egress_is_still_counted_from_the_capture():
    out = "\n".join(f"11:00:0{i}.0 IP 192.168.100.37.5555 > 8.8.8.8.53: udp 30" for i in range(10))
    fs = view(out, ul(10), 100, 100, 10, 60, active=["192.168.100.37"])
    assert fs["bess-uplink:192.168.100.37"]["status"] == "ok" and "10 left" in fs["bess-uplink:192.168.100.37"]["evidence"]


def _gtpu_hex(teid: int, inner_src: str, inner_dst: str, proto: int = 17) -> str:
    """One GTP-U frame (with the PDU session container extension) as `tcpdump -xx` prints it."""
    ip4 = lambda a: bytes(int(x) for x in a.split("."))                                   # noqa: E731
    inner = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, proto, 0, 0]) + ip4(inner_src) + ip4(inner_dst) + bytes(20)
    gtp = bytes([0x34, 0xFF, 0, len(inner) + 8]) + teid.to_bytes(4, "big") + bytes([0, 0, 0, 0x85]) \
        + bytes([1, 0x10, 1, 0]) + inner
    udp = (2152).to_bytes(2, "big") + (2152).to_bytes(2, "big") + (8 + len(gtp)).to_bytes(2, "big") + bytes(2) + gtp
    ip = bytes([0x45, 0, 0, 20 + len(udp), 0, 0, 0, 0, 64, 17, 0, 0]) + ip4("192.168.1.119") + ip4("192.168.252.3") + udp
    b = bytes(6) + bytes(6) + b"\x08\x00" + ip
    lines = ["05:26:16.347923 IP 192.168.1.119.2152 > 192.168.252.3.2152: UDP, length 83"]
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16].hex()
        lines.append(f"\t0x{i:04x}:  " + " ".join(chunk[j:j + 4] for j in range(0, len(chunk), 4)))
    return "\n".join(lines)


def test_the_parser_reads_the_inner_protocol_under_the_session_container():
    fr = _REAL_PARSE(_gtpu_hex(2, "192.168.101.1", "8.8.8.8"))
    assert fr and fr[0]["teid"] == 2 and fr[0]["inner_src"] == "192.168.101.1" and fr[0]["inner_dst"] == "8.8.8.8"
    assert fr[0]["inner_proto"] == 17


def test_the_drops_name_the_tunnel_its_session_and_dnn():
    """Live 2026-09-30: 10 pdrLookupFail drops per window were the phone's DNS to 8.8.8.8 on its IMS tunnel (APN set to
    ims) — the fact only counted them, and the UE's missing internet was chased as a BESS fault."""
    from TossiANAF_core import causality
    prog = {**PROG, "192.168.101.1": {"teid": 2, "fseid": "9", "ts": "2026-09-30T05:24:47Z"}}
    frames = [{"dst": "192.168.252.3", "src": "192.168.1.119", "teid": 2, "inner_src": "192.168.101.1",
               "inner_dst": "8.8.8.8", "inner_proto": 17} for _ in range(8)]
    sessions = [{"imsi": "001010100007488", "pdu": 1, "ip": "192.168.101.1", "dnn": "ims"}]
    raw = (f"===M0===\n{mods(100)}===A===\nframes\n===C===\n\n===P0===\n{ports(10, 10)}"
           f"===P1===\n{ports(10, 10)}===M1===\n{mods(110)}")
    tools._pod_exec = lambda *a, **k: raw
    datapath._parse_frames = lambda txt: frames
    fs = {f["id"]: f for f in bess.session_view("upf-0", F, prog, ["192.168.101.1"], "", sessions=sessions)}
    d = fs["bess-drops"]
    assert d["status"] == "fail"
    assert "TEID 2 (session of 192.168.101.1, DNN ims): 192.168.101.1 -> 8.8.8.8 udp x8" in d["evidence"]
    assert d["wire_imsis"] == ["001010100007488"]
    dnns = {"id": "ue-dnns:001010100007488", "status": "fail", "owner": "ue", "evidence": "never asked for internet"}
    assert causality._explains(dnns, d)
    # another UE's traffic in the same window: the drops stay a BESS question
    assert not causality._explains(dnns, {**d, "wire_imsis": ["001010100007488", "001010100007489"]})
    assert not causality._explains({**dnns, "id": "ue-dnns:001010100007489"}, d)



def test_drops_while_no_live_uplink_rides_are_not_a_fault():
    """Live 2026-10-21: 'bess-drops' sat 'Investigating' 35 min while the phone was idle — the drops were replies to
    released sessions and LAN frames that do not parse; no live session had uplink in the window."""
    bad = lambda n: ("  pktParse::GtpuParse()\n    Output gates:\n"                              # noqa: E731
                     f"        0: batches 1           packets {n}            -> 0:badPkts\tTrack::track0\n"
                     "  badPkts::Sink()\n    Input gates:\n")
    raw = (f"===M0===\n{mods(100)}{bad(10)}===A===\nframes\n===C===\n\n===P0===\n{ports(10, 10)}"
           f"===P1===\n{ports(10, 10)}===M1===\n{mods(189)}{bad(58)}")                  # +89 PDR misses, +48 unparsable
    tools._pod_exec = lambda *a, **k: raw
    datapath._parse_frames = lambda txt: []
    fs = {f["id"]: f for f in bess.session_view("upf-0", F, PROG, [], "")}
    assert fs["bess-drops"]["status"] == "n/a" and "belongs to no live session" in fs["bess-drops"]["evidence"]
    assert "no live session sent uplink in the window" in fs["bess-drops"]["evidence"]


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
