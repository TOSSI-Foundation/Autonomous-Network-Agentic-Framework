# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
radio.py — a real radio for a split-8 DU, in ANY environment (operator 2026-10-15: "if I tell TossiANAF I want to run split
8, it should do it — in any env"). Nothing here is site-specific: what can be discovered is discovered, what only the
operator knows (band, frequency, power) is asked.

  WHICH RADIOS   UHD discovery (`uhd_find_devices`, the radio's own answer): type, product, serial, management address.
  HOW IT STREAMS a networked USRP reports its data links (the IPs it streams samples on) over its management RPC
                 (MPM, msgpack-RPC on TCP 49601) — the same question UHD asks it when no data address is given.
  WHAT IT ALLOWS the sample rate must divide the radio's master clock: per UHD device type, the clocks it offers and
                 what its transport needs (jumbo frames on a 10 GbE link, USB for a B2xx).
  THE CELL       NR-ARFCN <-> frequency (TS 38.104 5.4.2.1) and the operating band a carrier must sit in.
"""
from __future__ import annotations

import re
import socket
import struct

# per UHD device type: what its clock and transport allow (UHD's own device documentation). mcr = the master clock
# rates it can run (Hz); None = any rate up to max_rate (the B2xx's AD9361 synthesises its clock).
PROFILES: dict[str, dict] = {
    "n3xx": {"bus": "net", "mcr": [122.88e6, 125e6, 153.6e6], "frame": 8000, "mtu": 9000},
    "x300": {"bus": "net", "mcr": [184.32e6, 200e6], "frame": 8000, "mtu": 9000},
    "x4xx": {"bus": "net", "mcr": [245.76e6, 250e6], "frame": 8000, "mtu": 9000},
    "e3xx": {"bus": "net", "mcr": None, "max_rate": 61.44e6, "frame": 1472, "mtu": 1500},
    "b200": {"bus": "usb", "mcr": None, "max_rate": 61.44e6},
}
# NR sample rates (multiples of 1.92 MHz) a DU runs at; the smallest one that fits the channel and the radio's clock
SRATES = [7.68e6, 11.52e6, 15.36e6, 23.04e6, 30.72e6, 46.08e6, 61.44e6, 92.16e6, 122.88e6, 184.32e6, 245.76e6]
# operating bands (TS 38.104 Table 5.2-1): DL range MHz and duplex — enough to check a carrier sits in its band
BANDS: dict[int, tuple[float, float, str]] = {
    1: (2110, 2170, "FDD"), 3: (1805, 1880, "FDD"), 5: (869, 894, "FDD"), 7: (2620, 2690, "FDD"),
    8: (925, 960, "FDD"), 20: (791, 821, "FDD"), 28: (758, 803, "FDD"), 38: (2570, 2620, "TDD"),
    40: (2300, 2400, "TDD"), 41: (2496, 2690, "TDD"), 48: (3550, 3700, "TDD"), 77: (3300, 4200, "TDD"),
    78: (3300, 3800, "TDD"), 79: (4400, 5000, "TDD"),
}


def profile(dev_type: str) -> dict:
    t = (dev_type or "").lower()
    return PROFILES.get(t) or next((p for k, p in PROFILES.items() if t.startswith(k[:2])), {"bus": "net", "mcr": None,
                                                                                          "max_rate": 61.44e6})


# --- discovery ------------------------------------------------------------------------------------------------ #
def parse_find(text: str) -> list[dict]:
    """`uhd_find_devices` output -> [{type, product, serial, mgmt_addr, addr, claimed, fpga, name}]."""
    out = []
    for block in re.split(r"-{10,}\s*\n--\s*UHD Device \d+\s*\n-{10,}", text or "")[1:]:
        d = dict(re.findall(r"^\s*([a-z_]+):\s*(.+?)\s*$", block, re.M))
        if d.get("type") or d.get("serial"):
            d["claimed"] = str(d.get("claimed", "")).lower() == "true"
            out.append(d)
    return out


# --- the management RPC of a networked USRP (MPM: msgpack-RPC over TCP) ---------------------------------------- #
def _pack(o) -> bytes:
    if o is None:
        return b"\xc0"
    if o is True:
        return b"\xc3"
    if o is False:
        return b"\xc2"
    if isinstance(o, int):
        if 0 <= o < 128:
            return bytes([o])
        if -32 <= o < 0:
            return struct.pack("b", o)
        return b"\xd3" + struct.pack(">q", o)
    if isinstance(o, float):
        return b"\xcb" + struct.pack(">d", o)
    if isinstance(o, str):
        b = o.encode()
        if len(b) < 32:
            return bytes([0xA0 | len(b)]) + b
        return b"\xda" + struct.pack(">H", len(b)) + b
    if isinstance(o, (list, tuple)):
        body = b"".join(_pack(x) for x in o)
        return (bytes([0x90 | len(o)]) if len(o) < 16 else b"\xdc" + struct.pack(">H", len(o))) + body
    if isinstance(o, dict):
        body = b"".join(_pack(k) + _pack(v) for k, v in o.items())
        return (bytes([0x80 | len(o)]) if len(o) < 16 else b"\xde" + struct.pack(">H", len(o))) + body
    raise TypeError(f"cannot pack {type(o)}")


def _unpack(b: bytes, i: int = 0):
    t = b[i]
    if t <= 0x7F:
        return t, i + 1
    if t >= 0xE0:
        return t - 256, i + 1
    if 0x80 <= t <= 0x8F:
        return _map(b, i + 1, t & 0x0F)
    if 0x90 <= t <= 0x9F:
        return _arr(b, i + 1, t & 0x0F)
    if 0xA0 <= t <= 0xBF:
        n = t & 0x1F
        return b[i + 1:i + 1 + n].decode(errors="replace"), i + 1 + n
    simple = {0xC0: None, 0xC2: False, 0xC3: True}
    if t in simple:
        return simple[t], i + 1
    fixed = {0xCA: (">f", 4), 0xCB: (">d", 8), 0xCC: (">B", 1), 0xCD: (">H", 2), 0xCE: (">I", 4), 0xCF: (">Q", 8),
             0xD0: (">b", 1), 0xD1: (">h", 2), 0xD2: (">i", 4), 0xD3: (">q", 8)}
    if t in fixed:
        fmt, n = fixed[t]
        return struct.unpack(fmt, b[i + 1:i + 1 + n])[0], i + 1 + n
    lens = {0xD9: 1, 0xDA: 2, 0xDB: 4, 0xC4: 1, 0xC5: 2, 0xC6: 4}             # str8/16/32, bin8/16/32
    if t in lens:
        k = lens[t]
        n = int.from_bytes(b[i + 1:i + 1 + k], "big")
        raw = b[i + 1 + k:i + 1 + k + n]
        return (raw.decode(errors="replace") if t >= 0xD9 else raw), i + 1 + k + n
    if t in (0xDC, 0xDD):
        k = 2 if t == 0xDC else 4
        return _arr(b, i + 1 + k, int.from_bytes(b[i + 1:i + 1 + k], "big"))
    if t in (0xDE, 0xDF):
        k = 2 if t == 0xDE else 4
        return _map(b, i + 1 + k, int.from_bytes(b[i + 1:i + 1 + k], "big"))
    raise ValueError(f"msgpack type 0x{t:02x} not handled")


def _arr(b, i, n):
    out = []
    for _ in range(n):
        v, i = _unpack(b, i)
        out.append(v)
    return out, i


def _map(b, i, n):
    out = {}
    for _ in range(n):
        k, i = _unpack(b, i)
        v, i = _unpack(b, i)
        out[k] = v
    return out, i


def mpm_call(host: str, method: str, *params, port: int = 49601, timeout: float = 5.0):
    """One msgpack-RPC call to a networked USRP's management daemon. -> the result (raises on an RPC error)."""
    with socket.create_connection((host, port), timeout) as s:
        s.sendall(_pack([0, 1, method, list(params)]))
        buf = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
            try:
                msg, _ = _unpack(buf)
                break
            except (IndexError, struct.error):
                continue
    if not isinstance(msg, list) or len(msg) != 4:
        raise ValueError(f"unexpected MPM answer: {str(msg)[:200]}")
    if msg[2]:
        raise RuntimeError(f"MPM {method}: {msg[2]}")
    return msg[3]


_ADDR_KEYS = ("addr", "second_addr", "third_addr", "fourth_addr")


def data_links(mgmt_addr: str) -> tuple[list[str], dict]:
    """(the IPs the radio streams samples on, its device info) from its management RPC. `get_device_info` needs no
    claim on the radio (nothing it is doing is disturbed) and names its data addresses (addr, second_addr, ...); the
    management address itself is not a streaming link. [] when it does not say — then the data address is asked."""
    try:
        info = mpm_call(mgmt_addr, "get_device_info") or {}
    except Exception:  # noqa: BLE001
        return [], {}
    links = [str(info[k]) for k in _ADDR_KEYS if info.get(k) and str(info[k]) != mgmt_addr]
    return list(dict.fromkeys(links)), info


# --- sample rate and cell ---------------------------------------------------------------------------------------- #
def srate_for(bandwidth_mhz: float, dev_type: str) -> tuple[float, float | None]:
    """(sample rate, master clock rate) for a channel on this radio: the smallest NR rate that holds the channel
    (>= 1.15 x its bandwidth) and divides one of the radio's master clocks (a clock-flexible radio runs at the rate)."""
    p = profile(dev_type)
    need = bandwidth_mhz * 1e6 * 1.15
    for sr in SRATES:
        if sr < need:
            continue
        if p.get("mcr"):
            for mcr in p["mcr"]:
                ratio = mcr / sr
                if abs(ratio - round(ratio)) < 1e-6 and round(ratio) >= 1:
                    return sr, mcr
        elif sr <= p.get("max_rate", 61.44e6):
            return sr, None
    raise ValueError(f"no sample rate on a {dev_type or 'this'} radio holds a {bandwidth_mhz} MHz channel")


def arfcn_to_mhz(n: int) -> float:
    """NR-ARFCN -> frequency (TS 38.104 5.4.2.1)."""
    if n < 600000:
        return 0.005 * n
    if n < 2016667:
        return 3000 + 0.015 * (n - 600000)
    return 24250.08 + 0.06 * (n - 2016667)


def mhz_to_arfcn(f: float) -> int:
    if f < 3000:
        return round(f / 0.005)
    if f < 24250:
        return 600000 + round((f - 3000) / 0.015)
    return 2016667 + round((f - 24250.08) / 0.06)


# the transmission bandwidth in resource blocks (TS 38.104 Table 5.3.2-1): {scs kHz: {channel MHz: N_RB}}
N_RB = {15: {5: 25, 10: 52, 15: 79, 20: 106, 25: 133, 30: 160, 40: 216, 50: 270},
        30: {5: 11, 10: 24, 15: 38, 20: 51, 25: 65, 30: 78, 40: 106, 50: 133, 60: 162, 70: 189, 80: 217, 90: 245,
             100: 273}}


def occupied_mhz(bandwidth_mhz: float, scs_khz: int) -> float:
    n = (N_RB.get(int(scs_khz)) or {}).get(int(bandwidth_mhz))
    return n * 12 * scs_khz / 1000 if n else bandwidth_mhz


def check_cell(band: int, dl_arfcn: int, bandwidth_mhz: float, scs_khz: int | None = None) -> str:
    """'' if the carrier (centre dl_arfcn) fits its operating band with its transmission bandwidth, else why not."""
    b = BANDS.get(int(band))
    if not b:
        return ""                                   # a band this table does not know: OCUDU's own validator judges it
    scs = scs_khz or scs_for(band)
    if int(bandwidth_mhz) not in (N_RB.get(int(scs)) or {}):
        return f"{bandwidth_mhz} MHz is not an NR channel bandwidth at {scs} kHz subcarrier spacing"
    f = arfcn_to_mhz(int(dl_arfcn))
    occ = occupied_mhz(bandwidth_mhz, scs)
    lo, hi = f - occ / 2, f + occ / 2
    if lo < b[0] or hi > b[1]:
        return (f"a {bandwidth_mhz} MHz carrier ({occ:.2f} MHz of resource blocks) at {f:.2f} MHz (NR-ARFCN {dl_arfcn}) "
                f"spans {lo:.2f}-{hi:.2f} MHz, outside band n{band} ({b[0]}-{b[1]} MHz DL)")
    return ""


def default_cell(band: int, bandwidth_mhz: float) -> int:
    """A carrier centre inside the band (10 MHz in from its lower edge) on the 30 kHz grid — a SUGGESTION only: the
    frequency to transmit on is the operator's."""
    b = BANDS.get(int(band)) or (3300, 3800, "TDD")
    occ = occupied_mhz(bandwidth_mhz, scs_for(band))
    n = mhz_to_arfcn(b[0] + occ / 2 + 10)
    return n + (n % 2)


def scs_for(band: int) -> int:
    """The subcarrier spacing a cell of this band uses by default: 30 kHz on the TDD mid-bands, 15 kHz on FDD."""
    b = BANDS.get(int(band))
    return 30 if b and b[2] == "TDD" else 15
