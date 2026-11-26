# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
fronthaul.py — WHICH host port a split-7.2 radio unit is on, measured, never written down (operator 2026-10-20: "check
which PF the LiteON is connected to first; if there is no PTP, change the config anyway and say the radio is not
connected").

A fronthaul port is an SR-IOV physical function that carries none of the host's own networking (no IP address, no
macvlan / bridge / bond on top). On each one the host is asked, at the same time:
  * carrier — a cable with a live far end (a port that is down is brought up for the look, then put back down);
  * the radio unit's own MAC (ru_mac_addr of the DU config) — proof the RU is there (an RU usually stays silent until
    the DU sends to it, so its absence proves nothing);
  * PTP announces — the fronthaul timing network: grandmaster identity, domain, clock class;
  * a ptp4l already running on it.
The port is the one with the RU's MAC; else the one with a PTP grandmaster; else the one ptp4l runs on; else the
operator's own recipe names it (a hint, said so); else none — and every candidate's evidence is kept for the answer.

VF k of a PF has the PCI routing id  pf + sriov_offset + k * sriov_stride  (PCIe SR-IOV), so the VF addresses a config
must name are known before the VFs exist.
"""
from __future__ import annotations

import re
import shlex

_IF = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
_MAC = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_PCI = re.compile(r"^([0-9a-f]{4}):([0-9a-f]{2}):([0-9a-f]{2})\.([0-7])$")
LOOK_S = 6

_PORTS = r'''
for n in /sys/class/net/*; do
  d=$(basename "$n"); t=$(cat "$n/device/sriov_totalvfs" 2>/dev/null) || continue; [ "${t:-0}" -gt 0 ] || continue
  pci=$(basename "$(readlink -f "$n/device")")
  ips=$(ip -o addr show dev "$d" scope global 2>/dev/null | wc -l)
  up=$(ls -d "$n"/upper_* "$n"/master 2>/dev/null | wc -l)
  echo "@@PF $d $pci $(ls -d "$n"/device/virtfn* 2>/dev/null | wc -l) $t $(cat "$n/device/sriov_offset" 2>/dev/null || echo -) $(cat "$n/device/sriov_stride" 2>/dev/null || echo -) $(cat "$n/operstate") $ips $up"
done
for p in $(pgrep -x ptp4l); do echo "@@PTP4L $(tr '\0' ' ' < /proc/$p/cmdline)"; done
'''

_LOOK = r'''
look() {
  d=$1; was=up
  ip -o link show dev "$d" | grep -q "[<,]UP[,>]" || { was=down; ip link set dev "$d" up; }
  for i in 1 2 3 4 5 6; do [ "$(cat /sys/class/net/$d/carrier 2>/dev/null)" = 1 ] && break; sleep 1; done
  c=$(cat /sys/class/net/$d/carrier 2>/dev/null || echo 0)
  {
    echo "@@CARRIER $d $c $was"
    if [ "$c" = 1 ]; then
      timeout __S__ tcpdump -nei "$d" -c 400 2>/dev/null | sed "s/^/@@F $d /"
      timeout 4 tcpdump -nei "$d" -vv -c 2 "ether proto 0x88f7 and ether[14] & 0x0f = 11" 2>/dev/null | sed "s/^/@@P $d /"
    fi
  } > "/tmp/tossi-anaf-fh-$d.out"
  [ "$was" = down ] && ip link set dev "$d" down
}
for d in __IFS__; do look "$d" & done; wait
for d in __IFS__; do cat "/tmp/tossi-anaf-fh-$d.out" 2>/dev/null; rm -f "/tmp/tossi-anaf-fh-$d.out"; done
'''


def vf_pci(pf_pci: str, offset: int, stride: int, k: int) -> str:
    """The PCI address of VF k of the PF at `pf_pci` (routing id arithmetic)."""
    m = _PCI.match(pf_pci.lower())
    if not m:
        raise ValueError(f"not a PCI address: {pf_pci}")
    dom, bus, dev, fn = (int(x, 16) for x in m.groups())
    rid = (bus << 8 | dev << 3 | fn) + offset + k * stride
    return f"{dom:04x}:{rid >> 8 & 0xff:02x}:{rid >> 3 & 0x1f:02x}.{rid & 7}"


def ports(run) -> tuple[list[dict], dict[str, str]]:
    """SR-IOV PFs of the host: [{if, pci, numvfs, totalvfs, offset, stride, state, ips, uppers}], and the interface
    each running ptp4l serves -> its command line."""
    out = run(f"bash -c {shlex.quote(_PORTS)}") or ""
    pfs, ptp = [], {}
    for ln in out.splitlines():
        p = ln.split()
        if ln.startswith("@@PF ") and len(p) == 10:
            pfs.append({"if": p[1], "pci": p[2], "numvfs": _int(p[3]), "totalvfs": _int(p[4]),
                        "offset": _int(p[5]), "stride": _int(p[6]), "state": p[7], "ips": _int(p[8]),
                        "uppers": _int(p[9])})
        elif ln.startswith("@@PTP4L "):
            args = p[1:]
            for i, a in enumerate(args[:-1]):
                if a == "-i":
                    ptp[args[i + 1]] = " ".join(args)
    return pfs, ptp


def _int(s: str) -> int | None:
    return int(s) if s.lstrip("-").isdigit() else None


def look(run, ifs: list[str]) -> dict[str, dict]:
    """Listen on each port at once: carrier, source MACs (with VLANs / ethertypes), PTP announces."""
    ifs = [i for i in ifs if _IF.match(i)]
    if not ifs:
        return {}
    script = _LOOK.replace("__IFS__", " ".join(ifs)).replace("__S__", str(LOOK_S))
    out = run(f"bash -c {shlex.quote(script)}") or ""
    res = {i: {"carrier": None, "was": "", "macs": {}, "ptp": {}} for i in ifs}
    for ln in out.splitlines():
        p = ln.split(" ", 2)
        if len(p) < 3 or p[1] not in res:
            continue
        r, body = res[p[1]], p[2]
        if p[0] == "@@CARRIER":
            c, was = (body.split() + ["", ""])[:2]
            r["carrier"], r["was"] = c == "1", was
        elif p[0] == "@@F":
            m = re.match(r"\S+ ([0-9a-f:]{17}) > ([0-9a-f:]{17})", body)
            if m:
                r["macs"][m.group(1)] = r["macs"].get(m.group(1), 0) + 1
        elif p[0] == "@@P":
            for key, rx in (("gm", r"(?:grandmaster|gm) (?:id|identity)\s*:?\s*(0x[0-9a-f]+)"),
                            ("clock", r"clock identity\s*:?\s*(0x[0-9a-f]+)"),
                            ("domain", r"domain\s*:?\s*(\d+)"), ("class", r"gm clock class\s*:?\s*(\d+)"),
                            ("steps", r"steps removed\s*:?\s*(\d+)")):
                m = re.search(rx, body, re.I)
                if m and key not in r["ptp"]:
                    r["ptp"][key] = m.group(1)
            m = re.match(r"\S+ ([0-9a-f:]{17}) >", body)
            if m and "from" not in r["ptp"]:
                r["ptp"]["from"] = m.group(1)
    return res


def locate(run, ru_macs: list[str], hint: str = "") -> dict:
    """{pf, pci, offset, stride, numvfs, totalvfs, how, ru_seen, ptp, ptp4l, ports: [evidence]} — pf '' when no port
    can be named. `hint`: the port the operator's own recipe names, used only when nothing is measured."""
    ru = {m.lower() for m in ru_macs if _MAC.match(str(m).lower())}
    pfs, ptp4l = ports(run)
    cands = [p for p in pfs if not p["ips"] and not p["uppers"]]
    seen = look(run, [p["if"] for p in cands])
    ev = []
    for p in cands:
        s = seen.get(p["if"]) or {}
        rus = sorted(ru & set(s.get("macs") or {}))
        ev.append({**p, "carrier": s.get("carrier"), "was": s.get("was"), "ru_seen": rus,
                   "ptp": s.get("ptp") or {}, "ptp4l": ptp4l.get(p["if"], ""),
                   "sources": sorted(s.get("macs") or {}, key=lambda m: -(s.get("macs") or {})[m])[:6]})
    tests = (("ru", lambda e: e["ru_seen"]), ("ptp", lambda e: e["ptp"]), ("ptp4l", lambda e: e["ptp4l"]))
    pool, pick, why, tie = ev, None, "", []
    for name, test in tests:                     # each test narrows the ports the earlier ones left
        hit = [e for e in pool if test(e)]
        if len(hit) == 1:
            pick, why = hit[0], name
            break
        if len(hit) > 1:
            pool, tie = hit, hit
    if pick is None and hint and any(e["if"] == hint for e in (tie or ev)):
        pick, why = next(e for e in (tie or ev) if e["if"] == hint), "hint"
    how = ""
    if pick is not None:
        how = {"ru": f"the radio unit's own MAC {', '.join(pick['ru_seen'])} is seen on it",
               "ptp": f"the fronthaul PTP grandmaster {pick['ptp'].get('from') or pick['ptp'].get('clock') or '?'} "
                      f"(domain {pick['ptp'].get('domain', '?')}) announces on it",
               "ptp4l": f"ptp4l runs on it ({pick['ptp4l'][:80]})",
               "hint": (f"{len(tie)} ports look alike ({', '.join(e['if'] for e in tie)}): " if tie else
                        f"nothing measured names a port (no RU MAC, no PTP on {[e['if'] for e in ev]}): ")
               + f"{hint}, the port the operator's recipe names"}[why]
        if tie and why != "hint":
            how += f" (the only one of {', '.join(e['if'] for e in tie)})"
    elif tie:
        how = f"{len(tie)} ports look alike ({', '.join(e['if'] for e in tie)}) and nothing tells them apart"
    res = {"pf": "", "how": how, "ru_seen": [], "ptp": {}, "ptp4l": "", "ports": ev}
    if pick:
        res.update({k: pick[k] for k in ("pci", "offset", "stride", "numvfs", "totalvfs", "ru_seen", "ptp", "ptp4l")},
                   pf=pick["if"])
    return res


def connected_text(loc: dict, ru_name: str = "the radio unit") -> str:
    """What the measurement says about the radio for the operator, in one sentence."""
    if not loc.get("pf"):
        return f"{ru_name} is not connected to this server: no fronthaul port sees its MAC or a PTP grandmaster " \
               f"({', '.join(e['if'] + (' no carrier' if e.get('carrier') is False else '') for e in loc.get('ports') or []) or 'no SR-IOV port free'})"
    if loc.get("ru_seen"):
        return f"{ru_name} is connected on {loc['pf']} (its MAC {', '.join(loc['ru_seen'])} is seen there)"
    if loc.get("ptp"):
        return f"{ru_name}'s fronthaul network is on {loc['pf']} (PTP grandmaster {loc['ptp'].get('from') or '?'}, " \
               f"domain {loc['ptp'].get('domain', '?')}, clock class {loc['ptp'].get('class', '?')}); {ru_name} itself " \
               f"answers only once the DU sends to it"
    return f"{ru_name} is NOT seen and no PTP reaches this server ({loc['how']}): the DU is configured, but it cannot " \
           f"reach {ru_name} until the fronthaul is cabled and PTP runs"
