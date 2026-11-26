# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
bess.py — the UPF agent's own per-session view of BESS, every cycle a session exists:

  1. which sessions BESS was told to program (pfcp-agent PDR log: TEID, UE IP, F-SEID)
  2. did this session's packets REACH BESS   — capture on BESS's own `access` (uplink GTP-U, TEID + UE IP)
                                                and `core` (downlink, to the UE IP) inside the bessd container
  3. did they LEAVE BESS                     — the UE's packets out on `core`; downlink GTP-U out on `access`
  4. WHERE inside the pipeline they died    — every module's gate counters (`bessctl show module`) read
                                                before and after the SAME capture window: the drop sinks that
                                                grew while the session lost packets (exact when a sink grew
                                                by exactly the number lost)
A UE sending a TEID BESS was never programmed with is named explicitly — that is a pdrLookup miss by
construction. Read-only: tcpdump + `bessctl show module` (never a bessctl command that changes state).
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter

from TossiANAF_core import datapath, service_truth, tools
from TossiANAF_core.model import fact

WINDOW_S = int(__import__("os").getenv("UPF_BESS_WINDOW_S", "12"))
_OG = re.compile(r"(\d+): batches \d+\s+packets (\d+)\s+-> \d+:(\S+)")
_MOD = re.compile(r"^  (\S+)::(\w+)", re.M)


def _modules(txt: str) -> tuple[dict, dict]:
    """-> (module -> class, {(src, gate, dst): packets})"""
    cls, edges = {}, {}
    for block in re.split(r"\n(?=  \S)", "\n" + txt):
        h = _MOD.search(block)
        if not h:
            continue
        cls.setdefault(h.group(1), h.group(2))
        og = block.split("Output gates:", 1)[1] if "Output gates:" in block else ""
        for g, p, dst in _OG.findall(og):
            edges[(h.group(1), int(g), dst)] = int(p)
    return cls, edges


_PORT = re.compile(r"^\s{2}(\S+)\s+Driver", re.M)


def _ports(txt: str) -> dict[str, tuple[int, int]]:
    """`bessctl show port` -> {port: (rx packets, tx packets)}."""
    out: dict[str, tuple[int, int]] = {}
    blocks = _PORT.split(txt or "")
    for name, body in zip(blocks[1::2], blocks[2::2]):
        rx = re.search(r"Inc/RX\s+packets:\s*([\d,]+)", body)
        tx = re.search(r"Out/TX\s+packets:\s*([\d,]+)", body)
        out[name] = (int(rx.group(1).replace(",", "")) if rx else 0, int(tx.group(1).replace(",", "")) if tx else 0)
    return out


def _port(ports: dict, ifname: str) -> str:
    """The BESS port of an interface (access -> accessFast)."""
    return next((n for n in ports if n.lower().startswith(ifname.lower())), ifname)


def _ipof(tok: str) -> str:
    """'192.168.100.36.443' (tcpdump addr.port) or '192.168.100.36' -> the IPv4 address."""
    return tok.rsplit(".", 1)[0] if tok.count(".") == 4 else tok


def _in(pool, ip) -> bool:
    try:
        return ipaddress.ip_address(ip) in pool
    except (TypeError, ValueError):
        return False


def _epoch(ts: str) -> float | None:
    import datetime as dt
    try:
        return dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def session_view(pod: str, f: dict, programmed: dict[str, dict], active: list[str] | None = None,
                 bessd_started: str = "", sessions: list[dict] | None = None,
                 flushed: dict[str, dict] | None = None) -> list[dict]:
    """programmed: UE IP -> {teid, fseid, ts} from the pfcp-agent's PDR log (uplink PDRs; the sessions of a dropped
    PFCP connection are taken out). active: UE IPs the SMF holds active sessions for (CP agent) — when known, only those
    count. sessions: the SMF's session list [{imsi, pdu, ip, dnn}] — names each tunnel's DNN in what was dropped.
    flushed: UE IP -> the session the pfcp-agent DELETED when its PFCP connection dropped (live.py)."""
    pool = ipaddress.ip_network(f["ue_pool"]) if f.get("ue_pool") else None
    n3, acc, core = f.get("n3_ip"), f.get("n3_ifname", "access"), f.get("n6_ifname", "core")
    if not (pool and n3):
        return []
    w = WINDOW_S
    cmd = (f"bessctl show module > /tmp/.m0 2>&1; bessctl show port > /tmp/.p0 2>&1; "
           f"timeout {w} tcpdump -ni {acc} -c 400 -xx 'udp port 2152 and host {n3}' > /tmp/.a 2>/dev/null & "
           f"timeout {w} tcpdump -ni {core} -c 400 -nn 'net {pool}' > /tmp/.c 2>/dev/null & wait; "
           f"bessctl show module > /tmp/.m1 2>&1; bessctl show port > /tmp/.p1 2>&1; "
           f"echo ===M0===; cat /tmp/.m0; echo ===A===; cat /tmp/.a; "
           f"echo ===C===; cat /tmp/.c; echo ===P0===; cat /tmp/.p0; echo ===P1===; cat /tmp/.p1; "
           f"echo ===M1===; cat /tmp/.m1")
    raw = tools._pod_exec("upf", ["sh", "-c", cmd], container="bessd", pod=pod)
    if "===M1===" not in raw:
        return [fact("bess-view", None, "upf", f"could not observe BESS: {raw.strip()[-200:]}",
                     source="bessd container", scope=f"{pod}/bessd")]
    part = lambda t: raw.split(f"==={t}===")[1].split("===")[0] if f"==={t}===" in raw else ""  # noqa: E731
    cls, e0 = _modules(part("M0"))
    _, e1 = _modules(part("M1"))
    sinks = Counter()
    for (src, g, dst), p in e1.items():
        if cls.get(dst) == "Sink" and p - e0.get((src, g, dst), 0) > 0:
            sinks[f"{src}:gate{g}->{dst}"] += p - e0.get((src, g, dst), 0)
    frames = datapath._parse_frames(part("A"))
    core_lines = part("C").splitlines()
    p0, p1 = _ports(part("P0")), _ports(part("P1"))
    tx = {d: p1.get(n, (0, 0))[1] - p0.get(n, (0, 0))[1] for d, n in (("core", _port(p1, core)), ("access", _port(p1, acc)))}
    # a capture inside the pod does NOT see what BESS transmits in af_packet mode (live 2026-09-26: "400 in, 0 out"
    # while the UE browsed). If the port sent packets that the capture did not show, egress is judged from BESS's
    # own counters + drop sinks, not from the capture.
    pool_out = sum(1 for ln in core_lines for m in [re.search(r"IP (\S+) >", ln)] if m and _in(pool, _ipof(m.group(1))))
    tx_blind = {"core": tx["core"] > 0 and pool_out == 0,
                "access": tx["access"] > 0 and not any(x.get("src") == n3 for x in frames)}
    all_ul = [x for x in frames if x.get("dst") == n3 and x.get("teid") is not None]
    known = {p["teid"] for p in programmed.values()}               # every uplink tunnel the pfcp-agent programmed
    ul = [x for x in frames if x.get("dst") == n3 and x.get("teid") is not None and _in(pool, x.get("inner_src"))]
    wire = Counter((x["inner_src"], x["teid"]) for x in ul)
    # WHICH sessions to judge: every UE whose uplink is on the wire now, plus the SMF's active sessions. The
    # SMF list only ADDS a UE, never removes one: for a UPF-allocated pool (the internet DNN) the SMF never
    # logs the UE IP, so a live, programmed session is simply absent from it. A programmed UE that is
    # neither live nor SMF-active is a stale add (the pfcp-agent does not log deletions) and is not judged.
    ues = sorted({ue for ue, _ in wire} | set(active or []))
    scope_w = f"{w}s capture on BESS {acc}/{core} + bessctl show module deltas"
    sink_txt = ", ".join(f"{k} +{v}" for k, v in sinks.most_common(6)) or "none"
    # evidence for whoever diagnoses drops: which uplink tunnels have no session in BESS
    orphan = Counter((x.get("inner_src"), x["teid"]) for x in all_ul if x["teid"] not in known)
    dropped = sum(sinks.values())
    live_ues = set(active or []) | {ue for ue, _ in wire}
    stale_dl = Counter(m.group(1) for ln in core_lines for m in [re.search(r"> (\d+\.\d+\.\d+\.\d+)(?:\.\d+)?:", ln)]
                       if m and _in(pool, m.group(1)) and active is not None and m.group(1) not in live_ues)
    explained = sum(orphan.values()) + sum(stale_dl.values())
    if dropped and active is not None and dropped <= explained:
        # traffic for released sessions / unknown tunnels (servers still answering an old UE address) — BESS is
        # RIGHT to drop it; no live session is affected (live: +8 drops per 12 s with the gNB switched off)
        return [fact("bess-drops", True, "upf",
                     f"BESS dropped {dropped} packet(s) in {w}s ({sink_txt}), all of it traffic for released sessions "
                     f"or unknown tunnels: downlink to {dict(stale_dl.most_common(4))}, uplink TEIDs "
                     f"{sorted({t for _, t in orphan})[:6]} — expected, no live session affected",
                     source="bessctl show module (before/after) + capture on BESS core/access + SMF active sessions",
                     scope=scope_w, confidence="medium", sinks=dict(sinks))] + _per_ue(
            ues, programmed, wire, sinks, sink_txt, core_lines, frames, n3, acc, core, w, bessd_started, active, tx, tx_blind, flushed, sessions)
    if dropped and not known and not all_ul:
        # BESS holds NO session and no UE sends on any tunnel: no UE's traffic can be lost here (live uplink with no
        # session IS lost traffic — e.g. BESS lost its sessions — and stays a fault below). What it drops is what reaches its interfaces without
        # a session — LAN broadcast, ARP, STP, stray GTP (live 2026-10-20 on five: its access/core macvlans sit on the
        # office LAN and the drops were STP, ARP and UDP broadcasts; the incident stayed open while nothing was wrong).
        # A UE that cannot get a session shows in the registration / PDU-session facts, not here.
        return [fact("bess-drops", True, "upf",
                     f"BESS dropped {dropped} packet(s) in {w}s ({sink_txt}) while it holds no session and no UE sends on "
                     f"any tunnel — non-session frames reaching its interfaces (LAN broadcast, ARP, STP); no UE traffic "
                     f"can be affected", source="bessctl show module (before/after) + pfcp-agent PDR log",
                     scope=scope_w, confidence="medium", sinks=dict(sinks))] + _per_ue(
            ues, programmed, wire, sinks, sink_txt, core_lines, frames, n3, acc, core, w, bessd_started, active, tx, tx_blind, flushed, sessions)
    pdr_fail = sum(v for k, v in sinks.items() if "pdrlookupfail" in str(k).lower())
    stray = sum(orphan.values())                       # uplink seen on tunnels BESS holds NO session for
    live_ul = sum(1 for x in all_ul if x["teid"] in known)
    # stray only when the window's uplink SHOWS it: frames on unknown tunnels that account for the drops, or unknown
    # tunnels and no live one at all (live 2026-10-14 tests: the broader "any pdrLookupFail while BESS holds a session"
    # also hid drops ON a live tunnel — the 2026-09-30 phone DNS dropped on its own IMS session)
    if dropped and known and pdr_fail >= dropped and stray and (stray >= pdr_fail or not live_ul):
        # a pdrLookupFail is an uplink packet for a TEID with NO PDR — a live, programmed session never hits it (it
        # HAS a PDR). While BESS holds live session(s), these are stray packets on a released / old tunnel (a UE that
        # re-attached with a new TEID): BESS is right to drop them and no live session is affected (live 2026-10-01:
        # 6 pkt/12s on stale TEID 97 while the live session ran on 119-124 flipped the whole portal to 'degraded').
        # A real loss of a live session's PDR surfaces in THAT session's ue-service / bess-uplink fact, not here.
        return [fact("bess-drops", True, "upf",
                     f"BESS dropped {dropped} packet(s) in {w}s ({sink_txt}) — all uplink packets for TEID(s) with no "
                     f"PDR (pdrLookupFail) while BESS holds live session(s) {sorted(known)[-6:]}: stray packets from a "
                     f"released/old tunnel, BESS is right to drop them; no live session affected",
                     source="bessctl show module (before/after) + capture on BESS access + pfcp-agent PDR log",
                     scope=scope_w, confidence="medium", sinks=dict(sinks))] + _per_ue(
            ues, programmed, wire, sinks, sink_txt, core_lines, frames, n3, acc, core, w, bessd_started, active, tx, tx_blind, flushed, sessions)
    if dropped and known and pdr_fail >= dropped and not all_ul:
        # pdrLookupFail drops while BESS holds live sessions, and the capture saw NO uplink in the window to say whose
        # they were: neither a proven fault nor proven stray traffic (live 2026-10-14: +8 per 12 s with the UEs idle)
        return [fact("bess-drops", None, "upf",
                     f"BESS dropped {dropped} packet(s) in {w}s ({sink_txt}) — uplink with no PDR — while it holds live "
                     f"session(s) {sorted(known)[-6:]}; the capture saw no uplink in the window to attribute them (a "
                     f"live tunnel's loss shows in that UE's own bess-uplink / ue-service fact)",
                     source="bessctl show module (before/after) + capture on BESS access + pfcp-agent PDR log",
                     scope=scope_w, confidence="low", sinks=dict(sinks))] + _per_ue(
            ues, programmed, wire, sinks, sink_txt, core_lines, frames, n3, acc, core, w, bessd_started, active, tx, tx_blind, flushed, sessions)
    # WHAT the uplink in the window was — every tunnel named by its session and DNN (live 2026-09-30: the drops were the
    # phone's DNS to 8.8.8.8 on its IMS tunnel, and nothing said so; they were investigated as a BESS fault)
    flows = datapath.uplink_flows(frames, n3, sessions=sessions, programmed=programmed)
    out = [fact("bess-drops", not dropped, "upf",
                (f"BESS dropped {dropped} packet(s) in {w}s: {sink_txt}"
                 + (f" | uplink tunnels with NO session in BESS: {sorted({t for _, t in orphan})[:6]} from UE address(es) "
                    f"{sorted({u for u, _ in orphan})[:4]}" if orphan else "")
                 + f" | tunnels BESS has sessions for: {sorted(known)[-6:]}"
                 + (f" | uplink on the wire in the same window: {datapath.render_flows(flows)}" if flows else ""))
                if dropped else f"no packet dropped inside BESS in {w}s ({len(all_ul)} uplink frames seen)",
                source="bessctl show module (before/after) + capture on BESS access + pfcp-agent PDR log",
                scope=scope_w, confidence="medium", sinks=dict(sinks),
                **({"orphan_teids": sorted({t for _, t in orphan}), "orphan_ues": sorted({u for u, _ in orphan})}
                   if orphan else {}),
                **({"ul_flows": flows, "wire_ues": sorted({x["src"] for x in flows}),
                    "wire_imsis": sorted({str(x["imsi"]) for x in flows if x.get("imsi")})} if dropped and flows else {}))]
    per = _per_ue(ues, programmed, wire, sinks, sink_txt, core_lines, frames, n3, acc, core, w, bessd_started, active,
                  tx, tx_blind, flushed, sessions)
    judged = [f for f in per if f["id"].startswith(("bess-uplink:", "bess-downlink:"))]
    live_ul = sum(1 for x in all_ul if x["teid"] in known)
    # no live session FAILS (an idle UE has nothing to judge — that is not a failure; live 2026-10-21: 'bess-drops'
    # sat 'Investigating' 35 min with the phone idle while the drops were replies to released sessions + LAN frames
    # that do not parse) and no uplink rode an unknown tunnel: what BESS drops belongs to no live session
    if dropped and not orphan and dropped > live_ul and not any(f["status"] == "fail" for f in judged) \
            and (live_ul == 0 or any(f["status"] == "ok" for f in judged)):
        # (with live uplink in the window, one live session must be SEEN forwarding — the phone's DNS dropped on its own
        # IMS tunnel, 2026-09-30, stays a fault)
        # every live session in the window FORWARDS (its own uplink/downlink facts read ok), no unknown uplink tunnel was
        # seen, and there are MORE drops than live uplink packets (they cannot all be the live sessions' own): the drops
        # are traffic that belongs to no live session — the pdrLookup miss sink takes BOTH
        # directions (one PDR lookup), e.g. replies still arriving for the address of a session released when its UE
        # re-attached. Not a fault of any live session (a real loss shows in that session's own fact); not diagnosed.
        out[0] = {**out[0], "ok": None, "status": "n/a",
                  "evidence": f"n/a — {dropped} packet(s) dropped in {w}s ({sink_txt}) while "
                              + (f"every live session in the window forwards "
                                 f"({[f['id'] for f in judged if f['status'] == 'ok'][:4]})" if live_ul else
                                 "no live session sent uplink in the window and none fails")
                              + ": traffic that "
                              f"belongs to no live session (the PDR-miss sink takes both directions — e.g. replies to the "
                              f"address of a released session). " + str(out[0].get("evidence") or "")}
    return out + per


def _per_ue(ues, programmed, wire, sinks, sink_txt, core_lines, frames, n3, acc, core, w, bessd_started, active,
            tx, tx_blind, flushed=None, sessions=None) -> list[dict]:
    out: list[dict] = []
    flushed = flushed or {}
    for ue in ues[:6]:
        prog = programmed.get(ue)
        sent = {teid: n for (u, teid), n in wire.items() if u == ue}
        s_scope = f"UE {ue}"
        n_in = sum(sent.values())
        n_out = sum(1 for ln in core_lines if re.search(rf"IP {re.escape(ue)}(\.\d+)? >", ln))
        fwd = n_out > 0        # uplink actually leaving BESS decapsulated on core — the session WORKS, whatever the log says
        # 1. the DATAPATH is the truth: if this UE's uplink is being FORWARDED, its session works even when the
        #    pfcp-agent PDR LOG looks stale/behind. A re-established UE whose uplink flowed still showed bess-session
        #    'never programmed'/'TEID mismatch' and kept the portal red (operator 2026-10-01). The not-programmed /
        #    mismatch branches below apply only when the uplink is NOT forwarding (a genuinely broken session).
        if fwd:
            out.append(fact(f"bess-session:{ue}", True, "upf",
                            f"{n_in} uplink pkt in on {acc}, {n_out} decapsulated on {core} — forwarding"
                            + (f" (programmed TEID {prog['teid']}, {prog['ts']})" if prog else
                               f"; the pfcp-agent PDR log is behind (UE sends TEID {sorted(sent)}) but the datapath works"),
                            source="capture on BESS access+core + pfcp-agent PDR log", scope=s_scope, confidence="high"))
        elif prog and bessd_started and prog["ts"] < bessd_started:
            # bessd restarted after this session was programmed: its rule tables started empty again. MEASURED from both
            # ends (the programming time, the restart time, and the uplink not forwarded): every session it held went in
            # the same event — one repair for all of them (live 2026-10-16: unflagged, both UEs waited 6 h behind the
            # crash's "undetermined" verdict)
            sup = next((str(x.get("imsi")) for x in sessions or [] if x.get("ip") == ue and x.get("imsi")), "")
            sup = f"imsi-{sup}" if sup and not sup.startswith("imsi-") else sup
            out.append(fact(f"bess-session:{ue}", False, "upf", f"programmed at {prog['ts']} (TEID {prog['teid']}), "
                            f"but bessd restarted at {bessd_started} — BESS lost this session's rules and the "
                            f"pfcp-agent did not re-program them; every packet of it misses pdrLookup",
                            source="pfcp-agent PDR log + bessd container start", scope=s_scope, confidence="high",
                            since=_epoch(bessd_started), cause_measured=True, flushed_at=_epoch(bessd_started),
                            peer="bessd-restart", ue_ip=ue, **({"supi": sup} if sup else {})))
        elif prog and sent and prog["teid"] not in sent:
            out.append(fact(f"bess-session:{ue}", False, "cp", f"the UE sends TEID(s) {sorted(sent)} but BESS was "
                            f"programmed with TEID {prog['teid']} (F-SEID {prog['fseid']}, {prog['ts']}) — every "
                            f"uplink packet misses pdrLookup", source="pfcp-agent PDR log + capture on BESS "
                            f"{acc}", scope=s_scope, confidence="high"))
        elif prog:
            out.append(fact(f"bess-session:{ue}", True, "upf", f"programmed: TEID {prog['teid']} F-SEID "
                            f"{prog['fseid']} at {prog['ts']}", source="pfcp-agent PDR log", scope=s_scope,
                            confidence="medium"))
        elif ue in flushed and ue in (active or []):
            fl = flushed[ue]
            sup = next((str(x.get("imsi")) for x in sessions or [] if x.get("ip") == ue and x.get("imsi")), "")
            sup = f"imsi-{sup}" if sup and not sup.startswith("imsi-") else sup
            at = __import__("time").strftime("%H:%M:%S", __import__("time").gmtime(fl["flushed_at"]))
            out.append(fact(f"bess-session:{ue}", False, "upf",
                            f"programmed at {fl.get('ts')} (TEID {fl.get('teid')}), but at {at} the pfcp-agent dropped its "
                            f"PFCP connection to {fl.get('peer')} ("
                            + ("no PFCP message from the SMF side for its read timeout"
                               if fl.get("why") == "read timeout" else "the connection was closed")
                            + f") and DELETED every session of that connection from BESS. The SMF still holds this one "
                              f"(the UE{' ' + sup if sup else ''} keeps address {ue}) and never re-sent it: every packet "
                              f"of it misses pdrLookup until the session is established again",
                            source="pfcp-agent log (connection drop) + SMF sessions (master)", scope=s_scope,
                            confidence="high", cause_measured=True, since=fl["flushed_at"], flushed_at=fl["flushed_at"],
                            peer=fl.get("peer"), ue_ip=ue, **({"supi": sup} if sup else {})))
        elif ue in (active or []):
            # measured from both ends: the SMF's session store holds it, the UPF's log has no PDR for it since the
            # pfcp-agent started — the session exists on one side only (e.g. its pfcp-agent restarted: its log and its
            # sessions went together); re-establishing it is the repair, as for a deleted one (live 2026-10-15)
            sup = next((str(x.get("imsi")) for x in sessions or [] if x.get("ip") == ue and x.get("imsi")), "")
            sup = f"imsi-{sup}" if sup and not sup.startswith("imsi-") else sup
            out.append(fact(f"bess-session:{ue}", False, "upf", f"the SMF holds an active session for UE"
                            f"{' ' + sup if sup else ''} {ue} but BESS was never programmed with it (no PDR since the "
                            f"pfcp-agent started): the session exists in the SMF only — the UE keeps its address and has "
                            f"no data until the session is established again",
                            source="SMF session store (CP agent) + pfcp-agent PDR log", scope=s_scope, confidence="high",
                            cause_measured=True, ue_ip=ue, smf_only=True, **({"supi": sup} if sup else {})))
        else:
            out.append(fact(f"bess-session:{ue}", False, "cp", f"uplink from UE {ue} (TEID {sorted(sent)}) reaches "
                            f"BESS but the pfcp-agent never programmed a session for it", source="pfcp-agent PDR "
                            f"log + capture", scope=s_scope, confidence="medium"))
        # a "lost" session (rules gone in a bessd restart, deleted on a PFCP drop, held by the SMF only) whose record is
        # stale — its phone is not attached, or a newer session of that phone replaced it — is no user's outage: n/a,
        # so nothing re-registers or restarts for it (live 2026-10-25, see service_truth)
        last = out[-1] if out else {}
        if last.get("id") == f"bess-session:{ue}" and last.get("status") == "fail" \
                and (last.get("flushed_at") or last.get("smf_only")):
            stale = service_truth.stale_reason(next((x for x in sessions or [] if x.get("ip") == ue), None))
            if stale:
                out[-1] = fact(f"bess-session:{ue}", None, "upf", last["evidence"], source=last["source"],
                               scope=s_scope, na=f"a stale SMF record: {stale}", stale=True, ue_ip=ue,
                               **({"supi": last["supi"]} if last.get("supi") else {}))
        # 2-4. uplink through BESS (n_in / n_out already computed above)
        exact = [k for k, v in sinks.items() if v == n_in]
        if not n_in:
            out.append(fact(f"bess-uplink:{ue}", None, "upf", "", source="capture on BESS", scope=s_scope,
                            na=f"no uplink from this UE reached BESS in {w}s (idle UE, or lost before the UPF — "
                               f"see hop:upf-ingress)"))
        elif not n_out and tx_blind["core"]:
            # the UE's uplink FORWARDS (it does not pdrLookupFail) when it sends the TEID BESS was programmed with:
            # unrelated pdrLookupFail from OTHER (stale/orphan) TEIDs must not be attributed to it (operator 2026-10-01:
            # a UE whose packet the core port forwarded was marked 'dropped' because 12 pdrLookupFail from stale tunnels
            # outnumbered its 1). Only when the UE's own TEID is NOT programmed do the drop sinks count against it.
            ue_matches = bool(prog and prog.get("teid") in sent)
            dropped_here = not ue_matches and (bool(exact) or sum(sinks.values()) >= n_in) \
                and int(tx.get("core") or 0) < n_in
            out.append(fact(f"bess-uplink:{ue}", not dropped_here, "upf",
                            (f"{n_in} GTP-U packets from UE {ue} entered BESS on {acc}; BESS's {core} port sent "
                             f"{tx['core']} packet(s) in the window (its egress is not visible to a capture in the pod) "
                             + (f"and the drop sinks absorbed them: {sink_txt}" + (f" (exact match {exact})" if exact else "")
                                if dropped_here else f"— its TEID {sorted(sent)} matches the programmed PDR, forwarded"
                                if ue_matches else f"and no drop sink absorbed them ({sink_txt}) — forwarded")),
                            source="capture on BESS access + bessctl show port/module deltas", scope=s_scope,
                            confidence="medium", drop_sinks=exact or list(sinks)[:3]))
        else:
            ok = n_out > 0
            out.append(fact(f"bess-uplink:{ue}", ok, "upf",
                            f"{n_in} GTP-U packets from UE {ue} entered BESS on {acc}; {n_out} left decapsulated on "
                            f"{core}" + ("" if ok else f" — BESS dropped them. Drop sinks in the same window: "
                                         f"{sink_txt}" + (f"; exact match with {exact}" if exact else "")),
                            source="capture on BESS access+core + bessctl deltas", scope=s_scope,
                            confidence="high" if ok or exact else "medium", drop_sinks=exact or list(sinks)[:3]))
        # downlink through BESS
        d_in = sum(1 for ln in core_lines if re.search(rf"> {re.escape(ue)}(\.\d+)?:", ln))
        d_out = sum(1 for x in frames if x.get("src") == n3 and x.get("inner_dst") == ue)
        if d_in and not d_out and tx_blind["access"]:
            # downlink drops happen at DOWNLINK sinks — NOT pdrLookupFail, which is the UPLINK PDR-miss sink. Counting
            # uplink pdrLookupFail against a downlink falsely marked a forwarded downlink as dropped and kept the portal
            # red while the UE's internet worked (operator 2026-10-01). Only downlink-side sinks count here.
            dl_sinks = {k: v for k, v in sinks.items() if "pdrlookupfail" not in str(k).lower()}
            # the access port sent at least as many as came in: forwarded (live 2026-10-22: 2 in, 2 out, marked
            # 'dropped' because unrelated pktParse badPkts outnumbered them — the portal said the downlink failed)
            dropped_here = sum(dl_sinks.values()) >= d_in and int(tx.get("access") or 0) < d_in
            dl_txt = ", ".join(f"{k} +{v}" for k, v in sorted(dl_sinks.items(), key=lambda kv: -kv[1])[:4]) or "no downlink drop sink"
            out.append(fact(f"bess-downlink:{ue}", not dropped_here, "upf",
                            f"{d_in} packets to UE {ue} entered BESS on {core}; BESS's {acc} port sent {tx['access']} "
                            f"packet(s) in the window (not visible to a capture in the pod) "
                            + (f"and a downlink drop sink absorbed them: {dl_txt}" if dropped_here
                               else f"and no downlink drop sink absorbed them ({dl_txt}) — forwarded"),
                            source="capture on BESS core + bessctl show port/module deltas", scope=s_scope,
                            confidence="medium"))
        elif d_in:
            ok = d_out > 0
            out.append(fact(f"bess-downlink:{ue}", ok, "upf",
                            f"{d_in} packets to UE {ue} entered BESS on {core}; {d_out} left as GTP-U on {acc}"
                            + ("" if ok else f" — BESS dropped them. Drop sinks in the same window: {sink_txt}"),
                            source="capture on BESS core+access + bessctl deltas", scope=s_scope,
                            confidence="high" if ok else "medium"))
    if active is not None:
        # does the SMF hold this UE's session? A UE whose packets miss BESS while the SMF holds NO session for it keeps
        # using a released one (e.g. srsUE ignoring the network's deregistration): its own fault, not the UPF's
        out = [{**f, "smf_active": f["id"].split(":", 1)[1] in active} for f in out]
    return out
