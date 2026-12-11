# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
live.py — the UPF agent's live analysis of ALL its NFs' logs: pfcp-agent, bessd, routectl (the containers
of a UPF datapath pod) — for EVERY UPF it owns: the primary one (ids unchanged) and each other instance (a replica
in its namespace, or a scaled-out UPF in its own namespace: ids '<kind>:<instance>', attribute upf=<instance>).
(The upf-adapter is a CP-side component and is not used by this operator.)
Every source gets the generic error facts; lifecycle state:

  pfcp-agent  `created PFCPConn from: A to: B` / `removed connection to A` / `shutdown complete for A` /
              `no active PFCP connection` / `PDRs: [PDR(` (a session programmed)   -> N4 peers, session adds
              `association setup done between nodes local: L remote: R` / `error handling PFCP message type
              Association Setup Request, from: R ... error: <why>`                -> does it ACCEPT the SMF (n4-accept)
              `read timeout for connection L<->R` + `removed connection to R`     -> the connection dropped and the
                                                                                     pfcp-agent DELETED its sessions
  routectl    `Missing ARP entries: [...]` (next hops BESS cannot resolve), `Route entry X added to Y`
"""
from __future__ import annotations

import json
import re
import time

from TossiANAF_core import nflog, tools
from TossiANAF_core.livelog import Source, pod_with
from TossiANAF_core.model import fact

ROUTECTL_LOST_S = int(__import__("os").getenv("TOSSIANAF_ROUTECTL_LOST_S", "120"))   # lost this long: not a transient

_CONN = re.compile(r"created PFCPConn from: ([\d.]+):\d+ to: ([\d.]+):\d+")
_GONE = re.compile(r"(?:removed connection to|shutdown complete for) ([\d.]+):\d+")
_ARP = re.compile(r"Missing ARP entries: \[(.*)\]|ARP entries missing\s+next_hops=(\S*)")   # upstream | TossiCore words
_ROUTE = re.compile(r"Route entry (\S+) added to (\w+)|Route added\s+route=(\S+) module=(\w+)")
_PDR = re.compile(r"PDR\(id=(\d+), F-SEID=(\d+), srcIface=(\d+), tunnelIPv4Dst=([\d.]+)/\w+, "
                  r"tunnelTEID=(\d+)/\w+, ueAddress=([\d.]+)")
# the reason ends at a tab (upstream zap shape) or at the double space before fields or the code location (TossiCore)
_REJECT = re.compile(r"error handling PFCP message type Session Establishment Request, from: ([\d.]+):\d+.*?error: (.*?)(?:\t|  )")
_ASSOC_NO = re.compile(r"error handling PFCP message type Association Setup Request, from: ([\d.]+):\d+.*?error: (.*?)(?:\t|  )")
_ASSOC_OK = re.compile(r"association setup done between nodes local: ([\d.]+) remote: ([\d.]+)")
_TIMEOUT = re.compile(r"read timeout for connection [\d.]+:\d+<->([\d.]+):\d+")
# the same pfcp-agent lines in TossiCore words (from 11-04): sentence, then key=value fields
_VAL = r'("(?:[^"\\]|\\.)*"|\S+)'
_CONN_T = re.compile(r"PFCP connection created\s+local=([\d.]+):\d+ remote=([\d.]+):\d+")
_GONE_T = re.compile(r"PFCP connection (?:removed|shut down)\s+smf_addr=([\d.]+):\d+")
_REJECT_T = re.compile(r'PFCP message not handled\s+type="Session Establishment Request" smf_addr=([\d.]+):\d+.*? error=' + _VAL)
_ASSOC_NO_T = re.compile(r'PFCP message not handled\s+type="Association Setup Request" smf_addr=([\d.]+):\d+.*? error=' + _VAL)
_ASSOC_OK_T = re.compile(r"PFCP association set up\s+local_node=([\d.]+) remote_node=([\d.]+)")
_TIMEOUT_T = re.compile(r"PFCP read timeout: is the SMF still alive\?\s+local=[\d.]+:\d+ smf_addr=([\d.]+):\d+")


def _said(v: str) -> str:
    """A field value as the line gave it: unquoted when TossiCore quoted it."""
    if v.startswith('"'):
        try:
            return json.loads(v)
        except ValueError:
            return v.strip('"')
    return v
ASSOC_MIN = 2                  # refused this often in the window, none accepted after: the SMF cannot associate
ARP_STALE_S = 180
WINDOW_S = 300
LOOP_WINDOW_S, LOOP_MIN = 86400, 3          # this many lost-bessd events in a day = a crash loop
_LOST = re.compile(r"error reading from server: EOF|connection reset by peer|connect: connection refused|"
                   r"Error while dialing")


def _pfcp(src: Source, t: float, line: str) -> None:
    st = src.state
    ev = st.setdefault("events", [])                 # (t, what) — the operations a bessd crash can follow
    if "PDRs: [PDR(" in line or "PDRs in the establishment response" in line:
        ev.append((t, "session-add"))
    elif "release allocated IP" in line:
        ev.append((t, "session-release"))
    del ev[:-200]
    if "pfcpiface/" in line and _LOST.search(line):
        # the pfcp-agent lost bessd: one event per crash (the burst of failing calls + reconnect attempts)
        lo = st.setdefault("losses", [])
        if not lo or t - lo[-1]["t"] > 60:
            parsed = nflog.parse(line)
            lo.append({"t": t, "ts": parsed.ts if parsed else line.split("\t", 1)[0], "flow_read": False,
                       "ops_before": [w for tt, w in ev if 0 <= t - tt <= 10]})
            del lo[:-100]
        if ("FlowMeasure read failed" in line or "on module core_measure" in line or "FlowMeasure" in line
                or "module=core_measure" in line):
            lo[-1]["flow_read"] = True
    rj = _REJECT.search(line + "\t") or _REJECT_T.search(line)
    if rj:
        st.setdefault("rejects", []).append((t, rj.group(1), _said(rj.group(2))[:120]))
        del st["rejects"][:-100]
    an = _ASSOC_NO.search(line + "\t") or _ASSOC_NO_T.search(line)
    ao = _ASSOC_OK.search(line) or _ASSOC_OK_T.search(line)
    if an:                                    # the UPF REFUSED the SMF's association, with its own reason
        st.setdefault("assoc_no", []).append((t, an.group(1), _said(an.group(2)).strip()[:160]))
        del st["assoc_no"][:-100]
        st.setdefault("refuse_since", t)
    elif ao:
        st["assoc_ok"] = (t, ao.group(1), ao.group(2))    # (when, its own N4 node address, the SMF side)
        st.pop("refuse_since", None)
    to = _TIMEOUT.search(line) or _TIMEOUT_T.search(line)
    if to:
        st.setdefault("timeouts", {})[to.group(1)] = t
    c = _CONN.search(line) or _CONN_T.search(line)
    g = _GONE.search(line) or _GONE_T.search(line)
    if c:                                     # 'from: <this UPF> to: <the SMF side>' — the peer is the second one
        st.setdefault("peers", {})[c.group(2)] = t
    elif g:
        since = st.setdefault("peers", {}).pop(g.group(1), None)
        if since is not None:
            # the pfcp-agent's Shutdown() deletes every session of that connection from BESS (its store is per
            # connection) — the SMF is not told: it keeps them, the UE keeps its address, the UPF has no rule for it
            why = "read timeout" if t - (st.get("timeouts") or {}).get(g.group(1), -1e9) <= 5 else "closed"
            gone = {ue: {**p, "flushed_at": t, "peer": g.group(1), "why": why}
                    for ue, p in (st.get("programmed") or {}).items() if since - 1 <= p.get("t", 0) <= t}
            for ue in gone:
                st["programmed"].pop(ue, None)
            st.setdefault("flushed", {}).update(gone)
            st.setdefault("drops", []).append({"t": t, "peer": g.group(1), "why": why, "since": since,
                                               "sessions": sorted(gone)})
            del st["drops"][:-20]
    elif "no active PFCP connection" in line:
        st["no_conn"] = t
    elif "PDRs: [PDR(" in line or "PDRs in the establishment response" in line:
        st["session_adds"] = st.get("session_adds", 0) + 1
        st["last_session_add"] = t
        parsed = nflog.parse(line)
        ts = parsed.ts if parsed else line.split("\t", 1)[0]
        for _pid, fseid, iface, _n3, teid, ue in _PDR.findall(line):
            if iface == "1":                  # uplink PDR: what the UE's GTP-U must match in BESS
                st.setdefault("programmed", {})[ue] = {"teid": int(teid), "fseid": fseid, "ts": ts, "t": t}
                (st.get("flushed") or {}).pop(ue, None)      # programmed again: no longer lost


def _routectl(src: Source, t: float, line: str) -> None:
    a, r = _ARP.search(line), _ROUTE.search(line)
    if a:
        listed = a.group(1) if a.group(1) is not None else (a.group(2) or "")
        src.state["arp_missing"] = ([x.strip(" '\"") for x in listed.split(",") if x.strip()], t)
    elif r:
        route, module = (r.group(1), r.group(2)) if r.group(1) else (r.group(3), r.group(4))
        src.state.setdefault("routes", {})[route] = (module, t)
        src.state["last_ok"] = t
    elif "BESS daemon not connected" in line:
        src.state["disconnected"] = t


_EXIT = re.compile(r"->\s*\d+:(\S+)")


def route_exits(show: str) -> list[str]:
    """`bessctl show module accessRoutes` -> the modules its routes lead to (a next hop's DstMAC module), without the
    default exit (accessbad_route): an empty list is an empty route table."""
    out, in_out = [], False
    for line in (show or "").splitlines():
        if line.strip().startswith("Output gates"):
            in_out = True
            continue
        if in_out and line.strip().startswith(("Deadends", "Input gates")):
            break
        m = _EXIT.search(line) if in_out else None
        if m and not m.group(1).endswith("bad_route"):
            out.append(m.group(1))
    return out


class UpfLogs:
    """The three datapath containers' logs of ONE UPF (pfcp-agent, bessd, routectl) and the facts read from them.
    suffix '' = the primary UPF (ids as they always were); ':<instance>' for every other one."""

    def __init__(self, resolve, ns: str | None = None, inst: str = "", suffix: str = ""):
        self.ns, self.inst, self.suffix = ns, inst, suffix
        tag = f":{inst}" if suffix else ""
        self.sources = {
            "pfcp-agent": Source(f"pfcp-agent{tag}", resolve, "pfcp-agent", _pfcp, sbi=False, ns=ns),
            "bessd": Source(f"bessd{tag}", resolve, "bessd", sbi=False, ns=ns),
            "routectl": Source(f"routectl{tag}", resolve, "routectl", _routectl, sbi=False, ns=ns),
        }
        self._mf: dict = {}

    def poll(self) -> None:
        for s in self.sources.values():
            try:
                s.poll()
            except Exception as e:  # noqa: BLE001 — one source must not blind the others
                s.error = f"{type(e).__name__}: {e}"

    def measure_flow(self) -> bool | None:
        """measure_flow in this UPF's config (cached 60 s): whether the FlowMeasure stats read — the proven crash
        path — is still on."""
        if time.time() - self._mf.get("t", 0) < 60:
            return self._mf.get("v")
        raw = tools.kubectl_in(self.ns, ["get", "configmap", "upf", "-o", "jsonpath={.data.upf\\.jsonc}"])
        m = re.search(r'"measure_flow"\s*:\s*(true|false)', raw or "")
        self._mf.update(t=time.time(), v=(m.group(1) == "true") if m else None)
        return self._mf["v"]

    def facts(self, bessd_started: float | None = None) -> list[dict]:
        """bessd_started: epoch of the bessd container's current start — BESS tables (routes, rules) written
        before it are gone, whatever the logs say was added."""
        out = [f for s in self.sources.values() for f in s.facts("upf")]
        sfx, where = self.suffix, (f" of UPF {self.inst}" if self.suffix else "")
        now = time.time()
        p = self.sources["pfcp-agent"]
        if not p.error:
            peers = p.state.get("peers") or {}
            scope = f"pfcp-agent log{where} since {p.first_rt}"
            rej = [(ip, why) for t, ip, why in p.state.get("rejects") or [] if now - t <= WINDOW_S]
            if rej:
                out.append(fact("pfcp-session-rejects" + sfx, False,
                                "cp" if any("association" in w for _, w in rej) else "upf",
                                f"the UPF{where} rejected {len(rej)} PFCP Session Establishment(s) in 5 min: "
                                f"{rej[-1][1]} (from {rej[-1][0]})", source="pfcp-agent log",
                                scope=f"PFCP session establishment{where}, 5 min", window_s=WINDOW_S))
            else:
                out.append(fact("pfcp-session-rejects" + sfx, True, "upf", f"no PFCP session establishment "
                                f"rejected{where} in 5 min", source="pfcp-agent log",
                                scope=f"PFCP session establishment{where}, 5 min", window_s=WINDOW_S))
            no = [(tt, ip, why) for tt, ip, why in p.state.get("assoc_no") or [] if now - tt <= WINDOW_S]
            ok_ = p.state.get("assoc_ok")
            hms = lambda x: time.strftime("%H:%M:%S", time.gmtime(x))    # noqa: E731
            scope_a = f"PFCP Association Setup{where}, 5 min"
            if len(no) >= ASSOC_MIN and not (ok_ and ok_[0] > no[-1][0]):
                why = max({w for _, _, w in no}, key=lambda w: sum(1 for x in no if x[2] == w))
                since = p.state.get("refuse_since") or no[0][0]
                who = f"UPF {self.inst}" if self.suffix else "the UPF"
                out.append(fact("n4-accept" + sfx, False, "upf",
                                f"{who} REFUSES every PFCP Association Setup Request of the SMF side: {len(no)} in "
                                f"5 min from {sorted({ip for _, ip, _ in no})}, its pfcp-agent answering \"{why}\" (refusing "
                                f"since {hms(since)})" + (f"; it last accepted one at {hms(ok_[0])} as node {ok_[1]}"
                                                          if ok_ else "")
                                + " — the SMF cannot associate with it and keeps retrying",
                                source="pfcp-agent log", scope=scope_a, confidence="high", window_s=WINDOW_S, side="upf",
                                reason=why, refused=len(no), since=since, **({"node": ok_[1]} if ok_ else {})))
            elif ok_:
                out.append(fact("n4-accept" + sfx, True, "upf", f"{'UPF ' + self.inst if self.suffix else 'the UPF'} "
                                f"accepted the SMF side's association at "
                                f"{hms(ok_[0])} (node {ok_[1]}, peer {ok_[2]})" + (f"; {len(no)} refusal(s) in 5 min"
                                                                                   if no else ""),
                                source="pfcp-agent log", scope=scope_a, node=ok_[1]))
            if peers:
                out.append(fact("pfcp-peer" + sfx, True, "upf", "PFCP connection(s) from " + ", ".join(
                    f"{ip} since {time.strftime('%H:%M:%S', time.gmtime(t))}" for ip, t in peers.items())
                    + f"; {p.state.get('session_adds', 0)} session(s) programmed since the pod started",
                    source="pfcp-agent log", scope=scope))
            else:
                lost = [d for d in p.state.get("drops") or [] if now - d["t"] <= WINDOW_S]
                none_at = p.state.get("no_conn")
                if lost or (none_at and now - none_at <= WINDOW_S):
                    out.append(fact("pfcp-peer" + sfx, False, "upf", f"the pfcp-agent{where} has NO PFCP connection from "
                                    f"the SMF side (no N4 association) — no session can be programmed"
                                    + (f"; it lost {lost[-1]['peer']} ({lost[-1]['why']}) at "
                                       f"{time.strftime('%H:%M:%S', time.gmtime(lost[-1]['t']))}" if lost else
                                       "; it says it has no active PFCP connection"),
                                    source="pfcp-agent log", scope=scope))
                else:
                    # an association older than the log shows no event in it (live 12-11, three: sessions programmed
                    # and the UE online, the fact "NO PFCP connection" open for hours): unknown, not down
                    out.append(fact("pfcp-peer" + sfx, None, "upf", f"no PFCP connection event in the pfcp-agent{where}'s "
                                    f"log since {p.first_rt}: whether N4 is up is not readable from it",
                                    source="pfcp-agent log", scope=scope))
            # chronic: bessd keeps dying under the pfcp-agent
            lo = [x for x in p.state.get("losses") or [] if now - x["t"] <= LOOP_WINDOW_S]
            if self.measure_flow() is False:         # the proven cause is switched off: judge only what came after
                lo = [x for x in lo if not x["flow_read"]]
            fr = sum(x["flow_read"] for x in lo)
            hm = [time.strftime("%H:%M", time.gmtime(x["t"])) for x in lo]
            out.append(fact("bessd-crash-loop" + sfx, len(lo) < LOOP_MIN, "upf",
                            f"the pfcp-agent{where} lost bessd {len(lo)}x in 24 h at {hm}; {fr} of them while its "
                            f"FlowMeasure stats read was in flight ('preQosFlowMeasure read failed' at the crash second)"
                            + (" — a crash loop: every crash wipes all sessions and routes" if len(lo) >= LOOP_MIN
                               else ""),
                            source="pfcp-agent log (its gRPC to bessd)",
                            scope=f"pfcp-agent log{where} since {p.first_rt}, 24 h", confidence="high",
                            window_s=LOOP_WINDOW_S, losses=len(lo), flow_read=fr,
                            **({"since": lo[0]["t"], "last_at": lo[-1]["t"]} if lo else {})))
        r = self.sources["routectl"]
        arp = r.state.get("arp_missing")
        if not r.error:
            scope = f"routectl missing-ARP scan{where}"
            if arp is None or now - arp[1] > ARP_STALE_S:
                out.append(fact("upf-next-hops" + sfx, None, "upf", "routectl has not reported its ARP scan recently",
                                source="routectl log", scope=scope))
            else:
                out.append(fact("upf-next-hops" + sfx, not arp[0], "infra",
                                f"BESS{where} cannot resolve the MAC of next hop(s) {arp[0]} — routectl keeps pinging "
                                f"them (the host gateway on that side does not answer ARP, or the UPF's kernel never "
                                f"sees the reply: AF_XDP / CNDP hand every packet to BESS)" if arp[0] else
                                f"all BESS next hops resolved (routes: {r.state.get('routes') or {}})",
                                source="routectl log", scope=scope,
                                **({"cause_measured": True, "datapath": True, "missing": arp[0]} if arp[0] else {})))
                # (repaired by the infra agent, which runs host fixers: its own fact upf-gateway-neighbors)
            since = bessd_started or 0
            valid = {pfx: tab for pfx, (tab, t) in (r.state.get("routes") or {}).items() if t >= since}
            when = time.strftime("%H:%M:%S", time.gmtime(since)) if since else "?"
            for tab, fid in (("accessRoutes", "bess-access-routes"), ("coreRoutes", "bess-core-routes")):
                rts = [pfx for pfx, t in valid.items() if t == tab]
                if not rts:
                    # the log has no add since bessd's recorded start: ask BESS itself before calling the table empty
                    # (live 12-11, server .115: routectl's adds stamped 12-09 19:22, bessd "started" 12-10 10:19 by
                    # the node's clock, the tables full: the facts said EMPTY and the NMS said "UPF keeps restarting")
                    exits = self._route_exits(tab)
                    if exits:
                        older = sorted(pfx for pfx, (mod, _t) in (r.state.get("routes") or {}).items() if mod == tab)
                        out.append(fact(fid + sfx, True, "upf",
                                        f"BESS{where} {tab} routes to {', '.join(exits)}"
                                        + (f" (routectl added {older}; its log times are older than bessd's recorded "
                                           f"start {when}: a clock difference, not a lost table)" if older else ""),
                                        source="bessctl show module (the live table)", scope=f"{tab}{where} now",
                                        confidence="high", routes=older, exits=exits))
                        continue
                out.append(fact(fid + sfx, bool(rts), "upf", f"BESS{where} {tab}: {rts}" if rts else
                                f"BESS{where} {tab} is EMPTY — nothing added since bessd started at {when} (a restart "
                                f"clears it; routectl must re-add) — packets toward it die in "
                                f"{tab.replace('Routes', '')}bad_route",
                                source="routectl log (adds after bessd start)", scope=f"{tab}{where} since bessd {when}",
                                confidence="medium", routes=rts, **({"since": since} if since and not rts else {})))
            dis, last_ok = r.state.get("disconnected"), r.state.get("last_ok") or 0
            lost = dis is not None and dis >= since and dis > last_ok
            # routectl reconnects within seconds of a bessd restart: still lost after ROUTECTL_LOST_S is the measured
            # cause of the empty route tables (its own log says so), not a transient
            stuck = lost and time.time() - dis > ROUTECTL_LOST_S
            out.append(fact("routectl-connected" + sfx, not lost, "upf",
                            f"routectl{where} lost bessd ('BESS daemon not connected' at "
                            f"{time.strftime('%H:%M:%S', time.gmtime(dis))}) and has not programmed a route since"
                            + (f" ({int(time.time() - dis)}s) — it does not reconnect by itself" if stuck else "")
                            + " — BESS routes are not being maintained" if lost else f"routectl{where} is programming BESS",
                            source="routectl log", scope=f"routectl <-> bessd gRPC{where}",
                            **({"since": dis} if lost else {}),
                            **({"cause_measured": True, "datapath": True} if stuck else {})))
        if self.suffix:                                  # every fact of a non-primary UPF names it
            out = [{**f, "upf": self.inst} for f in out]
        return out


def _route_exits(self, tab: str) -> list[str]:
    """The live table's exits (read-only `bessctl show module`), cached 60 s; [] when BESS cannot be read."""
    cache = self.__dict__.setdefault("_exits", {})
    hit = cache.get(tab)
    if hit and time.time() - hit[0] < 60:
        return hit[1]
    src = self.sources["routectl"]
    pod = (src.pod or "").split("/")[0]
    got = []
    if pod:
        txt = tools.kubectl_in(src.ns, ["exec", pod, "-c", "bessd", "--", "bessctl", "show", "module", tab], timeout=20)
        got = [] if txt.startswith("[tool-error]") or "[stderr]" in txt else route_exits(txt)
    cache[tab] = (time.time(), got)
    return got


UpfLogs._route_exits = _route_exits


# the primary UPF (the datapath pod in this agent's namespace): module-level, as it always was
PRIMARY = UpfLogs(pod_with("bessd", "upf"))
SOURCES = PRIMARY.sources


def poll() -> None:
    PRIMARY.poll()


def _measure_flow() -> bool | None:
    return PRIMARY.measure_flow()


def facts(bessd_started: float | None = None) -> list[dict]:
    return PRIMARY.facts(bessd_started)
