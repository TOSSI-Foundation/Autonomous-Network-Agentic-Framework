# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
tossicore_cp_agent/domain.py — the TossiCore CONTROL-PLANE domain (data only).

All the CP-specific knowledge the shared engines need: KPIs, log foci, the Mongo probe,
the X.733-classified detection ontology (registration/PFCP/discovery/crashloop/auth/mongo/
cert/endpoint-churn/rogue-IMSI faults), and the PROVEN runbooks. Fixes are operator-proven
or learned+verified — never guessed. Extend the ontology/runbooks to cover more scenarios.
"""
from __future__ import annotations

import os
import re
import time

from TossiANAF_core import deploymode, gnb_state, pfcp, target, tools
from TossiANAF_core.model import Domain, FaultSignature, Kpi, Match, Runbook, Signals, Step, fact
from TossiANAF_core.names import CORE, CP_AGENT


# --- KPIs (real PromQL over the live core) ---------------------------------- #
# NOTE: NO traffic in the window is "no data" (healthy=None = unknown), NOT "0% success"
# (healthy=False = unhealthy). An idle core must not look broken — a success-ratio KPI with a
# zero denominator is undefined, so we return None instead of the misleading 0.0.
def _ratio(metric: str, num_sel: str, den_sel: str = "", window: str = "5m") -> float | None:
    """success-ratio = rate(metric{num})/rate(metric{den}); None if the denominator is 0 (idle core
    -> undefined, not a misleading 0). Metric/label names here are the ACTUAL ones these TossiCore
    NFs export (verified against Prometheus), NOT generic names."""
    den = tools.prom_query(f'sum(rate({metric}{den_sel}[{window}]))')
    if not den:
        return None
    num = tools.prom_query(f'sum(rate({metric}{num_sel}[{window}]))') or 0.0
    return num / den


def registration_success_rate() -> Kpi:
    # AMF exports ngap_messages_total keyed by msg_type (NO success/failure label). A true success
    # ratio isn't emitted, so use a health PROXY: does the AMF RESPOND to registration attempts? =
    # rate(DownlinkNASTransport out) / rate(InitialUEMessage in). ~1 healthy; ~0 = attempts ignored
    # (the auth-timeout storm we saw). None when no attempts (idle core).
    v = _ratio("ngap_messages_total", '{msg_type="DownlinkNASTransport"}', '{msg_type="InitialUEMessage"}',
               window="15m")
    return Kpi("registration_success_rate", v, None if v is None else v >= 0.5,
               "AMF responds to registrations (DL-NAS / InitialUE, 15m)" if v is not None
               else "idle — no registration attempts in the last 15m")


def connected_gnb_count() -> Kpi:
    # NOT count(gnb_session_profile{state="Connected"}): the AMF never removes closed associations, so
    # every gNB restart leaves a stale "Connected" series (seen: 7 for one gNB). Count the verified
    # gNB set instead (AMF kernel N2 SCTP associations, refreshed at the start of this perceive cycle).
    if gnb_state.truth_connected() is None:        # no fresh kernel read: unknown, not a log-inferred guess
        return Kpi("connected_gnb_count", None, None, "no fresh AMF kernel SCTP read")
    n = len(gnb_state.connected_gnbs())
    return Kpi("connected_gnb_count", float(n), n >= 1, "gNBs with a live N2 SCTP association to the AMF")


def _exists(metric: str) -> bool:
    """The metric family is being scraped at all (distinguishes 'zero failures' from 'no data')."""
    return tools.prom_query(f"count({metric})") is not None


# SMF rel-3.x no longer exports n4_messages_total. The N4 truth now comes from the UPF side
# (pfcp_messages_total{message_type,result}). smf_pdu_session_profile is NOT used: like the AMF gNB
# metric it keeps stale series (seen 91 "Active" for one UE while smf_pdu_sessions = 2).
def pdu_session_success_rate() -> Kpi:
    v = _ratio("pfcp_messages_total", '{message_type="Session Establishment Response",result="Success"}',
               '{message_type="Session Establishment Response"}', window="15m")
    return Kpi("pdu_session_success_rate", v, None if v is None else v >= 0.98,
               "N4 session-establishment success (UPF PFCP responses, 15m)" if v is not None
               else "idle — no PDU session establishments in the last 15m")


def pfcp_failure_rate() -> Kpi:
    v = tools.prom_query('sum(rate(pfcp_messages_total{result!="Success"}[5m]))')
    if v is None and _exists("pfcp_messages_total"):
        v = 0.0                      # PFCP is flowing and there are simply no failure series
    return Kpi("pfcp_failure_rate", v, None if v is None else v == 0, "N4/PFCP non-success msgs/s")


def nrf_ausf_discovery_failures() -> Kpi:
    v = tools.prom_query('sum(rate(nrf_messages_total{direction="In",result=~".+",'
                         'result!~"OK|Created|NoContent|Accepted"}[5m]))')
    if v is None and _exists("nrf_messages_total"):
        v = 0.0
    return Kpi("nrf_ausf_discovery_failures", v, None if v is None else v == 0,
               "failed NRF register/discovery responses/s")


# N4 settles or it doesn't: after the UPF restarts, the SMF (via the upf-adapter) sees a new PFCP recovery
# timestamp on every heartbeat and re-sends Association Setup every ~10 s — heartbeats keep succeeding, so
# heartbeat counters look healthy. The SMF's own log of what it SENT is the observation (its N4 counters
# are no longer exported). Read unfiltered so a failed read is UNKNOWN, never an empty "stable" log.
N4_WINDOW_S, N4_MAX_ASSOC = 30, 2


# upstream: "sent PFCP Association Request to NodeID[X]"; TossiCore: "PFCP association request sent to the UPF  upf=X"
_N4_TARGET = re.compile(r"sent PFCP Association Request to NodeID\[([^\]]+)\]|PFCP association request sent to the UPF  .*?\bupf=(\S+)")
_N4_SEEN: dict = {"targets": {}, "recovery_changed": 0}   # NodeID -> association requests in the window; rts changes


def _smf_n4_churn() -> tuple[int, int] | None:
    """Across EVERY SMF replica (each keeps its own N4 associations): the largest per-SMF churn. Which UPF the SMF keeps
    associating with (its NodeID) is kept too: with several UPFs, the one that does not settle is named."""
    worst, targets = None, {}
    for pod in tools.pods_of("smf"):
        out = tools._kubectl(["logs", pod, f"--since={N4_WINDOW_S}s", "--tail=5000"])
        if out.startswith("[tool-error]") or "[stderr]" in out:
            return None                          # one replica unreadable: the churn is unknown, never "stable"
        c = (out.count("sent PFCP Association Request") + out.count("PFCP association request sent to the UPF"),
             out.count("recovery timestamp changed"))
        worst = c if worst is None or c[0] > worst[0] else worst
        for m in _N4_TARGET.finditer(out):
            node = m.group(1) or m.group(2)
            targets[node] = targets.get(node, 0) + 1
    _N4_SEEN["targets"] = targets
    _N4_SEEN["recovery_changed"] = worst[1] if worst else 0
    return worst


def n4_association_stable() -> Kpi:
    c = _smf_n4_churn()
    if c is None:
        return Kpi("n4_association_stable", None, None, "cannot read the SMF log")
    # 1 = stable, 0 = the SMF keeps re-associating; the count is in the detail (live 2026-10-29: the count itself was the
    # value, so a perfectly stable N4 showed '0' on a KPI named "stable")
    _N4_SEEN["count"] = int(c[0])
    stable = c[0] < N4_MAX_ASSOC
    return Kpi("n4_association_stable", 1.0 if stable else 0.0, stable,
               f"{int(c[0])} PFCP Association Request(s) sent by the SMF in {N4_WINDOW_S}s "
               f"('recovery timestamp changed' x{c[1]}; stable below {N4_MAX_ASSOC})")


# Declared operator intent (deployment env), checked against the live config every cycle: a reinstall
# reverted enableUPFAdapter to true while the operator runs it false. Unset = no intent declared, no fact.
INTENT_UPF_ADAPTER = os.getenv("TOSSIANAF_INTENT_SMF_UPF_ADAPTER", "").strip().lower()


def smf_upf_adapter() -> bool | None:
    raw = tools._kubectl(["get", "cm", "smf", "-o", r"jsonpath={.data.smfcfg\.yaml}"])
    m = None if ("[stderr]" in raw or "[tool-error]" in raw) else re.search(r"enableUPFAdapter:\s*(true|false)", raw)
    return (m.group(1) == "true") if m else None


def _intent_facts() -> list[dict]:
    if INTENT_UPF_ADAPTER not in ("true", "false"):
        return []
    live, want = smf_upf_adapter(), INTENT_UPF_ADAPTER == "true"
    return [fact("smf-upf-adapter-intent", None if live is None else live == want, "cp",
                 f"SMF enableUPFAdapter is {live} but the declared intent is {want} (config drift — a reinstall "
                 f"or upgrade reverted it)" if live is not None and live != want else
                 f"SMF enableUPFAdapter={live} (intent {want})", source="SMF configmap smfcfg.yaml",
                 scope=f"{tools.NS}/configmap smf: enableUPFAdapter")]


def _mongo_facts(s: Signals) -> list[dict]:
    """MongoDB (the UDR/NRF store) from rs.status() and a live count — not from logs."""
    states, ctx = s.probes.get("mongo_rs_states"), s.probes.get("mongo_context_count")
    out = [fact("mongo-primary", any(x.endswith("=PRIMARY") for x in states) if states else None, "cp",
                f"replica-set members: {states}" if states else
                f"cannot read the replica set: {s.probes.get('mongo_error') or 'no members reported'}",
                source="MongoDB replSetGetStatus", scope="mongodb replica set")]
    if ctx is not None and ctx >= 0:
        out.append(fact("mongo-context", ctx <= F7_STALE_THRESHOLD, "cp",
                        f"{ctx} UE contextData documents (threshold {F7_STALE_THRESHOLD}; stale build-up makes "
                        f"registered UEs get no network)", source="MongoDB countDocuments",
                        scope="subscriptionData.contextData.amf3gppAccess"))
    return out


_BASE_READY = ["amf", "smf", "nrf", "ausf", "udm", "udr", "pcf", "nssf", "webui", "mongodb", "upf-adapter"]


def _ready_nfs() -> list[str]:
    """The checks always made, and every other NF the core's namespace runs (NEF, NWDAF, an LMF...: found, never
    listed by hand); the UPF is the UPF agent's."""
    found = {tools.nf_type(w) for w in tools.workloads() or []} - {"", "upf"}
    return _BASE_READY + sorted(found - set(_BASE_READY))


def core_nfs_fact(ready: dict[str, bool], detail: dict, upf: tuple[int, int], workloads: list[str] | None) -> dict:
    """How many network functions run, which, and what else runs beside them that is NOT an NF (the answer to "how
    many NFs are running": live 2026-11-13 the agents said 10, counting MongoDB and missing NEF and NWDAF)."""
    nfs = {n: bool(r) for n, r in ready.items() if r is not None and tools.nf_type(n) == n}   # None: not read
    if upf[1]:
        nfs["upf"] = upf[0] == upf[1]
    scope = f"{tools.NS} namespace: its network functions"
    if not nfs:
        return fact("core-nfs", None, "cp", "no network function (NF) of the core could be read", source="k8s",
                    scope=scope)
    up = sorted(n.upper() for n, r in nfs.items() if r)
    down = sorted(n.upper() for n, r in nfs.items() if not r)
    support = []
    for w in sorted(set(workloads or [])):
        if tools.nf_type(w):
            continue
        ok, total = detail.get(w, (0, 0))
        support.append(f"{w} ({ok}/{total} pods Ready)" if total else w)
    ev = (f"{len(nfs)} network functions (NFs) running live in {tools.NS}, {len(up)} of them Ready: {', '.join(up)}"
          + (f"; NOT Ready: {', '.join(down)}" if down else "")
          + (f". Also in the namespace, supporting the NFs but not NFs themselves: {', '.join(support)}" if support
             else "") + ".")
    return fact("core-nfs", not down, "cp", ev, source="k8s workloads and pod Ready conditions", scope=scope,
                nfs=len(nfs), ready=len(up))


def amf_ues_fact(rows: list[dict] | None) -> dict:
    """How many UEs the core has, from the AMF itself: registered, connected now, idle, and their PDU sessions per
    data network. Never an identity (live 2026-11-13: asked how many UEs are connected, the agents answered with the
    registered count: 3 registered, all of them idle, 0 connected)."""
    scope = f"{tools.NS}/amf: its registered UE contexts"
    if rows is None:
        return fact("amf-ues", None, "cp", "the AMF's OAM API (its registered UE contexts) did not answer",
                    source="AMF OAM registered-ue-context", scope=scope)
    from collections import Counter
    n = len(rows)
    conn = sum(1 for r in rows if str(r.get("CmState") or "").upper() == "CONNECTED")
    dnn = Counter(str(p.get("Dnn") or "?") for r in rows for p in r.get("PduSessions") or [])
    ev = (f"UEs registered with the core (the AMF's own UE contexts, RM-REGISTERED): {n}; connected now "
          f"(CM-CONNECTED): {conn}; idle (CM-IDLE: registered, no radio connection at this moment): {n - conn}"
          + ("; PDU sessions the AMF holds: " + ", ".join(f"{k} {v}" for k, v in sorted(dnn.items())) if dnn
             else "; no PDU session") + ".")
    return fact("amf-ues", True, "cp", ev, source="AMF OAM registered-ue-context", scope=scope, ues=n, connected=conn)


def _facts(s: Signals) -> list[dict]:
    from tossicore_cp_agent import live
    k = s.kpis.get("n4_association_stable")
    scope = f"PFCP Association Requests SMF->UPF, last {N4_WINDOW_S}s"
    if not k or k.healthy is None:
        n4 = fact("n4-association-stable", None, "cp", "cannot read the SMF log", source="SMF log",
                  scope=scope, confidence="medium")
    else:
        tg = _N4_SEEN.get("targets") or {}
        n4 = fact("n4-association-stable", k.healthy, "cp",
                  f"{k.detail} — the association never settles (the SMF keeps re-associating"
                  + (f" with NodeID {', '.join(f'{ip} ({n}x)' for ip, n in sorted(tg.items(), key=lambda x: -x[1]))})"
                     if tg else ")")
                  if not k.healthy else f"{k.detail} — association stable",
                  source="SMF log", scope=scope, confidence="medium",
                  **({"targets": sorted(tg), "recovery_changed": _N4_SEEN.get("recovery_changed") or 0}
                     if tg and not k.healthy else {}))
    live.poll()                    # every CP NF's live log: errors, SBI outcomes, UE/session/NRF state
    from TossiANAF_core import restarts
    pods = [p for p in restarts.fetch("pods")                      # upf-0 belongs to the UPF agent
            if not any(c.get("name") == "bessd" for c in (p.get("spec") or {}).get("containers") or [])]
    churn = restarts.container_facts(pods, "cp") + restarts.rollout_facts(
        restarts.fetch("replicasets"), "cp", {n for n in (*_ready_nfs(), "upf-adapter")})
    watched = deploymode.watched_fact("cp", _ready_nfs())   # the CP NFs this agent perceives
    # what the core runs and whom it serves, in one fact each (the answers to "how many NFs / UEs")
    inventory = [core_nfs_fact(s.nf_ready, tools._READY_DETAIL, tools.readiness("upf"), tools.workloads()),
                 amf_ues_fact(live.amf_ues())]
    return [n4, watched, *_intent_facts(), *_mongo_facts(s), *_store_sessions(s, _heartbeats_from_db(s, live.facts())), *churn,
            *_address_facts(s), *_expiry_fact(s), *_notify_fact(s), *_n2_endpoint_fact(), *_nwdaf_facts(), *inventory]


N2_PORT = int(os.getenv("TOSSIANAF_N2_PORT", "38412"))


def _n2_endpoint_fact() -> list[dict]:
    """Where a gNB reaches the AMF's N2 (NGAP over SCTP): the AMF Service's external address — an external IP, a load
    balancer's, or a node port on the node's address — measured from the cluster. A gNB / CU is pointed here (live
    2026-10-28: "point the CU at the AMF" — nothing said where that is, the operator was asked)."""
    raw = tools._kubectl(["get", "svc", "-o", "json"])
    try:
        import json as _json
        items = _json.loads(raw).get("items") or []
    except ValueError:
        return [fact("amf-n2-endpoint", None, "cp", "cannot read the core's Services", source="k8s Service")]
    out = []
    for sv in items:
        ports = [p for p in (sv.get("spec") or {}).get("ports") or []
                 if p.get("protocol") == "SCTP" and (p.get("port") == N2_PORT or p.get("targetPort") == N2_PORT)]
        if not ports or "amf" not in sv["metadata"]["name"]:
            continue
        p, spec = ports[0], sv.get("spec") or {}
        lb = [i.get("ip") or i.get("hostname") for i in ((sv.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []]
        where = [(a, p["port"], "external IP") for a in spec.get("externalIPs") or []] + \
                [(a, p["port"], "load balancer") for a in lb if a]
        if not where and p.get("nodePort"):
            nodes = tools._kubectl(["get", "nodes", "-o",
                                    "jsonpath={.items[*].status.addresses[?(@.type=='InternalIP')].address}"]).split()
            where = [(a, p["nodePort"], "node port") for a in nodes if a and "[" not in a]
        if where:
            a, port, how = where[0]
            out.append(fact("amf-n2-endpoint", True, "cp",
                            f"gNBs reach the AMF's N2 at {a}:{port} (SCTP, Service {sv['metadata']['name']}, {how})"
                            + (f"; also {', '.join(f'{x}:{y}' for x, y, _ in where[1:4])}" if len(where) > 1 else ""),
                            source="k8s Service", scope=f"Service {sv['metadata']['name']}", address=a, port=port))
        else:
            out.append(fact("amf-n2-endpoint", False, "cp",
                            f"the AMF's N2 (Service {sv['metadata']['name']}, port {p['port']}/SCTP) has no address "
                            "outside the cluster: no external IP, load balancer or node port — a gNB on another "
                            "machine cannot reach it", source="k8s Service", scope=f"Service {sv['metadata']['name']}"))
        break
    return out


SM_ACTIVE = 2       # the SMF's SMContextState: Init 0, ActivePending 1, Active 2, ...


def _heartbeats_from_db(s: Signals, facts: list[dict]) -> list[dict]:
    """An nrf-heartbeat:<NF> the NRF log cannot answer is answered from the NRF's own store. Since 2026-11-18 the NRF
    writes its heartbeat lines at DEBUG, so at the default INFO level its log has none; but every heartbeat moves the
    registration's expireAt forward, so a REGISTERED profile of that NF type whose expireAt is not older than two
    keep-alives is alive. Only when the NRF expires registrations (else expireAt is not kept): otherwise unknown."""
    prof, cfg = s.probes.get("nrf_profiles"), _nrf_config()
    if prof is None or not cfg.get("nfProfileExpiryEnable"):
        return facts
    keep, now = int(cfg.get("nfKeepAliveTime") or 60), time.time()
    out = []
    for f in facts:
        typ = str(f.get("id") or "").partition("nrf-heartbeat:")[2]
        mine = [p["expire_at"] for p in prof if typ and p.get("type") == typ and p.get("status") == "REGISTERED"
                and p.get("expire_at")]
        if typ and f.get("status") == "unknown" and mine:
            newest = max(mine)
            ok = newest >= now - 2 * keep
            f = fact(f["id"], ok, "cp",
                     f"{typ} registration renewed until {time.strftime('%H:%M:%S', time.gmtime(newest))} UTC "
                     f"(each heartbeat renews it; keep-alive {keep} s)" if ok else
                     f"{typ} registration expired {int(now - newest)} s ago: no heartbeat since",
                     source="NRF NfProfile expireAt (MongoDB)", scope=f.get("scope") or f"NRF nf profile [{typ}]")
        out.append(f)
    return out


def _store_sessions(s: Signals, facts: list[dict]) -> list[dict]:
    """smf-sessions from the SMF's own session store when it can be read (authoritative: what the SMF holds now);
    the log replay only adds when each session began. Unreadable store: the log view stands as it was."""
    store = s.probes.get("smf_store")
    if store is None:
        return facts
    from tossicore_cp_agent import live
    log_f = next((f for f in facts if f["id"] == "smf-sessions"), None) or {}
    # when each session began, from the log — matched by phone AND address: one address given out again belongs to two
    # phones over time (live 2026-10-25: matched by address alone, an old and a new session got the same start)
    since = {(str(x.get("imsi")), x.get("ip")): x.get("since") for x in log_f.get("list") or [] if isinstance(x, dict)}
    act = [x for x in store if x.get("state") == SM_ACTIVE and x.get("ip") and x["ip"] != "0.0.0.0"]
    lst = [{"imsi": (im := str(x.get("supi") or "").replace("imsi-", "")), "pdu": x.get("pdu"), "ip": x["ip"],
            "since": since.get((im, x["ip"])), "dnn": x.get("dnn"), "gnb_n3": x.get("gnb_n3") or "",
            **({"ref": x["ref"]} if x.get("ref") else {})} for x in act]
    # each record with the AMF's own session of that phone for the same PDU id: a record the AMF replaced is left over
    from TossiANAF_core import service_truth
    for x in lst:
        pdus = live.amf_pdus(x["imsi"])
        cur = pdus.get(service_truth._pdu_key(x.get("pdu")))
        if cur:
            x["amf_ref"] = cur
        if live.amf_attached(x["imsi"]):
            # every session the phone has is in its AMF context: one the AMF does not hold is no session of the phone
            # (live 12-12, three: after the agents' own SMF restart the phone had no session at all, nothing to compare
            # with, and a power-cut leftover read as live again — the repairs of it restarted the SMF once more)
            x["amf_refs"] = sorted(pdus.values())
    pend = sum(1 for x in store if x.get("state") != SM_ACTIVE)
    new = fact("smf-sessions", True, "cp",
               f"{len(lst)} active PDU session(s) in the SMF's session store: "
               + ("; ".join(f"imsi-{x['imsi']} pdu {x['pdu']} ip {x['ip']} dnn {x['dnn']}" for x in lst) or "none")
               + (f" ({pend} other context(s) not active)" if pend else ""),
               source="SMF session store (MongoDB smf.data.smContext)", scope="SMF PDU sessions", confidence="high",
               sessions=len(lst), ue_ips=sorted({x["ip"] for x in lst}), list=lst,
               gnb_n3=sorted({x["gnb_n3"] for x in lst if x["gnb_n3"]}),
               pools=log_f.get("pools") or live._pools(), dnn_mtu=log_f.get("dnn_mtu") or {})
    out = [new if f["id"] == "smf-sessions" else f for f in facts] + ([] if log_f else [new])
    # the gNB N3 addresses the downlink goes to, from the same store (tunnel.ANInformation): authoritative, where the
    # log carries them only in a DEBUG dump (live 2026-11-14: no gnb-n3 fact at all, so 'can the UPF reach the gNB?'
    # stayed unknown while every downlink packet to a gNB on another server was dropped)
    n3 = sorted({x["gnb_n3"] for x in lst if x.get("gnb_n3")})
    if n3:
        g = fact("gnb-n3", True, "ran", "gNB N3 (downlink GTP-U) address(es) of the active sessions, from the SMF's "
                 "session store: " + ", ".join(n3), source="SMF session store (smContext tunnel.ANInformation)",
                 scope="SMF datapath AN tunnel endpoints", confidence="high", addrs=n3)
        out = [x for x in out if x["id"] != "gnb-n3"] + [g]
    # the phones the SMF's store holds sessions of, whose registration the AMF log does not show: asked of the AMF
    # (live 2026-10-25: such a phone's old session stayed 'unknown', so its lost session looked repairable)
    return out + live._amf_asked([x["imsi"] for x in lst], {f["id"] for f in out if f["id"].startswith("ue:")}, "")


_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
DEAD_PEER_WINDOW_S = 600


def _address_facts(s: Signals) -> list[dict]:
    """Who owns an address NOW (pods + services) vs who the NRF and the NFs still point at. Generic for every
    NF: an NRF registration nobody backs, and an NF calling an address nobody has, after an NF was replaced."""
    from TossiANAF_core import restarts
    from tossicore_cp_agent import live
    pods, svcs = restarts.fetch("pods"), restarts.fetch("services")
    if not pods:
        return [fact("nrf-stale-profiles", None, "cp", "cannot list pods", source="k8s", scope="NRF registrations")]
    owned = {(p.get("status") or {}).get("podIP") for p in pods}
    for sv in svcs:
        owned |= {sv.get("spec", {}).get("clusterIP"), *(sv.get("spec", {}).get("externalIPs") or [])}
    owned.discard(None)
    out, prof = [], s.probes.get("nrf_profiles")
    by_ip: dict[str, str] = {}
    if prof is None:
        out.append(fact("nrf-stale-profiles", None, "cp", f"cannot read the NRF registrations: "
                        f"{s.probes.get('mongo_error') or '?'}", source="NRF NfProfile (MongoDB)", scope="NRF"))
    else:
        stale = []
        for p in prof:
            ips = [i for i in p["ips"] if _IP.match(str(i))]
            for i in ips:
                by_ip[i] = f"{p['type']} {str(p['id'])[:8]}"
            if p["status"] == "REGISTERED" and ips and set(ips) - owned:
                live_same = [q for q in prof if q["type"] == p["type"] and q is not p
                             and set(i for i in q["ips"] if _IP.match(str(i))) & owned]
                hb = (live.SOURCES["nrf"].state.get("hb_src") or {}).get(p["id"])
                moved = hb[0] if hb and hb[0] in owned and time.time() - hb[1] <= 300 else None
                stale.append({"type": p["type"], "id": p["id"], "ips": sorted(set(ips) - owned),
                              "live": [q["ips"] for q in live_same], "moved_to": moved,
                              "hb_age": round(time.time() - hb[1]) if hb else None})
        out.append(fact("nrf-stale-profiles", not stale, "cp",
                        "the NRF lists REGISTERED NF(s) at addresses no pod or service has: " + "; ".join(
                            (f"{x['type']} {x['id']} (nfInstanceId) registered at {x['ips']} but it heartbeats from "
                             f"{x['moved_to']} — the instance moved (restart, new pod IP) and its registration kept "
                             f"the old address" if x["moved_to"] else
                             f"{x['type']} {x['id']} (nfInstanceId) at {x['ips']}, no heartbeat from a live address "
                             f"(live {x['type']}: {x['live'] or 'none'})")
                            for x in stale) + " — NFs that discover them call a dead address"
                        if stale else f"all {len(prof)} NRF registrations point at a live pod or service",
                        source="NRF NfProfile (MongoDB) + k8s pod/service IPs", scope="NRF registrations",
                        stale=[{"id": x["id"], "type": x["type"], "ips": x["ips"], "moved_to": x["moved_to"],
                                "hb_age": x["hb_age"]} for x in stale]))
    out += _stale_subscriptions(s, owned)
    now, dead = time.time(), {}
    for nf, src in live.SOURCES.items():
        for t, ip, port, ln in src.state.get("dials") or []:
            if now - t <= DEAD_PEER_WINDOW_S and ip not in owned:
                d = dead.setdefault((nf, ip, port), {"n": 0, "t": t, "line": ln})
                d["n"] += 1
                d["last"] = t
    # the evidence QUOTES what the NF logged, not only our count of it: the line says what kind of call it was (live
    # 2026-09-29 the summary "nrf called 10.42.0.73:29518" dropped '/namf-callback/v1/nf-status-notify' — the one clue
    # that the NRF was notifying a dead SUBSCRIBER — and the investigation searched the registrations instead)
    out.append(fact("sbi-dead-peer", not dead, "cp",
                    "; ".join(f"{nf} called {ip}:{port} {d['n']}x in {DEAD_PEER_WINDOW_S // 60} min — no pod or service "
                              f"has that address" + (f" (the NRF has {by_ip[ip]} registered there)" if ip in by_ip else "")
                              + (f". {nf} log: \"{str(d['line']).strip()[:260]}\"" if d.get("line") else "")
                              for (nf, ip, port), d in dead.items()) if dead else
                    f"no NF called a dead address in {DEAD_PEER_WINDOW_S // 60} min",
                    source="NF logs ('dial tcp') + k8s pod/service IPs", scope=f"CP NF logs, {DEAD_PEER_WINDOW_S // 60} min",
                    window_s=DEAD_PEER_WINDOW_S,
                    **({"since": min(d["t"] for d in dead.values()), "peers": sorted({ip for (_, ip, _) in dead}),
                        "callers": sorted({nf for (nf, _, _) in dead}), "last_at": max(d["last"] for d in dead.values()),
                        "registered": sorted({ip for (_, ip, _) in dead if ip in by_ip})}
                       if dead else {})))
    return out


_CALLBACK = re.compile(r"https?://([^/:\s]+)(?::(\d+))?")


def _epoch_of(v) -> float | None:
    import datetime as _dt
    if isinstance(v, _dt.datetime):
        return (v if v.tzinfo else v.replace(tzinfo=_dt.timezone.utc)).timestamp()
    return None


def _nrf_config() -> dict:
    """The NRF's own configuration (its ConfigMap): whether it expires registrations, and its keep-alive."""
    data = tools.configmap_data("nrf") or {}
    try:
        import yaml
        return (yaml.safe_load(data.get("nrfcfg.yaml") or "") or {}).get("configuration") or {}
    except Exception:  # noqa: BLE001
        return {}


def _expiry_fact(s: Signals) -> list[dict]:
    """The NRF is configured to EXPIRE registrations that stop heart-beating, which MongoDB does only through a TTL
    index on expireAt. Without it every expired registration stays and is handed to NFs that discover it — the root
    cause behind two days of stale NRF records (live 2026-09-30: only the _id index; 9 registrations expired between
    10 h and 7 days ago still REGISTERED). Measured completely: the config, the indexes, each record's expireAt and
    whether any expired record still heartbeats (then a TTL index would remove a live NF — said so, never hidden)."""
    from tossicore_cp_agent import live
    prof, idx = s.probes.get("nrf_profiles"), s.probes.get("nrf_profile_indexes")
    cfg = _nrf_config()
    scope, src = "NRF registration expiry", "NRF ConfigMap + NfProfile expireAt + indexes (MongoDB) + NRF heartbeat log"
    if prof is None or idx is None:
        return [fact("nrf-profile-expiry", None, "cp", "cannot read the NRF registrations or their indexes",
                     source=src, scope=scope)]
    if not cfg.get("nfProfileExpiryEnable"):
        return [fact("nrf-profile-expiry", None, "cp", "", source=src, scope=scope,
                     na="the NRF is not configured to expire registrations (nfProfileExpiryEnable is off)")]
    keep = int(cfg.get("nfKeepAliveTime") or 60)
    now, grace = time.time(), 2 * keep            # a normal heartbeat gap is not an expired registration
    ttl = [i for i in idx if list(i.get("key") or {}) == ["expireAt"] and i.get("ttl") is not None]
    hb = live.SOURCES["nrf"].state.get("hb_src") or {}
    expired = [p for p in prof if p.get("expire_at") and p["expire_at"] < now - grace]
    fresh = [p for p in prof if p.get("expire_at") and p["expire_at"] >= now - grace]
    beating = [p for p in expired if p["id"] in hb and now - hb[p["id"]][1] < 300]      # expired, yet alive
    listing = [f"{p['type']} {str(p['id'])[:8]} (expired {int((now - p['expire_at']) / 3600)} h ago)"
               for p in sorted(expired, key=lambda p: p["expire_at"])][:10]
    ok = bool(ttl) or not expired
    ev = (f"the NRF expires registrations (nfProfileExpiryEnable: true, keep-alive {keep} s) and "
          + (f"MongoDB has the TTL index {ttl[0]['name']} on expireAt" if ttl else
             f"{s.probes.get('nrf_db')}.NfProfile has NO TTL index on expireAt (indexes: "
             f"{[i['name'] for i in idx]})")
          + (f" — {len(expired)} registration(s) past their expireAt are still stored and handed to NFs that "
             f"discover them: {listing}" if expired and not ttl else "")
          + (f"; {len(fresh)} registration(s) are current (their NFs refresh expireAt on every heartbeat)"
             if fresh else "")
          + (f"; WARNING: {len(beating)} expired registration(s) still heartbeat "
             f"({[str(p['id'])[:8] for p in beating]}) — a TTL index would remove a live NF's registration"
             if beating else ""))
    return [fact("nrf-profile-expiry", ok, "cp", ev, source=src, scope=scope, fix="ensure-ttl-index",
                 **({"cause_measured": True, "db": s.probes.get("nrf_db"), "collection": "NfProfile",
                     "field": "expireAt", "expired": [str(p["id"]) for p in expired],
                     "stale": [{"id": str(p["id"]), "type": p["type"], "ips": p["ips"]} for p in expired],
                     "live_expired": [str(p["id"]) for p in beating]} if not ok else {}))]


def _stale_subscriptions(s: Signals, owned: set) -> list[dict]:
    """NF-status subscriptions the NRF keeps for callbacks no pod or service has. Seen NOW, before they fail: the NRF
    calls them only when some NF changes (live 2026-09-29: 28 subscriptions of a gone AMF were silent for minutes, then
    every re-registration made the NRF notify them, time out, and answer the registering NF 500)."""
    subs = s.probes.get("nrf_subscriptions")
    if subs is None:
        return []
    dead: dict[str, dict] = {}
    for x in subs:
        m = _CALLBACK.match(x["uri"])
        if m and _IP.match(m.group(1)) and m.group(1) not in owned:
            d = dead.setdefault(m.group(1), {"n": 0, "type": x.get("req") or "?", "uri": x["uri"]})
            d["n"] += 1
    return [fact("nrf-stale-subscriptions", not dead, "cp",
                 (f"the NRF keeps NF-status subscriptions (stored in {s.probes.get('nrf_db')}.Subscriptions, field "
                  f"nfStatusNotificationUri) whose callback no pod or service has: " + "; ".join(
                     f"{d['n']} from {d['type']} at {ip} (callback \"{d['uri'][:120]}\")" for ip, d in dead.items())
                  + f" (of {len(subs)} subscriptions) — every NF status change makes the NRF call them, and those calls "
                    f"fail") if dead else f"all {len(subs)} NRF subscriptions call back a live pod or service",
                 source="NRF Subscriptions (MongoDB) + k8s pod/service IPs", scope="NRF subscriptions",
                 fix="delete-records",
                 **({"peers": sorted(dead), "callers": ["nrf"], "counts": {ip: d["n"] for ip, d in dead.items()},
                     "db": s.probes.get("nrf_db"), "collection": "Subscriptions", "field": "nfStatusNotificationUri",
                     # measured completely: every callback vs every address a pod or service holds; this NRF keeps
                     # subscriptions with no expiry at all (no validityTime, no TTL), so there is nothing deeper to find
                     "cause_measured": True}
                    if dead else {}))]


NOTIFY_WINDOW_S = 600


def _notify_fact(s: Signals) -> list[dict]:
    """The NRF's NF-status notifications that FAIL although the subscriber is alive: the NRF logs 'Notify fail' and
    answers the NF whose registration triggered it 500; the subscribing NF's own access log says what it answered the
    NRF's POST to its callback (e.g. 404: it does not serve that path). Measured from both ends + the stored
    subscriptions (live 2026-10-15: the SMF answered 404 to /nsmf-callback/v1/nf-status-notify for its 3 subscriptions;
    every AMF re-registration got 500, every 10 s). Dead callback ADDRESSES are nrf-stale-subscriptions."""
    from tossicore_cp_agent import live
    nrf = live.SOURCES.get("nrf")
    if nrf is None or nrf.error:
        return []
    now, scope = time.time(), f"NRF notifications, last {NOTIFY_WINDOW_S // 60} min"
    fails = [t for t in nrf.state.get("notify_fail") or [] if now - t <= NOTIFY_WINDOW_S]
    put5xx = [(st, p) for t, st, m, p in nrf.sbi if now - t <= NOTIFY_WINDOW_S and st >= 500 and m in ("PUT", "PATCH")
              and "/nnrf-nfm/v1/nf-instances/" in p]
    refused: dict[tuple, int] = {}
    for nf, src in live.SOURCES.items():
        if nf == "nrf" or not src.has_sbi:
            continue
        for t, st, m, p in src.sbi:
            if now - t <= NOTIFY_WINDOW_S and m == "POST" and st >= 400 and "nf-status-notify" in p:
                refused[(nf, st, p)] = refused.get((nf, st, p), 0) + 1
    if not fails:
        return [fact("nrf-notify", True, "cp", f"no failed NRF notification in {NOTIFY_WINDOW_S // 60} min",
                     source="NRF log + NF access logs", scope=scope)]
    subs = s.probes.get("nrf_subscriptions") or []
    hits = [x for x in subs if any(str(x.get("uri") or "").endswith(p) for (_, _, p) in refused)]
    ev = (f"the NRF failed {len(fails)} NF-status notification(s) in {NOTIFY_WINDOW_S // 60} min ('Notify fail') and "
          f"answered {len(put5xx)} NF (re-)registration(s) 5xx"
          + (f" ({sorted({p.rsplit('/', 1)[-1][:8] for _, p in put5xx})})" if put5xx else ""))
    if refused:
        ev += ("; the subscriber side answers the NRF's callback with an error: " + "; ".join(
            f"{nf} answered {st} to POST {p} {n}x" for (nf, st, p), n in sorted(refused.items(), key=lambda x: -x[1]))
            + " — that NF is ALIVE at the callback address (it answers): not a dead peer, the subscriptions are what it "
              "refuses")
        ev += (f"; the NRF keeps {len(hits)} subscription(s) with that callback (stored in {s.probes.get('nrf_db')}."
               f"Subscriptions, field nfStatusNotificationUri: {sorted({str(x['uri']) for x in hits})[:4]}) — every "
               f"NF registration update makes it notify them, fail, and refuse the registering NF" if hits else
               "; no stored subscription matches that callback path")
    else:
        ev += "; no NF's access log shows a refused callback (the target may be unreachable — see sbi-dead-peer)"
    measured = bool(refused and hits)
    return [fact("nrf-notify", False, "cp", ev, source="NRF log ('Notify fail', SBI 5xx) + subscriber NF access logs + "
                 "NRF Subscriptions (MongoDB)", scope=scope, confidence="high" if measured else "medium",
                 window_s=NOTIFY_WINDOW_S, since=fails[0], failures=len(fails), registrations_refused=len(put5xx),
                 **({"cause_measured": True, "fix": "delete-records", "db": s.probes.get("nrf_db"),
                     "collection": "Subscriptions", "field": "nfStatusNotificationUri",
                     "callbacks": sorted({str(x["uri"]) for x in hits}), "count": len(hits),
                     # exactly the stored records the NRF keeps notifying (what delete-records takes: filter + count)
                     "filter": ({"nfStatusNotificationUri": sorted({str(x["uri"]) for x in hits})[0]}
                                if len({str(x["uri"]) for x in hits}) == 1 else
                                {"nfStatusNotificationUri": {"$in": sorted({str(x["uri"]) for x in hits})}}),
                     "refused_by": sorted({nf for (nf, _, _) in refused}), "callers": ["nrf"]}
                    if measured else {}))]


# --- the core's NWDAF: its own analytics of NF and slice load (TossiANAF_core.nwdaf) ------------------------------ #
NWDAF_NF_LOAD_HIGH = float(os.getenv("TOSSIANAF_NWDAF_NF_LOAD_HIGH", "90"))   # % of the CPUs an NF's load is counted on
NWDAF_SLICE_FULL = float(os.getenv("TOSSIANAF_NWDAF_SLICE_FULL", "100"))      # % of the PDU sessions a slice is sized for
NWDAF_SRC = "NWDAF Nnwdaf_AnalyticsInfo (TS 29.520)"


def nwdaf_nf_load() -> Kpi:
    from TossiANAF_core import nwdaf
    rows, why = nwdaf.nf_load()
    if not rows:
        return Kpi("nwdaf_nf_load_max", None, None, why or "the NWDAF has no NF load sample yet")
    top = max(rows, key=lambda r: r["avg"])
    return Kpi("nwdaf_nf_load_max", float(top["avg"]), top["avg"] < NWDAF_NF_LOAD_HIGH,
               f"highest NF load (NWDAF NF_LOAD): {top['nf']} {top['avg']}% (peak {top['peak']}%)")


def nwdaf_slice_load() -> Kpi:
    from TossiANAF_core import nwdaf
    rows, why = nwdaf.slice_load()
    if not rows:
        return Kpi("nwdaf_slice_load", None, None, why or "the NWDAF reports no slice")
    top = max(rows, key=lambda r: r["level"] or 0)
    lvl = float(top["level"] or 0)
    return Kpi("nwdaf_slice_load", lvl, lvl < NWDAF_SLICE_FULL,
               f"fullest slice (NWDAF SLICE_LOAD_LEVEL): {top['slice']} at {lvl:.0f}% of the PDU sessions it is sized for")


def nwdaf_nsi_load() -> Kpi:
    from TossiANAF_core import nwdaf
    rows, why = nwdaf.nsi_load()
    if not rows:
        return Kpi("nwdaf_nsi_load", None, None, why or "the NWDAF reports no network slice instance")
    top = max(rows, key=lambda r: r["level"] or 0)
    lvl = float(top["level"] or 0)
    return Kpi("nwdaf_nsi_load", lvl, lvl < NWDAF_SLICE_FULL,
               f"fullest network slice instance (NWDAF NSI_LOAD_LEVEL): {top['slice']} at {lvl:.0f}%")


def _per_slice(rows: list[dict], key: str, fmt) -> str:
    return ", ".join(f"{r['slice']} {fmt(r[key])}" for r in rows)


def _bits(v: float) -> str:
    return f"{v / 1e6:.2f} Mbit/s" if v >= 1e6 else f"{v / 1e3:.1f} kbit/s"


def nwdaf_registered_ues() -> Kpi:
    from TossiANAF_core import nwdaf
    rows, why = nwdaf.registered_ues()
    if rows is None:
        return Kpi("nwdaf_registered_ues", None, None, why)
    return Kpi("nwdaf_registered_ues", float(sum(r["ues"] for r in rows)), True,
               f"UEs registered, as the AMF reports them to the NWDAF ({_per_slice(rows, 'ues', str) or 'no slice yet'})")


def _user_plane_kpi(name: str, key: str, what: str) -> Kpi:
    from TossiANAF_core import nwdaf
    rows, why = nwdaf.user_plane()
    if rows is None:
        return Kpi(name, None, None, why)
    if not rows:
        return Kpi(name, None, None, "idle: no UPF has reported user-plane traffic to the NWDAF yet")
    return Kpi(name, float(sum(r[key] for r in rows)), True,
               f"{what}, as the UPFs report it to the NWDAF (Nupf_EventExposure): {_per_slice(rows, key, _bits)}")


def nwdaf_slice_dl_bps() -> Kpi:
    return _user_plane_kpi("nwdaf_slice_dl_bps", "dl_bps", "downlink throughput of every slice")


def nwdaf_slice_ul_bps() -> Kpi:
    return _user_plane_kpi("nwdaf_slice_ul_bps", "ul_bps", "uplink throughput of every slice")


def nwdaf_slice_sessions() -> Kpi:
    from TossiANAF_core import nwdaf
    rows, why = nwdaf.user_plane()
    if rows is None:
        return Kpi("nwdaf_slice_sessions", None, None, why)
    return Kpi("nwdaf_slice_sessions", float(sum(r["sessions"] for r in rows)), True,
               "PDU sessions with user-plane traffic, as the UPFs report them to the NWDAF ("
               + (_per_slice(rows, "sessions", str) or "none yet") + ")")


def nwdaf_data_sources() -> Kpi:
    from TossiANAF_core import nwdaf
    src, why = nwdaf.data_sources()
    if src is None:
        return Kpi("nwdaf_data_sources", None, None, why)
    on = [n for n, ok in src.items() if ok]
    off = [n for n, ok in src.items() if not ok]
    return Kpi("nwdaf_data_sources", float(len(on)), not off,
               f"{', '.join(on) or 'none'} report to the NWDAF" + (f"; not reporting: {', '.join(off)}" if off else ""))


def _nwdaf_facts() -> list[dict]:
    """The NWDAF's analytics beside the other evidence: each NF type's load and each slice's load level (a refused
    session next to a full slice, a slow NF next to its load). No NWDAF in this core is n/a, not a fault."""
    from TossiANAF_core import nwdaf
    rows, why = nwdaf.nf_load()
    if rows is None:
        return [fact("nwdaf-analytics", None, "cp", "", source=NWDAF_SRC, scope="the core's NWDAF", na=why)]
    out = [fact("nwdaf-analytics", True, "cp", f"the NWDAF answers: the load of {len(rows)} NF instance(s)",
                source=NWDAF_SRC, scope="the core's NWDAF")]
    by: dict[str, list] = {}
    for r in rows:
        by.setdefault(str(r["nf"]), []).append(r)
    for nf, rs in sorted(by.items()):
        worst = max(r["avg"] for r in rs)
        each = ", ".join(f"{r['avg']}% (peak {r['peak']}%)" for r in rs)
        out.append(fact(f"nf-load:{nf}", worst < NWDAF_NF_LOAD_HIGH, "cp",
                        f"{nf} load {each} over the NWDAF's last period (its limit here {NWDAF_NF_LOAD_HIGH:.0f}%)",
                        source=NWDAF_SRC + " NF_LOAD", scope=f"{nf} instance(s)", load=worst))
    slices, _why = nwdaf.slice_load()
    for r in slices or []:
        lvl = r["level"] or 0
        out.append(fact(f"slice-load:{r['slice']}", lvl < NWDAF_SLICE_FULL, "cp",
                        f"slice {r['slice']} at {lvl}% of the PDU sessions it is sized for",
                        source=NWDAF_SRC + " SLICE_LOAD_LEVEL", scope=f"slice {r['slice']}", level=lvl))
    return out


KPIS = [registration_success_rate, connected_gnb_count,
        pdu_session_success_rate, pfcp_failure_rate, nrf_ausf_discovery_failures, n4_association_stable,
        nwdaf_nf_load, nwdaf_slice_load, nwdaf_nsi_load, nwdaf_registered_ues, nwdaf_slice_dl_bps, nwdaf_slice_ul_bps,
        nwdaf_slice_sessions, nwdaf_data_sources]


# --- probe: MongoDB replica-set state (F1/F7 truth) ------------------------- #
MONGO_URI = os.getenv("TOSSICORE_MONGO_URI", f"mongodb://mongodb-headless.{tools.NS}:27017/?directConnection=true")


def _probe() -> dict:
    """MongoDB truth read directly (read-only: replSetGetStatus + a count) — never via pod exec. A read
    error is carried into the facts as the evidence; it is never mistaken for "no primary"."""
    from TossiANAF_core import coredb
    _mdb = coredb.default_name("nrf")
    try:
        from pymongo import MongoClient
        with MongoClient(target.mongo_uri(MONGO_URI), serverSelectionTimeoutMS=4000, socketTimeoutMS=5000) as c:
            rs = c.admin.command("replSetGetStatus")
            states = [f"{m.get('name')}={m.get('stateStr')}" for m in rs.get("members", [])]
            # each database found by what it holds (live 2026-11-14: other cores' names on TossiCore read nothing)
            _mdb = coredb.db_for(c, "nrf") or _mdb
            udr = coredb.db_for(c, "udr") or _mdb
            ctx = c[udr]["subscriptionData.contextData.amf3gppAccess"].count_documents({}, maxTimeMS=4000)
            from TossiANAF_core.checks import nf_addresses
            # every ADDRESS the registration names (ipv4Addresses, ipEndPoints, apiPrefix hosts): checking only
            # ipv4Addresses once left an apiPrefix pointing at a dead AMF, which the SMF built its URLs from
            prof = [{"type": p.get("nfType"), "id": p.get("nfInstanceId"), "ips": sorted(nf_addresses(p)),
                     "status": p.get("nfStatus"), "expire_at": _epoch_of(p.get("expireAt"))}
                    for p in c[_mdb]["NfProfile"].find({}, {"_id": 0}).limit(200)]
            # how the collection is indexed: the NRF's registration expiry needs a TTL index on expireAt
            prof_idx = [{"name": i.get("name"), "key": dict(i.get("key") or {}), "ttl": i.get("expireAfterSeconds")}
                        for i in c[_mdb]["NfProfile"].list_indexes()]
            # the NRF's NF-status subscriptions: whom it notifies on every NF change (only the callback, never more)
            subs = [{"uri": str(x.get("nfStatusNotificationUri") or ""), "req": x.get("reqNfType")}
                    for x in c[_mdb]["Subscriptions"].find({}, {"_id": 0, "nfStatusNotificationUri": 1,
                                                                "reqNfType": 1}).limit(2000)]
            # the SMF's own session store: what it holds NOW, without replaying days of its log (live 2026-10-15: after a
            # restart the log view found 1 session where the SMF held 2, the view went 'unknown' and no agent could tie
            # a soft UE's dead data to its session)
            # each session's gNB side too (tunnel.ANInformation: the address the UPF sends its downlink to): the AMF's
            # N2 peer is not it (live 2026-11-14: a gNB on another server reached N2 through a Kubernetes Service that
            # rewrote its address to the core server's, and no agent knew where the downlink had to go)
            smf_db = coredb.db_for(c, "smf")
            sm = [{"supi": x.get("supi"), "pdu": x.get("pduSessionID"), "dnn": x.get("dnn"), "ref": x.get("ref"),
                   "ip": ((x.get("pduAddress") or {}).get("Ip")), "state": x.get("smContextState"),
                   "gnb_n3": (((x.get("tunnel") or {}).get("ANInformation") or {}).get("IPAddress") or "")}
                  for x in c[smf_db]["smf.data.smContext"].find(
                      {}, {"_id": 0, "supi": 1, "pduSessionID": 1, "dnn": 1, "pduAddress.Ip": 1, "ref": 1,
                           "smContextState": 1, "tunnel.ANInformation": 1}).limit(5000)] if smf_db else None
        return {"mongo_rs_states": states, "mongo_context_count": ctx, "mongo_error": "", "nrf_profiles": prof,
                "nrf_subscriptions": subs, "nrf_profile_indexes": prof_idx, "nrf_db": _mdb, "smf_store": sm}
    except Exception as e:  # noqa: BLE001
        return {"mongo_rs_states": None, "mongo_context_count": None,
                "mongo_error": f"{type(e).__name__}: {str(e)[:200]}"}


# --- detection ontology (recognition only) ---------------------------------- #
def _has(log: str, p: str) -> bool:
    return bool(re.search(p, log, re.I))


def _f1(s: Signals) -> Match:
    ev, sc = [], 0.0
    if _has(s.logs.get("amf", ""), r"Supported TAI length: 0|Cannot find Served TAI"):
        ev.append("AMF: served-TAI=0"); sc += 0.5
    r = s.kpis.get("registration_success_rate")
    if r and r.healthy is False:
        ev.append(f"KPI registration={r.value}"); sc += 0.2
    return Match(min(sc, 1.0), ev)


def _f2(s: Signals) -> Match:
    ev, sc = [], 0.0
    p = s.kpis.get("pfcp_failure_rate")
    if p and p.value and p.value > 0:
        ev.append(f"KPI pfcp_failure_rate={p.value}"); sc += 0.5
    # match the ACTUAL SMF PFCP-failure phrasings (verified via NetworkChaos EXP-A2), not just
    # the textbook "heartbeat failure": e.g. "send pfcp heartbeat msg to upf-adapter error",
    # "send pfcp heartbeat request failed", "context deadline exceeded".
    if _has(s.logs.get("smf", ""),
            r"pfcp heartbeat.*(fail|error)|heartbeat request failed|association.*fail|"
            r"pfcp.*(context deadline exceeded|association release)"):
        ev.append("SMF: pfcp heartbeat/association fail"); sc += 0.5
    return Match(min(sc, 1.0), ev)


def _f5(s: Signals) -> Match:
    ev, sc = [], 0.0
    n = s.kpis.get("nrf_ausf_discovery_failures")
    if n and n.value and n.value > 0:
        ev.append(f"KPI nrf_ausf_fail={n.value}"); sc += 0.5
    blob = s.logs.get("nrf", "") + s.logs.get("amf", "")
    # A GENUINE unresolvable NF: the consumer reports it "can not select an X by NRF" — an ERROR that
    # actually FAILS a procedure (e.g. PCF/AUSF never registered to NRF). This is the real fault.
    m = re.search(r"can ?not select an? (\w+)(?: by NRF)?", blob, re.I)
    if m:
        ev.append(f"log: NRF cannot select {(m.group(1) or 'NF').upper()}"); sc += 0.6
    # A `cache miss for nftype X` is normally BENIGN warmup — the consumer immediately fetches from the
    # NRF and succeeds (discovery WORKS). Count it only as a WEAK hint that can NEVER diagnose on its own,
    # so it stops masquerading as an unselectable-NF fault and derailing the real diagnosis.
    elif re.search(r"cache miss for nftype\s+(?:target_nf_type=)?(\w+)", blob, re.I):
        ev.append("log: nrfcache cache-miss (benign warmup hint)"); sc += 0.15
    return Match(min(sc, 1.0), ev)


# CP NFs this agent OWNS — a crashloop event must name one of these, else it belongs to another
# agent (e.g. upf-0 shares the aether-5gc namespace but is the UPF agent's, not a CP NF).
_CP_NF_RE = re.compile(r"\b(amf|smf|nrf|ausf|udm|udr|pcf|nssf|webui|mongo\w*)\b", re.I)


def _f6(s: Signals) -> Match:
    ev, sc = [], 0.0
    # scope crash/OOM events to CP-OWNED pods only — do NOT claim upf-0's ImagePull/BackOff (it is
    # the UPF agent's fault); mis-attributing another domain's pod is worse than silence.
    crash_pods = sorted({m.group(1).lower() for ln in (s.events or "").splitlines()
                         if re.search(r"OOMKilled|CrashLoopBackOff|BackOff", ln, re.I)
                         for m in [_CP_NF_RE.search(ln)] if m})
    if crash_pods:
        ev.append(f"events: CP NF crash/OOM ({', '.join(crash_pods)})"); sc += 0.6
    dead = [nf for nf, r in s.nf_ready.items() if r is False]
    if dead:
        ev.append(f"not Ready: {dead}"); sc += 0.3
    return Match(min(sc, 1.0), ev)


def _e2(s: Signals) -> Match:
    ev, sc = [], 0.0
    # tightened: only genuine failure signatures, not the word "authentication"
    if _has(s.logs.get("ausf", ""), r"Mac Failure|MAC_FAILURE|AUTHENTICATION_FAILURE|SQN.*(fail|sync|range)"):
        ev.append("AUSF: MAC failure / SQN mismatch"); sc += 0.5
    return Match(min(sc, 1.0), ev)


F7_STALE_THRESHOLD = int(os.getenv("F7_STALE_CONTEXT_THRESHOLD", "500"))


def _f7(s: Signals) -> Match:  # MongoDB contextData bloat -> UEs register but get no network
    ev, sc = [], 0.0
    cc = s.probes.get("mongo_context_count")
    if cc is not None and cc > F7_STALE_THRESHOLD:
        ev.append(f"mongo contextData bloat: {cc} stale UE contexts (> {F7_STALE_THRESHOLD})")
        sc += 0.6
    if _has(s.logs.get("smf", "") + s.logs.get("amf", ""),
            r"context.*(exceed|limit|full)|no.*(network|data)|session.*reject"):
        ev.append("logs: context accumulation / no-network"); sc += 0.3
    return Match(min(sc, 1.0), ev)


def _pfcp_flap(s: Signals) -> Match:  # PFCP session flapping (repeated establish/release)
    ev, sc = [], 0.0
    if _has(s.logs.get("smf", ""),
            r"session.*(re-?establish|flap)|PFCP.*(deleted|released).*establish|establish.*release"):
        ev.append("SMF: PFCP session flapping"); sc += 0.5
    p = s.kpis.get("pfcp_failure_rate")
    if p and p.value and p.value > 0:
        ev.append(f"pfcp_failure_rate={p.value}"); sc += 0.2
    return Match(min(sc, 1.0), ev)


def _endpoint_churn(s: Signals) -> Match:  # NF SBI endpoint / LB churn -> discovery instability
    ev, sc = [], 0.0
    if _has(s.events, r"MetalLB|Endpoints|LoadBalancer|reassign|address.*(pool|alloc)"):
        ev.append("events: NF endpoint / LB churn"); sc += 0.4
    if _has(s.logs.get("nrf", "") + s.logs.get("amf", ""),
            r"re-?register|deregister.*register|nf.?profile.*chang|connection refused"):
        ev.append("NRF/AMF: NF re-registration churn"); sc += 0.4
    return Match(min(sc, 1.0), ev)


def _cert_expiry(s: Signals) -> Match:  # TLS certificate expiry -> SBI handshake failure
    ev, sc = [], 0.0
    if _has(s.logs.get("nrf", "") + s.logs.get("amf", "") + s.logs.get("smf", "") + s.logs.get("ausf", ""),
            r"certificate.*expir|x509.*expir|tls.*handshake.*fail|certificate has expired|bad certificate"):
        ev.append("SBI TLS certificate expiry / handshake failure"); sc += 0.7
    return Match(min(sc, 1.0), ev)


def _ng_setup_failure(s: Signals) -> Match:  # a gNB tried NG Setup and was REJECTED (RAN-side)
    ev, sc = [], 0.0
    fails = gnb_state.recent_failures()
    if fails:
        f = fails[-1]
        ev.append(f"AMF: NG Setup Failure x{len(fails)} "
                  f"(cause={f.get('cause')}, plmn={f.get('plmn') or '?'}, ran={f.get('ran')})")
        sc += 0.7
    if _has(s.logs.get("amf", ""),
            r"NG.?Setup.?Failure|Cannot find Served TAI|Unknown PLMN|Supported TAI length: 0"):
        ev.append("AMF log: NG Setup rejected (served-TAI / PLMN mismatch)"); sc += 0.3
    return Match(min(sc, 1.0), ev)


def _rogue_imsi(s: Signals) -> Match:  # rogue IMSI / registration storm
    ev, sc = [], 0.0
    blob = s.logs.get("amf", "") + s.logs.get("ausf", "")
    # A provisioned UE that is being REJECTED by a core fault (AM-policy USER_UNKNOWN, auth failure) will
    # RETRY rapidly — that is legitimate retry behaviour, NOT a rogue storm. If such a core-reject cause
    # is present, defer to it (do not fire) so the retries don't mask the real root cause.
    core_reject = _has(blob, r"USER_UNKNOWN|AM ?Policy.*(Create )?Fail|Can.?t find UE AM Policy|MAC failure")
    # Genuine storm indicators only: an explicitly rogue/unknown SUPI, the canonical rogue IMSI, or an
    # excessive-request signal — NOT the mere presence of repeated registrations (that is normal retry).
    if not core_reject and _has(blob, r"rogue|unknown.*(SUPI|IMSI)|too many.*request|\bstorm\b|000000001"):
        ev.append("AMF/AUSF: rogue-IMSI / registration storm (unknown SUPI, unexplained by any core reject)")
        sc += 0.6
    return Match(min(sc, 1.0), ev)


def _ampolicy_unknown(s: Signals) -> Match:  # UE auths but AM-Policy create fails: PCF/UDR USER_UNKNOWN
    ev, sc = [], 0.0
    blob = s.logs.get("amf", "") + s.logs.get("pcf", "") + s.logs.get("udr", "")
    if _has(blob, r"AM ?Policy.*(Control )?Create.*[Ff]ail|Can.?t find UE AM Policy Data|AMPolicy.*fail"):
        ev.append("AMF/PCF: AM-Policy Control Create FAILED (UE rejected AFTER successful auth)"); sc += 0.6
    if _has(blob, r"USER_UNKNOWN"):
        ev.append("PCF/UDR: USER_UNKNOWN — subscriber AM-policy data not found in UDR"); sc += 0.3
    return Match(min(sc, 1.0), ev)


ONTOLOGY = [
    FaultSignature(
        id="amf-served-tai-zero", name="AMF serving 0 TAIs (unknown PLMN)", detector=_f1,
        event_type="processingErrorAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 NF configuration / registration failure",
        cause_ref="NGAP / 5GMM Registration reject (TS 38.413 / 24.501)",
        root_cause="AMF serving 0 TAIs / rejecting PLMN (registration failing)"),
    FaultSignature(
        id="smf-pfcp-assoc-fail", name="SMF-UPF PFCP association / heartbeat failure", detector=_f2,
        event_type="communicationsAlarm", probable_cause="communicationsSubsystemFailure",
        severity="critical", usecase="TS28.545 N4/PFCP connectivity loss",
        cause_ref="PFCP cause (TS 29.244 8.2.1)",
        root_cause="SMF<->UPF PFCP association / heartbeat failing",
        service_dependent=True),   # impacts live sessions; latent on an idle core (no gNB/sessions)
    FaultSignature(
        id="smf-pfcp-reassociation-loop", name="SMF keeps re-associating with the UPF (N4 never settles)",
        detector=lambda s: next((Match(0.9, [f"{f['id']} FAILED [{f['confidence']}, {f['source']}, scope "
                                              f"{f['scope']}]: {f['evidence']}"])
                                 for f in s.facts if f["id"] == "n4-association-stable" and f["ok"] is False),
                                Match(0.0, [])),
        event_type="communicationsAlarm", probable_cause="communicationsProtocolError",
        severity="critical", usecase="TS23.527 PFCP restoration after UPF restart",
        cause_ref="PFCP Recovery Time Stamp changed (TS 29.244 6.2.6 / TS 23.527 4.3)",
        root_cause="The UPF restarted (new PFCP recovery timestamp) but the upf-adapter kept the old "
                   "association, so every heartbeat reports 'recovery timestamp changed' and the SMF re-sends "
                   "Association Setup every ~10 s: N4 never settles and new PDU sessions cannot be programmed "
                   "into the UPF. Fix: restart the upf-adapter so it re-associates with the restarted UPF.",
        attribution="core"),
    FaultSignature(
        id="smf-upf-not-associated", name="SMF refuses PDU sessions: UPF not associated in DataPath",
        detector=lambda s: next((Match(0.95, [f"{f['id']} FAILED [{f['source']}]: {f['evidence']}"])
                                 for f in s.facts if f["status"] == "fail" and f["id"].startswith(("pdu:", "log:smf"))
                                 and pfcp.NOT_ASSOCIATED.search(f"{f.get('cause') or ''} {f['evidence']}")),
                                Match(0.0, [])),
        event_type="communicationsAlarm", probable_cause="communicationsProtocolError",
        severity="critical", usecase="TS23.527 PFCP restoration after UPF restart",
        cause_ref="SMF DataPath: UPF node not in Associated state (TS 29.244 association)",
        root_cause="The SMF does not consider the UPF associated, so every PDU session establishment fails "
                   "('data path error: UPF not associated in DataPath'). With the upf-adapter in the N4 path this "
                   "follows a UPF restart: the adapter keeps the old association. Fix: restart the upf-adapter.",
        attribution="core"),
    FaultSignature(
        id="smf-config-drift", name="SMF configuration drifted from the declared intent",
        detector=lambda s: next((Match(0.85, [f"{f['id']} FAILED [{f['source']}, scope {f['scope']}]: "
                                               f"{f['evidence']}"])
                                 for f in s.facts if f["id"] == "smf-upf-adapter-intent" and f["ok"] is False),
                                Match(0.0, [])),
        event_type="processingErrorAlarm", probable_cause="configurationOrCustomizationError",
        severity="major", usecase="TS28.545 configuration consistency",
        root_cause="The live SMF config differs from the operator's declared intent (enableUPFAdapter) — "
                   "typically a reinstall/upgrade reverted it. Restore the intended value and restart the SMF.",
        attribution="core"),
    FaultSignature(
        id="nrf-ausf-unselectable", name="NRF cannot select AUSF", detector=_f5,
        event_type="processingErrorAlarm", probable_cause="configurationOrCustomizationError",
        severity="major", usecase="TS28.545 NF discovery failure",
        cause_ref="SBI 404/500 (TS 29.510)",
        root_cause="NRF cannot resolve AUSF (stale / empty NfProfile)"),
    FaultSignature(
        id="nf-pod-crashloop", name="NF pod crash-looping / OOM-killed", detector=_f6,
        event_type="equipmentAlarm", probable_cause="softwareError",
        severity="major", usecase="TS28.545 self-recovery of NE software",
        root_cause="A control-plane NF pod is crash-looping / OOM-killed"),
    FaultSignature(
        id="ue-auth-failure", name="UE authentication failures", detector=_e2,
        event_type="processingErrorAlarm", probable_cause="authenticationFailure",
        severity="major", usecase="TS28.545 subscriber authentication",
        cause_ref="5GMM cause #20 MAC failure / #21 synch failure (TS 24.501)",
        root_cause="UE auth failing (MAC failure / SQN / K-OPc)",
        service_dependent=True),   # only impacts when UEs are actually authenticating
    FaultSignature(
        id="mongo-context-bloat", name="MongoDB contextData bloat -> no-network", detector=_f7,
        event_type="qualityOfServiceAlarm", probable_cause="storageCapacityProblem",
        severity="major", usecase="TS28.545 KPI / storage threshold crossing",
        root_cause="Stale UE contextData accumulated in Mongo; UEs register but get no data"),
    FaultSignature(
        id="smf-pfcp-session-flap", name="PFCP session flapping", detector=_pfcp_flap,
        event_type="communicationsAlarm", probable_cause="communicationsProtocolError",
        severity="major", usecase="TS23.527 PFCP session restoration / stability",
        cause_ref="PFCP Session Establishment/Deletion cycling (TS 29.244)",
        root_cause="PFCP sessions repeatedly establishing/releasing (SMF<->UPF instability)",
        service_dependent=True),   # requires live sessions to flap
    FaultSignature(
        id="gnb-ng-setup-failure", name="gNB NG Setup rejected (RAN-side mismatch)",
        detector=_ng_setup_failure,
        event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="major", usecase="TS28.545 NG-RAN interface establishment failure",
        cause_ref="NGAP NG Setup Failure cause (TS 38.413 §9.3.1.2)",
        root_cause="A gNB attempted NG Setup but was REJECTED — typically a gNB/AMF config mismatch "
                   "(wrong PLMN/TAC or AMF address). EXTERNAL (RAN-side): report to the RAN operator; "
                   "not a core fix.",
        attribution="external"),   # not service_dependent: a gNB is actively trying -> always notify
    FaultSignature(
        id="nf-endpoint-churn", name="NF SBI endpoint / load-balancer churn", detector=_endpoint_churn,
        event_type="communicationsAlarm", probable_cause="connectionEstablishmentError",
        severity="major", usecase="TS28.545 NF discovery stability",
        cause_ref="SBI endpoint reallocation / NRF re-registration (TS 29.510)",
        root_cause="NF Service/LoadBalancer endpoints churning -> discovery/connection instability"),
    FaultSignature(
        id="nf-cert-expiry", name="SBI TLS certificate expiry", detector=_cert_expiry,
        event_type="processingErrorAlarm", probable_cause="expiredKey",
        severity="critical", usecase="TS28.545 / TS33.310 credential lifecycle",
        cause_ref="TLS handshake failure / x509 certificate expired (TS 33.310)",
        root_cause="An NF SBI TLS certificate expired -> mutual-TLS handshake failing"),
    FaultSignature(
        id="ue-ampolicy-user-unknown", name="UE AM-Policy create fails (PCF/UDR USER_UNKNOWN)",
        detector=_ampolicy_unknown,
        event_type="processingErrorAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 subscriber policy provisioning / registration",
        cause_ref="Npcf AM Policy Control Create 400 USER_UNKNOWN (TS 29.507/29.519); UDR policy-data 404",
        root_cause="UE authenticates OK but registration is REJECTED at AM-Policy Control Create: the PCF "
                   "queries the UDR for the UE's AM policy data and gets USER_UNKNOWN (not found). Either "
                   "aether.policyData.ues.amData is MISSING for this SUPI (provision it), or it is present "
                   "but the UDR/PCF cannot read/serve it (investigate then restart UDR/PCF). Core-fixable.",
        attribution="core", service_dependent=True),   # only impacts while a UE is actually registering
    FaultSignature(
        id="rogue-imsi-storm", name="Rogue-IMSI registration storm", detector=_rogue_imsi,
        event_type="qualityOfServiceAlarm", probable_cause="denialOfService",
        severity="major", usecase="TS28.545 signalling-storm / security",
        cause_ref="Repeated 5GMM Registration from unknown/rogue SUPI (TS 24.501)",
        root_cause="A rogue/unknown IMSI is storming registration/auth (signalling load / security)"),
]


# --- PROVEN runbooks (operator-proven; extend from real ops / verified learning) --- #
RUNBOOKS = {
    # amf-served-tai-zero — operator-proven (2026-09): restart AMF first (usual); mongodb-0 only if RS no primary.
    "amf-served-tai-zero": Runbook(
        "amf-served-tai-zero", "restore-ue-registration", "operator-proven",
        "Operator 2026-09: AMF restart is the usual fix for unknown-PLMN/SNPN; "
        "mongodb-0 restart only when rs.status() shows no PRIMARY (rare).",
        [Step("restart-nf", {"nf": "amf"}, verify_kpi="registration_success_rate"),
         Step("restart-nf", {"nf": "mongodb-0"}, when="mongo_no_primary",
              verify_kpi="registration_success_rate")]),
    # smf-upf-not-associated / smf-pfcp-reassociation-loop: diagnosed here, EXECUTED by the infra-agent
    # (it holds the privilege): restart the upf-adapter first, the LLM only if that does not resolve it.
    # smf-pfcp-assoc-fail / nrf-ausf-unselectable / nf-pod-crashloop / ue-auth-failure /
    # mongo-context-bloat: no proven runbook yet -> agent escalates until an operator runbook
    # is added here or one is learned + verified. (No guessed fixes.)
}


DOMAIN = Domain(
    name=CP_AGENT,
    org=CORE,
    description=("Observes and diagnoses the TossiCore 5G control plane: AMF, SMF, NRF, AUSF, UDM, UDR, PCF, NSSF, "
                 "MongoDB, subscribers, registrations, PDU sessions, N4 from the SMF side. Answers questions "
                 "about the control plane from live KPIs, logs, events and Mongo state and proves the cause of "
                 "its faults. It does not change the network: every change is executed by infra-agent."),
    kpis=KPIS,
    log_foci={"amf": "TAI|PLMN|Served|error|reject|register|IMSI|SUPI|storm|certificate|tls|x509|select",
              "smf": "pfcp|heartbeat|association|error|flap|establish|release|certificate|tls",
              "nrf": "AUSF|PCF|SMF|UDM|select|profile|error|register|deregister|certificate|tls|x509",
              "ausf": "MAC|SQN|authentication|failure|IMSI|SUPI|rogue|certificate",
              "pcf": "error|poll|maxBrUl|policy|register|nrf|select|panic|smpolicy",
              "udm": "error|subscriber|authentication|register|nrf|panic",
              "udr": "error|data|register|nrf|panic",
              "nssf": "error|select|slice|snssai|register|nrf|panic",
              "webui": "panic|error|crash"},
    ready_nfs=_ready_nfs,
    probes=_probe,
    facts=_facts,
    ontology=ONTOLOGY,
    runbooks=RUNBOOKS,
    # only when the replica set was actually READ and no member is PRIMARY — unreadable is not "no primary"
    conditions={"mongo_no_primary": lambda s: bool(s.probes.get("mongo_rs_states")) and not any(
                    x.endswith("=PRIMARY") for x in s.probes["mongo_rs_states"]),
                "upf_adapter_in_path": lambda s: smf_upf_adapter() is True},
    slot_schema={"type": "object",
                 "properties": {"namespace": {"type": "string"},
                                "target_kpi": {"type": "string"},
                                "fault_hint": {"type": "string"},
                                "dry_run": {"type": "boolean"}},
                 "required": ["target_kpi"]},
    # this agent grounds diagnoses in the 3GPP control-plane skills (NAS/NGAP/SBI/PFCP-from-SMF).
    rag_scope={"domain": "core", "layer": "cp"},
)
