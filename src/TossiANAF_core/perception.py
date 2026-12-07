# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""perception.py — build the Signals snapshot from a Domain (KPIs + logs + events + probes + facts)."""
from __future__ import annotations

from TossiANAF_core import config, datapath, gnb_state, target, tools
from TossiANAF_core.model import Domain, Signals, fact
from TossiANAF_core.names import CORE, CP_AGENT, UPF_AGENT

_OWNER = {CP_AGENT: "cp", UPF_AGENT: "upf", "infra-agent": "infra",
          "cu-agent": "cu", "du-agent": "du", "ran-layers-agent": "rl"}


def _service_active() -> bool | None:
    """Is the core serving right now? Only the kernel truth answers this (a gNB holds a live N2 SCTP
    association to the AMF). No fresh truth -> None (unknown) — NOT inferred from log lines seen in the
    last 10 min or from throughput counters, which kept calling a dead core 'serving' and vice versa."""
    return gnb_state.truth_connected()


def _publish(agent: str, s: Signals) -> None:
    """Hand this cycle's facts to the master's judge (best-effort; the judge marks a silent agent)."""
    import json
    import time
    import urllib.request
    body = json.dumps({"agent": agent, **target.card(), "ts": time.time(), "started": config.STARTED,
                       "health": s.health(),
                       "service_active": s.service_active, "facts": s.facts,
                       # the agent's perceived KPI snapshot travels with its facts so the MASTER (which serves the
                       # portal on :30890) can show them — record_kpis only ever filled each agent's OWN process, so
                       # the master's kpis stayed {} and the Live KPIs panel was always empty (2026-10-01)
                       "kpis": {n: {"value": k.value, "healthy": k.healthy, "detail": k.detail}
                                for n, k in (getattr(s, "kpis", None) or {}).items()}}, default=str).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(f"{datapath.STATUS_API_URL}/api/v1/agents/facts", body,
                                                      config.auth_headers()), timeout=5).close()
    except Exception:  # noqa: BLE001
        pass


def _gnb_fact() -> dict:
    """N2: from the AMF's kernel SCTP associations only. (gnb_session_profile keeps stale 'Connected'
    series for every old gNB connection — it once showed 7 gNBs with 1 connected.)"""
    t = gnb_state.truth_connected()
    g = gnb_state.connected_gnbs() if t else []
    ev = (f"{len(g)} gNB(s) hold a live N2 SCTP association to the AMF: "
          f"{[str(x.get('ran') or '') + '@' + str(x.get('addr') or '') for x in g]}" if t else
          "no gNB holds an N2 SCTP association to the AMF" if t is False else
          "no fresh read of the AMF's kernel SCTP associations — gNB state unknown")
    lst = gnb_state.amf_listening()
    if t is False and lst is not None:
        ev += ("; the AMF LISTENS on N2 (kernel endpoint table) — the gNB side (or its path) has not connected"
               if lst else "; the AMF does NOT listen on N2 (no kernel endpoint on the N2 port) — the AMF side")
    return fact("gnb-n2", t, "ran", ev, source="AMF kernel SCTP associations", scope="AMF N2 SCTP (38412)",
                **({"amf_listening": lst} if lst is not None else {}))


def _pfcp_fact() -> dict:
    """N4 liveness from the UPF's own PFCP counters: heartbeats the SMF sent it and the answers it gave
    in the last 3 min. Tells WHICH side is silent (SMF not sending -> cp; UPF not answering -> upf)."""
    q = 'sum(increase(pfcp_messages_total{{job="' + CORE + '-upf",message_type="{t}"{r}}}[3m]))'
    req = tools.prom_query(q.format(t="Heartbeat Request", r=""))
    resp = tools.prom_query(q.format(t="Heartbeat Response", r=',result="Success"'))
    scope, src = "PFCP heartbeats SMF->UPF, 3 min", "UPF pfcp_messages_total (prometheus)"
    if req is None:
        return fact("pfcp-association", None, "cp", "the UPF exports no PFCP heartbeat counters",
                    source=src, scope=scope, confidence="medium")
    if req < 1:
        # no heartbeat without an association: did the SMF even ASK to associate, and did the UPF accept? A UPF
        # that receives association requests and accepts none is the silent side (e.g. its datapath is down);
        # a UPF that receives nothing at all means the SMF's requests never arrive (its target, or the path)
        areq = tools.prom_query(q.format(t="Association Setup Request", r="")) or 0
        aok = tools.prom_query(q.format(t="Association Setup Response", r=',result="Success"')) or 0
        if areq >= 1 and aok < 1:
            return fact("pfcp-association", False, "upf", f"the SMF sent {areq:.0f} PFCP Association Setup Requests "
                        f"in 3 min and the UPF accepted none (no association, so no heartbeats)", source=src,
                        scope=scope, confidence="high", side="upf", received=0, assoc_requests=areq, assoc_accepted=aok)
        return fact("pfcp-association", False, "cp", "the UPF received NO PFCP message from the SMF in 3 min — no "
                    "heartbeat, no association request (the SMF's N4 requests do not reach this UPF)", source=src,
                    scope=scope, confidence="medium", side="cp", received=0, assoc_requests=areq)
    if not resp or resp < 1:
        return fact("pfcp-association", False, "upf", f"the SMF sent {req:.0f} PFCP heartbeats in 3 min but the "
                    f"UPF answered none successfully", source=src, scope=scope, confidence="medium", side="upf",
                    received=req)
    return fact("pfcp-association", True, "upf", f"{req:.0f} heartbeats received, {resp:.0f} answered in 3 min",
                source=src, scope=scope, confidence="medium", received=req)


# Captured ALONGSIDE the curated log_foci so the agent perceives the WHOLE live picture, not only
# pre-defined signatures: (a) any ERROR/WARN — so the NOVEL path can diagnose unknown faults; and
# (b) the procedural CONTEXT — what the UE/session is DOING right now (registration/auth/PDU/NGAP
# steps) — so the reasoner knows "a UE is attaching and reached step X", not just the bare error.
_ERR_GREP = ("ERROR|WARN|WARNING|FATAL|CRITICAL|panic|reject|USER_UNKNOWN|failed|failure|cannot|"
             "can.t find|timed out|timeout|refused|unable to|deadline|not found|forbidden|denied")
_FLOW_GREP = ("Registration|Authentication|Security Mode|Identity Request|PDU Session|InitialUE|"
              "InitialContext|NG.?Setup|Service Request|Deregistration|gnbid|Handle |Create SM|PFCP")
_CONTEXT_GREP = _ERR_GREP + "|" + _FLOW_GREP
# CRITICAL failures captured on their OWN stream so a flood of low-severity WARN chatter (e.g. the AMF's
# nrfcache cache-miss spam) can NEVER crowd the real service-impacting lines out of the sample. These
# are pulled separately and merged with PRIORITY, so the reasoner always sees the actual fault.
_CRITICAL_GREP = ("ERROR|FATAL|CRITICAL|panic|USER_UNKNOWN|Registration Reject|Reject|Create Failed|"
                  "failed at|index out of range|CrashLoop|OOMKilled|MAC Failure|Mac Failure|no primary|"
                  "can ?not select|cannot select")


from TossiANAF_core.state import PersistentDict as _PD  # noqa: E402
# fact id -> when this agent first saw it failing (cleared when it recovers). Persisted: a fault that persists through
# an agent restart is the SAME occurrence — its investigation notebook, attempt count and back-off carry on (in memory
# only, every restart made every running fault "new" and reset what the attempts had learned)
_FIRST_FAIL: dict[str, float] = _PD("onsets")
_LAST_FAIL: dict[str, float] = {}
_LAST_OK: dict[str, float] = {}         # fact id -> when it last read ok
FAIL_GRACE_S = 300                      # a failure that pauses for less than this is the same occurrence


def cleared_since(fid: str, t: float) -> bool:
    """The fact read ok in a perception after `t` and has not failed since: a fault that cleared while it was being
    investigated (its investigation stops — no more model time on a fault that is gone)."""
    ok = _LAST_OK.get(fid, 0.0)
    return ok > t and ok > _LAST_FAIL.get(fid, 0.0)


import contextvars as _cv
_SHALLOW = _cv.ContextVar("tossi_anaf_shallow_perceive", default=False)


def dedupe(facts: list[dict]) -> list[dict]:
    """One fact per id: this agent's own reading over a copy relayed from a peer ('(via ...)'), a definite reading (ok /
    fail) over unknown. Before, the last one won: a peer's stale 'gnb-n2 unknown' copy hid the agent's own 'ok', and the
    gate refused a measured repair as "no gNB, no live service" (live 2026-10-17)."""
    def rank(f: dict) -> tuple:
        return ("(via " not in str(f.get("source") or ""), f.get("status") in ("ok", "fail"))
    out: dict[str, dict] = {}
    for f in facts:
        cur = out.get(f["id"])
        if cur is None or rank(f) > rank(cur):
            out[f["id"]] = f
    return list(out.values())


def shallow() -> bool:
    """True inside a quick look (perceive(deep=False)): a probe may reuse its last costly capture (the datapath trace)
    while cheap readings stay fresh."""
    return _SHALLOW.get()


ABSENT = object()        # an NF not deployed on this site: nothing is meant to be Ready


def nf_readiness(nf: str):
    """Is the NF Ready? True / False from its pods; None when the cluster could not be read (unknown, never "not
    running": live 2026-11-13 a destroyed core took the agents' access with it and 13 NFs became "not running"
    incidents); ABSENT when no workload of it exists here (five runs the core without the upf-adapter)."""
    r = tools.ready(nf)
    if r or tools._READY_DETAIL.get(nf, (0, 0))[1]:
        return r
    there = tools.deployed(nf)
    return ABSENT if there is False else None if there is None else r


def perceive(domain: Domain, deep: bool = True) -> Signals:
    s = Signals()
    # the 5GC baseline (gNB N2 + UPF N4 + datapath) is injected only for a core-baseline domain. A RAN
    # domain owns neither the AMF's SCTP nor the UPF's PFCP, so it declares its own baseline and supplies
    # its facts through domain.facts (never handed core facts it cannot stand behind).
    core_baseline = getattr(domain, "baseline", "core") == "core"
    # gNB truth FIRST: every CORE decision (and the UPF datapath gate) depends on "is a gNB connected?".
    gnb_source = gnb_state.refresh(domain.name) if core_baseline else "n/a (non-core baseline)"
    s.kpis = {fn.__name__: fn() for fn in domain.kpis}
    if deep:
        for sub, grep in domain.log_foci.items():
            focus = tools.get_logs(sub, since_s=600, grep=grep, tail=200)
            # MERGE (deduped) three streams, PRIORITY first: (1) CRITICAL failures on their own stream so
            # they're never crowded out by WARN spam; (2) the recent error/warn; (3) procedural-flow
            # context — so the agent always perceives the real fault AND what the UE is doing around it.
            crit = tools.get_logs(sub, since_s=600, grep=_CRITICAL_GREP, tail=40)
            ctx = tools.get_logs(sub, since_s=300, grep=_CONTEXT_GREP, tail=90)
            merged = focus
            for block in (crit, ctx):
                if block:
                    seen = set(merged.splitlines())
                    extra = "\n".join(ln for ln in block.splitlines() if ln and ln not in seen)
                    if extra:
                        merged = (merged + "\n" + extra).strip()
            s.logs[sub] = merged
        s.events = tools.get_events()
    for nf in (domain.ready_nfs() if callable(domain.ready_nfs) else domain.ready_nfs):   # a list, or found live
        r = nf_readiness(nf)
        if r is not ABSENT:
            s.nf_ready[nf] = r
    if domain.probes:
        tok = _SHALLOW.set(not deep)
        try:
            s.probes = domain.probes() or {}
        except Exception as e:  # noqa: BLE001
            s.probes = {"probe_error": str(e)}
        finally:
            _SHALLOW.reset(tok)

    # NGAP connectivity tracking (only the CP domain fetches AMF logs; state is process-global so
    # the UPF domain in the same loop iteration sees the same "is a gNB connected?" truth).
    if "amf" in s.logs:
        gnb_state.observe(s.logs["amf"])
    # "serving now?" — the AMF's kernel N2 truth for the core; a non-core domain may declare its own
    # (e.g. a RAN L1 agent sets probes["service_active"] = cell on air / UE attached), else unknown.
    s.service_active = _service_active() if core_baseline else s.probes.get("service_active")
    # facts every CORE agent shares: N2 + N4 liveness and the user-plane facts (the infra-agent's own probe,
    # else its fresh publication); then this domain's own NF readiness and domain facts. A non-core domain
    # starts from an empty baseline and builds its entire fact set in domain.facts.
    owner = _OWNER.get(target.role_of(domain.name), domain.name)
    s.facts = [_gnb_fact(), _pfcp_fact(), *datapath.published_facts(s.probes)] if core_baseline else []
    def _ready_ev(nf: str, r: bool | None) -> str:
        if r is None:
            return f"{nf}: not read — the cluster did not answer this agent, so whether it runs is unknown"
        ok, total = tools._READY_DETAIL.get(nf, (0, 0))
        if total > 1:                       # a scaled NF: every replica must be Ready
            return f"{ok}/{total} {nf} pods Ready" + ("" if r else " — a replica is NOT Ready")
        return f"{nf} pod {'Ready' if r else 'NOT Ready'}"
    s.facts += [fact(f"nf-ready:{nf}", r, owner, _ready_ev(nf, r), source="k8s pod Ready condition",
                     scope=f"{tools.NS}/{nf}", replicas=tools._READY_DETAIL.get(nf, (0, 0))[1])
                for nf, r in s.nf_ready.items()]
    if domain.facts:
        try:
            s.facts += domain.facts(s)
        except Exception as e:  # noqa: BLE001
            s.facts.append(fact(f"{owner}-facts", None, owner, f"domain facts failed: {e}", source=domain.name))
    # the agent's own senses, judged from every read this cycle made (no extra calls): blind = a fault about itself
    from TossiANAF_core import senses
    if senses.ENABLED:
        try:
            senses.end_cycle()
            s.facts.append(senses.fact(owner))
        except Exception as e:  # noqa: BLE001 — the self-check never stops perception
            s.facts.append(fact("agent-senses", None, owner, f"self-check failed: {e}", source="senses.py"))
    # KPIs with a verdict are facts too — LOW confidence (metric inference: may corroborate and fail health,
    # never carry a fix). Skipped where a direct fact already covers them (infra KPIs are views of its
    # invariants; connected_gnb_count is gnb-n2). A KPI with no data is informational, not a fact.
    covered = {f["id"].replace("-", "_") for f in s.facts} | {"connected_gnb_count"}
    if any(f["id"].startswith("ue:") for f in s.facts):
        covered.add("registration_success_rate")    # a ratio proxy; the AMF's per-UE outcomes are direct
    if target.role_of(domain.name) != "infra-agent":
        s.facts += [fact(f"kpi:{n}", k.healthy, owner, f"{n}={k.value} ({k.detail})", source="prometheus",
                         scope=k.detail or n, confidence="low")
                    for n, k in s.kpis.items() if k.healthy is not None and n not in covered]

    # a restart the agents did themselves is not a fault: what it broke is (actgate)
    from TossiANAF_core import actgate, logpatterns
    s.facts = dedupe(s.facts)
    actgate.mark_own(s.facts)
    # every failure's onset, so causality never blames an event for a failure that began long after it
    import time as _time
    now = _time.time()
    for f in s.facts:
        if f["status"] == "fail":
            f.setdefault("first_failed_at", _FIRST_FAIL.setdefault(f["id"], now))
            _LAST_FAIL[f["id"]] = now
            continue
        if f["status"] == "ok":
            _LAST_OK[f["id"]] = now
        if now - _LAST_FAIL.get(f["id"], 0) > FAIL_GRACE_S:       # recovered for real, not one quiet window
            _FIRST_FAIL.pop(f["id"], None)
    # every NF's log anomalies go to diagnosis only when tied to a failing service (time or UE/IP/TEID)
    logpatterns.relevance(s.facts)
    try:                     # the log text an incident's references explain (which code printed a failing line)
        from TossiANAF_core import refs
        refs.remember_logs(domain.name, s.logs)
    except Exception:  # noqa: BLE001
        pass
    # a core or RAN agent's warning / error log lines, while a service of it FAILS: which code printed them, the fields
    # and the known quirks involved (TossiKB) — attached as doctrine, never as evidence
    kb_domain = (getattr(domain, "rag_scope", None) or {}).get("domain")
    if kb_domain in ("ran", "core"):
        try:
            from TossiANAF_core import knowledge
            n = knowledge.enrich(s.facts, s.logs, kb_domain)
            if n:
                config.log("PERCEIVE", f"{domain.name}: TossiKB explained {n} log line(s) of the failing service")
        except Exception as e:  # noqa: BLE001 — doctrine is best-effort, never fatal
            config.log("PERCEIVE", f"{domain.name}: TossiKB enrichment skipped ({type(e).__name__})")
    unhealthy = [n for n, k in s.kpis.items() if getattr(k, "healthy", None) is False]
    not_ready = [n for n, r in s.nf_ready.items() if r is False]
    loglines = sum(len(v.splitlines()) for v in s.logs.values())
    failed = [f["id"] for f in s.facts if f["status"] == "fail"]
    unknown = [f["id"] for f in s.facts if f["status"] == "unknown"]
    config.log("PERCEIVE", f"{domain.name}: {len(s.kpis)} KPIs (unhealthy={unhealthy or 'none'}), "
                          f"{loglines} focus log-lines from {list(s.logs)}, "
                          f"NFs not-ready={not_ready or 'none'}, probes={list(s.probes)}")
    config.log("FACTS", f"{domain.name}: health={s.health()} | {len(s.facts)} facts, "
                       f"FAIL={failed or 'none'}, UNKNOWN={unknown or 'none'}")
    _publish(domain.name, s)
    if deep:                                   # the full cycle's picture (a quick re-check is not the state)
        from TossiANAF_core import metrics
        counts: dict[str, int] = {}
        for f in s.facts:
            counts[f.get("status") or "unknown"] = counts.get(f.get("status") or "unknown", 0) + 1
        metrics.set_gauges("tossi_anaf_facts", [({"status": k}, v) for k, v in counts.items()])
    if core_baseline:
        gnbs = gnb_state.connected_gnbs()
        fails = gnb_state.recent_failures()
        config.log("CONTEXT", f"{domain.name}: service_active={s.service_active} "
                              f"(gNB connected={len(gnbs)}"
                              f"{' ' + str([g['ran'] + '@' + str(g.get('addr', '')) for g in gnbs]) if gnbs else ''}"
                              f" via {gnb_source}, "
                              f"recent NG-Setup failures={len(fails)})")
    else:
        config.log("CONTEXT", f"{domain.name}: service_active={s.service_active} "
                              f"(baseline={getattr(domain, 'baseline', 'core')})")
    return s
