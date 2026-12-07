# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""diagnosis.py — root-cause engine (recognition only; LLM disambiguates, never guesses fixes)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time

from TossiANAF_core import config, semantic, target
from TossiANAF_core.model import Diagnosis, Domain, FaultSignature, Match, Signals
from TossiANAF_core.names import CP_AGENT, UPF_AGENT

AMBIGUITY_GAP = 0.15
MIN_DETECT = float(os.getenv("AGENT_MIN_DETECT", "0.5"))    # below this = not a confident known fault
DIAG_RCA_TIMEOUT_S = int(os.getenv("AGENT_DIAG_RCA_TIMEOUT_S", "45"))   # cap the slow reasoning model in the loop



def _actionable(r: dict, ca: dict, facts: list[dict]) -> dict:
    """A PAST EVENT (a crash, a rollout) is the explanation, not something a repair can change: when it is the chosen
    root and its persisting damage includes a failing fact that MEASURES its own cause (e.g. routectl lost bessd at the
    crash and never reconnected), act on that fact — the most upstream such one — with the event kept as how it began
    (live 2026-10-15: a bessd crash left BESS without routes for 15 h while the investigation of the event itself ended
    'probable' and nothing acted)."""
    if not r["fact"].get("event"):
        return r
    by = {f["id"]: f for f in facts if f.get("status") == "fail"}
    cand = [by[e] for e in r.get("explains") or [] if e in by and by[e].get("cause_measured")]
    if not cand:
        # nothing it damaged MEASURED its own cause: its failing damage is still what a repair can change, the event is
        # not (live 2026-10-22: 'restart:bessd' stayed the verdict for 5 min, its LLM investigation queued, while the
        # routectl it disconnected — failing, with a remembered fix — was never acted on)
        cand = [by[e] for e in r.get("explains") or [] if e in by and not by[e].get("event")]
    if not cand:
        return r
    explained = ca.get("explained") or {}

    def effects(fid: str) -> list[str]:
        seen, stack = [], [fid]
        while stack:
            cur = stack.pop()
            for e, cs in explained.items():
                if cur in cs and e not in seen and e != fid:
                    seen.append(e)
                    stack.append(e)
        return seen
    from TossiANAF_core.layers import layer
    m = min(cand, key=lambda f: (layer(f["id"]), -len(effects(f["id"])), f["id"]))
    ev = r["fact"]
    return {**r, "fact": {**m, "after_event": ev["id"],
                          "evidence": f"{m.get('evidence')} [began with the past event {ev['id']}: "
                                      f"{str(ev.get('evidence') or '')[:160]}]"},
            "explains": effects(m["id"])}

_IMSI = re.compile(r"imsi-?(\d{14,15})")


def _off_network(f: dict, facts: list[dict]) -> bool:
    """The fact is about SIM(s) none of which is registered now (a stale session of a SIM that left): last in line —
    live 2026-10-22: such a session was the UPF agent's main verdict during another phone's outage."""
    named = set(_IMSI.findall(" ".join(str(f.get(k) or "") for k in ("supi", "imsi", "evidence"))))
    if not named:
        return False
    on = {x["id"].split(":", 1)[1] for x in facts if x.get("id", "").startswith("ue:") and x.get("status") == "ok"}
    return not (named & on)


def score_all(s: Signals, ontology: list[FaultSignature]) -> list[tuple[FaultSignature, Match]]:
    scored = [(sig, sig.detector(s)) for sig in ontology]
    scored = [(sig, m) for sig, m in scored if m.score > 0]
    return sorted(scored, key=lambda x: x[1].score, reverse=True)


_OWNER = {CP_AGENT: "cp", UPF_AGENT: "upf", "infra-agent": "infra",
          "cu-agent": "cu", "du-agent": "du",
          # one agent per RAN stack owns both its CU's and its DU's facts (and its own, "rl"), operator 2026-12-07
          "ran-layers-agent": ("cu", "du", "rl")}


def _owned(name: str) -> set:
    """The fact owners an agent works on: one for most agents, several for the RAN layers agent."""
    o = _OWNER.get(target.role_of(name), name)
    return set(o) if isinstance(o, (tuple, list, set, frozenset)) else {o}


# fault id -> until when its (failed) runbook is not chosen again — survives a restart (state.py)
from TossiANAF_core.state import PersistentDict as _PD  # noqa: E402
BACKOFF: dict[str, float] = _PD("backoff")
BACKOFF_S = 1800


def _causal_diagnosis(s: Signals, domain: Domain, scored) -> Diagnosis | None:
    """Stage 1 — ROOT CAUSE from the facts (deterministic). A failed fact that nothing else explains is a root;
    this agent diagnoses the most upstream root it OWNS (named by a signature grounded in that fact if one
    exists, else the root fact itself — never dropped for lack of a signature). If every root belongs to
    another agent, this agent's failures are consequences: it says so and does not act on symptoms."""
    from TossiANAF_core import causality
    ca = s.causal = causality.analyze(s.facts)
    if not ca["roots"]:
        return None
    config.log("CAUSAL", f"{domain.name}: {causality.render(ca)}")
    mine = _owned(domain.name)
    others = [f"{r['fact']['id']} (owner {r['fact']['owner']})" for r in ca["roots"]]
    failed = set(ca["failed"])
    grounded = {_grounding(m): (sig, m) for sig, m in scored if m.score >= MIN_DETECT and _grounding(m) in failed}
    # 1. an OPERATOR rule ("when you see X, do Y first") applies to its symptom as instructed
    for fid, (sig, m) in grounded.items():
        if BACKOFF.get(sig.id, 0) > time.time():        # its fix just failed verification: other roots first
            continue
        rb = domain.runbooks.get(sig.id)
        if rb and rb.source == "operator-proven":
            config.log("DIAGNOSE", f"VERDICT {sig.id} (operator rule on {fid}; causal roots: {others[:3]})")
            return Diagnosis(sig.id, sig.root_cause, m.score, m.evidence, others, "operator-rule", _alarm(sig))
    # 2. a root this agent owns, else 3. a root it is the designated executor for (a signature built on it)
    def _free(r) -> bool:                               # its last repair did not verify: the next root first
        sig_ = grounded.get(r["fact"]["id"], (None,))[0]
        return BACKOFF.get(f"fact:{r['fact']['id']}", 0) <= time.time() and \
            not (sig_ and BACKOFF.get(sig_.id, 0) > time.time())
    own = [r for r in ca["roots"] if r["fact"]["owner"] in mine] or \
          [r for r in ca["roots"] if r["fact"]["id"] in grounded]
    own = [r for r in own if _free(r)] or own

    def _unproven(r) -> bool:                           # investigated recently and could not be proven
        from TossiANAF_core import investigate
        st = investigate._runs.get(investigate.occurrence(domain.name, r["fact"]))
        # a PROBABLE cause backed by a check is not "unproven, next please": it goes to the operator as a proposal
        proposable = bool(st and st.get("status") == "probable"
                          and any(str(x).startswith("check:") for x in st.get("proof") or []))
        return bool(st and st.get("phase") == "finished" and st.get("status") != "proven" and not proposable
                    and time.time() - float(st.get("finished") or 0) < investigate.retry_after(st))
    own = [r for r in own if not _unproven(r)] or own   # the next root gets its turn instead of waiting on it
    # the fault that hits a LIVE gNB / UE is worked first (stable: the causal layer order stays within a class) — live
    # 2026-09-30 the UE's out-of-pool address kept it off the internet while the loop sat on an AMF side effect
    from TossiANAF_core import investigate as _inv
    failing_ids = {f["id"] for f in s.facts if f.get("status") == "fail"}

    def _live_hits(r) -> int:             # how many failing LIVE UE / datapath facts this root explains
        return sum(1 for e in r["explains"] if e in failing_ids and (e.startswith(_inv._LIVE_FACTS)
                                                                    or e.startswith(_inv.USER_PLANE)))
    # among the live ones, the root that hits MORE of the live UE's facts first (live 2026-09-30: the UE's two
    # out-of-pool addresses waited behind a stale NRF registration that explained one indirect service fact)
    # ... and within a class, a MEASURED cause first: it is actionable now (live 2026-10-15: a measured, proven session
    # loss waited behind bess-drops — a root the gate refused every cycle, so the measured one never got its turn)
    own.sort(key=lambda r: (1 if _off_network(r["fact"], s.facts) else 0,
                            -_inv._priority(s.facts, r["fact"]["id"], False),
                            0 if r["fact"].get("cause_measured") else 1, -_live_hits(r)))
    # ...and the NEXT roots are investigated in parallel, most urgent first (operator 2026-10-16: "it can't decide what
    # to choose — it has to handle several problems at once"): each needs its own permit from the master, which rations
    # the model (live / core faults first, background one at a time, the operator's slot kept); a root proven this way
    # is repaired at once by the proven lane (proven_roots), not after the main verdict's repair
    for extra in [x for x in own[1:] if not x["fact"].get("cause_measured")][:PARALLEL_INVESTIGATIONS]:
        try:
            _inv.start(domain, s.facts, extra, f"fact:{extra['fact']['id']}", {"hypotheses": []})
        except Exception as e:  # noqa: BLE001 — a parallel start never breaks the main diagnosis
            config.log("DIAGNOSE", f"parallel investigation of {extra['fact']['id']} not started: {e}")
    if not own and domain.name in config.EXECUTORS and not config.A2AT_HANDOFF:  # else their owner hands them over A2A-T
        own = [r for r in ca["roots"] if r["fact"]["owner"] in ("cp", "upf", "infra") and _free(r)]
    if not own:
        first = ca["roots"][0]["fact"]
        d = Diagnosis(None, f"failures seen here are consequences of {first['id']} (owner {first['owner']}): "
                            f"{first['evidence'][:200]}", 0.0, [first["evidence"]], others, "causal-not-ours")
        _publish(domain.name, d, ca)
        return d
    r = _actionable(own[0], ca, s.facts)
    rf, fx = r["fact"], r["explains"]
    chain = (" — a PAST EVENT whose damage persists" if rf.get("event") else "") + \
            (f" — root of {len(fx)} other failure(s): {fx[:8]}" if fx else "")
    conf = {"high": 0.95, "medium": 0.85}.get(rf.get("confidence"), 0.6)
    alts = [o for o in others if not o.startswith(rf["id"] + " ")]
    ev = [f"{rf['id']} FAILED [{rf.get('confidence')}, {rf.get('source')}]: {rf['evidence'][:300]}"]
    sig = next((sig for sig, m in scored if _grounding(m) == rf["id"]), None)
    fid = sig.id if sig else f"fact:{rf['id']}"
    config.log("DIAGNOSE", f"VERDICT {fid} (causal root {rf['id']}{chain[:120]})")
    # stage 2: WHY — stored fix + past incidents (RAG) + earlier research + LLM, every cited fact checked
    from TossiANAF_core import diagnose_llm, investigate
    defer = investigate.needs_live_traffic(r, s.facts)      # datapath + no gNB: no model time (operator's rule)
    # a root another agent OWNS is investigated by that agent, which hands the cause over (A2A-T): the executor never
    # spends the one model slot on a second investigation of it (live 2026-09-29: the infra agent redid the CP agent's
    # finished NRF investigation for 8 min while the next NRF fault waited for the model)
    owner_agent = (target.sibling(_AGENT_OF[rf["owner"]], domain.name) if rf.get("owner") in _AGENT_OF and domain.name in config.EXECUTORS and rf.get("owner") not in mine
                   and config.A2AT_HANDOFF else None)
    ext = _owner_investigation(rf) if owner_agent else None
    if owner_agent and not defer:
        defer = "" if ext else f"{rf['id']} is {owner_agent}'s fault: it investigates it and hands the cause over"
    if not defer:          # a consequence of a failing root in ANOTHER agent's facts: explained there, no model time here
        from TossiANAF_core import actgate
        ups = actgate.upstream_elsewhere(rf["id"], s.facts)
        if ups:
            defer = f"{rf['id']} is a consequence of {ups[:3]} (another agent's root) — explained there"
    why = {"valid": False, "rejected": defer} if defer else diagnose_llm.explain(domain, s.facts, r, fid)
    rca = (f"{why.get('why', '')} | best: {(why.get('hypotheses') or [{}])[why.get('best') or 0].get('cause', '')} "
           f"| next check: {why.get('next_check', '')}") if why.get("valid") else f"(LLM: {why.get('rejected')})"
    # stage 3: PROVE it — read-only checks until one cause stands and every alternative is refuted (own thread)
    if ext:
        inv = ext
    elif owner_agent:
        inv = {"status": "waiting", "phase": "waiting", "reason": defer, "root": rf["id"]}
    else:
        inv = investigate.brief(investigate.start(domain, s.facts, r, fid, why))
    by_id = {f["id"]: f for f in s.facts}
    why = {**why, "investigation": inv, "root_evidence": str(rf.get("evidence") or "")[:300],
           "effects": {e: str(by_id[e].get("evidence") or "")[:300] for e in fx
                       if e in by_id and by_id[e].get("status") == "fail"}}
    if inv.get("status") in ("proven", "probable") and inv.get("phase") == "finished":
        rca = f"{inv['status'].upper()}: {inv.get('cause')} | {inv.get('conclusion', '')}"
        chain += f" — underlying cause ({inv['status']}): {inv.get('cause')}"
    d = Diagnosis(fid, (sig.root_cause if sig else rf["evidence"][:400]) + chain, conf, ev, alts, "causal",
                  _alarm(sig) if sig else
                  {"eventType": "processingErrorAlarm", "probableCause": "", "perceivedSeverity": "major",
                   "usecase": "", "causeRef": rf.get("source", ""), "attribution": rf.get("owner", "")},
                  rca, why)
    _publish(domain.name, d, ca)
    return d


PARALLEL_INVESTIGATIONS = int(os.getenv("TOSSIANAF_PARALLEL_INVESTIGATIONS", "2"))   # roots past the main verdict


def proven_roots(s: Signals, domain: Domain, skip: set[str] | tuple = ()) -> list[Diagnosis]:
    """The PROVEN LANE: every other root this agent owns whose investigation finished PROVEN (in parallel, while the
    main verdict was worked) as a diagnosis ready to repair — before, a proven second root waited until the main
    verdict's repair ended. Measured roots go by measured_roots."""
    from TossiANAF_core import causality, investigate
    ca = getattr(s, "causal", None) or causality.analyze(s.facts)
    mine = _owned(domain.name)
    out = []
    for r in ca.get("roots") or []:
        rf = r["fact"]
        if (rf.get("event") or rf.get("cause_measured") or rf.get("status") != "fail" or rf["id"] in skip
                or rf.get("owner") not in mine or BACKOFF.get(f"fact:{rf['id']}", 0) > time.time()):
            continue
        st = investigate._runs.get(investigate.occurrence(domain.name, rf)) or {}
        if st.get("phase") != "finished" or st.get("status") != "proven" or st.get("fix_failed") or st.get("stuck"):
            continue
        fid = str(st.get("fault_id") or f"fact:{rf['id']}")
        if BACKOFF.get(fid, 0) > time.time():
            continue
        inv = investigate.brief(st)
        by_id = {f["id"]: f for f in s.facts}
        why = {"valid": True, "investigation": inv, "root_evidence": str(rf.get("evidence") or "")[:300],
               "effects": {e: str(by_id[e].get("evidence") or "")[:300] for e in r.get("explains") or []
                           if e in by_id and by_id[e].get("status") == "fail"}}
        out.append(Diagnosis(fid, str(rf.get("evidence") or "")[:400], 0.9,
                             [f"{rf['id']} FAILED [{rf.get('confidence')}, {rf.get('source')}]: "
                              f"{str(rf.get('evidence') or '')[:300]}"], [], "causal-proven",
                             {"eventType": "processingErrorAlarm", "probableCause": "", "perceivedSeverity": "major",
                              "usecase": "", "causeRef": rf.get("source", ""), "attribution": rf.get("owner", "")},
                             f"PROVEN: {inv.get('cause')} | {inv.get('conclusion', '')}"[:600], why))
    return out


def measured_roots(s: Signals, domain: Domain, skip: set[str] | tuple = ()) -> list[Diagnosis]:
    """The FAST LANE (operator 2026-10-16: "not every problem needs an LLM — why can't the agent handle things in
    parallel?"): every root this agent owns whose cause perception MEASURED, other than the one the main verdict
    works, as a diagnosis ready to repair — proven by the measurement, not by a model — so each runs at once in its own
    worker instead of waiting behind one verdict (live 2026-10-16: two measured lost sessions waited 30 min behind an
    unmeasured bess-drops investigation)."""
    from TossiANAF_core import causality, investigate
    ca = getattr(s, "causal", None) or causality.analyze(s.facts)
    mine = _owned(domain.name)
    by_id = {f["id"]: f for f in s.facts}
    out = []
    for r in _repairable(ca.get("roots") or [], by_id):
        rf = r["fact"]
        if (rf.get("event") or not rf.get("cause_measured") or rf.get("status") != "fail" or rf["id"] in skip
                or rf.get("owner") not in mine or BACKOFF.get(f"fact:{rf['id']}", 0) > time.time()):
            continue
        out.append(measured_diagnosis(domain, s.facts, r))
    return out


def _repairable(roots: list[dict], by_id: dict) -> list[dict]:
    """The roots to repair: a PAST EVENT (a crash that already happened) cannot be undone — its measured DAMAGE is what is
    repaired, each piece as a root of its own (live 2026-10-16: bessd restarted at 18:43, BESS lost both UEs' sessions —
    measured — and the verdict 'restart:bessd' ended "undetermined, no change on a guess" for 6 h; nothing repaired the
    sessions because they were filed as the event's symptoms)."""
    out, seen = [], set()
    for r in roots:
        cands = ([{"fact": by_id[e], "explains": []} for e in r.get("explains") or [] if e in by_id]
                 if r["fact"].get("event") else [r])
        for c in cands:
            if c["fact"]["id"] not in seen:
                seen.add(c["fact"]["id"])
                out.append(c)
    return out


def measured_diagnosis(domain: Domain, facts: list[dict], r: dict) -> Diagnosis:
    """A root whose cause perception MEASURED, as a diagnosis ready to repair (proven by the measurement, no model)."""
    from TossiANAF_core import investigate
    rf = r["fact"]
    fid = f"fact:{rf['id']}"
    inv = investigate.brief(investigate.start(domain, facts, r, fid, {"hypotheses": []}))
    by_id = {f["id"]: f for f in facts}
    why = {"valid": False, "rejected": "a measured cause: no model needed to prove it", "investigation": inv,
           "root_evidence": str(rf.get("evidence") or "")[:300],
           "effects": {e: str(by_id[e].get("evidence") or "")[:300] for e in r.get("explains") or []
                       if e in by_id and by_id[e].get("status") == "fail"}}
    rca = (f"{inv['status'].upper()}: {inv.get('cause')}" if inv.get("status") in ("proven", "probable")
           else "measured by perception")
    return Diagnosis(fid, str(rf.get("evidence") or "")[:400], 0.95,
                     [f"{rf['id']} FAILED [{rf.get('confidence')}, {rf.get('source')}]: "
                      f"{str(rf.get('evidence') or '')[:300]}"], [], "causal-measured",
                     {"eventType": "processingErrorAlarm", "probableCause": "", "perceivedSeverity": "major",
                      "usecase": "", "causeRef": rf.get("source", ""), "attribution": rf.get("owner", "")},
                     rca, why)


_POSTMORTEMS: dict[str, list] = {}
_TRIAGE: dict[str, dict] = {}


_AGENT_OF = {"cp": CP_AGENT, "upf": UPF_AGENT,      # the RAN's CU and DU facts: its RAN layers agent's (2026-12-07)
             "cu": "ran-layers-agent", "du": "ran-layers-agent", "rl": "ran-layers-agent"}


def _owner_investigation(rf: dict) -> dict | None:
    """The owning agent's FINISHED investigation of this root (published), so the executor acts on the same
    proven cause instead of re-investigating it."""
    import urllib.request
    from TossiANAF_core import datapath
    agent = target.sibling(_AGENT_OF[rf["owner"]]) if rf.get("owner") in _AGENT_OF else None
    if not agent:
        return None
    try:
        with urllib.request.urlopen(f"{datapath.STATUS_API_URL}/api/v1/agents/diagnosis", timeout=5) as r:
            d = (json.loads(r.read()).get("diagnoses") or {}).get(agent) or {}
    except Exception:  # noqa: BLE001
        return None
    inv = (d.get("explanation") or {}).get("investigation") or {}
    if inv.get("phase") == "finished" and inv.get("status") in ("proven", "probable") and \
            str(inv.get("key", "")).split("|")[1:2] == [rf["id"]]:
        return {**inv, "from_agent": agent}
    return None


def awaiting_diagnosis(d: Diagnosis, domain: Domain) -> str:
    """'' if the executor may act on this diagnosis now, else why it waits: a fault without a stored fix is
    acted on only once its investigation FINISHED with a PROVEN cause. "Probable" is a guess with an alternative
    still standing — live, acting on a probable bess-drops cause restarted half the core for nothing."""
    if d.method != "causal" or not d.fault_id or d.fault_id in domain.runbooks:
        return ""
    from TossiANAF_core import remediation
    if remediation.known_fix_matches(d):         # a VERIFIED fix for the same broken object: no investigation to wait on
        return ""
    inv = (d.rca_struct or {}).get("investigation") or {}
    if inv.get("phase") != "finished":
        return f"investigation of {d.fault_id} still running ({inv.get('phase', '?')})"
    if inv.get("status") == "probable" and any(str(x).startswith("check:") for x in inv.get("proof") or []):
        return ""        # propose only: remediation offers approval-gated actions, never an autonomous change
    if inv.get("status") != "proven":
        return f"investigation of {d.fault_id} ended {inv.get('status')}: not proven — no change on a guess"
    return ""


def _publish(agent: str, d: Diagnosis, ca: dict) -> None:
    """Hand the diagnosis to the master's store (best-effort) — the judge shows every agent's diagnosis."""
    if config.SHADOW:                   # watching beside the agent it will replace: its diagnosis stays its own
        return
    import urllib.request
    from TossiANAF_core import actgate, datapath
    body = json.dumps({"agent": agent, "ts": time.time(), "fault_id": d.fault_id, "root_cause": d.root_cause,
                       "actions": actgate.own_actions(),        # peers see our changes as ours, not as faults
                       "confidence": d.confidence, "method": d.method, "alternatives": d.alternatives,
                       "explanation": d.rca_struct, "postmortems": _POSTMORTEMS.get(agent, []),
                       "triage": _TRIAGE.get(agent, {}),
                       "roots": [{"fact": r["fact"]["id"], "owner": r["fact"]["owner"], "explains": r["explains"],
                                  "event": bool(r["fact"].get("event"))} for r in ca.get("roots", [])]},
                      default=str).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(f"{datapath.STATUS_API_URL}/api/v1/agents/diagnosis", body,
                                                      config.auth_headers()), timeout=5).close()
    except Exception:  # noqa: BLE001
        pass


def diagnose(s: Signals, domain: Domain) -> Diagnosis:
    from TossiANAF_core import investigate
    try:                                                 # every crash gets one post-mortem, root or not
        _POSTMORTEMS[domain.name] = investigate.postmortems(domain, s.facts)
    except Exception as e:  # noqa: BLE001
        config.log("DIAGNOSE", f"post-mortems skipped: {type(e).__name__}: {e}")
    try:                                                 # every perceived WARN/ERROR: known, benign or -> LLM
        from TossiANAF_core import triage
        _TRIAGE[domain.name] = {"signals": triage.run(domain, s.facts),
                                "investigations": [investigate.brief(st) for st in investigate._runs.values()
                                                   if st.get("triage") and st.get("key", "").startswith(domain.name + "|")]}
    except Exception as e:  # noqa: BLE001
        config.log("DIAGNOSE", f"triage skipped: {type(e).__name__}: {e}")
    scored = score_all(s, domain.ontology)
    causal = _causal_diagnosis(s, domain, scored)
    if causal is not None:
        return causal
    similar = semantic.recall_similar(json.dumps(s.evidence())[:2000], k=3)
    config.log("DIAGNOSE", f"ontology scored: {[(sig.id, round(m.score, 2)) for sig, m in scored[:4]]}"
                           f" (MIN_DETECT={MIN_DETECT}, AMBIGUITY_GAP={AMBIGUITY_GAP})")

    # OPERATIONAL-CONTEXT / IMPACT GATE — the agent checks whether the core is actually serving
    # before it treats a fault as urgent. A service-dependent fault (PFCP heartbeat, throughput
    # ceiling, downlink gap) with NO gNB connected and NO live sessions is LATENT: real, but not
    # harming service right now. We record it (MONITOR) instead of escalating / spending an LLM on
    # it — no point "fixing PFCP" when nothing is even connected. Always-relevant faults (crashloop,
    # mongo bloat, cert expiry, unknown-PLMN config blockers) are NOT gated: they matter regardless.
    if s.service_active is False and scored:
        latent = [(sig, m) for sig, m in scored if sig.service_dependent]
        relevant = [(sig, m) for sig, m in scored if not sig.service_dependent]
        if latent and (not relevant or relevant[0][1].score < MIN_DETECT):
            lt, lm = latent[0]
            config.log("MONITOR", f"{domain.name}: {len(latent)} service-dependent fault(s) matched "
                                  f"but core is IDLE (no gNB / no live sessions) — LATENT, recording "
                                  f"not escalating: {[(sig.id, round(m.score, 2)) for sig, m in latent[:3]]}")
            return Diagnosis(lt.id, f"{lt.root_cause} (latent: no active service to impact)",
                             lm.score, lm.evidence,
                             [f"{sig.id} ({m.score:.2f})" for sig, m in latent[1:3]],
                             "latent-idle", _alarm(lt))
        scored = relevant   # idle: only always-relevant faults proceed to real diagnosis

    top, tm = (scored[0] if scored else (None, None))
    alts = [f"{sig.id} {sig.name} ({m.score:.2f})" for sig, m in scored[1:4]]

    # No CONFIDENT known fault -> open-ended NOVEL-anomaly discovery.
    if not scored or tm.score < MIN_DETECT:
        config.log("NOVEL", f"no confident known fault (top={tm.score if tm else 0:.2f}) "
                            f"-> scanning live signals for an UNKNOWN anomaly")
        nd = discover_novel(s, similar)
        if nd is not None:
            config.log("NOVEL", f"DISCOVERED novel-anomaly via {config.DIAG_LLM_MODEL or config.LLM_MODEL}")
            return nd
        if not scored:
            return Diagnosis(None, "no known fault signature matched", 0.0, method="none")
        return Diagnosis(None, f"no confident fault (top {top.id}={tm.score:.2f} < {MIN_DETECT})",
                         tm.score, tm.evidence, alts, "below-threshold")

    # CONCURRENT faults, not competing explanations: when every close candidate is proven by its own FAILED
    # fact, there is nothing to disambiguate — handle the upstream one first (the judge's dependency order).
    # (An LLM once picked the downstream NIC fault over a 0.95 "UPF not associated", so neither got fixed.)
    close = [(sig, m) for sig, m in scored if m.score >= MIN_DETECT and tm.score - m.score < AMBIGUITY_GAP]
    grounded = [(sig, m, _grounding(m)) for sig, m in close]
    if len(close) > 1 and all(g[2] for g in grounded):
        from TossiANAF_core.layers import layer
        sig, m, fid = min(grounded, key=lambda g: (layer(g[2]), -g[1].score))
        config.log("DIAGNOSE", f"VERDICT {sig.id} (fact-grounded, upstream first: {fid}; concurrent: "
                               f"{[(g[0].id, g[2]) for g in grounded if g[0] is not sig]})")
        return Diagnosis(sig.id, sig.root_cause, m.score, m.evidence,
                         [f"{g[0].id} ({g[1].score:.2f})" for g in grounded if g[0] is not sig],
                         "fact-ordered", _alarm(sig))
    ambiguous = len(scored) > 1 and (tm.score - scored[1][1].score) < AMBIGUITY_GAP
    if ambiguous and config.llm_enabled():
        config.log("AMBIGUOUS", f"top-2 within {AMBIGUITY_GAP}: {scored[0][0].id}={tm.score:.2f} vs "
                                f"{scored[1][0].id}={scored[1][1].score:.2f} -> LLMs decide")
        picked = _llm_pick(s, scored, similar)          # Qwen: FAST structured disambiguation
        if picked:
            sig, m = picked
            rca_struct = deep_rca(s, sig, similar) if config.diag_llm_enabled() else {}  # TelecomGPT
            rca = _render_rca(rca_struct)
            config.log("DIAGNOSE", f"VERDICT {sig.id} (llm-disambiguated, conf={min(0.9, m.score + 0.1):.2f})")
            return Diagnosis(sig.id, sig.root_cause, min(0.9, m.score + 0.1),
                             m.evidence, alts, "llm-disambiguated", _alarm(sig), rca, rca_struct)
    # confident + unambiguous: the deterministic ontology decides (fast path, no LLM on perception).
    # The deep RCA runs ONCE later, during remediation (_propose_candidate), when the agent is about
    # to act — not on every 30s perception (which would hammer the single-threaded reasoning model).
    config.log("CONFIDENT", f"VERDICT {top.id} (ontology fast-path, conf={tm.score:.2f})")
    return Diagnosis(top.id, top.root_cause, tm.score, tm.evidence, alts, "ontology", _alarm(top))


def _grounding(m) -> str | None:
    """The fact id a signature's evidence is built on ("<fact-id> FAILED [...]"), if any."""
    for ev in m.evidence or []:
        g = re.match(r"^(\S+) FAILED \[", str(ev))
        if g:
            return g.group(1)
    return None


def _alarm(sig) -> dict:
    """ITU-T X.733 / 3GPP TS 28.532 alarm record for the matched fault."""
    return {"eventType": sig.event_type, "probableCause": sig.probable_cause,
            "perceivedSeverity": sig.severity, "usecase": sig.usecase, "causeRef": sig.cause_ref,
            "attribution": getattr(sig, "attribution", "core")}


def _rag_block(similar: list) -> str:
    return ("\n\nSIMILAR PAST INCIDENTS (most-similar first; hints, not ground truth):\n"
            + json.dumps(similar, indent=2)) if similar else ""


def _llm_pick(s: Signals, scored, similar):
    """FAST disambiguation with the primary LLM (Qwen) — pick one candidate; strict JSON."""
    cands = [{"id": sig.id, "name": sig.name, "root_cause": sig.root_cause,
              "evidence": m.evidence} for sig, m in scored[:4]]
    prompt = ("You are a TossiCore SRE (TossiCore's own 5G NFs; BESS UPF). Pick the ONE candidate that best explains the evidence. "
              'Return STRICT JSON {"fault_id":"<id>"}.\n\n'
              f"CANDIDATES:\n{json.dumps(cands, indent=2)}\n\n"
              f"EVIDENCE:\n{json.dumps(s.evidence(), indent=2)[:6000]}{_rag_block(similar)}")
    config.log("LLM:QWEN", f"model={config.LLM_MODEL} @ {config.LLM_BASE_URL} — "
                           f"disambiguating {len(cands)} candidates ({[c['id'] for c in cands]})")
    try:
        txt = config.chat(config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY, prompt, timeout=60)
        fid = config.json_object(txt)["fault_id"]
        config.log("LLM:QWEN", f"picked -> {fid}")
        for sig, m in scored:
            if sig.id == fid:
                return sig, m
    except Exception as e:  # noqa: BLE001
        config.log("LLM:QWEN", f"unavailable ({type(e).__name__}) -> fall back to deterministic ontology")
        return None
    return None


# --- structured, evidence-ANCHORED RCA (forced indicator checks before naming a cause) --------- #
# The reasoning model must FIRST evaluate each normalised indicator (observed vs expected) and only
# THEN name a cause — every statement anchored to a real value, no invented signals or fixes. The
# strict-JSON verdict is auditable and doubles as labelled evidence->diagnosis training data.
_RCA_INSTR = (
    "You are a senior 5G core RCA specialist (TossiCore: its own NFs, BESS UPF). Work in TWO steps and DO NOT skip step 1:\n"
    "STEP 1 — For EACH indicator in the evidence block, record observed-vs-expected with a verdict "
    "(ok | abnormal | no-data). Anchor to the real values; never invent signals.\n"
    "STEP 2 — ONLY THEN give the single most likely root_cause (one sentence). CRITICAL: the anomalous "
    "signals are ordered with the MOST SERVICE-IMPACTING one FIRST — diagnose THAT as the primary fault "
    "(a UE Registration Reject / USER_UNKNOWN / PDU-session failure / NF panic is the real problem; a "
    "cache-miss/retry WARN nearby is usually a SYMPTOM or noise, not the root cause). Do NOT let numerous "
    "low-severity WARN lines outvote one hard failure.\n"
    "Then classify: benign=true ONLY if the signal genuinely does NOT affect service (an expected "
    "transient / cosmetic log / self-healed blip) — if a UE cannot register or a session cannot set up, "
    "it is NOT benign. ATTRIBUTION: 'core' = operator-fixable in the core (e.g. a UDR/PCF/mongo "
    "subscriber-data or provisioning problem, a stale NRF profile, an NF that needs restart/patch); "
    "'external' = a RAN/UE misconfiguration such as a wrong PLMN/SUPI/key that must be reported to the "
    "RAN/UE operator. confidence in [0,1].\n"
    "next_step MUST be ONE specific, actionable instruction naming the EXACT NF/resource AND the concrete "
    "action — e.g. 'exec mongosh on mongodb-0: verify aether.policyData.ues.amData has ueId=imsi-<supi>; "
    "if absent, re-provision it', or 'kubectl rollout restart deploy/udr', or 'report to RAN operator: UE "
    "PLMN 001/001 != core 001/01'. Empty ONLY if benign. Do NOT invent fixes unsupported by the evidence.\n"
    'Return STRICT JSON ONLY (no prose, no markdown fences):\n'
    '{"checks":[{"indicator":"<name>","observed":"<seen>","expected":"<healthy>",'
    '"verdict":"ok|abnormal|no-data"}],"root_cause":"<one sentence>","benign":<true|false>,'
    '"attribution":"core|external","confidence":<0..1>,"next_step":"<single specific action, empty if benign>"}')


def _parse_rca(txt: str, fallback_attr: str) -> dict:
    try:
        obj = config.json_object(txt)
    except Exception:  # noqa: BLE001 — model didn't return clean JSON; keep the prose as root_cause
        return {"checks": [], "root_cause": txt.strip()[:800], "attribution": fallback_attr,
                "confidence": 0.0, "next_step": ""}
    obj.setdefault("checks", [])
    obj.setdefault("root_cause", "")
    obj.setdefault("attribution", fallback_attr)
    obj.setdefault("confidence", 0.0)
    obj.setdefault("next_step", "")
    return obj


def _render_rca(st: dict) -> str:
    """Human-readable rendering of the structured verdict (for pod logs + the string rca field)."""
    if not st:
        return ""
    lines = [f"Root cause: {st.get('root_cause', '')}",
             f"Attribution: {st.get('attribution', 'core')} | confidence {st.get('confidence', 0)}",
             f"Next step: {st.get('next_step', '')}"]
    checks = st.get("checks", [])
    if checks:
        lines.append("Checks:")
        for c in checks[:24]:
            lines.append(f"  - {c.get('indicator', '?')}: observed={c.get('observed', '?')} "
                         f"expected={c.get('expected', '?')} -> {c.get('verdict', '?')}")
    return "\n".join(lines)


def deep_rca(s: Signals, sig: FaultSignature, similar: list) -> dict:
    """Structured, evidence-anchored RCA from the reasoning model (TelecomGPT-R1 via DIAG_LLM;
    falls back to the primary LLM). Used ONLY on the ambiguous / novel branch. Returns the parsed
    verdict dict (see _RCA_INSTR); reasoning only — it does not authorise or invent fixes."""
    base = config.DIAG_LLM_BASE_URL or config.LLM_BASE_URL
    model = config.DIAG_LLM_MODEL or config.LLM_MODEL
    key = config.DIAG_LLM_KEY or config.LLM_KEY
    if not base:
        return {}
    ev = s.evidence()
    prompt = (_RCA_INSTR + f"\n\nLEADING HYPOTHESIS: {sig.id} — {sig.root_cause}\n"
              f"INDICATORS (evidence block):\n{json.dumps(s.indicators(), indent=2)[:3000]}\n"
              f"PROBES (domain internals — pod phase/scheduling reason, bessctl, gtppsc, mongo…):\n"
              f"{json.dumps(ev.get('probes', {}))[:1800]}\n"
              f"LOG EXCERPT:\n{json.dumps(ev.get('logs', {}))[:1400]}{_rag_block(similar)}")
    config.log("LLM:TELECOMGPT", f"model={model} @ {base} — structured evidence-checked RCA on {sig.id}")
    try:
        # best-effort + FAST: TelecomGPT-R1 is a slow local reasoning model, so cap the wait — if it
        # can't answer in time, skip it and let the fast model (Qwen) carry the loop rather than
        # blocking the closed loop for minutes. (On-demand `investigate` still gives it the full time.)
        return _parse_rca(config.chat(base, model, key, prompt, timeout=DIAG_RCA_TIMEOUT_S),
                          getattr(sig, "attribution", "core"))
    except Exception as e:  # noqa: BLE001
        config.log("LLM:TELECOMGPT", f"unavailable ({type(e).__name__}) -> RCA skipped; fast model carries on")
        return {}


# --- FREE-FORM, TELEMETRY-GROUNDED Q&A (intent can be ANY question, not just the fault ontology) - #
# The ontology recognises pre-coded faults; this lets an operator ask ANYTHING about an NF ("is
# gtppsc enabled so PSC parses on UE attach?", "why is registration failing?", "what's the mongo
# state?") and get an LLM answer GROUNDED in the live evidence block (KPIs + probes + logs) — with
# the concrete values it used cited, so it is not a canned/pre-built reply.
_ASK_INSTR = (
    "You are a senior 5G core engineer (TossiCore: its own NFs, BESS UPF) answering an operator's question about a network function, "
    "using ONLY the live telemetry provided below. Answer the SPECIFIC question directly and concretely, "
    "and CITE the actual indicator / probe / log values you used. If the telemetry does not contain "
    "the answer, say so plainly and state exactly what to check or enable. Be precise about TossiCore's NFs' "
    "NFs and BESS / PFCP / GTP-U / NGAP specifics. Never invent values or fixes.\n"
    'Return STRICT JSON ONLY (no prose outside it): {"answer":"<direct answer, 1-4 sentences, citing '
    'the real values>","cited":[{"indicator":"<name>","value":"<observed>"}],"confidence":<0..1>,'
    '"next_step":"<single best next action, or empty if none>"}')


def investigate(question: str, s: Signals, domain: Domain, similar: list | None = None) -> dict:
    """Answer a free-form operator question about the NF, grounded in the live evidence block, via
    the reasoning LLM (TelecomGPT-R1 → falls back to the primary LLM). Returns a parsed dict
    {answer, cited[], confidence, next_step}. Reasoning only — proposes, never executes, a fix."""
    base = config.DIAG_LLM_BASE_URL or config.LLM_BASE_URL
    model = config.DIAG_LLM_MODEL or config.LLM_MODEL
    key = config.DIAG_LLM_KEY or config.LLM_KEY
    if not base or not (question or "").strip():
        return {}
    ev = s.evidence()
    prompt = (_ASK_INSTR + f"\n\nNETWORK FUNCTION: {domain.name}\nQUESTION: {question.strip()}\n\n"
              f"INDICATORS (KPIs, normalised):\n{json.dumps(s.indicators(), indent=2)[:3000]}\n"
              f"PROBES (domain internals — bessctl/gtppsc/mongo/etc.):\n{json.dumps(ev.get('probes', {}))[:1800]}\n"
              f"gNB/context: service_active={s.service_active}\n"
              f"LOG EXCERPT:\n{json.dumps(ev.get('logs', {}))[:1600]}{_rag_block(similar or [])}")
    tries = [(base, model, key)]
    if (base, model) != (config.LLM_BASE_URL, config.LLM_MODEL) and config.LLM_BASE_URL:
        tries.append((config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY))   # the reasoner down -> the primary
    for base, model, key in tries:
        config.log("LLM:TELECOMGPT", f"model={model} @ {base} — investigate {domain.name}: {question.strip()[:70]}")
        try:
            txt = config.chat(base, model, key, prompt, timeout=120)
        except Exception as e:  # noqa: BLE001
            config.log("LLM:TELECOMGPT", f"investigate unavailable on {model} ({type(e).__name__}) -> no crash")
            continue
        if not (txt or "").strip():
            continue
        try:
            obj = config.json_object(txt)
        except Exception:  # noqa: BLE001 — keep the prose if the model didn't return clean JSON
            obj = {"answer": txt.strip()[:1400], "cited": [], "confidence": 0.0, "next_step": ""}
        for k, d in (("answer", ""), ("cited", []), ("confidence", 0.0), ("next_step", "")):
            obj.setdefault(k, d)
        obj["model"] = model
        return obj
    return {}


# --- OPEN-ENDED NOVEL-ANOMALY DISCOVERY ------------------------------------------------------- #
# The ontology recognises KNOWN faults. This path finds UNKNOWN ones: it scans the live signals
# for unexplained error/anomaly markers (signature-free), and when a NEW anomaly appears asks the
# reasoning model to identify it, judge impact, and propose the next step — so the agent discovers
# faults it was never pre-coded for. Deduped by fingerprint so each novel anomaly is reasoned once.
_ANOMALY = re.compile(r"\b(ERROR|FATAL|CRITICAL|WARN|WARNING|panic|exception|traceback|timed?\s*out|"
                      r"timeout|refused|deadline exceeded|unavailable|unable to|cannot|can'?t find|"
                      r"rejected|reject|USER_UNKNOWN|not found|forbidden|denied|failed|failure)\b", re.I)
# >=N unexplained error/WARN lines. Default 1: ANY error/warn is worth diagnosing ONCE — the benign
# ones are then learned (remember_benign) so they are never re-reasoned, keeping this cheap over time.
NOVEL_ANOMALY_MIN = int(os.getenv("AGENT_NOVEL_ANOMALY_MIN", "1"))
_seen_anomaly: set[str] = set()

# HARD service-impact signals: a batch containing ANY of these is NEVER benign — no matter what noise
# surrounds it or what an over-eager RCA claims — it forces a real diagnosis and BLOCKS benign
# suppression. This is the safety guard against the loop silencing a genuine fault buried under benign
# WARN chatter (e.g. `nrfcache: cache miss` noise) after one over-broad "benign" verdict. A UE getting
# Registration-Rejected / USER_UNKNOWN / a PCF create-failure / an NF panic is impacting service.
_HARD_IMPACT = re.compile(
    r"USER_UNKNOWN|Registration\s+Reject|Create\s+Failed|failed at PCF|failed at [A-Z]|panic|"
    r"CrashLoop|BackOff|index out of range|can\s?not select|cannot select|no primary|OOMKilled|"
    r"exit (code )?13[0-9]|PDU\s*Session.*(fail|reject)|Establishment.*fail|MAC\s+[Ff]ailure|"
    r"Authentication.*(fail|reject)", re.I)


def _anomaly_lines(s: Signals) -> list[str]:
    lines = []
    for nf, log in (s.logs or {}).items():
        for ln in log.splitlines():
            if _ANOMALY.search(ln):
                lines.append(f"{nf}: {ln.strip()[:200]}")
    for ln in (s.events or "").splitlines():
        if _ANOMALY.search(ln) or "Warning" in ln:
            lines.append(f"event: {ln.strip()[:200]}")
    # Lead with the SERVICE-IMPACTING lines so the RCA diagnoses the fault that is actually hurting the
    # UE (Registration Reject / USER_UNKNOWN / NF panic) instead of latching onto benign WARN chatter
    # (e.g. nrfcache cache-miss) that happens to be more numerous in the sample.
    lines.sort(key=lambda l: 0 if _HARD_IMPACT.search(l) else 1)
    return lines


def _core_impacted(s: Signals) -> bool:
    """Is ANY hard service-impact signal present ANYWHERE in the live logs right now (not just in the
    sampled anomaly lines)? While this is true the network is hurting a user, so NOTHING may be
    classified benign — a 'no fault present' verdict on a cycle that merely didn't sample the failure
    would wrongly silence a real, ongoing outage. A user-plane outage writes NO log line, so the facts
    count too: any FAIL, or health UNKNOWN while the core may be serving, blocks a benign verdict."""
    for log in (s.logs or {}).values():
        if _HARD_IMPACT.search(log):
            return True
    h = s.health()
    return h == "fail" or (h == "unknown" and s.service_active is not False)


def _fingerprint(lines: list[str]) -> str:
    """Normalise out timestamps/ids/hex so the SAME anomaly dedups across cycles."""
    norm = sorted({re.sub(r"[0-9a-fx:._/\\-]{4,}", "#", ln)[:120] for ln in lines})
    return hashlib.md5("|".join(norm).encode()).hexdigest()


def discover_novel(s: Signals, similar: list) -> Diagnosis | None:
    """Signature-free discovery: unexplained live anomalies -> reasoning model identifies them."""
    if not config.diag_llm_enabled():
        return None
    lines = _anomaly_lines(s)
    if len(lines) < NOVEL_ANOMALY_MIN:
        return None
    from TossiANAF_core import memory
    fp = _fingerprint(lines)
    # A batch carrying a HARD service-impact signal can NEVER be dismissed as benign — even if a prior
    # over-broad verdict marked its fingerprint harmless, or benign noise shares the batch. This is the
    # guard that stops the learning loop from silencing a real fault (e.g. UE Registration-Reject buried
    # under nrfcache WARN chatter). It always flows through to a real RCA + Diagnosis.
    hard_impact = any(_HARD_IMPACT.search(l) for l in lines)
    if fp in _seen_anomaly and not hard_impact:
        return None                       # already reasoned this run — don't re-reason it
    # PERSISTENT known-benign recall: an anomaly PREVIOUSLY diagnosed harmless (even in a past run) is
    # never re-investigated — the learned other half, surviving restarts (the in-memory set does not).
    # BUT a hard-impact batch overrides any benign record: service is being hurt, so re-diagnose.
    kb = memory.is_known_benign(fp)
    if kb and not hard_impact:
        _seen_anomaly.add(fp)
        config.log("NOVEL", f"known-BENIGN anomaly (learned earlier: {kb[:70]}) -> ignoring")
        return None
    if hard_impact:
        config.log("NOVEL", "HARD service-impact signal present -> forcing real diagnosis (benign guard)")
    rca_struct = _rca_open(s, lines, similar)
    if not rca_struct:
        # The reasoner did NOT complete (model stall / transient outage). Do NOT mark this fingerprint
        # seen — otherwise a single failed attempt would permanently suppress diagnosis of a real, live
        # anomaly. Leave it unseen so the NEXT loop iteration retries the RCA.
        config.log("NOVEL", "RCA did not complete this cycle -> will retry next loop (not marked seen)")
        return None
    _seen_anomaly.add(fp)   # reasoned to a verdict (real or benign) -> don't re-reason the same thing
    # LEARN the BENIGN outcome too: if the reasoner judged this error/warn does NOT affect the system,
    # record it so it becomes known-benign and is never re-diagnosed (the "record benign in memory too"
    # half of the loop — a benign verdict is as much learned knowledge as a proven fix).
    _nxt = str(rca_struct.get("next_step", "") or "").strip()
    _benign_verdict = (rca_struct.get("benign") is True
                       or (not _nxt and "benign" in str(rca_struct.get("root_cause", "")).lower()))
    # Only LEARN benign when it is SAFE to: this batch has no hard signal AND the whole core is clean of
    # any service-impact right now. Never suppress while a user is being hurt somewhere — a benign
    # verdict on a quiet sample must not silence an ongoing outage the sample happened to miss.
    if _benign_verdict and not hard_impact and not _core_impacted(s):
        _summary = (rca_struct.get("root_cause") or "no service impact")[:200]
        memory.remember_benign(fp, _summary)
        config.log("LEARN", f"BENIGN anomaly diagnosed + recorded (won't re-investigate): {_summary[:70]}")
        return None
    rca = _render_rca(rca_struct)
    attribution = rca_struct.get("attribution", "core")
    return Diagnosis("novel-anomaly", rca_struct.get("root_cause") or
                     "novel/unclassified anomaly discovered from live signals",
                     float(rca_struct.get("confidence", 0.5) or 0.5), lines[:8], [],
                     "novel-llm-discovered",
                     {"eventType": "processingErrorAlarm", "probableCause": "unidentified",
                      "perceivedSeverity": "warning", "usecase": "TS28.545 novel anomaly discovery",
                      "causeRef": "", "attribution": attribution}, rca, rca_struct)


def _rca_open(s: Signals, lines: list[str], similar: list) -> dict:
    """Hypothesis-FREE structured RCA: the model names the unknown problem from the indicator block
    + raw anomalous signals, checking indicators first. Returns the parsed verdict dict."""
    # RELIABILITY over raw capability: the deep reasoner (TelecomGPT-R1 :8081) chronically times out on
    # RCA, so deep-first stalled EVERY novel diagnosis for the full timeout and usually produced nothing.
    # An autonomous network that never reaches a verdict is worse than one that reaches a slightly
    # shallower one. So the FAST model (Qwen :8084, ~0.2s) is PRIMARY; the deep model is a best-effort
    # escalation only when fast fails. Set AGENT_NOVEL_RCA_DEEP_FIRST=1 to restore deep-first.
    _deep_first = os.getenv("AGENT_NOVEL_RCA_DEEP_FIRST", "0") == "1"
    if _deep_first and config.DIAG_LLM_BASE_URL:
        base, model, key = config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL, config.DIAG_LLM_KEY
        alt_base, alt_model, alt_key = config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY
    else:
        base, model, key = config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY
        alt_base, alt_model, alt_key = config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL, config.DIAG_LLM_KEY
        if config.route("rca")[3]:            # the fast model's slots are all taken and the RCA model is free: it goes first
            (base, model, key), (alt_base, alt_model, alt_key) = (alt_base, alt_model or model, alt_key), (base, model, key)
    if not base:
        return {}
    prompt = (_RCA_INSTR + "\n\nThe deterministic monitors found NO known fault, but these "
              "UNEXPLAINED anomaly signals appeared in the LIVE core — identify what is going wrong "
              "(or state it is benign) using the indicators + signals.\n"
              f"INDICATORS (evidence block):\n{json.dumps(s.indicators(), indent=2)[:3000]}\n"
              "ANOMALOUS SIGNALS:\n" + "\n".join(lines[:25]) + _rag_block(similar))
    config.log("LLM:RCA", f"model={model} @ {base} — NOVEL structured RCA on {len(lines)} signals")
    try:
        return _parse_rca(config.chat(base, model, key, prompt, timeout=40), "core")
    except Exception as e:  # noqa: BLE001
        # RESILIENCE: primary reasoner slow/flaky; escalate to the OTHER model so the RCA still COMPLETES
        # (and the agent can act + learn). An autonomous network must keep reasoning through a model stall.
        if alt_base and alt_base != base:
            config.log("LLM:RCA", f"primary RCA {type(e).__name__} -> escalating to {alt_base}")
            try:
                return _parse_rca(config.chat(alt_base, alt_model, alt_key, prompt, timeout=45), "core")
            except Exception as e2:  # noqa: BLE001
                config.log("LLM:RCA", f"escalated RCA also unavailable ({type(e2).__name__}) -> skipped")
        else:
            config.log("LLM:RCA", f"novel RCA unavailable ({type(e).__name__}) -> skipped")
        return {}
