# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
status_api.py — a small read/write HTTP surface the TossiANAF portal renders as the "Agents" section.

The closed loop already narrates itself in colour-tagged pod logs (kept — great for `kubectl logs`).
This adds a structured view for the portal:

  GET  /api/v1/agents/status     -> everything below in one shot (for the dashboard)
  GET  /api/v1/agents/gnb        -> live gNB connectivity (from the NGAP tracker)
  GET  /api/v1/agents/handoffs   -> expert handoffs, PRIORITY-sorted (which needs attention first)
  GET  /api/v1/agents/activity   -> recent loop activity (detections, auto-heals, monitors, intents)
  POST /api/v1/agents/intent     -> run an intent: the Orchestration Center plans, validates and executes it
  POST /api/v1/agents/copilot    -> the NMS copilot: one message (a turn); GET .../copilot/turn/<id> follows it,
                                    POST .../copilot/turn/<id>/stop ends it, POST .../copilot/apply runs a proposal
  GET  /api/v1/agents/intent/<id> -> that run: every plan step's status and result, then the answer
  GET  /api/v1/agents/intents    -> the recent intents
  GET  /healthz

Runs in a daemon thread inside the master agent (stdlib only, no extra deps). CORS-open so the
portal (served from another origin) can read it directly.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from TossiANAF_core import gnb_state
from TossiANAF_core.names import CP_AGENT, NS, UPF_AGENT

PORT = int(os.getenv("MASTER_STATUS_PORT") or os.getenv("ASSURANCE_STATUS_PORT", "8090"))
ORCH_URL = os.getenv("ORCH_URL", f"http://tossi-anaf-orchestration.{NS}:5001")

# priority rank so the UI can show "which handoff is more important" (X.733 perceivedSeverity)
_SEV_RANK = {"critical": 4, "major": 3, "minor": 2, "warning": 1, "indeterminate": 0}

_handoffs: deque[dict] = deque(maxlen=100)
_datapath: dict = {}   # latest user-plane trace + invariants (published by the infra-agent)
_facts: dict = {}      # agent -> {"ts","health","service_active","facts"} published after every perceive
_verdict: dict = {}    # latest end-to-end judgement over _facts (see judge.py)
_diagnoses: dict = {}  # agent -> its latest diagnosis (causal root + LLM explanation)
_activity: deque[dict] = deque(maxlen=200)   # detections / auto-heals / monitors / intents
_kpis: dict[str, dict] = {}                  # agent -> latest perceived KPI snapshot + context
_approvals: deque[dict] = deque(maxlen=50)   # node-wide / risky actions PROPOSED, awaiting a human


def _sev_of(alarm: dict) -> str:
    return (alarm or {}).get("perceivedSeverity", "indeterminate")


def record_handoff(pkt, *, severity: str, attribution: str, rca: str = "",
                   rca_struct: dict | None = None) -> None:
    """Called by the watcher on every expert handoff (Notification-T)."""
    # DEDUPE: the same fault is escalated once. If it's already open for this agent, refresh it in
    # place instead of stacking duplicate handoff cards in the portal.
    for h in _handoffs:
        if h.get("agent") == pkt.agent and h.get("fault_id") == pkt.fault_id and not h.get("resolved"):
            h.update({"ts": pkt.ts, "reason": pkt.reason, "confidence": pkt.confidence,
                      "rca": (rca or h.get("rca", ""))[:2000]})
            return
    _handoffs.appendleft({
        "ts": pkt.ts, "agent": pkt.agent, "fault_id": pkt.fault_id,
        "reason": pkt.reason, "root_cause": pkt.root_cause, "confidence": pkt.confidence,
        "severity": severity, "priority": _SEV_RANK.get(severity, 0), "attribution": attribution,
        "unhealthy_kpis": pkt.evidence.get("unhealthy_kpis", []),
        "recommended": pkt.recommended_next_steps, "rca": rca[:2000],
        "rca_struct": rca_struct or {},   # structured anchored verdict for the portal table
        "attempted": [a.get("action") for a in pkt.attempted_actions],
    })


def resolve_handoffs(agent: str, active_fault_id) -> None:
    """Auto-clear OPEN handoffs for `agent` whose fault is no longer the active one — i.e. it
    self-healed / the condition cleared. Keeps the portal's Expert-Handoff list to what ACTUALLY
    needs a human right now, instead of accumulating stale escalations."""
    for h in _handoffs:
        if h.get("agent") == agent and not h.get("resolved") and h.get("fault_id") != active_fault_id:
            h["resolved"] = True
            h["resolved_ts"] = time.time()
            record_activity("resolved", agent,
                            f"{h.get('fault_id')}: auto-resolved — no longer detected (self-healed/cleared)",
                            {"fault_id": h.get("fault_id")})


def _fault_failing(fid) -> bool | None:
    """Is the fault a card was made for still failing? From every agent's published facts: True / False, or None when
    no agent publishes that fact (then the agent's own active fault decides, as before)."""
    if not fid:
        return None
    rid = str(fid)[5:] if str(fid).startswith("fact:") else str(fid)
    seen = [f.get("status") for rec in _facts.values() for f in (rec or {}).get("facts") or []
            if isinstance(f, dict) and f.get("id") == rid]
    return None if not seen else ("fail" in seen)


def resolve_approvals(agent: str, active_fault_id) -> None:
    """Drop PENDING approvals for `agent` whose triggering fault is no longer active — i.e. the
    condition self-healed (env is OK) or the active fault changed. So a proposed restart-kubelet /
    restart-upf disappears once the UPF is Running again, instead of lingering in the portal.
    active_fault_id=None => the agent is healthy => all its pending approvals are stale."""
    keep, dropped = [], []
    for a in _approvals:
        fid = a.get("fault_id")
        failing = _fault_failing(fid)
        # judged by the card's OWN fault when its fact is known: an executor proposes fixes for faults another agent
        # owns, while its own active fault is a different one (live 2026-09-29: the delete-records proposal for the
        # NRF's dead subscriptions was dropped by the infra agent's next health ping, seconds after it was made)
        stale = a.get("agent") == agent and a.get("kind") != "provision" and (
            (failing is False) if failing is not None else
            (active_fault_id is None or (fid is not None and fid != active_fault_id)))
        (dropped if stale else keep).append(a)
    if dropped:
        _approvals.clear()
        _approvals.extend(keep)
        for a in dropped:
            record_activity("approval-cleared", agent,
                            f"{a.get('action') or a.get('request')}: auto-cleared — "
                            f"{'fault resolved (env OK)' if active_fault_id is None else 'no longer the active fault'}",
                            {"fault_id": a.get("fault_id")})


def record_activity(kind: str, agent: str, detail: str, extra: dict | None = None) -> None:
    """Detections, auto-heals, monitors (latent), fired intents — the agent's live activity feed."""
    _activity.appendleft({"ts": time.time(), "kind": kind, "agent": agent,
                          "detail": detail, **(extra or {})})


# approvals (operator 2026-09-28): every request has an id and EXPIRES (the stack moves on: approving a stale
# proposal would act on an old picture); a rejection holds the same proposal back for a while; every decision
# is logged with WHO decided (the named operator token, see config.operator_identity) and what they typed.
APPROVAL_TTL_S = int(os.getenv("TOSSIANAF_APPROVAL_TTL_S", "900"))
REJECT_HOLD_S = int(os.getenv("TOSSIANAF_REJECT_HOLD_S", "3600"))
_held: dict[tuple, float] = {}                      # (agent, action, request) -> rejected until
_decisions: deque[dict] = deque(maxlen=100)


def _akey(e: dict) -> tuple:
    return e.get("agent"), e.get("action"), (e.get("request") or e.get("detail") or "")


def _decisions_path() -> str:
    from TossiANAF_core import config as _cfg
    return os.path.join(os.path.dirname(_cfg.MEMORY_PATH) or ".", "approval-decisions.jsonl")


def _record_decision(entry: dict, decision: str, by: str, declared: str = "", reason: str = "") -> dict:
    rec = {"ts": time.time(), "id": entry.get("id"), "decision": decision, "by": by, "declared_by": declared,
           "reason": reason[:300], "agent": entry.get("agent"), "action": entry.get("action"),
           "args": entry.get("args"), "request": entry.get("request"), "fault_id": entry.get("fault_id"),
           "proposed_at": entry.get("created")}
    _decisions.appendleft(rec)
    try:
        with open(_decisions_path(), "a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
    except OSError:
        pass
    record_activity(f"approval-{decision}", entry.get("agent") or "operator",
                    f"{entry.get('action') or entry.get('request')}: {decision} by {by}"
                    + (f" ({declared})" if declared else "") + (f" — {reason[:120]}" if reason else ""),
                    {"fault_id": entry.get("fault_id"), "approval_id": entry.get("id")})
    return rec


def _expire_approvals() -> None:
    now = time.time()
    for e in [e for e in _approvals if e.get("expires_at", now + 1) <= now]:
        _approvals.remove(e)
        if e.get("hold_on_expiry"):              # an unanswered question leaves the portal and is not asked again
            _held[_akey(e)] = now + REJECT_HOLD_S   # at once (asked again later only if it still applies)
        _record_decision(e, "expired", "system", reason=f"not decided within {APPROVAL_TTL_S // 60} min")


def _add_approval(entry: dict) -> None:
    """Add a PROPOSED node-wide/risky action awaiting a human — but only ONCE. The heal loop can
    re-propose the SAME action across steps/cycles; the operator must see (and approve) it a single
    time, not a stack of identical cards. If it's already pending, refresh it (still wanted = still valid).
    A proposal the operator REJECTED is held back for REJECT_HOLD_S."""
    import uuid as _uuid
    now = entry.get("ts", time.time())
    if _held.get(_akey(entry), 0) > now:
        return
    for e in _approvals:
        if _akey(e) == _akey(entry):
            if e.get("no_refresh"):              # a question expires on time even while it still applies
                e["detail"] = entry.get("detail", e.get("detail"))
            else:
                e["ts"], e["expires_at"] = now, now + APPROVAL_TTL_S
            return
    entry.update(id=_uuid.uuid4().hex[:10], created=now, expires_at=now + APPROVAL_TTL_S)
    _approvals.appendleft(entry)


EXECUTOR = os.getenv("INFRA_AGENT_NAME", "infra-agent")


def _provision_questions(facts: list[dict]) -> None:
    """A SIM the operator never provisioned tried to register: not a fault — a question in the portal (provision
    it? yes / no) that the executor carries out on yes (the SIM's K and OPc come with the answer: they are on the
    SIM vendor's card data, never guessed). Unanswered, it leaves the portal after APPROVAL_TTL_S."""
    for f in facts:
        pr = f.get("provision_request")
        if isinstance(pr, dict) and pr.get("action"):
            _subscriber_question(f, pr)
            continue
        if not isinstance(pr, dict) or not re.fullmatch(r"\d{5,15}", str(pr.get("imsi") or "")):
            continue
        imsi = str(pr["imsi"])
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(pr.get("last_at") or time.time())))
        _add_approval({"ts": time.time(), "agent": EXECUTOR, "kind": "provision", "action": "provision-subscriber",
                       "args": {"imsi": imsi}, "fault_id": f.get("id"), "request": f"provision SIM imsi-{imsi}",
                       "detail": f"A SIM that is not provisioned (IMSI {imsi}) tried to register, last at {when}. "
                                 f"Provision it? You need its K and OPc from the SIM card data.",
                       "reason": "unknown SIM — not a network fault", "no_refresh": True, "hold_on_expiry": True,
                       "needs": ["key", "opc"]})


def _subscriber_question(f: dict, pr: dict) -> None:
    """An agent's own change that needs a subscriber only the operator has (e.g. the DU agent adding a DU with a soft
    UE): a question carried out by THAT agent's action on yes, with the IMSI (suggested, editable) and its K / OPc."""
    agent, action = str(pr.get("agent") or ""), str(pr.get("action") or "")
    if agent not in _leaf() or not action:
        return
    args = {k: v for k, v in (pr.get("args") or {}).items() if k not in ("key", "opc", "k")}
    if re.fullmatch(r"\d{5,15}", str(pr.get("imsi") or "")):
        args["imsi"] = str(pr["imsi"])
    _add_approval({"ts": time.time(), "agent": agent, "kind": "provision", "action": action, "args": args,
                   "fault_id": f.get("id"), "request": str(pr.get("request") or f"{action} on {agent}")[:160],
                   "detail": str(pr.get("detail") or f.get("evidence") or "")[:600],
                   "reason": "operator request — needs a subscriber", "no_refresh": True, "hold_on_expiry": True,
                   "needs": [n for n in (pr.get("needs") or ["imsi", "key", "opc"]) if n in ("imsi", "key", "opc")],
                   "confirm": str(pr.get("confirm") or "")[:40]})


def _find_approval(approval_id: str) -> dict | None:
    return next((e for e in _approvals if e.get("id") == approval_id), None)


def _reject(body: dict, by: str) -> dict:
    _expire_approvals()
    e = _find_approval(str(body.get("approval_id") or ""))
    if e is None:
        return {"ok": False, "error": "no pending approval with that id (already decided or expired)"}
    _approvals.remove(e)
    _held[_akey(e)] = time.time() + REJECT_HOLD_S
    rec = _record_decision(e, "rejected", by, str(body.get("approver") or "")[:80], str(body.get("reason") or ""))
    return {"ok": True, "decision": rec, "held_for_s": REJECT_HOLD_S}


def _ran_layers_control(body: dict) -> tuple[int, dict]:
    """{op: kill, on: bool} | {op: autonomy, level: observe|recommend|act}: one setting for every RAN layers agent
    (ran_layers_agent/control.py). A kill declines the agents' waiting requests, as the layer agents' kill switch did."""
    from ran_layers_agent import control
    from TossiANAF_core import target
    op, by = body.get("op"), str(body.get("_by") or "operator")
    try:
        if op == "kill":
            st = control.write({"killed": bool(body.get("on"))}, by)
        elif op == "autonomy":
            st = control.write({"autonomy": str(body.get("level") or "")}, by)
        else:
            return 400, {"ok": False, "error": "op is kill or autonomy"}
    except ValueError as e:
        return 409, {"ok": False, "error": str(e)}
    except OSError as e:
        return 500, {"ok": False, "error": f"the setting could not be written: {e}"}
    declined = 0
    if op == "kill" and st["killed"]:
        _expire_approvals()
        for e in [e for e in _approvals if target.role_of(str(e.get("agent") or "")) == control.ROLE]:
            _approvals.remove(e)
            _record_decision(e, "rejected", by, reason="the RAN layers kill switch is on")
            declined += 1
    record_activity("ran-layers-control", by,
                    (f"kill switch {'on' if st['killed'] else 'released'}" if op == "kill" else f"autonomy {st['autonomy']}")
                    + f" (RAN layers agent, by {by})" + (f"; {declined} waiting requests declined" if declined else ""),
                    {"control": st})
    return 200, {"ok": True, "control": st, "declined": declined}


def _drop_approval(agent: str, request: str) -> None:
    """Remove the SPECIFIC pending approval the operator just actioned (matched by request text).
    Never clears others for the same agent — each node-wide action is approved individually."""
    if not request:
        return
    keep = [a for a in _approvals
            if not (a.get("agent") == agent
                    and (a.get("request") == request or request in (a.get("detail") or "")
                         or (a.get("request") or "") in request))]
    _approvals.clear()
    _approvals.extend(keep)


def _ran_bridge() -> dict:
    """Whether this master reaches the TOSSI RAN layer agents (master_agent/ran_layers): {} when it is not set up."""
    try:
        from master_agent import ran_layers
        return dict(ran_layers.STATUS) if ran_layers.STATUS.get("url") else {}
    except Exception:  # noqa: BLE001
        return {}


def shown_kpis() -> dict:
    """Every agent's latest snapshot but the ones the fleet does not run now (a stack no longer watched, a destroyed
    TossiCore's agents): those are not on the Agents page at all, never "not reporting"."""
    try:
        from master_agent import supervisor
        gone = supervisor.hidden()
    except Exception:  # noqa: BLE001 — no fleet: every agent is shown
        gone = set()
    return {k: v for k, v in _kpis.items() if k not in gone}


def record_kpis(agent: str, kpis, service_active) -> None:
    """Latest perceived KPI snapshot per agent (for the Observability views)."""
    _kpis[agent] = {
        "kpis": {n: {"value": k.value, "healthy": k.healthy, "detail": k.detail}
                 for n, k in (kpis or {}).items()},
        "service_active": service_active, "ts": time.time()}


def _handoffs_sorted() -> list[dict]:
    # only OPEN handoffs (auto-resolved ones drop off), most important first
    return sorted((h for h in _handoffs if not h.get("resolved")),
                  key=lambda h: (h["priority"], h["ts"]), reverse=True)


def _status() -> dict:
    _expire_approvals()
    return {"gnb": gnb_state.snapshot(),
            "handoffs": _handoffs_sorted(),
            "activity": list(_activity)[:60],
            "approvals": [{**e, "expires_in_s": max(0, int(e.get("expires_at", time.time()) - time.time()))}
                          for e in list(_approvals)[:20]],
            "approval_decisions": list(_decisions)[:20],
            "llm_budget": _llm_budget(),
            "repairs": _repairs(),
            "kpis": shown_kpis(),
            "ran_bridge": _ran_bridge(),
            "updated": time.time()}


_INTENT_RUNS: dict[str, dict] = {}      # execution id -> {intent, plan, psop_name, started, by, answer, status}
_INTENT_LOCK = threading.Lock()
_INTENT_KEEP = 50


def _orch(method: str, path: str, body: dict | None = None, timeout: int = 60) -> tuple[int, dict]:
    """One call to the Orchestration Center with the operator token (executing a plan makes agents act, so the
    Orchestration Center requires it). -> (HTTP status, JSON body)."""
    from TossiANAF_core import config
    hdr = {"Content-Type": "application/json"}
    if config.OPERATOR_TOKEN:
        hdr["Authorization"] = f"Bearer {config.OPERATOR_TOKEN}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(ORCH_URL + path, data, hdr, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:  # noqa: BLE001
            return e.code, {}


def _plan_of(psop: dict) -> list[dict]:
    """The plan as the operator reads it: one row per subtask, in order, with the step it belongs to."""
    return [{"step": st.get("name"), "index": i, "agent": t.get("agent", "?"),
             "skill": t.get("skill") or t.get("skill_id") or "?", "description": t.get("description", "")}
            for st in psop.get("steps") or [] for i, t in enumerate(st.get("subtasks") or [])]


def _create_intent(body: dict) -> dict:
    """An operator intent — ANY question or change. It is first READ against the live network (understand.py): the
    owning agents' facts, a checked restatement, nothing invented. A question then runs at once; a change waits for
    the operator to confirm the reading (body {reading_id, answers}) and only then is planned — from the confirmed
    restatement, never from the raw sentence. Follow a reading at GET /api/v1/agents/intent-reading/<id> and a run at
    GET /api/v1/agents/intent/<execution_id>. TOSSIANAF_INTENT_UNDERSTAND=off restores the direct path."""
    from master_agent import understand
    who = body.get("_by") or "operator"
    if body.get("reading_id"):
        rid = str(body["reading_id"])
        if body.get("cancel"):
            return {"ok": understand.cancel(rid), "reading_id": rid, "status": "cancelled"}
        rec, why = understand.confirm(rid, body.get("answers") or {}, who)
        if rec is None:
            return {"ok": False, "error": why, "reading_id": rid}
        record_activity("intent-confirmed", who, f"{rid}: {rec['reading'].get('reading', '')[:160]}")
        return _after_confirm(rec, who)
    intent = (body.get("intent") or body.get("user_intent") or "").strip()
    if not intent:
        return {"ok": False, "error": "empty intent"}
    record_activity("intent-created", who, f"intent: {intent}")
    ctx = {**(body.get("context") or {}), "operator": who}
    if not understand.ENABLED:
        return _orchestrate(intent, who, ctx, name=body.get("name"))
    return understand.start(intent, who, ctx, on_ready=lambda rec, text: _orchestrate(
        text, who, {**ctx, "operator_words": intent}, reading=rec))


def _after_confirm(rec: dict, who: str) -> dict:
    """A confirmed reading: a CHANGE is planned by an executor's Change Engine (typed, validated, staged, rolled back
    on harm; it appears on the Changes tab); when no executor holds the targets' configuration — or for a question —
    the Orchestration Center plans it from the confirmed restatement."""
    from master_agent import understand
    rid = rec["id"]
    ctx = {**(rec.get("context") or {}), "operator_words": rec["intent"]}
    understand.mark(rid, status="planning", phase="reading your answers" if rec.get("answers") else "planning")

    def _go():
        nonlocal rec
        if rec.get("answers"):                    # read again WITH the answers (and the files they point to)
            try:
                if understand.after_answers(rid, who) == "confirm":
                    return                        # a new, exact question for the operator
            except Exception as e:  # noqa: BLE001
                understand.mark(rid, status="failed", error=f"could not read it with your answers: {e}")
                return
            rec = understand.get(rid)
            # never "ready" while it is still being worked on (live 2026-10-18: the portal took "ready" as done,
            # stopped following it, and the intent vanished from the panel while it was still being planned)
            understand.mark(rid, status="planning", phase="planning")
        text = understand.restate(rec, rec.get("answers"))
        if (rec.get("reading") or {}).get("kind") != "change":
            understand.mark(rid, phase="handing it to the Orchestration Center")
            understand.finish(rid, _orchestrate(text, who, ctx, reading=rec))
            return
        name, note = understand.cited_profile(rec, who)       # the one file the confirmed reading took its values from
        if name:
            rec = {**rec, "answers": {**(rec.get("answers") or {}), "_profile": f"profile:{name}"}}
            understand.mark(rid, notes=list(rec.get("notes") or []) + [note])
        out = _plan_on_executor(rec, text, who)
        if out and out.get("handled"):
            understand.finish_planned(rid, out)
            record_activity("change-planned", who, f"{rid} -> {out.get('plan_id')} on {out.get('executor')}: "
                                                   f"{str(out.get('answer') or '')[:160]}")
            _run_confirmed(rid, out, who)
            return
        if out is None:                   # no answer is not "cannot": a change is never handed on for that
            understand.mark(rid, status="failed", error="the executor did not answer the plan request (nothing was "
                                                        "changed); send the intent again")
            return
        why = out.get("why") or "the executor could not plan it"
        presets = [str(c.get("to")) for c in (rec.get("reading") or {}).get("changes") or []
                   if "preset:" in str(c.get("to") or "")]
        if presets:
            # a preset lives ONLY in a Change Engine adapter: never handed on for a model to improvise (live
            # 2026-10-21: "switch cpu-governor:ocudu-du to preset ofh-liteon" went to the Orchestration Center and an
            # 'Execute' step started looking for ways to change a CPU governor)
            understand.mark(rid, status="failed", error=f"not planned: {why}. {', '.join(presets)} is applied only by "
                            "the Change Engine to the object that holds it — nothing was changed; name the object "
                            "(e.g. the DU) and send it again")
            return
        understand.mark(rid, note=f"not planned by the Change Engine ({why}): the Orchestration Center plans it",
                        phase="handing it to the Orchestration Center")
        understand.finish(rid, _orchestrate(text, who, ctx, reading=rec))
    threading.Thread(target=_go, name=f"plan-{rid}", daemon=True).start()
    return {"ok": True, "status": "planning", "reading_id": rid}   # a question is run, a change planned, from there


RUN_WAIT_S = int(os.getenv("TOSSIANAF_INTENT_RUN_WAIT_S", "900"))
_PHASE = {"received": "starting", "leased": "starting", "applying": "applying the change",
          "verifying": "checking it took effect", "committed": "done", "rolling-back": "putting it back",
          "rolled-back": "put back: it did not work", "refused": "refused", "failed": "failed", "cancelled": "cancelled",
          "paused": "paused", "awaiting-approval": "waiting for approval", "clarifying": "a question first"}


def _run_confirmed(rid: str, out: dict, who: str) -> None:
    """The operator's confirmation of the reading IS the approval (operator 2026-10-28: "i gave intent means i want it,
    so one time is more than enough"): the plan's restart question is answered with that yes, the plan runs at once,
    and the intent follows it to the end. Only a real choice left in the plan stops here — shown on the intent."""
    from master_agent import change_records, understand
    from TossiANAF_core import config as _cfg
    pid = str(out.get("plan_id") or "")
    if not pid:
        return
    rec = {}
    for _ in range(10):                          # the executor's plan record reaches the master on its own: a moment
        rec = change_records.get(pid) or {}
        if rec:
            break
        time.sleep(0.5)
    if not rec:                                  # not here: it stays planned — approved on the Changes tab as before
        return
    with _cfg.approval(_cfg.OPERATOR_TOKEN):     # the operator's confirmation, carried to the executor
        qs = [q for q in (rec.get("plan") or {}).get("questions") or out.get("questions") or [] if isinstance(q, dict)]
        if any(q.get("id") == "accept-disruption" for q in qs):
            understand.mark(rid, status="applying", phase="accepting the restart you confirmed")
            res = change_records.act(pid, "answer", {"_by": who, "answers": {"accept-disruption": "accept"}})
            pid = str(res.get("plan_id") or pid)
            rec = change_records.get(pid) or {}
            qs = [q for q in (rec.get("plan") or {}).get("questions") or [] if isinstance(q, dict)]
        left = [q for q in qs if q.get("id") != "accept-disruption"]
        if left:
            understand.mark(rid, status="planned", plan_id=pid, phase="a choice is left",
                            plan_answer="A choice is left before it runs: " + "; ".join(
                                str(q.get("text") or q.get("id"))[:200] for q in left))
            return
        fp = (rec.get("plan") or {}).get("fingerprint") or out.get("fingerprint") or ""
        understand.mark(rid, status="applying", plan_id=pid, phase="starting")
        res = change_records.act(pid, "approve", {"_by": who, "fingerprint": fp})
    if not res.get("ok"):
        understand.mark(rid, status="failed", phase="not started", error=str(res.get("error") or "the executor refused")[:300])
        return
    record_activity("change-approved", who, f"{rid} -> {pid}: approved by confirming the intent")
    end, last = time.time() + RUN_WAIT_S, ""
    while time.time() < end:
        t = (change_records.get(pid) or {}).get("txn") or {}
        st = str(t.get("state") or "")
        if st and st != last:
            last = st
            understand.mark(rid, phase=_PHASE.get(st, st), txn_id=t.get("id"), change_state=st,
                            change_detail=str(t.get("detail") or t.get("message") or t.get("error") or "")[:400])
        if st in ("committed",):
            understand.mark(rid, status="done", phase="done — it took effect and was checked")
            return
        if st in ("rolled-back", "refused", "failed", "cancelled"):
            understand.mark(rid, status="failed", phase=_PHASE.get(st, st),
                            error=str(t.get("detail") or t.get("error") or t.get("message") or st)[:400])
            return
        time.sleep(3)
    understand.mark(rid, phase=f"still {_PHASE.get(last, last) or 'running'} after {RUN_WAIT_S // 60} min")


def _plan_on_executor(rec: dict, text: str, who: str) -> dict | None:
    from master_agent import profiles, understand
    from TossiANAF_core import psop_driver
    params = {"intent": text, "reading": {**(rec.get("reading") or {}), "intent": rec["intent"]},
              "answers": rec.get("answers") or {}, "by": who, "negotiate": False,
              "profiles": [p for p in (profiles.get(x["name"]) for x in profiles.listing()) if p]}
    last = None
    # the executor on the server of the agents whose objects the change touches is asked first (§16)
    objs = understand.objects_of(understand._facts_by_agent(time.time()))
    about = [a for c in (rec.get("reading") or {}).get("changes") or [] for a in objs.get(str(c.get("target")), ())]
    for exe in understand.executors(about):
        out = None
        for _ in range(2):                                 # once more when the executor did not answer at all
            out = psop_driver.call(exe, "plan-change", params, timeout_s=600)
            if out is not None:
                break
        if out and out.get("handled"):
            return {**out, "executor": exe}
        last = out or last
    return last


def _orchestrate(intent: str, who: str, context: dict, name: str | None = None, reading: dict | None = None) -> dict:
    """Plan and run on the Orchestration Center: it plans from the agents' registry cards, validates the plan (every
    step names a registered agent + skill) and RUNS it on the workflow engine — each step over A2A-T (Task-T) to the
    agent the plan chose, with the step's instruction, the intent and what the earlier steps found; every change is
    made by the executor. Returns the plan and the execution id at once."""
    payload = {"intent": intent, "wait": False, "context": {**context, "operator": who}}
    if name:
        payload["name"] = name
    try:
        code, data = _orch("POST", "/api/v1/orchestrate/execute", payload, timeout=180)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"Orchestration Center unreachable: {e}"}
    detail = data.get("detail")
    if code == 422 and not isinstance(detail, dict) and isinstance(data.get("message"), dict):
        detail = data["message"]               # the Orchestration Center's refusal body: {"message": {errors, psop}}
    if code == 422 and isinstance(detail, dict):
        errs = [str(x) for x in detail.get("errors") or []]
        record_activity("intent-rejected", "orchestration", f"plan rejected, nothing run: {'; '.join(errs)[:200]}")
        return {"ok": False, "error": "the plan failed validation — nothing was executed", "errors": errs,
                "plan": _plan_of(detail.get("psop") or {})}
    if code not in (200, 202):
        msg = detail if isinstance(detail, str) else data.get("message") or json.dumps(detail or data)[:300]
        return {"ok": False, "error": f"Orchestration Center {code}: {msg}"}
    d = data.get("data") or {}
    psop, eid = d.get("psop") or {}, str(d.get("execution_id") or "")
    plan = _plan_of(psop)
    with _INTENT_LOCK:
        _INTENT_RUNS[eid] = {"intent": (reading or {}).get("intent") or intent, "plan": plan,
                             "psop_name": psop.get("name") or "plan", "started": time.time(), "by": who,
                             "answer": None, "status": "running", "purpose": (d.get("validation") or {}).get("purpose"),
                             "understood": ((reading or {}).get("reading") or {}).get("reading"),
                             "reading_id": (reading or {}).get("id")}
    # an intent about RAN layer tuning goes to the RAN team's supervisor too (master_agent/ran_handoff): its reply is
    # one more step of the answer, so the operator gets one answer from both teams of agents
    try:
        from master_agent import ran_handoff
        qid = ran_handoff.ask_intent(_INTENT_RUNS[eid]["understood"] or _INTENT_RUNS[eid]["intent"])
        if qid:
            _INTENT_RUNS[eid]["ran_ask"] = qid
    except Exception:  # noqa: BLE001
        pass
        for old in sorted(_INTENT_RUNS, key=lambda k: _INTENT_RUNS[k]["started"])[:-_INTENT_KEEP]:
            _INTENT_RUNS.pop(old, None)
    record_activity("intent-planned", who, f"'{psop.get('name')}' — {len(plan)} steps: "
                                           f"{', '.join(p['agent'] + '/' + p['skill'] for p in plan[:6])} — running")
    val = d.get("validation") or {}
    return {"ok": True, "execution_id": eid, "psop_name": psop.get("name"), "steps": len(plan), "plan": plan,
            "purpose": val.get("purpose"),
            "validation": {"verdict": val.get("final_verdict"), "warnings": val.get("warnings") or [],
                           "repairs": val.get("repairs") or []},
            "status": "running"}


def _step_outcome(h: dict) -> str:
    """'done' / 'not done' for a step that was asked to change something (its result says resolved or not); ''
    for a step that only looked. A task can SUCCEED (it ran) while the change it was for did not happen."""
    outs = h.get("outputs")
    for it in reversed(outs if isinstance(outs, list) else [outs]):
        if isinstance(it, str):
            try:
                it = json.loads(it)
            except Exception:  # noqa: BLE001
                continue
        if isinstance(it, dict) and "resolved" in it and ("message" in it or "results" in it or "planned" in it):
            return "done" if it["resolved"] else "not done"
    return ""


def _plain(text: str) -> str:
    """An LLM answer as plain words: a JSON wrapper ({"message": ...}) is unwrapped."""
    t = (text or "").strip()
    if t.startswith("{"):
        try:
            obj = json.loads(t)
            if isinstance(obj, dict):
                return str(next((obj[k] for k in ("answer", "message", "summary", "text") if obj.get(k)), t))
        except ValueError:
            pass
    return t


def _step_answer(h: dict) -> str:
    """The result of one step in words: the agent's answer, else its message (with whether a change was done)."""
    outs = h.get("outputs")
    dicts = []
    for it in outs if isinstance(outs, list) else [outs]:
        if isinstance(it, str):
            try:
                it = json.loads(it)
            except Exception:  # noqa: BLE001
                if it.strip():
                    dicts.append({"answer": it.strip()})
                continue
        if isinstance(it, dict):
            dicts.append(it)
    for d in reversed(dicts):                        # the final result artifact comes last
        if d.get("answer"):
            return str(d["answer"])[:4000]            # a planned change's whole procedure (plan-change) fits
    for d in reversed(dicts):
        msg = d.get("message") or d.get("reason") or d.get("detail")
        if msg:
            if "resolved" in d:
                return f"{'done' if d['resolved'] else 'NOT done'}: {msg}"[:1500]
            return str(msg)[:1500]
    return str(h.get("error") or "")[:600]


def _intent_answer(run: dict, steps: list[dict], status: str, error) -> str | None:
    """The answer to the operator once the run has ended: the step results summarised by the LLM, made once
    (grounded only in the results; a plain listing when the LLM is unreachable). None while another request is
    writing it."""
    lk = run.setdefault("lock", threading.Lock())
    if not lk.acquire(blocking=False):
        return None
    try:
        if run.get("answer") is not None:
            return run["answer"]
        if run.get("ran_ask"):                       # the RAN team's supervisor, given the intent too
            from master_agent import ran_handoff
            reply = ran_handoff.supervisor_reply(run["ran_ask"])
            steps = [*steps, {"agent": "ran-supervisor", "skill": "ask", "status": "answered" if reply else "working",
                              "description": "the RAN team's supervisor, given the intent by the master",
                              "answer": reply or "still working on it: its answer shows on Agents > RAN agents"}]
        rows = "\n".join(f"{i + 1}. {s['agent']}/{s['skill']} [{s['status']}"
                          f"{', change ' + s['outcome'] if s.get('outcome') else ''}] — step: {s['description']}\n"
                          f"   result: {s.get('answer') or s.get('error') or '(none)'}" for i, s in enumerate(steps))
        prompt = ("You report the outcome of an operator's intent on a live 5G core. Use ONLY the step results "
                  "below; never add facts.\n"
                  f"INTENT: {run.get('intent')}\nRUN: {status}{' — ' + str(error) if error else ''}\nSTEPS:\n{rows}\n\n"
                  + ("The operator ASKED A QUESTION (nothing was meant to change). Answer it directly and "
                     "completely: first whether it can be done (yes / yes once X is in place / not yet, and why, with "
                     "the numbers the steps found); if a step planned the change (a dry run), give its COMPLETE "
                     "process as numbered steps with the concrete values, then what is already in place, what is "
                     "missing or must be done first, how it would be verified and the impact on the running service; "
                     "then anything the steps could not establish. Never call a question 'not achieved'. You may use "
                     "several short paragraphs and a numbered list here.\n"
                     if run.get("purpose") == "answer" else "")
                  + ("Plain text to the operator (no JSON, no markdown headers)." if run.get("purpose") == "answer" else
                     "Write 2-5 plain sentences to the operator (plain text, no JSON, no markdown): first whether the "
                     "intent was achieved (or the direct answer to their question), then what was done or found, then "
                     "anything that failed or still needs them. A step marked 'change NOT done' means the change did "
                     "not happen. NEW failures a step reports after a change are NOT yours to dismiss: say they began "
                     "after the change and may be caused by it."))
        from TossiANAF_core import config
        answer = ""
        try:
            with config.operator_lane():
                answer = _plain(config.chat(config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY, prompt, timeout=90,
                                            purpose="intent-answer"))
        except Exception:  # noqa: BLE001
            pass
        if not answer:
            last = next((s for s in reversed(steps) if s.get("answer")), None)
            answer = f"Run {status}." + (f" Last result ({last['agent']}/{last['skill']}): {last['answer']}" if last else "")
        side = [s["answer"].split("NEW failures since the change", 1)[1] for s in steps
                if "NEW failures since the change" in str(s.get("answer") or "")]
        if side:                                    # the evidence, as the executor reported it — never rewritten
            answer += "\n\nNew failures that began after the change (check whether it caused them)" + side[0][:600]
        run["answer"] = answer
        record_activity("intent-done", run.get("by") or "operator", f"{status}: {answer[:160]}")
        return answer
    finally:
        lk.release()


def _intent_run(eid: str) -> dict:
    """Where an intent's run stands: every plan step with its agent, status and result; when the run has ended,
    the answer to the operator."""
    if not re.fullmatch(r"[0-9A-Za-z-]{8,64}", eid or ""):
        return {"ok": False, "error": "bad execution id"}
    if eid.startswith("local-"):                        # a question the master answered itself (understand.py)
        from master_agent import understand
        return understand.local_run(eid) or {"ok": False, "error": "no such execution"}
    try:
        code, data = _orch("GET", f"/api/v1/executions/{eid}", timeout=20)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"Orchestration Center unreachable: {e}"}
    run = _INTENT_RUNS.get(eid) or {}
    if code == 404:
        return ({"ok": True, "execution_id": eid, "status": "starting", "steps": run.get("plan") or []} if run
                else {"ok": False, "error": "no such execution"})
    if code != 200:
        return {"ok": False, "error": f"Orchestration Center {code}"}
    rec = data.get("data") or {}
    status = str(rec.get("status") or "running")
    plan = run.get("plan") or _plan_of(rec.get("final_psop") or {})
    done = {(h.get("step"), h.get("subtask_index") or 0): h for h in rec.get("execution_history") or []}
    running = status == "running"
    # the step running now: the first one without a result (its parallel subtasks run together)
    now_step = next((p["step"] for p in plan if (p["step"], p["index"]) not in done), None) if running else None
    steps = []
    for p in plan:
        h = done.get((p["step"], p["index"]))
        st = (str(h.get("status") or "done") if h else "running" if p["step"] == now_step
              else "pending" if running else "not run")
        steps.append({**p, "status": st, "outcome": _step_outcome(h) if h else "",
                      "answer": _step_answer(h) if h else "", "error": (h or {}).get("error")})
    outcomes = [x["outcome"] for x in steps if x.get("outcome")]
    out = {"ok": True, "execution_id": eid, "intent": run.get("intent"), "psop_name": run.get("psop_name")
           or rec.get("psop_name"), "status": status, "steps": steps, "error": rec.get("error"),
           "started_at": rec.get("started_at"), "completed_at": rec.get("completed_at"),
           "understood": run.get("understood"), "reading_id": run.get("reading_id"),
           # a run can SUCCEED (every step ran) while the change it was for did not happen
           "outcome": "" if running else "failed" if status not in ("success", "completed") else
                      "change not done" if "not done" in outcomes else "change done" if outcomes else "answered"}
    if run:
        run["status"] = status
    if not running:
        out["answer"] = _intent_answer(run if run else {"intent": ""}, steps, status, rec.get("error"))
    return out


def _intent_list() -> list[dict]:
    """Every recent intent, newest first: the runs the Orchestration Center planned AND the questions the master
    answered itself (live 2026-11-03: a question answered from the live facts never showed in the list, so the Intent
    page counted 0 intents right after one was answered)."""
    from master_agent import understand
    rows = [{"execution_id": k, "intent": v["intent"], "psop_name": v["psop_name"], "started": v["started"],
             "status": v.get("status"), "answer": v.get("answer")} for k, v in _INTENT_RUNS.items()]
    rows += [{"execution_id": k, "intent": v.get("intent") or "", "psop_name": "", "started": float(v.get("started_at") or 0),
              "status": v.get("status"), "answer": v.get("answer")} for k, v in list(understand._LOCAL_RUNS.items())]
    return sorted(rows, key=lambda r: -float(r["started"] or 0))


# agents that serve skills over A2A-T (operator-approved execute / heal) — this site's leaf agents
_LEAF = {a.strip() for a in os.getenv(
    "TOSSIANAF_LEAF_AGENTS", f"{CP_AGENT},{UPF_AGENT},ran-layers-agent").split(",") if a.strip()}


def _leaf() -> set[str]:
    """The leaf agents plus every instance the fleet supervisor runs: each server's infra agent and each watched stack's
    agents (ran-layers-agent-<server> ...): an approval of any of them can be carried out."""
    from master_agent import supervisor
    return _LEAF | supervisor.executors() | set(supervisor.instances())


def _execute_change(body: dict) -> dict:
    """Operator-APPROVED actuation: run the 'execute' skill on the target agent over A2A-T — the
    reasoning LLM plans the change from the vetted primitives and runs it (guarded, verified)."""
    import asyncio
    from TossiANAF_core import psop_driver

    agent = body.get("agent")
    action = body.get("action")                      # EXACT approved action (portal Approve button)
    args = body.get("args") or {}
    request = (body.get("request") or body.get("intent") or "").strip()
    if agent not in (_leaf() | {os.getenv("INFRA_AGENT_NAME", "infra-agent")}) or not (request or action):
        return {"ok": False, "error": "executable agent + request/action required"}
    if body.get("approval_id"):                      # approving a PROPOSAL: it must still be pending and fresh
        _expire_approvals()
        e = _find_approval(str(body["approval_id"]))
        if e is None:
            return {"ok": False, "error": "approval expired or already decided — if the action is still needed "
                                          "the agent proposes it again"}
        _approvals.remove(e)
        if e.get("kind") == "provision":          # answered: the asking agent's next facts must not raise it again
            _held[_akey(e)] = time.time() + 300
        _record_decision(e, "approved", body.get("_by") or "operator", str(body.get("approver") or "")[:80])
    _drop_approval(agent, request or action)         # this approval is being actioned -> clear it
    label = action or request[:70]
    record_activity("execute", agent, f"operator-approved: {label}", {"agent": agent})
    try:
        def _on_event(et, data):
            if et == "task_response":
                record_activity("exec-step", agent, f"{agent}: {data.get('skill', 'skill')} responded", {"agent": agent})
        if action:                                    # run the EXACT action, no LLM re-planning
            outcome = asyncio.run(psop_driver.execute_action_via_a2at(agent, action, args, request, _on_event))
        else:
            outcome = asyncio.run(psop_driver.execute_via_a2at(agent, request, _on_event))
        if outcome.get("error"):
            return {"ok": False, "error": outcome["error"]}
        res = _find_exec(outcome)
        record_activity("execute", agent, f"{agent}: {request[:50]} -> resolved={res.get('resolved')}",
                        {"agent": agent, "resolved": res.get("resolved")})
        return {"ok": True, **res}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}


def _find_exec(outcome: dict) -> dict:
    """Pull the execute skill's result dict (has 'planned'/'results'/'resolved') from the outputs."""
    for s in outcome.get("steps", []):
        out = s.get("outputs")
        stack = list(out) if isinstance(out, (list, tuple)) else [out]
        while stack:
            it = stack.pop(0)
            if isinstance(it, str):
                try:
                    it = json.loads(it)
                except Exception:  # noqa: BLE001
                    continue
            if isinstance(it, dict):
                if "results" in it and "planned" in it:
                    return it
                stack.extend(it.values())
            elif isinstance(it, (list, tuple)):
                stack.extend(it)
    return {"planned": [], "results": [], "resolved": False, "message": "no execute result returned"}


def _remediate(body: dict) -> dict:
    """Operator-APPROVED remediation: run the guarded heal PSOP (diagnose->remediate->verify) over
    A2A-T. This is the UI 'approve & execute' path for a network-changing action."""
    import asyncio
    from TossiANAF_core import psop_driver

    agent = body.get("agent")
    fault_id = body.get("fault_id")
    if agent not in _leaf() or not fault_id:
        return {"ok": False, "error": "agent (leaf) and fault_id required"}
    record_activity("remediate", agent, f"operator-approved heal: {fault_id} on {agent}",
                    {"agent": agent, "fault_id": fault_id})
    try:
        def _on_event(et, data):
            if et == "task_response":
                record_activity("exec-step", agent, f"{agent}: {data.get('skill', 'skill')} done", {"agent": agent})
        outcome = asyncio.run(psop_driver.heal_via_a2at(fault_id, agent, _on_event))
        resolved, text = psop_driver.summarize(outcome)
        record_activity("auto-heal" if resolved else "escalate", agent, f"{fault_id}: {text}",
                        {"agent": agent, "fault_id": fault_id, "resolved": resolved})
        return {"ok": True, "resolved": resolved, "message": text, "steps": outcome.get("steps", [])}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}


class _Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, obj) -> None:
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802 — CORS preflight
        self._send(204, {})

    def do_GET(self):  # noqa: N802
        p = self.path.split("?")[0].rstrip("/")
        if p in ("/healthz", "/api/v1/health"):
            return self._send(200, {"ok": True})
        if p == "/api/v1/agents/status":
            return self._send(200, _status())
        if p.startswith(_COPILOT + "/turn/"):              # the NMS copilot: one turn so far (operator token)
            from TossiANAF_core import config as _cfg
            if _cfg.operator_identity(self.headers.get("Authorization", "")) is None:
                return self._send(401, {"ok": False, "error": "operator token required (open the portal)"})
            from master_agent import copilot
            v = copilot.view(p[len(_COPILOT + "/turn/"):])
            return self._send(200 if v else 404, v or {"ok": False, "error": "no such turn (it ended long ago)"})
        if p == "/api/v1/agents/domain-agents":          # the agents on servers that introduced themselves, live or not
            from master_agent import domain_agents
            return self._send(200, {"agents": domain_agents.listing()})
        if p == "/api/v1/agents/learned":              # the fixes the agents learned and verified (the NMS Learned fixes page)
            from TossiANAF_core import memory
            return self._send(200, {"ok": True, "learned": memory.list_learned()})
        if p == "/api/v1/agents/kb":                   # TossiKB: where it runs, its address, how calls went (never the key)
            from master_agent import kb_api
            return self._send(200, {"ok": True, **kb_api.current()})
        if p == "/api/v1/agents/gnb":
            return self._send(200, gnb_state.snapshot())
        if p == "/api/v1/agents/datapath":
            return self._send(200, _datapath or {})
        if p == "/api/v1/agents/facts":
            return self._send(200, {"facts": _facts})
        if p == "/api/v1/agents/ran-layers":           # the RAN layers agent: layers, advice, change log, demotions
            from master_agent import ran_layers_view
            return self._send(200, ran_layers_view.view(_facts))
        if p == "/api/v1/agents/servers/targets":        # where the deploy agent may deploy (agent or operator token)
            from TossiANAF_core import config as _cfg
            from master_agent import servers_api
            hdr = self.headers.get("Authorization", "")
            if not _cfg.token_ok(hdr, _cfg.AGENT_TOKEN) and _cfg.operator_identity(hdr) in (None, "dev"):
                return self._send(401, {"ok": False, "error": "agent or operator token required"})
            return self._send(200, servers_api.targets())
        if p in ("/api/v1/agents/servers", "/api/v1/agents/servers/registry"):
            # the inventory of the operator's network (hosts, addresses, SSH users) is not an open read: the portal reaches
            # it through its proxy, which adds the operator token server-side; the infra agent presents its agent token
            from TossiANAF_core import config as _cfg
            from master_agent import servers_api
            hdr = self.headers.get("Authorization", "")
            if p.endswith("/servers") and _cfg.operator_identity(hdr) is None:
                return self._send(401, {"ok": False, "error": "operator token required (open the portal)"})
            # the registry can carry a one-time password: the infra agent's token only, never the portal's operator one
            if p.endswith("/registry") and (not _cfg.token_ok(hdr, _cfg.AGENT_TOKEN)
                                            or _cfg.operator_identity(hdr) not in (None, "dev")):
                return self._send(401, {"ok": False, "error": "agent token required"})
            return self._send(200, servers_api.listing() if p.endswith("/servers") else servers_api.registry())
        if p == "/api/v1/agents/fleet":                 # which agent watches which server (operator token, like /servers)
            from master_agent import supervisor
            from TossiANAF_core import config as _cfg
            if _cfg.operator_identity(self.headers.get("Authorization", "")) is None:
                return self._send(401, {"ok": False, "error": "operator token required (open the portal)"})
            return self._send(200, supervisor.snapshot())
        if p == "/api/v1/agents/diagnosis":
            return self._send(200, {"diagnoses": _diagnoses})
        if p == "/api/v1/agents/incidents":
            from master_agent import incidents
            return self._send(200, incidents.snapshot())
        if p == "/api/v1/agents/cases":                     # #5: every closed incident kept as a replayable case
            from master_agent import cases
            return self._send(200, {"cases": cases.listing()})
        if p.startswith("/api/v1/agents/cases/"):
            from master_agent import cases
            c = cases.get(p.rsplit("/", 1)[1])
            return self._send(200, c) if c else self._send(404, {"ok": False, "error": "no such case"})
        if p == "/api/v1/agents/problems":                  # one clean record per problem: what, status, steps, times
            from master_agent import incidents
            merged = {f["id"]: f for rec in _facts.values() for f in (rec.get("facts") or []) if isinstance(f, dict)}
            mine = {(a, f["id"]): f for a, rec in _facts.items() for f in (rec.get("facts") or []) if isinstance(f, dict)}
            return self._send(200, {"problems": incidents.problems(merged, by_agent=mine), "now": time.time()})
        if p == "/metrics":                                # Prometheus (text exposition format)
            from TossiANAF_core import metrics
            body = metrics.render().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return None
        if p.startswith("/api/v1/agents/runs/"):         # an incident repair's execution record (audit)
            from TossiANAF_core import psop_driver
            try:
                rec = psop_driver.load_run(p.rsplit("/", 1)[1])
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            return self._send(200 if rec else 404, {"records": [rec] if rec else []})
        if p == "/api/v1/agents/serving":               # service-level truth: a UE registered, in session, data both ways
            from master_agent import known_good
            return self._send(200, known_good.now_view())
        if p.startswith("/api/v1/agents/known-good/"):   # one server's newest known-good state (restore source)
            from master_agent import known_good
            st = known_good.server_state(p.rsplit("/", 1)[1])
            return self._send(200 if st else 404, {"state": st})
        if p == "/api/v1/agents/known-good":            # every stack combination that delivered service
            from master_agent import known_good
            return self._send(200, {"known_good": known_good.listing()})
        if p == "/api/v1/agents/judge":
            return self._send(200, _verdict or {"overall": {"health": "unknown"}, "services": {}})
        if p == "/api/v1/agents/handoffs":
            return self._send(200, {"handoffs": _handoffs_sorted()})
        if p == "/api/v1/agents/activity":
            return self._send(200, {"activity": list(_activity)[:60]})
        if p == "/api/v1/agents/findings" or p.startswith("/api/v1/agents/findings/"):
            from master_agent import incidents                   # what TossiANAF found about each root (stalled ones)
            fs = incidents.findings()
            if p.startswith("/api/v1/agents/findings/"):
                one = next((f for f in fs if f.get("root") == p.split("/api/v1/agents/findings/", 1)[1]), None)
                return self._send(200 if one else 404, one or {"error": "no finding for that root"})
            return self._send(200, {"findings": fs})
        if p == "/api/v1/agents/reports":                # what the operator reported to each agent, and its answer
            from master_agent import reports
            from urllib.parse import parse_qs, urlparse
            agent = (parse_qs(urlparse(self.path).query).get("agent") or [""])[0]
            return self._send(200, {"reports": reports.listing(agent)})
        if p == "/api/v1/agents/kpis":
            return self._send(200, {"kpis": shown_kpis()})
        if p == "/api/v1/agents/llm/v1/models":            # what the model proxy serves (its name only)
            from master_agent import llm_proxy
            return self._send(200, llm_proxy.models())
        if p == "/api/v1/agents/changes":                 # the change journal: every change any agent made
            from master_agent import journal
            return self._send(200, journal.snapshot())
        if p == "/api/v1/agents/change-records":          # Change Engine plans + transactions (design §11.5)
            from master_agent import change_records
            return self._send(200, change_records.snapshot())
        if p.startswith("/api/v1/agents/change-records/"):
            from master_agent import change_records
            rec = change_records.get(p.rsplit("/", 1)[1])
            return self._send(200 if rec else 404, rec or {"error": "not found"})
        if p == "/api/v1/agents/inventory":               # every NF instance and the agent that watches it
            from master_agent import inventory
            return self._send(200, inventory.snapshot())
        if p == "/api/v1/agents/intents":                 # the operator's recent intents and how they ended
            return self._send(200, {"intents": _intent_list()})
        if p == "/api/v1/agents/models":                  # the AI models the agents use (never a key)
            from master_agent import models_api
            return self._send(200, {"ok": True, **models_api.current(), "activity": models_api.activity()})
        if p == "/api/v1/agents/intent-readings":         # readings in progress or waiting for the operator
            from master_agent import understand
            return self._send(200, {"readings": understand.pending()})
        if p == "/api/v1/agents/profiles":                # the operator's named equipment profiles (summaries)
            from master_agent import profiles
            return self._send(200, {"profiles": profiles.listing()})
        if p.startswith("/api/v1/agents/profiles/"):
            from master_agent import profiles
            prof = profiles.get(p.rsplit("/", 1)[1])
            return self._send(200 if prof else 404, prof or {"error": "no such profile"})
        if p.startswith("/api/v1/agents/intent-reading/"):  # how TossiANAF read an intent, before anything is planned
            from master_agent import understand
            rec = understand.get(p.rsplit("/", 1)[1])
            return self._send(200 if rec else 404, rec or {"error": "no such reading"})
        if p.startswith("/api/v1/agents/intent/"):        # one intent's run: plan steps, status, results, answer
            r = _intent_run(p.rsplit("/", 1)[1])
            return self._send(200 if r.get("ok") else 404, r)
        if p in ("/api/v1/agents/mdo", "/api/v1/agents/shared", "/api/v1/agents/mao"):   # the MDO and the shared
            # services (/mao: their old name); operator token, like /fleet
            from master_agent import architecture_api
            from TossiANAF_core import config as _cfg
            if _cfg.operator_identity(self.headers.get("Authorization", "")) is None:
                return self._send(401, {"ok": False, "error": "operator token required (open the portal)"})
            return self._send(200, architecture_api.mdo_view() if p.endswith("/mdo") else architecture_api.shared_view())
        tmf = _tmf_path(p)
        if tmf is not None:                               # TMF921-style intents: the Intent Management Function
            from master_agent import architecture_api
            from TossiANAF_core import config as _cfg
            if _cfg.operator_identity(self.headers.get("Authorization", "")) is None:
                return self._send(401, {"code": "401", "reason": "operator token required"})
            if not tmf:
                return self._send(200, architecture_api.tmf_list())
            rec = architecture_api.tmf_get(tmf)
            return self._send(200, rec) if rec else self._send(404, {"code": "404", "reason": "no such intent"})
        return self._send(404, {"error": "not found", "path": p})

    def do_POST(self):  # noqa: N802
        p = self.path.split("?")[0].rstrip("/")
        length = int(self.headers.get("Content-Length", 0) or 0)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except Exception:  # noqa: BLE001
            body = {}
        # authentication (operator 2026-09-26): operator actions need the operator token (the portal proxy holds
        # it); what agents publish needs the agent token. Reads (GET) stay open for the portal.
        from TossiANAF_core import config as _cfg
        hdr = self.headers.get("Authorization", "")
        if p in _OPERATOR_ROUTES or p.startswith((_CHANGE_OPS, _PROFILE_OPS, _COPILOT)):
            who = _cfg.operator_identity(hdr)
            if who is None:
                return self._send(401, {"ok": False, "error": "operator token required"})
            body["_by"] = who                            # WHO decided: from the token, never from the body
            with _cfg.approval(_cfg.OPERATOR_TOKEN):      # this request IS the operator's approval
                return self._route_post(p, body)
        if not _cfg.token_ok(hdr, _cfg.AGENT_TOKEN, _cfg.OPERATOR_TOKEN):
            return self._send(401, {"ok": False, "error": "agent token required"})
        return self._route_post(p, body)

    def _route_post(self, p: str, body: dict):
        if p in _TMF_PATHS:                                  # TMF921-style intent -> the same flow as the Intent page
            from master_agent import architecture_api
            code, out = architecture_api.tmf_create(body)
            return self._send(code, out)
        if p == "/api/v1/agents/knowledge/search":          # what TossiANAF knows, for the RAN team's agents
            from master_agent import knowledge_api
            code, out = knowledge_api.search(body)
            return self._send(code, out)
        if p == "/api/v1/agents/llm/v1/chat/completions":   # the AI model page's model for the RAN team's agents
            from master_agent import llm_proxy
            code, out = llm_proxy.chat(body)
            return self._send(code, out)
        if p.startswith("/api/v1/agents/intent-reading/") and p.endswith("/step"):
            # the executor's investigation, one step at a time (agents; the portal shows it live)
            from master_agent import understand
            rid = p[len("/api/v1/agents/intent-reading/"):-len("/step")]
            return self._send(200, {"ok": understand.step(rid, body)})
        if p == "/api/v1/agents/model-slot":              # one model call's slot (agents; the agent token)
            from master_agent import llm_budget
            return self._send(200, llm_budget.slot(body))
        if p == _COPILOT:                                    # the NMS copilot: one operator message (a turn)
            from master_agent import copilot
            return self._send(200, copilot.start(body))
        if p == _COPILOT + "/apply":                         # one of its proposals, confirmed by an admin
            from master_agent import copilot
            res = copilot.apply(body)
            return self._send(200 if res.get("ok") else 409, res)
        if p.startswith(_COPILOT + "/turn/") and p.endswith("/stop"):
            from master_agent import copilot
            return self._send(200, copilot.stop(p[len(_COPILOT + "/turn/"):-len("/stop")]))
        if p == "/api/v1/agents/servers":
            from master_agent import servers_api
            return self._send(200, servers_api.operator(body))
        if p == "/api/v1/agents/domain-agents":          # an agent on a server introduces itself (into the registry via the MDO)
            from master_agent import domain_agents
            return self._send(200, domain_agents.announce(body))
        if p == "/api/v1/agents/servers/deployed":      # the deploy agent: a stack it deployed / removed on a server
            from master_agent import servers_api
            return self._send(200, servers_api.deployed(body))
        if p == "/api/v1/agents/servers/report":
            from master_agent import servers_api
            return self._send(200, servers_api.report(body))
        if p == "/api/v1/agents/fleet/access":
            # kubeconfigs for a watched server's cluster, from the infra agent: the agent token only (they carry tokens)
            from master_agent import supervisor
            from TossiANAF_core import config as _cfg
            hdr = self.headers.get("Authorization", "")
            if not _cfg.token_ok(hdr, _cfg.AGENT_TOKEN) or _cfg.operator_identity(hdr) not in (None, "dev"):
                return self._send(401, {"ok": False, "error": "agent token required"})
            return self._send(200, supervisor.store_access(body))
        if p == "/api/v1/agents/datapath":
            # latest hop-by-hop user-plane trace + host invariants, published by the infra-agent
            global _datapath
            _datapath = body
            return self._send(200, {"ok": True})
        if p == "/api/v1/agents/diagnosis":
            if body.get("agent"):
                _diagnoses[body["agent"]] = body
            return self._send(200, {"ok": True})
        if p == "/api/v1/agents/lease":
            # THE repair lease over REST (the agent token): for an agent service that does not speak A2A-T, such as
            # the TOSSI RAN layer agents' gateway, which takes it before every change. Same rules as A2A-T repair-lease.
            from master_agent import a2a_skills
            if body.get("op") not in ("acquire", "release") or not body.get("holder"):
                return self._send(400, {"ok": False, "error": "op (acquire | release) and holder are required"})
            return self._send(200, a2a_skills.repair_lease(body))
        if p == "/api/v1/agents/facts":
            # every agent's typed facts after each perceive — the judge's only input
            if body.get("agent"):
                _facts[body["agent"]] = body
                if body.get("kpis"):          # the agent's KPI snapshot rides with its facts -> Observability views
                    _kpis[body["agent"]] = {"kpis": body["kpis"], "service_active": body.get("service_active"),
                                            "ts": time.time()}
                _provision_questions(body.get("facts") or [])
            return self._send(200, {"ok": True})
        if p == "/api/v1/agents/gnb":
            # the AUTHORITATIVE gNB truth (AMF kernel N2 SCTP associations), published by whichever
            # agent may read it — so the portal and every agent share ONE gNB-connected answer. Only an agent that
            # watches a TossiCore core may: another server's AMF (another core there) is not TossiCore's gNB count.
            if not gnb_state.accept_truth(body):
                return self._send(200, {"ok": False, "why": "not read from a TossiCore core's AMF"})
            gnb_state.set_truth(body)
            return self._send(200, {"ok": True})
        if p == "/api/v1/agents/intent":
            return self._send(200, _create_intent(body))
        if p == "/api/v1/agents/models":                  # {op: test|save, main: {url, model, key}, rca: {...}}
            from master_agent import models_api
            op = body.get("op")
            if op == "test":
                return self._send(200, models_api.test(body))
            if op == "save":
                r = models_api.save(body, str(body.get("_by") or "operator"))
                if r.get("ok"):
                    record_activity("models", str(body.get("_by") or "operator"),
                                    "AI models set: " + ", ".join(f"{k} {v['model']} at {v['url']}" for k, v in
                                                                  r["test"].items() if isinstance(v, dict)))
                return self._send(200, r)
            return self._send(400, {"ok": False, "error": "op must be test or save"})
        if p == "/api/v1/agents/kb":                      # {op: test|save, mode: off|local|online, url, key}
            from master_agent import kb_api
            op = body.get("op")
            if op == "test":
                return self._send(200, kb_api.test(body))
            if op == "save":
                r = kb_api.save(body, str(body.get("_by") or "operator"))
                if r.get("ok") and not str(r.get("note", "")).startswith("nothing changed"):
                    record_activity("kb", str(body.get("_by") or "operator"),
                                    f"TossiKB set: {body.get('mode')}" + (f" at {r['test'].get('url')}"
                                                                         if (r.get("test") or {}).get("url") else ""))
                return self._send(200, r)
            return self._send(400, {"ok": False, "error": "op must be test or save"})
        if p == "/api/v1/agents/remediate":
            return self._send(200, _remediate(body))
        if p == "/api/v1/agents/report":                 # {agent, text}: the operator tells one agent a problem
            from master_agent import reports
            return self._send(200, reports.submit(body.get("agent"), body.get("text"), body.get("_by") or "operator"))
        if p == "/api/v1/agents/execute":
            if body.get("action") == "continue-research":       # 'investigate deeper': the root gets model time again
                from master_agent import incidents
                key = str((body.get("args") or {}).get("research_key") or "")
                if ":fact:" in key:
                    incidents.unpark(key.split(":fact:", 1)[1], str(body.get("_by") or "operator"))
            r = _execute_change(body)
            return self._send(409 if not r.get("ok") and "expired" in str(r.get("error", "")) else 200, r)
        if p == "/api/v1/agents/reject":
            return self._send(200, _reject(body, body.get("_by") or "operator"))
        if p == "/api/v1/agents/ran-layers":           # the operator's brakes on the RAN layers agent
            return self._send(*_ran_layers_control(body))
        if p == "/api/v1/agents/profiles":               # {name, content (a reference file or values), source, notes}
            from master_agent import profiles
            res = profiles.put(body.get("name"), str(body.get("content") or ""), body.get("_by") or "operator",
                               str(body.get("source") or "values"), str(body.get("notes") or ""))
            if res.get("ok"):
                record_activity("profile", body.get("_by") or "operator", f"profile {res['profile']['name']}: "
                                f"{res['profile']['summary'][:160]}")
            return self._send(200 if res.get("ok") else 400, res)
        if p.startswith("/api/v1/agents/profiles/") and p.endswith("/delete"):
            from master_agent import profiles
            return self._send(200, {"ok": profiles.delete(p.split("/")[-2])})
        if p.startswith(_CHANGE_OPS):                     # /change-records/<plan or txn id>/<approve|cancel|...>
            from master_agent import change_records
            parts = p[len(_CHANGE_OPS):].split("/")
            if len(parts) != 2 or not all(parts):
                return self._send(404, {"ok": False, "error": "use /change-records/<id>/<operation>"})
            res = change_records.act(parts[0], parts[1], body)
            record_activity("change", body.get("_by") or "operator", f"{parts[1]} {parts[0]}: "
                            f"{'ok' if res.get('ok') else res.get('error', '')[:120]}", {"change": parts[0]})
            return self._send(200 if res.get("ok") else 409, res)
        if p == "/api/v1/agents/activity":
            # out-of-band actors (e.g. the infrastructure agent) report executed actions here so the
            # portal always shows what ran, by whom.
            kind = body.get("kind", "execute")
            agent = body.get("agent", "agent")
            # a 'health' ping (active fault id, or null when healthy) auto-clears stale approvals +
            # handoffs for that agent — it is NOT recorded as activity (would spam the feed).
            if kind == "health":
                resolve_handoffs(agent, body.get("fault_id"))
                resolve_approvals(agent, body.get("fault_id"))
                return self._send(200, {"ok": True})
            record_activity(kind, agent, body.get("detail", ""),
                            {k: v for k, v in body.items() if k not in ("kind", "agent", "detail")})
            try:                                      # ... and onto the problem it is about (the portal's view)
                from master_agent import incidents
                incidents.attach({**body, "kind": kind, "agent": agent})
            except Exception:  # noqa: BLE001 — the feed must never fail on the attachment
                pass
            if kind == "approval-request":            # node-wide/risky action awaiting a human
                _add_approval({"ts": time.time(), "agent": agent,
                               "detail": body.get("detail", ""), "action": body.get("action"),
                               "args": body.get("args", {}), "reason": body.get("reason", ""),
                               "fault_id": body.get("fault_id"),
                               "request": body.get("request", body.get("detail", ""))})
            return self._send(200, {"ok": True})
        return self._send(404, {"error": "not found", "path": p})

    def log_message(self, *_):  # silence default access logging (keeps [TAG] logs clean)
        return


_COPILOT = "/api/v1/agents/copilot"                 # the NMS copilot (operator token): copilot.py
_CHANGE_OPS = "/api/v1/agents/change-records/"   # POST <id>/<op>: the operator's decisions (operator token)
_PROFILE_OPS = "/api/v1/agents/profiles"         # POST: add / replace / delete a profile (operator token)
_TMF_BASE = "/tmf-api/intentManagement/v5/intent"     # TMF921 Intent Management API (and the same under the NMS proxy)
_TMF_PATHS = {_TMF_BASE, "/api/v1/agents" + _TMF_BASE}
_OPERATOR_ROUTES = {"/api/v1/agents/intent", "/api/v1/agents/report", "/api/v1/agents/remediate", "/api/v1/agents/execute",
                    "/api/v1/agents/reject", "/api/v1/agents/servers", "/api/v1/agents/models",
                    "/api/v1/agents/kb", "/api/v1/agents/ran-layers"} | _TMF_PATHS


def _tmf_path(p: str) -> str | None:
    """A TMF921 intent path -> "" for the collection, the intent's id for one intent, None for any other path."""
    for base in _TMF_PATHS:
        if p == base:
            return ""
        if p.startswith(base + "/"):
            iid = p[len(base) + 1:]
            return iid if re.fullmatch(r"[0-9A-Za-z-]{4,64}", iid) else None
    return None


STARTED_AT: float | None = None     # when this master began serving (None: not a serving master, e.g. under test)


def start() -> None:
    """Launch the status API in a daemon thread (non-fatal if the port is unavailable)."""
    global STARTED_AT
    STARTED_AT = time.time()

    def _serve():
        try:
            ThreadingHTTPServer(("0.0.0.0", PORT), _Handler).serve_forever()
        except Exception as e:  # noqa: BLE001
            print(f"[master] status API not started: {e}", flush=True)
    threading.Thread(target=_serve, daemon=True, name="status-api").start()
    print(f"[master] status API on :{PORT} (/api/v1/agents/status)", flush=True)


def set_verdict(v: dict) -> None:
    global _verdict
    _verdict = v


def _llm_budget() -> dict:
    from master_agent import llm_budget
    from TossiANAF_core import config
    snap = llm_budget.snapshot()
    snap["models"] = {u.rstrip("/"): {"role": role, "name": os.path.basename(str(n or "").rstrip("/")) or role}
                      for u, n, role in ((config.LLM_BASE_URL, config.LLM_MODEL, "primary"),
                                         (config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL, "rca")) if u}
    return snap


def _repairs() -> dict:
    from master_agent import incidents
    try:
        return incidents.repairs()
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:120]}


def _master_series() -> list:
    """The master's state as metrics, read at scrape time: incidents by status, the lease, the verdict per service
    and whether each agent is still reporting."""
    from master_agent import incidents
    snap = incidents.snapshot()
    by: dict[str, int] = {}
    for inc in snap.get("incidents") or []:
        by[inc.get("status") or "unknown"] = by.get(inc.get("status") or "unknown", 0) + 1
    out = [("tossi_anaf_incidents", {"status": k}, v) for k, v in by.items()]
    held: dict[str, int] = {}                       # bounded-parallel repairs: every lease in flight, per holder
    for l in snap.get("leases") or []:
        held[l.get("holder") or ""] = held.get(l.get("holder") or "", 0) + 1
    out += [("tossi_anaf_lease_held", {"holder": h}, n) for h, n in held.items()] or [("tossi_anaf_lease_held", {"holder": ""}, 0)]
    out.append(("tossi_anaf_leases_in_flight", {}, sum(held.values())))
    b = _llm_budget()
    out.append(("tossi_anaf_investigations_running", {}, len(b["running"])))
    out.append(("tossi_anaf_investigations_waiting", {}, len(b["waiting"])))
    v = _verdict or {}
    for name, svc in (v.get("services") or {}).items():
        h = (svc or {}).get("health")
        if h in ("ok", "fail"):
            out.append(("tossi_anaf_service_up", {"service": name}, 1 if h == "ok" else 0))
    for peer, a in (v.get("agents") or {}).items():
        if isinstance(a, dict) and "stale" in a:
            out.append(("tossi_anaf_agent_reporting", {"peer": peer}, 0 if a.get("stale") else 1))
    return out


def _register_metrics() -> None:
    from TossiANAF_core import metrics
    metrics._HELP.update({"tossi_anaf_incidents": ("gauge", "incidents by status"),
                          "tossi_anaf_lease_held": ("gauge", "repair leases an agent holds now"),
                          "tossi_anaf_leases_in_flight": ("gauge", "repairs in flight system-wide (bounded parallel)"),
                          "tossi_anaf_service_up": ("gauge", "end-to-end verdict per service (1 ok, 0 failing)"),
                          "tossi_anaf_agent_reporting": ("gauge", "1 while the agent publishes facts, 0 when silent"),
                          "tossi_anaf_investigations_running": ("gauge", "background LLM investigations holding a permit"),
                          "tossi_anaf_investigations_waiting": ("gauge", "background LLM investigations waiting for one")})
    metrics.collector(_master_series)


_register_metrics()



def diagnoses_store() -> dict:
    return dict(_diagnoses)


def facts_store() -> dict:
    return dict(_facts)


def verdict() -> dict:
    """The latest end-to-end judgement (what the master answers as service-status)."""
    return dict(_verdict)
