# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""architecture_api.py — the master seen as what it is (operator decision 2026-11-19): the Multi-Domain Orchestrator
(MDO) and the Multi-Agent Orchestrator (MAO), each with its named parts, read from the state the master already
keeps; and a TMF921-style door to the Intent Management Function.

  GET /api/v1/agents/mdo   intents, the Cross-Domain Agent's view, the domain layer, the Network Inventory
  GET /api/v1/agents/mao   the Agent Registry, Arbitration (leases), AI Gateway, Agent Lifecycle Manager, Action
                           Gateway and Audit Trail
  POST/GET /tmf-api/intentManagement/v5/intent[/<id>]   an intent as TMF921 shapes it, into the same intent flow the
                           NMS uses (read against the live network first; a change waits for the operator)

Read-only views and one more entrance to an existing flow: nothing here changes what the agents do. Every view keeps
to names, counts and states — never a key or a token."""
import time
from datetime import datetime, timezone

from TossiAN_core import architecture as arch

TMF_BASE = "/tmf-api/intentManagement/v5/intent"
RECENT = 10


def _iso(t) -> str | None:
    try:
        return datetime.fromtimestamp(float(t), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None
    except (TypeError, ValueError, OSError):
        return None


def _facts_counts() -> tuple[dict[str, int], dict[str, int]]:
    """Per agent: how many facts it published, and how many of them fail."""
    from master_agent import status_api
    total, failing = {}, {}
    for agent, rec in dict(status_api._facts).items():
        fs = [f for f in (rec or {}).get("facts") or [] if isinstance(f, dict)]
        total[agent] = len(fs)
        failing[agent] = sum(1 for f in fs if f.get("status") == "fail")
    return total, failing


def _agents() -> set[str]:
    """Every agent the master knows: the ones that publish facts and the fleet's instances."""
    from master_agent import status_api, supervisor
    known = set(status_api._facts)
    try:
        known |= set(supervisor.instances())
    except Exception:  # noqa: BLE001
        pass
    return known


def _open_incidents() -> list[dict]:
    from master_agent import incidents
    return [i for i in incidents.snapshot().get("incidents") or [] if i.get("status") not in ("resolved", "closed")]


def mdo_view() -> dict:
    """The Multi-Domain Orchestrator: what must hold end to end, and how it stands."""
    from master_agent import inventory, known_good, status_api, understand
    total, failing = _facts_counts()
    opened = _open_incidents()
    verdict = dict(status_api._verdict or {})
    try:
        inv = inventory.snapshot().get("instances") or []
    except Exception:  # noqa: BLE001
        inv = []
    try:
        kg = known_good.listing()
    except Exception:  # noqa: BLE001
        kg = []
    return {
        "name": arch.LAYER_NAME[arch.MDO], "short": "MDO",
        "intent_management_function": {
            **_brief("intent-management-function"),
            "recent": [{k: r.get(k) for k in ("execution_id", "intent", "status", "started")}
                       for r in status_api._intent_list()[:RECENT]],
            "readings_pending": len(understand.pending())},
        "cross_domain_agent": {
            **_brief("cross-domain-agent"),
            "overall": (verdict.get("overall") or {}).get("health", "unknown"),
            "open_incidents": len(opened),
            "incidents": [{k: i.get(k) for k in ("id", "root", "agent", "status", "opened")} for i in opened[:RECENT]]},
        "service_orchestrator": {**_brief("service-orchestrator"),
                                 "runs_in": "the Core Deployment Agent (core-RAN links: /api/deploy/links)"},
        "network_inventory": {**_brief("network-inventory"), "nf_instances": len(inv),
                              "known_good_stacks": len(kg) if isinstance(kg, list) else 0},
        "domains": arch.domains(_agents(), failing, total, opened),
        "updated": time.time()}


def mao_view() -> dict:
    """The Multi-Agent Orchestrator: which agents there are, who may change what, who gets model time, where each
    agent runs, the one door to act and the record of it all."""
    from master_agent import incidents, journal, models_api, status_api, supervisor
    from TossiAN_core import toolgateway
    leases = incidents.snapshot().get("leases") or []
    budget = status_api._llm_budget()
    fleet = supervisor.snapshot()
    try:
        models = models_api.current()
    except Exception:  # noqa: BLE001
        models = {}
    agents = sorted(_agents())
    return {
        "name": arch.LAYER_NAME[arch.MAO], "short": "MAO",
        "agent_registry": {**_brief("agent-registry"), "agents": [{"agent": a, **arch.tier_of(a)} for a in agents]},
        "arbitration_function": {**_brief("arbitration-function"), "leases": len(leases),
                                 "held": [{k: le.get(k) for k in ("holder", "root", "fault", "since", "addresses")}
                                          for le in leases[:RECENT]]},
        "ai_gateway": {**_brief("ai-gateway"),
                       "models": {role: v.get("name") for v in (budget.get("models") or {}).values()
                                  for role in [v.get("role")]},
                       "running": len(budget.get("running") or []), "waiting": len(budget.get("waiting") or []),
                       "configured": bool((models.get("main") or {}).get("url"))},
        "agent_lifecycle_manager": {**_brief("agent-lifecycle-manager"),
                                    "instances": [{"agent": a, **{k: s.get(k) for k in ("server", "stack", "role")}}
                                                  for a, s in sorted((fleet.get("instances") or {}).items())]},
        "action_gateway": {**_brief("action-gateway"), "enabled": bool(toolgateway.GATEWAY_URL)},
        "audit_trail": {**_brief("audit-trail"), "recent_changes": len(journal.snapshot(limit=50).get("changes") or []),
                        "recent_activity": len(list(status_api._activity))},
        "updated": time.time()}


def _brief(cid: str) -> dict:
    c = arch.COMPONENTS[cid]
    return {"component": c["name"], "job": c["job"], "standard": c["standard"]}


# ---- TMF921-style door to the Intent Management Function -------------------------------------------------------
# TMF921 names an intent's state lifecycleStatus. How TOSSI's reading / run statuses read in it:
_LIFECYCLE = {"understanding": "feasibilityCheck", "questions": "feasibilityCheck", "confirm": "awaitingApproval",
              "confirmed": "inProgress", "planning": "inProgress", "ready": "inProgress", "planned": "inProgress",
              "running": "inProgress", "done": "completed", "completed": "completed", "answered": "completed",
              "failed": "failed", "cancelled": "cancelled", "expired": "cancelled"}


def _text_of(body: dict) -> str:
    """The intent's words from a TMF921 body: description, or a text expression's value."""
    expr = body.get("expression") or {}
    value = expr.get("expressionValue") if isinstance(expr, dict) else None
    for v in (body.get("description"), value if isinstance(value, str) else None, body.get("text")):
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def _tmf(iid: str, name: str | None, text: str, status: str | None, created=None, extra: dict | None = None) -> dict:
    return {"id": iid, "href": f"{TMF_BASE}/{iid}", "@type": "Intent", "name": name or text[:60],
            "description": text, "lifecycleStatus": _LIFECYCLE.get(str(status or ""), str(status or "unknown")),
            "creationDate": _iso(created), **({"tossi": extra} if extra else {})}


def tmf_create(body: dict) -> tuple[int, dict]:
    """POST an intent (TMF921 shape) -> the same flow as the NMS Intent page: read against the live network first;
    a question answers at once, a change waits for the operator's confirmation."""
    from master_agent import status_api
    text = _text_of(body or {})
    if not text:
        return 400, {"code": "400", "reason": "an intent needs a description or a text expressionValue"}
    out = status_api._create_intent({"intent": text, "name": body.get("name"), "_by": body.get("_by") or "operator"})
    if not out.get("ok"):
        return 400, {"code": "400", "reason": str(out.get("error") or "intent refused")}
    iid = str(out.get("reading_id") or out.get("execution_id") or "")
    return 201, _tmf(iid, body.get("name"), text, out.get("status"), time.time(), {"reading_id": out.get("reading_id")})


def tmf_list() -> list[dict]:
    """Every recent intent: the readings still open and the runs, newest first."""
    from master_agent import status_api, understand
    rows = [_tmf(r["id"], None, r.get("intent") or "", r.get("status"), r.get("created")) for r in understand.pending()]
    rows += [_tmf(r["execution_id"], r.get("psop_name") or None, r.get("intent") or "", r.get("status"), r.get("started"))
             for r in status_api._intent_list()]
    return rows


def tmf_get(iid: str) -> dict | None:
    from master_agent import status_api, understand
    rec = understand.get(iid)
    if rec:
        return _tmf(iid, None, rec.get("intent") or "", rec.get("status"), rec.get("created"),
                    {"reading": (rec.get("reading") or {}).get("reading"), "execution_id": rec.get("execution_id")})
    run = status_api._intent_run(iid)
    if run.get("ok") is False:
        return None
    return _tmf(iid, run.get("psop_name"), run.get("intent") or "", run.get("status"), run.get("started"),
                {"answer": run.get("answer")})
