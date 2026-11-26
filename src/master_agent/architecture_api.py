# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""architecture_api.py — the master seen as what it is (operator decision 2026-11-19): the Multi-Domain Orchestrator
(MDO), which handles every domain (Core, RAN, Cloud) end to end, and the Multi-Agent Orchestrator (MAO), which handles
every agent; each with its named parts, read from the state the master already keeps; and a TMF921-style door to the
Intent Management Function.

  GET /api/v1/agents/mdo   intents, the Cross-Domain Agent (incidents by domain), the Service Orchestrator, the
                           Network Inventory (every network function, server and known-good stack), the domain layer
  GET /api/v1/agents/shared   the services under every agent and every MAO: the Agent Registry, the Action Coordinator
                           (the one lock: who acts on what, and its rules), the AI Gateway, the Agent Manager (which agent
                           runs where), the Action Gateway and the Audit Trail (/api/v1/agents/mao: the same, its old name)
  POST/GET /tmf-api/intentManagement/v5/intent[/<id>]   an intent as TMF921 shapes it, into the same intent flow the
                           NMS uses (read against the live network first; a change waits for the operator)

Read-only views and one more entrance to an existing flow: nothing here changes what the agents do. Every view keeps
to names, states and counts — never a key or a token."""
import time
from datetime import datetime, timezone

from TossiANAF_core import architecture as arch

TMF_BASE = "/tmf-api/intentManagement/v5/intent"
RECENT = 10
REPORTING_S = 180          # an agent whose last facts are older than this is not reporting (as the Agents page says)


def _iso(t) -> str | None:
    try:
        return datetime.fromtimestamp(float(t), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None
    except (TypeError, ValueError, OSError):
        return None


def _facts() -> dict:
    from master_agent import status_api
    return dict(status_api._facts)


def _facts_counts(facts: dict) -> tuple[dict[str, int], dict[str, int]]:
    """Per agent: how many facts it published, and how many of them fail."""
    total, failing = {}, {}
    for agent, rec in facts.items():
        fs = [f for f in (rec or {}).get("facts") or [] if isinstance(f, dict)]
        total[agent] = len(fs)
        failing[agent] = sum(1 for f in fs if f.get("status") == "fail")
    return total, failing


def _agents(facts: dict) -> set[str]:
    """Every agent the master knows: the ones that publish facts and the fleet's instances."""
    from master_agent import supervisor
    known = set(facts)
    try:
        known |= set(supervisor.instances())
    except Exception:  # noqa: BLE001
        pass
    return known


def _network_functions(facts: dict) -> list[str]:
    """Every network function the agents watch, by its readiness fact ("nf-ready:<name>")."""
    names = {str(f.get("id"))[len("nf-ready:"):] for rec in facts.values() for f in (rec or {}).get("facts") or []
             if isinstance(f, dict) and str(f.get("id") or "").startswith("nf-ready:")}
    return sorted(n for n in names if n)


def _open_incidents() -> list[dict]:
    from master_agent import incidents
    return [i for i in incidents.snapshot().get("incidents") or [] if i.get("status") not in ("resolved", "closed")]


def _brief(cid: str) -> dict:
    c = arch.COMPONENTS[cid]
    return {"id": cid, "component": c["name"], "job": c["job"], "standard": c["standard"]}


def mdo_view() -> dict:
    """The Multi-Domain Orchestrator: what must hold end to end across Core, RAN, Cloud and SMO, and how it stands."""
    from master_agent import known_good, servers_api, status_api, understand
    facts = _facts()
    total, failing = _facts_counts(facts)
    opened = _open_incidents()
    verdict = dict(status_api._verdict or {})
    try:
        servers = [{"name": s.get("name"), "address": s.get("address"), "connected": bool(s.get("connected"))}
                   for s in servers_api.listing().get("servers") or []]
    except Exception:  # noqa: BLE001
        servers = []
    try:
        kg = [{"last_seen": r.get("last_seen"), "times": r.get("times"), "servers": sorted((r.get("servers") or {}))}
              for r in known_good.listing()][:RECENT]
    except Exception:  # noqa: BLE001
        kg = []
    return {
        "name": arch.LAYER_NAME[arch.MDO], "short": "MDO", "handles": arch.LAYER_HANDLES[arch.MDO],
        "intent_management_function": {
            **_brief("intent-management-function"),
            "recent": [{k: r.get(k) for k in ("execution_id", "intent", "status", "started")}
                       for r in status_api._intent_list()[:RECENT]],
            "readings_pending": len(understand.pending())},
        "cross_domain_agent": {
            **_brief("cross-domain-agent"),
            "overall": (verdict.get("overall") or {}).get("health", "unknown"),
            "open_incidents": len(opened),
            "incidents": [{**{k: i.get(k) for k in ("id", "root", "agent", "status", "opened", "title")},
                           "domain": arch.tier_of(i.get("agent") or "")["domain"]} for i in opened[:RECENT]]},
        "service_orchestrator": {**_brief("service-orchestrator"),
                                 "runs_in": "the Core Deployment Agent: a gNB matched to its core (PLMN, TAC, slice, "
                                            "N3 route), from the Deploy page"},
        "network_inventory": {**_brief("network-inventory"), "network_functions": _network_functions(facts),
                              "servers": servers, "known_good": kg},
        "domains": _ran_state(arch.domains(_agents(facts) | _ran_mao(), failing, total, opened,
                                           reporting=_reporting(facts), leases=_leases())),
        "updated": time.time()}


def _ran_mao() -> set[str]:
    """The RAN MAO is the RAN team's supervisor: it is there while the master reaches their service, RAN or no RAN."""
    from master_agent import ran_layers
    return {"ran-supervisor-agent"} if ran_layers.STATUS.get("answering") else set()


def _ran_state(doms: dict) -> dict:
    """What the RAN domain is doing: watching a RAN, or waiting for one (and why, from the Agent Manager)."""
    from master_agent import incidents, ran_layers
    d = doms.get(arch.RAN)
    if isinstance(d, dict):
        st = ran_layers.STATUS
        d["state"] = ("not connected" if not st.get("answering") else "watching a RAN" if st.get("watching")
                      else "waiting: " + (incidents.ran_lead() or "no RAN feeds the RAN agents"))
    return doms


def _reporting(facts: dict) -> set[str]:
    now = time.time()
    return {a for a, rec in facts.items() if now - float((rec or {}).get("ts") or 0) <= REPORTING_S}


def _leases() -> list[dict]:
    from master_agent import incidents
    return incidents.snapshot().get("leases") or []


def shared_view() -> dict:
    """The services under every agent and every MAO: every agent there is, the one lock (who may act on what right
    now, and by which rules), who gets model time, where each agent runs, the one door to act, and the record of it all.
    Never per domain: a fault can cross domains."""
    from master_agent import incidents, journal, models_api, status_api, supervisor
    from TossiANAF_core import toolgateway
    facts = _facts()
    now = time.time()
    leases = incidents.snapshot().get("leases") or []
    budget = status_api._llm_budget()
    fleet = supervisor.snapshot()
    inst = fleet.get("instances") or {}
    try:
        models = models_api.current()
    except Exception:  # noqa: BLE001
        models = {}
    agents = []
    for a in sorted(_agents(facts) | {"master"}):
        ts = float((facts.get(a) or {}).get("ts") or 0)
        agents.append({"agent": a, **arch.tier_of(a), "server": (inst.get(a) or {}).get("server"),
                       "reporting": a == "master" or (bool(ts) and now - ts <= REPORTING_S)})
    changes = journal.snapshot(limit=RECENT).get("changes") or []
    return {
        "name": arch.LAYER_NAME[arch.SHARED], "short": "Shared", "handles": arch.LAYER_HANDLES[arch.SHARED],
        "agent_registry": {**_brief("agent-registry"), "agents": agents,
                           "reporting": sum(1 for a in agents if a["reporting"])},
        "action_coordinator": {
            **_brief("action-coordinator"), "leases": len(leases),
            "held": [{k: le.get(k) for k in ("holder", "root", "fault", "since", "addresses")} for le in leases[:RECENT]],
            "rules": {"max_parallel": incidents.MAX_REPAIRS, "lease_expires_s": incidents.LEASE_TTL_S,
                      "settle_s": incidents.SETTLE_S}},
        "ai_gateway": {**_brief("ai-gateway"),
                       "models": {role: v.get("name") for v in (budget.get("models") or {}).values()
                                  for role in [v.get("role")]},
                       "running": [{k: r.get(k) for k in ("root", "holder", "for_s")} for r in budget.get("running") or []],
                       "waiting": len(budget.get("waiting") or []),
                       "configured": bool((models.get("main") or {}).get("url"))},
        "agent_manager": {**_brief("agent-manager"),
                          "instances": [{"agent": a, **{k: s.get(k) for k in ("server", "stack", "role")}}
                                        for a, s in sorted(inst.items())]},
        "action_gateway": {**_brief("action-gateway"), "enabled": bool(toolgateway.GATEWAY_URL)},
        "audit_trail": {**_brief("audit-trail"), "recent_changes": len(changes),
                        "changes": [{k: c.get(k) for k in ("id", "ts", "by", "action", "target")} for c in changes],
                        "activity": [{k: e.get(k) for k in ("ts", "kind", "agent", "detail")}
                                     for e in list(status_api._activity)[:RECENT]]},
        "updated": now}


# ---- TMF921-style door to the Intent Management Function -------------------------------------------------------
# TMF921 names an intent's state lifecycleStatus. How TOSSI's reading / run statuses read in it:
_LIFECYCLE = {"understanding": "feasibilityCheck", "questions": "feasibilityCheck", "confirm": "awaitingApproval",
              "confirmed": "inProgress", "planning": "inProgress", "ready": "inProgress", "planned": "inProgress",
              "running": "inProgress", "done": "completed", "completed": "completed", "answered": "completed",
              "failed": "failed", "cancelled": "cancelled", "expired": "cancelled",
              # a run's own words (the Orchestration Center and the direct answer): success / error
              "success": "completed", "ok": "completed", "error": "failed", "rolled-back": "failed",
              "refused": "failed"}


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
        # once a reading has a run, the RUN says how the intent stands (live 2026-11-20: a question answered in seconds
        # read "inProgress" for ever, because the reading itself stays where the hand-off left it)
        status, eid, answer = rec.get("status"), rec.get("execution_id"), None
        if eid and status not in ("cancelled", "expired"):
            run = status_api._intent_run(eid)
            if run.get("ok") is not False and run.get("status"):
                status, answer = run.get("status"), run.get("answer")
        return _tmf(iid, None, rec.get("intent") or "", status, rec.get("created"),
                    {"reading": (rec.get("reading") or {}).get("reading"), "execution_id": eid,
                     **({"answer": answer} if answer else {})})
    run = status_api._intent_run(iid)
    if run.get("ok") is False:
        return None
    return _tmf(iid, run.get("psop_name"), run.get("intent") or "", run.get("status"), run.get("started"),
                {"answer": run.get("answer")})


mao_view = shared_view      # its old name (the NMS 0.1.30 reads /api/v1/agents/mao)
