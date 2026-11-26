# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
a2a_skills.py — what the master agent answers over A2A-T (Task-T), from the state it keeps.

The master agent holds every agent's published facts and the cross-domain facts only it can derive (the SMF's
sessions from the CP agent vs the rules and routes in BESS from the UPF agent). A domain agent that sees
something in its own layer asks here before it spends an LLM on it: is this UE's PDU session active or
released, which gNB does it use, and what does the end-to-end view say.
"""
from __future__ import annotations

import time


def _merged(now: float) -> dict[str, dict]:
    from master_agent import judge, status_api
    from TossiANAF_core.model import prefer
    merged: dict[str, dict] = {}
    for rec in status_api.facts_store().values():
        if now - float(rec.get("ts") or 0) > judge.STALE_S:
            continue
        for f in rec.get("facts") or []:
            if prefer(f, merged.get(f["id"])):
                merged[f["id"]] = f
    return merged


def session_state(params: dict) -> dict:
    """Read-only. Is a UE's PDU session ACTIVE right now (the SMF's view, from the CP agent), which gNB N3 address does
    its downlink go to, and the cross-domain facts no single agent sees (BESS access routes vs the gNB's N3,
    BESS rules vs the SMF's sessions). params: {"ue_ips": [...], "observation": "<what the caller saw>",
    "from": "<agent>"} — the observation is kept in the master activity feed (Notification-T)."""
    from master_agent import judge, status_api
    now = time.time()
    m = _merged(now)
    sm = m.get("smf-sessions") or {}
    known = sm.get("status") == "ok"
    from TossiANAF_core import service_truth
    # each session with its phone's state and whether a newer one replaced it: the UPF side never repairs a stale
    # record (live 2026-10-25: sessions of phones that were off, or re-attached since, were "repaired" by re-registering
    # and restarting — the served phone was knocked off four times)
    sessions = service_truth.annotate_sessions(sm.get("list") or [], m)
    asked = {}
    for ip in params.get("ue_ips") or []:
        s = next((x for x in sessions if x.get("ip") == ip), None)
        asked[ip] = {"active": (s is not None) if known else None, **(s or {})}   # None = the SMF view is unknown
    if params.get("observation"):
        status_api.record_activity("observation", str(params.get("from") or "peer"), str(params["observation"])[:300])
    gnb = m.get("gnb-n2") or {}
    answer = (f"the SMF holds {len(sessions)} active PDU session(s)" if known else "the SMF's session view is unknown")
    answer += f"; gNB N2: {gnb.get('status') or 'unknown'}"
    return {"answer": answer, "smf_known": known, "sessions": sessions, "asked": asked,
            "gnb": {"n2": gnb.get("status"), "n3": (m.get("gnb-n3") or {}).get("addrs")},
            "cross_domain": judge._cross_domain(m), "ts": now}


def service_status(params: dict) -> dict:
    """End-to-end status of the 5G service right now: for each service (platform, RAN/N2, registration, PDU
    session, UE internet) whether it works and, if not, the first failing fact and the agent that owns it; plus
    the open incidents and whether a change is in progress. Read-only — use it to check the network before and
    after a change."""
    from master_agent import incidents, status_api
    v = status_api.verdict() or {}
    snap = incidents.snapshot()
    open_inc = [{"id": i.get("id"), "root": i.get("root"), "status": i.get("status")}
                for i in snap.get("incidents") or [] if i.get("status") not in ("resolved", "closed")][:10]
    services = {}
    for k, x in (v.get("services") or {}).items():
        ff = (x or {}).get("first_failure") or {}
        services[k] = {"health": (x or {}).get("health"), "first_failure": ff.get("id"), "owner": ff.get("agent"),
                       "evidence": ff.get("evidence")}
    down = [f"{k}: {x['first_failure']} ({x['evidence']}; owner {x['owner']})" for k, x in services.items()
            if x["health"] == "fail"]
    unsure = [k for k, x in services.items() if x["health"] == "unknown"]
    answer = ("not working — " + "; ".join(down)[:600]) if down else "every service with traffic is working"
    if unsure:
        answer += f"; not known: {', '.join(unsure)}"
    lease = snap.get("lease")
    if lease:
        answer += f". A change is in progress: {lease.get('holder')} on {lease.get('root') or lease.get('fault')}"
    return {"answer": answer, "overall": (v.get("overall") or {}).get("health"), "services": services,
            "open_incidents": open_inc, "change_in_progress": lease, "ts": time.time()}


def repair_lease(params: dict) -> dict:
    """INTERNAL agent-to-agent protocol (the executor takes and returns this itself for every change) — not an
    operator-plan step. THE repair lease: one change at a time in the whole system, upstream first. params:
    {"op": "acquire" | "release", "holder": "<agent>", "root", "fault", "changed"}. Called without an explicit op
    and holder it only reports who holds the lease."""
    from master_agent import incidents
    if params.get("op") not in ("acquire", "release") or not params.get("holder"):
        lease = incidents.snapshot().get("lease")     # a plan step: report — never take the lease for nobody
        return {"granted": False, "lease": lease,
                "answer": (f"a change is in progress: {lease.get('holder')} on {lease.get('root') or lease.get('fault')}"
                           if lease else "no change is in progress; the executor takes the lease itself when it "
                                         "changes something")}
    return incidents.lease(params, _merged(time.time()))


def incident_event(params: dict) -> dict:
    """INTERNAL agent-to-agent protocol — not an operator-plan step. An agent reports what it did for an incident
    (Notification-T). params: {"root", "kind": handoff | handoff-result | repair-result | note, "from", "detail",
    "resolved"}. From a plan (no root) the step's note is recorded in the activity feed."""
    from master_agent import incidents, status_api
    if not params.get("root"):
        note = str(params.get("instruction") or params.get("detail") or params.get("intent") or "")[:300]
        status_api.record_activity("intent-note", str(params.get("from") or "orchestration"), note)
        return {"recorded": True, "answer": f"recorded in the activity feed: {note}"}
    return incidents.event(params)


DRIVE_RETRY = {"max_attempts": 2, "backoff_s": 20}      # a transport failure to the executor is tried once more
DRIVE_TIMEOUT_S = 900


def _started(agent: str) -> float | None:
    """When the agent's process started, as it last published (None: not known yet)."""
    from master_agent import status_api
    rec = status_api.facts_store().get(agent) or {}
    return float(rec["started"]) if rec.get("started") else None


def _drive(executor: str, payload: dict, run_id: str) -> dict:
    from TossiANAF_core import psop_driver
    began = _started(executor)
    alive = (lambda: _started(executor) in (None, began)) if began else None
    return psop_driver.drive(executor, "remediate", payload, run_id, retry=DRIVE_RETRY, timeout_s=DRIVE_TIMEOUT_S,
                             alive=alive)


def _back(agent: str, wait_s: int) -> bool:
    """Wait until a restarted agent publishes again (it is then serving A2A-T)."""
    from master_agent import status_api
    t0 = time.time()
    while time.time() - t0 < wait_s:
        rec = status_api.facts_store().get(agent) or {}
        if float(rec.get("ts") or 0) > t0 - 5 and rec.get("started") and float(rec["started"]) > t0 - wait_s - 900:
            return True
        time.sleep(5)
    return False


def drive_incident(params: dict) -> dict:
    """INTERNAL agent-to-agent protocol — not an operator-plan step. The master DRIVES an incident's repair as a PSOP (operator 2026-09-26: the master coordinates). The owner
    hands its PROVEN diagnosis here; the master runs `remediate` on the executor over A2A-T — retried on transport
    failure, with an execution record, resumable by run id — and keeps the timeline. params: {"root", "executor",
    "from", "payload": <the remediate params>} -> the executor's answer (+ run_id)."""
    from TossiANAF_core import psop_driver
    from master_agent import incidents
    root, executor, payload = str(params.get("root") or ""), str(params.get("executor") or ""), params.get("payload")
    if not root or not executor or not isinstance(payload, dict):
        return {"resolved": False, "reason": "drive-incident needs root, executor and payload"}
    cause = str(((payload.get("diagnosis") or {}).get("investigation") or {}).get("cause") or "")[:200]
    run_id = incidents.begin_run(root, executor, str(params.get("from") or ""), cause)
    run = _drive(executor, payload, run_id)
    if "executor-restarted" in str(run.get("error") or ""):
        # the executor restarted while it held the run: hand it the SAME run again (resumable) as soon as it is back
        incidents.event({"root": root, "kind": "redispatch", "from": "master",
                         "detail": f"{executor} restarted while it held {run_id} — handed to it again once it is back"})
        if _back(executor, 120):
            run = _drive(executor, payload, run_id)
    res = run.get("outputs") or {}
    detail = str(res.get("reason") or res.get("proof") or run.get("error") or "no answer")[:250]
    incidents.end_run(root, run_id, executor, bool(res.get("resolved")), detail, run)
    from TossiANAF_core import metrics
    metrics.inc("tossi_anaf_repairs_driven_total", executor=executor,
                result="no-answer" if not res else "resolved" if res.get("resolved") else "unresolved")
    return {**res, "resolved": bool(res.get("resolved")), "reason": res.get("reason") or detail, "run_id": run_id,
            "driven_by": "master", "retries": run.get("retries", 0), "restored": run.get("restored", 0)}


def _outage_first(root: str, merged: dict) -> str:
    """'' unless the service is NOT delivered and `root` is not on its path: a check of the user's service, a function or
    data-path layer (TossiANAF_core.layers), or a cause of a failing user-level check. Such a root waits for model time
    (live 2026-10-22: during a PFCP outage two of three model slots worked on radio KPIs, the outage waited)."""
    from master_agent import known_good
    from TossiANAF_core import causality, layers, service_truth
    try:
        if known_good.now_view().get("serving") is not False:
            return ""
    except Exception:  # noqa: BLE001 — unknown: nothing is held back
        return ""
    n = layers.layer(root)
    on_path = service_truth.is_user_level(root) or root.startswith(("ue-", "known-good:")) or (
        n < len(layers.LAYERS) and layers.LAYERS[n][0] in ("platform", "ran", "nf", "ran-transport", "n4", "ue",
                                                           "session", "host-datapath", "upf-bess", "user-plane"))
    if on_path:
        return ""
    # the master's own judge names the first failure of each service in dependency order: a root it names IS the
    # outage's path, whatever its layer (live 2026-11-18: the judge blamed du-cell:? for registration, PDU session and
    # internet; the gate held du-cell:? back as "not on the path" and no agent reached a conclusion for 14 min)
    try:
        from master_agent import status_api
        services = status_api.verdict().get("services") or {}
        if any(((s or {}).get("first_failure") or {}).get("id") == root for s in services.values()):
            return ""
    except Exception:  # noqa: BLE001 — no verdict yet: the causality check below decides
        pass
    ca = causality.analyze([dict(f) for f in merged.values()])
    fx = next((r.get("explains") or [] for r in ca.get("roots") or [] if r["fact"]["id"] == root), [])
    if any(service_truth.is_user_level(e) for e in fx):
        return ""
    return "the service is down and this is not on its path — model time goes to the outage first"


def investigation_lease(params: dict) -> dict:
    """INTERNAL agent-to-agent protocol — not an operator-plan step. The master's budget for BACKGROUND LLM
    investigations: one agent per fault system-wide (the others reuse its diagnosis), at most a few at once so the
    operator always finds a free model slot, the most urgent fault first. params: {"op": "acquire" | "release",
    "holder": "<agent>", "root": "<root fact id>", "fault", "priority": 3 live/core impact | 2 new | 1 retry}.
    A root that is a CONSEQUENCE of a failing root in any agent's facts (causality over all of them) gets no model
    time: the answer names that cause and its owner (explained_by), and a running investigation of it yields."""
    from master_agent import incidents, llm_budget
    root = str(params.get("root") or "")
    if params.get("op") == "acquire" and params.get("holder") and root:
        merged = _merged(time.time())
        ups = incidents.upstream_of(root, merged)
        if ups:
            llm_budget.lease({**params, "op": "release"})
            return llm_budget.attributed(params, ups)
        why = incidents.parked(root)
        if why:                              # not affecting the service, already researched: the operator may ask for more
            llm_budget.lease({**params, "op": "release"})
            return {"granted": False, "yield": True, "reason": f"{root}: {why}"}
        busy = _outage_first(root, merged)
        if busy:                             # the service is down and this is not on its path: the outage goes first
            llm_budget.lease({**params, "op": "release"})
            return {"granted": False, "yield": True, "reason": f"{root}: {busy}"}
        own = incidents.own_change_of(root, merged)
        if own:                              # a past event our own change began: no model time (its harm check judges it)
            llm_budget.lease({**params, "op": "release"})
            incidents.note_own_change(root, own)
            return llm_budget.attributed(params, [{"id": f"{own.get('id')} {own.get('action')}", "owner": "tossi-anaf",
                                                   "evidence": f"TossiANAF's own change by {own.get('by')} at {own.get('at')}"}])
    return llm_budget.lease(params)


def change_event(params: dict) -> dict:
    """INTERNAL agent-to-agent protocol — not an operator-plan step. An agent reports a change it made (Notification-T):
    params {"by", "action", "target", "fault", "touches": [NFs], "detail", "undo", "ts"}. The master journals it, so a
    fault that begins shortly after in the same part of the core is related to it."""
    from master_agent import journal
    c = journal.record(params)
    return {"recorded": c["id"]}


def change_record(params: dict) -> dict:
    """INTERNAL agent-to-agent protocol — not an operator-plan step. An executor reports a Change Engine plan or
    transaction (Notification-T): params {"kind": "plan" | "txn", "plan" | "txn": {...summary}, "by"}. The master keeps
    the records for the dashboard and forwards the operator's decisions on them to that executor."""
    from master_agent import change_records
    return change_records.record(params)


def inventory_event(params: dict) -> dict:
    """INTERNAL agent-to-agent protocol — not an operator-plan step. An NF instance was added or removed, or the full
    list of one kind as the reporter sees it: params {"op": "add" | "remove" | "sync", "kind", "namespace", "name",
    "instances": [...], "by"}. The master assigns each new instance to the agent that owns its kind."""
    from master_agent import inventory
    return inventory.event(params)


def inventory(params: dict) -> dict:
    """Read-only. The NF instances the core runs and which agent watches each (e.g. every UPF, the primary and the
    scaled-out ones). params {"owner": "<agent>"} lists one agent's instances."""
    from master_agent import inventory as inv
    rows = inv.for_owner(str(params["owner"])) if params.get("owner") else inv.snapshot()["instances"]
    return {"instances": rows, "answer": f"{len(rows)} instance(s): " + "; ".join(
        f"{r['kind']} {r['namespace']}/{r['name']} (watched by {r.get('owner')}, ready {r.get('ready', '?')})"
        for r in rows)[:900]}


def incident_context(params: dict) -> dict:
    """INTERNAL agent-to-agent protocol — not an operator-plan step. What the master knows around a fault that one
    agent alone cannot see: the recent changes that touched the same part of the core (and when, relative to the
    fault's onset), and what the OTHER agents currently observe about the parts those changes touched.
    params {"root": "<fact id>", "onset": <epoch s>, "from": "<agent>"}."""
    from master_agent import journal
    now = time.time()
    m = _merged(now)
    fact = dict(m.get(str(params.get("root") or "")) or {"id": params.get("root"), "owner": ""})
    onset = float(params.get("onset") or journal.onset_of(fact))
    rel = journal.related(fact, onset)
    touched = {t for r in rel for t in r["touches"]}
    peer = []
    for f in m.values():                         # other agents' view of what those changes touched: evidence
        if f.get("id") == fact.get("id") or not touched:
            continue
        if journal.overlaps(touched, journal.area(f)) and f.get("status") in ("fail", "ok"):
            peer.append({"fact": f["id"], "owner": f.get("owner"), "status": f.get("status"),
                         "evidence": str(f.get("evidence") or "")[:220]})
    peer = sorted(peer, key=lambda x: x["status"] != "fail")[:8]
    return {"related_changes": rel, "peer_evidence": peer,
            "answer": "; ".join(journal.describe(r) for r in rel) or "no recent change touched this part of the core"}


def act_token(params: dict) -> dict:
    """Which copy of an agent may change things during its update: op acquire (take or renew) / release; params
    holder (the agent's name) and instance (its pod)."""
    from master_agent import incidents
    return incidents.act_token(params)


drive_incident.changes_network = True        # it makes the executor remediate: never part of a plan that only answers

HANDLERS = {"service-status": service_status, "session-state": session_state, "repair-lease": repair_lease,
            "act-token": act_token,
            "incident-event": incident_event, "drive-incident": drive_incident,
            "investigation-lease": investigation_lease, "change-event": change_event, "change-record": change_record,
            "inventory-event": inventory_event, "inventory": inventory, "incident-context": incident_context}
