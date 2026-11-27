# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
server.py — A2A-T server + agent factory. A domain pack calls run(domain).

Builds the Agent Card from the Domain + shared skills, an AgentExecutor that dispatches Task-T
to the right skill (domain injected), streams Notification-T progress, registers into the
Registry, and serves. Mock LLM installed at import for offline runs; point A2AT_LLM_BASE_URL at
vLLM for real reasoning.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import uvicorn
from a2a.server.agent_execution.agent_executor import AgentExecutor
from a2a.server.agent_execution.context import RequestContext
from a2a.server.events.event_queue import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_rest_routes
from a2a.server.tasks.inmemory_task_store import InMemoryTaskStore
from a2a.types import AgentCard, Task, TaskArtifactUpdateEvent, TaskState
from a2a.utils.constants import TransportProtocol
from a2a_t.server.a2at_server import A2ATServer
from common.a2a_adapter import build_artifact, build_status, emit_status_update
from common.llm_logger import install_llm_logger
from common.mock_llm import install_mock_llm_if_needed
from common.registry_client import register_agentcard, registry_auth_headers
from google.protobuf.json_format import MessageToDict, ParseDict
from starlette.applications import Starlette

from TossiANAF_core import handover, skills
from TossiANAF_core.model import Domain
from TossiANAF_core.names import NS

try:
    install_mock_llm_if_needed()        # only engages if A2AT_LLM_API_KEY is blank
except Exception as _e:                 # noqa: BLE001
    print(f"[llm] mock not installed (using real LLM endpoint): {_e}")
try:
    install_llm_logger(role="server")
except Exception:  # noqa: BLE001
    pass

_EXT = "https://projects.tmforum.org/a2aproject/telecommunication/extensions"
TASK_T_URI = f"{_EXT}/Task-T/v1"


def is_executor(domain: Domain) -> bool:
    """May this agent change the network itself? The executor may; an owner agent with actions frozen hands
    every change to the executor instead."""
    from TossiANAF_core import config
    return domain.name in config.EXECUTORS or not config.ACTIONS_FROZEN


def _where() -> str:
    """Where this instance looks (§16), for the planner reading the card: its target stack and its host."""
    from TossiANAF_core import target
    w = target.card()
    return (f" Watches {w['target']}." if w.get("target") else "") + \
        (f" Runs host commands on server {w['host_server']}." if w.get("host_server") else "")


def build_card(domain: Domain, advertise_url: str) -> AgentCard:
    payload = {
        "name": domain.name, "description": domain.description + _where(), "version": "1.0.0",
        "provider": {"organization": domain.org},
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
        "skills": skills.card_skills(executor=is_executor(domain)),
        "capabilities": {"streaming": True, "pushNotifications": True, "extensions": [
            {"uri": f"{_EXT}/Task-T/v1", "description": "Structured heal intents (scenario/slots)."},
            {"uri": f"{_EXT}/Notification-T/v1", "description": "Progress + expert-handoff events."},
            {"uri": f"{_EXT}/Negotiation-T/v1", "description": "Feasibility negotiation before risky actions."},
            {"uri": f"{_EXT}/Authorization-T/v1", "description": "Authz for network-changing ops."}]},
        "supportedInterfaces": [{"protocolBinding": TransportProtocol.HTTP_JSON.value,
                                 "protocolVersion": "1.0.0", "url": advertise_url}],
    }
    return ParseDict(payload, AgentCard())


from TossiANAF_core.registry_keep import keep_registered  # noqa: E402


def _creds(rc: RequestContext) -> tuple[str, str]:
    """(agent token, operator approval) the caller sent in the Task-T metadata ('' when absent)."""
    try:
        md = MessageToDict(rc.message.metadata) or {}
    except Exception:  # noqa: BLE001
        md = {}
    return str(md.get("auth") or ""), str(md.get("approval") or "")


def _trace(rc: RequestContext, fallback: str) -> str:
    """The caller's trace id (Task-T metadata 'corr'), so one incident keeps one id across agents."""
    try:
        md = MessageToDict(rc.message.metadata) or {}
    except Exception:  # noqa: BLE001
        md = {}
    return str(md.get("corr") or "")[:160] or fallback


def _metrics_route():
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    from TossiANAF_core import metrics

    async def _m(_request):
        return PlainTextResponse(metrics.render(), media_type="text/plain; version=0.0.4")
    return Route("/metrics", _m)


def _ready_route():
    """The readiness probe: a new copy is Ready (Kubernetes stops the old one, the Service sends it A2A calls) after
    its first full perception cycle — TossiANAF_core.handover."""
    from starlette.responses import PlainTextResponse
    from starlette.routing import Route
    from TossiANAF_core import handover

    async def _r(_request):
        ok = handover.ready()
        return PlainTextResponse("ready" if ok else "perceiving", status_code=200 if ok else 503)
    return Route("/ready", _r)


def _authorized(rc: RequestContext) -> tuple[bool, str]:
    """Every A2A-T call must carry the agent token; an approval is honoured only if it is the operator token."""
    from TossiANAF_core import config
    auth, appr = _creds(rc)
    if not config.token_ok(auth, config.AGENT_TOKEN):
        return False, ""
    return True, appr if (appr and config.token_ok(appr, config.OPERATOR_TOKEN)) else ""


def _extract(rc: RequestContext) -> tuple[str, dict, dict]:
    try:
        md = MessageToDict(rc.message.metadata) or {}
    except Exception:  # noqa: BLE001
        md = {}
    skill_id = md.get("skillId") or md.get("skill") or "remediate"
    params, ctx = md.get("params", {}), md.get("ctx", {})
    prompt = md.get(TASK_T_URI, "")
    if prompt and not params:
        params = json.loads(prompt) if prompt.strip().startswith("{") else {"intent": prompt}
    return skill_id, params, ctx


def _data(d: Any) -> dict:
    """JSON-sanitize a dict for a protobuf Struct artifact (drops non-serializable types)."""
    return json.loads(json.dumps(d or {}, default=str))


async def _artifact(eq: EventQueue, tid: str, cid: str, data: dict, last: bool, metadata: dict | None = None) -> None:
    art = build_artifact(artifact_data=_data(data))
    if metadata:
        art.metadata.update(_data(metadata))
    await eq.enqueue_event(TaskArtifactUpdateEvent(task_id=tid, context_id=cid, artifact=art, last_chunk=last))


def negotiation_metadata(neg: dict) -> dict:
    """The A2A-T metadata of a Negotiation-T message (the extension URI -> the message, templateUri,
    negotiationContext). It travels in the artifact's METADATA, where the workflow engine looks for the proposal;
    in the data part alone the engine failed the step ("Unsupported INPUT_REQUIRED interaction")."""
    return {k: v for k, v in (neg or {}).items()
            if k in ("templateUri", "negotiationContext") or str(k).startswith("https://")}


async def _status(rc: RequestContext, eq: EventQueue, tid: str, cid: str,
                  state: TaskState, text: str) -> None:
    await emit_status_update(request_context=rc, event_queue=eq, context_id=cid, task_id=tid,
                             state=state, text=text)


async def _flow(rc: RequestContext, eq: EventQueue, prompt_server: A2ATServer, domain: Domain) -> None:
    skill_id, params, ctx = _extract(rc)
    tid = getattr(rc, "task_id", None) or str(uuid.uuid4())
    cid = getattr(rc, "context_id", None) or str(uuid.uuid4())

    # SUBMITTED — the initial Task (A2A requires a Task before status updates / artifacts)
    task = Task(id=tid, context_id=cid,
                status=build_status(context_id=cid, task_id=tid,
                                    state=TaskState.TASK_STATE_SUBMITTED,
                                    text=f"{domain.name} accepted '{skill_id}'"))
    rc.current_task = Task(); rc.current_task.CopyFrom(task)
    await eq.enqueue_event(task)

    skill = skills.REGISTRY.get(skill_id)
    if skill is None:
        await _status(rc, eq, tid, cid, TaskState.TASK_STATE_REJECTED, f"unknown skill '{skill_id}'")
        return
    ok, approval = _authorized(rc)
    if not ok:
        await _status(rc, eq, tid, cid, TaskState.TASK_STATE_REJECTED, "unauthenticated: agent token required")
        return
    await _status(rc, eq, tid, cid, TaskState.TASK_STATE_WORKING, f"running {skill_id}")
    from TossiANAF_core import config

    trace = _trace(rc, f"{domain.name}|{skill_id}|{tid[:8]}")

    # the operator is waiting for this: a step of an operator plan (it carries its instruction) or a change
    operator = bool(params.get("instruction")) or skill_id == "execute"

    inv = ((params.get("diagnosis") or {}).get("investigation") or {}) if isinstance(params, dict) else {}
    try:
        live = int(inv.get("priority") or 0) >= 3            # investigate.CORE_FN: a live UE/gNB or core fault
    except (TypeError, ValueError):
        live = False

    def _run():
        from TossiANAF_core import selfrepair
        with config.approval(approval), config.correlation(trace), config.operator_lane(operator), \
                config.live_lane(live):           # approval lives only for this request
            # a step that failed on its arguments is run again with them taken from its own request (read-only only)
            return selfrepair.run(skill, params, ctx, lambda p: skill.run(p, ctx, domain))
    try:
        result = await asyncio.to_thread(_run)   # a long remediation must not block the A2A event loop
    except Exception as e:  # noqa: BLE001
        await _status(rc, eq, tid, cid, TaskState.TASK_STATE_FAILED, f"skill error: {e}")
        raise

    for ev in result.events:                                   # Notification-T progress events
        await _artifact(eq, tid, cid, ev, last=False)
    if result.needs_negotiation is not None:                   # Negotiation-T
        await _artifact(eq, tid, cid, result.needs_negotiation, last=True,
                        metadata=negotiation_metadata(result.needs_negotiation))
        await _status(rc, eq, tid, cid, TaskState.TASK_STATE_INPUT_REQUIRED,
                      "Negotiation-T: confirm feasibility")
        return
    await _artifact(eq, tid, cid, result.outputs, last=True)    # final result artifact
    await _status(rc, eq, tid, cid,
                  TaskState.TASK_STATE_COMPLETED if result.ok else TaskState.TASK_STATE_FAILED,
                  result.message)


def _drop_former_cards(base: str, org: str, name: str) -> None:
    """This agent's own card left under ANOTHER organization (the agent moved org, e.g. the OCUDU agents from the old org
    to 'ocudu'): deregister it, so the registry lists the agent once, under the organization it belongs to."""
    try:
        with urllib.request.urlopen(f"{base}/rest/v1/registry-center/agent-cards", timeout=10) as r:
            cards = json.load(r).get("agentCards") or []
    except Exception as e:  # noqa: BLE001
        print(f"[registry] could not list cards to drop former ones: {e}")
        return
    # the agent's FORMER names too (it was renamed): AGENT_FORMER_NAMES
    former = {x.strip() for x in os.getenv("AGENT_FORMER_NAMES", "").split(",") if x.strip() and x.strip() != name}
    for c in cards:
        c = c.get("agentCard", c) if isinstance(c, dict) else {}
        old = (c.get("provider") or {}).get("organization")
        cname = c.get("name")
        if not old or not ((cname == name and old != org) or cname in former):
            continue
        try:
            req = urllib.request.Request(f"{base}/rest/v1/registry-center/agent-cards/{old}/{cname}",
                                         headers=registry_auth_headers(), method="DELETE")
            with urllib.request.urlopen(req, timeout=10) as r:
                print(f"[registry] dropped this agent's former card {old}/{cname} ({r.status}) — it is {org}/{name} now")
        except Exception as e:  # noqa: BLE001
            print(f"[registry] could not drop former card {old}/{cname}: {e}")


def run(domain: Domain) -> None:
    host = os.getenv("AGENT_HOST", "0.0.0.0")
    port = int(os.getenv("AGENT_PORT", "8000"))
    advertise = os.getenv("AGENT_ADVERTISE_URL", f"http://{host}:{port}")
    card = build_card(domain, advertise)
    prompt_server = A2ATServer(env_path=Path(os.getenv("A2AT_ENV_PATH", "/opt/app/.env")))

    class _Exec(AgentExecutor):
        async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
            await _flow(context, event_queue, prompt_server, domain)

        async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
            return None

    handler = DefaultRequestHandler(agent_executor=_Exec(), task_store=InMemoryTaskStore(),
                                    agent_card=card)
    # a2a-sdk: these take (agent_card) / (request_handler) and RETURN route lists — they must be
    # mounted on the app. (Previously called as (app, ...) so the routes were discarded → the
    # agent served an empty app / 404 on all A2A endpoints. This is the real inbound-A2A wiring.)
    routes = [*create_agent_card_routes(card), *create_rest_routes(handler), _metrics_route(), _ready_route()]

    @contextlib.asynccontextmanager
    async def _lifespan(_app):
        yield
        # told to stop (a rollout, once the new copy is Ready): no new repair here, the ones in flight finish, the act
        # token goes back — the new copy acts at once instead of after the master's TTL
        await asyncio.to_thread(handover.stop)
    app = Starlette(routes=routes, lifespan=_lifespan)

    async def _register() -> None:
        # UPSERT so a restart with NEW skills refreshes the stored card: POST creates it the first
        # time (409 on restart — expected), then PUT full-replaces it so the registry always shows
        # the CURRENT skill set (otherwise the first-registered card sticks forever).
        payload = {"agentCards": [MessageToDict(card)]}
        try:
            await register_agentcard(registration_payload=payload, log_sink=print)
        except Exception as e:  # noqa: BLE001
            print(f"[registry] register: {e}")
        base = (f"http://{os.getenv('REGISTRY_CENTER_HOST', f'tossi-anaf-registry.{NS}')}"
                f":{os.getenv('REGISTRY_CENTER_PORT', '5000')}")
        url = f"{base}/rest/v1/registry-center/agent-cards/{domain.org}/{domain.name}"
        try:
            req = urllib.request.Request(url, json.dumps(payload).encode(),
                                         {"Content-Type": "application/json", **registry_auth_headers()},
                                         method="PUT")
            with urllib.request.urlopen(req, timeout=10) as r:
                print(f"[registry] card updated ({r.status}) — {len(skills.REGISTRY)} skills")
        except Exception as e:  # noqa: BLE001
            print(f"[registry] card update skipped: {e}")
        _drop_former_cards(base, domain.org, domain.name)

    asyncio.run(_register())
    keep_registered(domain.org, domain.name, lambda: asyncio.run(_register()))
    print(f"{domain.name} serving on {advertise} — skills {[s for s in skills.REGISTRY]}")
    handover.keep()                                  # take / renew this copy's act token
    if os.getenv("AGENT_SELF_MONITOR", "off").lower() in ("on", "1", "true", "yes"):
        _start_self_monitor(domain)
    else:
        handover.mark_ready()                        # nothing to perceive first
    from TossiANAF_core.change import service as change_service
    change_service.start(domain.name)                 # an executor finishes (or rolls back) what it left unfinished
    # open A2A streams do not hold a stopping copy: the hand-over (lifespan above) needs the rest of the grace period
    uvicorn.run(app, host=host, port=port, timeout_graceful_shutdown=int(os.getenv("TOSSIANAF_HTTP_STOP_S", "20")))


def serve_skills(name: str, org: str, description: str, handlers: dict, port: int, advertise: str, resolve=None) -> None:
    """A2A-T server for an agent without a Domain (the master agent): each skill is a function
    params -> outputs dict. Same card extensions, Task-T dispatch and registry upsert as a domain agent. resolve(skill_id):
    the function for a skill not in handlers (the skills the master serves for the agents on servers), or None."""
    payload = {
        "name": name, "description": description, "version": "1.0.0", "provider": {"organization": org},
        "defaultInputModes": ["application/json"], "defaultOutputModes": ["application/json"],
        "skills": [{"id": k, "name": k.replace("-", " ").title(), "description": (fn.__doc__ or k).strip()[:600],
                    "tags": ["master", "a2a-t"] + (["changes-network"] if getattr(fn, "changes_network", False)
                                                   else [])} for k, fn in handlers.items()],
        "capabilities": {"streaming": True, "pushNotifications": True, "extensions": [
            {"uri": f"{_EXT}/Task-T/v1", "description": "Structured queries (params)."},
            {"uri": f"{_EXT}/Notification-T/v1", "description": "Observations reported by peer agents."}]},
        "supportedInterfaces": [{"protocolBinding": TransportProtocol.HTTP_JSON.value,
                                 "protocolVersion": "1.0.0", "url": advertise}],
    }
    card = ParseDict(payload, AgentCard())

    class _Exec(AgentExecutor):
        async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
            skill_id, params, _ctx = _extract(context)
            tid = getattr(context, "task_id", None) or str(uuid.uuid4())
            cid = getattr(context, "context_id", None) or str(uuid.uuid4())
            task = Task(id=tid, context_id=cid, status=build_status(context_id=cid, task_id=tid,
                                                                    state=TaskState.TASK_STATE_SUBMITTED,
                                                                    text=f"{name} accepted '{skill_id}'"))
            context.current_task = Task(); context.current_task.CopyFrom(task)
            await event_queue.enqueue_event(task)
            fn = handlers.get(skill_id) or (resolve(skill_id) if resolve else None)
            if fn is None:
                await _status(context, event_queue, tid, cid, TaskState.TASK_STATE_REJECTED, f"unknown skill '{skill_id}'")
                return
            ok, approval = _authorized(context)
            if not ok:
                await _status(context, event_queue, tid, cid, TaskState.TASK_STATE_REJECTED,
                              "unauthenticated: agent token required")
                return
            from TossiANAF_core import config
            trace = _trace(context, f"{name}|{skill_id}|{tid[:8]}")

            def _call():
                with config.correlation(trace), config.approval(approval):     # the approval lives for this request only
                    return fn(params or {})
            try:
                out = await asyncio.to_thread(_call)
            except Exception as e:  # noqa: BLE001
                await _status(context, event_queue, tid, cid, TaskState.TASK_STATE_FAILED, f"skill error: {e}")
                return
            await _artifact(event_queue, tid, cid, out, last=True)
            await _status(context, event_queue, tid, cid, TaskState.TASK_STATE_COMPLETED, f"{skill_id} done")

        async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
            return None

    handler = DefaultRequestHandler(agent_executor=_Exec(), task_store=InMemoryTaskStore(), agent_card=card)
    app = Starlette(routes=[*create_agent_card_routes(card), *create_rest_routes(handler), _metrics_route()])
    body = {"agentCards": [MessageToDict(card)]}
    base = (f"http://{os.getenv('REGISTRY_CENTER_HOST', f'tossi-anaf-registry.{NS}')}"
            f":{os.getenv('REGISTRY_CENTER_PORT', '5000')}")
    def _upsert() -> None:
        for method, url in (("POST", f"{base}/rest/v1/registry-center/agent-cards"),
                            ("PUT", f"{base}/rest/v1/registry-center/agent-cards/{org}/{name}")):
            try:                                # create, then full-replace (a restart refreshes the skills)
                req = urllib.request.Request(url, json.dumps(body).encode(),
                                             {"Content-Type": "application/json", **registry_auth_headers()},
                                             method=method)
                urllib.request.urlopen(req, timeout=10).close()
            except Exception as e:  # noqa: BLE001
                print(f"[registry] {method} {name}: {e}")
    _upsert()
    _drop_former_cards(base, org, name)
    keep_registered(org, name, _upsert)
    print(f"{name} serving A2A-T on {advertise} — skills {list(handlers)}")
    uvicorn.run(app, host="0.0.0.0", port=port)


def _start_self_monitor(domain: Domain) -> None:
    """Optional per-agent CLOSED LOOP in-process (perceive -> diagnose -> remediate) on a timer.
    Used by the Infrastructure Agent so it CONTINUOUSLY watches node health from its own privileged
    pod and heals autonomously (recreate a wedged pod) or PROPOSES a node-wide action — instead of
    only reacting to a domain agent's delegation. Every action is still governed + reported to the
    portal. Runs as a daemon thread so it never blocks the A2A server."""
    import threading
    import time as _t
    interval = int(os.getenv("SELF_MONITOR_INTERVAL_S", "20"))   # perceive -> diagnose -> heal cadence: a live UE/gNB
    #                                        fault is NOTICED within ~one cycle, so detection is the dominant cost of
    #                                        the loop (operator 2026-10-01: "fault happens -> fixed" must be fast).
    #                                        20s leaves a safe margin over the ~12s datapath capture window.
    cooldown = int(os.getenv("SELF_MONITOR_COOLDOWN_S", "300"))

    # repairs run in WORKERS, never inside the loop (operator 2026-10-16: "why can't the agent handle things in
    # parallel?"): the loop perceives and dispatches every cycle; the main verdict and every OTHER measured root each
    # get a worker, up to PARALLEL at once — the master's lease still keeps two repairs off one object, and LLM time is
    # rationed by the master's investigation budget (a measured root needs no model at all)
    parallel = int(os.getenv("TOSSIANAF_AGENT_PARALLEL", "4"))
    lock = threading.Lock()
    inflight: dict[str, threading.Thread] = {}
    last: dict = {}

    def _work(diag, live: bool, facts: list | None = None) -> None:
        from TossiANAF_core import actgate, config, refs, remediation
        try:
            # the incident's references (check, spec, code, past fix) before any model time: the repair's prompt cites
            # them, the console shows them (operator 2026-10-17). The knowledge base can be slow: the repair waits for
            # them at most REFS_WAIT_S; later ones are still reported to the console
            def _refs_job():
                try:
                    rf = refs.compute(diag, domain, facts or [])
                    if rf:
                        diag.rca_struct = {**(diag.rca_struct or {}), "references": rf}
                    if rf and refs.changed(domain.name, diag, rf):     # report only a changed set (no repeated rows)
                        config.report_action("references", domain.name, f"{diag.fault_id}: {len(rf)} reference(s)",
                                             {"fault_id": diag.fault_id, "root": actgate.root_of(diag) or "",
                                              "references": refs.public(rf)})
                except Exception as e:  # noqa: BLE001 — references never block a repair
                    config.log("REFS", f"{domain.name} {diag.fault_id}: skipped ({type(e).__name__}: {str(e)[:100]})")
            jt = threading.Thread(target=_refs_job, daemon=True, name=f"refs-{diag.fault_id}"[:60])
            jt.start()
            jt.join(refs.WAIT_S)
            inv = (diag.rca_struct or {}).get("investigation") or {}
            with config.correlation(inv.get("key") or f"{domain.name}|{diag.fault_id}|{int(_t.time())}"), \
                    config.live_lane(live):          # a live / core fault's model calls: the pool's live lane
                res = remediation.remediate(diag, domain)
            config.log("SELF-MONITOR", f"{domain.name} {diag.fault_id}: "
                       f"resolved={res.resolved} escalate={res.escalate} — {res.reason[:160]}")
            if res.reason.startswith(("not acting", "deferred")):   # the gate held it: judge it afresh next cycle
                with lock:
                    last.pop(diag.fault_id, None)
                return
            kind = "auto-heal" if res.resolved else ("escalate" if res.escalate else "research")
            extra = {"fault_id": diag.fault_id, "resolved": res.resolved, "root": actgate.root_of(diag) or ""}
            if res.resolved:                          # what the verified fix confirms: the check, what it cited
                extra["confirmed_refs"] = refs.outcome(domain.name, diag)
            config.report_action(kind, domain.name, f"{diag.fault_id}: {res.reason[:160]}", extra)
        except Exception as e:  # noqa: BLE001 — one repair's error never stops the others
            print(f"[{domain.name}] repair worker {diag.fault_id}: {type(e).__name__}: {e}")

    def _dispatch(diag, lane: str, facts: list) -> bool:
        from TossiANAF_core import actgate, config, investigate
        from TossiANAF_core import episodes
        if episodes.suppressed(diag.fault_id or ""):
            return False                         # a remembered recovery covering it is being replayed right now
        if handover.may_act():
            return False                         # another copy of this agent acts (an update), or this one stops
        with lock:
            t = inflight.get(diag.fault_id)
            if t is not None and t.is_alive():
                return False                     # this fault is being worked already
            if sum(1 for x in inflight.values() if x.is_alive()) >= parallel:
                return False                     # every worker busy: next cycle
            if _t.time() - last.get(diag.fault_id, 0) <= cooldown:
                return False
            last[diag.fault_id] = _t.time()
            rid = actgate.root_of(diag)
            try:
                live = bool(rid) and investigate._priority(facts, rid, False) >= investigate.CORE_FN
            except Exception:  # noqa: BLE001
                live = False
            th = threading.Thread(target=_work, args=(diag, live, facts), daemon=True, name=f"repair-{diag.fault_id}"[:60])
            inflight[diag.fault_id] = th
        config.log("SELF-MONITOR", f"{domain.name} DETECTED {diag.fault_id} (conf={diag.confidence:.2f}) -> "
                                   f"autonomous remediate [{lane}]")
        config.report_action("detected", domain.name, f"{diag.fault_id} — {diag.root_cause}",
                             {"fault_id": diag.fault_id, "confidence": diag.confidence,
                              "severity": diag.alarm.get("perceivedSeverity", "?"), "root": rid or "",
                              "method": diag.method, "lane": lane,
                              "evidence": str((diag.evidence or [""])[0])[:300]})
        th.start()
        return True

    latest: dict = {"facts": []}            # the last cycle's facts: the sentinel's repairs are judged against them

    def _sentinel_loop() -> None:
        """Re-read the settings this agent measures directly every few seconds: a break is repaired at once, in the fast
        lane, instead of waiting for the full perception cycle (the repair's own gate and verification still apply)."""
        from TossiANAF_core import config, diagnosis
        every = float(os.getenv("TOSSIANAF_SENTINEL_S", "5"))
        while True:
            try:
                for f in domain.sentinel() or []:
                    facts = [x for x in latest["facts"] if x.get("id") != f["id"]] + [f]
                    d = diagnosis.measured_diagnosis(domain, facts, {"fact": f, "explains": []})
                    if _dispatch(d, "sentinel", facts):
                        config.log("SENTINEL", f"{domain.name}: {f['id']} broke — repair dispatched without waiting "
                                               f"for the perception cycle: {str(f.get('evidence'))[:160]}")
            except Exception as e:  # noqa: BLE001 — a bad read never stops the sentinel
                print(f"[{domain.name}] sentinel error: {type(e).__name__}: {e}")
            _t.sleep(every)

    urgent_s = int(os.getenv("TOSSIANAF_URGENT_INTERVAL_S", "10"))
    pace: dict = {"urgent": False}

    def _episode(facts: list) -> None:
        """The outage as one linked episode (TossiANAF_core.episodes): remembered when the service comes back, replayed
        at once — through the gateway — when it recurs while the service is down."""
        from TossiANAF_core import episodes, service_truth
        try:
            sv = service_truth.serving_now() or {}
            served = sv.get("serving") if sv else None
            # the cadence follows the situation: an outage (or this agent's own function / path checks failing) is
            # perceived every few seconds, a healthy network at the configured pace (live 2026-10-22: 45-150 s cycles
            # were most of a PFCP outage's time between 'detected' and 'repaired')
            pace["urgent"] = served is False or bool(episodes.signature(facts))
            episodes.track(domain.name, facts, served)
            if served is False and not handover.may_act():
                rec = episodes.match(facts)
                if rec:
                    threading.Thread(target=episodes.replay, args=(rec, domain), daemon=True,
                                     name=f"episode-{rec['key']}").start()
        except Exception as e:  # noqa: BLE001 — the episode layer never stops the loop
            print(f"[{domain.name}] episode layer: {type(e).__name__}: {e}")

    def _loop() -> None:
        from TossiANAF_core import config, diagnosis, memory, remediation
        memory.purge_untyped_learned()           # shell-era "fixes" are never replayed
        from TossiANAF_core.perception import perceive
        while True:
            try:
                s = perceive(domain, deep=True)
                latest["facts"] = s.facts
                _episode(s.facts)
                diag = diagnosis.diagnose(s, domain)
                # every cycle, report health (active fault id, or null when healthy) so the portal
                # auto-clears this agent's stale approvals/handoffs once the condition self-heals.
                config.report_action("health", domain.name, "", {"fault_id": diag.fault_id})
                researching = f"{domain.name}:{diag.fault_id}" in getattr(remediation, "_active_research", ())
                from TossiANAF_core import actgate
                main_root = actgate.root_of(diag) or (diag.fault_id or "").removeprefix("fact:")
                if diag.fault_id and researching:
                    # the SAME fault is already being worked (single-flight research) — let that research continue
                    config.log("SELF-MONITOR", f"{domain.name} {diag.fault_id}: still under active research "
                               f"— not re-reporting / not starting another session")
                elif diag.fault_id:
                    wait = diagnosis.awaiting_diagnosis(diag, domain)
                    if wait:                     # diagnose clearly first, then act
                        config.log("SELF-MONITOR", f"{domain.name} {diag.fault_id}: not acting yet — {wait}")
                    else:
                        _dispatch(diag, "main", s.facts)
                # the fast lane: every OTHER measured root at once, each in its own worker (no model needed) — and the
                # proven lane: every other root whose parallel investigation is proven
                for d2 in diagnosis.measured_roots(s, domain, skip={main_root}):
                    _dispatch(d2, "measured", s.facts)
                for d2 in diagnosis.proven_roots(s, domain, skip={main_root}):
                    _dispatch(d2, "proven", s.facts)
            except Exception as e:  # noqa: BLE001 — one bad cycle must not kill the loop
                print(f"[{domain.name}] self-monitor error: {type(e).__name__}: {e}")
            handover.mark_ready()                # one full cycle perceived (or failed): Ready from here on
            _t.sleep(min(interval, urgent_s) if pace["urgent"] else interval)

    threading.Thread(target=_loop, daemon=True, name="self-monitor").start()
    if getattr(domain, "sentinel", None):
        threading.Thread(target=_sentinel_loop, daemon=True, name="sentinel").start()
    print(f"[{domain.name}] self-monitor closed loop started (every {interval}s)")
