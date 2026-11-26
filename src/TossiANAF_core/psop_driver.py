# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
psop_driver.py — drive the self-healing PSOP over A2A-T (the TossiANAF workflow engine).

The closed loop does NOT call diagnose/remediate in-process. It builds a linear PSOP
(diagnose-core -> remediate -> verify-core on the target leaf agent) and runs it through
``workflow_engine.execute_psop``, which invokes each agent skill over A2A-T (Task-T) and streams
Notification-T back. This is the ecosystem-native path — no in-process shortcut.

  * on_task     : returns MessageContent whose metadata carries {"skillId": <skill>}; the engine
                  forwards message metadata to the agent, whose server._extract dispatches the skill.
  * on_route    : linear PSOP uses unconditional edges, so this is never invoked.
  * on_negotiation: a REQUIRED negotiation means the guardian wants human sign-off -> stop
                  (the autonomous loop escalates rather than auto-approving a risky action).
"""
from __future__ import annotations

import json
import os
import re
import time

from a2a.types import Part
from workflow_engine import DefaultControlPoint, EventType, RegistryClient, execute_psop
from workflow_engine.core.models import MessageContent, NegotiationReply
from TossiANAF_core.names import NS, STATE_DIR

REGISTRY_URL = os.getenv("WFE_REGISTRY_URL", f"http://tossi-anaf-registry.{NS}:5000")
# the record of each repair run the master drives (an incident's repair): on the agents' state volume, so a restarted
# master that drives the same run again gets the finished answer back instead of repairing twice
RECORD_DIR = os.getenv("TOSSIANAF_RUN_RECORDS", f"{STATE_DIR}/wfe-runs")
_RUN_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
# failures that must never be sent again: the agent refused it, or the caller is not allowed to (anything else that
# fails, a failed task, a timeout, a lost connection, an HTTP 5xx, is tried again under the run's retry policy)
_FINAL = re.compile(r"reject|negotiation|permission[\s_-]*denied|access[\s_-]*denied|forbidden|unauthori[sz]ed|"
                    r"auth\w*[\s_-]*(?:required|failed|denied|invalid|missing)|(?:invalid|expired|missing|bad)[\s_-]*"
                    r"(?:token|credentials?)|\bHTTP (?:Error )?4(?!08|25|29)\d\d\b", re.I)


def _run_path(run_id: str) -> str:
    if not _RUN_ID.fullmatch(run_id or ""):
        raise ValueError(f"not a run id: {run_id!r}")
    return os.path.join(RECORD_DIR, f"{run_id}.json")


def load_run(run_id: str) -> dict | None:
    """The record of one repair run (what was asked, every attempt, the answer), or None."""
    try:
        with open(_run_path(run_id)) as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        if isinstance(e, ValueError) and not isinstance(e, json.JSONDecodeError):
            raise
        return None


def _save_run(rec: dict) -> None:
    os.makedirs(RECORD_DIR, exist_ok=True)
    path = _run_path(rec["run_id"])
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w") as f:
        json.dump(rec, f, default=str)
    os.replace(tmp, path)                       # a reader never sees half a record


def retryable(error: str | None) -> bool:
    return bool(error) and not _FINAL.search(error)


def _step(name: str, agent: str, skill: str, desc: str, nxt: str | None) -> dict:
    return {"name": name, "type": "AllSuccess", "layer": 0,
            "subtasks": [{"description": desc, "agent": agent, "skill": skill}],
            "next": ([{"step": nxt, "condition": ""}] if nxt else [])}


def build_psop(target_agent: str, fault_id: str) -> dict:
    return {"name": f"heal-{fault_id}",
            "description": f"A2A-T self-heal for {fault_id} on {target_agent}",
            "user_intent": f"heal {fault_id} on {target_agent}",
            "steps": [_step("s1", target_agent, "diagnose-core", "diagnose the active fault from live signals", "s2"),
                      _step("s2", target_agent, "remediate", "apply the proven runbook (guardian-gated + verified)", "s3"),
                      _step("s3", target_agent, "verify-core", "independently verify recovery", None)]}


def build_diagnose_psop(target_agent: str) -> dict:
    """A read-only PLAN that actually runs: perceive + diagnose the target leaf agent over A2A-T and
    return the findings (fault, RCA, next step). Used to EXECUTE an operator intent for real."""
    return {"name": f"diagnose-{target_agent}",
            "description": f"A2A-T diagnosis of {target_agent} from live signals",
            "user_intent": f"diagnose {target_agent}",
            "steps": [_step("s1", target_agent, "diagnose-core",
                            "perceive live signals and root-cause the active fault", None)]}


def _meta(skill: str, params: dict | None = None) -> dict:
    """Task-T metadata: the skill, its params, and the credentials — the agent token, and the operator approval
    when this call serves an approved request. Credentials ride in metadata only (params and text get logged)."""
    from TossiANAF_core import config
    md: dict = {"skillId": skill}
    if params is not None:
        md["params"] = params
    if config.AGENT_TOKEN:
        md["auth"] = config.AGENT_TOKEN
    if config.current_approval():
        md["approval"] = config.current_approval()
    if config.current_corr():                   # the trace id: the peer logs this work under the same id
        md["corr"] = config.current_corr()
    return md


class HealControlPoint(DefaultControlPoint):
    async def on_task(self, request):  # noqa: D401
        return MessageContent(parts=(Part(text=f"{request.step_name}: {request.skill}"),),
                              metadata=_meta(request.skill))

    async def on_negotiation(self, request):
        return NegotiationReply.stop("autonomous", "human approval required; escalating to NOC")


class QueryControlPoint(HealControlPoint):
    """Carries a free-form operator question into the skill call as JSON params (server._extract
    parses a JSON message body into skill params), so the 'investigate' skill can answer it."""
    def __init__(self, question: str) -> None:
        self._q = question or ""

    async def on_task(self, request):  # noqa: D401
        # server._extract reads skill params from message METADATA (md["params"]), not the text part.
        return MessageContent(parts=(Part(text=self._q or request.skill),),
                              metadata=_meta(request.skill, {"question": self._q, "intent": self._q}))


class ActionControlPoint(HealControlPoint):
    """Carries an EXACT, operator-approved action ({action, args}) into the skill call — so the
    portal Approve button runs the precise action, with NO LLM re-planning."""
    def __init__(self, action: str, args: dict | None = None, request: str = "") -> None:
        self._action, self._args, self._req = action, args or {}, request

    async def on_task(self, request):  # noqa: D401
        return MessageContent(parts=(Part(text=self._req or self._action),),
                              metadata=_meta(request.skill, {"action": self._action, "args": self._args,
                                                             "request": self._req, "intent": self._req}))


class ParamsControlPoint(HealControlPoint):
    """Carries STRUCTURED params (a query, a proven diagnosis) into the peer's skill call as Task-T params."""
    def __init__(self, params: dict) -> None:
        self._p = params or {}

    async def on_task(self, request):  # noqa: D401
        import json
        return MessageContent(parts=(Part(text=json.dumps(self._p, default=str)[:1500]),),
                              metadata=_meta(request.skill, json.loads(json.dumps(self._p, default=str))))


async def call_skill(agent: str, skill: str, params: dict, on_event=None) -> dict:
    """Agent-to-agent over A2A-T: invoke ONE skill of a peer (Task-T) with structured params; Notification-T
    progress streams to on_event. -> the PSOP outcome ({steps: [{outputs}], error})."""
    psop = {"name": f"{skill}-{agent}", "description": f"A2A-T {skill} on {agent}", "user_intent": f"{skill} on {agent}",
            "steps": [_step("s1", agent, skill, f"{skill} requested by a peer agent", None)]}
    outcome = await run_psop_a2at(psop, f"{skill} on {agent}", on_event, control_point=ParamsControlPoint(params))
    outcome.update({"agent": agent, "skill": skill, "path": "a2a-t"})
    return outcome


def call(agent: str, skill: str, params: dict, timeout_s: int = 60) -> dict | None:
    """Synchronous A2A-T skill call from agent code (any thread). -> the peer's outputs, or None when the peer
    could not be reached (the caller decides what 'unknown' means — never treated as a yes)."""
    import asyncio
    import concurrent.futures
    from TossiANAF_core import config
    corr = config.current_corr()

    def _go():
        with config.correlation(corr):          # a new thread starts with no trace id: carry the caller's
            return asyncio.run(asyncio.wait_for(call_skill(agent, skill, params), timeout_s))
    try:
        with concurrent.futures.ThreadPoolExecutor(1) as ex:
            out = ex.submit(_go).result(timeout_s + 5)
    except Exception:  # noqa: BLE001
        return None
    if out.get("error"):
        return None
    return _result(out)


def _result(outcome: dict) -> dict | None:
    """The peer's answer in an outcome: the last step's outputs (the engine returns the task's artifacts: the last
    dict among them is the result)."""
    if not outcome.get("steps"):
        return None
    res = outcome["steps"][-1].get("outputs")
    if isinstance(res, list):
        res = next((x for x in reversed(res) if isinstance(x, dict)), None)
    return res if isinstance(res, dict) else None


def restorable(rec: dict | None) -> bool:
    """A finished run whose answer stands: it resolved, or it may have changed the network (never repeated). A run that
    DECLINED without changing anything ("not acting: ...") is asked again on today's facts (live 2026-11-14: a refusal
    an old executor gave on the facts of a rollout replayed for two hours after both master restarts; the repair it
    blocked was never asked again)."""
    if not rec or not rec.get("completed") or rec.get("error"):
        return False
    out = rec.get("outputs") or {}
    declined = (not out.get("resolved") and str(out.get("reason") or "").startswith("not acting")
                and not out.get("actions") and not out.get("applied"))
    return not declined


def drive(agent: str, skill: str, params: dict, run_id: str, retry: dict | None = None,
          timeout_s: int = 900, alive=None) -> dict:
    """ONE recorded, resumable, retried skill run — how the master drives an incident's repair. The same run_id
    resumes: a step that already completed is restored, not repeated (a restarted master never repairs twice).
    `alive()` -> False when the executor restarted since the run began: it no longer holds the run, whose stream goes
    silent instead of failing — the wait ends at once (live 2026-10-16: a roll replaced the executor 13 s after a
    session repair was handed to it; the master waited out its 900 s and two UEs stayed without data 15 min longer).
    -> {"outputs", "completed", "error", "run_id", "retries", "restored"}"""
    import asyncio
    rec = load_run(run_id)
    if restorable(rec):                                           # finished before: its answer, never a 2nd repair
        return {"outputs": rec.get("outputs"), "completed": True, "error": None, "run_id": run_id, "retries": 0,
                "restored": 1}
    psop = {"name": f"{skill}-{agent}", "description": f"A2A-T {skill} on {agent} ({run_id})",
            "user_intent": f"{skill} on {agent}",
            "steps": [_step("s1", agent, skill, f"{skill} driven by the master for {run_id}", None)]}
    pol = retry or {}
    tries, wait = max(1, int(pol.get("max_attempts") or 1)), float(pol.get("backoff_s") or 0)
    rec = rec or {"run_id": run_id, "agent": agent, "skill": skill, "attempts": []}

    from TossiANAF_core import config
    corr = config.current_corr() or run_id

    def _go():
        nonlocal wait
        out: dict = {}
        with config.correlation(corr):
            for n in range(tries):
                rec["attempts"].append({"at": time.time()})
                _save_run(rec)
                out = asyncio.run(asyncio.wait_for(run_psop_a2at(psop, f"{skill} on {agent}",
                                                                 control_point=ParamsControlPoint(params)), timeout_s))
                rec["attempts"][-1].update(error=out.get("error"), completed=out.get("completed"))
                if out.get("completed") and not out.get("error"):
                    rec.update(completed=True, error=None, outputs=_result(out))
                    _save_run(rec)
                    return {**out, "retries": n}
                if n + 1 >= tries or not retryable(out.get("error")):
                    break
                time.sleep(wait)
                wait *= float(pol.get("backoff_multiplier") or 1)
            rec.update(completed=False, error=out.get("error"))
            _save_run(rec)
            return {**out, "retries": len(rec["attempts"]) - 1}
    import threading
    import time as _t
    box: dict = {}

    def _run():
        try:
            box["out"] = _go()
        except Exception as e:  # noqa: BLE001
            box["out"] = {"steps": [], "completed": False, "error": f"{type(e).__name__}: {e}"}
    # a daemon thread: a run abandoned on a silent stream never holds the master (nor its exit)
    th = threading.Thread(target=_run, daemon=True, name=f"drive-{run_id}")
    th.start()
    deadline = _t.time() + timeout_s + 5
    while th.is_alive():
        th.join(5)
        if not th.is_alive():
            break
        if alive is not None and not alive():
            box["out"] = {"steps": [], "completed": False, "error": f"executor-restarted: {agent} restarted while it "
                                                                   f"held this run — it no longer has it"}
            break
        if _t.time() > deadline:
            box["out"] = {"steps": [], "completed": False, "error": f"TimeoutError: no answer from {agent} in {timeout_s}s"}
            break
    out = box.get("out") or {"steps": [], "completed": False, "error": "no outcome"}
    return {"outputs": None if out.get("error") else _result(out), "completed": out.get("completed"),
            "error": out.get("error"), "run_id": run_id, "retries": out.get("retries", 0),
            "restored": out.get("restored", 0)}


def _etype(ev: dict) -> str:
    t = ev.get("type")
    return getattr(t, "value", t)  # accept enum or raw string


async def run_psop_a2at(psop: dict, runtime_intent: str, on_event=None, control_point=None) -> dict:
    """Execute ANY PSOP over A2A-T (invokes each subtask's skill on its agent via Task-T). Calls
    on_event(event_type, data) per streamed event so the caller can surface live progress. Returns
    a structured outcome with per-step outputs."""
    outcome: dict = {"steps": [], "completed": False, "error": None, "retries": 0, "restored": 0}
    try:
        cards = await RegistryClient(url=REGISTRY_URL).fetch_agent_cards()
        async for ev in execute_psop(psop=psop, agent_cards=cards,
                                     control_point=control_point or HealControlPoint(),
                                     runtime_intent=runtime_intent, ssl_verify=False):
            et = _etype(ev)
            data = ev.get("data", {}) or {}
            if on_event is not None:
                try:
                    on_event(et, data)
                except Exception:  # noqa: BLE001 — a logging callback must never break execution
                    pass
            if et == "task_response":
                outcome["steps"].append({"agent": data.get("agent"), "skill": data.get("skill"),
                                         "outputs": data.get("outputs")})
            elif et in ("complete", "workflow_complete"):
                outcome["completed"] = True
            elif et == "error":
                outcome["error"] = data.get("error") or str(data)
    except Exception as e:  # noqa: BLE001
        outcome["error"] = f"{type(e).__name__}: {e}"
    return outcome


async def heal_via_a2at(fault_id: str, target_agent: str, on_event=None) -> dict:
    """Run the heal PSOP (diagnose->remediate->verify) against the target leaf agent over A2A-T."""
    outcome = await run_psop_a2at(build_psop(target_agent, fault_id),
                                  f"heal {fault_id} on {target_agent}", on_event)
    outcome.update({"fault_id": fault_id, "agent": target_agent, "path": "a2a-t"})
    return outcome


async def diagnose_via_a2at(target_agent: str, on_event=None) -> dict:
    """Run a read-only diagnose PSOP against the target leaf agent over A2A-T; returns findings."""
    outcome = await run_psop_a2at(build_diagnose_psop(target_agent),
                                  f"diagnose {target_agent}", on_event)
    outcome.update({"agent": target_agent, "path": "a2a-t"})
    return outcome


def build_investigate_psop(target_agent: str) -> dict:
    """A one-step plan that runs the 'investigate' skill: the agent perceives live telemetry and the
    reasoning LLM answers the operator's free-form question, grounded in the real values."""
    return {"name": f"investigate-{target_agent}",
            "description": f"A2A-T free-form investigation of {target_agent}",
            "user_intent": f"investigate {target_agent}",
            "steps": [_step("s1", target_agent, "investigate",
                            "answer the operator's question from live telemetry", None)]}


async def investigate_via_a2at(target_agent: str, question: str, on_event=None) -> dict:
    """Ask the target leaf agent a free-form question; the agent answers it grounded in live
    telemetry via the reasoning LLM (returns the answer + any known-fault hint)."""
    outcome = await run_psop_a2at(build_investigate_psop(target_agent),
                                  question or f"investigate {target_agent}", on_event,
                                  control_point=QueryControlPoint(question))
    outcome.update({"agent": target_agent, "path": "a2a-t"})
    return outcome


def build_execute_psop(target_agent: str) -> dict:
    """A one-step plan that runs the 'execute' skill: actuate an operator-requested change on the
    target agent via the vetted guarded primitives."""
    return {"name": f"execute-{target_agent}",
            "description": f"A2A-T operator-requested actuation on {target_agent}",
            "user_intent": f"execute change on {target_agent}",
            "steps": [_step("s1", target_agent, "execute",
                            "actuate the operator-requested change via guarded primitives", None)]}


async def execute_via_a2at(target_agent: str, request: str, on_event=None) -> dict:
    """Run an operator-requested (UI-approved) change on the target leaf agent over A2A-T."""
    outcome = await run_psop_a2at(build_execute_psop(target_agent),
                                  request or f"execute on {target_agent}", on_event,
                                  control_point=QueryControlPoint(request))
    outcome.update({"agent": target_agent, "path": "a2a-t"})
    return outcome


async def execute_action_via_a2at(target_agent: str, action: str, args: dict, request: str = "",
                                  on_event=None) -> dict:
    """Run an EXACT operator-APPROVED action on the target agent over A2A-T (no LLM re-planning)."""
    outcome = await run_psop_a2at(build_execute_psop(target_agent),
                                  request or f"approved {action} on {target_agent}", on_event,
                                  control_point=ActionControlPoint(action, args, request))
    outcome.update({"agent": target_agent, "path": "a2a-t-approved"})
    return outcome


INFRA_AGENT = os.getenv("INFRA_AGENT_NAME", "infra-agent")


def build_delegation_psop(agent: str, request: str) -> dict:
    """Delegate a fault to ANY peer agent (the delegating agent's LLM chose the target by attribution).
    The receiving agent runs its 'remediate' skill: it VERIFIES the problem from ITS OWN live state and
    reasons with its OWN LLM + tools before acting — no hearsay, no cross-agent hardcoding."""
    return {"name": f"delegate-{agent}",
            "description": f"A2A-T delegation of a fault to {agent} (attribution decided by the LLM)",
            "user_intent": request,
            "steps": [_step("s1", agent, "remediate",
                            "verify + heal the delegated fault in your own scope", None)]}


async def delegate_to_agent(agent: str, request: str, on_event=None) -> dict:
    """A domain agent hands a fault to a peer agent (chosen by its LLM) over A2A-T, carrying its
    evidence + RCA. The receiving agent re-verifies from its own live state before acting."""
    outcome = await run_psop_a2at(build_delegation_psop(agent, request),
                                  request or f"handle delegated fault ({agent})",
                                  on_event, control_point=QueryControlPoint(request))
    outcome.update({"agent": agent, "path": "a2a-t-delegation"})
    return outcome


# --- the A2A-T HANDOFF extension: capability routing lives HERE, not in domain remediation -------- #
# A domain agent declares only WHAT it is handing off (a fault it mis-scoped, or a goal it lacks the
# privilege to reach) + the target peer. This layer maps that WORK-KIND to the receiving agent's
# advertised capability/skill: a GOAL runs the peer's goal-driven 'execute'; a FAULT runs 'remediate'.
# Callers never name a skill — that keeps A2A-T capability negotiation out of business logic.
_KIND_SKILL = {"goal": "execute", "fault": "remediate"}


async def handoff_to_agent(agent: str, request: str, kind: str = "fault", on_event=None) -> dict:
    """A2A-T inter-agent handoff. `kind` ∈ {'fault','goal'}; this layer resolves it to the peer's
    capability. The receiving agent always re-verifies/plans from ITS OWN live state + LLM."""
    if _KIND_SKILL.get(kind, "remediate") == "execute":
        outcome = await execute_via_a2at(agent, request, on_event)
    else:
        outcome = await delegate_to_agent(agent, request, on_event)
    outcome["handoff_kind"] = kind
    return outcome


# back-compat: infra delegation is just delegation to the infra agent
def build_infra_psop(request: str) -> dict:
    return build_delegation_psop(INFRA_AGENT, request)


async def delegate_to_infra(request: str, on_event=None) -> dict:
    return await delegate_to_agent(INFRA_AGENT, request, on_event)


def summarize(outcome: dict) -> tuple[bool, str]:
    """(resolved, human_text) from the PSOP responses — reads the verify/remediate outputs."""
    if outcome.get("error"):
        return False, f"A2A-T heal error: {outcome['error']}"
    resolved = False
    for s in outcome.get("steps", []):
        out = s.get("outputs") or {}
        for o in (out if isinstance(out, list) else [out]):     # the engine may return the artifacts as a list
            if isinstance(o, dict) and o.get("resolved") is True:
                resolved = True
    return resolved, ("A2A-T heal RESOLVED" if resolved
                      else "A2A-T heal did not resolve (escalate with evidence)")
