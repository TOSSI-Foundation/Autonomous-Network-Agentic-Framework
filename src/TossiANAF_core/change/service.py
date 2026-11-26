# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
service.py — the Change Engine inside an executor agent (design §10.4, §11.2).

One engine per executor process (its own TxnStore), the adapters this executor runs, resume at start (§7.7), and the
skill handlers behind plan-change v2 / execute v2 / change-status / cancel-change. A change is planned from typed
changes (the LLM planner of Phase 1 produces them from an intent); execute runs in the background by default and
returns the transaction id at once — the dashboard and the Orchestration Center follow it by id, so no step timeout
ever cuts a change in half.

Approval (Authorization-T): a plan whose class needs an operator is executed only with the operator token on the
request AND the fingerprint of the plan the operator saw; the approval is bound to that fingerprint.
"""
from __future__ import annotations

import os
import threading
import time

from TossiANAF_core import config
from TossiANAF_core.change.model import (
    TERMINAL,
    Approval,
    Change,
    ChangeError,
    ChangePlan,
    Expectation,
    NotFound,
    Txn,
    TxnState,
    decode,
    local_target,
)
from TossiANAF_core.change.registry import REGISTRY

ENABLED = os.getenv("TOSSIANAF_CHANGE_ENGINE", "on").lower() in ("on", "1", "true", "yes")
FAKE = os.getenv("TOSSIANAF_CHANGE_FAKE", "off").lower() in ("on", "1", "true", "yes")   # demo adapter (in memory)
PRUNE_S = 86400

_LOCK = threading.Lock()
_STATE: dict = {"engine": None, "started": False, "fake": None}


def is_executor(agent: str) -> bool:
    return ENABLED and agent in config.EXECUTORS


def engine():
    """The process's engine, built on first use (its adapters registered)."""
    with _LOCK:
        if _STATE["engine"] is None:
            from TossiANAF_core.change.engine import Engine
            from TossiANAF_core.change.store import TxnStore
            _register_adapters()
            _STATE["engine"] = Engine(TxnStore(), REGISTRY)
        return _STATE["engine"]


def _register_adapters() -> None:
    """The adapters this executor runs: `deploy` (Helm releases of the charts the site lists in TOSSIANAF_CHARTS, each
    described by its <tag>.yaml, names.TAG) on the executor with host access, and the in-memory demo adapter (knob)."""
    from TossiANAF_core.change.adapters import helm
    # always on an executor: the Helm adapter FINDS the charts on its host (helm.discovered_charts) — registered only
    # when TOSSIANAF_CHARTS was set, a server without that setting had no Change Engine at all (live 2026-10-28: "no
    # adapter here holds the configuration of ocudu-cu" on three, whose chart and catalog were there all along)
    if "deploy" not in REGISTRY.names():
        REGISTRY.register("deploy", lambda target: helm.HelmAdapter(target), role=os.getenv("AGENT_NAME", "agent"))
    if "host" not in REGISTRY.names():      # what those workloads need from the server
        from TossiANAF_core.change.adapters import host
        REGISTRY.register("host", lambda target: host.HostAdapter(target), role=os.getenv("AGENT_NAME", "agent"))
    if "clone" not in REGISTRY.names():     # TossiANAF's clones of those charts' workloads
        from TossiANAF_core.change.adapters import clone
        REGISTRY.register("clone", lambda target: clone.CloneAdapter(target), role=os.getenv("AGENT_NAME", "agent"))
    if FAKE and "fake" not in REGISTRY.names():
        from TossiANAF_core.change.adapters.fake import FakeAdapter, FakeSystem
        system = _STATE["fake"] = FakeSystem()
        system.seed(_fake_ref("Group", "demo"), {"name": "demo", "members": 1, "qos": {"mbr": 100}})
        REGISTRY.register("fake", lambda target: FakeAdapter(target, system), role=os.getenv("AGENT_NAME", "agent"))


def _fake_ref(kind: str, name: str):
    from TossiANAF_core.change.model import ResourceRef
    return ResourceRef(target=local_target("fake"), adapter="fake", kind=kind, name=name)


def start(agent: str) -> None:
    """At executor start: finish what the last process left (resume or roll back), then prune old records daily."""
    if not is_executor(agent):
        return
    with _LOCK:
        if _STATE["started"]:
            return
        _STATE["started"] = True

    def _run():
        from TossiANAF_core import handover
        # during an update the old copy may still run its transaction: resume only once this copy may act (it then
        # finds what the old copy finished, finished)
        if handover.wait_to_act(None, every_s=2.0):
            return                                       # this copy stopped before it could act: the next one resumes
        try:
            done = engine().resume_all()
            if done:
                config.log("CHANGE", f"resumed {len(done)} unfinished transaction(s): " + ", ".join(
                    f"{t.id} -> {t.state.value}" for t in done))
        except Exception as e:  # noqa: BLE001 — never block the agent; the records stay for the next start
            config.log("ERROR", f"change resume failed: {type(e).__name__}: {e}")
        while True:
            time.sleep(PRUNE_S)
            try:
                engine().store.prune()
            except Exception:  # noqa: BLE001
                pass
    threading.Thread(target=_run, name="change-resume", daemon=True).start()


# ---- skill handlers -------------------------------------------------------------------------------------------------
def handles(params: dict) -> bool:
    """A v2 call: typed changes, a confirmed reading (the planner makes the changes), or a plan / transaction id.
    Anything else is the legacy free-form path. (Live 2026-10-18: the reading shape was missing here, so a confirmed
    reading went to the legacy dry-run planner for 10 minutes and never reached the Change Engine.)"""
    return isinstance(params, dict) and (any(k in params for k in ("changes", "plan_id", "txn_id"))
                                         or isinstance(params.get("reading"), dict))


def _operator(params: dict) -> str:
    who = config.operator_identity(config.current_approval()) if config.current_approval() else None
    return who or str(params.get("by") or params.get("operator") or "operator")[:80]


def stacks() -> list[str]:
    """The stacks this executor can change locally: those of the charts it knows (and the demo one)."""
    out = set()
    try:
        from TossiANAF_core.change.adapters import helm
        ad = helm.HelmAdapter(local_target("any"))
        for chart in ad.charts:
            st = (ad.catalog(chart) or {}).get("stack")
            if st:
                out.add(str(st))
    except Exception:  # noqa: BLE001
        pass
    if FAKE:
        out.add("fake")
    return sorted(out)


def _profiles(params: dict) -> dict[str, dict]:
    return {str(p.get("name")): p for p in params.get("profiles") or [] if isinstance(p, dict) and p.get("name")}


def plan_change(params: dict) -> dict:
    """{changes: [Change], expectations?, intent, accept_disruption?, references?} (typed)
    | {intent, reading, answers, profiles} (a confirmed reading: the planner makes the typed changes)
    | {plan_id, answers: {question id: answer}, profiles?} -> the plan (never writes)."""
    from TossiANAF_core.change import planner
    eng = engine()
    if params.get("reading") is not None and not params.get("plan_id"):
        p, why = planner.plan(eng, str(params.get("intent") or ""), dict(params["reading"]),
                              dict(params.get("answers") or {}), _operator(params), _profiles(params), stacks())
        if p is None:
            return {"handled": False, "why": why, "answer": f"not planned here: {why}"}
        return {**eng.plan_summary(p), "plan_id": p.id, "state": p.verdict, "handled": True, "answer": plan_text(p)}
    if params.get("plan_id") and params.get("answers") is not None:
        old = eng.store.plan(str(params["plan_id"]))
        answers = dict(params["answers"])
        ctx = next((r for r in old.references if r.get("kind") == "planner"), None)
        own = ("accept-disruption", "accept-risks")      # the engine's own questions; the rest are the planner's
        mine = {q["id"] for q in old.questions if q.get("id") not in own}
        if ctx and mine & set(answers):                  # the planner asked: plan again with the answers
            merged = {**(ctx.get("answers") or {}), **{k: v for k, v in answers.items() if k not in own}}
            p, why = planner.plan(eng, ctx["restated"], ctx["reading"], merged, old.operator, _profiles(params),
                                  stacks())
            if p is None:
                raise ChangeError(f"could not plan it again: {why}")
            mine_now = {k: answers[k] for k in own if k in answers and any(q.get("id") == k for q in p.questions)}
            if mine_now:
                p = eng.answer(p.id, mine_now)
        else:
            p = eng.answer(old.id, answers)
    else:
        raw = params.get("changes")
        if not isinstance(raw, list) or not raw:
            raise ChangeError("plan-change needs 'changes': a non-empty list of typed changes")
        try:
            changes = [decode(Change, c) for c in raw]
            exps = [decode(Expectation, e) for e in params.get("expectations") or []]
        except (TypeError, ValueError, KeyError) as e:
            raise ChangeError(f"the changes are not well formed: {e}") from e
        p = eng.plan(str(params.get("intent") or params.get("request") or "operator change")[:2000],
                     _operator(params), changes, expectations=exps,
                     accept_disruption=str(params.get("accept_disruption") or "none"),
                     references=params.get("references") or [])
    return {**eng.plan_summary(p), "plan_id": p.id, "state": p.verdict, "answer": plan_text(p)}


def execute(params: dict) -> dict:
    """{plan_id, approve?: true, fingerprint?, wait?: false} | {txn_id} (resume a paused / waiting one)."""
    eng = engine()
    txn_id = str(params.get("txn_id") or "")
    plan_id = str(params.get("plan_id") or "")
    if txn_id and not plan_id:
        plan_id = eng.store.txn(txn_id).plan_id
    plan = eng.store.plan(plan_id)
    approval = None
    if params.get("approve"):
        who = config.operator_identity(config.current_approval()) if config.current_approval() else None
        if not who:
            raise ChangeError("an approval needs the operator's token on the request")
        if who == "operator" and params.get("by"):          # the master names the person behind the shared token
            who = str(params["by"])[:80]
        if str(params.get("fingerprint") or "") != plan.fingerprint:
            raise ChangeError("the approval names a different plan than the one stored (re-plan and approve again)")
        approval = Approval(fingerprint=plan.fingerprint, by=who, at=time.time(), note=str(params.get("note") or ""))
    txn = eng.store.txn(txn_id) if txn_id else eng.begin(plan.id, approval)

    def run() -> Txn:                                             # a waiting or paused one continues where it is
        return eng.execute(plan.id, approval=approval, resume_txn=txn.id)
    if params.get("wait"):
        txn = run()
        return txn_result(eng, plan, txn)

    token = config.current_approval()                     # the operator's approval travels with the run

    def _bg():
        with config.correlation(plan.trace_id or txn.id), config.approval(token):
            try:
                run()
            except Exception as e:  # noqa: BLE001 — the engine records every outcome; this is a last resort
                config.log("ERROR", f"change {txn.id}: {type(e).__name__}: {e}")
    threading.Thread(target=_bg, name=f"change-{txn.id}", daemon=True).start()
    return {**eng.txn_summary(txn), "txn_id": txn.id, "plan_id": plan.id, "resolved": False, "running": True,
            "answer": f"{txn.id} started for {plan.id}: follow it with change-status"}


def status(params: dict) -> dict:
    eng = engine()
    if params.get("txn_id"):
        txn = eng.store.txn(str(params["txn_id"]))
        plan = eng.store.plan(txn.plan_id)
        return {**txn_result(eng, plan, txn), "events": eng.store.events(txn.id, int(params.get("after") or 0))}
    if params.get("plan_id"):
        plan = eng.store.plan(str(params["plan_id"]))
        txns = eng.store.txns(plan_id=plan.id, limit=5)
        return {**eng.plan_summary(plan), "transactions": [eng.txn_summary(t) for t in txns], "answer": plan_text(plan)}
    raise NotFound("change-status needs a txn_id or a plan_id")


def cancel(params: dict) -> dict:
    eng = engine()
    txn = eng.cancel(str(params.get("txn_id") or ""), _operator(params))
    return {**eng.txn_summary(txn), "answer": f"{txn.id}: {txn.state.value}"}


# ---- people-facing text -------------------------------------------------------------------------------------------
def plan_text(p: ChangePlan) -> str:
    if p.verdict == "refused":
        return f"Not possible as asked: {p.refusal.get('message', p.refusal.get('reason', ''))}"[:900]
    notes = "".join(f" ({r['text']})" for r in p.references if r.get("kind") == "note" and r.get("text"))
    if p.verdict == "clarify":
        return ("A question first: " + " ".join(q.get("text", "") for q in p.questions) + notes)[:900]
    what = "; ".join(f"{c.op.value} {c.ref.short()}" for c in p.changes)
    need = f" Needs an operator's approval ({', '.join(p.validation.get('approval') or [])})." \
        if p.validation.get("approval") else ""
    need += "".join(f" {r['text'][0].upper()}{r['text'][1:]}." for r in p.references
                    if r.get("kind") == "note" and r.get("text"))
    return (f"Ready: {what}. {len(p.stages)} stage(s), class {p.policy.value}, impact "
            f"'{p.impact.disruption}' about {p.impact.est_duration_s}s.{need}")[:900]


def txn_result(eng, plan: ChangePlan, txn: Txn) -> dict:
    """The skill result: 'resolved' only when the change committed (§11.2: the A2A task FAILS when it did not)."""
    s = txn.state
    text = {TxnState.COMMITTED: "done and verified", TxnState.ROLLED_BACK: "did not verify: put back as it was",
            TxnState.FAILED: "could not be put back: the resources are quarantined, an operator must check",
            TxnState.REFUSED: "refused, nothing was changed", TxnState.CANCELLED: "cancelled",
            TxnState.AWAITING_APPROVAL: "waiting for an operator's approval",
            TxnState.CLARIFYING: "waiting for an answer", TxnState.PAUSED: "paused at a stage boundary"
            }.get(s, s.value)
    why = (txn.error or {}).get("message", "") if s is not TxnState.COMMITTED else ""
    return {**eng.txn_summary(txn), "txn_id": txn.id, "plan_id": plan.id, "resolved": s is TxnState.COMMITTED,
            "finished": s in TERMINAL, "answer": f"{txn.id} {text}" + (f": {why}" if why else "")}
