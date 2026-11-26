# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
engine.py — the transaction state machine (design §7): plan a set of typed changes, execute it in verified stages,
roll back automatically, resume after a crash.

    plan():    read -> resolve -> validate -> dependencies -> preconditions (fixes = stage 0) -> impact -> classes ->
               stages -> expectations (measurable or refused) -> disruption accepted? -> gateway preview -> fingerprint
    execute(): guard -> approval (fingerprint) -> lease -> baseline -> per stage { boundary (cancel, kill switch,
               lease) -> gateway -> snapshot -> conditional idempotent apply -> verify (held + harm) } -> COMMITTED
               any failure after a write -> rollback (reverse order, conditional restores, verified) -> ROLLED_BACK
               a restore that fails -> FAILED + quarantine (no further change to those resources until released)

Every transition is persisted (TxnStore) before anything that depends on it, and mirrored to the master (best
effort: the executor's store is the truth). The engine knows no system: adapters do (registry). The LLM is not here:
the planner (Phase 1) turns an intent into the typed changes and expectations this engine takes.
"""
from __future__ import annotations

import concurrent.futures
import os
import queue
import threading
import time
from typing import Callable, Iterable, Mapping

from TossiANAF_core import config
from TossiANAF_core.change import deps as deps_mod
from TossiANAF_core.change import policy, resolve
from TossiANAF_core.change.lease import LEASE_PREFIX, Leases, MasterLeases
from TossiANAF_core.change.model import (
    DISRUPTION,
    JSON,
    TERMINAL,
    WAITING,
    ApplyFailed,
    ApplyResult,
    Approval,
    ApprovalNeeded,
    Cancelled,
    Change,
    ChangeError,
    ChangePlan,
    ClarificationNeeded,
    Dependency,
    Expectation,
    Impact,
    LeaseBusy,
    LeaseLost,
    NoAdapter,
    NotFound,
    Paused,
    PreconditionUnmet,
    Quarantined,
    Resource,
    ResourceRef,
    Stage,
    Txn,
    TxnState,
    ValidationFailed,
    VersionConflict,
    decode,
    digest,
    encode,
    new_id,
)
from TossiANAF_core.change.registry import REGISTRY, Registry
from TossiANAF_core.change.store import TxnStore
from TossiANAF_core.change.verify import RESTART_GRACE_S, Verifier, describe, measurable, measure_now

PLAN_TTL_S = int(os.getenv("TOSSIANAF_CHANGE_PLAN_TTL_S", "900"))
LEASE_WAIT_S = int(os.getenv("TOSSIANAF_CHANGE_LEASE_WAIT_S", "600"))
LEASE_RENEW_S = int(os.getenv("TOSSIANAF_CHANGE_LEASE_RENEW_S", "60"))
STAGE_TIMEOUT_S = int(os.getenv("TOSSIANAF_CHANGE_STAGE_TIMEOUT_S", "600"))
MAX_STAGE_S = int(os.getenv("TOSSIANAF_CHANGE_MAX_STAGE_S", "3600"))
ROLLBACK_VERIFY_S = int(os.getenv("TOSSIANAF_CHANGE_ROLLBACK_VERIFY_S", "300"))
MIN_OBSERVE_S = int(os.getenv("TOSSIANAF_CHANGE_MIN_OBSERVE_S", "30"))     # the last stage is watched at least this long
RESUME = os.getenv("TOSSIANAF_CHANGE_RESUME", "rollback").lower()          # rollback | continue
CANARY = os.getenv("TOSSIANAF_CHANGE_CANARY", "on").lower() in ("on", "1", "true", "yes")
BACKOFF_S = (2.0, 4.0, 8.0)                                              # transient errors only (§10.2)
PARALLEL = int(os.getenv("TOSSIANAF_CHANGE_PARALLEL", "4"))


def _facts_from_master() -> Mapping[str, JSON] | None:
    from TossiANAF_core import actgate
    facts = actgate._all_facts()
    return None if facts is None else {f["id"]: f for f in facts if f.get("id")}


class _Notifier:
    """Fire-and-forget mirror to the master (change records + the change journal), retried a few times on a
    background thread so a slow master never slows a stage."""

    def __init__(self):
        self.q: queue.Queue = queue.Queue(maxsize=1000)
        self.t: threading.Thread | None = None
        self.lock = threading.Lock()

    def __call__(self, skill: str, payload: dict) -> None:
        with self.lock:
            if self.t is None or not self.t.is_alive():
                self.t = threading.Thread(target=self._run, name="change-notify", daemon=True)
                self.t.start()
        try:
            self.q.put_nowait((skill, payload))
        except queue.Full:
            pass                                                    # the store is the truth; the mirror catches up

    def _run(self) -> None:
        from TossiANAF_core import actgate, psop_driver
        while True:
            skill, payload = self.q.get()
            for delay in (0, 2, 5):
                time.sleep(delay)
                if psop_driver.call(actgate.MASTER_AGENT, skill, payload, timeout_s=15) is not None:
                    break


class Engine:
    def __init__(self, store: TxnStore, registry: Registry = REGISTRY, leases: Leases | None = None,
                 gate: policy.Gate | None = None, facts: Callable[[], Mapping[str, JSON] | None] | None = None,
                 notify: Callable[[str, dict], None] | None = None, clock: Callable[[], float] = time.time,
                 sleep: Callable[[float], None] = time.sleep, agent: str = "",
                 frozen: Callable[[], bool] | None = None, verifier: Verifier | None = None,
                 on_commit: Callable[[ChangePlan, Txn], None] | None = None):
        self.store, self.registry = store, registry
        self.agent = agent or os.getenv("AGENT_NAME", "agent")
        self.leases = leases or MasterLeases()
        self.gate = gate or policy.ToolGatewayGate(self.agent, registry)
        self.facts = facts or _facts_from_master
        self.notify = notify or _Notifier()
        self.clock, self.sleep = clock, sleep
        self.frozen = frozen or (lambda: config.ACTIONS_FROZEN and not config.frozen_allowed())
        self.verifier = verifier or Verifier(self._facts, self._inspect, clock, sleep)
        self.on_commit = on_commit
        self._lock = threading.Lock()
        self._running: set[str] = set()
        self._cancel: dict[str, str] = {}
        self._renewed: dict[str, float] = {}
        self._txn_locks: dict[str, threading.Lock] = {}

    # ---------------------------------------------------------------------------------------------------- helpers
    def _facts(self) -> Mapping[str, JSON] | None:
        try:
            return self.facts()
        except Exception:  # noqa: BLE001 — unreadable facts are unknown
            return None

    def _adapter(self, ref: ResourceRef):
        return self.registry.adapter(ref.adapter, ref.target)

    def _inspect(self, ref: ResourceRef):
        ad = self._adapter(ref)
        return ad.read(ref), ad.observe(ref)

    def _retry(self, fn, what: str):
        """Transient errors only, with backoff; a terminal error or a non-transient failed result is never retried."""
        last: Exception | None = None
        for i in range(len(BACKOFF_S) + 1):
            try:
                res = fn()
            except ApplyFailed as e:
                if not e.transient:
                    raise
                last = e
            except (TimeoutError, ConnectionError) as e:
                last = e
            else:
                if isinstance(res, ApplyResult) and not res.ok and res.transient:
                    last = ApplyFailed(None, res.detail or what, transient=True)
                else:
                    return res
            if i < len(BACKOFF_S):
                self.sleep(BACKOFF_S[i])
        raise ApplyFailed(None, f"{what}: still failing after {len(BACKOFF_S) + 1} attempts: {last}", transient=False)

    def _read(self, ref: ResourceRef) -> Resource | None:
        res = self._retry(lambda: self._adapter(ref).read(ref), f"read {ref.short()}")
        return Resource(ref=res.ref, spec=res.spec, version=res.version, owner=res.owner) if res else None

    def _read_all(self, refs: list[ResourceRef]) -> dict[str, Resource | None]:
        if len(refs) <= 1:
            return {r.key(): self._read(r) for r in refs}
        with concurrent.futures.ThreadPoolExecutor(min(PARALLEL, len(refs))) as ex:
            futs = {r.key(): ex.submit(self._read, r) for r in refs}
            return {k: f.result() for k, f in futs.items()}

    # ---------------------------------------------------------------------------------------------------- plan
    def plan(self, intent: str, operator: str, changes: Iterable[Change], *, expectations: Iterable[Expectation] = (),
             accept_disruption: str = "none", questions: Iterable[JSON] = (), references: Iterable[JSON] = (),
             trace_id: str = "", accept_risks: Iterable[str] = ()) -> ChangePlan:
        """A validated, assessed plan (never writes). A plan the engine cannot run carries verdict 'refused' and
        the reason; one that needs an answer carries 'clarify' and the questions. Only NoAdapter raises."""
        now = self.clock()
        plan = ChangePlan(id=new_id("CP"), intent=str(intent)[:2000], operator=operator, changes=list(changes),
                          success=list(expectations), accept_disruption=accept_disruption, questions=list(questions),
                          references=list(references), trace_id=trace_id or config.current_corr(),
                          created_at=now, expires_at=now + PLAN_TTL_S, accept_risks=list(accept_risks))
        if plan.accept_disruption not in DISRUPTION:
            plan.accept_disruption = "none"
        try:
            self._plan(plan)
        except NoAdapter:
            raise
        except ClarificationNeeded as e:
            plan.verdict = "clarify"
            plan.questions += [q for q in e.detail.get("questions") or [] if q not in plan.questions]
        except ChangeError as e:
            plan.verdict, plan.refusal = "refused", e.as_json()
        except Exception as e:  # noqa: BLE001 — a bug never becomes a runnable plan
            plan.verdict, plan.refusal = "refused", {"reason": "internal", "message": f"{type(e).__name__}: {e}"}
        if plan.verdict == "ok" and plan.questions:
            plan.verdict = "clarify"
        plan.fingerprint = self._fingerprint(plan)
        self.store.put_plan(plan)
        self.notify("change-record", {"kind": "plan", "plan": self.plan_summary(plan), "by": self.agent})
        config.log("CHANGE", f"plan {plan.id} [{plan.verdict}] {len(plan.changes)} change(s), {len(plan.stages)} "
                             f"stage(s), {plan.policy.value}: {plan.intent[:120]}"
                             + (f" — {plan.refusal.get('message', '')[:200]}" if plan.refusal else ""))
        return plan

    def _plan(self, plan: ChangePlan) -> None:
        if not plan.changes:
            raise ValidationFailed("the plan has no changes")
        schemas = {c.ref.key(): self.registry.schema(c.ref) for c in plan.changes}   # NoAdapter / unknown kind
        foreign = sorted({self.registry.executor(c.ref) for c in plan.changes} - {self.agent})
        if foreign:                                          # an executor writes only what it is responsible for
            raise ValidationFailed(f"these resources are changed by {', '.join(foreign)}, not {self.agent} (a change "
                                   f"across executors is coordinated by the master as a saga)", executors=foreign)
        q = self.store.quarantined(schemas)
        if q:
            raise Quarantined("resources are quarantined after a failed rollback: an operator must release them",
                              quarantined=q)
        current = self._read_all([c.ref for c in plan.changes])
        desired = self._resolve(plan.changes, current, schemas)
        self._validate(plan, desired, current)

        # preconditions: measured now, fail closed; an unmet one with a fix becomes stage 0
        facts = self._facts()
        fixes: list[Change] = []
        for ch in plan.changes:
            for p in self._adapter(ch.ref).preconditions(ch, desired.get(ch.ref.key()), current.get(ch.ref.key())):
                if p.met is None:                            # the adapter could not measure it: try the facts
                    p.met = measure_now(p.expectation, facts, self._inspect)
                plan.preconditions.append(p)
                if p.met is not True and p.fix is not None and p.fix.ref.key() not in schemas and \
                        all(f.ref.key() != p.fix.ref.key() for f in fixes):
                    fixes.append(p.fix)
        for p in plan.preconditions:                         # what the operator must know goes on top of the plan
            if p.inform and p.met is not True and p.detail and \
                    all(r.get("text") != p.detail for r in plan.references if r.get("kind") == "note"):
                plan.references.append({"kind": "note", "text": p.detail})
        unmet = [p for p in plan.preconditions if p.met is not True and p.fix is None and not p.advisory
                 and not p.inform]
        risks = [p for p in plan.preconditions if p.met is not True and p.fix is None and p.advisory
                 and not p.inform and p.id not in plan.accept_risks]
        if risks and not unmet:            # recommendations not met: the operator decides, with what was measured
            q = {"id": "accept-risks", "kind": "choice", "options": ["accept", "cancel"],
                 "risks": [p.id for p in risks],
                 "text": ("Recommended for this radio but not met: " + "; ".join(
                     f"{p.id.split(':')[1] if p.id.count(':') >= 2 else p.id}: "
                     + (p.detail or "not measurable") for p in risks)[:900]
                     + ". It can run without them, with a risk of late or lost samples. Accept the risk?")}
            if all(x.get("id") != "accept-risks" for x in plan.questions):
                plan.questions.append(q)
        if unmet:
            raise PreconditionUnmet(
                "; ".join(f"{p.id}: {'not measurable' if p.met is None else 'not met'}"
                          + (f" ({p.detail})" if p.detail else "")
                          + (f" — needs: {p.needs_operator}" if p.needs_operator else "") for p in unmet)[:1500],
                unmet=[{"id": p.id, "met": p.met, "detail": p.detail, "needs_operator": p.needs_operator}
                       for p in unmet])
        if fixes:
            fschemas = {c.ref.key(): self.registry.schema(c.ref) for c in fixes}
            fcur = self._read_all([c.ref for c in fixes])
            fdes = self._resolve(fixes, fcur, fschemas)
            self._validate(plan, fdes, fcur, part="precondition-fixes")
            schemas.update(fschemas)
            current.update(fcur)
            desired.update(fdes)
        allc = fixes + plan.changes
        plan.current = current
        plan.desired = desired

        # dependencies: deletes still used by what the plan leaves alone are refused (I12)
        dl: list[Dependency] = []
        for ch in allc:
            dl += self._adapter(ch.ref).dependencies(ch.ref, desired.get(ch.ref.key()))
        blocked = deps_mod.blocking_outside(allc, dl)
        if blocked:
            raise ValidationFailed("a resource to delete is still used: " + ", ".join(
                f"{d.to_key} by {d.from_key}" for d in blocked[:6]), dependents=[encode(d) for d in blocked])

        # impact and classes
        impacts = {}
        for ch in allc:
            k = ch.ref.key()
            impacts[k] = self._adapter(ch.ref).impact(ch, desired.get(k), current.get(k))
            plan.classes[k] = policy.classify(ch, schemas[k], current.get(k), desired.get(k), impacts[k])
        # one radio serves one DU: two changes may not give it to two workloads, nor to one while another uses it
        claims: dict[str, list[str]] = {}
        for ch in allc:
            for c, w in getattr(self._adapter(ch.ref), "exclusive", lambda *a: [])(ch, desired.get(ch.ref.key())):
                if w not in claims.setdefault(c, []):
                    claims[c].append(w)
        shared = {c: ws for c, ws in claims.items() if len(ws) > 1}
        if shared:
            raise ValidationFailed("; ".join(f"{c} would be used by {' and '.join(ws)}" for c, ws in shared.items())
                                   + " — one radio serves one DU: plan it for one of them (ask which)",
                                   shared=shared)
        mine = {w for ws in claims.values() for w in ws}
        for ch in allc:
            busy = getattr(self._adapter(ch.ref), "exclusive_in_use", lambda *a: {})(list(claims), ch.ref.scope, mine)
            if busy:
                raise ValidationFailed("; ".join(f"{c} is already used by {', '.join(ws)}" for c, ws in busy.items())
                                       + " — one radio serves one DU: move it off that DU first, or choose another "
                                         "radio", in_use=busy)
        touched = {c.ref.key() for c in allc}
        plan.impact = _merge_impacts(impacts.values(), outside=sorted({d.from_key for d in dl if d.from_key not in
                                                                         touched and d.to_key in touched}))
        plan.policy = policy.strictest(plan.classes.values())

        # stages and their expectations
        plan.stages = deps_mod.stages(allc, dl, plan.classes, fixes=fixes, canary=CANARY, timeout_s=STAGE_TIMEOUT_S)
        stage_of = {c.ref.key(): st for st in plan.stages for c in st.changes}
        for ch in allc:
            stage_of[ch.ref.key()].verify += self._adapter(ch.ref).default_expectations(ch, desired.get(ch.ref.key()))
        for p in plan.preconditions:                         # a fixed precondition must then hold, like any result
            if p.met is not True and p.fix is not None:
                e = p.expectation
                stage_of[p.fix.ref.key()].verify.append(Expectation(
                    subject=e.subject, predicate=e.predicate, value=e.value, within_s=max(e.within_s, 120),
                    hold_s=max(e.hold_s, 10), source="precondition"))
        plan.stages[-1].verify += plan.success
        bad = []
        for st in plan.stages:
            for e in st.verify:
                why = measurable(e, facts, touched)
                if why:
                    bad.append(f"{e.subject}: {why}")
            st.timeout_s = min(MAX_STAGE_S, max(st.timeout_s, *(e.within_s + e.hold_s + 60 for e in st.verify))) \
                if st.verify else st.timeout_s
        if bad:
            raise ValidationFailed("success criteria that cannot be checked: " + "; ".join(bad[:6]), unmeasurable=bad)

        # disruption the intent did not accept -> a question (I11); the gateway's view, recorded not charged
        if not policy.disruption_accepted(plan):
            q = policy.disruption_question(plan)
            if all(x.get("id") != q["id"] for x in plan.questions):
                plan.questions.append(q)
        strict = max(plan.stages, key=lambda s: s.policy.rank)
        try:
            v = self.gate.decide(plan, strict, approved=False, dry_run=True)
            plan.validation["gateway"] = {"decision": v.decision, "reason": v.reason, "stage": strict.n}
        except Exception as e:  # noqa: BLE001 — a preview is advisory; the real decision is per stage at run time
            plan.validation["gateway"] = {"decision": "unknown", "reason": f"{type(e).__name__}: {e}"}
        if plan.validation["gateway"]["decision"] == "deny":
            raise policy.denied(policy.GateVerdict(False, "deny", plan.validation["gateway"]["reason"]), strict)
        plan.validation["approval"] = policy.approval_reasons(plan)

    def _resolve(self, changes, current, schemas) -> dict[str, Resource | None]:
        desired, errors = resolve.resolve(
            changes, current, lambda c: schemas[c.ref.key()],
            lambda c, spec: self._adapter(c.ref).normalize(c.ref.kind, spec))
        if errors:
            raise ValidationFailed("the changes do not fit the resources: " + "; ".join(
                f"{e.get('ref', '').split('|')[-1]} {e.get('pointer', '')} {e['message']}".strip()
                for e in errors[:6]), errors=errors)
        return desired

    def _validate(self, plan: ChangePlan, desired, current, part: str = "changes") -> None:
        """Each (adapter, target) validates its own part, in parallel: schema + references + the system validator."""
        groups: dict[tuple[str, str], list[str]] = {}
        for k in desired:
            r = ResourceRef.parse(k)
            groups.setdefault((r.adapter, r.target), []).append(k)

        def one(g):
            ad = self.registry.adapter(*g)
            ks = groups[g]
            try:
                return self._retry(lambda: ad.validate({k: desired[k] for k in ks}, {k: current.get(k) for k in ks}),
                                   f"validate {g[0]}@{g[1]}")
            except Exception as e:  # noqa: BLE001 — a validator that cannot answer is a no, never a yes
                from TossiANAF_core.change.model import ValidationReport
                return ValidationReport(ok=False, errors=[{"message": f"the {g[0]} validator could not answer: {e}",
                                                           "source": "system"}], validator=f"{g[0]}@{g[1]}")
        with concurrent.futures.ThreadPoolExecutor(max(1, min(PARALLEL, len(groups)))) as ex:
            reports = {f"{a}@{t}": ex.submit(one, (a, t)) for a, t in groups}
            reports = {k: f.result() for k, f in reports.items()}
        rep = plan.validation.setdefault("reports", {})
        rep.update({f"{part}:{k}": encode(v) for k, v in reports.items()})
        ok = all(r.ok for r in reports.values())
        plan.validation["ok"] = plan.validation.get("ok", True) and ok
        if not ok:
            errs = [e for r in reports.values() for e in r.errors]
            raise ValidationFailed("validation failed: " + "; ".join(
                f"{str(e.get('ref', '')).split('|')[-1]} {e.get('pointer', '')} {e.get('message', '')}".strip()
                for e in errs[:6]), errors=errs)

    def _fingerprint(self, plan: ChangePlan) -> str:
        return digest({"changes": plan.changes, "current": {k: _ver(v) for k, v in plan.current.items()},
                       "schemas": {c.ref.key(): self._schema_version(c.ref) for c in plan.changes},
                       "accept": plan.accept_disruption, "success": plan.success, "verdict": plan.verdict,
                       **({"risks": sorted(plan.accept_risks)} if plan.accept_risks else {})})

    def _schema_version(self, ref: ResourceRef) -> str:
        try:
            return self.registry.schema(ref).version
        except ChangeError:
            return ""

    def answer(self, plan_id: str, answers: Mapping[str, str]) -> ChangePlan:
        """Answers to the engine's own questions (accept-disruption) -> a new plan for the same changes. Planner
        questions (Phase 1) re-enter the planner instead."""
        old = self.store.plan(plan_id)
        accept = old.accept_disruption
        if str(answers.get("accept-disruption", "")).lower() in ("accept", "yes", "y", "true"):
            accept = old.impact.disruption
        elif str(answers.get("accept-disruption", "")).lower() in ("cancel", "no", "n", "false"):
            raise Cancelled("the operator did not accept the disruption")
        risks = list(old.accept_risks)
        a = str(answers.get("accept-risks", "")).lower()
        if a in ("accept", "yes", "y", "true"):
            risks += [r for q in old.questions if q.get("id") == "accept-risks" for r in q.get("risks") or []]
        elif a in ("cancel", "no", "n", "false"):
            raise Cancelled("the operator did not accept the risks")
        rest = [q for q in old.questions if q.get("id") not in ("accept-disruption", "accept-risks")
                and q.get("id") not in answers]
        return self.plan(old.intent, old.operator, old.changes, expectations=old.success, accept_disruption=accept,
                         questions=rest, references=old.references, trace_id=old.trace_id, accept_risks=risks)

    # ---------------------------------------------------------------------------------------------------- execute
    def begin(self, plan_id: str, approval: Approval | None = None) -> Txn:
        """A new transaction for a plan, persisted (RECEIVED): its id exists before it runs, so a caller can run it
        in the background and follow it by id."""
        plan = self.store.plan(plan_id)
        txn = Txn(id=new_id("TX"), plan_id=plan.id, trace_id=plan.trace_id, created_at=self.clock(),
                  approval=approval)
        self._save(txn, "received", f"execute {plan.id}")
        return txn

    def execute(self, plan_id: str, approval: Approval | None = None, resume_txn: str = "") -> Txn:
        plan = self.store.plan(plan_id)
        if resume_txn:
            txn = self.store.txn(resume_txn)
            if txn.plan_id != plan.id:
                raise NotFound(f"{resume_txn} does not belong to {plan_id}")
        else:
            txn = self.begin(plan_id, approval)
        with self._lock:
            if txn.id in self._running:
                return txn                                   # already running in this process
            self._running.add(txn.id)
            self._txn_locks[txn.id] = threading.Lock()
        try:
            with config.correlation(txn.trace_id or plan.trace_id or txn.id):
                self._execute(plan, txn, approval)
        finally:
            with self._lock:
                self._running.discard(txn.id)
                self._cancel.pop(txn.id, None)
                self._renewed.pop(txn.id, None)
                self._txn_locks.pop(txn.id, None)
        return txn

    def _execute(self, plan: ChangePlan, txn: Txn, approval: Approval | None) -> None:
        holder = LEASE_PREFIX + txn.id
        held = False
        try:
            if txn.state in TERMINAL:
                return
            pending_rollback = txn.state is TxnState.ROLLING_BACK or (txn.error or {}).get("pending") == "rollback"
            fresh = txn.state in WAITING or txn.state is TxnState.LEASED
            if fresh:
                policy.guard_executable(plan, self.clock())
                q = self.store.quarantined(c.ref.key() for st in plan.stages for c in st.changes)
                if q:
                    raise Quarantined("resources are quarantined after a failed rollback", quarantined=q)
                approval = approval or txn.approval
                policy.require_approval(plan, approval)
                txn.approval = approval
                txn.error = None                             # an earlier wait (approval, answer) is over
                self._recheck_versions(plan)
            self._acquire(txn, plan, holder)
            held = True
            if pending_rollback:
                self._rollback(plan, txn, txn.error or {"reason": "resume"})
                return
            if txn.state is TxnState.PAUSED:
                self._save(txn, "resume", f"continue after stage {txn.stage + 1}")
                txn.error = None
            if fresh:
                if self._facts() is None:
                    raise PreconditionUnmet("the facts cannot be read: the harm check would be blind")
                txn.baseline = sorted(self.verifier.baseline())
                self._save(txn, "baseline", f"{len(txn.baseline)} fact(s) ok before the change")
            # where to (re)start: a fresh run at 0; an interrupted stage again (idempotent); after a pause the next one
            start = txn.stage if txn.state in (TxnState.APPLYING, TxnState.VERIFYING) else txn.stage + 1
            for st in plan.stages[max(0, start):]:
                self._boundary(txn, plan, holder)
                v = self.gate.decide(plan, st, approved=txn.approval is not None, dry_run=False)
                if not v.allowed:
                    raise policy.denied(v, st)
                self._transition(txn, TxnState.APPLYING, stage=st.n,
                                 detail=f"stage {st.n + 1}/{len(plan.stages)}: " + ", ".join(
                                     f"{c.op.value} {c.ref.short()}" for c in st.changes)[:400])
                excuse = self._apply_stage(plan, txn, st)
                self._transition(txn, TxnState.VERIFYING, stage=st.n,
                                 detail="checking: " + "; ".join(describe(e) for e in st.verify)[:400])
                last = st.n == plan.stages[-1].n              # the commit point watches for harm a while longer
                out = self.verifier.until(st.verify, set(txn.baseline), st.timeout_s, excuse=excuse,
                                          should_stop=lambda: self._stop_reason(txn, holder),
                                          min_observe_s=MIN_OBSERVE_S if last else 0)
                self._gate_outcome(plan, st, out.ok, "verified" if out.ok else str(out.failed or out.harm)[:300])
                if not out.ok and out.failed and out.failed[0].get("expectation") == "-":   # stopped, not failed
                    why = str(out.failed[0].get("why"))
                    raise Cancelled(why) if why.startswith("cancelled") else LeaseLost(why)
                self.verifier.raise_for(out, f"stage {st.n + 1}")
                self._save(txn, "stage-verified", f"stage {st.n + 1}: {len(out.held)} expectation(s) held "
                                                  f"({out.took_s:.0f}s)")
            self._transition(txn, TxnState.COMMITTED, detail=f"{len(plan.stages)} stage(s) verified")
            if self.on_commit:
                try:
                    self.on_commit(plan, txn)
                except Exception as e:  # noqa: BLE001 — learning is never allowed to undo a verified change
                    config.log("CHANGE", f"{txn.id}: on_commit failed: {e}")
        except Paused as e:
            self._transition(txn, TxnState.PAUSED, error={**e.as_json(), "pending": "next-stage"}, detail=str(e))
        except (ApprovalNeeded, ClarificationNeeded) as e:
            if txn.applied:                                  # cannot wait half-applied
                self._rollback_or_pause(plan, txn, e, holder, held)
            else:
                self._transition(txn, TxnState.AWAITING_APPROVAL if isinstance(e, ApprovalNeeded)
                                 else TxnState.CLARIFYING, error=e.as_json(), detail=str(e))
        except LeaseBusy as e:
            if txn.applied or txn.snapshots:                 # resumed half-applied: never just dropped
                pend = "rollback" if (txn.error or {}).get("pending") == "rollback" or \
                    txn.state is TxnState.ROLLING_BACK else "next-stage"
                self._transition(txn, TxnState.PAUSED, error={**e.as_json(), "pending": pend}, detail=f"no lease: {e}")
            else:
                self._transition(txn, TxnState.CANCELLED, error=e.as_json(), detail=f"no lease: {e}")
        except Cancelled as e:
            if txn.applied or txn.snapshots:
                self._rollback_or_pause(plan, txn, e, holder, held)
            else:
                self._transition(txn, TxnState.CANCELLED, error=e.as_json(), detail=str(e))
        except ChangeError as e:
            self._fail(plan, txn, e, holder, held)
        except Exception as e:  # noqa: BLE001 — a bug: never leave a half-applied change behind
            config.log("ERROR", f"change {txn.id}: {type(e).__name__}: {e}")
            self._fail(plan, txn, ChangeError(f"internal: {type(e).__name__}: {e}"), holder, held)
        finally:
            if held or txn.state is TxnState.LEASED:
                self.leases.release(holder, changed=bool(txn.applied))

    def _fail(self, plan, txn, e: ChangeError, holder: str, held: bool) -> None:
        if txn.applied or txn.snapshots:
            self._rollback_or_pause(plan, txn, e, holder, held and not isinstance(e, LeaseLost))
        else:
            self._transition(txn, TxnState.REFUSED, error=e.as_json(), detail=str(e)[:400])

    def _rollback_or_pause(self, plan, txn, e, holder: str, held: bool) -> None:
        if not held:
            why = self.leases.acquire(holder, self._addresses(plan))
            if why:                                         # cannot write safely now: wait for resume / operator
                self._transition(txn, TxnState.PAUSED, error={**e.as_json(), "pending": "rollback",
                                                              "why": f"no lease for the rollback: {why}"})
                return
        self._rollback(plan, txn, e.as_json() if isinstance(e, ChangeError) else dict(e))

    def _recheck_versions(self, plan: ChangePlan) -> None:
        """Nothing the plan touches moved since it was planned (else re-plan; never overwrite)."""
        live = self._read_all([c.ref for st in plan.stages for c in st.changes])
        moved = [k for k, r in live.items() if _ver(r) != _ver(plan.current.get(k))]
        if moved:
            raise VersionConflict("changed since the plan was made: " + ", ".join(
                ResourceRef.parse(k).short() for k in moved[:6]), moved=moved)

    def _addresses(self, plan: ChangePlan) -> list[str]:
        i = plan.impact
        return sorted(set(i.resources) | set(i.dependents) | set(i.nfs) | set(i.ues))

    def _acquire(self, txn: Txn, plan: ChangePlan, holder: str) -> None:
        deadline = min(plan.expires_at if txn.state in WAITING else float("inf"), self.clock() + LEASE_WAIT_S)
        delay, said = 2.0, ""
        while True:
            why = self.leases.acquire(holder, self._addresses(plan))
            if not why:
                break
            if self.clock() >= deadline:
                raise LeaseBusy(f"waited for the lease until it was too late: {why}")
            if why != said:
                said = why
                self._save(txn, "lease-wait", why)
            self.sleep(max(0.0, min(delay, deadline - self.clock())))
            delay = min(delay * 2, 30.0)
        self._renewed[txn.id] = self.clock()
        if txn.state in WAITING:
            self._transition(txn, TxnState.LEASED, lease_id=holder)
        else:
            txn.lease_id = holder

    def _stop_reason(self, txn: Txn, holder: str) -> str:
        if txn.id in self._cancel:
            return f"cancelled by {self._cancel[txn.id]}"
        if self.clock() - self._renewed.get(txn.id, 0.0) >= LEASE_RENEW_S:
            if not self.leases.renew(holder):
                return "the lease was lost"
            self._renewed[txn.id] = self.clock()
        return ""

    def _boundary(self, txn: Txn, plan: ChangePlan, holder: str) -> None:
        """Before every stage (I9): cancel, kill switch, lease."""
        why = self._stop_reason(txn, holder)
        if why.startswith("cancelled"):
            txn.cancel_requested = self._cancel.get(txn.id, "")
            raise Cancelled(why)
        if why:
            raise LeaseLost(why)
        if self.frozen():
            raise Paused("actions are frozen (kill switch): stopped before the next write")

    def _apply_stage(self, plan: ChangePlan, txn: Txn, st: Stage) -> dict[str, float]:
        """Apply one stage; -> restart excuses for the harm check (name -> until)."""
        schemas = [self.registry.schema(c.ref) for c in st.changes]
        par = len(st.changes) > 1 and all(s.parallel_safe for s in schemas) and \
            len({(c.ref.adapter, c.ref.target, c.ref.kind) for c in st.changes}) == 1
        if par:
            with concurrent.futures.ThreadPoolExecutor(min(PARALLEL, len(st.changes))) as ex:
                results = list(ex.map(lambda c: self._apply_one(plan, txn, st, c), st.changes))
        else:
            results = [self._apply_one(plan, txn, st, c) for c in st.changes]
        until = self.clock() + RESTART_GRACE_S
        out = {name: until for r in results for name in r.restarted}
        out.update({name: float("inf") for name in plan.impact.excused})   # removed on purpose for good
        out.update({name: until for name in plan.impact.disturbed})          # measured through what restarted
        return out

    def _apply_one(self, plan: ChangePlan, txn: Txn, st: Stage, ch: Change) -> ApplyResult:
        key = ch.ref.key()
        ad = self._adapter(ch.ref)
        lock = self._txn_locks.get(txn.id) or threading.Lock()
        if key not in txn.snapshots:                          # I3: the snapshot is on disk before the write
            snap = self._retry(lambda: ad.snapshot(ch.ref), f"snapshot {ch.ref.short()}")
            with lock:
                txn.snapshots[key] = snap
                self._save(txn, "snapshot", f"{ch.ref.short()} version {snap.version or 'absent'}", ref=key)
        idem = f"{txn.id}:{st.n}:{key}"
        prior = self.store.idem_get(idem)
        if prior is not None:
            res = decode(ApplyResult, prior)
        else:
            expect = self._expected_version(plan, txn, key)
            try:
                res = self._retry(lambda: ad.apply(ch, plan.desired.get(key), expect, idem, dry_run=False),
                                  f"{ch.op.value} {ch.ref.short()}")
            except VersionConflict:
                if not any(a["ref"] == key for a in txn.applied):   # nothing of ours there: nothing to put back
                    with lock:
                        txn.snapshots.pop(key, None)
                        self._save(txn, "conflict", f"{ch.ref.short()} moved: not written", ref=key)
                raise
            if not res.ok:
                raise ApplyFailed(ch.ref, f"{ch.op.value} {ch.ref.short()}: {res.detail or 'failed'}")
            self.store.idem_put(idem, txn.id, encode(res))
        with lock:
            txn.applied.append({"ref": key, "op": ch.op.value, "stage": st.n, "idem": idem,
                                "new_version": res.new_version, "noop": res.noop, "restarted": res.restarted,
                                "at": self.clock()})
            self._save(txn, "applied", f"{ch.op.value} {ch.ref.short()}" + (" (already as desired)" if res.noop
                                                                             else f": {res.detail}"), ref=key)
        if not res.noop:
            self.notify("change-event", {"by": self.agent, "action": f"change-{ch.op.value}",
                                         "target": ch.ref.name, "fault": plan.id, "ts": self.clock(),
                                         "touches": sorted(set(plan.impact.nfs) | {ch.ref.name}),
                                         "detail": (ch.reason or plan.intent)[:300],
                                         "args": {"txn": txn.id, "ref": key, "target": ch.ref.target},
                                         "undo": {"txn": txn.id}})
        return res

    def _expected_version(self, plan: ChangePlan, txn: Txn, key: str) -> str:
        for a in reversed(txn.applied):
            if a["ref"] == key:
                return a.get("new_version") or ""
        cur = plan.current.get(key)
        return cur.version if cur else ""

    def _gate_outcome(self, plan, st, ok, detail) -> None:
        try:
            self.gate.outcome(plan, st, ok, detail)
        except Exception:  # noqa: BLE001 — telemetry
            pass

    # ---------------------------------------------------------------------------------------------------- rollback
    def _rollback(self, plan: ChangePlan, txn: Txn, cause: JSON) -> None:
        """Reverse order, conditional restores, then verify: the resources are as they were and what the
        transaction broke is ok again. A restore that fails -> FAILED + quarantine (I5)."""
        if self.frozen():
            self._transition(txn, TxnState.PAUSED, error={**cause, "pending": "rollback"},
                             detail="a rollback is due but actions are frozen: resume or cancel when unfrozen")
            return
        if txn.state is not TxnState.ROLLING_BACK:
            # the failing workloads' own words, kept BEFORE they are put back (live 2026-10-18: the N310 DU's reason was
            # lost with its pod; the operator had to ask why)
            words = []
            for key in dict.fromkeys(a["ref"] for a in txn.applied):
                ad = self._adapter(ResourceRef.parse(key))
                if hasattr(ad, "evidence"):
                    try:
                        w = ad.evidence(ResourceRef.parse(key), list(plan.impact.restarts or []))
                    except Exception:  # noqa: BLE001 — evidence is best effort, the rollback is not
                        w = ""
                    if w:
                        words.append(w)
            if words:
                cause = {**cause, "evidence": "\n".join(words)[:2000]}
                self._save(txn, "evidence", "\n".join(words)[:2000])
            self._transition(txn, TxnState.ROLLING_BACK, error=cause, detail=str(cause.get("message", ""))[:400])
        first: list[str] = []
        for a in txn.applied:
            if a["ref"] not in first:
                first.append(a["ref"])
        unknown = [k for k in txn.snapshots if k not in first]           # write attempted, outcome unknown
        order = unknown + list(reversed(first))
        failures, restored = [], []
        for key in order:
            snap = txn.snapshots.get(key)
            if snap is None:
                continue
            ad = self._adapter(snap.ref)
            expect = None if key in unknown else self._expected_version(plan, txn, key)
            try:
                res = self._retry(lambda: ad.restore(snap, expect, f"rb:{txn.id}:{key}"), f"restore {snap.ref.short()}")
                if not res.ok:
                    raise ApplyFailed(snap.ref, res.detail or "restore failed")
            except ChangeError as e:
                failures.append({"ref": key, **e.as_json()})
                self._save(txn, "restore-failed", f"{snap.ref.short()}: {e}", ref=key)
                continue
            restored.append(key)
            self._save(txn, "restored", f"{snap.ref.short()}" + (" (already as before)" if res.noop else ""), ref=key)
        if failures:
            self.store.quarantine([f["ref"] for f in failures], txn.id, "rollback failed")
            self._transition(txn, TxnState.FAILED, error={**cause, "rollback": failures},
                             detail="the rollback failed for " + ", ".join(
                                 ResourceRef.parse(f["ref"]).short() for f in failures[:4])
                             + ": quarantined, an operator must check them")
            return
        exps = []
        for key in restored:
            snap = txn.snapshots[key]
            exps.append(Expectation(subject=f"adapter:{key}#/spec", predicate="eq", value=snap.spec, within_s=60,
                                    hold_s=10, source="harm-baseline") if snap.existed else
                        Expectation(subject=f"adapter:{key}#", predicate="absent", within_s=60, hold_s=10,
                                    source="harm-baseline"))
        facts = self._facts() or {}
        broken = sorted(f for f in txn.baseline if (facts.get(f) or {}).get("status") == "fail")
        exps += [Expectation(subject=f, predicate="ok", within_s=ROLLBACK_VERIFY_S, hold_s=30, source="harm-baseline")
                 for f in broken]
        grace = self.clock() + RESTART_GRACE_S        # it restarts again on the way back: same grace, no fail-fast
        excuse = {n: grace for n in list(plan.impact.restarts or []) + list(plan.impact.disturbed or [])}
        out = self.verifier.until(exps, set(txn.baseline), ROLLBACK_VERIFY_S + 60, excuse=excuse, fail_fast_s=0)
        if out.ok:
            self._transition(txn, TxnState.ROLLED_BACK, error=cause,
                             detail=f"{len(restored)} resource(s) restored and verified")
        else:
            self._transition(txn, TxnState.FAILED, error={**cause, "rollback_verify": out.failed, "harm": out.harm},
                             detail="restored, but the service did not come back as it was: an operator must check")

    # ---------------------------------------------------------------------------------------------------- control
    def cancel(self, txn_id: str, by: str) -> Txn:
        txn = self.store.txn(txn_id)
        if txn.state in TERMINAL:
            return txn
        with self._lock:
            running = txn_id in self._running
            if running:
                self._cancel[txn_id] = by or "operator"
        if running:                                          # the running thread rolls back at its next check
            self.store.event(txn_id, {"kind": "cancel-requested", "text": f"by {by or 'operator'}"})
            return txn
        plan = self.store.plan(txn.plan_id)
        if txn.state in WAITING or (txn.state is TxnState.LEASED and not txn.applied):
            self._transition(txn, TxnState.CANCELLED, detail=f"cancelled by {by or 'operator'}")
            return txn
        holder = LEASE_PREFIX + txn.id
        why = self.leases.acquire(holder, self._addresses(plan))
        if why:
            self._save(txn, "cancel-waits", f"rollback waits for the lease: {why}")
            return txn
        try:
            self._rollback(plan, txn, {"reason": "cancelled", "message": f"cancelled by {by or 'operator'}"})
        finally:
            self.leases.release(holder, changed=bool(txn.applied))
        return txn

    def resume(self, txn_id: str) -> Txn:
        """Continue a PAUSED transaction (after the kill switch is lifted): its next stage, or its due rollback."""
        txn = self.store.txn(txn_id)
        if txn.state is not TxnState.PAUSED:
            return txn
        return self.execute(txn.plan_id, resume_txn=txn.id)

    def resume_all(self) -> list[Txn]:
        """At executor start (§7.7): every transaction this executor left unfinished."""
        out = []
        for txn in self.store.open_txns():
            try:
                plan = self.store.plan(txn.plan_id)
            except NotFound:
                self._transition(txn, TxnState.FAILED, error={"reason": "plan-lost"},
                                 detail="the plan is missing: an operator must check its resources")
                out.append(txn)
                continue
            if txn.state in WAITING:
                if self.clock() > plan.expires_at:
                    self._transition(txn, TxnState.CANCELLED, detail="the plan expired while it waited")
            elif txn.state is TxnState.LEASED:
                self.leases.release(LEASE_PREFIX + txn.id, changed=False)
                self._transition(txn, TxnState.CANCELLED, detail="the executor restarted before the first write")
            elif txn.state in (TxnState.APPLYING, TxnState.VERIFYING):
                if RESUME == "continue":
                    self._save(txn, "resume", f"continue stage {txn.stage + 1} after a restart")
                    txn = self.execute(plan.id, resume_txn=txn.id)
                else:
                    txn.error = {"reason": "restart", "message": "the executor restarted mid-change",
                                 "pending": "rollback"}
                    self._save(txn, "resume", "roll back after a restart (TOSSIANAF_CHANGE_RESUME=rollback)")
                    txn = self.execute(plan.id, resume_txn=txn.id)
            elif txn.state is TxnState.ROLLING_BACK:
                txn = self.execute(plan.id, resume_txn=txn.id)
            out.append(txn)                                  # PAUSED: waits for resume / cancel
        return out

    # ---------------------------------------------------------------------------------------------------- records
    def _save(self, txn: Txn, kind: str, text: str, **extra) -> None:
        self.store.save(txn, {"kind": kind, "text": str(text)[:600], **extra})

    def _transition(self, txn: Txn, state: TxnState, detail: str = "", error: JSON | None = None, **fields) -> None:
        old = txn.state
        txn.state = state
        if error is not None:
            txn.error = error
        for k, v in fields.items():
            setattr(txn, k, v)
        self.store.save(txn, {"kind": "state", "from": old.value, "to": state.value, "text": str(detail)[:600]})
        config.log("CHANGE", f"{txn.id} {old.value} -> {state.value}" + (f": {detail[:200]}" if detail else ""))
        self.notify("change-record", {"kind": "txn", "txn": self.txn_summary(txn), "by": self.agent})

    def plan_summary(self, plan: ChangePlan) -> dict:
        return {"id": plan.id, "intent": plan.intent, "operator": plan.operator, "verdict": plan.verdict,
                "refusal": plan.refusal, "questions": plan.questions, "policy": plan.policy.value,
                "approval": plan.validation.get("approval") or [], "targets": plan.targets(),
                "changes": [{"ref": c.ref.key(), "what": f"{c.op.value} {c.ref.short()}", "reason": c.reason,
                             "cites": c.cites} for c in plan.changes],
                "impact": encode(plan.impact), "stages": [{"n": s.n, "policy": s.policy.value, "canary": s.canary,
                                                           "changes": [c.ref.key() for c in s.changes],
                                                           "verify": [describe(e) for e in s.verify]}
                                                          for s in plan.stages],
                "preconditions": [{"id": p.id, "met": p.met, "detail": p.detail, "needs_operator": p.needs_operator,
                                   "fix": bool(p.fix), "inform": p.inform} for p in plan.preconditions],
                "fingerprint": plan.fingerprint, "created_at": plan.created_at, "expires_at": plan.expires_at,
                "executor": self.agent,
                "notes": [r.get("text", "") for r in plan.references if r.get("kind") == "note"]}

    def txn_summary(self, txn: Txn) -> dict:
        return {"id": txn.id, "plan_id": txn.plan_id, "state": txn.state.value, "stage": txn.stage,
                "applied": len([a for a in txn.applied if not a.get("noop")]), "error": txn.error,
                "events": txn.events[-12:], "created_at": txn.created_at, "updated_at": txn.updated_at,
                "executor": self.agent, "approved_by": txn.approval.by if txn.approval else ""}


def _ver(r: Resource | None) -> str:
    return r.version if r else ""


def _merge_impacts(impacts: Iterable[Impact], outside: list[str]) -> Impact:
    out = Impact()
    for i in impacts:
        out.resources += i.resources
        out.dependents += i.dependents
        out.nfs += i.nfs
        out.ues += i.ues
        out.restarts += i.restarts
        out.notes += i.notes
        out.est_duration_s += int(i.est_duration_s or 0)
        if DISRUPTION.index(i.disruption) > DISRUPTION.index(out.disruption):
            out.disruption = i.disruption
        out.excused += i.excused
        out.disturbed += i.disturbed
    for f in ("resources", "dependents", "nfs", "ues", "restarts", "excused", "disturbed"):
        setattr(out, f, sorted(set(getattr(out, f))))
    out.dependents = sorted(set(out.dependents) | set(outside))
    out.notes = list(dict.fromkeys(out.notes))
    return out
