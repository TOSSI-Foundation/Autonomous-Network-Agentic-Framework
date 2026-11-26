# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
policy.py — policy classes, approval, executability, and the tool gateway (design §9).

The class of a change comes from its kind's schema (which fields it touches, create / delete) and from its impact,
never from a resource string. Approval is needed for node-wide, protected-data and irreversible classes (operator
decision 2026-09-26: L4 for everything else), and binds to the plan fingerprint: approving a plan approves exactly that
plan, a re-plan needs a new approval. A disruptive change runs only when the intent accepted the stated disruption.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Protocol

from TossiANAF_core.change import resolve
from TossiANAF_core.change.model import (
    DISRUPTION,
    Approval,
    ApprovalNeeded,
    Change,
    ChangePlan,
    ClarificationNeeded,
    Expired,
    Impact,
    KindSchema,
    Op,
    PolicyClass,
    PolicyDenied,
    PreconditionUnmet,
    Resource,
    Stage,
    ValidationFailed,
)

APPROVAL_CLASSES = frozenset(PolicyClass(x.strip()) for x in os.getenv(
    "TOSSIANAF_CHANGE_APPROVAL_CLASSES", "node-wide,protected-data,irreversible").split(",") if x.strip())


def strictest(classes) -> PolicyClass:
    return max(classes, key=lambda c: c.rank, default=PolicyClass.CONFIG)


def classify(change: Change, schema: KindSchema, current: Resource | None, desired: Resource | None,
             impact: Impact) -> PolicyClass:
    """The class of one change: the strictest of what its schema says for the operation and for every field it
    touches, raised to RESTART when a touched field restarts a workload and to DISRUPTIVE when the adapter's impact
    says sessions drop or the service is out."""
    found = [PolicyClass.CONFIG]
    if change.op is Op.CREATE:
        found.append(schema.policy.get("create", PolicyClass.CONFIG))
    elif change.op is Op.DELETE:
        found.append(schema.policy.get("delete", PolicyClass.CONFIG))
    ptrs = resolve.changed_pointers(current.spec if current else None, desired.spec if desired else None)
    if change.op is Op.UPDATE:
        ptrs += [p.path for p in change.patch]
    for ptr in ptrs:
        found += [cls for pat, cls in schema.policy.items() if pat.startswith("/") and resolve.touches(pat, ptr)]
        if any(resolve.touches(r, ptr) for r in schema.restart_on):
            found.append(PolicyClass.RESTART)
    if impact.restarts:
        found.append(PolicyClass.RESTART)
    if DISRUPTION.index(impact.disruption) >= DISRUPTION.index("sessions-dropped"):
        found.append(PolicyClass.DISRUPTIVE)
    return strictest(found)


def approval_reasons(plan: ChangePlan) -> list[str]:
    """Why this plan needs a person's approval ([] = it runs at L4)."""
    return [f"{key}: {cls.value}" for key, cls in sorted(plan.classes.items()) if cls in APPROVAL_CLASSES]


def approval_valid(approval: Approval | None, plan: ChangePlan) -> bool:
    return bool(approval and approval.by and approval.fingerprint == plan.fingerprint
                and plan.created_at <= approval.at <= plan.expires_at)


ASK_FROM = DISRUPTION.index("sessions-dropped")       # a brief blip (an NF restart) is RESTART class: L4, not asked


def disruption_accepted(plan: ChangePlan) -> bool:
    d = DISRUPTION.index(plan.impact.disruption)
    return d < ASK_FROM or d <= DISRUPTION.index(plan.accept_disruption)


_DISRUPTION_TEXT = {"brief": "a brief interruption (an NF restarts)", "sessions-dropped": "active sessions to drop",
                    "outage": "a service outage"}


def disruption_question(plan: ChangePlan) -> dict:
    notes = "; ".join(plan.impact.notes[:4])
    what = _DISRUPTION_TEXT.get(plan.impact.disruption, plan.impact.disruption)
    return {"id": "accept-disruption", "kind": "choice", "options": ["accept", "cancel"],
            "text": (f"This change causes {what} for about {plan.impact.est_duration_s} s"
                     + (f" ({notes})" if notes else "") + ". Accept it?")}


def guard_executable(plan: ChangePlan, now: float) -> None:
    """Invariant I2 (+ I11): raise the reason this plan may not run; return when it may."""
    if plan.verdict == "refused":
        raise ValidationFailed(f"the plan was refused: {plan.refusal.get('reason')}", refusal=plan.refusal)
    if plan.questions or plan.verdict == "clarify":
        raise ClarificationNeeded("the plan has open questions", questions=plan.questions)
    if now > plan.expires_at:
        raise Expired("the plan expired: what it was planned against may have moved — plan it again")
    if not plan.validation.get("ok", False):
        raise ValidationFailed("the plan was not validated", validation=plan.validation)
    unmet = [p for p in plan.preconditions if p.met is not True and p.fix is None and not p.advisory
             and not p.inform]
    if unmet:
        raise PreconditionUnmet("preconditions are not met", unmet=[p.id for p in unmet])
    risks = [p.id for p in plan.preconditions if p.met is not True and p.fix is None and p.advisory
             and not p.inform and p.id not in plan.accept_risks]     # live 2026-10-18: accepted risks refused the run as "not met"
    if risks:
        raise ClarificationNeeded("recommendations not met and not accepted", risks=risks)
    if not disruption_accepted(plan):
        raise ClarificationNeeded("the intent did not accept the stated disruption",
                                  questions=[disruption_question(plan)])


def require_approval(plan: ChangePlan, approval: Approval | None) -> None:
    reasons = approval_reasons(plan)
    if reasons and not approval_valid(approval, plan):
        raise ApprovalNeeded("this plan needs an operator's approval", classes=reasons, fingerprint=plan.fingerprint)


# ---- tool gateway (§9.3): one decision per stage -------------------------------------------------------------------
@dataclass
class GateVerdict:
    allowed: bool
    decision: str                      # "allow" | "deny" | "propose"
    reason: str


class Gate(Protocol):
    def decide(self, plan: ChangePlan, stage: Stage, approved: bool, dry_run: bool) -> GateVerdict: ...
    def outcome(self, plan: ChangePlan, stage: Stage, ok: bool, detail: str) -> None: ...


TIERS = ("namespace", "api", "host-privileged")         # the tool gateway's capability tiers, weakest first


def stage_attrs(plan: ChangePlan, stage: Stage, dry_run: bool, tier: str = "namespace") -> dict:
    destructive = stage.policy.rank >= PolicyClass.RESTART.rank or any(c.op is Op.DELETE for c in stage.changes)
    return {"tier": tier, "destructive": destructive, "risky": stage.policy.rank >= PolicyClass.DISRUPTIVE.rank,
            "needs_approval": stage.policy in APPROVAL_CLASSES, "policy_class": stage.policy.value,
            "blast": len(stage.changes) + len(plan.impact.nfs), "evidence": plan.fingerprint, "dry_run": dry_run,
            "targets": sorted({c.ref.target for c in stage.changes})}


class ToolGatewayGate:
    """The existing gateway client (toolgateway.check), asked once per stage with the plan fingerprint as evidence.
    A dry-run decision is recorded on the plan and not charged (the gateway sees attributes.dry_run)."""

    def __init__(self, principal: str = "", registry=None):
        self.principal = principal or os.getenv("AGENT_NAME", "agent")
        self.registry = registry

    def tier(self, stage: Stage) -> str:
        """The strictest tier the stage's adapters write with (their own declaration, not a guess)."""
        tiers = ["namespace"]
        for c in stage.changes:
            try:
                tiers.append(getattr(self.registry.adapter(c.ref.adapter, c.ref.target), "gateway_tier", "namespace"))
            except Exception:  # noqa: BLE001
                continue
        return max(tiers, key=lambda t: TIERS.index(t) if t in TIERS else len(TIERS))

    def decide(self, plan: ChangePlan, stage: Stage, approved: bool, dry_run: bool) -> GateVerdict:
        from TossiANAF_core import toolgateway
        keys = [c.ref.key() for c in stage.changes]
        v = toolgateway.check(self.principal, "change-stage", {"plan": plan.id, "stage": stage.n, "resources": keys},
                              ",".join(keys)[:500], stage_attrs(plan, stage, dry_run, self.tier(stage)),
                              approved=approved, explicit=approved, confidence=1.0, fault_id=plan.id,
                              has_evidence=True)
        return GateVerdict(v.allowed, v.decision, v.reason)

    def outcome(self, plan: ChangePlan, stage: Stage, ok: bool, detail: str) -> None:
        from TossiANAF_core import toolgateway
        toolgateway.report_outcome(self.principal, stage_attrs(plan, stage, False)["destructive"], ok, detail)


class AllowGate:
    """Tests and dry tooling: every stage allowed."""

    def decide(self, plan, stage, approved, dry_run) -> GateVerdict:
        return GateVerdict(True, "allow", "allow-all gate")

    def outcome(self, plan, stage, ok, detail) -> None:
        return None


def denied(v: GateVerdict, stage: Stage) -> PolicyDenied | ApprovalNeeded:
    if v.decision == "propose":
        return ApprovalNeeded(f"the gateway asks for approval of stage {stage.n}: {v.reason}")
    return PolicyDenied(f"the gateway denied stage {stage.n}: {v.reason}")
