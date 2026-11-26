# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
model.py — shared data types for all the agents (cp / upf / infra / master).

Pure dataclasses (no engine imports) so every module can depend on them. The Domain
object is how a thin agent pack injects its KPIs, ontology, runbooks and probes into the
shared engines.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable


# --- perception ------------------------------------------------------------- #
# A FACT is one checked observation, tri-state: ok=True (checked, fine), False (checked, broken),
# None (UNKNOWN — could not look, or nothing to look at). Rules enforced here, not by convention:
#  * no scope, no OK: a fact that cannot name WHAT it was filtered to (a TEID, an interface, an object)
#    may corroborate but never prove health — a raw port counter once "proved" uplink from LAN noise.
#  * a fix is offered only for a FAIL backed by a live read / capture (confidence high|medium), never
#    for an inference from metrics or logs.
CONFIDENCE = ("high", "medium", "low")   # live kernel/API read | pod exec / packet capture | metric/log


def prefer(new: dict, cur: dict | None) -> bool:
    """Two agents published the same fact id: does the merged view keep `new` over `cur`? The newer one — except when
    both are about their own server and the servers differ (both carry `server`): those are two things sharing a name,
    and a failing one is kept over a healthy one (live 2026-10-22: three's and five's executors both publish
    known-good:cluster:rke2-server; newest-wins showed three's down cluster as fine every other cycle)."""
    if cur is None:
        return True
    if new.get("server") and cur.get("server") and new["server"] != cur["server"]:
        nf, cf = new.get("status") == "fail", cur.get("status") == "fail"
        if nf != cf:
            return nf
    return new.get("collected_at", 0) > cur.get("collected_at", 0)


def fact(id: str, ok: bool | None, owner: str, evidence: str, *, source: str, scope: str = "",
         confidence: str = "high", fix: str | None = None, max_age_s: int = 150, na: str = "", **extra) -> dict:
    """`na`: why this fact does not apply right now (e.g. "no gNB connected") -> status "n/a": neither a
    fault nor unknown, and it never counts toward health. A check that needs a UE session is n/a, not
    failed, while there is no RAN."""
    if na:
        return {"id": id, "ok": None, "status": "n/a", "owner": owner, "source": source, "scope": scope,
                "confidence": confidence, "evidence": f"n/a — {na}. {evidence}".strip(), "fix": None,
                "collected_at": time.time(), "max_age_s": max_age_s, **extra}
    if ok is True and not scope:
        ok, evidence = None, f"{evidence} (unscoped: cannot prove OK)"
    return {"id": id, "ok": ok, "status": "unknown" if ok is None else ("ok" if ok else "fail"),
            "owner": owner, "source": source, "scope": scope, "confidence": confidence,
            "evidence": evidence,
            "fix": fix if ok is False and confidence in ("high", "medium") else None,
            "collected_at": time.time(), "max_age_s": max_age_s, **extra}


@dataclass
class Kpi:
    name: str
    value: float | None
    healthy: bool | None       # None = no data
    detail: str = ""


@dataclass
class Signals:
    kpis: dict[str, Kpi] = field(default_factory=dict)
    logs: dict[str, str] = field(default_factory=dict)
    events: str = ""
    nf_ready: dict[str, bool | None] = field(default_factory=dict)   # None: not read (the cluster did not answer)
    probes: dict[str, Any] = field(default_factory=dict)   # domain-specific (mongo rs, bessctl…)
    # operational context: is the core ACTUALLY serving right now (a gNB connected / live
    # sessions / traffic)? None = unknown. Lets diagnosis tell a service-IMPACTING fault from a
    # LATENT one — e.g. a PFCP heartbeat failing is urgent under load but latent on an idle core.
    service_active: bool | None = None
    facts: list[dict] = field(default_factory=list)          # checked user-plane facts (see fact())
    causal: dict = field(default_factory=dict)               # root-cause analysis over the facts (causality.py)

    def unhealthy(self) -> list[Kpi]:
        return [k for k in self.kpis.values() if k.healthy is False]

    def health(self) -> str:
        """'fail' if any fact failed; 'ok' if at least one fact is FRESHLY confirmed ok and nothing is failing;
        'unknown' only when nothing is currently confirmed working (all idle / unreadable / stale). A single
        unreadable probe or idle-UE 'unknown' among many ok facts must NOT drag the whole agent to unknown — it
        did, and the portal showed a healthy agent (65 ok facts, 0 failing) as 'unknown' (2026-10-01)."""
        now = time.time()
        facts = [f for f in self.facts if f["status"] != "n/a"]
        if any(f["status"] == "fail" for f in facts):
            return "fail"
        fresh = [f for f in facts if now - f.get("collected_at", 0) <= f.get("max_age_s", 150)]
        if any(f["status"] == "ok" for f in fresh):
            return "ok"
        return "unknown"

    def indicators(self) -> list[dict[str, Any]]:
        """Normalised evidence block: one consistent row per telemetry signal so an explanation can
        be ANCHORED to a real indicator value (KPIs, operational context, NF readiness, probes).
        `healthy` is the tri-state verdict (True/False/None=no-data); `expected` states the target."""
        rows: list[dict[str, Any]] = []
        for n, k in self.kpis.items():
            rows.append({"indicator": n, "observed": k.value, "healthy": k.healthy,
                         "expected": k.detail, "source": "kpi"})
        rows.append({"indicator": "service_active", "observed": self.service_active,
                     "healthy": None, "expected": "a gNB connected / live sessions", "source": "context"})
        for n, r in self.nf_ready.items():
            rows.append({"indicator": f"{n}_ready", "observed": r, "healthy": r,
                         "expected": True, "source": "k8s"})
        for n, v in (self.probes or {}).items():
            rows.append({"indicator": n, "observed": v, "healthy": None, "expected": "", "source": "probe"})
        for f in self.facts:
            rows.append({"indicator": f["id"], "observed": f["evidence"], "healthy": f["ok"],
                         "expected": f"owner={f['owner']} scope={f['scope'] or '-'}",
                         "source": f"{f['source']} ({f['confidence']})"})
        return rows

    def evidence(self) -> dict[str, Any]:
        return {
            "schema_version": "tossi-anaf-evidence/1.0",
            "kpis": {n: {"value": k.value, "healthy": k.healthy, "detail": k.detail}
                     for n, k in self.kpis.items()},
            "unhealthy_kpis": [k.name for k in self.unhealthy()],
            "service_active": self.service_active,
            "health": self.health(),
            "root_causes": [{"fact": r["fact"]["id"], "owner": r["fact"]["owner"], "explains": r["explains"]}
                            for r in (self.causal or {}).get("roots", [])],
            "indicators": self.indicators(),          # facts are rows here (not duplicated)
            "logs": self.logs, "events": self.events,
            "nf_ready": self.nf_ready, "probes": self.probes,
        }


# --- detection -------------------------------------------------------------- #
@dataclass
class Match:
    score: float
    evidence: list[str]


@dataclass
class FaultSignature:
    """A recognisable fault, classified as an ITU-T X.733 / 3GPP TS 28.532 alarm.

    id is a descriptive slug (NOT F1/E2/O1 — those collide with 3GPP/O-RAN interface
    names). event_type/probable_cause/severity are X.733; usecase maps to a 3GPP TS 28.545
    fault-supervision use case; cause_ref is the triggering protocol cause code.
    """
    id: str
    name: str
    detector: Callable[[Signals], Match]
    event_type: str = "processingErrorAlarm"   # X.733: communications|processingError|equipment|qualityOfService|environmental Alarm
    probable_cause: str = ""                    # X.733 probableCause
    severity: str = "major"                     # X.733 perceivedSeverity: critical|major|minor|warning|indeterminate
    usecase: str = ""                           # 3GPP TS 28.545 fault-supervision use case
    cause_ref: str = ""                         # protocol cause (NGAP 38.413 / 5GMM 24.501 / PFCP 29.244 / SBI)
    root_cause: str = ""
    # Does this fault's real-world IMPACT require the core to be actively serving (a gNB
    # connected / live sessions / traffic)? True  ⇒ a datapath/session/throughput fault that is
    # LATENT (monitor, don't escalate) while the core is idle — it only harms live service.
    # False ⇒ an infra/config/state/credential fault (crashloop, mongo, cert, unknown-PLMN) that
    # is a real problem regardless of whether anything is connected right now. Default False so a
    # newly added fault is never silently suppressed.
    service_dependent: bool = False
    attribution: str = "core"                   # "core" (operator-fixable here) | "external" (RAN/UE-side; notify operator)


@dataclass
class Diagnosis:
    fault_id: str | None
    root_cause: str
    confidence: float
    evidence: list[str] = field(default_factory=list)
    alternatives: list[str] = field(default_factory=list)
    method: str = "ontology"
    alarm: dict = field(default_factory=dict)   # X.733/3GPP-FM: {eventType,probableCause,perceivedSeverity,usecase,causeRef}
    rca: str = ""                               # human-readable RCA (rendered from rca_struct) — ambiguous/novel branch
    rca_struct: dict = field(default_factory=dict)  # structured anchored verdict: {checks:[{indicator,observed,expected,verdict}],root_cause,attribution,confidence,next_step}


# --- remediation ------------------------------------------------------------ #
@dataclass
class Step:
    action: str                       # a primitive name registered in remediation.PRIMITIVES
    args: dict = field(default_factory=dict)
    when: str = ""                    # evidence condition gating this step
    verify_kpi: str = ""              # KPI that must go healthy for this step to count


@dataclass
class Runbook:
    fault_id: str
    name: str
    source: str                       # "operator-proven" | "learned"
    proof: str
    steps: list[Step]
    absolute: bool = False            # False ⇒ a better verified fix may supersede it


@dataclass
class ActionResult:
    ok: bool
    detail: str
    dry_run: bool = False
    # the typed action that puts back what this one changed ({"action", "args"}), when it can be put back;
    # run automatically if the change harms the stack (a restart has none: it cannot be undone)
    undo: dict | None = None
    # True = the action found nothing to change (idempotent no-op): whatever clears the fault afterwards, it was not
    # this action — it is never credited or learned as the fix (live 2026-09-30: "no stale NRF registration to
    # repair" was stored as the WORKED fix for a fault that went quiet because the gNB was down)
    noop: bool = False


# --- skills / results ------------------------------------------------------- #
@dataclass
class SkillResult:
    ok: bool
    outputs: dict[str, Any] = field(default_factory=dict)
    message: str = ""
    needs_negotiation: dict | None = None
    events: list[dict] = field(default_factory=list)


# --- the agent domain (dependency-injected into the shared engines) --------- #
@dataclass
class Domain:
    name: str                                    # agent name (registry key)
    org: str
    description: str
    kpis: list[Callable[[], Kpi]]                # KPI evaluators (use tools.prom_query)
    log_foci: dict[str, str] = field(default_factory=dict)   # pod-substr -> grep
    ready_nfs: list[str] = field(default_factory=list)       # pods to readiness-check
    probes: Callable[[], dict] | None = None                # extra domain signals
    facts: Callable[[Signals], list[dict]] | None = None     # domain facts derived from probes (see fact())
    ontology: list[FaultSignature] = field(default_factory=list)
    runbooks: dict[str, Runbook] = field(default_factory=dict)
    slot_schema: dict = field(default_factory=dict)
    conditions: dict[str, Callable[[Signals], bool]] = field(default_factory=dict)
    extra_primitives: dict[str, Callable] = field(default_factory=dict)
    action_hint: str = ""          # extra tool vocabulary this domain exposes to the LLM (e.g. node ops)
    # which SHARED baseline facts perception injects for this domain. "core" = the 5GC baseline
    # (AMF N2 SCTP gnb-n2, UPF N4 pfcp-association, datapath user-plane facts) that cp/upf/infra rely
    # on. A non-core domain (e.g. a RAN L1 agent that owns neither the AMF's N2 nor the UPF's N4)
    # sets its own baseline so it is not handed core facts it cannot own — it supplies its baseline
    # entirely through `facts`. Default "core" keeps every existing agent byte-for-byte unchanged.
    baseline: str = "core"
    # the SKILLS-RAG scope this agent retrieves spec/vendor doctrine within (skillrag.retrieve filter):
    # e.g. {"domain":"core","layer":"cp"} or {"domain":"ran","layer":"l1","vendor":["aerial","generic"]}.
    # This is how "which skills are THIS agent's" is enforced — the agent only ever asks for its scope.
    # Empty = retrieve across the whole corpus (used until the skills owner confirms the metadata schema).
    rag_scope: dict = field(default_factory=dict)
    # a fast re-read of the settings this agent MEASURES directly (a host route, a NAT rule, a sysctl...): returns the
    # FAILING ones as facts. Run every TOSSIANAF_SENTINEL_S by the self-monitor, so a break is repaired without waiting for
    # a full perception cycle (live 2026-10-16: a deleted route waited 72 s for the cycle under load). None = no sentinel.
    sentinel: Callable[[], list[dict]] | None = None
