# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
model.py — the Change Engine's data types (design §4, §5) and errors (§4.1).

Plain dataclasses with no live handles: everything here is JSON-serialisable and is what the TxnStore persists, the
master mirrors and the dashboard shows. `encode()` / `decode()` turn any of them into JSON and back, driven by the
type hints, so a new field never needs hand-written (de)serialisation.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import secrets
import time
import types
import typing
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

JSON = dict[str, Any]

# "<server>/<stack>" (§16.2): a server's registry name (or its address: the TossiANAF host is listed by IP) and a stack id
TARGET_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?/[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$")
LOCAL_SERVER = os.getenv("TOSSIANAF_LOCAL_SERVER", "local")      # the server TossiANAF runs on, until D1 names it


def local_target(stack: str) -> str:
    return f"{LOCAL_SERVER}/{stack}"


def new_id(prefix: str) -> str:
    """Time-ordered unique id: '<prefix>-<ms since epoch, hex><random>' (sorts by creation, no coordination)."""
    return f"{prefix}-{int(time.time() * 1000):011X}{secrets.token_hex(4).upper()}"


def canonical(obj: Any) -> str:
    """One text per value: sorted keys, no whitespace — what hashes and fingerprints are computed over."""
    return json.dumps(encode(obj), sort_keys=True, separators=(",", ":"), default=str)


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


# ---- resources ----------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class ResourceRef:
    target: str                        # "<server>/<stack>" (§16): which stack on which server; "three/tossicore"
    adapter: str                       # "tossicore", "ocudu", "deploy", "upf", "du", "host"
    kind: str                          # "NetworkSlice", "DuConfig", "Workload", ...
    name: str                          # identity within the kind (slice name, DU name, "eno2")
    scope: str = ""                    # namespace, node or instance scope; "" when global to the adapter

    def __post_init__(self):
        if not TARGET_RE.match(self.target):
            raise ValueError(f"target {self.target!r}: expected '<server>/<stack>'")
        for k in ("adapter", "kind", "scope"):
            if any(c in getattr(self, k) for c in ":|"):
                raise ValueError(f"{k} {getattr(self, k)!r} must not contain ':' or '|'")
        if not self.adapter or not self.kind or not self.name or "|" in self.name:
            raise ValueError("adapter, kind and name are required; name must not contain '|'")

    def key(self) -> str:
        return f"{self.target}|{self.adapter}:{self.kind}:{self.scope}:{self.name}"

    @classmethod
    def parse(cls, key: str) -> ResourceRef:
        target, _, rest = key.partition("|")
        parts = rest.split(":", 3)
        if len(parts) != 4:
            raise ValueError(f"not a resource key: {key!r}")
        return cls(target=target, adapter=parts[0], kind=parts[1], scope=parts[2], name=parts[3])

    def short(self) -> str:
        """For people: 'NetworkSlice internet (three/tossicore)'."""
        return f"{self.kind} {self.scope + '/' if self.scope else ''}{self.name} ({self.target})"


@dataclass
class Resource:
    ref: ResourceRef
    spec: JSON                         # declared configuration, canonical form (adapter.normalize)
    status: JSON = field(default_factory=dict)   # observed state, never written by the engine
    version: str = ""                  # etag / resourceVersion / helm revision / sha256 of the canonical spec
    owner: str = ""                    # who manages it: "helm:<release>", "<tag>:<agent>", "operator", ...


class Op(str, Enum):
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"


@dataclass
class PatchOp:                         # RFC 6902 subset; paths are checked against KindSchema.writable
    op: Literal["add", "replace", "remove"]
    path: str                          # JSON Pointer, e.g. "/ue-dnn-qos/dnn-mbr-downlink"
    value: Any = None


@dataclass
class Change:
    ref: ResourceRef
    op: Op
    patch: list[PatchOp] = field(default_factory=list)   # for UPDATE
    spec: JSON | None = None           # for CREATE (full spec)
    reason: str = ""                   # the planner's reason, shown on the dashboard
    cites: list[str] = field(default_factory=list)       # reference ids (refs.py) the reason rests on


# ---- expectations, preconditions, impact ---------------------------------------------------------------------------
PREDICATES = ("ok", "fail", "eq", "ne", "le", "ge", "contains", "absent", "present")


@dataclass
class Expectation:
    """A success or harm criterion that code can evaluate. Never free text.
    subject: a fact id ("du-cell:ocudu-du-2"), a fact field ("du-cell:ocudu-du-2#/value"), or a resource field
    ("adapter:<resource key>#/spec/..." | "#/status/..." | "#/exists")."""
    subject: str
    predicate: Literal["ok", "fail", "eq", "ne", "le", "ge", "contains", "absent", "present"]
    value: Any = None
    within_s: int = 120                # deadline for it to become true
    hold_s: int = 30                   # it must stay true this long (no single-sample verdicts)
    source: str = "plan"               # "plan" (the intent), "adapter-default", "precondition", "harm-baseline"

    def __post_init__(self):
        if self.predicate not in PREDICATES:
            raise ValueError(f"predicate {self.predicate!r} not in {PREDICATES}")
        if self.within_s < 0 or self.hold_s < 0:
            raise ValueError("within_s and hold_s are >= 0")

    def text(self) -> str:
        v = "" if self.predicate in ("ok", "fail", "absent", "present") else f" {self.value!r}"
        return f"{self.subject} {self.predicate}{v} (held {self.hold_s}s within {self.within_s}s)"


@dataclass
class Precondition:
    id: str                            # "ptp-locked", "vfs-bound:node1/eno2", "pfcp-read-timeout"
    expectation: Expectation           # measured now (within_s=0: one current read)
    met: bool | None = None            # None = could not be measured -> blocks (fail closed)
    detail: str = ""
    fix: Change | None = None          # a change TossiANAF can make to meet it (stage 0 of the plan)
    needs_operator: str = ""           # what only a person can do (BIOS, cabling, reboot), with exact instructions
    cites: list[str] = field(default_factory=list)
    # a recommendation, not a requirement (real-time tuning: CPU manager, isolation, governor): unmet or unmeasurable
    # it does not refuse the plan — the operator is asked to accept the risk, with what was measured
    advisory: bool = False
    # what the operator must know, never a reason to stop or to ask (operator 2026-10-20: "if there is no PTP, change
    # the config anyway and say the LiteON is not connected"): shown with the plan and its result
    inform: bool = False


DISRUPTION = ("none", "brief", "sessions-dropped", "outage")   # in increasing order


@dataclass
class Impact:
    resources: list[str] = field(default_factory=list)    # ResourceRef keys written
    dependents: list[str] = field(default_factory=list)   # keys of resources that depend on what is written
    nfs: list[str] = field(default_factory=list)          # NFs restarted or reconfigured ("<target>|amf")
    ues: list[str] = field(default_factory=list)          # SUPIs whose service is touched
    restarts: list[str] = field(default_factory=list)     # workloads that restart
    disruption: Literal["none", "brief", "sessions-dropped", "outage"] = "none"
    est_duration_s: int = 0
    notes: list[str] = field(default_factory=list)        # e.g. "SMF rebuilds all UPF nodes; PFCP pause ~20 s"
    excused: list[str] = field(default_factory=list)      # objects removed on purpose: their facts may fail or go
    disturbed: list[str] = field(default_factory=list)    # fact families measured THROUGH what restarts (a UE's
    #                                                        datapath): excused for the restart grace, then harm


class PolicyClass(str, Enum):
    CONFIG = "config"                  # reversible, no restart
    RESTART = "restart"                # reversible, causes restarts
    DISRUPTIVE = "disruptive"          # service disruption expected (sessions dropped, cell off air)
    NODE_WIDE = "node-wide"            # host-level, affects everything on the node -> approval
    PROTECTED_DATA = "protected-data"  # Mongo / NRF / subscriber credential writes -> approval
    IRREVERSIBLE = "irreversible"      # cannot be put back exactly (data delete) -> backup + approval

    @property
    def rank(self) -> int:
        return list(PolicyClass).index(self)


# ---- plans and transactions ----------------------------------------------------------------------------------------
@dataclass
class Stage:
    n: int
    changes: list[Change]
    canary: bool = False               # the first of several instances of one kind
    verify: list[Expectation] = field(default_factory=list)
    timeout_s: int = 600
    policy: PolicyClass = PolicyClass.CONFIG


@dataclass
class ChangePlan:
    id: str                            # "CP-..."
    intent: str
    operator: str
    changes: list[Change]
    desired: dict[str, Resource | None] = field(default_factory=dict)   # ref key -> desired (None: deleted)
    current: dict[str, Resource | None] = field(default_factory=dict)   # ref key -> as read when planned
    preconditions: list[Precondition] = field(default_factory=list)
    impact: Impact = field(default_factory=Impact)
    stages: list[Stage] = field(default_factory=list)
    success: list[Expectation] = field(default_factory=list)            # the intent's own success criteria
    policy: PolicyClass = PolicyClass.CONFIG                            # the strictest class over all changes
    classes: dict[str, PolicyClass] = field(default_factory=dict)       # ref key -> class of its change
    accept_disruption: Literal["none", "brief", "sessions-dropped", "outage"] = "none"   # what the intent accepts
    accept_risks: list[str] = field(default_factory=list)              # advisory preconditions the operator accepted
    verdict: Literal["ok", "clarify", "refused"] = "ok"
    refusal: JSON = field(default_factory=dict)                         # {reason, detail, ...} when refused
    questions: list[JSON] = field(default_factory=list)                 # open clarifications -> not executable
    validation: JSON = field(default_factory=dict)                      # per adapter report, gateway preview
    references: list[JSON] = field(default_factory=list)
    trace_id: str = ""
    fingerprint: str = ""              # sha256 over canonical changes + current versions (binds approvals)
    created_at: float = 0.0
    expires_at: float = 0.0            # current versions may move: a plan goes stale (default 15 min)

    def targets(self) -> list[str]:
        return sorted({c.ref.target for c in self.changes})


class TxnState(str, Enum):
    RECEIVED = "received"
    CLARIFYING = "clarifying"
    AWAITING_APPROVAL = "awaiting-approval"
    LEASED = "leased"
    APPLYING = "applying"
    VERIFYING = "verifying"
    PAUSED = "paused"                  # stopped at a stage boundary (kill switch, target unreachable); resume or cancel
    COMMITTED = "committed"
    ROLLING_BACK = "rolling-back"
    ROLLED_BACK = "rolled-back"
    REFUSED = "refused"                # validation / precondition / policy said no; nothing written
    FAILED = "failed"                  # rollback failed; resources quarantined, operator needed
    CANCELLED = "cancelled"


TERMINAL = frozenset({TxnState.COMMITTED, TxnState.ROLLED_BACK, TxnState.REFUSED, TxnState.FAILED,
                      TxnState.CANCELLED})
WAITING = frozenset({TxnState.RECEIVED, TxnState.CLARIFYING, TxnState.AWAITING_APPROVAL})


@dataclass
class Snapshot:
    ref: ResourceRef
    existed: bool
    version: str
    spec: JSON | None                  # full spec before the first write (secrets as references only)
    taken_at: float


@dataclass
class Approval:
    fingerprint: str                   # the plan it approves, exactly (a re-plan needs a new approval)
    by: str                            # operator identity (checked by the skill layer against the operator token)
    at: float
    note: str = ""


@dataclass
class Txn:
    id: str                            # "TX-..."
    plan_id: str
    state: TxnState = TxnState.RECEIVED
    stage: int = -1                    # the last stage whose writes began
    snapshots: dict[str, Snapshot] = field(default_factory=dict)   # ref key -> before this txn's first write
    applied: list[JSON] = field(default_factory=list)   # {ref, stage, idem, new_version, noop, restarted, at}
    lease_id: str = ""
    approval: Approval | None = None
    baseline: list[str] = field(default_factory=list)   # fact ids ok before the first write (harm reference, §7.6)
    events: list[JSON] = field(default_factory=list)    # newest last, bounded (the store keeps them all)
    error: JSON | None = None
    cancel_requested: str = ""         # who asked; checked at every stage boundary
    trace_id: str = ""
    created_at: float = 0.0
    updated_at: float = 0.0


# ---- adapter contract types (§5) ------------------------------------------------------------------------------------
@dataclass
class KindSchema:
    kind: str
    version: str                       # schema version; part of the plan fingerprint
    json_schema: JSON                  # full JSON Schema of the spec
    identity: list[str] = field(default_factory=lambda: ["/name"])   # pointers forming the name
    writable: list[str] = field(default_factory=list)  # pointers the planner may patch ("/cells/*/pci"; a subtree)
    immutable: list[str] = field(default_factory=list)  # pointers that need delete + create
    restart_on: list[str] = field(default_factory=list)  # pointers whose change restarts a workload
    secret: list[str] = field(default_factory=list)    # pointers holding credentials (only {"secretRef": ...})
    docs: dict[str, str] = field(default_factory=dict)  # pointer -> meaning, units, range (for the planner)
    policy: dict[str, PolicyClass] = field(default_factory=dict)   # pointer | "create" | "delete" -> class
    parallel_safe: bool = False        # independent instances may be written at the same time


@dataclass
class ValidationReport:
    ok: bool
    errors: list[JSON] = field(default_factory=list)    # {ref, pointer, message, source: schema|refint|system}
    warnings: list[JSON] = field(default_factory=list)
    validator: str = ""                # e.g. "json-schema+refint+ocudu --dryrun (image ...)"


@dataclass
class Dependency:
    from_key: str                      # the dependent
    to_key: str                        # what it depends on
    kind: Literal["uses", "references", "runs-on", "serves"] = "uses"
    blocking: bool = True              # a delete of to_key must wait for / drain from_key


@dataclass
class ApplyResult:
    ok: bool
    new_version: str = ""
    detail: str = ""
    restarted: list[str] = field(default_factory=list)
    noop: bool = False                 # desired == live: nothing written (an idempotent re-run)
    transient: bool = False


# ---- errors (§4.1) ------------------------------------------------------------------------------------------------
class ChangeError(Exception):
    terminal: bool = True              # terminal: stop and report; not terminal: the engine may retry or wait
    reason: str = "error"

    def __init__(self, message: str = "", **detail):
        super().__init__(message)
        self.detail = detail

    def as_json(self) -> JSON:
        return {"reason": self.reason, "message": str(self), **{k: encode(v) for k, v in self.detail.items()}}


class NoAdapter(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "no-adapter"


class NotFound(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "not-found"


class ClarificationNeeded(ChangeError):  # noqa: N818 — names from the design (§4.1)
    terminal, reason = False, "clarify"


class ValidationFailed(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "validation"


class PreconditionUnmet(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "precondition"


class PolicyDenied(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "policy"


class Quarantined(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "quarantined"


class ApprovalNeeded(ChangeError):  # noqa: N818 — names from the design (§4.1)
    terminal, reason = False, "approval"


class LeaseBusy(ChangeError):  # noqa: N818 — names from the design (§4.1)
    terminal, reason = False, "lease-busy"


class Paused(ChangeError):  # noqa: N818 — names from the design (§4.1)
    terminal, reason = False, "paused"


class Cancelled(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "cancelled"


class Expired(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "expired"


class LeaseLost(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "lease-lost"              # the lease expired or was taken: stop writing, put back what was written


class VersionConflict(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "version-conflict"        # the resource moved since it was read: re-plan, never overwrite


class ApplyFailed(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "apply"

    def __init__(self, ref: ResourceRef | None, message: str, transient: bool = False):
        super().__init__(message, ref=ref.key() if ref else "")
        self.ref, self.transient, self.terminal = ref, transient, not transient


class VerificationFailed(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "verification"


class RollbackFailed(ChangeError):  # noqa: N818 — names from the design (§4.1)
    reason = "rollback"


# ---- JSON codec ---------------------------------------------------------------------------------------------------
def encode(obj: Any) -> Any:
    """Any model value -> plain JSON (dataclasses as dicts, enums as their value)."""
    if isinstance(obj, Enum):
        return obj.value
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: encode(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, dict):
        return {str(k): encode(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [encode(v) for v in obj]
    return obj


_HINTS: dict[type, dict[str, Any]] = {}


def _hints(cls: type) -> dict[str, Any]:
    h = _HINTS.get(cls)
    if h is None:
        h = _HINTS[cls] = typing.get_type_hints(cls)      # resolved in the class's own module
    return h


def decode(tp: Any, value: Any) -> Any:
    """Plain JSON -> the model type `tp` (recursively; unknown fields are ignored, so old records still load)."""
    if value is None or tp is Any:
        return value
    origin = typing.get_origin(tp)
    if origin in (typing.Union, types.UnionType):
        args = [a for a in typing.get_args(tp) if a is not type(None)]
        if len(args) == 1:
            return decode(args[0], value)
        for a in args:                                    # a real union: the first type that decodes cleanly
            try:
                return decode(a, value)
            except (TypeError, ValueError, KeyError):
                continue
        return value
    if origin is Literal:
        return value
    if origin in (list, tuple, set, frozenset):
        (arg,) = typing.get_args(tp)[:1] or (Any,)
        return origin(decode(arg, v) for v in value) if origin is not list else [decode(arg, v) for v in value]
    if origin is dict:
        _, vt = typing.get_args(tp) or (str, Any)
        return {k: decode(vt, v) for k, v in value.items()}
    if isinstance(tp, type) and issubclass(tp, Enum):
        return tp(value)
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        if not isinstance(value, dict):
            raise TypeError(f"{tp.__name__}: expected an object, got {type(value).__name__}")
        hints = _hints(tp)
        kw = {f.name: decode(hints[f.name], value[f.name]) for f in dataclasses.fields(tp) if f.name in value}
        return tp(**kw)
    return value
