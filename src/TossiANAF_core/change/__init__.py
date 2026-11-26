# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
TossiANAF_core.change — the Change Engine (design approved 2026-10-17).

Every operator-requested change (a slice, a QoS value, a DU split, a scale-out, a delete, a host setting), on any
server and stack TossiANAF watches, goes through ONE durable transaction over typed resources:

    plan:    read -> resolve (pure patches) -> validate (schema + system validator) -> preconditions (measured,
             fail closed) -> impact -> policy class -> stages (dependency order, canary, disruptive steps alone)
    execute: guard -> approval (bound to the plan fingerprint) -> lease (addresses shared with repairs) ->
             per stage: kill switch, gateway, snapshot, conditional idempotent apply, verify (held expectations +
             harm check) -> commit | automatic rollback (conditional restores, quarantine if that fails)

Adapters (`adapters/`) know one system each; the engine never knows a system. A new change type is a new combination
of existing resources, not code. Resources are addressed per target ("<server>/<stack>", §16), so the same engine
changes the stack it runs next to and a stack on another server.
"""
from TossiANAF_core.change.model import (  # noqa: F401
    Approval,
    Change,
    ChangePlan,
    Expectation,
    Impact,
    Op,
    PatchOp,
    PolicyClass,
    Precondition,
    Resource,
    ResourceRef,
    Stage,
    Txn,
    TxnState,
)
