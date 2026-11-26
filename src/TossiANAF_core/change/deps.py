# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
deps.py — the dependency graph over the resources a plan touches, and the stages it runs in (design §7.4).

Order rule, for every edge "A uses B" between two touched resources:
  * B is created / updated / kept  -> B's change goes first (a device group exists before the slice that names it);
  * B is deleted                   -> A's change goes first (A stops using B before B goes; deletes run in reverse).
Then: precondition fixes are stage 0; several instances of one kind start with a canary; a change stricter than
RESTART (disruptive, node-wide, protected data, irreversible) always runs in a stage of its own, so it is verified on
its own; independent changes of one adapter share a stage.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Mapping

from TossiANAF_core.change.model import Change, Dependency, Op, PolicyClass, Stage, ValidationFailed


def edges(changes: list[Change], deps: Iterable[Dependency]) -> dict[str, set[str]]:
    """before[key] = keys whose change must run before key's change. Only edges between touched resources."""
    ops = {c.ref.key(): c.op for c in changes}
    before: dict[str, set[str]] = {k: set() for k in ops}
    for d in deps:
        a, b = d.from_key, d.to_key                     # a uses b
        if a not in ops or b not in ops or a == b:
            continue
        if ops[b] is Op.DELETE:
            before[b].add(a)                            # a lets go of b first
        else:
            before[a].add(b)                            # b exists (in its new form) first
    return before


def layers(keys: list[str], before: Mapping[str, set[str]]) -> list[list[str]]:
    """Kahn's algorithm, level by level, deterministic (sorted). A cycle is a planning error, never guessed."""
    indeg = {k: len(before.get(k, ())) for k in keys}
    after: dict[str, set[str]] = defaultdict(set)
    for k in keys:
        for b in before.get(k, ()):
            after[b].add(k)
    level = sorted(k for k in keys if indeg[k] == 0)
    out, done = [], 0
    while level:
        out.append(level)
        done += len(level)
        nxt = []
        for k in level:
            for n in after[k]:
                indeg[n] -= 1
                if indeg[n] == 0:
                    nxt.append(n)
        level = sorted(nxt)
    if done != len(keys):
        cyc = sorted(k for k in keys if indeg[k] > 0)
        raise ValidationFailed(f"the changes depend on each other in a cycle: {', '.join(cyc[:6])}", cycle=cyc)
    return out


def blocking_outside(changes: list[Change], deps: Iterable[Dependency]) -> list[Dependency]:
    """Invariant I12: a delete whose resource is still used by something the plan does not change (or delete)."""
    ops = {c.ref.key(): c.op for c in changes}
    return [d for d in deps if d.blocking and ops.get(d.to_key) is Op.DELETE and d.from_key not in ops]


def stages(changes: list[Change], deps: Iterable[Dependency], classes: Mapping[str, PolicyClass],
           fixes: Iterable[Change] = (), canary: bool = True, timeout_s: int = 600) -> list[Stage]:
    """The plan's stages, numbered from 0. `fixes` (precondition fixes) run first, in their own dependency order."""
    by_key = {c.ref.key(): c for c in changes}
    fix_keys = [c.ref.key() for c in fixes]
    deps = list(deps)
    out: list[Stage] = []

    def emit(group: list[Change], is_canary: bool = False) -> None:
        pol = max((classes.get(c.ref.key(), PolicyClass.CONFIG) for c in group), key=lambda p: p.rank)
        out.append(Stage(n=len(out), changes=group, canary=is_canary, timeout_s=timeout_s, policy=pol))

    for part in ([k for k in fix_keys if k in by_key], [k for k in by_key if k not in set(fix_keys)]):
        if not part:
            continue
        sub = [by_key[k] for k in part]
        for level in layers(part, edges(sub, deps)):
            strict = [k for k in level if classes.get(k, PolicyClass.CONFIG).rank > PolicyClass.RESTART.rank]
            normal = [k for k in level if k not in strict]
            groups: dict[tuple[str, str], list[str]] = defaultdict(list)
            for k in normal:
                c = by_key[k]
                groups[(c.ref.target, c.ref.adapter)].append(k)
            for _, ks in sorted(groups.items()):
                kinds: dict[tuple[str, Op], list[str]] = defaultdict(list)
                for k in ks:
                    kinds[(by_key[k].ref.kind, by_key[k].op)].append(k)
                lead = [ks_[0] for ks_ in kinds.values() if canary and len(ks_) > 1]
                if lead:                                 # several instances of one kind: one first, then the rest
                    emit([by_key[k] for k in sorted(lead)], is_canary=True)
                rest = [k for k in ks if k not in lead]
                if rest:
                    emit([by_key[k] for k in sorted(rest)])
            for k in sorted(strict):                     # never mixed: verified on its own
                emit([by_key[k]])
    return out
