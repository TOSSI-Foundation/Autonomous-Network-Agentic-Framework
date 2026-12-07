# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
registry.py — which adapters exist, one instance per (adapter, target), and which agent instance executes each
(design §10.4, §16.9).

An adapter is registered once with a factory `factory(target) -> Adapter`; the factory decides whether that target's
stack supports it (raising NoAdapter if not). Executors follow §16.2: a role bound per SERVER (the host executor,
`infra-agent-<server>`) or per TARGET (the role's one instance, bound to that stack: `ran-layers-agent`); on the TossiANAF host
itself the bare role name is today's agent, so a single-server site keeps its names.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Callable, Literal

from TossiANAF_core.change.model import LOCAL_SERVER, KindSchema, NoAdapter, ResourceRef, ValidationFailed


@dataclass
class Entry:
    factory: Callable[[str], object]
    role: str                                              # executor role ("infra-agent")
    per: Literal["server", "target"] = "server"
    kind_roles: dict[str, str] = field(default_factory=dict)   # kind -> role when kinds differ (CU vs DU kinds)


def instance_name(role: str, target: str, per: str) -> str:
    """The agent that executes on `target`: a server's own executor ('infra-agent-<server>'), or the role's instance
    for a stack — the fleet runs ONE instance per stack role, bound to its target, under the role's own name."""
    from TossiANAF_core import target as _target
    server = target.split("/", 1)[0]
    if server == LOCAL_SERVER:
        return role
    return _target.instance(role, server) if per == "server" else role


class Registry:
    def __init__(self):
        self._entries: dict[str, Entry] = {}
        self._live: dict[tuple[str, str], object] = {}
        self._lock = threading.Lock()

    def register(self, name: str, factory: Callable[[str], object], role: str,
                 per: Literal["server", "target"] = "server", kind_roles: dict[str, str] | None = None) -> None:
        with self._lock:
            self._entries[name] = Entry(factory, role, per, dict(kind_roles or {}))
            for k in [k for k in self._live if k[0] == name]:
                self._live.pop(k)                          # re-registration replaces live instances

    def unregister(self, name: str) -> None:
        with self._lock:
            self._entries.pop(name, None)
            for k in [k for k in self._live if k[0] == name]:
                self._live.pop(k)

    def names(self) -> list[str]:
        return sorted(self._entries)

    def adapter(self, name: str, target: str):
        with self._lock:
            ent = self._entries.get(name)
            if ent is None:
                raise NoAdapter(f"no adapter '{name}' (known: {', '.join(sorted(self._entries)) or 'none'})",
                                adapter=name)
            inst = self._live.get((name, target))
            if inst is None:
                inst = self._live[(name, target)] = ent.factory(target)
            return inst

    def forget(self, target: str) -> None:
        """A target was deselected or its access changed: drop its instances (rebuilt on next use)."""
        with self._lock:
            for k in [k for k in self._live if k[1] == target]:
                self._live.pop(k)

    def schema(self, ref: ResourceRef) -> KindSchema:
        kinds = self.adapter(ref.adapter, ref.target).kinds()
        sch = kinds.get(ref.kind)
        if sch is None:
            raise ValidationFailed(f"adapter '{ref.adapter}' has no kind '{ref.kind}' "
                                   f"(kinds: {', '.join(sorted(kinds))})", ref=ref.key())
        return sch

    def executor(self, ref: ResourceRef) -> str:
        ent = self._entries.get(ref.adapter)
        if ent is None:
            raise NoAdapter(f"no adapter '{ref.adapter}'", adapter=ref.adapter)
        return instance_name(ent.kind_roles.get(ref.kind, ent.role), ref.target, ent.per)

    def kind_index(self, targets: list[str]) -> dict:
        """{target: {adapter: {kind: {version, writable, docs}}}} — what the planner may change, per target."""
        out: dict = {}
        for t in targets:
            for name in self.names():
                try:
                    kinds = self.adapter(name, t).kinds()
                except NoAdapter:
                    continue
                out.setdefault(t, {})[name] = {k: {"version": s.version, "writable": s.writable, "docs": s.docs}
                                               for k, s in kinds.items()}
        return out


REGISTRY = Registry()
