# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
fake.py — an in-memory managed system for the engine tests, the fault-injection tests and the conformance suite.

Three kinds that exercise every engine path:
  Group  {name, members, qos{mbr}, key}   members/qos writable, qos restarts the 'fake-nf', key is a secret
  Slice  {name, group, sst, sd}           uses a Group (dependency + referential integrity), sst immutable
  Host   {name, vfs}                      vfs is node-wide (needs approval)
Fault injection: `fail` (per operation: a queue of "transient" | "terminal" | Exception), `bump` (someone else edits
a resource), `system_reject` (the system validator refuses), `observed` (status per key), `writes` (a log).
"""
from __future__ import annotations

import copy
import threading
from typing import Mapping

from TossiANAF_core.change.adapters.base import BaseAdapter
from TossiANAF_core.change.model import (
    JSON,
    ApplyResult,
    Change,
    Dependency,
    Impact,
    KindSchema,
    Op,
    PolicyClass,
    Precondition,
    Resource,
    ResourceRef,
    VersionConflict,
)

SCHEMAS = {
    "Group": KindSchema(
        kind="Group", version="1",
        json_schema={"type": "object", "required": ["name", "members"], "additionalProperties": False,
                     "properties": {"name": {"type": "string", "pattern": "^[a-z0-9-]+$"},
                                    "members": {"type": "integer", "minimum": 0, "maximum": 100000},
                                    "qos": {"type": "object", "additionalProperties": False,
                                            "properties": {"mbr": {"type": "integer", "minimum": 1}}},
                                    "key": {"type": "object", "required": ["secretRef"],
                                            "properties": {"secretRef": {"type": "string"}}}}},
        writable=["/members", "/qos", "/key"], restart_on=["/qos"], secret=["/key"],
        docs={"/members": "number of members", "/qos/mbr": "max bit rate, Mbps"},
        policy={"/key": PolicyClass.PROTECTED_DATA, "delete": PolicyClass.RESTART}, parallel_safe=True),
    "Slice": KindSchema(
        kind="Slice", version="1",
        json_schema={"type": "object", "required": ["name", "group", "sst"], "additionalProperties": False,
                     "properties": {"name": {"type": "string"}, "group": {"type": "string"},
                                    "sst": {"type": "integer", "minimum": 1, "maximum": 255},
                                    "sd": {"type": "string", "pattern": "^[0-9a-f]{6}$"}}},
        writable=["/group", "/sd"], immutable=["/sst"], docs={"/sd": "slice differentiator, 6 hex digits"}),
    "Host": KindSchema(
        kind="Host", version="1",
        json_schema={"type": "object", "required": ["name", "vfs"],
                     "properties": {"name": {"type": "string"}, "vfs": {"type": "integer", "minimum": 0}}},
        writable=["/vfs"], policy={"/vfs": PolicyClass.NODE_WIDE}),
}


class FakeSystem:
    """The backend: shared by every FakeAdapter instance of one target (a fresh adapter sees the same state)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.data: dict[str, tuple[JSON, int]] = {}          # key -> (spec, revision)
        self.rev = 0
        self.fail: dict[str, list] = {"read": [], "write": [], "validate": []}
        self.system_reject: dict[str, str] = {}              # key -> message (system validator)
        self.observed: dict[str, JSON] = {}
        self.writes: list[tuple[str, str]] = []              # (op, key)
        self.preconditions: dict[str, list[Precondition]] = {}
        self.impacts: dict[str, Impact] = {}
        self.secrets: dict[str, str] = {}                     # secretRef -> value (a Kubernetes Secret)
        self.raw: dict[str, str] = {}                         # key -> the credential the backend was given
        self.hooks: dict[str, object] = {}                    # "before_write" | "after_write": fn(op, key)

    def seed(self, ref: ResourceRef, spec: JSON) -> None:
        with self.lock:
            self.rev += 1
            self.data[ref.key()] = (copy.deepcopy(spec), self.rev)

    def bump(self, ref: ResourceRef, **fields) -> None:
        """Someone else changes the resource (a version moves under the engine)."""
        with self.lock:
            spec, _ = self.data[ref.key()]
            self.rev += 1
            self.data[ref.key()] = ({**spec, **fields}, self.rev)

    def _maybe_fail(self, op: str, ref: ResourceRef | None = None):
        q = self.fail.get(op) or []
        if not q:
            return
        f = q.pop(0)
        if f == "transient":
            raise TimeoutError(f"fake {op} timed out")
        if f == "terminal":
            raise RuntimeError(f"fake {op} refused")
        if isinstance(f, BaseException):
            raise f


class FakeAdapter(BaseAdapter):
    name = "fake"

    def __init__(self, target: str, system: FakeSystem):
        super().__init__(target)
        self.sys = system

    def kinds(self) -> Mapping[str, KindSchema]:
        return SCHEMAS

    def _res(self, key: str) -> Resource | None:
        row = self.sys.data.get(key)
        if row is None:
            return None
        spec, rev = row
        ref = ResourceRef.parse(key)
        return Resource(ref=ref, spec=copy.deepcopy(spec), version=str(rev), owner="fake",
                        status=copy.deepcopy(self.sys.observed.get(key, {})))

    def read(self, ref: ResourceRef) -> Resource | None:
        self.sys._maybe_fail("read", ref)
        with self.sys.lock:
            return self._res(ref.key())

    def list(self, kind: str, scope: str = "") -> list[Resource]:
        with self.sys.lock:
            out = [self._res(k) for k in sorted(self.sys.data)]
        return [r for r in out if r and r.ref.kind == kind and r.ref.target == self.target
                and (not scope or r.ref.scope == scope)]

    def normalize(self, kind: str, spec: JSON) -> JSON:
        if kind == "Slice" and isinstance(spec.get("sd"), str):
            spec["sd"] = spec["sd"].lower()
        return spec

    def validate_refs(self, desired, current) -> list[JSON]:
        errs = []
        for key, res in desired.items():
            if res is None or res.ref.kind != "Slice":
                continue
            gref = ResourceRef(self.target, self.name, "Group", res.spec["group"], res.ref.scope)
            gk = gref.key()
            exists = desired[gk] is not None if gk in desired else gk in self.sys.data
            if not exists:
                errs.append({"ref": key, "pointer": "/group", "message": f"group {res.spec['group']!r} does not exist",
                             "source": "refint"})
        for key, res in desired.items():                  # a group still used by a slice that stays
            if res is not None or ResourceRef.parse(key).kind != "Group":
                continue
            name = ResourceRef.parse(key).name
            for sk, (spec, _) in list(self.sys.data.items()):
                if ResourceRef.parse(sk).kind == "Slice" and spec.get("group") == name and \
                        (sk not in desired or (desired[sk] is not None and desired[sk].spec.get("group") == name)):
                    errs.append({"ref": key, "message": f"still used by {sk}", "source": "refint"})
        return errs

    def validate_system(self, desired, current) -> list[JSON]:
        self.sys._maybe_fail("validate")
        return [{"ref": k, "message": m, "source": "system"} for k, m in self.sys.system_reject.items() if k in desired]

    def validator_name(self) -> str:
        return "json-schema+refint+fake-system"

    def dependencies(self, ref: ResourceRef, desired: Resource | None = None) -> list[Dependency]:
        out = []
        if desired is not None and ref.kind == "Slice":            # the edge the desired state creates
            g = ResourceRef(self.target, self.name, "Group", desired.spec["group"], ref.scope).key()
            out.append(Dependency(from_key=ref.key(), to_key=g, kind="uses", blocking=True))
        with self.sys.lock:
            rows = {k: s for k, (s, _) in self.sys.data.items()}
        if ref.kind == "Slice" and ref.key() in rows:
            g = ResourceRef(self.target, self.name, "Group", rows[ref.key()]["group"], ref.scope).key()
            out.append(Dependency(from_key=ref.key(), to_key=g, kind="uses", blocking=True))
        if ref.kind == "Group":
            for k, s in rows.items():
                if ResourceRef.parse(k).kind == "Slice" and s.get("group") == ref.name:
                    out.append(Dependency(from_key=k, to_key=ref.key(), kind="uses", blocking=True))
        return out

    def preconditions(self, change: Change, desired, current) -> list[Precondition]:
        return copy.deepcopy(self.sys.preconditions.get(change.ref.key(), []))

    def impact(self, change: Change, desired, current) -> Impact:
        if change.ref.key() in self.sys.impacts:
            return copy.deepcopy(self.sys.impacts[change.ref.key()])
        restarts = []
        if change.op is Op.UPDATE and any(p.path.startswith("/qos") for p in change.patch):
            restarts = ["fake-nf"]
        return Impact(resources=[change.ref.key()], restarts=restarts, nfs=restarts,
                      disruption="brief" if restarts else "none", est_duration_s=10)

    def observe(self, ref: ResourceRef) -> JSON:
        return copy.deepcopy(self.sys.observed.get(ref.key(), {}))

    def _write(self, ref: ResourceRef, spec: JSON | None, live: Resource | None, expect_version: str) -> ApplyResult:
        self.sys._maybe_fail("write", ref)
        hook = self.sys.hooks.get("before_write")
        if hook:
            hook("delete" if spec is None else "write", ref.key())
        res = self._write_locked(ref, spec, expect_version)
        hook = self.sys.hooks.get("after_write")
        if hook:
            hook("delete" if spec is None else "write", ref.key())
        return res

    def _write_locked(self, ref: ResourceRef, spec: JSON | None, expect_version: str) -> ApplyResult:
        with self.sys.lock:
            row = self.sys.data.get(ref.key())
            if str(row[1] if row else "") != expect_version:          # native conditional write
                raise VersionConflict(f"{ref.short()} moved during the write", ref=ref.key())
            if spec is None:
                self.sys.data.pop(ref.key(), None)
                self.sys.writes.append(("delete", ref.key()))
                return ApplyResult(ok=True, new_version="", detail="deleted")
            sref = (spec.get("key") or {}).get("secretRef")
            if sref:                                          # the backend gets the value, read the reference
                self.sys.raw[ref.key()] = self.sys.secrets.get(sref, "")
            self.sys.rev += 1
            self.sys.data[ref.key()] = (copy.deepcopy(spec), self.sys.rev)
            self.sys.writes.append(("create" if row is None else "update", ref.key()))
            restarted = ["fake-nf"] if row and spec.get("qos") != row[0].get("qos") else []
            return ApplyResult(ok=True, new_version=str(self.sys.rev), detail="written", restarted=restarted)
