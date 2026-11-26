# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
base.py — the adapter contract (design §5) and the base every adapter builds on.

A concrete adapter implements `kinds`, `read`, `list` and `_write` (plus the planning hooks it knows better than the
defaults). The base makes the contract rules hold for all of them (§5.1):
  * idempotency — before any write, live == desired is a no-op (a re-run after a crash writes nothing);
  * conditional writes — the live version must equal the version the plan was made against, else VersionConflict;
  * dry run — every check, no write;
  * restore — back to the snapshot, conditional on the live version still being ours (never over someone else's
    later change), deleting what did not exist;
  * secrets — only {"secretRef": ...} ever leaves an adapter;
  * I/O errors — timeouts and connection errors are transient ApplyFailed, everything else terminal.
"""
from __future__ import annotations

import copy
import time
from typing import Iterable, Mapping, Protocol, runtime_checkable

from TossiANAF_core.change import resolve
from TossiANAF_core.change.model import (
    JSON,
    ApplyFailed,
    ApplyResult,
    Change,
    ChangeError,
    Dependency,
    Expectation,
    Impact,
    KindSchema,
    Op,
    Precondition,
    Resource,
    ResourceRef,
    Snapshot,
    ValidationReport,
    VersionConflict,
    canonical,
)

TRANSIENT = (TimeoutError, ConnectionError)


@runtime_checkable
class Adapter(Protocol):
    name: str
    target: str

    def kinds(self) -> Mapping[str, KindSchema]: ...
    def read(self, ref: ResourceRef) -> Resource | None: ...
    def list(self, kind: str, scope: str = "") -> list[Resource]: ...
    def summary(self, kinds: Iterable[str]) -> JSON: ...
    def normalize(self, kind: str, spec: JSON) -> JSON: ...
    def validate(self, desired: Mapping[str, Resource | None],
                 current: Mapping[str, Resource | None]) -> ValidationReport: ...
    def dependencies(self, ref: ResourceRef, desired: Resource | None = None) -> list[Dependency]: ...
    def preconditions(self, change: Change, desired: Resource | None,
                      current: Resource | None) -> list[Precondition]: ...
    def impact(self, change: Change, desired: Resource | None, current: Resource | None) -> Impact: ...
    def default_expectations(self, change: Change, desired: Resource | None) -> list[Expectation]: ...
    def snapshot(self, ref: ResourceRef) -> Snapshot: ...
    def apply(self, change: Change, desired: Resource | None, expect_version: str, idem_key: str,
              dry_run: bool) -> ApplyResult: ...
    def restore(self, snap: Snapshot, expect_version: str | None, idem_key: str) -> ApplyResult: ...
    def observe(self, ref: ResourceRef) -> JSON: ...


def same(a: JSON | None, b: JSON | None) -> bool:
    return canonical(a) == canonical(b)


def mask_secrets(schema: KindSchema, spec: JSON) -> JSON:
    """Any value at a secret pointer that is not a reference becomes {"secretRef": "redacted"} (a backend that
    returns credentials on read never leaks them past the adapter)."""
    out = copy.deepcopy(spec)
    for sp in schema.secret:
        _mask(out, resolve.parse_pointer(sp))
    return out


def _mask(node, segs: list[str]) -> None:
    if not segs:
        return
    head, rest = segs[0], segs[1:]
    if isinstance(node, dict):
        keys = list(node) if head == "*" else [head] if head in node else []
        for k in keys:
            if rest:
                _mask(node[k], rest)
            elif not resolve._is_secret_ref(node[k]):
                node[k] = {"secretRef": "redacted"}
    elif isinstance(node, list):
        idx = range(len(node)) if head == "*" else [int(head)] if head.isdigit() and int(head) < len(node) else []
        for i in idx:
            if rest:
                _mask(node[i], rest)
            elif not resolve._is_secret_ref(node[i]):
                node[i] = {"secretRef": "redacted"}


class BaseAdapter:
    name = "base"
    gateway_tier = "namespace"         # tool-gateway tier its writes use: namespace | api | host-privileged

    def __init__(self, target: str):
        self.target = target

    # ---- to implement ----
    def kinds(self) -> Mapping[str, KindSchema]:
        raise NotImplementedError

    def read(self, ref: ResourceRef) -> Resource | None:
        raise NotImplementedError

    def list(self, kind: str, scope: str = "") -> list[Resource]:
        raise NotImplementedError

    def _write(self, ref: ResourceRef, spec: JSON | None, live: Resource | None, expect_version: str) -> ApplyResult:
        """Create (live None), update, or delete (spec None). Use `expect_version` natively when the backend can
        (resourceVersion, etag); the base already compared it just before calling."""
        raise NotImplementedError

    # ---- planning (pure) ----
    def summary(self, kinds: Iterable[str]) -> JSON:
        out = {}
        for k in kinds:
            sch = self.kinds().get(k)
            if sch is None:
                continue
            items = self.guard_read(lambda k=k: self.list(k))
            out[k] = [{"name": r.ref.name, "scope": r.ref.scope, "spec": mask_secrets(sch, r.spec)} for r in items[:50]]
        return {"target": self.target, "adapter": self.name, "resources": out}

    def normalize(self, kind: str, spec: JSON) -> JSON:
        return spec

    def validate(self, desired: Mapping[str, Resource | None],
                 current: Mapping[str, Resource | None]) -> ValidationReport:
        errors: list[JSON] = []
        names = []
        for key, res in desired.items():
            if res is None:
                continue
            sch = self.kinds()[res.ref.kind]
            names.append(sch.kind)
            errors += [{"ref": key, **e} for e in schema_errors(sch, res.spec)]
        if not errors:
            errors += self.validate_refs(desired, current)
        if not errors:
            errors += self.validate_system(desired, current)
        return ValidationReport(ok=not errors, errors=errors, validator=self.validator_name())

    def validator_name(self) -> str:
        return "json-schema+refint"

    def validate_refs(self, desired: Mapping[str, Resource | None],
                      current: Mapping[str, Resource | None]) -> list[JSON]:
        """Referential integrity (a slice names a device group that exists after the change)."""
        return []

    def validate_system(self, desired: Mapping[str, Resource | None],
                        current: Mapping[str, Resource | None]) -> list[JSON]:
        """The system's own validator (a dry-run, a rendering, a validator Job). No side effects."""
        return []

    def dependencies(self, ref: ResourceRef, desired: Resource | None = None) -> list[Dependency]:
        """Edges of `ref`: what it uses and what uses it now, plus what its DESIRED state will use (a new slice uses
        its device group). Keys may name resources the plan does not touch (dependents outside the plan)."""
        return []

    def preconditions(self, change: Change, desired: Resource | None, current: Resource | None) -> list[Precondition]:
        return []

    def impact(self, change: Change, desired: Resource | None, current: Resource | None) -> Impact:
        return Impact(resources=[change.ref.key()], est_duration_s=5)

    def default_expectations(self, change: Change, desired: Resource | None) -> list[Expectation]:
        key = change.ref.key()
        if desired is None:
            return [Expectation(subject=f"adapter:{key}#", predicate="absent", within_s=60, hold_s=10,
                                source="adapter-default")]
        return [Expectation(subject=f"adapter:{key}#/spec", predicate="eq", value=desired.spec, within_s=60,
                            hold_s=10, source="adapter-default")]

    def observe(self, ref: ResourceRef) -> JSON:
        return {}

    # ---- execution ----
    def guard_read(self, fn):
        try:
            return fn()
        except ChangeError:
            raise
        except TRANSIENT as e:
            raise ApplyFailed(None, f"{self.name}@{self.target}: read failed: {e}", transient=True) from e

    def snapshot(self, ref: ResourceRef) -> Snapshot:
        live = self.guard_read(lambda: self.read(ref))
        return Snapshot(ref=ref, existed=live is not None, version=live.version if live else "",
                        spec=copy.deepcopy(live.spec) if live else None, taken_at=time.time())

    def apply(self, change: Change, desired: Resource | None, expect_version: str, idem_key: str,
              dry_run: bool) -> ApplyResult:
        ref = change.ref
        live = self.guard_read(lambda: self.read(ref))
        want = desired.spec if desired is not None else None
        if (want is None and live is None) or (want is not None and live is not None and same(live.spec, want)):
            return ApplyResult(ok=True, new_version=live.version if live else "", noop=True,
                               detail="already as desired")
        if (live.version if live else "") != expect_version:
            raise VersionConflict(f"{ref.short()} changed since it was planned "
                                  f"(planned {expect_version or 'absent'}, live {live.version if live else 'absent'})",
                                  ref=ref.key())
        if (change.op is Op.CREATE) != (live is None):
            raise VersionConflict(f"{ref.short()}: expected it to {'not ' if change.op is Op.CREATE else ''}exist",
                                  ref=ref.key())
        if dry_run:
            return self._dry_run(ref, want, live)
        return self._guarded_write(ref, want, live, expect_version)

    def _dry_run(self, ref: ResourceRef, spec: JSON | None, live: Resource | None) -> ApplyResult:
        return ApplyResult(ok=True, detail="dry-run: checks passed, nothing written")

    def _guarded_write(self, ref, spec, live, expect_version) -> ApplyResult:
        try:
            return self._write(ref, spec, live, expect_version)
        except ChangeError:
            raise
        except TRANSIENT as e:
            raise ApplyFailed(ref, f"{ref.short()}: {type(e).__name__}: {e}", transient=True) from e
        except Exception as e:  # noqa: BLE001 — unknown errors are terminal, never retried blindly
            raise ApplyFailed(ref, f"{ref.short()}: {type(e).__name__}: {e}", transient=False) from e

    def restore(self, snap: Snapshot, expect_version: str | None, idem_key: str) -> ApplyResult:
        """Back to the snapshot. `expect_version`: the version this transaction last wrote (None: skip the check —
        only for a resource whose write outcome is unknown, re-read just before)."""
        ref = snap.ref
        live = self.guard_read(lambda: self.read(ref))
        if (not snap.existed and live is None) or (snap.existed and live is not None and same(live.spec, snap.spec)):
            return ApplyResult(ok=True, new_version=live.version if live else "", noop=True, detail="already restored")
        if expect_version is not None and (live.version if live else "") != expect_version:
            raise VersionConflict(f"{ref.short()} was changed by someone else after this change: not overwritten",
                                  ref=ref.key())
        return self._guarded_write(ref, copy.deepcopy(snap.spec) if snap.existed else None, live,
                                   live.version if live else "")


def schema_errors(schema: KindSchema, spec: JSON) -> list[JSON]:
    """JSON Schema (2020-12) errors, each with its pointer."""
    if not schema.json_schema:
        return []
    import jsonschema
    v = jsonschema.Draft202012Validator(schema.json_schema)
    out = []
    for e in sorted(v.iter_errors(spec), key=lambda e: list(e.absolute_path)):
        ptr = "".join("/" + str(p).replace("~", "~0").replace("/", "~1") for p in e.absolute_path)
        out.append({"pointer": ptr or "/", "message": e.message[:300], "source": "schema"})
    return out
