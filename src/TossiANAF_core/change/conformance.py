# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
conformance.py — the adapter conformance suite (design §13.2). Every adapter passes it against a fake or a
disposable real backend before it is registered:

  C1 dry run writes nothing                       C5 a delete restores (the resource comes back as it was)
  C2 apply twice = one write + a no-op             C6 a create restores (the resource goes away)
  C3 a version mismatch raises VersionConflict     C7 a restore never overwrites someone else's later change
  C4 update -> restore(snapshot) round-trips       C8 secrets never appear in read / summary / snapshot
                                                   C9 a timeout is a transient ApplyFailed

Usage (in a test):  failures = conformance.run(lambda: MyAdapter(target), [Case(...)]); assert not failures
"""
from __future__ import annotations

import copy
import json
import traceback
from dataclasses import dataclass, field
from typing import Callable

from TossiANAF_core.change import resolve
from TossiANAF_core.change.model import (
    ApplyFailed,
    Change,
    Op,
    PatchOp,
    Resource,
    ResourceRef,
    VersionConflict,
    digest,
    encode,
)


@dataclass
class Case:
    create: Change                                   # CREATE of a resource that does not exist yet
    update: list[PatchOp]                            # a valid patch for it
    secret_values: list[str] = field(default_factory=list)   # raw credentials the backend holds: must never leak
    bump: Callable[[ResourceRef], None] | None = None         # someone else edits the resource
    inject_timeout: Callable[[str], None] | None = None       # the next "read" | "write" times out
    cleanup: Callable[[ResourceRef], None] | None = None


def _desired(ad, change: Change, base: dict | None) -> Resource | None:
    if change.op is Op.DELETE:
        return None
    if change.op is Op.CREATE:
        spec = ad.normalize(change.ref.kind, copy.deepcopy(change.spec))
    else:
        spec = copy.deepcopy(base)
        for op in change.patch:
            resolve.apply_op(spec, op)
        spec = ad.normalize(change.ref.kind, spec)
    return Resource(ref=change.ref, spec=spec, version=digest(spec))


def run(make: Callable[[], object], cases: list[Case]) -> list[str]:
    failures: list[str] = []
    for case in cases:
        ref = case.create.ref
        for name, check in _CHECKS:
            ad = make()
            try:
                check(ad, case, ref)
            except AssertionError as e:
                failures.append(f"{ad.name} {ref.kind} {name}: {e}")
            except Exception as e:  # noqa: BLE001 — any crash is a failure of the contract
                tb = traceback.format_exc(limit=3)
                failures.append(f"{ad.name} {ref.kind} {name}: {type(e).__name__}: {e}\n{tb}")
            finally:
                try:
                    live = make().read(ref)
                    if live is not None:
                        if case.cleanup:
                            case.cleanup(ref)
                        else:
                            make().apply(Change(ref, Op.DELETE), None, live.version, f"cleanup:{name}", False)
                except Exception:  # noqa: BLE001
                    pass
    return failures


def _create(ad, case: Case, ref: ResourceRef):
    res = ad.apply(case.create, _desired(ad, case.create, None), "", f"c:{ref.key()}", False)
    assert res.ok and not res.noop, f"create failed: {res}"
    live = ad.read(ref)
    assert live is not None, "created resource cannot be read back"
    return live


def c1_dry_run(ad, case: Case, ref):
    assert ad.read(ref) is None, "the resource must not exist before the suite"
    res = ad.apply(case.create, _desired(ad, case.create, None), "", "dry", True)
    assert res.ok, f"dry run refused a valid create: {res.detail}"
    assert ad.read(ref) is None, "dry run wrote the resource"


def c2_idempotent(ad, case: Case, ref):
    live = _create(ad, case, ref)
    again = ad.apply(case.create, _desired(ad, case.create, None), "", f"c:{ref.key()}", False)
    assert again.ok and again.noop, f"second identical apply was not a no-op: {again}"
    assert ad.read(ref).version == live.version, "second identical apply changed the version"


def c3_conflict(ad, case: Case, ref):
    live = _create(ad, case, ref)
    upd = Change(ref, Op.UPDATE, patch=case.update)
    try:
        ad.apply(upd, _desired(ad, upd, live.spec), "not-the-live-version", "u", False)
    except VersionConflict:
        pass
    else:
        raise AssertionError("a write against a stale version did not raise VersionConflict")
    assert ad.read(ref).version == live.version, "a refused write still changed the resource"


def c4_update_restore(ad, case: Case, ref):
    live = _create(ad, case, ref)
    snap = ad.snapshot(ref)
    upd = Change(ref, Op.UPDATE, patch=case.update)
    res = ad.apply(upd, _desired(ad, upd, live.spec), live.version, "u", False)
    assert res.ok and not res.noop, f"update failed: {res}"
    after = ad.read(ref)
    assert after.spec != live.spec, "the update did not change the spec"
    rb = ad.restore(snap, after.version, "rb")
    assert rb.ok, f"restore failed: {rb}"
    back = ad.read(ref)
    assert json.dumps(back.spec, sort_keys=True) == json.dumps(snap.spec, sort_keys=True), "restore did not round-trip"
    again = ad.restore(snap, back.version, "rb")
    assert again.ok and again.noop, "a second restore was not a no-op"


def c5_delete_restore(ad, case: Case, ref):
    live = _create(ad, case, ref)
    snap = ad.snapshot(ref)
    res = ad.apply(Change(ref, Op.DELETE), None, live.version, "d", False)
    assert res.ok, f"delete failed: {res}"
    assert ad.read(ref) is None, "delete left the resource"
    rb = ad.restore(snap, "", "rb")
    assert rb.ok and ad.read(ref) is not None, "restore of a deleted resource did not bring it back"
    assert json.dumps(ad.read(ref).spec, sort_keys=True) == json.dumps(snap.spec, sort_keys=True)


def c6_create_restore(ad, case: Case, ref):
    snap = ad.snapshot(ref)
    assert not snap.existed
    live = _create(ad, case, ref)
    rb = ad.restore(snap, live.version, "rb")
    assert rb.ok and ad.read(ref) is None, "restore of a created resource did not remove it"


def c7_no_overwrite(ad, case: Case, ref):
    if case.bump is None:
        return
    live = _create(ad, case, ref)
    snap = ad.snapshot(ref)
    upd = Change(ref, Op.UPDATE, patch=case.update)
    res = ad.apply(upd, _desired(ad, upd, live.spec), live.version, "u", False)
    case.bump(ref)
    try:
        ad.restore(snap, res.new_version, "rb")
    except VersionConflict:
        return
    raise AssertionError("restore overwrote a change made after ours")


def c8_secrets(ad, case: Case, ref):
    if not case.secret_values:
        return
    _create(ad, case, ref)
    blobs = [json.dumps(encode(ad.read(ref)), default=str), json.dumps(encode(ad.snapshot(ref)), default=str),
             json.dumps(ad.summary([ref.kind]), default=str)]
    for v in case.secret_values:
        assert all(v not in b for b in blobs), "a secret value left the adapter"


def c9_timeout(ad, case: Case, ref):
    if case.inject_timeout is None:
        return
    case.inject_timeout("write")
    try:
        ad.apply(case.create, _desired(ad, case.create, None), "", "t", False)
    except ApplyFailed as e:
        assert e.transient, "a timeout must be transient"
    else:
        raise AssertionError("a write timeout did not raise ApplyFailed")


_CHECKS = [("C1 dry-run", c1_dry_run), ("C2 idempotent", c2_idempotent), ("C3 conflict", c3_conflict),
           ("C4 update/restore", c4_update_restore), ("C5 delete/restore", c5_delete_restore),
           ("C6 create/restore", c6_create_restore), ("C7 no-overwrite", c7_no_overwrite),
           ("C8 secrets", c8_secrets), ("C9 timeout", c9_timeout)]
