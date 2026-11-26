# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
resolve.py — current state + proposed changes -> desired state. Pure: no I/O, no clock.

JSON Pointer (RFC 6901) and the RFC 6902 subset the planner may use (add / replace / remove), checked against the
kind's schema: only `writable` pointers, never an `immutable` one (that is a delete + create), and a `secret` pointer
only ever holds a {"secretRef": ...} reference, never a value. The adapter's `normalize` then gives the canonical
form, so two ways of saying the same thing give the same desired spec (and the same version hash).
"""
from __future__ import annotations

import copy
from typing import Any, Callable, Mapping

from TossiANAF_core.change.model import JSON, Change, KindSchema, Op, PatchOp, Resource, digest
from TossiANAF_core.names import TAG


# ---- JSON Pointer -------------------------------------------------------------------------------------------------
def parse_pointer(ptr: str) -> list[str]:
    if ptr == "":
        return []
    if not ptr.startswith("/"):
        raise ValueError(f"JSON pointer must start with '/': {ptr!r}")
    return [p.replace("~1", "/").replace("~0", "~") for p in ptr[1:].split("/")]


def _index(seg: str, n: int, allow_end: bool) -> int:
    if seg == "-" and allow_end:
        return n
    if not seg.isdigit() or (len(seg) > 1 and seg[0] == "0"):
        raise KeyError(f"not an array index: {seg!r}")
    i = int(seg)
    if i > n or (i == n and not allow_end):
        raise KeyError(f"index {i} out of range ({n})")
    return i


def get(doc: Any, ptr: str, default: Any = KeyError) -> Any:
    cur = doc
    try:
        for seg in parse_pointer(ptr):
            if isinstance(cur, list):
                cur = cur[_index(seg, len(cur), False)]
            elif isinstance(cur, dict):
                cur = cur[seg]
            else:
                raise KeyError(seg)
    except (KeyError, IndexError):
        if default is KeyError:
            raise KeyError(ptr) from None
        return default
    return cur


def _parent(doc: Any, ptr: str) -> tuple[Any, str]:
    segs = parse_pointer(ptr)
    if not segs:
        raise KeyError("the whole document cannot be patched; use a create")
    parent = get(doc, "".join("/" + s.replace("~", "~0").replace("/", "~1") for s in segs[:-1]))
    return parent, segs[-1]


def apply_op(doc: Any, op: PatchOp) -> None:
    """In place. add: create or set (an array index inserts, '-' appends); replace: the target must exist;
    remove: the target must exist."""
    parent, last = _parent(doc, op.path)
    if isinstance(parent, list):
        if op.op == "add":
            parent.insert(_index(last, len(parent), True), copy.deepcopy(op.value))
        elif op.op == "replace":
            parent[_index(last, len(parent), False)] = copy.deepcopy(op.value)
        else:
            del parent[_index(last, len(parent), False)]
    elif isinstance(parent, dict):
        if op.op == "add":
            parent[last] = copy.deepcopy(op.value)
        elif last not in parent:
            raise KeyError(f"{op.path} does not exist ({op.op})")
        elif op.op == "replace":
            parent[last] = copy.deepcopy(op.value)
        else:
            del parent[last]
    else:
        raise KeyError(f"{op.path}: the parent is not an object or array")


def covers(pattern: str, ptr: str) -> bool:
    """Does a schema pointer pattern cover `ptr`? '*' matches one segment; a pattern covers its whole subtree, so
    '/cells/*' covers '/cells/0/pci'. An array index or '-' in `ptr` is matched by '*'."""
    p, s = parse_pointer(pattern), parse_pointer(ptr)
    return len(s) >= len(p) and all(a == "*" or a == b for a, b in zip(p, s))


def touches(pattern: str, ptr: str) -> bool:
    """Do `pattern` and `ptr` overlap — one inside the other (replacing '/a' rewrites '/a/b'; replacing '/a/b'
    changes '/a')?"""
    p, s = parse_pointer(pattern), parse_pointer(ptr)
    return all(a == "*" or b == "*" or a == b for a, b in zip(p, s))


SECRET_MSG = 'a secret is set only as {"secretRef": "<Secret>/<key>"}, never as a value'


def _is_secret_ref(v: Any) -> bool:
    return isinstance(v, dict) and set(v) == {"secretRef"} and isinstance(v["secretRef"], str) and v["secretRef"]


def check_patch(schema: KindSchema, patch: list[PatchOp]) -> list[JSON]:
    """Schema-level errors in a patch (no state needed)."""
    errs = []
    for op in patch:
        try:
            parse_pointer(op.path)
        except ValueError as e:
            errs.append({"pointer": op.path, "message": str(e), "source": "schema"})
            continue
        if op.op not in ("add", "replace", "remove"):
            errs.append({"pointer": op.path, "message": f"unsupported op {op.op!r}", "source": "schema"})
        if not any(covers(w, op.path) for w in schema.writable):
            allowed = ", ".join(schema.writable) or "none"
            errs.append({"pointer": op.path, "source": "schema",
                         "message": f"not writable in {schema.kind} (writable: {allowed})"})
        hit = [i for i in schema.immutable if touches(i, op.path)]
        if hit:
            errs.append({"pointer": op.path, "message": f"{hit[0]} is immutable: it needs a delete and a create",
                         "source": "schema"})
        for sp in schema.secret:
            if touches(sp, op.path) and op.op != "remove" and not _secret_values_ok(sp, op):
                errs.append({"pointer": op.path, "message": SECRET_MSG, "source": "schema"})
    return errs


def _secret_values_ok(secret_ptr: str, op: PatchOp) -> bool:
    if covers(secret_ptr, op.path):                      # the op writes the secret field (or inside it)
        return _is_secret_ref(op.value)
    rel = parse_pointer(secret_ptr)[len(parse_pointer(op.path)):]     # the op writes a parent: look inside its value
    return _secret_inside_ok(op.value, rel)


def _secret_inside_ok(value: Any, rel: list[str]) -> bool:
    if not rel:
        return _is_secret_ref(value)
    head, rest = rel[0], rel[1:]
    if isinstance(value, dict):
        items = value.values() if head == "*" else ([value[head]] if head in value else [])
    elif isinstance(value, list):
        items = value if head == "*" else ([value[int(head)]] if head.isdigit() and int(head) < len(value) else [])
    else:
        return True
    return all(_secret_inside_ok(v, rest) for v in items)


def secrets_ok(schema: KindSchema, spec: JSON) -> list[JSON]:
    """A full spec (create) holds secrets only as references."""
    return [{"pointer": sp, "message": SECRET_MSG, "source": "schema"}
            for sp in schema.secret if not _secret_inside_ok(spec, parse_pointer(sp))]


def identity_errors(schema: KindSchema, spec: JSON, name: str) -> list[JSON]:
    """The spec's identity pointers name the resource (a slice called 'a' cannot be created as 'b')."""
    errs = []
    for ptr in schema.identity[:1]:
        v = get(spec, ptr, None)
        if v is not None and str(v) != name:
            errs.append({"pointer": ptr, "message": f"identity {v!r} does not match the resource name {name!r}",
                         "source": "schema"})
    return errs


# ---- desired state -------------------------------------------------------------------------------------------------
def resolve(changes: list[Change], current: Mapping[str, Resource | None], schema_of: Callable[[Change], KindSchema],
            normalize: Callable[[Change, JSON], JSON]) -> tuple[dict[str, Resource | None], list[JSON]]:
    """-> (desired by ref key, errors). Each resource appears in at most one change (the planner merges patches)."""
    desired: dict[str, Resource | None] = {}
    errors: list[JSON] = []
    seen: set[str] = set()
    for ch in changes:
        key = ch.ref.key()
        if key in seen:
            errors.append({"ref": key, "message": "the resource appears in two changes: merge them into one",
                           "source": "schema"})
            continue
        seen.add(key)
        schema = schema_of(ch)
        cur = current.get(key)
        errs: list[JSON] = []
        if ch.op is Op.CREATE:
            if cur is not None:
                errs.append({"message": f"{ch.ref.short()} already exists: update it instead", "source": "refint"})
            elif not isinstance(ch.spec, dict):
                errs.append({"message": "a create needs the full spec", "source": "schema"})
            else:
                errs += identity_errors(schema, ch.spec, ch.ref.name) + secrets_ok(schema, ch.spec)
                if not errs:
                    spec = normalize(ch, copy.deepcopy(ch.spec))
                    desired[key] = Resource(ref=ch.ref, spec=spec, version=digest(spec), owner=TAG)
        elif ch.op is Op.UPDATE:
            if cur is None:
                errs.append({"message": f"{ch.ref.short()} does not exist: create it instead", "source": "refint"})
            elif not ch.patch:
                errs.append({"message": "an update needs a patch", "source": "schema"})
            else:
                errs += check_patch(schema, ch.patch)
                if not errs:
                    spec = copy.deepcopy(cur.spec)
                    for op in ch.patch:
                        try:
                            apply_op(spec, op)
                        except (KeyError, ValueError) as e:
                            errs.append({"pointer": op.path, "message": str(e).strip("'\""), "source": "schema"})
                    if not errs:
                        spec = normalize(ch, spec)
                        desired[key] = Resource(ref=ch.ref, spec=spec, version=digest(spec), owner=cur.owner)
        elif ch.op is Op.DELETE:
            if cur is None:
                errs.append({"message": f"{ch.ref.short()} does not exist: nothing to delete", "source": "refint"})
            else:
                desired[key] = None
        errors += [{"ref": key, **e} for e in errs]
    return desired, errors


def changed_pointers(before: JSON | None, after: JSON | None, prefix: str = "") -> list[str]:
    """The leaf pointers that differ between two specs (for policy: which fields did this change touch)."""
    if before == after:
        return []
    if isinstance(before, dict) and isinstance(after, dict):
        out = []
        for k in sorted(set(before) | set(after)):
            seg = prefix + "/" + str(k).replace("~", "~0").replace("/", "~1")
            out += changed_pointers(before.get(k), after.get(k), seg) if k in before and k in after else [seg]
        return out
    if isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        out = []
        for i, (a, b) in enumerate(zip(before, after)):
            out += changed_pointers(a, b, f"{prefix}/{i}")
        return out
    return [prefix or "/"]
