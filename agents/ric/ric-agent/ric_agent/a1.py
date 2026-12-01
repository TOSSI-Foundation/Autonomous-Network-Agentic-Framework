# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A1 policies and xApp settings changed by hand from the NMS, without TOSSI Agents (operator 2026-11-28: "manual changes
without agents in every domain"). Pure checks only: the engine does the calls (A1 mediator through Kong, Helm for xApps).

A policy value is checked against its type's create_schema before it is sent (required fields, no unknown fields, the
field types), so the operator reads a plain reason instead of the A1 mediator's 400. An xApp's settings are the
`controls` part of its Helm values: only the keys the chart already has may change, each keeping its type."""
from __future__ import annotations

import json
import re

POLICY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

_JSON_TYPES = {"string": (str,), "integer": (int,), "number": (int, float), "boolean": (bool,), "object": (dict,),
               "array": (list,), "null": (type(None),)}


def type_id(v) -> int:
    try:
        n = int(str(v))
    except ValueError:
        raise ValueError(f"the policy type {v!r} is not a number") from None
    if n < 0 or n > 2**31:
        raise ValueError(f"the policy type {n} is out of range")
    return n


def policy_id(v) -> str:
    s = str(v or "")
    if not POLICY_ID.fullmatch(s):
        raise ValueError("a policy id is 1-64 letters, digits, dot, dash or underscore, starting with a letter or digit")
    return s


def _is(value, kinds) -> bool:
    kinds = kinds if isinstance(kinds, list) else [kinds]
    for k in kinds:
        py = _JSON_TYPES.get(k)
        if py is None:
            return True                     # a type this check does not know: the A1 mediator decides
        if isinstance(value, bool) and k in ("integer", "number"):
            continue                        # in Python True is an int; in JSON it is not
        if isinstance(value, py):
            return True
    return False


def check_value(value, schema: dict | None) -> list[str]:
    """The problems of `value` against a type's create_schema (top level only), in plain words. [] = it looks right."""
    if not isinstance(value, dict):
        return ["the policy value must be a JSON object ({...})"]
    s = schema or {}
    props = s.get("properties") or {}
    out = [f"'{k}' is needed" for k in s.get("required") or [] if k not in value]
    if s.get("additionalProperties") is False:
        out += [f"'{k}' is not a field of this policy type (fields: {', '.join(props) or 'none'})" for k in value if k not in props]
    for k, v in value.items():
        want = (props.get(k) or {}).get("type")
        if want and not _is(v, want):
            out.append(f"'{k}' must be {' or '.join(want) if isinstance(want, list) else want}, not {json.dumps(v)}")
    return out


def check_controls(new, have: dict) -> list[str]:
    """The problems of new xApp settings `new` against the chart's current `controls` `have`: same keys, same types."""
    if not isinstance(new, dict) or not new:
        return ["the settings must be a JSON object with at least one setting"]
    out = []
    for k, v in new.items():
        if k not in have:
            out.append(f"'{k}' is not a setting of this xApp (settings: {', '.join(have) or 'none'})")
        elif type(v) is not type(have[k]) and not (isinstance(v, (int, float)) and isinstance(have[k], (int, float))
                                                   and not isinstance(v, bool) and not isinstance(have[k], bool)):
            out.append(f"'{k}' must stay a {type(have[k]).__name__}, not {json.dumps(v)}")
    return out
