# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
selfrepair.py — a step that failed on its ARGUMENTS is run again with them fixed, the way an engineer re-runs a command
with the path they meant (operator 2026-10-18: "if something failing why its not trying like you do?"). Live: the
Orchestration Center asked read-reference for /home/three/ran-charms/three-n310-split8.yaml in the step's instruction
but passed path '' — the skill refused, every later step was skipped and the run failed.

Only skills that cannot change the network are repaired (never one tagged changes-network or actuation), once. The
fixed arguments come from the request itself (the step's instruction, the intent, the task context): the model is
given the skill's contract, the arguments, the request and the error, and every value it proposes must be written in
that request — nothing is invented. A repair that changes nothing is not tried.
"""
from __future__ import annotations

import json
import os
import re

from TossiANAF_core import config
from TossiANAF_core.model import SkillResult

ENABLED = os.getenv("TOSSIANAF_SELF_REPAIR", "on").lower() in ("on", "1", "true", "yes")
TIMEOUT_S = int(os.getenv("TOSSIANAF_SELF_REPAIR_TIMEOUT_S", "45"))
_NO_WRITE = ("changes-network", "actuation")
ARG_ERROR = re.compile(r"not a plain absolute path|not a valid|missing|required|invalid|bad (argument|name|namespace|"
                       r"release)|must be|must name|no such (file|folder|path)|empty|unknown (key|name|object)|"
                       r"outside the folders|give (it|the|a)\b", re.I)


def repairable(skill) -> bool:
    return ENABLED and not any(t in (getattr(skill, "tags", None) or []) for t in _NO_WRITE)


def request_text(params: dict, ctx: dict) -> str:
    """What the step was asked in words: its instruction, the request / intent, and the task context's."""
    keys = ("instruction", "request", "question", "intent")
    parts = [str(d.get(k)) for d in (params or {}, ctx or {}) for k in keys if isinstance(d, dict) and d.get(k)]
    return "\n".join(dict.fromkeys(parts))[:4000]


def _grounded(v, text: str) -> bool:
    """A proposed value is usable only when the request writes it (lists: every item)."""
    if isinstance(v, list):
        return all(_grounded(x, text) for x in v)
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return str(v) in text
    return isinstance(v, str) and bool(v.strip()) and v.strip().lower() in text.lower()


def prompt(skill, params: dict, text: str, error: str) -> str:
    shown = {k: v for k, v in (params or {}).items() if k not in ("instruction", "intent", "request", "question")}
    return (f'A step called the skill "{skill.id}" and it failed on its arguments.\n'
            f"The skill: {skill.description}\n"
            f"Arguments given: {json.dumps(shown, default=str)[:1500]}\n"
            f"The error: {error[:400]}\n"
            f"What the step was asked:\n{text}\n\n"
            "Answer with ONE JSON object: the corrected arguments (only the ones to change). Use only values written "
            "in what the step was asked (an absolute path, a name, a list of words from it). If what it was asked "
            "does not contain the value, answer {}.")


def _ask(text: str) -> str:
    with config.operator_lane(True):
        return config.chat(config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY, text, TIMEOUT_S,
                           purpose="self-repair")


def fix(skill, params: dict, ctx: dict, error: str, ask=None) -> dict | None:
    """Arguments fixed from the request, or None when the request does not say them."""
    from TossiANAF_core.change.planner import parse_json
    text = request_text(params, ctx)
    if not text:
        return None
    try:
        out = parse_json((ask or _ask)(prompt(skill, params, text, error)) or "")
    except Exception:  # noqa: BLE001 — no model: no repair, the original failure stands
        return None
    if not isinstance(out, dict):
        return None
    changed = {k: v for k, v in out.items() if (params or {}).get(k) != v and _grounded(v, text)}
    return {**(params or {}), **changed} if changed else None


def run(skill, params: dict, ctx: dict, call, ask=None) -> SkillResult:
    """`call(params) -> SkillResult`; a failure on the arguments is repaired once (see the module doc)."""
    res = call(params)
    if res.ok or not repairable(skill):
        return res
    error = str(res.message or (res.outputs or {}).get("error") or "")
    if not ARG_ERROR.search(error):
        return res
    fixed = fix(skill, params, ctx, error, ask=ask)
    if not fixed:
        return res
    changed = {k: fixed[k] for k in fixed if (params or {}).get(k) != fixed[k]}
    config.log("REPAIR", f"{skill.id}: failed on its arguments ({error[:120]}); retried with "
                         f"{json.dumps(changed, default=str)[:200]} from the step's own request")
    again = call(fixed)
    again.outputs = {**(again.outputs or {}), "repaired": {"error": error[:300], "arguments": changed}}
    again.message = f"(retried with {', '.join(changed)} taken from the request, after: {error[:120]}) " \
                    f"{again.message}"[:600]
    return again
