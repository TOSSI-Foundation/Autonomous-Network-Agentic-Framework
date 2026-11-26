# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""guardian.py — Negotiation-T feasibility + Authorization-T policy (shared by all agents)."""
from __future__ import annotations

import time
from dataclasses import dataclass

from TossiANAF_core import config

_last: dict[str, float] = {}


@dataclass
class Verdict:
    allowed: bool
    reason: str


def feasibility(skill_id: str, confidence: float, evidence: list[str], destructive: bool) -> Verdict:
    if confidence < config.MIN_CONFIDENCE:
        return Verdict(False, f"confidence {confidence:.2f} < {config.MIN_CONFIDENCE}")
    last = _last.get(skill_id)
    if last and (time.time() - last) < config.ACTION_COOLDOWN_S:
        return Verdict(False, f"cooldown: {skill_id} ran {int(time.time()-last)}s ago")
    if destructive and not evidence:
        return Verdict(False, "destructive action with no corroborating evidence")
    return Verdict(True, "feasible")


def cooling(skill_id: str) -> str:
    """'' or why this exact action (on this exact target) must wait: it ran less than ACTION_COOLDOWN_S ago."""
    last = _last.get(skill_id)
    if last and (time.time() - last) < config.ACTION_COOLDOWN_S:
        return f"cooldown: {skill_id} ran {int(time.time() - last)}s ago (again after {config.ACTION_COOLDOWN_S}s)"
    return ""


def authorize(skill_id: str, allowed: set[str], destructive: bool) -> Verdict:
    if allowed and skill_id not in allowed:
        return Verdict(False, f"'{skill_id}' outside Authorization-T scope")
    if config.AUTONOMY == "L2" and destructive:
        return Verdict(False, f"autonomy L2: destructive '{skill_id}' needs human")
    if skill_id in config.HUMAN_APPROVAL_SKILLS:
        return Verdict(False, f"'{skill_id}' requires human approval (break-glass)")
    return Verdict(True, f"authorized ({config.AUTONOMY})")


def record(skill_id: str) -> None:
    _last[skill_id] = time.time()
