# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""handoff.py — Expert Handoff packet (step 5 of the A2A-T flow), shared by all agents."""
from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class HandoffPacket:
    reason: str
    intent: str
    agent: str
    fault_id: str | None
    root_cause: str
    confidence: float
    evidence: dict[str, Any]
    attempted_actions: list[dict] = field(default_factory=list)
    recommended_next_steps: list[str] = field(default_factory=list)
    ts: int = field(default_factory=lambda: int(time.time()))

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2, default=str)

    def summary(self) -> str:
        return "\n".join([
            f"[EXPERT HANDOFF · {self.agent}] {self.reason}",
            f"intent: {self.intent}",
            f"suspected: {self.fault_id or 'unknown'} — {self.root_cause} (conf={self.confidence:.2f})",
            f"unhealthy KPIs: {self.evidence.get('unhealthy_kpis', [])}",
            f"attempted: {[a.get('action') for a in self.attempted_actions] or 'none'}",
            "recommended next steps:",
            *[f"  - {s}" for s in self.recommended_next_steps],
        ])


def build(*, agent: str, reason: str, intent: str, diagnosis, evidence: dict,
          attempted: list[dict], recommended: list[str] | None = None) -> HandoffPacket:
    return HandoffPacket(
        reason=reason, intent=intent, agent=agent,
        fault_id=getattr(diagnosis, "fault_id", None),
        root_cause=getattr(diagnosis, "root_cause", ""),
        confidence=getattr(diagnosis, "confidence", 0.0),
        evidence=evidence, attempted_actions=attempted,
        recommended_next_steps=recommended or ["Novel/unresolved — manual triage; evidence attached"])
