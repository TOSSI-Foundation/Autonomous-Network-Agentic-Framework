# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What TossiANAF knows, for an agent service that is not a TossiANAF agent: the TOSSI RAN layer agents (the RAN team's
ran-agents) ask POST /api/v1/agents/knowledge/search {q} with the agent token (operator 2026-11-14: "they can use our
RAG system and knowledge base"). One answer, three sources, each said when it has nothing:
  past_incidents  the agents' own memory: similar incidents and the fix that worked (semantic.recall_similar)
  skills          the skills RAG: runbook and spec pieces that match (skillrag.retrieve)
  knowledge       TossiKB's cited briefing for the question (knowledge.context), when TossiKB is on
Identities never go out: the question is scrubbed of IMSIs and keys before any source sees it.
"""
from __future__ import annotations

import re

_IDS = re.compile(r"\b\d{15}\b|\b[0-9a-fA-F]{32}\b")


def search(body: dict) -> tuple[int, dict]:
    q = _IDS.sub("<id>", str(body.get("q") or "").strip())[:1000]
    if not q:
        return 400, {"error": "q (the question) is required"}
    k = max(1, min(int(body.get("k") or 3), 6))
    out: dict = {"question": q, "past_incidents": [], "skills": [], "knowledge": "", "knowledge_base": "off"}
    try:
        from TossiANAF_core import semantic
        out["past_incidents"] = [{x: p.get(x) for x in ("fault_id", "resolution", "worked", "similarity", "last_seen",
                                                         "agent")} | {"text": str(p.get("text") or "")[:500]}
                                 for p in semantic.recall_similar(q, k=k)]
    except Exception:  # noqa: BLE001 — a source that is down gives nothing, never an error for the others
        pass
    try:
        from TossiANAF_core import skillrag
        out["skills"] = [{"text": str(s.get("text") or "")[:700], "spec": s.get("spec"), "skill": s.get("skill_name"),
                          "source": s.get("source_path"), "similarity": s.get("similarity")}
                         for s in skillrag.retrieve(q, k=k)]
    except Exception:  # noqa: BLE001
        pass
    try:
        from TossiANAF_core import knowledge
        if knowledge.enabled():
            out["knowledge_base"] = "on"
            out["knowledge"] = knowledge.context(q, budget_tokens=1500)[:6000]
    except Exception:  # noqa: BLE001
        pass
    return 200, out
