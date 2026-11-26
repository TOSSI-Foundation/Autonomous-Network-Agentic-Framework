# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What TossiANAF knows, for the RAN team's agents (master_agent/knowledge_api): past incidents, skills and TossiKB in
one answer; a source that is down gives nothing; identities never reach a source."""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))
from master_agent import knowledge_api  # noqa: E402
from TossiANAF_core import knowledge, semantic, skillrag  # noqa: E402


def test_one_answer_from_memory_skills_and_tossikb_with_no_identity(monkeypatch):
    asked = []
    monkeypatch.setattr(semantic, "recall_similar", lambda q, k=3: asked.append(q) or [
        {"fault_id": "cu-n2:x", "resolution": "restart cu", "worked": True, "similarity": 0.91, "last_seen": "2026-11-01",
         "agent": "cu-agent", "text": "N2 down after AMF restart"}])
    monkeypatch.setattr(skillrag, "retrieve", lambda q, k=3: [{"text": "PDCP reordering timer", "spec": "38.323",
                                                                "skill_name": "pdcp", "source_path": "s.md", "similarity": 0.8}])
    monkeypatch.setattr(knowledge, "enabled", lambda: True)
    monkeypatch.setattr(knowledge, "context", lambda q, budget_tokens=0: "TS 38.323 5.2: ...")
    code, out = knowledge_api.search({"q": "UE 001010100007487 PDCP latency, key 00112233445566778899aabbccddeeff"})
    assert code == 200 and "001010100007487" not in asked[0] and "00112233445566778899aabbccddeeff" not in asked[0]
    assert out["past_incidents"][0]["resolution"] == "restart cu" and out["skills"][0]["spec"] == "38.323"
    assert out["knowledge_base"] == "on" and out["knowledge"].startswith("TS 38.323")


def test_a_source_that_is_down_gives_nothing_and_no_question_is_refused(monkeypatch):
    def down(*a, **k):
        raise RuntimeError("embedder down")
    monkeypatch.setattr(semantic, "recall_similar", down)
    monkeypatch.setattr(skillrag, "retrieve", lambda q, k=3: [])
    monkeypatch.setattr(knowledge, "enabled", lambda: False)
    code, out = knowledge_api.search({"q": "late UL packets"})
    assert code == 200 and out["past_incidents"] == [] and out["knowledge_base"] == "off" and out["knowledge"] == ""
    assert knowledge_api.search({"q": "  "})[0] == 400
