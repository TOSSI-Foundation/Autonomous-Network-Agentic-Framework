# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The operator tells one agent a problem; the MDO asks that agent (A2A-T investigate) and keeps its answer (2026-11-28)."""
import time
from master_agent import reports


def test_report_goes_to_that_agent_and_keeps_the_answer(monkeypatch):
    seen = {}

    def fake(agent, question):
        seen.update(agent=agent, question=question)
        return {"result": {"outputs": {"answer": "N3 route missing toward the gNB", "next_step": "connect the stack", "fault_id": "upf-route-to-gnb"}}}

    monkeypatch.setattr(reports, "_investigate", fake)
    r = reports.submit("tossicore-upf-agent", "phones on the ISAC stack get no internet", "admin")
    assert r["ok"]
    for _ in range(50):
        rep = reports.listing("tossicore-upf-agent")[0]
        if rep["status"] != "investigating":
            break
        time.sleep(0.02)
    assert seen["agent"] == "tossicore-upf-agent" and "no internet" in seen["question"]
    assert rep["status"] == "answered" and rep["fault"] == "upf-route-to-gnb" and "N3" in rep["answer"]


def test_needs_agent_and_words():
    assert not reports.submit("", "x", "a")["ok"] and not reports.submit("cu-agent", " ", "a")["ok"]
