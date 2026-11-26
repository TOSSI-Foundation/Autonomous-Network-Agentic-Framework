# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The operator's intent list holds the questions the master answered itself too (live 2026-11-03: "give me the nwdaf upf
metrics" was answered from the live facts as local-c7a9d4e739d1, and the Intent page counted 0 intents).
Run:  python3 -m pytest tests/test_intent_list.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"

from master_agent import status_api, understand  # noqa: E402


def test_a_question_the_master_answered_itself_is_in_the_intent_list_newest_first():
    understand._LOCAL_RUNS.clear()
    status_api._INTENT_RUNS.clear()
    now = time.time()
    status_api._INTENT_RUNS["exec-1"] = {"intent": "raise the bitrate", "psop_name": "change", "started": now - 60,
                                         "status": "success", "answer": "done"}
    understand._LOCAL_RUNS["local-abc123def456"] = {"intent": "give me the nwdaf upf metrics", "status": "success",
                                                    "started_at": now, "answer": "NWDAF exposes NF and slice load"}
    rows = status_api._intent_list()
    assert [r["execution_id"] for r in rows] == ["local-abc123def456", "exec-1"]
    assert rows[0]["intent"] == "give me the nwdaf upf metrics" and rows[0]["status"] == "success"
    understand._LOCAL_RUNS.clear()
    status_api._INTENT_RUNS.clear()
