# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Which model takes a call, and the queue the console shows (operator 2026-10-17: "some maybe use RCA, some use Qwen —
until our LLM is free"; "how do you decide which request to handle first").
  * an investigation round / an RCA call goes to the RCA model when the primary's slots for its lane are all taken
    and the RCA model is up with room — instead of waiting;
  * the fix decision never moves (it needs the primary's tool calls);
  * the master's status carries the repair queue (in flight, settling) and the model names.
Run:  python3 -m pytest tests/test_model_routing.py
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

from TossiANAF_core import config  # noqa: E402
from master_agent import incidents, llm_budget  # noqa: E402

P, S = "http://qwen:8084/v1", "http://rca:8082/v1"


def _setup(monkeypatch, primary_free, second_free, second_up=True):
    monkeypatch.setattr(config, "LLM_BASE_URL", P)
    monkeypatch.setattr(config, "LLM_MODEL", "qwen")
    monkeypatch.setattr(config, "DIAG_LLM_BASE_URL", S)
    monkeypatch.setattr(config, "DIAG_LLM_MODEL", "telecomgpt")
    monkeypatch.setattr(config, "llm_available", lambda base: (second_up if base == S else True, ""))
    monkeypatch.setattr(config, "model_free", lambda base: primary_free if base == P else second_free)


def test_a_busy_primary_hands_investigation_and_rca_to_a_free_rca_model(monkeypatch):
    _setup(monkeypatch, primary_free=False, second_free=True)
    assert config.route("investigate")[0] == S and config.route("investigate")[3] is True
    assert config.route("rca")[0] == S


def test_the_primary_keeps_the_call_when_it_has_room_or_the_rca_model_cannot_take_it(monkeypatch):
    _setup(monkeypatch, primary_free=True, second_free=True)
    assert config.route("investigate")[0] == P
    _setup(monkeypatch, primary_free=False, second_free=False)
    assert config.route("investigate")[0] == P                     # both full: wait for the primary
    _setup(monkeypatch, primary_free=False, second_free=True, second_up=False)
    assert config.route("investigate")[0] == P                     # the RCA model down


def test_the_fix_decision_never_moves_and_the_ladder_still_works(monkeypatch):
    _setup(monkeypatch, primary_free=False, second_free=True)
    assert config.route("decide")[0] == P
    _setup(monkeypatch, primary_free=True, second_free=True)
    assert config.route("investigate", second_first=True)[0] == S   # the ladder's second-opinion round
    _setup(monkeypatch, primary_free=True, second_free=True, second_up=False)
    assert config.route("investigate", second_first=True)[0] == P   # ... falls back when the RCA model is down


def test_the_pool_can_be_read_without_taking_a_slot():
    llm_budget._POOL.clear()
    llm_budget.slot({"op": "acquire", "id": "a", "model": P, "lane": "live", "holder": "infra-agent"})
    r = llm_budget.slot({"op": "peek"})
    assert r["granted"] is False and r["pool"]["servers"][P][0]["holder"] == "infra-agent"
    assert len(llm_budget._POOL[P]) == 1                           # peeking took nothing


def test_the_repair_queue_lists_what_is_in_flight_and_settling():
    incidents._STATE.update(incidents={}, leases={}, settle={}, lease=None, last_change=0.0, seq=0)
    incidents._LOADED["done"] = True
    now = time.time()
    incidents._STATE["leases"]["host-ue-pool-nat"] = {"holder": "infra-agent", "root": "host-ue-pool-nat",
                                                     "since": now - 12, "priority": 3, "addresses": ["host-ue-pool-nat"]}
    incidents._STATE["settle"]["bessd"] = now - 30
    q = incidents.repairs()
    assert q["max"] == incidents.MAX_REPAIRS and q["running"][0]["root"] == "host-ue-pool-nat"
    assert q["running"][0]["for_s"] >= 12 and q["settling"][0]["object"] == "bessd"
    assert 0 < q["settling"][0]["left_s"] <= incidents.SETTLE_S - 30
