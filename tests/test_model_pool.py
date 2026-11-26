# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The model servers' slots are one pool, owned by the master, and several faults are worked at once (operator 2026-10-16:
"we have 4 slots — keep one or two for intents or priority things; why can't the agent handle things in parallel? it
can't decide what to choose"). Before, every agent held ONE model call at a time whatever the server had free, and a
second root proven in parallel waited until the main verdict's repair ended.
  * per model server: the operator's work may fill every slot, a live / core fault all but one, background the rest
  * one agent runs several calls at once inside the pool; without the master it keeps to its own bound
  * a root whose parallel investigation is proven is ready to repair at once (the proven lane)
Run:  python3 -m pytest tests/test_model_pool.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

from master_agent import llm_budget as pool  # noqa: E402
from TossiANAF_core import config, diagnosis, investigate  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402

M = "http://models:8084/v1"


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


def _ask(sid, lane, holder="tossicore-upf-agent", started=1.0):
    return pool.slot({"op": "acquire", "id": sid, "model": M, "lane": lane, "holder": holder, "started": started})


def test_four_slots_one_kept_for_the_operator_one_more_for_live_faults():
    pool._POOL.clear()
    assert pool.MODEL_SLOTS == 4 and pool.lane_limit("operator") == 4
    assert pool.lane_limit("live") == 3 and pool.lane_limit("background") == 2
    assert _ask("b1", "background")["granted"] and _ask("b2", "background", "infra-agent")["granted"]
    r = _ask("b3", "background", "du-agent")
    assert not r["granted"] and "the background lane may fill 2" in r["reason"]
    assert _ask("l1", "live", "du-agent")["granted"]                    # a live fault still gets one
    assert not _ask("l2", "live", "cu-agent")["granted"]                # ... but never the operator's
    assert _ask("o1", "operator", "orchestration")["granted"]           # the operator's intent always finds one
    pool.slot({"op": "release", "id": "b1", "model": M})
    assert not _ask("b3", "background", "du-agent")["granted"]          # 3 in use: background still waits
    assert not _ask("l2", "live", "cu-agent")["granted"]                # ... and live: the 4th stays the operator's
    pool.slot({"op": "release", "id": "o1", "model": M})
    assert _ask("l2", "live", "cu-agent")["granted"]
    assert _ask("o2", "operator", "orchestration")["granted"]
    snap = pool.snapshot()["model_slots"]
    assert snap["limits"] == {"operator": 4, "live": 3, "background": 2} and len(snap["servers"][M]) == 4
    pool._POOL.clear()


def test_a_restarted_or_dead_caller_never_keeps_a_slot():
    pool._POOL.clear()
    assert _ask("a", "background", started=1.0)["granted"] and _ask("b", "background", started=1.0)["granted"]
    assert _ask("c", "background", started=2.0)["granted"]              # the same agent restarted: its old slots freed
    assert set(pool._POOL[M]) == {"c"}
    pool._POOL[M]["c"]["since"] -= pool.SLOT_TTL_S + 1                  # a caller that died holding one
    assert _ask("d", "background", "infra-agent")["granted"] and set(pool._POOL[M]) == {"d"}
    pool._POOL.clear()


def test_one_agent_works_several_faults_at_once_inside_the_pool():
    pool._POOL.clear()
    os.environ["AGENT_NAME"] = os.getenv("TOSSIANAF_MASTER_AGENT", "master-agent")   # the pool in-process
    config._LLM_SLOTS.clear()
    config._POOL_DOWN.update(until=0.0)
    try:
        a, b = config._model_slot(M, 2), config._model_slot(M, 2)
        assert a.ok and b.ok and a.where == "pool"                       # two at once — before: one per agent
        t0 = time.time()
        c = config._model_slot(M, 1.5)
        assert not c.ok and "background lane may fill 2" in c.why and time.time() - t0 >= 1.4
        with config.live_lane():
            d = config._model_slot(M, 2)
        assert d.ok and pool._POOL[M][next(iter(k for k, v in pool._POOL[M].items() if v["lane"] == "live"))]
        with config.operator_lane():
            e = config._model_slot(M, 2)
        assert e.ok
        for x in (a, b, d, e):
            x.release()
        assert pool._POOL.get(M) == {}
    finally:
        os.environ.pop("AGENT_NAME", None)
        pool._POOL.clear()


def test_without_the_master_an_agent_keeps_to_its_own_bound():
    config._LLM_SLOTS.clear()
    config._POOL_DOWN.update(until=0.0, said=0.0)
    real = config._pool_call

    def down(body):
        raise OSError("connection refused")
    config._pool_call = down
    try:
        a = config._model_slot(M, 2)
        assert a.ok and a.where == "local"
        assert not config._model_slot(M, 1).ok                           # the old bound: one call per agent
        a.release()
        assert config._POOL_DOWN["until"] > time.time()                  # not asked again for a minute
        config._POOL_DOWN.update(until=0.0)
        config._pool_call = lambda body: {"error": "not found"}          # an older master: answers, not the pool's
        t0 = time.time()
        b = config._model_slot(M, 5)
        assert b.ok and b.where == "local" and time.time() - t0 < 1      # at once, never waiting out the timeout
        b.release()
    finally:
        config._pool_call = real
        config._POOL_DOWN.update(until=0.0)
        config._LLM_SLOTS.clear()


def test_a_root_proven_in_parallel_is_ready_to_repair_at_once():
    rf = fact("nrf-stale-subscriptions", False, "infra", "3 subscriptions call back a dead SMF")
    other = fact("amf-stale-ue-context", False, "infra", "the AMF used stale UE contexts 11x")
    s = SimpleNamespace(facts=[dict(rf), dict(other)], causal=None)
    dom = SimpleNamespace(name="infra-agent")
    key = investigate.occurrence("infra-agent", rf)
    investigate._runs[key] = {"key": key, "root": rf["id"], "fault_id": "fact:nrf-stale-subscriptions",
                              "status": "proven", "phase": "finished", "cause": "the SMF restarted, its subscriptions "
                              "stayed", "conclusion": "delete the dead callbacks", "started": time.time(),
                              "finished": time.time(), "priority": 3}
    try:
        out = diagnosis.proven_roots(s, dom, skip={"amf-stale-ue-context"})
        assert [d.fault_id for d in out] == ["fact:nrf-stale-subscriptions"]
        assert out[0].method == "causal-proven" and out[0].rca.startswith("PROVEN: the SMF restarted")
        assert out[0].rca_struct["investigation"]["priority"] == 3
        assert diagnosis.proven_roots(s, dom, skip={"nrf-stale-subscriptions"}) == []   # the main verdict's own
        investigate._runs[key]["status"] = "undetermined"
        assert diagnosis.proven_roots(s, dom) == []                                     # not proven: not repaired
    finally:
        investigate._runs.pop(key, None)


def test_an_operator_hold_and_a_waiting_investigation_never_share_one_record():
    """Live 2026-10-28: the operator-hold list and the investigation queue were one dict (the same name twice): every
    slot request crashed ('<' between a dict and a float), the pool fell back and intents never got model time."""
    from master_agent import llm_budget
    llm_budget._WAITING.clear()
    llm_budget._OPERATOR_WAITING.clear()
    llm_budget._WAITING[("infra-agent", "root-x")] = {"priority": 1, "since": 0.0, "seen": 9e12}
    llm_budget.operator_waiting("IR-1")
    assert llm_budget.slot({"op": "acquire", "id": "s1", "model": "http://m/v1", "lane": "live", "holder": "a"})["granted"]
    assert llm_budget.snapshot()["waiting"] and "IR-1" in llm_budget._OPERATOR_WAITING
    llm_budget.operator_waiting("IR-1", on=False)
    llm_budget._WAITING.clear()
    llm_budget._POOL.clear()
