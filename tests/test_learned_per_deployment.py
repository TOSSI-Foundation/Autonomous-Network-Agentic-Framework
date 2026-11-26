# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Addition #2 — adopt a new deployment: a learned fix is judged in the deployment it runs in. Live 2026-10-30 the user plane
went BESS -> eUPF and every learned datapath fix (neighbour pins +6, XDP queues, L2 adjacency) had been proven on BESS:
one pooled score let six old successes outvote new failures for five more incidents. Now what a fix did in another
deployment gives or takes at most one point — enough to try it once in the new one, never enough to outvote it.
Run:  python3 -m pytest tests/test_learned_per_deployment.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"

from TossiANAF_core import datapath, memory  # noqa: E402

FIX = [{"action": "rollout-restart", "args": {"deploy": "upf"}}]
BESS, EUPF = "bess:af_xdp", "eupf:af_xdp"


def _fid(name):
    return f"fact:test-{name}-{time.time_ns()}"       # a fault no other test touches


def _learn(monkeypatch, fid, dep, worked, times=1):
    monkeypatch.setattr(memory, "_deployment", lambda: dep)
    for _ in range(times):
        memory.save_learned_runbook(fid, FIX, worked=worked)


def _recall(monkeypatch, fid, dep, **kw):
    monkeypatch.setattr(memory, "_deployment", lambda: dep)
    return memory.get_learned_runbook(fid, **kw)


def test_a_fix_proven_in_another_deployment_is_tried_once_and_stops_at_its_first_failure_there(monkeypatch):
    fid = _fid("borrowed")
    _learn(monkeypatch, fid, BESS, True, times=6)
    first = _recall(monkeypatch, fid, EUPF)
    assert first["trusted"] and first["score"] == 1 and first["other_deployment"]   # tried once on the new one
    _learn(monkeypatch, fid, EUPF, False)
    assert _recall(monkeypatch, fid, EUPF) is None                                    # not replayed again there
    hint = _recall(monkeypatch, fid, EUPF, min_score=0)
    assert hint and not hint["trusted"] and hint["n"] == 7                            # still a hint, with its record
    back = _recall(monkeypatch, fid, BESS)
    assert back["trusted"] and back["score"] == 5                                     # the old one keeps its trust


def test_once_it_works_in_the_new_deployment_it_is_trusted_there_on_its_own_record(monkeypatch):
    fid = _fid("relearned")
    _learn(monkeypatch, fid, BESS, True, times=3)
    _learn(monkeypatch, fid, EUPF, False)
    _learn(monkeypatch, fid, EUPF, True)
    r = _recall(monkeypatch, fid, EUPF)
    assert r["trusted"] and r["score"] == 1 and not r["other_deployment"]           # 1 borrowed - 1 + 1
    _learn(monkeypatch, fid, EUPF, True)
    _learn(monkeypatch, fid, EUPF, False)                                            # one bad reading later
    assert _recall(monkeypatch, fid, EUPF)["trusted"]                                 # 1 - 2 + 2: still trusted


def test_failures_in_another_deployment_take_at_most_one_point(monkeypatch):
    fid = _fid("bad-elsewhere")
    _learn(monkeypatch, fid, BESS, False, times=4)
    _learn(monkeypatch, fid, EUPF, True, times=2)
    assert _recall(monkeypatch, fid, EUPF)["score"] == 1                              # -1 (not -4) + 2


def test_records_from_before_the_deployment_was_kept_count_as_another_deployment(monkeypatch):
    fid = _fid("legacy")
    _learn(monkeypatch, fid, None, True, times=6)                                     # stored with no deployment
    assert "deployment" not in json.loads(memory._learned_db().execute(
        "SELECT context FROM learned WHERE fault LIKE ?", (f"%{fid}",)).fetchone()[0])
    r = _recall(monkeypatch, fid, EUPF)
    assert r["trusted"] and r["score"] == 1 and r["other_deployment"]


def test_switched_off_every_outcome_counts_as_before(monkeypatch):
    fid = _fid("off")
    _learn(monkeypatch, fid, BESS, True, times=6)
    _learn(monkeypatch, fid, EUPF, False)
    r = _recall(monkeypatch, fid, None)
    assert r["trusted"] and r["score"] == 5 and not r["other_deployment"]            # one pooled score: 6 - 1


def test_each_outcome_is_stored_with_the_deployment_it_ran_in(monkeypatch):
    fid = _fid("tagged")
    _learn(monkeypatch, fid, EUPF, True)
    ctx = json.loads(memory._learned_db().execute(
        "SELECT context FROM learned WHERE fault LIKE ?", (f"%{fid}",)).fetchone()[0])
    assert ctx["deployment"] == EUPF


# --- datapath.deployment(): which deployment this core is now, from the deploy agent's record ----------------------
def _record(monkeypatch, rec):
    calls = []
    monkeypatch.setattr(datapath, "deploy_record", lambda: calls.append(1) or rec)
    return calls


def test_the_deployment_is_the_user_plane_in_the_deploy_record(monkeypatch):
    monkeypatch.setattr(datapath, "_DEPLOYMENT", {"at": 0.0, "id": None, "since": 0.0})
    _record(monkeypatch, {"upf_type": "eupf", "upf_mode": "af_xdp"})
    assert datapath.deployment() == "eupf:af_xdp"
    monkeypatch.setattr(datapath, "_DEPLOYMENT", {"at": 0.0, "id": None, "since": 0.0})
    _record(monkeypatch, {"upf_mode": "dpdk"})                                        # an older record: BESS
    assert datapath.deployment() == "bess:dpdk"
    monkeypatch.setattr(datapath, "_DEPLOYMENT", {"at": 0.0, "id": None, "since": 0.0})
    _record(monkeypatch, {})                                                          # a core deployed another way
    assert datapath.deployment() == ""


def test_the_record_is_read_at_most_every_30_s_and_a_blind_read_keeps_the_last_known(monkeypatch):
    monkeypatch.setattr(datapath, "_DEPLOYMENT", {"at": 0.0, "id": None, "since": 0.0})
    calls = _record(monkeypatch, {"upf_type": "eupf", "upf_mode": "af_xdp"})
    datapath.deployment(); datapath.deployment()
    assert len(calls) == 1                                                            # the second came from the cache
    monkeypatch.setitem(datapath._DEPLOYMENT, "at", 0.0)
    _record(monkeypatch, {})                                                          # the record could not be read
    assert datapath.deployment() == "eupf:af_xdp"                                     # not a new deployment


# --- part B: what an investigation found before the last deploy is about pods and settings that are gone ------------
def _deployed(monkeypatch, at):
    monkeypatch.setattr(memory, "_deployed_since", lambda: at)


def test_a_notebook_from_before_the_last_deploy_is_not_started_from(monkeypatch):
    root = _fid("nb")
    memory.save_notebook("tossicore-upf-agent", root, {"ruled_out": ["the gateway MAC pin (BESS)"]})
    _deployed(monkeypatch, 0.0)
    assert memory.load_notebook("tossicore-upf-agent", root)["ruled_out"]      # no deploy since: kept
    _deployed(monkeypatch, time.time() + 1)                                   # deployed after it was written
    assert memory.load_notebook("tossicore-upf-agent", root) == {}            # this attempt starts fresh
    _deployed(monkeypatch, 0.0)
    assert memory.load_notebook("tossicore-upf-agent", root) == {}            # dropped once, not kept stale
    memory.save_notebook("tossicore-upf-agent", root, {"ruled_out": ["eUPF route"]})
    _deployed(monkeypatch, time.time() - 5)                                   # written after the deploy: used
    assert memory.load_notebook("tossicore-upf-agent", root)["ruled_out"] == ["eUPF route"]


def test_research_from_before_the_last_deploy_is_not_resumed(monkeypatch):
    key = _fid("research")
    memory.save_research(key, "infra-agent", "fact:x", "goal", "heal", [{"action": {"tool": "ip"}, "ok": True}], [])
    _deployed(monkeypatch, time.time() - 60)
    assert memory.load_research(key)["trail"]                                 # started after the deploy: resumed
    _deployed(monkeypatch, time.time() + 2)
    assert memory.load_research(key) is None


def test_past_diagnoses_from_before_the_last_deploy_are_kept_and_marked(monkeypatch):
    root = _fid("diag")
    memory.save_diagnosis("tossicore-upf-agent", "fact:x", root, f"{root}-1", "proven", "stale BESS neighbour", {})
    _deployed(monkeypatch, time.time() + 2)
    past = memory.past_diagnoses("tossicore-upf-agent", root)
    assert past[0]["cause"] == "stale BESS neighbour" and past[0]["before_last_deploy"] is True
    _deployed(monkeypatch, 0.0)
    assert "before_last_deploy" not in memory.past_diagnoses("tossicore-upf-agent", root)[0]


def test_the_deploy_time_comes_from_the_record_and_a_clock_ahead_of_ours_is_not_trusted(monkeypatch):
    monkeypatch.setattr(datapath, "_DEPLOYMENT", {"at": 0.0, "id": None, "since": 0.0})
    _record(monkeypatch, {"upf_type": "eupf", "upf_mode": "af_xdp", "deployed_at": 1793351335.0})
    assert datapath.deployed_since() == 1793351335.0
    monkeypatch.setattr(datapath, "_DEPLOYMENT", {"at": 0.0, "id": None, "since": 0.0})
    _record(monkeypatch, {"upf_mode": "dpdk", "deployed_at": time.time() + 3600})   # the record's server runs ahead
    assert datapath.deployed_since() == 0.0                                    # else nothing would ever be resumed


def test_switched_off_nothing_is_from_before(monkeypatch):
    monkeypatch.setattr(memory, "PER_DEPLOYMENT", False)
    assert memory._deployed_since() == 0.0 and memory._deployment() is None
