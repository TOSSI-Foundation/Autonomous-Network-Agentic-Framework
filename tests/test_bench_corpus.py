# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
RCA benchmark corpus scorecard (offline, no LLM): every case in tests/bench/cases is well-formed, its expected root is a
failing fact of the case, causality picks that root (or the case declares the known causality gap), every recorded
check is one the agent may run, and the replay answers grep-style checks from the recorded logs / ConfigMaps.
Run:  python3 tests/test_bench_corpus.py   (or pytest)
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "bench"))
import run_bench as rb  # noqa: E402

CASES = rb.load()
REQUIRED = ("id", "title", "agent", "source", "facts", "expect")


def test_there_are_enough_cases_including_negatives():
    assert len(CASES) >= 10
    assert sum(1 for c in CASES if c["expect"].get("negative")) >= 2
    assert any(c["source"].startswith("REAL") for c in CASES)


def test_every_case_is_well_formed():
    for c in CASES:
        assert all(k in c for k in REQUIRED), c.get("id")
        assert c["agent"] in rb.AGENT, c["id"]
        e = c["expect"]
        if e.get("negative"):
            assert e.get("benign_any"), c["id"]
        else:
            assert e.get("cause_any") and all(isinstance(g, list) and g for g in e["cause_any"]), c["id"]
            assert e.get("min_status", "proven") in rb.RANK, c["id"]
        for f in c["facts"]:
            assert {"id", "status"} <= set(f), (c["id"], f)


def test_the_expected_root_is_a_failing_fact_and_causality_finds_it_or_the_gap_is_declared():
    for c in CASES:
        want = c["expect"]["root"] if isinstance(c["expect"]["root"], list) else [c["expect"]["root"]]
        failing = {f["id"] for f in c["facts"] if f["status"] == "fail"}
        assert set(want) & failing, (c["id"], want)
        root, _roots = rb._root({**c, "agent_name": rb.AGENT[c["agent"]]})
        assert root is not None, c["id"]
        assert root["fact"]["id"] in want or c["expect"].get("causality_gap"), (c["id"], root["fact"]["id"])


def test_recorded_checks_are_ones_the_agent_may_run():
    for c in CASES:
        avail = rb.checks.available(rb.AGENT[c["agent"]])
        for r in c.get("checks") or []:
            assert r["check"] in avail, (c["id"], r["check"])
            assert not set(r.get("args") or {}) - set(avail[r["check"]][1]), (c["id"], r["check"], r.get("args"))


def test_the_replay_greps_recorded_logs_and_configmaps_like_the_real_tools():
    c = next(x for x in CASES if x["id"] == "route-to-gnb-via-eth0")
    rp = rb.Replay(c)
    ok, out = rp("tossicore-upf-agent", "log_search", {"pod": "upf-0", "container": "routectl", "pattern": "accessRoutes"})
    assert ok and out.startswith("1 matching line(s) in upf-0/routectl") and "172.20.0.0/16" in out
    ok, out = rp("tossicore-upf-agent", "configmap", {"name": "upf", "grep": "gtppsc"})
    assert ok and out == "upf.jsonc:gtppsc = true   // Enable PDU Session Container extension"   # as checks.configmap
    ok, out = rp("tossicore-upf-agent", "mongo_find", {"db": "x", "collection": "y"})      # not a UPF-agent check
    assert not ok and "not a read-only check" in out
    ok, out = rp("tossicore-upf-agent", "events", {"object": "pod/upf-0"})
    assert not ok and out.startswith("no data")
    assert rp.asked[-1] == {"check": "events", "args": {"object": "pod/upf-0"}, "recorded": False}


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted((k, v) for k, v in dict(globals()).items() if k.startswith("test_")):
        try:
            fn()
            print(f"PASS {name}")
        except Exception as e:  # noqa: BLE001
            fails += 1
            print(f"FAIL {name}: {type(e).__name__}: {e}")
    print("ALL PASS" if not fails else f"{fails} FAILED")
    sys.exit(1 if fails else 0)
