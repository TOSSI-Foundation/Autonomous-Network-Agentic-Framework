# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Random access, judged over a window (live 2026-10-29: a phone tried every ~10 s for 25 min — the DU heard each
preamble, answered, then failed to decode the phone's Msg3, msg3 ok 0 / nok 10-25 per burst — and no fact failed)."""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import ocudu  # noqa: E402
from du_agent import domain  # noqa: E402


def _report(ok, nok, created=0):
    return json.dumps({"cells": [{"cell_metrics": {"pci": 1, "msg3_nof_ok": ok, "msg3_nof_nok": nok},
                                  "event_list": [{"event_type": "ue_create"}] * created, "ue_list": []}]})


def _judge(reports):
    feed = ocudu.MetricsFeed("du", lambda: (None, None, "test"))
    for r in reports:
        feed._ingest(r)
    c = {"snap": feed.snapshot(), "name": "ocudu-du"}
    return feed.snapshot()["access"].get("1"), domain._access_fact(c, "1", {"source": "DU scheduler metrics", "scope": "cell PCI 1", "du": "ocudu-du"})


def test_preambles_answered_but_msg3_never_decoded_is_a_failing_cell():
    acc, f = _judge([_report(0, 10), _report(0, 15), _report(0, 0), _report(1, 25), _report(0, 0)])
    assert acc["ok"] == 1 and acc["nok"] == 50
    assert f["status"] == "fail" and f.get("cause_measured") and "Msg3 decoded 1, failed 50" in f["evidence"]


def test_a_phone_that_attaches_is_fine_and_nobody_trying_is_not_judged():
    _acc, f = _judge([_report(1, 2, created=1), _report(0, 0)])
    assert f["status"] == "ok"
    _acc, f = _judge([_report(0, 0), _report(0, 0)])
    assert f["status"] == "n/a" and "no phone tried" in f["evidence"]


def test_the_window_forgets_old_reports(monkeypatch):
    feed = ocudu.MetricsFeed("du", lambda: (None, None, "test"))
    feed._ingest(_report(0, 40))
    q = feed.access["1"]
    q[0] = (time.time() - ocudu.ACCESS_WINDOW_S - 5,) + q[0][1:]
    feed._ingest(_report(0, 3))
    assert feed.snapshot()["access"]["1"]["nok"] == 3


def test_failing_msg3_shows_the_uplink_power_the_cell_runs_with():
    """The cell's own entry overrides the common cell_cfg key by key; an unset key runs at OCUDU's default."""
    cfg = {"cell_cfg": {"pci": 1, "pusch": {"msg3_delta_preamble": 2, "p0_nominal_with_grant": -96},
                        "prach": {"preamble_rx_target_pw": -104}},
           "cells": [{"pci": 1, "pusch": {"min_ue_mcs": 3, "p0_nominal_with_grant": -90}}]}
    assert domain._ul_power(cfg, "1") == {"preamble_rx_target_pw": (-104, -100), "msg3_delta_preamble": (2, 6),
                                          "p0_nominal_with_grant": (-90, -76)}
    assert domain._ul_power({"cell_cfg": {"pci": 1}}, "1")["msg3_delta_preamble"] == (6, 6)
    assert domain._ul_power({}, "1") == {}                     # the config was not read: no guessed defaults
    feed = ocudu.MetricsFeed("du", lambda: (None, None, "test"))
    for r in [_report(0, 10), _report(0, 15)]:
        feed._ingest(r)
    f = domain._access_fact({"snap": feed.snapshot(), "name": "ocudu-du", "cfg": cfg}, "1", {"source": "t", "scope": "t"})
    assert f["status"] == "fail" and "msg3_delta_preamble 2 (OCUDU default 6)" in f["evidence"]
    assert f["ul_power"]["p0_nominal_with_grant"] == -90
