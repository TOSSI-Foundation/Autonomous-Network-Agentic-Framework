# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The SMF's per-instance counter shifts UE addresses out of the pool after a core-server restart; TossiANAF fixes it the
moment the SMF starts, before a phone attaches (operator 2026-10-21: "make the counter fix proactive").

Live (five, omec 5gc-smf rel-4.1.0, pool 192.168.64.0/19): smfCount 2 -> 192.168.83.137 = pool + 1 + 5000. A restart
makes it instance 3 -> 192.168.103.17, outside the pool: 5G attaches, no internet.
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import actgate, model  # noqa: E402

actgate._published_actions = lambda: []


def _z(msg: str) -> str:
    return ("2026-10-21T05:43:54.332Z\tINFO\tcontext/ip_allocator.go:101\t" + msg
            + '\t{"component": "SMF", "category": "CTX"}')


def _cp():
    from TossiANAF_core import gnb_state
    from TossiANAF_core.livelog import Source
    from tossicore_cp_agent import live
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    live.tools.configmap_data = lambda name: None
    live._CONFIGURED.update(t=0.0, imsis=None)
    live._device_group_imsis = lambda: None
    gnb_state.truth_connected, gnb_state.connected_gnbs = (lambda: True), (lambda: [])
    live._SMF_STEPS.clear()
    live._SMF_BLOCK.clear()
    live._SMF_BLOCK["store"] = {}
    live._webui(live.SOURCES["webui"], time.time(), "Dnn:internet UeIpPool:192.168.64.0/19")
    return live


def _pool(live):
    return {x["id"]: x for x in live.facts()}["ue-ip-pool"]


def test_the_step_is_measured_and_a_restarted_smf_is_caught_before_any_ue_attaches():
    live = _cp()
    smf = live.SOURCES["smf"]
    for m in ("unique id - init smfCount 2", "unique id - ip 192.168.83.137", "unique id - offset 1",
              "unique id - smfCount 2"):
        live._smf(smf, time.time(), _z(m))
    f = _pool(live)
    assert f["status"] == "ok"                                       # instance 2 still lands inside the /19
    assert live._SMF_BLOCK["store"]["step"] == 5000                  # measured from its own log, not assumed
    smf.state.clear()                                                # the core server restarts: a new SMF pod
    live._smf(smf, time.time(), _z("unique id - init smfCount 3"))
    f = _pool(live)
    assert f["status"] == "fail" and f.get("predicted") and f["smf_count"] == 3
    assert "192.168.103.17" in f["evidence"] and "before any UE attached" in f["evidence"]
    smf.state.clear()                                                # after TossiANAF's reset: instance 1
    live._smf(smf, time.time(), _z("unique id - init smfCount 1"))
    assert _pool(live)["status"] == "ok"


def test_without_a_measured_step_nothing_is_predicted():
    live = _cp()
    live._smf(live.SOURCES["smf"], time.time(), _z("unique id - init smfCount 3"))
    f = _pool(live)
    assert f["status"] == "unknown" and "not measured yet" in f["evidence"]


def test_the_gate_repairs_it_at_once_and_it_is_the_operators_rule():
    fact = model.fact("ue-ip-pool", False, "cp", "first address 192.168.103.17 outside 192.168.64.0/19", source="t",
                      scope="t", smf_count=3, predicted=True, cause_measured=True)
    from TossiANAF_core import service_truth
    real = service_truth.serving_now
    service_truth.serving_now = lambda ttl=20: {"serving": False, "evidence": "server 192-168-1-115 is down"}
    try:
        d = model.Diagnosis("smf-ue-pool-drift", "rc", 0.95, ["ue-ip-pool FAILED [t]: x"], [], "operator-rule", {}, "",
                            {"investigation": {}})
        assert actgate.check(d, [fact]) == ""                       # no phone has to fail first
    finally:
        service_truth.serving_now = real
    from infra_agent import domain
    rb = domain.RUNBOOKS["smf-ue-pool-drift"]
    assert rb.source == "operator-proven" and rb.steps[0].action == "reset-smf-ip-allocator"
    assert rb.steps[0].verify_kpi == "smf_instance_one"


def test_a_dnn_the_core_does_not_offer_is_a_note_not_a_lost_service():
    """Live 2026-10-21: the phone asked for 'ims' every 16 s; five's SMF has no IMS DNN ("not matched DNN Config").
    'ue-service' failed and sat 'Investigating' for 2 h while the phone's internet worked."""
    live = _cp()
    now = time.time()
    live.SOURCES["amf"].state["ues"] = {"001010100007488": {"state": "registered", "since": "x", "t": now - 3600}}
    live.SOURCES["amf"].state["dnn_req"] = {"001010100007488": {"ims": now - 10, "internet": now - 3000}}
    live.SOURCES["smf"].state["sessions"] = {"a": {"imsi": "001010100007488", "pduid": 1, "ip": "192.168.64.3", "since": "x"}}
    f = {x["id"]: x for x in live.facts()}["ue-service:001010100007488"]
    assert f["status"] == "ok" and f["unoffered"] == ["ims"] and "does not offer" in f["evidence"]

