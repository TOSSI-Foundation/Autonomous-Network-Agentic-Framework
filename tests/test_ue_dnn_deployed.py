# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A DNN is offered when it was DEPLOYED, not when the NMS merely holds a pool for it. Live 2026-10-31: the phone 7488
asked only for 'ims'; the NMS had an ims pool (172.251.0.0/16) but the deploy that routes it (UPF pool, host route, NAT,
P-CSCF) never ran. ue-service failed as a lost session, the cp agent investigated it 421 times in a day ("the AMF was
unreachable", 8.5 model-hours) and the incident ended "stuck — needs you". The deploy record names every data network
set up end to end; one the NMS has but the record does not is told to the operator, not repaired."""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from test_smf_pool_shift import _cp  # noqa: E402

PHONE = "001010100007488"


def _phone_asks_only_ims(monkeypatch, record):
    from TossiANAF_core import datapath
    live = _cp()
    live._webui(live.SOURCES["webui"], time.time(), "Dnn:ims UeIpPool:172.251.0.0/16")
    monkeypatch.setattr(datapath, "deploy_record", lambda: record)
    now = time.time()
    live.SOURCES["amf"].state["ues"] = {PHONE: {"state": "registered", "since": "x", "t": now - 3600}}
    live.SOURCES["amf"].state["dnn_req"] = {PHONE: {"ims": now - 10}}
    live.SOURCES["smf"].state["sessions"] = {}
    return {x["id"]: x for x in live.facts()}


def test_a_dnn_only_in_the_nms_is_told_not_investigated(monkeypatch):
    f = _phone_asks_only_ims(monkeypatch, {"dnn": "internet", "ue_pool": "192.168.64.0/19",
                                          "dnns": [{"dnn": "internet", "ue_pool": "192.168.64.0/19"}]})
    svc = f[f"ue-service:{PHONE}"]
    assert svc["status"] == "ok" and svc["undeployed"] == ["ims"] and "never deployed" in svc["evidence"]
    dnns = f[f"ue-dnns:{PHONE}"]
    assert dnns["status"] == "unknown" and dnns["missing"] == ["internet"]          # it never asks for internet


def test_a_deployed_dnn_without_a_session_is_a_lost_service(monkeypatch):
    rec = {"dnn": "internet", "dnns": [{"dnn": "internet", "ue_pool": "192.168.64.0/19"},
                                       {"dnn": "ims", "ue_pool": "172.251.0.0/16"}]}
    svc = _phone_asks_only_ims(monkeypatch, rec)[f"ue-service:{PHONE}"]
    assert svc["status"] == "fail" and svc["missing"] == ["ims"] and "undeployed" not in svc


def test_with_no_deploy_record_every_nms_pool_counts_as_before(monkeypatch):
    svc = _phone_asks_only_ims(monkeypatch, {})[f"ue-service:{PHONE}"]
    assert svc["status"] == "fail" and svc["missing"] == ["ims"]


def test_a_record_from_before_the_dnn_list_proves_nothing_about_the_other_networks(monkeypatch):
    # live 2026-10-31: internet + ims WERE deployed; the old record had room for one network only ('dnn': internet)
    svc = _phone_asks_only_ims(monkeypatch, {"dnn": "internet", "ue_pool": "192.168.64.0/19"})[f"ue-service:{PHONE}"]
    assert svc["status"] == "fail" and svc["missing"] == ["ims"] and "undeployed" not in svc
