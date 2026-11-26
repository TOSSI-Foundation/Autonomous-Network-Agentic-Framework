# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A RAN-owned root with no RAN running names the real cause (live 2026-11-20), and the RAN MAO shows as waiting."""
from master_agent import architecture_api, incidents, ran_layers, supervisor
from TossiANAF_core import fleet

CATALOG = {"stacks": {"{core}": {"roles": ["{core}-cp-agent"]}, "ocudu": {"roles": ["cu-agent", "du-agent"]},
                      "tossiran": {"roles": ["cu-agent", "du-agent"]}}}


def _fleet(monkeypatch, status):
    monkeypatch.setattr(fleet, "catalog", lambda: CATALOG)
    monkeypatch.setattr(supervisor, "snapshot", lambda: {"status": status, "instances": {}})


def test_a_waiting_ran_stack_is_named_with_its_server(monkeypatch):
    _fleet(monkeypatch, {"192-168-1-113/ocudu": {"state": "waiting", "why": "not found running on Kubernetes there — x"},
                         "192-168-1-111/tossicore": {"state": "bound"}})
    lead = incidents.ran_lead()
    assert "no RAN is running" in lead and "ocudu stack on 192-168-1-113" in lead and "Deploy" in lead
    assert " — x" not in lead                      # the supervisor's long explanation is cut at its dash


def test_no_ran_anywhere_says_so(monkeypatch):
    _fleet(monkeypatch, {"192-168-1-111/tossicore": {"state": "bound"}})
    assert incidents.ran_lead().startswith("no RAN is deployed on any server")


def test_a_bound_ran_leaves_it_to_the_ran_agents(monkeypatch):
    _fleet(monkeypatch, {"192-168-1-113/ocudu": {"state": "bound"}, "192-168-1-114/tossiran": {"state": "waiting"}})
    assert incidents.ran_lead() == ""


def test_ran_owned_roots():
    assert incidents._ran_owned("gnb-n2") and incidents._ran_owned("ng-setup:10.0.0.1")
    assert incidents._ran_owned("cu-metrics:cu-x") and incidents._ran_owned("whatever", "ran")
    assert not incidents._ran_owned("nf-ready:amf") and not incidents._ran_owned("host-ue-pool-route")


def test_the_ran_mao_is_present_and_waiting_without_a_ran(monkeypatch):
    _fleet(monkeypatch, {"192-168-1-113/ocudu": {"state": "waiting", "why": "not found running on Kubernetes there"}})
    monkeypatch.setattr(ran_layers, "STATUS", {"answering": True, "watching": False})
    assert architecture_api._ran_mao() == {"ran-supervisor-agent"}
    doms = architecture_api._ran_state({"ran": {"played_by": "ran-supervisor-agent"}})
    assert doms["ran"]["state"].startswith("waiting: no RAN is running")
    monkeypatch.setattr(ran_layers, "STATUS", {"answering": True, "watching": True})
    assert architecture_api._ran_state({"ran": {}})["ran"]["state"] == "watching a RAN"
    monkeypatch.setattr(ran_layers, "STATUS", {"answering": False})
    assert architecture_api._ran_mao() == set()
    assert architecture_api._ran_state({"ran": {}})["ran"]["state"] == "not connected"
