# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SMO ops agent seen by the master as an agent of the SMO domain (live 2026-11-20: it was invisible)."""
from master_agent import smo_bridge
from TossiANAF_core import architecture as arch


def _view(phase="healthy", incidents=(), error=""):
    return {"status": {"gate": {"deploy_phase": phase, "why": "SMO deploy agent busy" if phase != "healthy" else ""},
                       "governance": {"autonomy": "L1", "frozen": False}, "error": error},
            "incidents": list(incidents)}


def _by_id(body):
    return {f["id"]: f for f in body["facts"]}


def test_a_healthy_smo_with_no_incident_is_ok():
    b = smo_bridge.published(_view(), 1.0, scope="http://h:8101")
    f = _by_id(b)
    assert b["agent"] == "smo-ops-agent" and b["health"] == "ok"
    assert f["smo-ops-agent-running"]["status"] == "ok" and f["smo-deployment"]["status"] == "ok"


def test_each_open_incident_is_a_fault_named_like_its_lease():
    inc = {"id": "i1", "namespace": "nonrtric", "kind": "deployment", "workload": "pms", "cause": "crash-loop",
           "status": "noticed", "detail": "exit 1"}
    held = {**inc, "id": "i2", "workload": "ics", "status": "held"}
    b = smo_bridge.published(_view(incidents=[inc, held]), 1.0, scope="x")
    f = _by_id(b)
    assert f["smo:nonrtric/deployment/pms"]["status"] == "fail" and "crash-loop" in f["smo:nonrtric/deployment/pms"]["evidence"]
    assert "smo:nonrtric/deployment/ics" not in f              # held by the operator: not chased
    assert b["health"] == "degraded"


def test_no_smo_installed_is_not_applicable_never_healthy_nor_failing():
    b = smo_bridge.published(_view(phase="idle", incidents=[{"namespace": "x"}]), 1.0, scope="x")
    f = _by_id(b)
    assert f["smo-deployment"]["status"] == "n/a" and "no SMO is installed" in f["smo-deployment"]["evidence"]
    assert len(b["facts"]) == 2                                 # incidents are not read while nothing is installed


def test_a_failing_deployment_and_a_silent_agent():
    assert _by_id(smo_bridge.published(_view(phase="failing"), 1.0, "x"))["smo-deployment"]["status"] == "fail"
    silent = smo_bridge.published(None, 1.0, "x")
    assert silent["health"] == "unknown" and silent["facts"][0]["status"] == "unknown"


def test_the_smo_ops_agent_sits_in_the_smo_domain():
    assert arch.tier_of("smo-ops-agent") == {"tier": "specialist", "domain": "smo", "role": "SMO Ops Agent"}
    doms = arch.domains(["smo-ops-agent", "tossicore-cp-agent"])
    assert doms["smo"]["mao"] == "SMO MAO" and doms["smo"]["agents"] == [{"agent": "smo-ops-agent", "role": "SMO Ops Agent"}]
    assert smo_bridge.object_of({"namespace": "onap", "kind": "statefulset", "workload": "sdnc"}) == "smo:onap/statefulset/sdnc"
