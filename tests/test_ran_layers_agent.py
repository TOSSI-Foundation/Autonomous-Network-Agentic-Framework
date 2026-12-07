# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The RAN layers agent (operator 2026-12-07): one agent for one RAN stack, its CU and its DU, built from the CU and DU
agents' halves; beside them it watches in shadow."""
from types import SimpleNamespace

from ran_layers_agent import domain as rl
from TossiANAF_core import config, diagnosis
from TossiANAF_core.model import fact


def test_both_halves_facts_come_through_with_their_own_owners_and_measurements(monkeypatch):
    monkeypatch.setattr(rl.cu, "_probe", lambda: {"service_active": True, "who": "cu"})
    monkeypatch.setattr(rl.du, "_probe", lambda: {"service_active": False, "who": "du"})
    seen = {}

    def cu_facts(s):
        seen["cu"] = s.probes["who"]
        return [fact("cu-n2:ocudu-cu", True, "cu", "N2 up", source="test")]

    def du_facts(s):
        seen["du"] = s.probes["who"]
        return [fact("du-f1c:ocudu-du", False, "du", "F1 down", source="test")]
    monkeypatch.setattr(rl.cu, "_facts", cu_facts)
    monkeypatch.setattr(rl.du, "_facts", du_facts)
    p = rl._probe()
    assert p["service_active"] is True                                        # the stack serves when either half says so
    out = rl._facts(SimpleNamespace(probes=p))
    assert seen == {"cu": "cu", "du": "du"}                                   # each half reads its own measurements
    assert {(f["id"], f["owner"]) for f in out} == {("cu-n2:ocudu-cu", "cu"), ("du-f1c:ocudu-du", "du")}
    assert rl.DOMAIN.conditions["cu_serving"](SimpleNamespace(probes=p)) and \
        not rl.DOMAIN.conditions["du_serving"](SimpleNamespace(probes=p))


def test_one_half_failing_never_hides_the_other(monkeypatch):
    monkeypatch.setattr(rl.cu, "_probe", lambda: (_ for _ in ()).throw(RuntimeError("no cluster")))
    monkeypatch.setattr(rl.du, "_probe", lambda: {"service_active": None})
    p = rl._probe()
    assert "no cluster" in p["cu"]["error"] and p["du"] == {"service_active": None} and p["service_active"] is None


def test_an_action_both_halves_have_goes_to_the_half_it_names(monkeypatch):
    got = []
    monkeypatch.setitem(rl.cu.DOMAIN.extra_primitives, "set-admin-state", lambda a, z, d: got.append(("cu", a)))
    monkeypatch.setitem(rl.du.DOMAIN.extra_primitives, "set-admin-state", lambda a, z, d: got.append(("du", a)))
    prim = rl._route("set-admin-state")
    prim({"du": "ocudu-du", "state": "down"}, True, True)
    prim({"cu": "ocudu-cu", "state": "up"}, True, True)
    assert [h for h, _ in got] == ["du", "cu"]
    assert set(rl.PRIMITIVES) >= {"reconnect-cu-n2", "restart-radio", "ocudu-command", "set-admin-state"}


def test_it_owns_the_cu_and_the_du_faults_of_its_stack():
    assert diagnosis._owned("ran-layers-agent") == {"cu", "du", "rl"}
    assert diagnosis._owned("ran-layers-agent-192-168-1-113") == {"cu", "du", "rl"}
    assert diagnosis._owned("cu-agent") == {"cu"}                             # the others as before


def test_in_shadow_it_hands_the_master_no_diagnosis(monkeypatch):
    sent = []
    monkeypatch.setattr(config, "SHADOW", True)
    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: sent.append(a))
    diagnosis._publish("ran-layers-agent", SimpleNamespace(fault_id="x", root_cause="", confidence=0, method="", alternatives=[], rca_struct={}),
       {"roots": []})
    assert sent == []
