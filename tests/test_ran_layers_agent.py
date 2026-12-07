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
    assert {(f["id"], f["owner"]) for f in out if f["owner"] != "rl"} == {("cu-n2:ocudu-cu", "cu"), ("du-f1c:ocudu-du", "du")}
    assert any(f["id"].startswith("rl-") for f in out)                        # and the per-layer view of the same parts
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


# ---- phase 2: the per-layer view and the layer specialists ------------------------------------------------------------
from ran_layers_agent import layers, specialists  # noqa: E402


def _du_snap(**roots):
    return {"roots": {k: {"data": v, "age": 1} for k, v in roots.items()}, "cells": {}, "rlc": []}


def test_each_layer_fails_on_the_layer_agents_thresholds_and_is_na_without_data():
    snap = _du_snap(du_low={"ul": {"bler": 0.2, "sinr_db": 12, "ldpc_decoder": {"average_latency_us": 400}}},
                    ru={"ofh": {"cells": [{"pci": 1, "ul": {"received_packets": {"late": 3, "early": 0}},
                                           "dl": {"late_dl_slots": 0}}]}})
    snap["cells"] = {"1": {"data": {"cell_metrics": {"nof_failed_uci_allocs": 0}, "ue_list": [
        {"rnti": 0x4601, "dl_nof_ok": 70, "dl_nof_nok": 30, "ul_nof_ok": 5, "ul_nof_nok": 5, "cqi": 3,
         "sst": 1, "sd": 1},
        {"rnti": 0x4602, "dl_nof_ok": 100, "dl_nof_nok": 1, "cqi": 12, "sst": 1, "sd": 1}]}, "age": 1}}
    snap["rlc"] = [{"ue_id": 0, "drb_id": 1, "tx": {"num_dropped_sdus": 4}, "rx": {"num_lost_pdus": 0}}]
    f = {x["id"]: x for x in layers.facts([], [("ocudu-du", snap)])}
    assert f["rl-phy:ocudu-du"]["status"] == "fail" and "BLER 0.20" in f["rl-phy:ocudu-du"]["evidence"] \
        and "LDPC" in f["rl-phy:ocudu-du"]["evidence"]
    mac = f["rl-mac:1"]
    assert mac["status"] == "fail" and "RNTI 0x4601 DL BLER 30%" in mac["evidence"] and "low CQI 3" in mac["evidence"]
    assert "UL BLER" not in mac["evidence"]                         # 10 blocks: too few to judge
    assert f["rl-slice:1"]["status"] == "fail" and "SST 1" in f["rl-slice:1"]["evidence"]
    assert f["rl-rlc:ocudu-du"]["status"] == "fail" and f["rl-ru:ocudu-du"]["status"] == "fail"
    assert all(x["owner"] == "rl" and x["layer"] for x in f.values())
    empty = {x["id"]: x for x in layers.facts([("ocudu-cu", {"roots": {}})], [("ocudu-du", {"roots": {}})])}
    assert {x["status"] for x in empty.values()} == {"n/a"}          # no report is never a fault


def test_a_healthy_layer_is_ok_with_its_scope():
    snap = _du_snap(du_low={"ul": {"bler": 0.01, "sinr_db": 20}})
    f = layers.phy("ocudu-du", snap)
    assert f["status"] == "ok" and f["scope"] == "PHY of ocudu-du"


def test_rrc_counts_growth_not_totals_and_finds_a_stronger_neighbour():
    layers._RRC.clear()
    cp = {"rrcs": {"attempted_rrc_connection_reestablishments": 5, "nof_handover_executions_requested": 2,
                   "nof_successful_handover_executions": 2}}
    first = layers.rrc("ocudu-cu", {"roots": {"cu-cp": {"data": cp}}})
    assert first["status"] == "ok"                                   # five since start: history, not now
    cp["rrcs"]["attempted_rrc_connection_reestablishments"] = 7
    cp["meas_reports"] = [{"rnti": 1, "serving_pci": 1, "serving": [{"ssb_rsrp_dbm": -100}],
                           "best_neigh": [{"ssb_rsrp_dbm": -94, "pci": 2}]}]
    second = layers.rrc("ocudu-cu", {"roots": {"cu-cp": {"data": cp}}})
    assert second["status"] == "fail" and "+2" in second["evidence"] and "neighbour PCI 2 6.0 dB" in second["evidence"]
    assert layers.pdcp("ocudu-cu", {"roots": {"cu-up": {"data": {"pdcp": {"dl": {"average_latency_us": 9000}}}}}})[
        "status"] == "fail"


def test_layer_quality_alone_leaves_the_ran_degraded_never_down():
    import time as _t
    from master_agent import judge
    now = _t.time()
    facts = [fact("du-cell:1", True, "du", "on air", source="t", scope="cell 1"),
             fact("cu-n2:ocudu-cu", True, "cu", "up", source="t", scope="N2"),
             fact("rl-mac:1", False, "rl", "RNTI 0x4601 DL BLER 30%", source="t", scope="MAC")]
    out = judge.judge({"ran-layers-agent": {"ts": now, "health": "ok", "facts": facts}}, now=now,
                      expected={"ran-layers-agent"})
    assert out["services"]["ran-cu-du"]["health"] == "degraded"


def test_a_specialist_recommends_once_per_finding_and_never_applies(monkeypatch):
    sent, asked = [], []
    monkeypatch.setattr(specialists.config, "llm_enabled", lambda: True)
    monkeypatch.setattr(specialists.config, "chat", lambda *a, **k: (asked.append(k.get("system", "")) or
                        'thinking... {"cause": "MCS too aggressive", "recommendation": "back off the MCS for this UE", '
                        '"change": {"what": "link adaptation", "to": "shadow"}, "expected_effect": {"kpi": "ue_dl_bler", '
                        '"direction": "down"}, "owner": "mac", "confidence": 0.7}'))
    monkeypatch.setattr(specialists.config, "report_action", lambda kind, agent, detail, extra=None: sent.append(
        (kind, agent, extra)))
    specialists._last.clear()
    specialists._advice.clear()
    bad = fact("rl-mac:1", False, "rl", "RNTI 0x4601 DL BLER 30%", source="t", scope="MAC", layer="mac",
               findings=["RNTI 0x4601 DL BLER 30%"], pci="1")
    ok = fact("rl-phy:ocudu-du", True, "rl", "fine", source="t", scope="PHY", layer="phy")
    assert specialists.advise("ran-layers-agent", [bad, ok], now=1000.0) == 1
    for t in list(specialists.threading.enumerate()):
        if t.name.startswith("rl-advice-"):
            t.join(5)
    assert "MAC specialist" in asked[0] and "back off the MCS" in str(sent)
    kind, agent, extra = sent[0]
    assert kind == "recommendation" and agent == "ran-layers-agent" and extra["applied"] is False
    assert specialists.advise("ran-layers-agent", [bad], now=1500.0) == 0          # within ADVICE_S: not again
    out = specialists.attach([dict(bad)])
    assert out[0]["advice"]["recommendation"] == "back off the MCS for this UE"
    monkeypatch.setattr(specialists.config, "llm_enabled", lambda: False)
    specialists._last.clear()
    assert specialists.advise("ran-layers-agent", [bad], now=9000.0) == 0          # no model: no call


def test_a_model_answer_that_is_not_the_json_is_dropped():
    assert specialists._parse("no idea") is None and specialists._parse('{"cause": "x"}') is None
    assert specialists._parse('<think>{"a":1}</think>{"recommendation": "r"}')["recommendation"] == "r"
