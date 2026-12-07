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


def test_phy_with_no_ue_is_na_not_a_zero_sinr_fault():
    snap = _du_snap(du_low={"ul": {"bler": 0.0, "sinr_db": 0.0}})                # live: no UE yet, SINR reads 0
    snap["cells"] = {"1": {"data": {"cell_metrics": {}, "ue_list": []}, "age": 1}}
    assert layers.phy("rfsim-du", snap)["status"] == "n/a"


def test_a_healthy_layer_is_ok_with_its_scope():
    snap = _du_snap(du_low={"ul": {"bler": 0.01, "sinr_db": 20}})
    snap["cells"] = {"1": {"data": {"cell_metrics": {}, "ue_list": [{"rnti": 1}]}, "age": 1}}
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


# ---- phase 3: layer changes with their undo, measured, rolled back when worse, in a change log -------------------------
import json  # noqa: E402

import pytest  # noqa: E402

from ran_layers_agent import actions, assurance, ledger  # noqa: E402


@pytest.fixture
def rl3(monkeypatch, tmp_path):
    """A DU and a CU that answer remote control, a change log in a scratch folder, nothing applied before."""
    monkeypatch.setattr(ledger.config, "MEMORY_PATH", str(tmp_path / "memory.db"))
    monkeypatch.setattr(ledger.config, "report_action", lambda *a, **k: None)
    actions._APPLIED.clear()
    assurance._DEMOTED.clear()
    sent = []
    half = SimpleNamespace(_resolve_for=lambda a: ("10.0.0.1", 8001, ""), instances=lambda: [], instance=lambda n: None)
    monkeypatch.setitem(actions.HALVES, "du", half)
    monkeypatch.setitem(actions.HALVES, "cu", half)
    monkeypatch.setattr(actions.ocudu, "remote_command", lambda h, p, cmd, payload: (sent.append((cmd, payload)) or (True, {"cmd": cmd})))
    return sent


def test_the_change_log_is_a_chain_that_shows_a_tampered_line(rl3):
    for i in range(3):
        ledger.record("change", n=i)
    assert ledger.verify() == {"ok": True, "records": 3, "broken_at": None}
    lines = open(ledger.path()).read().splitlines()
    lines[1] = lines[1].replace('"n": 1', '"n": 9')
    open(ledger.path(), "w").write("\n".join(lines) + "\n")
    assert ledger.verify()["broken_at"] == 3                          # the line after the edited one no longer chains


def test_a_slice_change_sends_its_command_and_returns_the_undo(rl3):
    prim = actions.PRIMITIVES["rl-slice-ratio"]
    a = {"du": "ocudu-du", "plmn": "00101", "sst": 1, "min_prb_ratio": 20, "max_prb_ratio": 80, "dedicated_ratio": 0}
    r = prim(a, True, False)
    assert r.ok and rl3[-1][0] == "rrm_policy_ratio_set" and rl3[-1][1]["policies"]["min_prb_policy_ratio"] == 20
    assert r.undo == {"action": "rl-slice-ratio", "args": {"du": "ocudu-du", "plmn": "00101", "sst": 1,
                                                           "min_prb_ratio": 0, "max_prb_ratio": 100, "dedicated_ratio": 0}}
    r2 = prim({**a, "min_prb_ratio": 30}, True, False)                # the next undo is the share this agent set
    assert r2.undo["args"]["min_prb_ratio"] == 20
    assert not prim({**a, "min_prb_ratio": 90}, True, False).ok      # min above max: refused, nothing sent
    assert len(rl3) == 2
    assert not prim(a, False, False).ok                               # the gateway said no
    dry = prim(a, True, True)
    assert dry.ok and dry.dry_run and dry.undo and len(rl3) == 2
    kinds = [x["kind"] for x in ledger.tail()]
    assert kinds.count("change") == 2 and "refused" in kinds


def test_a_cell_bar_is_undone_by_unbarring_and_a_handover_has_no_undo(rl3):
    r = actions.PRIMITIVES["rl-cell-bar"]({"du": "ocudu-du", "plmn": "00101", "nci": 1}, True, False)
    assert rl3[-1] == ("cell_bar", {"cgi": {"plmn": "00101", "nci": 1}})
    assert r.undo == {"action": "rl-cell-unbar", "args": {"du": "ocudu-du", "plmn": "00101", "nci": 1}}
    h = actions.PRIMITIVES["rl-handover"]({"cu": "ocudu-cu", "serving_pci": 1, "rnti": 17921, "target_pci": 2,
                                           "plmn": "00101", "tac": 7}, True, False)
    assert h.ok and h.undo is None


def test_ru_gain_moves_at_most_six_db_per_step(rl3):
    prim = actions.PRIMITIVES["rl-ru-gain"]
    assert prim({"du": "d", "direction": "tx", "port": 0, "gain_db": 10}, True, False).ok
    assert not prim({"du": "d", "direction": "tx", "port": 0, "gain_db": 20}, True, False).ok
    assert prim({"du": "d", "direction": "tx", "port": 0, "gain_db": 14}, True, False).undo["args"]["gain_db"] == 10


def test_assurance_judges_verified_no_effect_and_worse():
    assert assurance.judge("cell_dl_mbps", "up", 10.0, [10, 11, 12, 12])[0] == "verified"
    assert assurance.judge("cell_dl_mbps", "up", 10.0, [10, 10.1, 10.2, 10.1])[0] == "no_effect"
    assert assurance.judge("cell_dl_bler", "down", 0.05, [0.06, 0.12, 0.15, 0.16])[0] == "rolled_back"
    assert assurance.judge("cell_dl_bler", "down", None, [0.1])[0] == "no_effect"        # nothing to compare: no rollback
    assert assurance.check({"kpi": "ue_dl_bler", "direction": "down"})                 # a UE KPI needs its rnti
    assert assurance.check({"kpi": "cell_dl_bler", "direction": "down"}) is None


def _cell(dl_ok, dl_nok, brate=0):
    return {"1": {"ue_list": [{"rnti": 1, "dl_nof_ok": dl_ok, "dl_nof_nok": dl_nok, "dl_brate": brate}]}}


def test_a_change_that_made_things_worse_is_undone_and_its_layer_needs_approval(rl3):
    readings = iter([_cell(95, 5)] + [_cell(70, 30)] * 40)
    undone = []
    clock = iter(range(0, 10_000, 2))
    t = assurance.watch("c1", "rl-ue-sched", "mac", {"kpi": "cell_dl_bler", "direction": "down", "within_s": 20,
                                                     "scope": {"pci": 1}},
                        {"action": "rl-ue-sched", "args": {"ue_index": 0}}, lambda: next(readings),
                        lambda u: (undone.append(u) or (True, "put back")), sleep=lambda s: None,
                        clock=lambda: float(next(clock)))
    t.join(5)
    assert undone == [{"action": "rl-ue-sched", "args": {"ue_index": 0}}]
    assert assurance._WATCHES["c1"]["state"] == "rolled_back" and assurance.demoted("mac")
    r = actions.PRIMITIVES["rl-ue-sched"]({"du": "d", "ue_index": 0, "plmn": "00101", "sst": 1,
                                           "max_harq_retx": 2}, True, False)
    assert not r.ok and "need the operator's approval" in r.detail                # demoted: autonomous changes refused
    assert actions.PRIMITIVES["rl-ue-sched"]({"du": "d", "ue_index": 0, "plmn": "00101", "sst": 1, "max_harq_retx": 2,
                                              "approved_by": "admin"}, True, False).ok
    assert any(x["kind"] == "assurance" and x["verdict"] == "rolled_back" for x in ledger.tail())


def test_the_guard_rolls_back_when_the_cell_bler_jumps_whatever_the_target(rl3):
    readings = iter([_cell(95, 5, 10e6)] + [_cell(80, 20, 30e6)] * 40)       # throughput up, BLER up by 15 points
    undone, clock = [], iter(range(0, 10_000, 2))
    t = assurance.watch("c2", "rl-slice-ratio", "slice", {"kpi": "cell_dl_mbps", "direction": "up", "within_s": 20,
                                                          "scope": {"pci": 1}},
                        {"action": "rl-slice-ratio", "args": {}}, lambda: next(readings),
                        lambda u: (undone.append(u) or (True, "")), sleep=lambda s: None, clock=lambda: float(next(clock)))
    t.join(5)
    assert undone and "DL BLER rose" in assurance._WATCHES["c2"]["guard"]


def test_a_gnb_setting_is_changed_once_in_its_configmap_then_the_du_restarts(rl3, monkeypatch):
    du = SimpleNamespace(name="ocudu-du", cfg=SimpleNamespace(configmaps=["ocudu-du-config"]), pod=lambda: ("ocudu-du-0", "1.2.3.4"))
    monkeypatch.setitem(actions.HALVES, "du", SimpleNamespace(instance=lambda n: du, instances=lambda: [du]))
    calls = []
    cm = {"data": {"du.yml": "ru_ofh:\n  ta4_max: 300\n  ta4_min: 50\n"}}

    def kubectl(args, timeout=30):
        calls.append(args)
        return json.dumps(cm) if args[:2] == ["get", "configmap"] else "ok"
    monkeypatch.setattr(actions.tools, "_kubectl", kubectl)
    prim = actions.PRIMITIVES["rl-gnb-config"]
    assert not prim({"du": "ocudu-du", "key": "p0_nominal_with_grant", "value": -75}, True, False).ok   # odd: refused
    r = prim({"du": "ocudu-du", "key": "ta4_max", "value": 350}, True, False)
    assert r.ok and r.undo == {"action": "rl-gnb-config", "args": {"du": "ocudu-du", "key": "ta4_max", "value": 300}}
    patch = next(c for c in calls if c[0] == "patch")
    assert "ta4_max: 350" in json.loads(patch[-1])["data"]["du.yml"] and "ta4_min: 50" in json.loads(patch[-1])["data"]["du.yml"]
    assert ["delete", "pod", "ocudu-du-0", "--wait=false"] in calls


def test_dapp_changes_record_the_opposite_state_and_the_values_before(rl3, monkeypatch):
    du = SimpleNamespace(name="dapp-du", pod=lambda: ("dapp-du-0", None))
    monkeypatch.setitem(actions.HALVES, "du", SimpleNamespace(instance=lambda n: du, instances=lambda: [du]))
    calls = []
    monkeypatch.setattr(actions.tools, "_kubectl", lambda args, timeout=30: (calls.append(args) or (
        "config-generation=4\n  config mcs_cap=20\n  config enabled=true\n" if "get" in args else "status=accepted")))
    inst = "0123456789abcdef0123456789abcdef"
    r = actions.PRIMITIVES["rl-dapp-state"]({"du": "dapp-du", "instance": inst, "state": "deactivate"}, True, False)
    assert r.ok and r.undo["args"]["state"] == "activate"
    r = actions.PRIMITIVES["rl-dapp-config"]({"du": "dapp-du", "instance": inst, "set": {"mcs_cap": 18}}, True, False)
    assert r.ok and r.undo["args"]["set"] == {"mcs_cap": "20"}
    assert ["exec", "dapp-du-0", "--", "ocudu-dappctl", "config", "set", "--instance", inst, "--config-generation", "4",
            "--set", "mcs_cap=18"] in calls
    assert not actions.PRIMITIVES["rl-dapp-config"]({"du": "dapp-du", "instance": inst, "set": {"nope": 1}}, True, False).ok


# ---- phase 4: what the NMS reads ---------------------------------------------------------------------------------------

def test_the_master_shows_each_instance_its_layers_its_change_log_and_demotions(rl3, tmp_path, monkeypatch):
    import time as _t
    from master_agent import ran_layers_view
    monkeypatch.setenv("AGENT_NAME", "ran-layers-agent")
    ledger.record("change", tool="rl-slice-ratio", ok=True)
    ledger.record("assurance", tool="rl-slice-ratio", verdict="rolled_back")
    (tmp_path / "state-ran-layers-agent-rl-demoted.json").write_text(json.dumps({"slice": _t.time() + 600, "mac": 1.0}))
    layer = fact("rl-mac:1", False, "rl", "RNTI 0x4601 DL BLER 30%", source="t", scope="MAC", layer="mac")
    mode = fact("rl-agent", None, "rl", "", na="mode", source="t", shadow=True, frozen=True)
    store = {"ran-layers-agent": {"ts": 5.0, "health": "ok", "facts": [layer, mode, fact("cu-n2:x", True, "cu", "up",
                                                                                        source="t", scope="N2")]},
             "cu-agent": {"ts": 5.0, "facts": []}}
    v = ran_layers_view.view(store, state_dir=str(tmp_path))
    a = v["agents"]["ran-layers-agent"]
    assert list(v["agents"]) == ["ran-layers-agent"] and a["shadow"] is True and a["frozen"] is True
    assert [f["id"] for f in a["layers"]] == ["rl-mac:1"]                     # layers only, not the mode or the CU facts
    assert [c["kind"] for c in v["changes"]] == ["assurance", "change"]          # newest first
    assert v["chains"]["ran-layers-agent"]["ok"] and v["demoted"] == {"ran-layers-agent": {"slice": pytest.approx(_t.time() + 600, abs=5)}}


# ---- phase 5: the operator's brakes, the layer agents' last tools, the cutover --------------------------------------------

from ran_layers_agent import control  # noqa: E402
from TossiANAF_core import toolgateway  # noqa: E402


def test_a_kill_drops_the_autonomy_to_observe_and_a_release_leaves_it_there(rl3):
    assert control.read() == {"killed": False, "autonomy": "act"}                     # nothing set: it acts
    control.write({"autonomy": "recommend"}, "admin")
    st = control.write({"killed": True}, "admin")
    assert st["killed"] and st["autonomy"] == "observe" and st["by"] == "admin"
    with pytest.raises(ValueError, match="release it first"):
        control.write({"autonomy": "act"}, "admin")                                 # not while it is killed
    st = control.write({"killed": False}, "admin")
    assert not st["killed"] and st["autonomy"] == "observe"                         # the operator raises it again
    assert control.write({"autonomy": "act"}, "admin")["autonomy"] == "act"
    with pytest.raises(ValueError):
        control.write({"autonomy": "everything"}, "admin")


def test_the_hold_stops_its_own_changes_never_an_admins_or_a_read(rl3):
    chg = {"destructive": True}
    me = "ran-layers-agent-192-168-1-113"
    assert control.hold(me, "rl-slice-ratio", chg, False) is None                     # act: the gateway decides
    control.write({"autonomy": "recommend"}, "admin")
    assert control.hold(me, "restart-nf", chg, False)[0] == "propose"                # every change of its own waits
    assert control.hold(me, "restart-nf", chg, True) is None                         # an admin's approval runs
    assert control.hold(me, "kubectl", {"destructive": False}, False) is None          # a read is never held
    assert control.hold("tossicore-cp-agent", "restart-nf", chg, False) is None       # only the RAN layers agent's
    control.write({"autonomy": "observe"}, "admin")
    assert control.hold(me, "restart-nf", chg, False)[0] == "deny"
    control.write({"killed": True}, "admin")
    assert "kill switch" in control.hold(me, "rl-slice-ratio", chg, False)[1]


def test_a_demoted_layer_asks_an_admin_instead_of_refusing(rl3):
    import time as _t
    assurance._DEMOTED["slice"] = _t.time() + 600
    assert control.hold("ran-layers-agent", "rl-slice-ratio", {"destructive": True}, False)[0] == "propose"
    assert control.hold("ran-layers-agent", "rl-ssb-power", {"destructive": True}, False) is None   # another layer


def test_the_gateway_asks_the_hold_before_anything_else(rl3, monkeypatch):
    monkeypatch.setattr(toolgateway, "hold", control.hold)
    monkeypatch.setattr(toolgateway, "ENABLED", False)
    monkeypatch.setattr(toolgateway, "DEV_NO_GATEWAY", True)
    control.write({"killed": True}, "admin")
    v = toolgateway.check("ran-layers-agent", "rl-slice-ratio", {}, "", {"destructive": True})
    assert not v.allowed and v.decision == "deny" and "kill switch" in v.reason
    assert toolgateway.check("ran-layers-agent", "rl-slice-ratio", {}, "", {"destructive": True}, approved=True).allowed


def test_the_active_dapps_are_read_from_dappctls_inventory():
    inv = ("transaction-id=1\nstatus=ok\ninventory-generation=7\n"
           "package 8f0d0001-4f9c-4e31-8c00-000000000006 name=x version=1.2.0\n  backends=cpu\n"
           "instance ce6c6a1c-b220-8235-0100-000000000000 package=8f0d name=x state=active placement=in-process\n"
           "  interface 65542 v1.0 class=B binding-state=bound\n"
           "instance ce6c6a1c-b220-8235-0100-000000000001 package=8f0d name=y state=inactive\n")
    assert control.active_dapps(inv) == ["ce6c6a1c-b220-8235-0100-000000000000"]


def test_the_kill_puts_link_adaptation_off_and_deactivates_the_active_dapps(rl3, monkeypatch):
    du = SimpleNamespace(name="dapp-du", pod=lambda: ("dapp-du-0", None))
    half = SimpleNamespace(instances=lambda: [du], instance=lambda n: du, _resolve_for=lambda a: ("10.0.0.1", 8001, ""))
    monkeypatch.setitem(actions.HALVES, "du", half)
    inst = "ce6c6a1c-b220-8235-0100-000000000000"
    calls = []
    monkeypatch.setattr(actions.tools, "_kubectl", lambda args, timeout=30: (calls.append(args) or (
        f"status=ok\ninstance {inst} name=x state=active\n" if "inventory" in args else "status=accepted")))
    actions._APPLIED["la:dapp-du/1"] = {"pci": 1, "mode": "shadow"}
    res = control.sweep()
    assert ("agent_policy_set", {"layer": "la", "reset": True}) in rl3 and "la:dapp-du/1" not in actions._APPLIED
    assert ["exec", "dapp-du-0", "--", "ocudu-dappctl", "lifecycle", "deactivate", "--instance", inst] in calls
    assert all(v is True for v in res.values()) and len(res) == 2
    kinds = [json.loads(x)["kind"] for x in open(ledger.path()).read().splitlines()]
    assert kinds == ["rollback", "rollback"]                                         # put back, never demoted or watched


def test_the_layer_agents_last_tools_are_checked_and_sent(rl3, monkeypatch):
    rel = actions.PRIMITIVES["rl-release-ue"]
    assert not rel({"cu": "c", "serving_pci": 1, "rnti": 70000}, True, False).ok       # out of range
    assert not rel({"cu": "c", "serving_pci": 1, "rnti": 17921, "ssb_scs": 25}, True, False).ok
    assert rel({"cu": "c", "serving_pci": 1, "rnti": 17921, "target_arfcn": 632628, "ssb_scs": 30}, True, False).ok
    assert ("ue_release", {"serving_pci": 1, "rnti": 17921, "target_arfcn": 632628, "ssb_scs": 30}) in rl3
    du = SimpleNamespace(name="du", pod=lambda: ("du-0", None), cfg=SimpleNamespace(get=lambda pod: ({"ru_sdr": {}}, None)))
    monkeypatch.setitem(actions.HALVES, "du", SimpleNamespace(instance=lambda n: du, instances=lambda: [du],
                                                             _resolve_for=lambda a: ("10.0.0.1", 8001, "")))
    off = actions.PRIMITIVES["rl-ru-time-offset"]
    r = off({"du": "du", "sector": 0, "offset_us": 12.5}, True, False)
    assert r.ok and ("ru_tx_time_offset_set", {"sector": 0, "offset_us": 12.5}) in rl3 and r.undo is None
    assert off({"du": "du", "sector": 0, "offset_us": 10}, True, False).undo["args"]["offset_us"] == 12.5   # the previous
    du.cfg = SimpleNamespace(get=lambda pod: ({"ru_ofh": {"cells": [{}]}}, None))
    assert "Open Fronthaul" in off({"du": "du", "sector": 0, "offset_us": 1}, True, False).detail
    con = actions.PRIMITIVES["rl-console"]
    assert con({"du": "du", "cmd": "cell_metrics", "args": {"x": 1}}, True, False).ok and ("cell_metrics", {"x": 1}) in rl3
    assert not con({"cmd": "rm -rf /"}, True, False).ok
    from TossiANAF_core import toolbox
    assert {"rl-la-reset", "rl-console"} <= toolbox.OPERATOR_ONLY                    # never a model's choice


def test_an_admins_approval_passes_a_demoted_layer(rl3):
    import time as _t
    assurance._DEMOTED["slice"] = _t.time() + 600
    a = {"plmn": "00101", "sst": 1, "min_prb_ratio": 0, "max_prb_ratio": 50, "dedicated_ratio": 0}
    assert "approval" in actions.PRIMITIVES["rl-slice-ratio"](dict(a), True, False).detail
    with config.approval("operator-token"):                                         # Approve on Changes
        assert actions.PRIMITIVES["rl-slice-ratio"](dict(a), True, False).ok


def test_the_master_sets_the_brakes_and_a_kill_declines_the_agents_waiting_requests(rl3, monkeypatch):
    from master_agent import status_api
    monkeypatch.setattr(status_api, "record_activity", lambda *a, **k: None)
    monkeypatch.setattr(status_api, "_decisions_path", lambda: str(ledger.path()) + ".decisions")
    status_api._approvals.clear()
    status_api._add_approval({"ts": _now(), "agent": "ran-layers-agent", "action": "rl-cell-bar", "request": "bar"})
    status_api._add_approval({"ts": _now(), "agent": "infra-agent", "action": "provision-subscriber", "request": "sim"})
    assert status_api._ran_layers_control({"op": "autonomy", "level": "nope"})[0] == 409
    code, out = status_api._ran_layers_control({"op": "kill", "on": True, "_by": "admin"})
    assert code == 200 and out["control"]["killed"] and out["declined"] == 1
    assert [a["agent"] for a in status_api._approvals] == ["infra-agent"]           # only its requests
    assert status_api._ran_layers_control({"op": "autonomy", "level": "act"})[0] == 409
    assert status_api._ran_layers_control({"op": "kill", "on": False})[1]["control"]["autonomy"] == "observe"
    from master_agent import ran_layers_view
    assert ran_layers_view.view({})["control"]["autonomy"] == "observe"


def _now():
    import time as _t
    return _t.time()


def test_the_ran_stack_has_one_agent_that_keeps_what_the_cu_and_du_agents_learned(monkeypatch):
    from TossiANAF_core import fleet
    spec = fleet.stack_spec("ocudu")
    assert spec["roles"] == ["ran-layers-agent"] and spec["former"] == {"ran-layers-agent": ["cu-agent", "du-agent"]}
    assert fleet.stack_spec("tossiran")["roles"] == ["ran-layers-agent"]
    from master_agent import judge
    assert judge.AGENT_OF["cu"] == judge.AGENT_OF["du"] == "ran-layers-agent"
    from master_agent import incidents
    assert incidents.ran_elements("ran-layers-agent", "", "cu-n2:ocudu-cu") == {incidents.RAN_CU}
    assert incidents.ran_elements("ran-layers-agent-x", "", "rl-mac:1") == {incidents.RAN_DU}
    assert incidents.ran_elements("ran-layers-agent", "", "gnb-n2") == {incidents.RAN_CU, incidents.RAN_DU}


def test_a_renamed_agent_adopts_its_former_roles_fixes_under_its_own_role(monkeypatch, tmp_path):
    import sqlite3
    from TossiANAF_core import memory
    con = sqlite3.connect(str(tmp_path / "m.db"))
    con.execute("CREATE TABLE learned(fault TEXT PRIMARY KEY, x TEXT)")
    con.executemany("INSERT INTO learned VALUES (?, ?)", [("cu-agent|cu-n2", "a"), ("du-agent|du-f1c", "b"),
                                                          ("du-agent|cu-n2", "c"), ("tossicore-cp-agent|amf", "d")])
    monkeypatch.setenv("AGENT_NAME", "ran-layers-agent-192-168-1-113")
    monkeypatch.setenv("AGENT_FORMER_NAMES", "cu-agent-192-168-1-113,du-agent-192-168-1-113")
    monkeypatch.setattr(memory, "_ADOPTED", set())
    memory._adopt_former(con)
    got = dict(con.execute("SELECT fault, x FROM learned").fetchall())
    assert got == {"ran-layers-agent|cu-n2": "a", "ran-layers-agent|du-f1c": "b", "du-agent|cu-n2": "c",
                   "tossicore-cp-agent|amf": "d"}           # a fix of the same fault from both: the first is kept
