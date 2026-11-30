# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""TossiCore and TossiRAN connected (deploy_agent/ranlink.py): what runs where is read from the servers, every pair of a
core and a RAN stack is said connected or not, and an offer names each change, where it is made, its effect and its
checks; connecting sets the N3 route, the SIMs and the stack's settings, then waits for the gNB on the AMF."""
from __future__ import annotations

import json
import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from deploy_agent import ranlink  # noqa: E402

CORE_T = {"name": "one", "host": True, "address": "10.0.0.2", "deployed": True,
          "record": {"plmn": "001/01", "slice": {"name": "s", "sst": 1, "sd": "010203"}, "dnn": "internet",
                     "dnns": [{"dnn": "internet"}, {"dnn": "ims"}]},
          "answers": {"tac": 1}}
CORE = ranlink.core_view(CORE_T, "192.168.252.3", "192.168.252.0/24", "10.0.0.2")


def gnb_manifest(amf="", plmn="00101", tac="1", sst="1", sd="66051", cu_only=False) -> str:
    if cu_only:
        cfg = (f"cu_cp:\n  amf:\n    addr: {amf}\n    port: 38412\n    supported_tracking_areas:\n      - tac: {tac}\n"
               f"        plmn_list:\n          - plmn: \"{plmn}\"\n            tai_slice_support_list:\n"
               f"              - sst: {sst}\n                sd: {sd}\n")
    else:
        cfg = (f"cu_cp:\n  amf:\n    addr: {amf}\n    port: 38412\ncell_cfg:\n  plmn: {plmn}\n  tac: {tac}\n"
               f"  slicing:\n    - sst: {sst}\n      sd: {sd}\n")
    return yaml.safe_dump_all([{"kind": "Service", "metadata": {"name": "gnb"}},
                               {"kind": "ConfigMap", "metadata": {"name": "gnb-config"}, "data": {"gnb.yml": cfg}}])


def ran(now, server="three", stack="split72-gnb", ues=False):
    return {"server": server, "stack": stack, "candidates": [stack], "desc": "OCUDU gNB", "releases": ["ran/gnb"],
            "now": now, "ues": ues}


# ---- reading what runs ----------------------------------------------------------------------------------------------

def test_a_gnb_config_is_read_as_text_and_the_slice_id_in_the_cores_hex():
    got = ranlink.gnb_settings(gnb_manifest(amf="10.0.0.2"))
    assert got == {"AMF": "10.0.0.2", "PLMN": "00101", "TAC": "1", "SST": "1", "SD": "010203"}   # 00101 not 65
    cu = ranlink.gnb_settings(gnb_manifest(amf="10.9.9.9:38412", plmn="99970", tac="7", cu_only=True))
    assert cu == {"AMF": "10.9.9.9", "PLMN": "99970", "TAC": "7", "SST": "1", "SD": "010203"}
    assert ranlink.gnb_settings(yaml.safe_dump({"kind": "ConfigMap", "data": {"x": "a: 1"}})) is None


def test_the_amf_address_is_its_services_outside_address():
    svcs = {"items": [{"spec": {"ports": [{"port": 80}], "externalIPs": ["1.1.1.1"]}},
                      {"spec": {"ports": [{"port": 38412}], "externalIPs": ["10.0.0.2"]}}]}
    assert ranlink.amf_address(svcs) == "10.0.0.2"
    assert ranlink.amf_address({"items": [{"spec": {"ports": [{"port": 38412}]}}]}) == ""


def test_the_core_as_the_ran_must_see_it():
    assert CORE["plmn"] == "00101" and CORE["tac"] == "1" and CORE["sd"] == "010203" and CORE["upf_n3"] == "192.168.252.3"
    assert ranlink.core_view({**CORE_T, "deployed": False}, "x", "y", "z") is None
    assert ranlink.upf_n3({"access": {"subnet": "192.168.252.0/24", "upf": 3}}) == ("192.168.252.3", "192.168.252.0/24")
    assert ranlink.sd_from_core("010203") == ranlink.sd_from_gnb("66051") == "010203"   # hex in the core, decimal in a gNB
    assert ranlink.sd_decimal("010203") == "66051" and ranlink.sd_from_core("") == ""


def test_a_release_is_the_stack_its_last_deploy_ran():
    cat = [{"name": "split8-n310-gnb", "rel": "gnb"}, {"name": "split72-gnb", "rel": "gnb"}, {"name": "ue-sim", "rel": "ues"}]
    jobs = [{"stack": "ue-sim", "action": "deploy", "state": "ok"}, {"stack": "split72-gnb", "action": "deploy", "state": "ok"},
            {"stack": "split8-n310-gnb", "action": "deploy", "state": "ok"}]
    assert ranlink.stack_of("gnb", cat, jobs) == ("split72-gnb", ["split8-n310-gnb", "split72-gnb"])
    assert ranlink.stack_of("gnb", cat, []) == (None, ["split8-n310-gnb", "split72-gnb"])     # never a guess
    assert ranlink.stack_of("ues", cat, []) == ("ue-sim", ["ue-sim"])
    assert ranlink.stack_of("amf", cat, jobs) == (None, [])


def test_only_ran_stacks_that_need_a_core_are_listed():
    cat = [{"name": "split72-gnb", "rel": "gnb", "needs": ["core", "ptp"], "desc": "OCUDU gNB, split 7.2"},
           {"name": "isac-replay", "rel": "isac", "needs": ["recordings"]},
           {"name": "ue-sim", "rel": "ues", "needs": ["core", "rfsim"]}]
    rels = [{"name": "gnb", "namespace": "ran", "manifest": gnb_manifest(amf="10.0.0.2")},
            {"name": "isac", "namespace": "ran", "manifest": ""}, {"name": "tossi-core", "namespace": "tossi-core"},
            {"name": "ues", "namespace": "ran", "manifest": ""}]
    items = ranlink.ran_items("three", rels, cat, {}, [])
    assert [(i["stack"], i["ues"], i["ue_only"]) for i in items] == [("split72-gnb", False, False), ("ue-sim", True, True)]
    assert items[0]["now"]["AMF"] == "10.0.0.2" and items[0]["desc"] == "OCUDU gNB, split 7.2"


# ---- what is offered --------------------------------------------------------------------------------------------------

def test_a_gnb_with_the_cores_settings_is_connected_and_offers_nothing():
    o = ranlink.offer(CORE, ran(ranlink.gnb_settings(gnb_manifest(amf="10.0.0.2"))))
    assert o["status"] == "linked" and not o["can_apply"] and o["impact"] == ""
    assert "already uses TossiCore on one" in o["why"] and o["why"].startswith("split72-gnb on three")   # its own name


def test_a_gnb_on_no_core_gets_every_change_named_with_where_and_its_effect():
    o = ranlink.offer(CORE, ran(ranlink.gnb_settings(gnb_manifest(amf="", tac="7"))), host_name="one")
    assert o["status"] == "other-core" and o["can_apply"] and "set to no core" in o["why"]
    rows = {r["what"]: r for r in o["changes"]["ran"]}
    assert rows["AMF address (N2)"]["now"] == "(not set)" and rows["AMF address (N2)"]["new"] == "10.0.0.2"
    assert rows["Tracking area (TAC)"]["now"] == "7" and not rows["Tracking area (TAC)"]["same"]
    assert rows["Network code (PLMN)"]["same"] and rows["Slice id (SD)"]["same"]
    net = o["changes"]["network"][0]                             # another server: the route through the core's
    assert net["new"] == "192.168.252.3 via 10.0.0.2" and "three" in net["about"]
    assert o["core"]["where"] == "one (this server)" and o["ran"]["where"] == "three"
    assert "restarts" in o["impact"] and "three" in o["impact"] and "keeps running" in o["impact"]
    assert any("NG Setup" in c for c in o["checks"]) and o["changes"]["core"] == []


def test_a_gnb_beside_the_core_needs_no_route_and_one_on_another_core_says_which():
    here = ranlink.offer(CORE, ran(ranlink.gnb_settings(gnb_manifest(amf="10.0.0.2", tac="7")), server="host"))
    assert here["status"] == "differs" and here["changes"]["network"] == []
    other = ranlink.offer(CORE, ran(ranlink.gnb_settings(gnb_manifest(amf="10.5.5.5"))))
    assert other["status"] == "other-core" and "10.5.5.5" in other["why"]


def test_simulated_ues_get_sims_and_an_unknown_stack_cannot_be_connected_until_redeployed():
    o = ranlink.offer(CORE, {**ran(None, stack="ue-sim", ues=True), "ue_only": True})
    assert o["status"] == "unknown" and o["changes"]["core"][0]["what"] == "SIMs for the simulated UEs"
    assert "runs simulated UEs" in o["why"] and "gNB" not in o["why"]          # a UE simulator has no gNB of its own
    assert [r["what"] for r in o["changes"]["ran"]] == ["Network code (PLMN)", "Slice type (SST)", "Slice id (SD)",
                                                        "Data network (DNN)"]
    assert o["changes"]["ran"][0]["now"] == "(not read)" and o["changes"]["network"] == []
    assert o["checks"] == ["TossiCore's agents see a simulated UE registered and served (data both ways)"]
    assert "simulated UEs restart" in o["impact"] and "gNB" not in o["impact"]
    amb = ranlink.offer(CORE, {**ran(None, stack=None), "candidates": ["split8-n310-gnb", "split72-gnb"]})
    assert not amb["can_apply"] and "redeploy it once from the TossiRAN tab" in amb["cannot"]


def test_the_unconnected_come_first_and_an_empty_side_is_said_in_one_line():
    linked = ran(ranlink.gnb_settings(gnb_manifest(amf="10.0.0.2")), stack="a")
    loose = ran(None, stack="b")
    assert [o["status"] for o in ranlink.offers([CORE], [linked, loose])] == ["unknown", "linked"]
    assert "no TossiRAN stack runs yet" in ranlink.summary([CORE], [])
    assert "no TossiCore is deployed" in ranlink.summary([], [loose])
    assert ranlink.summary([CORE], [loose]) == ""


def test_sims_take_a_base_no_subscriber_uses_and_need_a_5_digit_plmn():
    base, imsis = ranlink.sims("00101", 2, set())
    assert imsis == ["001019000000001", "001019000000002"] and base == ranlink.SIM_BASE
    base2, imsis2 = ranlink.sims("00101", 2, {"001019000000002"})
    assert base2 == ranlink.SIM_BASE + 1000 and not {"001019000000002"} & set(imsis2)
    with pytest.raises(ValueError, match="5-digit"):
        ranlink.sims("310410", 2, set())


# ---- connecting -------------------------------------------------------------------------------------------------------

class FakeAgent:
    def __init__(self, fail=False):
        self.calls, self.selected, self.saved, self.fail = [], "host", {}, fail

    def call(self, method, path, body=None, timeout=60):
        self.calls.append((method, path, body))
        if path == "/targets":
            if method == "POST":
                self.selected = body["name"]
            return {"selected": self.selected}
        if path.startswith("/jobs?"):
            return []
        if path == "/stacks":                       # the agent's own list: its -dapp variants too
            return {"stacks": [{"name": "split72-gnb-dapp", "group": "Radio & RAN", "knobs": ["DAPP_MODE"]}]}
        if path.endswith("/configs"):
            return {"settings": dict(self.saved.get(path.split("/")[2], {"NODE": "n1"}))}
        if path.endswith("/settings"):
            self.saved[path.split("/")[2]] = body["settings"]
            return {}
        if path.endswith("/deploy"):
            self.deployed_on = self.selected
            return {"id": "j1"}
        if path == "/jobs/j1":
            return {"state": "failed" if self.fail else "ok", "log": "a\nNG Setup refused: unknown PLMN"}
        raise AssertionError(path)

    deploy = ranlink.RanAgent.deploy


class FakeNms:
    def __init__(self):
        self.token, self.posts = None, []

    def login(self):
        self.token = "t"

    def _get(self, path):
        if path == "/api/subscriber":
            return [{"ueId": "imsi-001010000000001"}]                       # a phone's SIM: untouched
        if path == "/config/v1/network-slice/s":
            return {"slice-name": "s", "site-device-group": ["dg", "dg-ims"]}
        if path.startswith("/config/v1/device-group/"):
            return {"group-name": path.rsplit("/", 1)[1], "imsis": ["001010000000001"], "ip-domain-expanded": {"dnn": "x"}}
        return None

    def _write(self, method, path, body):
        self.posts.append((method, path, body))


def linker(tmp_path, run_ran, agent, gnbs, nms=None, catalog=None, facts=None):
    rel = tmp_path / "rel"
    (rel / "ran/tossi-ran-helm/agent").mkdir(parents=True, exist_ok=True)
    (rel / "ran/tossi-ran-helm/agent/stacks.yaml").write_text(yaml.safe_dump(catalog or {
        "knobs": {"UES": {"choices": ["1", "2"], "def": "2"}},
        "stacks": [{"name": "split72-gnb", "rel": "gnb", "needs": ["core"]},
                   {"name": "ue-sim", "rel": "ues", "needs": ["core", "rfsim"]}]}))
    ts = [{**CORE_T}, {"name": "three", "address": "10.0.0.4", "connected": True}]
    bp = {"release": {"dir": str(rel)}, "network": {"plmn": {"mcc": "001", "mnc": "01"}, "device_group": "dg",
                                                     "slice": {"name": "s", "sst": 1, "sd": "010203"}, "dnn": "internet",
                                                     "dnns": [{"dnn": "internet", "ue_pool": "10.1.0.0/16",
                                                               "qos": {}}], "gnb": {"tac": 1}}}
    svc = json.dumps({"items": [{"spec": {"ports": [{"port": 38412}], "externalIPs": ["10.0.0.2"]}}]})
    helm = {"three": [{"name": "gnb", "namespace": "ran"}, {"name": "ues", "namespace": "ran"}]}

    def run_local(cmd, timeout=600):
        if "config get-contexts" in cmd:
            return 0, "host\nthree\n"
        if " list -A" in cmd:
            return 0, json.dumps(helm.get(cmd.split("--kube-context ")[1].split()[0], []))
        if "get manifest gnb" in cmd:
            return 0, gnb_manifest(amf="", tac="7")
        return 0, ""

    def run_core(cmd, timeout=600):
        if "nsenter" in cmd:                          # the UPF's route back to a gNB on another server
            core_cmds.append(cmd)
            return 0, "PROGRAMMED via 192.168.252.1"
        return (0, svc) if "get svc" in cmd else (0, "")
    core_cmds = []
    now = [1000.0]                                  # a clock that moves only when the linker sleeps

    def sleep(s):
        now[0] += s
    lk = ranlink.Linker(lambda: ts, lambda t: bp, lambda t: run_core if t.get("host") else run_ran, run_local,
                        agent_fn=lambda: agent, gnb_fn=gnbs, nms_for=lambda b: nms or FakeNms(),
                        state_dir=str(tmp_path), sleep=sleep, clock=lambda: now[0], facts_fn=facts)
    lk.core_cmds = core_cmds
    return lk


@pytest.fixture(autouse=True)
def kubeconfig(tmp_path, monkeypatch):
    kc = tmp_path / "kubeconfig"
    kc.write_text("x")
    monkeypatch.setattr(ranlink, "RAN_KUBECONFIG", str(kc))


def ran_server(own_upf=False):
    did = []

    def run(cmd, timeout=600):
        did.append(cmd)
        if cmd.startswith("ip -o route get 10.0.0.2"):
            return 0, "10.0.0.2 dev eno1 src 10.0.0.4"
        if "ip -o -4 addr show" in cmd:
            return 0, "5: access inet 192.168.252.3/24" if own_upf else ""
        if cmd.startswith("ip route replace"):
            return 0, "192.168.252.3 via 10.0.0.2 dev eno1 src 10.0.0.4"
        if cmd == "hostname -I":
            return 0, "10.0.0.4 172.17.0.1"
        return 0, ""
    return run, did


def test_connecting_a_gnb_sets_the_route_its_settings_and_waits_for_it_on_the_amf(tmp_path):
    run, did = ran_server()
    agent = FakeAgent()
    lk = linker(tmp_path, run, agent, lambda: {"gnbs": [{"addr": "10.0.0.4:5000"}]})
    v = lk.view()
    o = next(x for x in v["offers"] if x["ran"]["stack"] == "split72-gnb")
    assert o["status"] == "other-core" and o["ran"]["where"] == "three"
    said = []
    lk.apply(o["id"], said.append)
    assert any("ip route replace 192.168.252.3/32 via 10.0.0.2" in c for c in did)
    assert agent.saved["split72-gnb"] == {"NODE": "n1", "AMF": "10.0.0.2", "PLMN": "00101", "TAC": "1", "SST": "1",
                                          "SD": "66051", "DNN": "internet", "CORE_PROFILE": "tossicore", "PING_TARGET": "8.8.8.8"}
    assert agent.deployed_on == "three" and agent.selected == "host"          # the operator's selection put back
    assert said[-1] == "connected" and any("SIMs: this stack runs no simulated UEs" in s for s in said)
    assert json.load(open(tmp_path / "links.json"))[o["id"]]["stack"] == "split72-gnb"


def test_simulated_ues_get_sims_in_the_core_and_their_key_is_never_said(tmp_path):
    run, _ = ran_server()
    agent, nms = FakeAgent(), FakeNms()
    served = {"facts": {"tossicore-cp-agent": {"facts": [{"id": "ue-service:001019000000002", "ok": True}]}}}
    lk = linker(tmp_path, run, agent, lambda: {}, nms=nms, facts=lambda: served)
    o = next(x for x in lk.view()["offers"] if x["ran"]["stack"] == "ue-sim")
    said = []
    lk.apply(o["id"], said.append)
    assert said[-1] == "connected" and any("UE 00101...0002 registered and served" in x for x in said)
    assert "AMF" not in agent.saved["ue-sim"] and agent.saved["ue-sim"]["DNN"] == "internet"
    subs = [b for m, p, b in nms.posts if p.startswith("/api/subscriber/")]
    assert [p for m, p, b in nms.posts if p.startswith("/api/subscriber/")] == [
        "/api/subscriber/imsi-001019000000001", "/api/subscriber/imsi-001019000000002"]
    groups = [(p, b["imsis"], b["ip-domain-expanded"]) for m, p, b in nms.posts if p.startswith("/config/v1/device-group/")]
    assert groups == [(f"/config/v1/device-group/{g}", ["001010000000001", "001019000000001", "001019000000002"],
                       {"dnn": "x"}) for g in ("dg", "dg-ims")]             # added to every group, nothing else changed
    assert not any("network-slice" in p for m, p, b in nms.posts)
    key = agent.saved["ue-sim"]["UE_KEY"]
    assert all(s["key"] == key for s in subs) and agent.saved["ue-sim"]["UE_IMSI_BASE"] == str(ranlink.SIM_BASE)
    assert not any(key in s or agent.saved["ue-sim"]["UE_OPC"] in s for s in said)    # never shown


def test_a_ran_server_holding_the_upfs_address_is_refused_before_anything_changes(tmp_path):
    run, did = ran_server(own_upf=True)
    agent = FakeAgent()
    lk = linker(tmp_path, run, agent, lambda: {})
    o = next(x for x in lk.view()["offers"] if x["ran"]["stack"] == "split72-gnb")
    with pytest.raises(RuntimeError, match="itself has the address 192.168.252.3"):
        lk.apply(o["id"], lambda m: None)
    assert not any(c.startswith("ip route replace") for c in did) and "split72-gnb" not in agent.saved


def test_a_failed_redeploy_says_the_gnbs_last_lines_and_a_silent_amf_is_said(tmp_path):
    run, _ = ran_server()
    lk = linker(tmp_path, run, FakeAgent(fail=True), lambda: {})
    o = next(x for x in lk.view()["offers"] if x["ran"]["stack"] == "split72-gnb")
    with pytest.raises(RuntimeError, match="NG Setup refused: unknown PLMN"):
        lk.apply(o["id"], lambda m: None)
    lk2 = linker(tmp_path, run, FakeAgent(), lambda: {"gnbs": []})
    with pytest.raises(RuntimeError, match="shows no gNB from three"):
        lk2.apply(o["id"], lambda m: None)


def test_a_connection_runs_in_the_background_one_at_a_time(tmp_path):
    run, _ = ran_server()
    lk = linker(tmp_path, run, FakeAgent(), lambda: {"gnbs": [{"addr": "10.0.0.4:1"}]})
    o = next(x for x in lk.view()["offers"] if x["ran"]["stack"] == "split72-gnb")

    class Later:                                    # a thread that has not run yet
        def __init__(self, target, args, daemon):
            self.go = lambda: target(*args)

        def start(self):
            pass
    code, body = lk.start(o["id"], threads=Later)
    assert code == 200 and body["job"]["state"] == "running"
    assert lk.start(o["id"], threads=Later)[0] == 409


def test_a_gnb_deployed_outside_tossiran_is_shown_as_it_is_but_not_redeployed():
    rels = [{"name": "ocudu", "namespace": "ocudu", "chart": "ocudu-split-0.1.0",
             "manifest": gnb_manifest(amf="10.5.5.5", cu_only=True)}]
    items = ranlink.ran_items("three", rels, [{"name": "split72-gnb", "rel": "gnb", "needs": ["core"]}], {}, [])
    assert items[0]["foreign"] and items[0]["now"]["AMF"] == "10.5.5.5"
    o = ranlink.offer(CORE, items[0])
    assert o["status"] == "other-core" and not o["can_apply"] and o["ran"]["foreign"]
    assert "not deployed by TossiRAN" in o["cannot"] and o["why"].startswith("The gNB of release ocudu/ocudu")
    assert o["impact"] == "" and o["checks"] == []                 # nothing promised that cannot be done here
    linked = ranlink.offer(CORE, {**items[0], "now": {**items[0]["now"], "AMF": "10.0.0.2"}})
    assert linked["status"] == "linked" and linked["cannot"] == ""


def test_simulated_ues_never_served_are_said_with_where_to_look(tmp_path):
    run, _ = ran_server()
    lk = linker(tmp_path, run, FakeAgent(), lambda: {}, facts=lambda: {"facts": {}})
    o = next(x for x in lk.view()["offers"] if x["ran"]["stack"] == "ue-sim")
    with pytest.raises(RuntimeError, match="no simulated UE was served .* rfsim gNB uses TossiCore"):
        lk.apply(o["id"], lambda m: None)


# ---- access: how the RAN agents on this server reach each server ------------------------------------------------------

def test_each_server_says_how_the_ran_agents_reach_it_or_why_not_and_the_fix():
    ts = [{"name": "one", "host": True}, {"name": "three", "connected": True}, {"name": "five", "connected": True},
          {"name": "seven", "connected": False}, {"name": "nine", "connected": True}, {"name": "ten", "connected": True}]
    rows = {r["server"]: r for r in ranlink.access_rows(
        ts, {"host": "", "three": "", "nine": "Kubernetes cluster unreachable"},
        {"host": "https://10.0.0.2:6443", "three": "https://10.0.0.4:6443", "nine": "https://10.0.0.9:6443"},
        {"five": "five: no Kubernetes there yet", "ten": "ten: not added (CalledProcessError)"})}
    assert rows["one"]["ok"] and rows["one"]["where"] == "one (this server)" and "10.0.0.2:6443" in rows["one"]["how"]
    assert rows["three"]["ok"] and rows["three"]["how"] == "Kubernetes API https://10.0.0.4:6443"
    assert not rows["five"]["ok"] and rows["five"]["why"] == "it runs no Kubernetes yet"
    assert "Servers page" in rows["seven"]["fix"] and "SSH key" in rows["seven"]["why"]
    assert "did not answer (Kubernetes cluster unreachable)" in rows["nine"]["why"]
    assert "(CalledProcessError)" in rows["ten"]["why"] and "RKE2" in rows["ten"]["fix"]


def test_a_missing_server_is_added_at_once_and_tried_again_only_every_two_minutes(tmp_path):
    run, _ = ran_server()
    lk = linker(tmp_path, run, FakeAgent(), lambda: {})
    calls = []

    def refresh(ts):
        calls.append([t["name"] for t in ts])
        return [f"{t['name']}: no Kubernetes there yet" for t in ts]
    lk.contexts_refresh = refresh
    lk.targets_fn = lambda: [{**CORE_T}, {"name": "three", "address": "10.0.0.4", "connected": True},
                             {"name": "five", "address": "10.0.0.5", "connected": True}]
    v = lk.view()
    rows = {r["server"]: r for r in v["access"]}
    assert rows["three"]["ok"] and rows["five"]["why"] == "it runs no Kubernetes yet" and calls == [["five"]]
    lk.view()
    assert calls == [["five"]]                                  # not again within two minutes


def test_the_admin_kubeconfig_is_read_wherever_kubernetes_keeps_it():
    from deploy_agent import ran_contexts
    for f in ("/etc/kubernetes/admin.conf", "/etc/rancher/rke2/rke2.yaml", "/etc/rancher/k3s/k3s.yaml"):
        assert f in ran_contexts.READ_ADMIN
    assert ranlink.api_addresses("contexts: [{name: three, context: {cluster: three}}]\n"
                                 "clusters: [{name: three, cluster: {server: 'https://10.0.0.4:6443'}}]") == {
        "three": "https://10.0.0.4:6443"}


# -- before a RAN stack's first deploy (operator 2026-11-14: "when I deploy my gNB it should offer my TossiCore") --
def test_before_its_deploy_a_stack_is_offered_each_core_with_the_values_it_gets_and_never_a_key(tmp_path):
    run, _ = ran_server()
    agent = FakeAgent()
    agent.saved["split72-gnb"] = {"NODE": "n1", "UE_KEY": "secret-key", "UE_OPC": "secret-opc"}
    lk = linker(tmp_path, run, agent, lambda: {})
    v = lk.prepare_view("split72-gnb", "three")
    assert [c["server"] for c in v["cores"]] == ["one"] and not v["cores"][0]["matches"]
    assert v["cores"][0]["settings"] == {"AMF": "10.0.0.2", "PLMN": "00101", "TAC": "1", "SST": "1", "SD": "66051",
                                         "DNN": "internet"}
    assert not v["cores"][0]["same_server"] and "secret" not in json.dumps(v)


def test_setting_a_stack_up_before_its_deploy_saves_the_cores_settings_and_deploys_nothing(tmp_path):
    run, did = ran_server()
    agent = FakeAgent()
    lk = linker(tmp_path, run, agent, lambda: {})
    said = []
    lk.prepare("one", "three", "split72-gnb", said.append)
    assert any("ip route replace 192.168.252.3/32 via 10.0.0.2" in c for c in did)          # N3 through the core
    assert agent.saved["split72-gnb"] == {"NODE": "n1", "AMF": "10.0.0.2", "PLMN": "00101", "TAC": "1", "SST": "1",
                                          "SD": "66051", "DNN": "internet", "CORE_PROFILE": "tossicore", "PING_TARGET": "8.8.8.8"}
    assert not any(p.endswith("/deploy") for m, p, b in agent.calls)                     # the operator deploys it
    assert said[-1].startswith("ready: deploy split72-gnb on three")
    assert json.load(open(tmp_path / "links.json"))["one->three/split72-gnb"]["stack"] == "split72-gnb"
    assert lk.prepare_view("split72-gnb", "three")["cores"][0]["matches"]                # said as set up now


def test_a_stack_the_ran_agent_makes_itself_is_set_up_too(tmp_path):
    """Q9 live 11-30: rfsim-cu-du-dapp (a variant the RAN deploy agent makes) was unknown to the release catalogue"""
    run, _ = ran_server()
    agent = FakeAgent()
    lk = linker(tmp_path, run, agent, lambda: {})
    lk.prepare("one", "three", "split72-gnb-dapp", lambda s: None)
    assert agent.saved["split72-gnb-dapp"]["AMF"] == "10.0.0.2"


def test_a_stack_is_not_set_up_on_a_server_holding_the_upfs_address(tmp_path):
    run, _ = ran_server(own_upf=True)
    agent = FakeAgent()
    lk = linker(tmp_path, run, agent, lambda: {})
    with pytest.raises(RuntimeError, match="itself has the address"):
        lk.prepare("one", "three", "split72-gnb", lambda s: None)
    assert "split72-gnb" not in agent.saved


def test_an_unknown_stack_or_server_is_said_in_plain_words(tmp_path):
    run, _ = ran_server()
    lk = linker(tmp_path, run, FakeAgent(), lambda: {})
    with pytest.raises(RuntimeError, match="no stack named nope"):
        lk.prepare("one", "three", "nope", lambda s: None)
    with pytest.raises(RuntimeError, match="not a server TossiANAF reaches"):
        lk.prepare("one", "seven", "split72-gnb", lambda s: None)


# -- the UPF's way back to a gNB on another server (live 2026-11-14: only the RAN's way to the UPF was set) --
def test_connecting_a_gnb_on_another_server_gives_the_upf_its_route_back_and_remembers_it(tmp_path):
    run, _ = ran_server()
    lk = linker(tmp_path, run, FakeAgent(), lambda: {"gnbs": [{"addr": "10.0.0.4:5000"}]})
    o = next(x for x in lk.view()["offers"] if x["ran"]["stack"] == "split72-gnb")
    said = []
    lk.apply(o["id"], said.append)
    assert len(lk.core_cmds) == 1 and "ip route replace 10.0.0.4/32 via \"$gw\" dev access" in lk.core_cmds[0]
    assert any("route back to the gNB 10.0.0.4" in s and "kept for every later TossiCore deploy" in s for s in said)
    assert json.load(open(tmp_path / "links.json"))[o["id"]]["gnb_n3"] == "10.0.0.4"


def test_setting_a_stack_up_before_its_deploy_gives_the_upf_its_route_back_too(tmp_path):
    run, _ = ran_server()
    lk = linker(tmp_path, run, FakeAgent(), lambda: {})
    lk.prepare("one", "three", "split72-gnb", lambda s: None)
    assert "10.0.0.4/32" in lk.core_cmds[0]
    assert json.load(open(tmp_path / "links.json"))["one->three/split72-gnb"]["gnb_n3"] == "10.0.0.4"
    assert ranlink.remote_gnbs(json.load(open(tmp_path / "links.json")), {"one"}) == ["10.0.0.4"]
    assert ranlink.remote_gnbs(json.load(open(tmp_path / "links.json")), {"five"}) == []      # another core: not its


def test_a_failed_route_back_is_said_and_stops_before_the_settings(tmp_path):
    run, _ = ran_server()
    agent = FakeAgent()
    lk = linker(tmp_path, run, agent, lambda: {})
    keep = lk.run_for
    lk.run_for = lambda t: (lambda cmd, timeout=600: (0, "NO-UPF") if "nsenter" in cmd else keep(t)(cmd, timeout))
    with pytest.raises(RuntimeError, match="route back to the gNB 10.0.0.4 was not set: NO-UPF"):
        lk.prepare("one", "three", "split72-gnb", lambda s: None)
    assert "split72-gnb" not in agent.saved


def test_the_return_route_script_and_the_gnb_address_of_a_route_line():
    c = ranlink.upf_route_cmds("192.168.1.113", "tossi-core", "kubectl --kubeconfig /etc/kubernetes/admin.conf")
    assert "nsenter -t \"$pid\" -n ip route replace 192.168.1.113/32" in c and "Route entry 192.168.1.113/32 added" in c
    assert "crictl stop" in c and "io.kubernetes.pod.namespace=tossi-core" in c
    assert ranlink.src_of("192.168.252.3 via 192.168.1.111 dev eno1 src 192.168.1.113 uid 0") == "192.168.1.113"
    assert ranlink.src_of("no source here") == ""


def test_a_server_whose_ssh_user_needs_passwordless_sudo_says_so_with_the_exact_fix():
    ts = [{"name": "one", "host": True}, {"name": "six", "connected": True, "user": "kriish"}]
    rows = {r["server"]: r for r in ranlink.access_rows(
        ts, {"host": ""}, {"host": "https://10.0.0.2:6443"},
        {"six": "six: not added (kriish needs passwordless sudo there)"})}
    assert not rows["six"]["ok"]
    assert rows["six"]["why"] == "kriish needs passwordless sudo there: the deploy agent runs its commands as root"
    assert "kriish ALL=(ALL) NOPASSWD:ALL" in rows["six"]["fix"] and "SSH user root" in rows["six"]["fix"]


def test_a_server_without_kubernetes_offers_the_install_on_the_ran_server_card():
    ts = [{"name": "one", "host": True}, {"name": "five", "connected": True}]
    rows = {r["server"]: r for r in ranlink.access_rows(
        ts, {"host": ""}, {"host": "https://10.0.0.2:6443"}, {"five": "five: no Kubernetes there yet"})}
    assert not rows["five"]["ok"] and rows["five"]["install"] is True and "installs Kubernetes there first" in rows["five"]["fix"]
    assert "install" not in rows["one"]


def test_the_ai_ran_stacks_of_the_ran_agent_are_known_too(tmp_path):
    """The RAN deploy agent makes <stack>-<feature> for every radio stack (split72-fapi-ml-mcs): Connect finds them."""
    import yaml as _yaml
    from deploy_agent import ranlink as _rl
    cat = {"stacks": [{"name": "split72-fapi", "group": "Radio & RAN", "knobs": ["SITE_VALUES"]},
                      {"name": "split72-fapi-ml-mcs", "group": "Radio & RAN", "ml": {"knob": "ML_MODE"}},
                      {"name": "rfsim-gnb", "group": "Simulation", "knobs": []},
                      {"name": "nms", "group": "Platform"}],
           "ai": {"ml-mcs": {"knob": "ML_MODE", "feature": "ml_mcs"}, "ml-beam": {"knob": "ML_BEAM"}}}
    d = tmp_path / "rel"
    (d / "ran/tossi-ran-helm/agent").mkdir(parents=True)
    (d / "ran/tossi-ran-helm/agent/stacks.yaml").write_text(_yaml.safe_dump(cat))
    stacks, _ = _rl.Linker.catalog(object.__new__(_rl.Linker), {"release": {"dir": str(d)}})
    names = [s["name"] for s in stacks]
    assert names.count("split72-fapi-ml-mcs") == 1                      # the catalog's own one is not made again
    assert {"split72-fapi-ml-beam", "rfsim-gnb-ml-mcs", "rfsim-gnb-ml-beam"} <= set(names)
    assert not any(n.startswith("nms-") for n in names)                 # only radio and simulation stacks
    beam = next(s for s in stacks if s["name"] == "split72-fapi-ml-beam")
    assert beam["knobs"] == ["SITE_VALUES", "ML_BEAM"] and beam["variant_of"] == "split72-fapi"


def test_the_ran_pings_the_dns_server_the_core_gives_its_ues():
    core = {"amf": "192.0.2.1", "plmn": "00101", "tac": "1", "sst": "1", "sd": "010203", "dnn": "internet",
            "dns": ["192.0.2.53", "192.0.2.54"]}
    assert ranlink.core_settings(core)["PING_TARGET"] == "192.0.2.53"
    assert "PING_TARGET" not in ranlink.core_settings({**core, "dns": []})
    assert ranlink.core_dns({"dns": ["192.0.2.53"]}) == ["192.0.2.53"]
    assert ranlink.core_dns({}) == ["8.8.8.8", "1.1.1.1"]          # a record from before: the blueprint's


def test_a_stack_that_declares_its_software_ues_gets_sims():
    assert ranlink.has_ues({"name": "isac-live-sim", "needs": ["core", "hostnet", "isac-service"], "sim_ues": 1}, {})
    assert not ranlink.has_ues({"name": "split72-gnb", "needs": ["core", "hostnet"]}, {})


def test_the_upf_route_is_set_in_an_eupf_too():
    # Q180 (live 11-30): an eUPF core answered NO-UPF; its route goes in the eupf container's network namespace
    cmd = ranlink.upf_route_cmds("192.168.1.113")
    assert "--name '^eupf$'" in cmd and "PROGRAMMED via $gw (eUPF)" in cmd
    assert cmd.index("--name '^bessd$'") < cmd.index("--name '^eupf$'")      # BESS first, as before
    assert "NO-UPF" in cmd.split("--name '^eupf$'")[1]                        # neither: NO-UPF, as before
