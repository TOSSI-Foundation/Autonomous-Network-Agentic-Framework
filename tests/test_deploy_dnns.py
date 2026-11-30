# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Several data networks in one deploy (internet + ims …). Live 2026-10-30: the operator chose internet and ims in the
NMS, the deploy agent set up internet only; a phone on the ims APN registered and every PDU session was refused by the
SMF ("no match found for Snssai … and DNN: ims") — no 5G shown. Every data network chosen is now set up: its device
group (every SIM in it), its pool routed, NATed and MSS-clamped on the host, the UPF told every pool, and for ims the
SMF given the P-CSCF."""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from deploy_agent import blueprint, netplan, nms, questions, upf_modes as um  # noqa: E402
from test_deploy_agent import FakeNms, Server, host_probe  # noqa: E402

TWO = [{"dnn": "internet", "ue_pool": "172.250.0.0/16", "five_qi": 9, "arp": 6, "ambr_dl_mbps": 1000, "ambr_ul_mbps": 200},
       {"dnn": "ims", "ue_pool": "172.251.0.0/16", "five_qi": 5, "arp": 1, "ambr_dl_mbps": 50, "ambr_ul_mbps": 50}]


def _bp(dnns=TWO, **more):
    return questions.apply_answers(blueprint.load(), {"dnns": dnns, **more})


def test_the_nms_sees_that_this_agent_sets_up_several_data_networks():
    # the NMS's wizard deploys every chosen network only when the agent's questions carry `dnns` (deploy.ts multi_dnn)
    assert "dnns" in questions.BY_ID and questions.BY_ID["dnns"]["type"] == "dnns"


def test_every_chosen_data_network_is_in_the_blueprint_the_first_being_the_data_network():
    n = _bp()["network"]
    assert [d["dnn"] for d in n["dnns"]] == ["internet", "ims"] and n["dnn"] == "internet"
    assert n["dnns"][1]["qos"] == {"five_qi": 5, "arp": 1, "downlink_mbps": 50, "uplink_mbps": 50}
    assert n["pcscf"] == "host"                                           # ims: the P-CSCF is this server unless named
    assert _bp(pcscf="10.0.0.9")["network"]["pcscf"] == "10.0.0.9"


def test_one_data_network_answers_are_unchanged():
    n = questions.apply_answers(blueprint.load(), {})["network"]
    assert [d["dnn"] for d in n["dnns"]] == ["internet"] and n["pcscf"] == ""
    assert blueprint.release_vars({**blueprint.load(), "network": n, "upf": {"mode": "af_packet"}})["core"].get("pcscf") is None


def test_wrong_lists_of_data_networks_are_named():
    bad = [([{**TWO[0]}, {**TWO[0]}], "listed twice"),
           ([TWO[0], {**TWO[1], "ue_pool": "172.250.128.0/17"}], "overlap"),
           ([{**TWO[0], "dnn": "Inter net"}], "letters, digits"),
           ([{**TWO[1], "five_qi": 99}], "Data network ims"),
           ([TWO[0]] * 6, "at most")]
    for value, why in bad:
        assert why in questions.check("dnns", value), value
    assert questions.check("dnns", TWO) == "" and questions.check("dnns", []) == ""


def test_each_data_network_is_a_device_group_with_every_sim_all_in_the_slice():
    bp = _bp()
    w = nms.desired(bp, ["001010100007488", "001010100007489"])
    g = {x["group-name"]: x for x in w["device_groups"]}
    dg = bp["network"]["device_group"]
    assert list(g) == [dg, f"{dg}-ims"] and w["device_group"] is w["device_groups"][0]
    ims = g[f"{dg}-ims"]["ip-domain-expanded"]
    assert ims["dnn"] == "ims" and ims["ue-ip-pool"] == "172.251.0.0/16"
    assert ims["ue-dnn-qos"]["traffic-class"]["qci"] == 5 and ims["ue-dnn-qos"]["traffic-class"]["arp"] == 1
    assert all(x["imsis"] == ["001010100007488", "001010100007489"] for x in g.values())
    assert w["slice"]["site-device-group"] == [dg, f"{dg}-ims"]


def test_the_groups_are_written_before_the_slice_that_lists_them():
    f = FakeNms()
    nms.seed(f, _bp(), [{"imsi": "001010100007488", "key": "0" * 32, "opc": "1" * 32}])
    dg = _bp()["network"]["device_group"]
    order = [p for _, p in f.writes]
    i_g1, i_g2 = order.index(f"/config/v1/device-group/{dg}"), order.index(f"/config/v1/device-group/{dg}-ims")
    i_sl = next(i for i, p in enumerate(order) if p.startswith("/config/v1/network-slice/"))
    assert i_g1 < i_sl and i_g2 < i_sl


def test_every_pool_is_routed_natted_and_clamped_on_the_host():
    bp = _bp()
    v = um.probe(Server(host=host_probe()))
    p = netplan.plan("af_packet", v, bp, {})
    assert p["ok"]
    assert {r["dst"] for r in p["routes"]} == {"172.250.0.0/16", "172.251.0.0/16"}
    assert {x["src"] for x in p["nat"]} == {"172.250.0.0/16", "172.251.0.0/16"}
    assert {m["pool"] for m in p["mss"]} == {"172.250.0.0/16", "172.251.0.0/16"}
    sh = netplan.script(p)
    assert "172.251.0.0/16" in sh and sh.count("MASQUERADE") >= 2


def test_the_release_gets_every_pool_and_the_p_cscf():
    bp = _bp()
    bp["upf"]["mode"] = "af_packet"
    core = blueprint.release_vars(bp)["core"]
    assert core["upf"]["ue_pools"] == ["172.250.0.0/16", "172.251.0.0/16"]
    assert core["upf"]["default_upf"]["ue_ip_pool"] == "172.250.0.0/16" and core["pcscf"] == "host"


def test_setu_on_its_own_server_is_the_amfs_smsf_else_with_the_p_cscf():
    # Q176: our IMS = Kamailio + SETU; SETU is the core's SMSF (SMS over NAS)
    n = _bp(pcscf="10.0.0.9", setu="10.0.0.20")["network"]
    assert n["pcscf"] == "10.0.0.9" and n["setu"] == "10.0.0.20"
    core = blueprint.release_vars({**blueprint.load(), "network": n, "upf": {"mode": "af_packet"}})["core"]
    assert core["setu"] == "10.0.0.20" and core["pcscf"] == "10.0.0.9"
    n = _bp(pcscf="10.0.0.9")["network"]
    assert n["setu"] == "" and "setu" not in blueprint.release_vars({**blueprint.load(), "network": n, "upf": {"mode": "af_packet"}})["core"]
    assert questions.check("setu", "not-an-ip")
