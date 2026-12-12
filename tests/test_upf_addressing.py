# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Q194 (live 2026-11-30): the UPF subnets are chosen free on this server network - a gateway address another machine
answers for is never taken."""
from deploy_agent import blueprint, netplan, upf_modes

MINE, OTHER = "3c:ec:ef:be:35:f5", "c2:db:56:1e:19:7a"


def test_no_probe_answer_keeps_the_defaults():
    assert netplan.choose_addressing({}, {}) == ({}, "")


def test_nothing_answers_takes_the_first_subnets():
    a, said = netplan.choose_addressing({"claims": {}, "my_macs": [MINE]}, {})
    assert a["access"]["subnet"] == "192.168.252.0/24" and a["core"]["subnet"] == "192.168.250.0/24"
    assert a["_chosen"] and said == ""


def test_own_gateway_is_kept():
    v = {"claims": {"192.168.250.1": [MINE.upper()]}, "my_macs": [MINE]}
    assert netplan.choose_addressing(v, {})[0]["core"]["subnet"] == "192.168.250.0/24"


def test_another_machine_gateway_is_skipped():
    v = {"claims": {"192.168.250.1": [MINE, OTHER], "192.168.252.1": [OTHER]}, "my_macs": [MINE]}
    a, said = netplan.choose_addressing(v, {})
    assert a["core"]["subnet"] == "192.168.240.0/24" and a["access"]["subnet"] == "192.168.242.0/24"
    assert "another machine" in said


def test_every_subnet_taken_keeps_the_first_and_says_so():
    v = {"claims": {ip: [OTHER] for ip in netplan.candidate_ips()}, "my_macs": [MINE]}
    a, said = netplan.choose_addressing(v, {})
    assert a["core"]["subnet"] == "192.168.250.0/24" and "every core subnet" in said


def test_operator_addressing_is_never_changed():
    bp = {"upf": {"addressing": {"core": {"subnet": "10.9.0.0/24", "upf": 3, "gw": 1}}}}
    v = {"claims": {"192.168.250.1": [OTHER]}, "my_macs": [MINE]}
    assert netplan.choose_addressing(v, bp) == ({}, "")


def test_probe_reads_claims_and_own_macs():
    out = "@@ARCH x86_64\n@@MYMAC 3C:EC:EF:BE:35:F5\n@@CLAIMS_ASKED\n@@CLAIM 192.168.250.1 C2:DB:56:1E:19:7A\n"
    v = upf_modes.probe(lambda cmd: (0, out))
    assert v["my_macs"] == [MINE] and v["claims"] == {"192.168.250.1": [OTHER]}


def test_probe_without_the_claim_part_has_no_claims():
    v = upf_modes.probe(lambda cmd: (0, "@@ARCH x86_64\n"))
    assert "claims" not in v


def test_probe_asks_for_every_candidate():
    sent = []
    upf_modes.probe(lambda cmd: (sent.append(cmd), (0, ""))[1])
    assert all(ip in sent[0] for ip in netplan.candidate_ips())


def test_core_release_vars_follow_the_chosen_subnets():
    bp = blueprint.load()
    bp["upf"]["addressing"] = {"_chosen": True, "access": {"subnet": "192.168.242.0/24", "upf": 3, "gw": 1},
                               "core": {"subnet": "192.168.240.0/24", "upf": 3, "gw": 1}}
    u = blueprint.release_vars(bp)["core"]["upf"]
    assert u["access_subnet"] == "192.168.242.1/24" and u["core_subnet"] == "192.168.240.1/24"
    assert u["default_upf"]["ip"] == {"access": "192.168.242.3", "core": "192.168.240.3"}


def test_a_lan_full_of_tossi_servers_still_gets_free_subnets():
    """live 12-12, three: the first three gateway addresses a side were all other machines' on its LAN"""
    taken = ["192.168.252.1", "192.168.250.1", "192.168.242.1", "192.168.240.1", "192.168.232.1", "192.168.230.1"]
    v = {"claims": {ip: [OTHER] for ip in taken}, "my_macs": [MINE]}
    a, said = netplan.choose_addressing(v, {})
    assert a["access"]["subnet"] == "192.168.228.0/24" and a["core"]["subnet"] == "192.168.226.0/24"
    assert "another machine" in said


def test_access_and_core_never_share_a_subnet():
    assert not set(netplan.CANDIDATES["access"]) & set(netplan.CANDIDATES["core"])
    assert len(netplan.CANDIDATES["access"]) >= 10 and len(netplan.CANDIDATES["core"]) >= 10
