# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The deploy agent's host checks (user-plane modes, kubeadm), questions and subscriber blocks: every branch, on hosts
described as data — no site, no vendor in the code.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from deploy_agent import blueprint, engine, preflight, questions, subscribers, upf_modes as um  # noqa: E402
from test_deploy_agent import KEY, OPC, FakeNms, Server, bp_with, host_probe  # noqa: E402

NET = ("eno1", "i40e", "up", 1, 0, 0, 0, 0, 0, "1")          # the server's own network NIC (default route, an address)


def nic(name, driver="i40e", state="down", ip=0, total=0, num=0, vf=0, up=0, ptp=0, car="-"):
    return (name, driver, state, ip, total, num, vf, up, ptp, car)


def verdict(mode, **kw):
    srv = Server(host=host_probe(**kw))
    return um.check_mode(mode, um.probe(srv))


# --- which NIC is spare: read from the host, the same rule on any server ----------------------------------------- #
def test_a_nic_is_spare_only_when_nothing_uses_it():
    v = um.probe(Server(host=host_probe(nics=[NET, nic("p1", num=2), nic("p2", ptp=1), nic("p3", up=1),
                                              nic("p1v0", "iavf", vf=1), nic("p4", ip=1), nic("p5")])))
    why = {n["name"]: um.busy(n, v["default_nic"]) for n in v["nics"]}
    assert "own network" in why["eno1"] and "VF(s)" in why["p1"] and "PTP" in why["p2"]
    assert "macvlan" in why["p3"] and "VF of another" in why["p1v0"] and "IPv4" in why["p4"] and why["p5"] == ""


def test_af_packet_is_ready_on_the_network_nic_and_brings_a_down_one_up():
    assert verdict("af_packet", nics=[NET])["verdict"] == "ready"
    r = verdict("af_packet", nics=[nic("eno1", state="down", ip=1)])
    assert r["verdict"] == "prepare" and "bring eno1 up" in r["summary"]
    # no default route, none named: the main NIC (physical, an address, link) is used (operator 2026-11-26: any server)
    assert verdict("af_packet", nics=[NET], default="")["verdict"] in ("ready", "prepare")
    assert verdict("af_packet", nics=[("eno1", "i40e", "up", 0, 0, 0, 0, 0, 0, "0")], default="")["verdict"] == "incompatible"   # no link: nothing carries it


def test_af_xdp_needs_two_spare_native_xdp_nics_never_the_network_one():
    r = verdict("af_xdp", nics=[NET])
    assert r["verdict"] == "incompatible" and "two spare NICs" in r["summary"] and "AF_PACKET works" in r["summary"]
    r = verdict("af_xdp", nics=[NET, nic("p1"), nic("p2")])
    assert r["verdict"] == "prepare" and r["ports"] == ["p1", "p2"] and "eno1" not in r["ports"]
    r = verdict("af_xdp", nics=[NET, nic("p1", state="up", car="1"), nic("p2", state="up", car="1")])
    assert r["verdict"] == "ready"
    assert verdict("af_xdp", nics=[NET, nic("p1", "r8169"), nic("p2", "r8169")])["verdict"] == "incompatible"
    assert verdict("af_xdp", nics=[NET, nic("p1"), nic("p2")], kernel="4.15.0")["verdict"] == "incompatible"
    assert verdict("af_xdp", nics=[NET, nic("p1"), nic("p2")], xsk="n")["verdict"] == "incompatible"


def test_a_spare_nic_without_link_is_named_with_the_reason():
    r = verdict("af_xdp", nics=[NET, nic("p1", state="up", car="0"), nic("p2", state="up", car="1")])
    assert r["verdict"] == "incompatible" and "p1: no link" in r["summary"]


def test_dpdk_paths_two_spare_nics_one_sriov_nic_or_none():
    two = verdict("dpdk", nics=[NET, nic("p1"), nic("p2")], vfio="available loaded", hp="@@HP 1048576kB 4 4")
    assert two["verdict"] == "prepare" and two["ports"] == ["p1", "p2"]      # only the links to bring up
    one = verdict("dpdk", nics=[NET, nic("p1", total=8)], vfio="available loaded", hp="@@HP 1048576kB 4 4")
    assert one["verdict"] == "prepare" and one["ports"] == ["p1:vf0", "p1:vf1"] and "create 2 VFs on p1" in one["summary"]
    none = verdict("dpdk", nics=[NET], vfio="available loaded", hp="@@HP 1048576kB 4 4")
    assert none["verdict"] == "incompatible" and "has neither" in none["summary"] and "AF_PACKET" in none["summary"]


def test_dpdk_iommu_off_is_the_user_s_step_and_says_exactly_what():
    r = verdict("dpdk", nics=[NET, nic("p1"), nic("p2")], iommu=0, vfio="available loaded", hp="@@HP 1048576kB 4 4")
    assert r["verdict"] == "incompatible" and "intel_iommu=on iommu=pt" in r["summary"] and "reboot" in r["summary"]
    r = verdict("dpdk", nics=[NET, nic("p1"), nic("p2")], iommu=0, flags="sse4_2", vfio="available loaded")
    assert "no IOMMU" in r["summary"]


def test_dpdk_vfio_and_hugepages_are_prepared_or_refused_with_the_reason():
    r = verdict("dpdk", nics=[NET, nic("p1", state="up", car="1"), nic("p2", state="up", car="1")])
    assert r["verdict"] == "prepare" and "load vfio-pci" in r["summary"] and "2 MB hugepages" in r["summary"]
    small = verdict("dpdk", nics=[NET, nic("p1"), nic("p2")], vfio="available loaded", mem_kb=3 * 1048576)
    assert small["verdict"] == "incompatible" and "not enough" in small["summary"]
    assert verdict("dpdk", nics=[NET, nic("p1"), nic("p2")], vfio="missing unloaded")["verdict"] == "incompatible"


def test_a_nic_the_user_names_is_refused_when_it_is_in_use():
    v = um.probe(Server(host=host_probe(nics=[NET, nic("p1", num=2), nic("p2")], vfio="available loaded",
                                        hp="@@HP 1048576kB 4 4")))
    r = um.check_mode("dpdk", v, "eno1,p1")
    assert r["verdict"] == "incompatible" and "own network" in r["summary"] and "VF(s)" in r["summary"]


# --- kubeadm --------------------------------------------------------------------------------------------------- #
def test_kubeadm_needs_are_fixed_by_the_agent_or_named():
    srv = Server()
    srv.k8s.update(swap="1", lsmod="available", sysctl="0", ss="1", runtime="none")
    by = {c["name"]: c for c in preflight.kubeadm(srv)}
    assert by["kubeadm: swap"]["fixable"] and by["kubeadm: module br_netfilter"]["fixable"]
    assert by["kubeadm: net.ipv4.ip_forward"]["fixable"] and not by["kubeadm: port 6443"]["fixable"]
    assert by["kubeadm: container runtime"]["fixable"] and by["kubeadm: container runtime"]["cmds"] == []


# --- prepare: only with the user's yes, then checked again ----------------------------------------------------- #
def _dep(srv, confirm):
    d = engine.Deployer(bp_with(), srv, tempfile.mkdtemp(), nms_factory=lambda b: FakeNms(), say=lambda *_: None,
                        sleep=lambda s: None, report=lambda *a: None, confirm=confirm)
    return d


def test_the_host_is_changed_only_after_the_user_s_yes():
    srv = Server()
    srv.k8s.update(sysctl="0")
    r = _dep(srv, lambda steps: False).apply([])
    assert not r["ok"] and "not confirmed" in r["why"] and not any(c.startswith("sysctl -w") for c in srv.cmds)


def test_after_yes_the_fixes_run_and_the_host_is_checked_again():
    srv = Server()
    srv.k8s.update(sysctl="0")
    seen = []
    orig = srv.__call__

    def run(cmd, timeout=600):
        if cmd.startswith("sysctl -w"):
            srv.k8s["sysctl"] = "1"
        return orig(cmd, timeout)
    d = engine.Deployer(bp_with(), run, tempfile.mkdtemp(), nms_factory=lambda b: FakeNms(), say=lambda *_: None,
                        sleep=lambda s: None, report=lambda *a: None, confirm=lambda steps: seen.extend(steps) or True)
    r = d.apply([])
    assert r["ok"] and any("ip_forward" in x for x in seen) and any(c.startswith("sysctl -w") for c in srv.cmds)


def test_a_record_of_the_deploy_is_kept_for_the_agents_without_keys():
    srv = Server()
    d = _dep(srv, lambda s: True)
    d.apply([{"imsi": "001010000000099", "key": KEY, "opc": OPC, "sqn": "000000000020"}])
    rec = d.state()["record"]
    assert rec["upf_mode"] == "af_packet" and rec["subscribers"] == 1 and rec["upf_ports"] == "eno1:access,eno1:core"
    assert KEY not in str(rec) and any("create configmap tossi-deploy" in c for c in srv.cmds)


# --- questions and subscribers ----------------------------------------------------------------------------------- #
def test_enter_through_every_question_deploys_a_working_core():
    a = questions.defaults()
    assert questions.validate(a) == []
    bp = questions.apply_answers(blueprint.load(), a)
    bp["release"].update(dir="/opt/tossi-deploy", user="tossi")                      # what ./tossi install sets
    assert bp["network"]["plmn"] == {"mcc": "001", "mnc": "01"} and bp["network"]["gnb"]["tac"] == 1
    assert bp["network"]["dnn"] == "internet" and bp["upf"]["mode"] == "af_packet" and blueprint.validate(bp) == []


def test_every_question_says_what_is_wrong():
    bad = {**questions.defaults(), "plmn": "0010", "tac": 0, "ue_pool": "10.0.0.0/30", "five_qi": 3, "arp": 20,
           "upf_mode": "fast", "dnn": "In ternet"}
    errs = " | ".join(questions.validate(bad))
    for part in ("Network code", "Tracking area", "Address pool", "QoS class", "Priority", "User-plane mode",
                 "Data network"):
        assert part in errs


def test_a_batch_counts_up_and_every_mistake_is_caught():
    ok = {"blocks": [{"first_imsi": "001010000000001", "count": 5000, "key": KEY, "opc": OPC}]}
    assert subscribers.problems(ok, "00101") == []
    assert len(subscribers.expand(ok)) == 5000 and subscribers.expand(ok)[-1]["imsi"] == "001010000005000"
    over = {"blocks": [{"first_imsi": "001019999999990", "count": 20, "key": KEY, "opc": OPC}]}
    assert "run past the end" in " ".join(subscribers.problems(over, "00101"))
    too_many = {"blocks": [{"first_imsi": "001010000000001", "count": 5001, "key": KEY, "opc": OPC}]}
    assert "between 1 and 5000" in " ".join(subscribers.problems(too_many, "00101"))
    overlap = {"blocks": [{"first_imsi": "001010000000001", "count": 10, "key": KEY, "opc": OPC}],
               "custom": [{"imsi": "001010000000005", "key": KEY, "opc": OPC}]}
    assert "overlap" in " ".join(subscribers.problems(overlap, "00101"))
    other_plmn = {"blocks": [{"first_imsi": "404900000000001", "count": 1, "key": KEY, "opc": OPC}]}
    assert "not in this core's PLMN" in " ".join(subscribers.problems(other_plmn, "00101"))
    six = {"custom": [{"imsi": f"00101000000010{i}", "key": KEY, "opc": OPC} for i in range(6)]}
    assert "at most 5" in " ".join(subscribers.problems(six, "00101"))
    total = {"blocks": [{"first_imsi": "001010000000001", "count": 5000, "key": KEY, "opc": OPC}],
             "custom": [{"imsi": "001010000009999", "key": KEY, "opc": OPC}]}
    assert "5001 SIMs in all" in " ".join(subscribers.problems(total, "00101"))


def test_a_preset_for_another_plmn_is_refused_with_what_to_choose():
    errs = subscribers.problems({"preset": "tossicore"}, "40490")
    assert errs and "choose PLMN 00101" in errs[0]


# --- the network plan: every scenario --------------------------------------------------------------------------- #
from deploy_agent import netplan  # noqa: E402


def plan(mode, answers=None, nicsel="auto", **kw):
    v = um.probe(Server(host=host_probe(**kw)))
    bp = blueprint.load()
    bp["upf"]["nic"] = nicsel
    return netplan.plan(mode, v, bp, answers)


def test_af_packet_plan_macvlans_gateways_route_nat_forwarding():
    p = plan("af_packet", nics=[NET])
    assert p["ok"] and p["kind"] == "macvlan" and p["ports"] == ["eno1:access", "eno1:core"]
    assert p["host"]["core"] == {"dev": "core", "on": "eno1", "ip": "192.168.250.1/24"}
    assert p["routes"] == [{"dst": "172.250.0.0/16", "via": "192.168.250.3", "dev": "core"}]
    assert p["nat"] == [{"src": "172.250.0.0/16", "out": "eno1"}] and p["sysctls"]["net.ipv4.ip_forward"] == 1


def test_dpdk_prefers_vfs_on_a_spare_sriov_nic_with_link_then_the_network_nic():
    p = plan("dpdk", nics=[nic("eno1", state="up", ip=1, total=8, car="1"), nic("p1", state="up", total=8, car="1")])
    assert p["kind"] == "vf" and p["parent"] == "p1" and not p["warn"]
    p = plan("dpdk", nics=[nic("eno1", state="up", ip=1, total=8, car="1")])
    assert p["kind"] == "vf" and p["parent"] == "eno1" and "keeps it" in p["warn"]        # VFs on the network NIC: ok
    assert p["host"]["core"] == {"dev": "eno1", "ip": "192.168.250.1/24"}                  # gateways on the PF
    assert {n["mac"] for n in p["neighbours"]} == {netplan.vf_mac("eno1", 0), netplan.vf_mac("eno1", 1)}


def test_a_nic_that_already_hosts_vfs_is_never_re_carved():
    p = plan("dpdk", nics=[NET, nic("p1", state="up", total=8, num=2, car="1"), nic("p2"), nic("p3")])
    assert p["kind"] == "pf" and set(p["ports"]) == {"p2", "p3"}                  # whole spare PFs, not p1's VFs
    r = netplan.choose_ports("dpdk", um.probe(Server(host=host_probe(nics=[NET, nic("p1", total=8, num=2)]))), ["p1"])
    assert "destroy them" in r["why"]


def test_whole_pfs_need_the_router_on_the_core_link_asked_once():
    # ports with link that hear nothing of this server's network: the router on their link is asked
    p = plan("af_xdp", nics=[NET, nic("p1", state="up", car="1"), nic("p2", state="up", car="1")])
    assert not p["ok"] and p["needs"] == ["core_gateway"] and "router" in p["why"]
    # ports that are down hear nothing YET: brought up first, measured then — no question now
    p = plan("af_xdp", nics=[NET, nic("p1"), nic("p2")])
    assert p["ok"] and p["pending_l2"] and not p.get("needs")
    p = plan("af_xdp", {"core_gateway": "10.0.50.1"}, nics=[NET, nic("p1"), nic("p2")])
    assert p["ok"] and p["upf_core_gateway"] == "10.0.50.1" and not p.get("nat") and p["routes"] == []


def test_a_down_nic_is_brought_up_its_link_checked_and_put_back_if_none():
    p = plan("af_xdp", {"core_gateway": "10.0.50.1"}, nics=[NET, nic("p1"), nic("p2")])
    cmds = " ".join(c for pr in p["prepare"] for c in pr["cmds"])
    assert "ip link set p1 up" in cmds and "carrier" in cmds and "ip link set p1 down" in cmds and "no link on p1" in cmds


def test_no_carrier_nics_are_left_out_with_the_reason():
    p = plan("af_xdp", nics=[NET, nic("p1", state="up", car="0"), nic("p2"), nic("p3")], answers=None)
    assert p["ports"] == ["p2", "p3"] or p.get("needs") == ["core_gateway"]
    r = netplan.choose_ports("af_xdp", um.probe(Server(host=host_probe(nics=[NET, nic("p1", state="up", car="0"),
                                                                             nic("p2")]))))
    assert "p1: no link" in r["why"]


def test_the_boot_script_is_idempotent_and_recreates_the_vfs():
    p = plan("dpdk", nics=[NET, nic("p1", state="up", total=8, car="1")])
    sh = netplan.script(p)
    # the VF count from the virtfn links, never the sriov_numvfs file (it locks while a VF change waits)
    assert "virtfn* 2>/dev/null | wc -l)\" -ge 2 ] ||" in sh and "driver_override" in sh and "= vfio-pci ] ||" in sh
    # a VF made at boot by something else first: the count goes to 0 before the 2 (the kernel changes it only from 0)
    assert "echo 0 > /sys/class/net/p1/device/sriov_numvfs; echo 2 > /sys/class/net/p1/device/sriov_numvfs" in sh
    assert "cat /sys/class/net" not in sh or "sriov_numvfs)" not in sh
    assert "ip addr replace 192.168.250.1/24 dev p1" in sh and "ip route replace 172.250.0.0/16 via 192.168.250.3" in sh
    assert "nud permanent" in sh and "iptables -t nat -C" in sh and "|| iptables -t nat -A" in sh


def test_vf_macs_are_fixed_non_zero_and_locally_administered():
    a, b = netplan.vf_mac("eno1", 0), netplan.vf_mac("eno1", 1)
    assert a == netplan.vf_mac("eno1", 0) and a != b and a.startswith("02:") and a != "00:00:00:00:00:00"


def test_the_network_step_is_skipped_when_unchanged_and_undone_on_destroy():
    srv = Server()
    d = _dep(srv, lambda s: True)
    assert d.apply([])["ok"]
    wrote = [c for c in srv.cmds if "base64 -d > /var/lib/tossi/deploy/upf-net.sh" in c]
    assert len(wrote) == 1 and d.state()["netplan"]["kind"] == "macvlan"
    srv.cmds.clear()
    assert d.apply([])["ok"]
    assert not [c for c in srv.cmds if "upf-net.sh" in c and "base64 -d >" in c]          # same plan, in place: kept
    d.destroy(dry=False)
    assert any("base64 -d | sh" in c for c in srv.cmds) and "netplan" not in d.state()


def test_a_plan_that_does_not_take_hold_stops_the_deploy_with_what_is_missing():
    srv = Server()
    orig = srv.__call__

    def run(cmd, timeout=600):
        if cmd.startswith("ip route show 172.250.0.0/16"):
            return 1, ""                                           # the route never appears
        return orig(cmd, timeout)
    d = engine.Deployer(bp_with(), run, tempfile.mkdtemp(), nms_factory=lambda b: FakeNms(), say=lambda *_: None,
                        sleep=lambda s: None, report=lambda *a: None, confirm=lambda s: True)
    r = d.apply([])
    assert not r["ok"] and r["stopped_at"] == "upf-network" and "ip route show 172.250.0.0/16" in r["why"]


class Stateful(Server):
    """A host whose NICs change as the deploy acts on them: links come up (or have no cable), VFs get made and named."""

    def __init__(self, nics, dead=(), **kw):
        super().__init__()
        # used: how many of its VFs are in use, as the probe reads it (None: not read — all count as used)
        self.nics = {n[0]: {"driver": n[1], "state": n[2], "ip": n[3], "total": n[4], "num": n[5], "vf": n[6],
                            "up": n[7], "ptp": n[8], "car": n[9], "macs": {}, "used": None} for n in nics}
        self.dead, self.kw = set(dead), {"vfio": "available loaded", "hp": "@@HP 1048576kB 4 4", **kw}

    def __call__(self, cmd, timeout=600):
        import re as _re
        if "@@ARCH" in cmd:
            rows = [(k, n["driver"], n["state"], n["ip"], n["total"], n["num"], n["vf"], n["up"], n["ptp"], n["car"])
                    for k, n in self.nics.items()]
            text = host_probe(nics=rows, **self.kw)
            return 0, "\n".join(ln + (self._vf_columns(ln.split()[1]) if ln.startswith("@@NIC") else "")
                                 for ln in text.splitlines()) + "\n"
        self.cmds.append(cmd)
        m = _re.match(r"ip link set (\S+) up$", cmd)
        if m and m.group(1) in self.nics:
            self.nics[m.group(1)].update(state="up", car="0" if m.group(1) in self.dead else "1")
            return 0, ""
        m = _re.search(r"/sys/class/net/(\S+)/carrier", cmd)
        if m and "seq 1 " in cmd:
            x = m.group(1)
            if x in self.dead:
                self.nics[x].update(state="down")
                return 1, f"no link on {x} (no cable, or the other end is down)\n"
            return 0, ""
        m = _re.search(r"echo 0 > /sys/class/net/(\S+)/device/sriov_numvfs", cmd)
        if m:
            self.nics[m.group(1)].update(num=0, macs={}, used=None)
            return 0, ""
        m = _re.search(r"echo 2 > /sys/class/net/(\S+)/device/sriov_numvfs", cmd)
        if m:
            x = self.nics[m.group(1)]
            if x["num"] not in (0, 2):
                # the kernel changes a VF count only from 0 ("1 VFs already enabled. Disable before enabling 2 VFs")
                return 1, "bash: line 1: echo: write error: Device or resource busy\n"
            x["num"] = 2
            return 0, ""
        m = _re.match(r"ip link set (\S+) vf (\d) mac (\S+)", cmd)
        if m:
            self.nics[m.group(1)]["macs"][int(m.group(2))] = m.group(3)
            return 0, ""
        self.cmds.pop()
        return super().__call__(cmd, timeout)

    def _vf_columns(self, name):
        """The probe's VF MACs and VFs-in-use columns of a NIC ('' when neither is known, as an older probe)."""
        x = self.nics[name]
        if not x["macs"] and x["used"] is None:
            return ""
        macs = ",".join(x["macs"][i] for i in sorted(x["macs"])) or "-"
        return f" {macs}" + ("" if x["used"] is None else f" {x['used']}")


def _dpdk_deployer(host):
    import copy
    bp = bp_with()
    bp["upf"]["mode"] = "dpdk"
    return engine.Deployer(copy.deepcopy(bp), host, tempfile.mkdtemp(), nms_factory=lambda b: FakeNms(),
                           say=lambda *_: None, sleep=lambda s: None, report=lambda *a: None, confirm=lambda s: True)


def test_a_nic_without_a_cable_is_put_back_and_the_next_one_planned():
    """p1 is down; brought up it has no carrier -> put back down, the next SR-IOV NIC is planned, the deploy goes on."""
    h = Stateful([NET, nic("p1", total=8), nic("p2", total=8)], dead={"p1"})
    d = _dpdk_deployer(h)
    r = d.apply([])
    assert r["ok"], r.get("why")
    assert d.bp["upf"]["no_link"] == ["p1"] and d.state()["netplan"]["parent"] == "p2"
    assert h.nics["p1"]["state"] == "down" and h.nics["p2"]["num"] == 2


def test_the_agent_s_own_vfs_are_reused_on_the_next_deploy_and_never_re_made():
    h = Stateful([NET, nic("p2", total=8)])
    d = _dpdk_deployer(h)
    assert d.apply([])["ok"]
    h.cmds.clear()
    assert d.apply([])["ok"]
    assert not any("sriov_numvfs" in c and "echo 2 >" in c for c in h.cmds if "upf-net.sh" not in c)
    assert d.state()["netplan"]["parent"] == "p2"


def test_someone_else_s_vfs_are_never_touched_even_on_an_otherwise_perfect_nic():
    h = Stateful([NET, nic("p1", state="up", total=8, num=2, car="1"), nic("p2", total=8)])
    h.nics["p1"]["macs"] = {0: "aa:bb:cc:dd:ee:01", 1: "aa:bb:cc:dd:ee:02"}       # the DU's
    d = _dpdk_deployer(h)
    assert d.apply([])["ok"] and d.state()["netplan"]["parent"] == "p2"
    assert not any("/sys/class/net/p1/device/sriov_numvfs" in c for c in h.cmds)


def test_an_unused_leftover_vf_is_removed_first_and_the_upf_runs_dpdk():
    """A port on this host with 1 VF an earlier setup made (down, no address, nothing uses it): the leftover goes first
    (0, then 2 — the kernel changes a VF count only from 0, as the fake host does), and the UPF runs DPDK."""
    h = Stateful([NET, nic("p1", "ice", state="up", total=64, num=1, car="1")])
    h.nics["p1"].update(macs={0: "02:00:00:00:50:01"}, used=0)
    d = _dpdk_deployer(h)
    r = d.apply([])
    assert r["ok"], r.get("why")
    assert d.bp["upf"]["mode"] == "dpdk" and not d.bp["upf"].get("fallback")
    assert d.state()["netplan"]["parent"] == "p1" and h.nics["p1"]["num"] == 2
    vfs = [c for c in h.cmds if "/sys/class/net/p1/device/sriov_numvfs" in c and "upf-net.sh" not in c]
    assert "echo 0 >" in vfs[0] and "echo 2 >" in vfs[-1]


def test_a_leftover_vf_that_something_uses_is_never_removed():
    h = Stateful([NET, nic("p1", "ice", state="up", total=64, num=1, car="1"), nic("p2", total=8)])
    h.nics["p1"].update(macs={0: "02:00:00:00:50:01"}, used=1)
    d = _dpdk_deployer(h)
    assert d.apply([])["ok"] and d.state()["netplan"]["parent"] == "p2"
    assert not any("/sys/class/net/p1/device/sriov_numvfs" in c for c in h.cmds)


def _held_by_eupf(vfs, used):
    """server one 2026-11-04 as data: the eUPF (native XDP) holds enp101s0f0 and enp101s0f3 in its pod, so this host's
    probe does not list them; enp101s0f0's PCI device has `vfs` VFs an earlier setup made, `used` of them in use."""
    srv = Server(host=host_probe(nics=[NET]))

    def run(cmd, timeout=600):
        if "sriov_totalvfs" in cmd and "/pci/devices/" in cmd:
            return 0, "64"
        if "vf_use /sys/bus/pci/devices/0000:65:00.0)" in cmd:
            return 0, f"@@VFS {vfs} {used}\n"
        if "vf_use /sys/bus/pci/devices/" in cmd:
            return 0, "@@VFS 0 0\n"
        return srv(cmd, timeout)
    bp = blueprint.load()
    bp["upf"].update(type="bess", mode="dpdk", nic="auto")
    bp["upf"].update(um.own_from_record({"kind": "pf", "ports": ["enp101s0f0", "enp101s0f3"],
                                         "host": {"access": {"dev": "eno1"}, "core": {"dev": "eno1"}},
                                         "drivers": {"enp101s0f0": "ice", "enp101s0f3": "ice"}},
                                        {"upf_type": "eupf", "upf_mode": "native"}))
    return bp, run


def test_vfs_on_a_port_the_upf_holds_are_read_from_its_pci_device_and_removed_after_a_yes():
    """live 2026-11-04 on one, eUPF native -> BESS DPDK: enp101s0f0 was in the eUPF's pod with 1 VF an earlier setup
    left. The probe read it as none, so the plan went straight to "make 2 VFs"; the port came back with its 1, the
    kernel answered busy and the deploy fell back to AF_PACKET. Its VFs are read from its PCI device: the check shows
    their removal (asked: not this deploy's own) after the port is back and before the 2 VFs are made."""
    bp, run = _held_by_eupf(1, 0)
    v = um.probe_for(bp, run)
    held = {n["name"]: n for n in v["nics"] if n.get("in_upf")}
    assert held["enp101s0f0"]["numvfs"] == 1 and held["enp101s0f0"]["vf_used"] == 0
    p = netplan.plan("dpdk", v, bp, {})
    assert p["ok"], p.get("why")
    assert p.get("parent") == "enp101s0f0"
    does = [st["does"] for st in p["prepare"]]
    back = next(i for i, d in enumerate(does) if "come back to this server" in d)
    rm = next(i for i, d in enumerate(does) if d.startswith("remove 1 unused VF") and d.find("enp101s0f0") > 0)
    make = next(i for i, d in enumerate(does) if d.startswith("create 2 VFs on enp101s0f0"))
    assert back < rm < make and p["prepare"][rm].get("auto")      # proven unused: removed without a question (11-28)


def test_a_vf_in_use_on_a_port_the_upf_holds_is_never_removed():
    bp, run = _held_by_eupf(1, 1)
    p = netplan.plan("dpdk", um.probe_for(bp, run), bp, {})
    assert p.get("parent") != "enp101s0f0"
    assert not any("/sys/class/net/enp101s0f0/device/sriov_numvfs" in c for st in p.get("prepare") or []
                   for c in st["cmds"])


def test_when_no_candidate_has_link_it_says_why_and_deploys_af_packet():
    """Neither SR-IOV NIC has a cable: instead of stopping, the deploy says why and runs AF_PACKET on the server's own
    NIC (operator 2026-10-29); the record keeps what was wanted and why, the type stays BESS."""
    h = Stateful([NET, nic("p1", total=8), nic("p2", total=8)], dead={"p1", "p2"})
    d, said = _dpdk_deployer(h), []
    d.say = said.append
    r = d.apply([])
    assert r["ok"], r.get("why")
    fb = d.bp["upf"]["fallback"]
    assert d.bp["upf"]["mode"] == "af_packet" and d.bp["upf"]["type"] == "bess" and fb["wanted"] == "dpdk"
    assert "p1" in fb["why"] and "p2" in fb["why"] and "no link" in fb["why"]
    assert any("dpdk cannot run" in x and "deploying af_packet instead" in x for x in said)
    assert d.state()["record"]["upf_fallback"]["wanted"] == "dpdk" and d.state()["last"]["upf_fallback"] == fb
    # ... and said again where the run ends, not only where it happened (live 2026-11-04: a bare "done")
    end = d.fallback_said()
    assert end.startswith("the user plane runs BESS af_packet, not the dpdk chosen: ") and "no link" in end


def test_a_deploy_that_runs_the_chosen_mode_ends_with_nothing_about_a_fallback():
    h = Stateful([NET, nic("p2", total=8)])
    d = _dpdk_deployer(h)
    assert d.apply([])["ok"] and d.fallback_said() == ""


def test_a_server_that_cannot_run_the_mode_at_all_falls_back_with_the_reason():
    """A laptop-like host: no vfio-pci module, nothing the deploy agent can install — AF_PACKET, said why."""
    h = Stateful([NET, nic("p1", total=8)], vfio="missing unloaded")
    d = _dpdk_deployer(h)
    r = d.apply([])
    assert r["ok"], r.get("why")
    assert d.bp["upf"]["mode"] == "af_packet" and "vfio-pci" in d.bp["upf"]["fallback"]["why"]


def test_an_earlier_cores_host_network_is_offered_for_removal_never_our_own():
    """A server set up by Aether OnRamp (or the release's old router role): its access/core interfaces have the UPF
    network's names. The deploy agent offers to take them away (after a yes), and never deletes interfaces it made."""
    from deploy_agent import preflight
    old = "/etc/systemd/system/aether-ue-nat.service\n/etc/systemd/network/20-aether-core.network\n"
    c = preflight.earlier_core_network(lambda cmd: (0, old))[0]
    assert not c["ok"] and c["fixable"] and "aether-ue-nat.service" in c["does"]
    assert any("tossi-upf-net.service" in x and "ip link del access" in x for x in c["cmds"])   # ours are kept
    assert preflight.earlier_core_network(lambda cmd: (0, ""))[0]["ok"]


def test_the_host_plan_clamps_tcp_mss_for_the_ue_pool_both_ways():
    """Live 2026-10-29 on BESS: UE MTU 1460 + 44 B GTP-U = 1504 > N3 1500 and no clamp — pages slow, speed tests stall.
    The eUPF path clamped; the BESS host plan did not."""
    from deploy_agent import netplan
    p = {"nat": [{"src": "172.250.0.0/16", "out": "eno1"}], "mss": [{"pool": "172.250.0.0/16", "mss": 1360}]}
    sh = netplan.script(p)
    # live 2026-11-12: FORWARD missed every connection to this server itself (the NMS, MCX, a download from it), so
    # the clamp sits where every packet from (PREROUTING) and to (POSTROUTING) the UEs passes
    assert "iptables -t mangle -A PREROUTING -s 172.250.0.0/16" in sh
    assert "iptables -t mangle -A POSTROUTING -d 172.250.0.0/16" in sh
    assert "--set-mss 1360" in sh and "tossi-deploy-mss" in sh
    assert "iptables -t mangle -A FORWARD" not in sh
    # an earlier deploy's FORWARD rules go, after the new ones are in (no moment without a clamp)
    new = sh.index("iptables -t mangle -A POSTROUTING -d 172.250.0.0/16")
    old = sh.index("while iptables -t mangle -C FORWARD -s 172.250.0.0/16")
    assert new < old and "iptables -t mangle -D FORWARD -d 172.250.0.0/16" in sh
    v = netplan.verify(p)
    assert sum("-t mangle -C PREROUTING" in c or "-t mangle -C POSTROUTING" in c for c in v) == 2
    assert not any("FORWARD" in c and "mss" in c for c in v)
    undo = netplan.undo_script(p)
    assert "iptables -t mangle -D PREROUTING -s 172.250.0.0/16" in undo and "iptables -t mangle -D FORWARD -s 172.250.0.0/16" in undo


# --- VFs an earlier setup left behind ------------------------------------------------------------------------- #
def _vf_use(text: str, used: dict) -> str:
    """The probe text with each named NIC's count of VFs in use (the probe's last @@NIC field; its VF MACs are '-')."""
    return "".join(ln + (f" - {used[ln.split()[1]]}" if ln.startswith("@@NIC") and ln.split()[1] in used else "") + "\n"
                   for ln in text.splitlines())


# server one 2026-10-29, as data: the network NIC, an SR-IOV port with link carrying an old core's VF nothing uses,
# another with such a VF and no link, a spare port down
LEFT = [NET, nic("f3", "ice", state="up", total=64, num=1, car="1"), nic("f0", "ice", state="up", total=64, num=1, car="0"),
        nic("f1", "ice", total=64)]


def test_vfs_nothing_uses_are_removed_first_and_the_port_with_link_gets_the_upf():
    """No pod, no DPDK, no address, no socket on them: the deploy agent offers to remove them (a prepare step, after a
    yes) and puts the UPF's VFs on the one port with link — it refused that port before."""
    v = um.probe(Server(host=_vf_use(host_probe(nics=LEFT, hp="@@HP 1048576kB 40 40"), {"f3": 0, "f0": 0})))
    assert um.leftover_vfs(next(n for n in v["nics"] if n["name"] == "f3")) == 1
    r = um.check_mode("dpdk", v)
    assert r["verdict"] == "prepare" and r["ports"] == ["f3:vf0", "f3:vf1"], r["summary"]
    assert "remove 1 unused VF an earlier setup left on f3" in r["summary"]
    assert r["summary"].index("remove 1 unused") < r["summary"].index("create 2 VFs on f3")


def test_a_vf_something_uses_is_never_removed():
    v = um.probe(Server(host=_vf_use(host_probe(nics=LEFT, hp="@@HP 1048576kB 40 40"), {"f3": 1, "f0": 0})))
    r = um.check_mode("dpdk", v)
    assert "f3" not in " ".join(r["ports"]) and "left on f3" not in r["summary"]
    # an older probe that did not count them: every VF counts as used
    old = um.probe(Server(host=host_probe(nics=LEFT, hp="@@HP 1048576kB 40 40")))
    assert all(um.leftover_vfs(n) == 0 for n in old["nics"])


def test_a_vfio_driver_built_into_the_kernel_counts_as_loaded():
    """lsmod never lists a built-in driver: the probe asks the PCI bus (/sys/bus/pci/drivers/vfio-pci) instead."""
    assert "lsmod | grep -qw vfio_pci" not in um._PROBE and "/sys/bus/pci/drivers/vfio-pci" in um._PROBE
    r = verdict("dpdk", nics=[NET, nic("p1", state="up", total=8, car="1")], vfio="available loaded",
                hp="@@HP 1048576kB 40 40")
    assert r["verdict"] == "prepare" and "load vfio-pci" not in r["summary"]


# --- a UPF that does not start: the deploy agent makes it start, or runs AF_PACKET — one click, any server ---------- #
class CoreHost(Stateful):
    """A host whose core step fails `fails` times; the UPF pod tells why (OOM-killed, or another crash)."""

    def __init__(self, nics, fails=1, reason="OOMKilled", **kw):
        super().__init__(nics, **kw)
        self.fails, self.reason, self.cores = fails, reason, []
        self.revision, self.pod_revision = "upf-1", "upf-1"      # the StatefulSet's current spec / the pod's

    def __call__(self, cmd, timeout=600):
        import json as _json
        if cmd.startswith("apply core"):
            self.cores.append(cmd)
            if len(self.cores) <= self.fails:
                self.cmds.append(cmd)
                return 2, "make: *** [5gc-core-install] Error 2\n"
        if "get sts -l app=upf" in cmd:
            self.cmds.append(cmd)
            return 0, self.revision
        if "get pods -l app=upf" in cmd or "get pods -l app.kubernetes.io/name=eupf" in cmd:
            self.cmds.append(cmd)
            last = {"terminated": {"reason": self.reason, "exitCode": 137 if self.reason == "OOMKilled" else 1}}
            return 0, _json.dumps({"items": [{"metadata": {"labels": {"controller-revision-hash": self.pod_revision}},
                                              "status": {"phase": "Running", "containerStatuses": [
                {"name": "bessd", "ready": False, "lastState": last, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}}]})
        return super().__call__(cmd, timeout)


def _deployer(host, mode, state_dir=None, said=None):
    import copy
    bp = bp_with()
    bp["upf"]["mode"] = mode
    return engine.Deployer(copy.deepcopy(bp), host, state_dir or tempfile.mkdtemp(), nms_factory=lambda b: FakeNms(),
                           say=(said.append if said is not None else (lambda *_: None)), sleep=lambda s: None,
                           report=lambda *a: None, confirm=lambda s: True)


def _undone(host) -> str:
    import base64
    return "".join(base64.b64decode(c.split()[1]).decode() for c in host.cmds
                   if c.startswith("echo ") and c.endswith("| base64 -d | sh"))


def test_switching_mode_takes_the_previous_host_network_back_first():
    """AF_PACKET's macvlan shims hold the UPF's gateway addresses; DPDK puts them on the PF of its VFs: both at once give
    the addresses to two interfaces and the UE pool to the one with no UPF (live 2026-10-29)."""
    h, d = CoreHost([NET, nic("p2", total=8, state="up", car="1")], fails=0), None
    sd = tempfile.mkdtemp()
    assert _deployer(h, "af_packet", sd).apply([])["ok"]
    h.cmds.clear()
    d = _deployer(h, "dpdk", sd)
    assert d.apply([])["ok"]
    back = _undone(h)
    assert "ip link del" in back and "MASQUERADE" in back            # the AF_PACKET shims and NAT taken back
    assert d.state()["netplan"]["kind"] == "vf"


def test_an_oom_killed_upf_gets_twice_the_memory_and_the_core_step_runs_again():
    said = []
    h = CoreHost([NET, nic("p2", total=8, state="up", car="1")], fails=1, reason="OOMKilled")
    d = _deployer(h, "dpdk", said=said)
    r = d.apply([])
    assert r["ok"], r.get("why")
    assert len(h.cores) == 2 and blueprint.release_vars(d.bp)["core"]["upf"]["bess_memory"] == "8Gi"
    assert any("ran out of memory" in x and "8Gi" in x for x in said) and d.bp["upf"]["mode"] == "dpdk"


def test_a_upf_that_cannot_start_otherwise_runs_af_packet_with_the_reason():
    said = []
    h = CoreHost([NET, nic("p2", total=8, state="up", car="1")], fails=1, reason="Error")
    d = _deployer(h, "dpdk", said=said)
    r = d.apply([])
    assert r["ok"], r.get("why")
    fb = d.bp["upf"]["fallback"]
    assert d.bp["upf"]["mode"] == "af_packet" and fb["wanted"] == "dpdk" and "bessd Error" in fb["why"]
    assert d.state()["netplan"]["kind"] == "macvlan" and "ip link set p2 vf 0" not in _undone(h)   # VFs undone, not made
    assert len(h.cores) == 2 and any("deploying af_packet instead" in x for x in said)


def test_on_af_packet_itself_the_deploy_stops_with_the_reason_never_loops():
    h = CoreHost([NET], fails=5, reason="Error")
    r = _deployer(h, "af_packet").apply([])
    assert not r["ok"] and r["stopped_at"] == "core" and len(h.cores) == 1


def test_a_pod_still_on_its_previous_spec_is_replaced_not_given_more_memory():
    """A StatefulSet's rollout never replaces a pod that is not Ready: its OOM kills are the OLD limit's (live
    2026-10-29: 4Gi and 8Gi set, the pod still at 2Gi). The core step runs again (and replaces the pod); no doubling."""
    said = []
    h = CoreHost([NET, nic("p2", total=8, state="up", car="1")], fails=1, reason="OOMKilled")
    h.pod_revision = "upf-0"
    d = _deployer(h, "dpdk", said=said)
    assert d.apply([])["ok"]
    assert "bess_memory" not in d.bp["upf"] and any("still runs its previous spec" in x for x in said)


def test_the_upfs_addresses_are_taken_off_any_other_interface_and_the_check_sees_them():
    """A mode switched from (or an earlier run) can leave the UPF's gateway addresses on another interface — our
    AF_PACKET shims beside DPDK's PF (live 2026-10-29). The script takes them off (and drops an emptied shim of ours);
    the verify fails while any is left, so the next deploy repairs it even when the plan did not change."""
    from deploy_agent import netplan
    p = {"kind": "vf", "ports": ["p2:vf0", "p2:vf1"], "vfs_on": "p2",
         "host": {"access": {"dev": "p2", "ip": "10.9.1.1/24"}, "core": {"dev": "p2", "ip": "10.9.2.1/24"}}}
    sh = netplan.script(p)
    clean = [ln for ln in sh.splitlines() if ln.startswith("for d in $(ip -o -4 addr show")]
    assert len(clean) == 2 and '$4 == "10.9.1.1/24" && $2 != "p2"' in clean[0] and "ip addr del 10.9.1.1/24 dev $d" in clean[0]
    assert "case $d in access|core)" in clean[0] and "grep -q macvlan" in clean[0] and "ip link del $d" in clean[0]
    assert sh.index(clean[0]) < sh.index("ip addr replace 10.9.1.1/24 dev p2")       # off the others first
    checks = netplan.verify(p)
    assert any('$4 == "10.9.2.1/24" && $2 != "p2"' in c and c.startswith("[ -z") for c in checks)


# --- the deploy agent's own DPDK port, for another mode ------------------------------------------------------------ #
def _own_dpdk_host(macs=None, addrs="192.168.252.1/24,192.168.250.1/24"):
    """server one after a DPDK deploy, as data: the port with link hosts the deploy agent's 2 VFs (its fixed MACs,
    bound to vfio-pci = in use) and carries the UPF's two gateway addresses; another spare port is down."""
    from deploy_agent import netplan
    macs = macs or f"{netplan.vf_mac('f3', 0)},{netplan.vf_mac('f3', 1)}"
    text = host_probe(nics=[NET, nic("f3", "ice", state="up", ip=2, total=64, num=2, car="1"), nic("f2", "ice", total=64)],
                      hp="@@HP 1048576kB 40 40", vfio="available loaded")
    return "".join(ln + (f" {macs} 2 {addrs}" if ln.startswith("@@NIC f3 ") else "") + "\n" for ln in text.splitlines())


def test_its_own_dpdk_port_is_released_for_a_whole_port_mode_and_taken_back_first():
    v = um.probe_for(bp_with(), Server(host=_own_dpdk_host()))
    f3 = next(n for n in v["nics"] if n["name"] == "f3")
    assert f3["own_upf"] and f3["addrs"] == ["192.168.252.1/24", "192.168.250.1/24"] and not um.busy(f3, "eno1")
    r = um.check_mode("af_xdp", v)
    assert r["verdict"] == "prepare" and r["ports"][0] == "f3", r["summary"]
    assert "stop the DPDK UPF, then take back this deploy agent's own VFs and UPF gateways on f3" in r["summary"]
    from deploy_agent import netplan
    step = next(c for c in netplan.choose_ports("af_xdp", v)["prepare"] if "take back" in c["does"])
    # the UPF holding the VFs is stopped BEFORE they are removed: a VF held through vfio-pci blocks the write for ever
    assert step["cmds"][0] == netplan.STOP_UPF and step["cmds"][-1] == "echo 0 > /sys/class/net/f3/device/sriov_numvfs"
    assert um.check_mode("dpdk", v)["ports"] == ["f3:vf0", "f3:vf1"]          # DPDK keeps re-using them


def test_vfs_that_are_not_its_own_or_any_other_address_keep_the_port_busy():
    foreign = um.probe_for(bp_with(), Server(host=_own_dpdk_host(macs="aa:bb:cc:dd:ee:01,aa:bb:cc:dd:ee:02")))
    assert um.busy(next(n for n in foreign["nics"] if n["name"] == "f3"), "eno1")
    other = um.probe_for(bp_with(), Server(host=_own_dpdk_host(addrs="192.168.252.1/24,10.0.0.5/24")))
    assert um.busy(next(n for n in other["nics"] if n["name"] == "f3"), "eno1")


# --- whole ports on the same L2 network as one of this server's NICs: the server stays the UPF's gateway ----------- #
def _l2_host(shared=True):
    """server one 2026-10-29 as data: two cabled fibre ports, the network NIC on the same switch (they hear the same
    neighbours) — or, shared=False, on a separate network."""
    seen_lan = "62:bb:59:d9:0f:14,8e:17:a9:b2:46:a7"
    seen_fibre = seen_lan if shared else "aa:aa:aa:00:00:01"
    extra = {"eno1": f" - 0 10.0.0.5/24 3c:ec:ef:00:00:01 {seen_lan}",
             "p0": f" - 0 - b4:96:91:00:00:00 {seen_fibre}", "p3": f" - 0 - b4:96:91:00:00:03 {seen_fibre}"}
    text = host_probe(nics=[NET, nic("p0", "ice", state="up", total=64, car="1"), nic("p3", "ice", state="up", total=64,
                                                                                   car="1")], vfio="available loaded")
    return "".join(ln + (extra.get(ln.split()[1], "") if ln.startswith("@@NIC") else "") + "\n" for ln in text.splitlines())


def test_whole_ports_on_the_servers_own_l2_keep_the_server_as_the_upfs_gateway():
    from deploy_agent import netplan
    v = um.probe_for(bp_with(), Server(host=_l2_host()))
    assert netplan.shared_l2_host(v, ["p0", "p3"]) == "eno1"
    p = netplan.plan("af_xdp", v, bp_with())
    assert p["ok"] and not p.get("needs") and p["ports"] == ["p0", "p3"], p.get("why")
    assert {h["dev"] for h in p["host"].values()} == {"eno1"} and p["routes"][0]["dev"] == "eno1"
    assert {(nb["dev"], nb["mac"]) for nb in p["neighbours"]} == {("eno1", "b4:96:91:00:00:00"), ("eno1", "b4:96:91:00:00:03")}
    assert p["nat"] and p["mss"] and "this server stays the UPF's gateway" in p["warn"]
    # the UPF pod pins the gateway's MAC (BESS reads the ARP replies on whole ports): the gateway NIC's own
    assert p["upf_gateway_mac"] == "3c:ec:ef:00:00:01"


def test_whole_ports_on_another_network_still_ask_for_the_router():
    from deploy_agent import netplan
    v = um.probe_for(bp_with(), Server(host=_l2_host(shared=False)))
    p = netplan.plan("af_xdp", v, bp_with())
    assert not p["ok"] and p["needs"] == ["core_gateway"]


def _quiet_l2_host():
    """server one 2026-11-11 as data: the fibre ports and the network NIC on one switch, but a quiet one — in 3 s they
    heard no sender in common; the ports heard only the network NIC itself, answering their ARP probe for its address."""
    extra = {"eno1": " - 0 10.0.0.5/24 3c:ec:ef:00:00:01 62:bb:59:d9:0f:14",
             "p0": " - 0 - b4:96:91:00:00:00 3c:ec:ef:00:00:01", "p3": " - 0 - b4:96:91:00:00:03 3c:ec:ef:00:00:01"}
    text = host_probe(nics=[NET, nic("p0", "ice", state="up", total=64, car="1"), nic("p3", "ice", state="up", total=64,
                                                                                   car="1")], vfio="available loaded")
    return "".join(ln + (extra.get(ln.split()[1], "") if ln.startswith("@@NIC") else "") + "\n" for ln in text.splitlines())


def test_whole_ports_whose_probe_the_network_nic_answered_keep_the_server_as_gateway():
    """Live 2026-11-11: the AF_XDP deploy asked for a router and fell back to AF_PACKET, though the ports share the
    network NIC's switch — listening heard nothing in common. The network NIC answering the ports' ARP probe is proof."""
    from deploy_agent import netplan
    v = um.probe_for(bp_with(), Server(host=_quiet_l2_host()))
    assert netplan.shared_l2_host(v, ["p0", "p3"]) == "eno1"
    p = netplan.plan("af_xdp", v, bp_with())
    assert p["ok"] and not p.get("needs") and p["ports"] == ["p0", "p3"], p.get("why")
    assert p.get("gateway_on") == "eno1" and p["upf_gateway_mac"] == "3c:ec:ef:00:00:01"


def test_no_gateway_mac_where_the_server_is_not_the_gateway_or_the_ports_are_shared():
    """A router on the core link (asked), AF_PACKET's macvlans, DPDK's VFs: the UPF pod is given no pinned MAC."""
    from deploy_agent import netplan
    v = um.probe_for(bp_with(), Server(host=_l2_host(shared=False)))
    routed = netplan.plan("af_xdp", v, bp_with(), {"core_gateway": "10.9.9.1"})
    assert routed["ok"] and "upf_gateway_mac" not in routed
    v = um.probe_for(bp_with(), Server(host=_l2_host()))
    assert "upf_gateway_mac" not in netplan.plan("af_packet", v, bp_with())


def test_the_probe_asks_by_arp_and_its_listener_compiles():
    """The NIC probe's listener (Python inside the shell script) sends the ARP probes from 0.0.0.0, keeps the replies
    sent to its own MAC and leaves out its own outgoing frames — and is valid Python."""
    script = um._PROBE
    start = script.index("python3 -c '") + len("python3 -c '")
    code = script[start:script.index("' \"$b\" \"$ask\"", start)]
    compile(code, "probe-listener", "exec")
    assert "\\x08\\x06" in code and "\\x00\\x02" in code          # ARP, and its reply opcode
    assert "a[2] == 4" in code                                       # PACKET_OUTGOING skipped
    assert "+ me + b\"\\x00\" * 4" in code                           # sender address 0.0.0.0 (RFC 5227 probe)


def test_its_own_vf_port_left_half_changed_is_still_its_own_by_its_record():
    """Live 2026-10-29: a take-back stuck behind the running UPF removed 1 of the 2 VFs and the gateways; by its MACs
    alone the port was no longer the deploy agent's. Its record (vfs_on) still says so: the next deploy stops the UPF
    and finishes — AF_XDP takes the port whole, DPDK clears the half set and makes the VFs again."""
    from deploy_agent import netplan
    text = host_probe(nics=[NET, nic("f3", "ice", state="up", total=64, num=1, car="1"),
                            nic("f0", "ice", state="up", total=64, car="1")], hp="@@HP 1048576kB 40 40",
                      vfio="available loaded")
    text = "".join(ln + (f" {netplan.vf_mac('f3', 1)} 1 -" if ln.startswith("@@NIC f3 ") else "") + "\n"
                   for ln in text.splitlines())
    bp = bp_with()
    assert not um.probe_for(bp, Server(host=text))["nics"][1].get("own_upf")      # by the MACs alone: not its own
    bp["upf"]["own_vfs_on"] = "f3"
    v = um.probe_for(bp, Server(host=text))
    r = um.check_mode("af_xdp", v)
    assert "f3" in r["ports"] and "stop the DPDK UPF, then take back" in r["summary"], r["summary"]
    d = netplan.choose_ports("dpdk", v)
    assert d["ports"] == ["f3:vf0", "f3:vf1"]
    clear = next(c for c in d["prepare"] if "clear this deploy agent's own VFs" in c["does"])
    assert clear["cmds"][0] == netplan.STOP_UPF


def test_once_taken_back_its_own_port_is_simply_free_so_the_recheck_passes():
    """Live 2026-10-29: after the take-back the re-check planned the same take-back again (the record still names the
    port), so "still not ready after preparing" fell back to AF_PACKET. Nothing left on it = no step."""
    text = host_probe(nics=[NET, nic("f3", "ice", state="up", total=64, car="1"), nic("f0", "ice", state="up", total=64,
                                                                                   car="1")], vfio="available loaded")
    bp = bp_with()
    bp["upf"]["own_vfs_on"] = "f3"
    r = um.check_mode("af_xdp", um.probe_for(bp, Server(host=text)))
    assert "f3" in r["ports"] and "take back" not in r["summary"]


def test_a_mode_switch_inside_the_xdp_family_keeps_the_ports_the_running_upf_holds():
    """Live 2026-10-29: AF_XDP ran on two whole E810 ports (moved into its pod, so the host probe does not list them);
    the CNDP check offered two unused onboard ports and asked for a router. The record names the UPF's ports and their
    gateway NIC: the switch takes them back from the running UPF and asks nothing."""
    srv = Server(host=host_probe(nics=[NET, nic("eno7", "igb"), nic("eno8", "igb")]))
    bp = blueprint.load()
    bp["upf"].update(um.own_from_record({"kind": "pf", "ports": ["enp101s0f0", "enp101s0f3"],
                                         "host": {"access": {"dev": "eno1"}, "core": {"dev": "eno1"}},
                                         "drivers": {"enp101s0f0": "ice", "enp101s0f3": "ice"}}))
    v = um.probe_for(bp, srv)
    held = {n["name"]: n for n in v["nics"] if n.get("in_upf")}
    assert set(held) == {"enp101s0f0", "enp101s0f3"} and held["enp101s0f0"]["driver"] == "ice"
    p = netplan.plan("cndp", v, bp, {})
    assert p["ok"], p.get("why")
    assert p["ports"] == ["enp101s0f0", "enp101s0f3"] and p["host"]["access"]["dev"] == "eno1"
    assert any(netplan.STOP_UPF in c for st in p["prepare"] for c in st["cmds"])
    assert not p.get("upf_core_gateway")                                  # no router asked


def test_the_driver_of_a_held_port_comes_from_its_pci_address_when_the_record_has_none():
    assert um._pci_of("enp101s0f0") == "0000:65:00.0" and um._pci_of("enp179s0f1") == "0000:b3:00.1"
    assert um._pci_of("eno1") == ""


def test_once_the_upf_let_go_of_its_ports_they_keep_the_gateway_of_the_record():
    """Live 2026-10-29: the UPF was stopped, its ports came back up here with no neighbour heard yet — the deploy asked
    for a router and stopped with the UPF down."""
    srv = Server(host=host_probe(nics=[NET, nic("enp101s0f0", "ice", "up", car="1"),
                                      nic("enp101s0f3", "ice", "up", car="1")]))
    bp = blueprint.load()
    bp["upf"].update(um.own_from_record({"kind": "pf", "ports": ["enp101s0f0", "enp101s0f3"],
                                         "host": {"access": {"dev": "eno1"}, "core": {"dev": "eno1"}}}))
    p = netplan.plan("cndp", um.probe_for(bp, srv), bp, {})
    assert p["ok"], p.get("why")
    assert p["ports"] == ["enp101s0f0", "enp101s0f3"] and p["host"]["access"]["dev"] == "eno1"


def test_a_step_that_preparing_reveals_is_prepared_too_not_read_as_a_failure(monkeypatch):
    """Live 2026-10-30: stopping the AF_XDP UPF gave its ports back down; "bring them up" appeared only after that first
    step, one round of preparing read as "still not ready" and the deploy fell back to AF_PACKET for no reason."""
    calls = {"n": 0}
    real = preflight.run

    def staged(bp, run, k8s_present=None):
        out = [c for c in real(bp, run, k8s_present=k8s_present) if not c["name"].startswith("upf")]
        calls["n"] += 1
        stage = {1: [{"name": "upf-mode", "ok": False, "fixable": True, "does": "stop the running UPF",
                      "cmds": ["true # stop"], "found": "x", "need": "y"}],
                 2: [{"name": "upf-mode", "ok": False, "fixable": True, "does": "bring p1 up and check it has link",
                      "cmds": ["true # up"], "found": "x", "need": "y"}]}.get(calls["n"])
        return out + (stage or [{"name": "upf-mode", "ok": True, "found": "ready", "need": "ready",
                                 "summary": "ready", "ports": []}])
    monkeypatch.setattr(preflight, "run", staged)
    srv = Server()
    d = _dep(srv, lambda steps: True)
    d.bp["upf"]["mode"] = "cndp"
    pre, why = d._preflight("t")
    assert why == "" and d.bp["upf"]["mode"] == "cndp" and calls["n"] == 3
    assert "true # stop" in srv.cmds and "true # up" in srv.cmds


def test_a_user_plane_network_that_cannot_be_made_falls_back_never_stops_with_the_upf_down(monkeypatch):
    """Live 2026-10-29: the network step stopped on a router question after the UPF was stopped — 0 replicas."""
    srv = Server()
    d = _dep(srv, lambda steps: True)
    d.bp["upf"]["mode"] = "af_xdp"
    tries = []

    def netplan_step(st, run, tag):
        tries.append(d.bp["upf"]["mode"])
        return "the UPF takes p1, p2 whole — which address is that router?" if d.bp["upf"]["mode"] == "af_xdp" else ""
    monkeypatch.setattr(d, "_netplan", netplan_step)
    monkeypatch.setattr(d, "_preflight", lambda tag: ([], ""))
    r = d.apply([])
    assert tries[:2] == ["af_xdp", "af_packet"] and d.bp["upf"]["fallback"]["wanted"] == "af_xdp"
    assert "router" in d.bp["upf"]["fallback"]["why"]


def test_a_redeploy_in_the_mode_the_upf_runs_never_stops_it():
    """Same mode -> same mode: nothing changes unless a setting did (live 2026-10-30: a redeploy for a new SMF image
    would have stopped the running CNDP UPF to take back ports it already holds)."""
    srv = Server(host=host_probe(nics=[NET]))
    bp = blueprint.load()
    rec = {"kind": "pf", "ports": ["enp101s0f0", "enp101s0f3"],
           "host": {"access": {"dev": "eno1"}, "core": {"dev": "eno1"}}, "drivers": {"enp101s0f0": "ice",
                                                                                   "enp101s0f3": "ice"}}
    bp["upf"].update(um.own_from_record(rec, {"upf_mode": "cndp"}))
    p = netplan.plan("cndp", um.probe_for(bp, srv), bp, {})
    assert p["ok"] and p["ports"] == ["enp101s0f0", "enp101s0f3"]
    assert not any(netplan.STOP_UPF in c for st in p["prepare"] for c in st["cmds"])
    p = netplan.plan("af_xdp", um.probe_for(bp, srv), bp, {})            # another mode: taken back first
    assert any(netplan.STOP_UPF in c for st in p["prepare"] for c in st["cmds"])


def test_a_switch_to_dpdk_uses_the_sriov_nic_the_upf_holds_not_another_one():
    """Live 2026-10-30 (dry run): from CNDP, DPDK planned VFs on an onboard NIC without link — the held E810's VF count
    reads 0 through a net device that is in the pod; it is read from its PCI device instead."""
    srv = Server(host=host_probe(nics=[NET]))
    bp = blueprint.load()
    bp["upf"].update(um.own_from_record({"kind": "pf", "ports": ["enp101s0f0", "enp101s0f3"],
                                         "host": {"access": {"dev": "eno1"}, "core": {"dev": "eno1"}},
                                         "drivers": {"enp101s0f0": "ice", "enp101s0f3": "ice"}}, {"upf_mode": "cndp"}))
    real = srv.__call__
    srv_call = lambda cmd, timeout=600: (0, "64") if "sriov_totalvfs" in cmd and "0000:65:00" in cmd else real(cmd, timeout)
    v = um.probe_for(bp, srv_call)
    held = {n["name"]: n for n in v["nics"] if n.get("in_upf")}
    assert held["enp101s0f0"]["vfs"] == 64


def test_the_host_script_never_sets_a_vf_again_that_is_already_set():
    """A redeploy runs the host script on a live UPF: a VF whose MAC, spoof check and trust are already right is not set
    again (a driver may reset the VF, and the running UPF's port with it). Live 2026-11-12: MTU fix on a DPDK UPF."""
    import subprocess
    from deploy_agent import netplan
    sh = netplan.script({"vfs_on": "enp101s0f0"})
    vf = [ln for ln in sh.splitlines() if "spoofchk off trust on" in ln]
    assert len(vf) == 2 and all(ln.startswith("ip link show ") and " || ip link set " in ln for ln in vf)
    live = ("    vf 0     link/ether 02:21:77:3a:03:00 brd ff:ff:ff:ff:ff:ff, spoof checking off, link-state auto, trust on\n"
            "    vf 1     link/ether 02:f1:89:52:56:01 brd ff:ff:ff:ff:ff:ff, spoof checking on, link-state auto, trust on\n")
    for i, ln in enumerate(vf):
        guard = ln.split(" || ")[0].replace("ip link show enp101s0f0 | ", "")
        mac = "02:21:77:3a:03:00" if i == 0 else "02:f1:89:52:56:01"
        test = guard.replace(netplan.vf_mac("enp101s0f0", i), mac)
        rc = subprocess.run(["sh", "-c", test], input=live, text=True).returncode
        assert rc == (0 if i == 0 else 1), (i, test)   # vf 0 already right: skipped; vf 1 spoof check on: set


# --- Kubernetes only: a server TOSSI RAN cannot use yet (operator 2026-11-17: "like our core agent") -------------- #
def _k8s_only(srv, confirm=lambda steps: True):
    bp = bp_with()
    bp["steps"] = [s for s in bp["steps"] if s["name"] in engine.KUBERNETES_STEPS]
    return engine.Deployer(bp, srv, tempfile.mkdtemp(), nms_factory=lambda b: FakeNms(), say=lambda *_: None,
                           sleep=lambda s: None, report=lambda *a: None, confirm=confirm)


def test_an_installed_rke2_or_k3s_that_is_down_is_repaired_never_a_second_kubernetes_beside_it():
    # live 2026-11-17: three's RKE2 stopped after a reboot (clock in 1970); kubeadm beside it would fight it
    srv = Server()
    srv.k8s["other"] = "/etc/rancher/rke2/rke2.yaml\n/usr/local/bin/rke2\nrke2-server.service\n"
    c = {x["name"]: x for x in preflight.kubeadm(srv)}["kubeadm: other Kubernetes"]
    assert not c["ok"] and not c.get("fixable") and c["found"] == "RKE2" and "never installs a second" in c["why"]
    assert {x["name"]: x for x in preflight.kubeadm(Server())}["kubeadm: other Kubernetes"]["ok"]
    r = _k8s_only(srv).kubernetes()
    assert not r["ok"] and r["stopped_at"] == "preflight" and "RKE2" in r["why"] and "kubernetes" not in srv.installed


def test_kubernetes_only_installs_the_cluster_and_nothing_of_the_core():
    srv = Server()
    d = _k8s_only(srv)
    r = d.kubernetes()
    assert r["ok"] and srv.installed == {"kubernetes"}                     # no images, no core, no NMS
    assert [x["step"] for x in r["steps"]] == ["target", "kubernetes"]
    assert d.state().get("fingerprint") is None and d.state()["last"]["action"] == "kubernetes"   # no core recorded
    assert {x["step"]: x["result"] for x in d.kubernetes()["steps"]}["kubernetes"] == "already done"   # again: nothing


def test_kubernetes_only_changes_the_host_only_after_the_yes():
    srv = Server()
    srv.k8s.update(sysctl="0")
    r = _k8s_only(srv, confirm=lambda steps: False).kubernetes()
    assert not r["ok"] and "not confirmed" in r["why"] and not any(c.startswith("sysctl -w") for c in srv.cmds)
    assert "kubernetes" not in srv.installed


def test_a_server_without_a_default_route_uses_its_main_nic():
    from deploy_agent import upf_modes
    nic = lambda name, **kw: {"name": name, "pci": "0000:01:00.0", "is_vf": False, "ipv4": 0, "carrier": True, **kw}  # noqa: E731
    nics = [nic("eno1", ipv4=1), nic("enp1s0f0", ipv4=0), nic("eno1v0", is_vf=True, ipv4=1), nic("cni0", pci="-", ipv4=1)]
    assert upf_modes.main_nic(nics) == "eno1"                     # physical, an address, link: the only one
    assert upf_modes.main_nic([nic("a", ipv4=1, carrier=None), nic("b", ipv4=1)]) == "b"     # link seen wins
    assert upf_modes.main_nic([nic("a", ipv4=1, carrier=False)]) == ""                       # lost link: none
    assert upf_modes.main_nic([nic("x", pci="-", ipv4=2)]) == ""                             # virtual only: none


def test_a_server_that_does_not_answer_is_said_so_not_read_as_one_without_a_route():
    from deploy_agent import upf_modes
    v = upf_modes.probe(lambda cmd: (255, "four@192.0.2.14: Permission denied (publickey,password).\n"))
    assert v["unreadable"].endswith("Permission denied (publickey,password).")
    r = upf_modes.check_mode("af_packet", v)
    assert r["verdict"] == "incompatible" and "could not be read" in r["summary"] and "default route" not in r["summary"]



# --- AF_PACKET on every kind of server: each described as what the probe reads, none of ours (operator 2026-11-26) ----- #
def _af(nics, default, extra=""):
    v = um.probe(Server(host=host_probe(nics=nics, default=default, extra=extra)))
    r = um.check_mode("af_packet", v)
    from deploy_agent import netplan
    return r["verdict"], (netplan.choose_ports("af_packet", v, []) or {}).get("parent")


def test_af_packet_runs_on_every_kind_of_server():
    port = lambda n, **kw: nic(n, **{"state": "up", "car": "1", **kw})  # noqa: E731
    cases = {
        # a plain server or a KVM/cloud VM (virtio, ENA, gVNIC...): the default route's NIC
        "plain server / VM": ([port("ens3", driver="virtio_net", ip=1)], "ens3", "", "ens3"),
        # a VM host: the address and the default route on a bridge over the port (Proxmox vmbr0, libvirt br0)
        "bridge (VM host)": ([port("eno1", driver="igb", up=1)], "vmbr0", "@@IF vmbr0 bridge up 1 1 192.0.2.5/24,", "vmbr0"),
        # a bonded server
        "bond": ([port("eno1", up=1), port("eno2", up=1)], "bond0", "@@IF bond0 bond up 1 1 192.0.2.6/24,", "bond0"),
        # the server's network on a VLAN
        "VLAN": ([port("eno1")], "eno1.100", "@@IF eno1.100 vlan up 1 1 192.0.2.7/24,", "eno1.100"),
        # IPv6 only: no IPv4 default route
        "IPv6 only": ([port("eno1")], "", "@@DEFAULT6 eno1", "eno1"),
        # no default route at all (an isolated lab): the port with an address
        "no default route": ([port("eno1", ip=1), nic("eno2")], "", "", "eno1"),
        # no default route and no address anywhere: a port with link is enough for macvlan
        "no route, no address": ([port("eno1")], "", "", "eno1"),
        # no default route, the address on a bridge only
        "no route, bridge": ([port("eno1", up=1)], "", "@@IF br0 bridge up 1 1 192.0.2.8/24,", "br0"),
    }
    for name, (nics, default, extra, want) in cases.items():
        verdict_, parent = _af(nics, default, extra)
        assert verdict_ in ("ready", "prepare") and parent == want, (name, verdict_, parent)


def test_af_packet_says_why_only_when_nothing_can_carry_it():
    verdict_, _ = _af([nic("eno1", state="up", car="0")], "", "")          # the only port has no link
    assert verdict_ == "incompatible"


def test_a_server_not_migrated_yet_keeps_its_old_state_folder_and_settings(monkeypatch, tmp_path):
    from TossiANAF_core import names
    old, new = tmp_path / "tossi-an", tmp_path / "tossi-anaf"
    old.mkdir()
    assert names.state_dir(str(new), str(old)) == str(old)                # only the old one: it
    new.mkdir()
    assert names.state_dir(str(new), str(old)) == str(new)                # migrated: the new one
    import importlib
    monkeypatch.setenv("TOSSIAN_KB_MODE", "local")
    monkeypatch.delenv("TOSSIANAF_KB_MODE", raising=False)
    importlib.reload(names)
    import os
    assert os.environ["TOSSIANAF_KB_MODE"] == "local"                     # an old setting read under the new name


def test_tossis_own_rke2_that_is_down_is_not_another_kubernetes():
    # deps/k8s/roles/rke2 marks it (/etc/tossi/k8s.json, mode own): its Kubernetes step starts it again
    class Own(Server):
        def __call__(self, cmd, timeout=600):
            if cmd.startswith("cat /etc/tossi/k8s.json"):
                return 0, json.dumps({"kind": "rke2", "mode": "own"})
            return super().__call__(cmd, timeout)
    srv = Own()
    srv.k8s["other"] = "/etc/rancher/rke2/rke2.yaml\n/usr/local/bin/rke2\nrke2-server.service\n"
    assert {x["name"]: x for x in preflight.kubeadm(srv)}["kubeadm: other Kubernetes"]["ok"]
