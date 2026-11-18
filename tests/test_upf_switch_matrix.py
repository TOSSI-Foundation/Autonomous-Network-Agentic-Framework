# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Every user plane, from every user plane: BESS (AF_PACKET, AF_XDP, CNDP, DPDK) and the eUPF (generic, native XDP), on a
first deploy and as a switch from each of the others (7 x 6). A server with a network NIC and two cabled SR-IOV,
native-XDP ports on the same L2 network, as data. What each switch must do: the right host-network class, the running
UPF stopped exactly when the ports it holds are needed by another user plane (never on a redeploy of the same one),
BESS's queue setting only for BESS, the whole NICs handed to whichever user plane takes them whole.
"""
from __future__ import annotations

import os
import sys

import tempfile

import pytest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from deploy_agent import blueprint, engine, netplan, upf_modes as um  # noqa: E402
from test_deploy_agent import FakeNms, Server, bp_with, host_probe  # noqa: E402
from test_deploy_host_checks import NET, CoreHost, _deployer, nic  # noqa: E402

P0, P3 = "enp101s0f0", "enp101s0f3"
PLANES = {"bess af_packet": ("bess", "af_packet"), "bess af_xdp": ("bess", "af_xdp"), "bess cndp": ("bess", "cndp"),
          "bess dpdk": ("bess", "dpdk"), "eupf generic": ("eupf", "af_packet"), "eupf native": ("eupf", "af_xdp")}
WHOLE = {"bess af_xdp", "bess cndp", "eupf native"}                 # the access and core NICs move into the UPF's pod
KIND = {"bess af_packet": "macvlan", "eupf generic": "macvlan", "bess dpdk": "vf",
        **{k: "pf" for k in WHOLE}}
LAN = "62:bb:59:d9:0f:14,8e:17:a9:b2:46:a7"                         # neighbours both the network NIC and the ports hear


def _site(frm: str | None) -> str:
    """The host probe after `frm` runs: its whole NICs in its pod (not listed here), its own VFs on P3 (DPDK)."""
    held = frm in WHOLE
    ports = [] if held else [nic(P0, "ice", state="up", total=64, car="1"), nic(P3, "ice", state="up", total=64,
                                                                              num=2 if frm == "bess dpdk" else 0,
                                                                              ip=2 if frm == "bess dpdk" else 0,
                                                                              car="1")]
    text = host_probe(nics=[NET, *ports], hp="@@HP 1048576kB 40 40", vfio="available loaded")
    extra = {"eno1": f" - 0 10.0.0.5/24 3c:ec:ef:00:00:01 {LAN}", P0: f" - 0 - b4:96:91:00:00:00 {LAN}",
             # DPDK: its VFs (the deploy agent's MACs, in the UPF) and the UPF's gateways on the PF, which still hears
             # the LAN's broadcasts
             P3: (f" {netplan.vf_mac(P3, 0)},{netplan.vf_mac(P3, 1)} 2 192.168.252.1/24,192.168.250.1/24 "
                  f"b4:96:91:00:00:03 {LAN}" if frm == "bess dpdk" else f" - 0 - b4:96:91:00:00:03 {LAN}")}
    return "".join(ln + (extra.get(ln.split()[1], "") if ln.startswith("@@NIC") else "") + "\n"
                   for ln in text.splitlines())


def _bp(frm: str | None, to: str) -> dict:
    """The blueprint for `to`, with what the record of the deploy that set up `frm` tells (api.py / engine)."""
    bp = bp_with()
    kind, mode = PLANES[to]
    bp["upf"].update(type=kind, mode=mode, nic="auto")
    if frm in WHOLE:
        bp["upf"].update(um.own_from_record(
            {"kind": "pf", "ports": [P0, P3], "host": {"access": {"dev": "eno1"}, "core": {"dev": "eno1"}},
             "drivers": {P0: "ice", P3: "ice"}},
            {"upf_type": PLANES[frm][0], "upf_mode": PLANES[frm][1]}))
    if frm == "bess dpdk":
        bp["upf"]["own_vfs_on"] = P3
    return bp


def _server(frm):
    srv = Server(host=_site(frm))
    # a held port's SR-IOV is read from its PCI device (its net device is in the pod)
    return lambda cmd, timeout=600: (0, "64") if "sriov_totalvfs" in cmd and "/pci/devices/" in cmd else srv(cmd, timeout)


CASES = [(frm, to) for frm in [None, *PLANES] for to in PLANES]


@pytest.mark.parametrize("frm,to", CASES, ids=[f"{f or 'first'}->{t}" for f, t in CASES])
def test_every_user_plane_from_every_user_plane(frm, to):
    bp = _bp(frm, to)
    v = um.probe_for(bp, _server(frm))
    mode = PLANES[to][1]
    r = um.check_mode(mode, v)
    assert r["verdict"] != "incompatible", r["summary"]
    p = netplan.plan(mode, v, bp, {})
    assert p["ok"], p.get("why")
    assert p["kind"] == KIND[to]

    # the running UPF is stopped only when another user plane needs the ports it holds
    stops = any(netplan.STOP_UPF in c for st in p["prepare"] for c in st["cmds"])
    needs_held = (frm in WHOLE and KIND[to] in ("pf", "vf")) or (frm == "bess dpdk" and to in WHOLE)
    assert stops == (needs_held and frm != to), p["prepare"]
    if KIND[to] == "pf":
        assert p["ports"] == [P0, P3]                                     # the same ports, whoever held them
        assert not p.get("needs")                                          # the server stays the gateway: no router asked

    # queues: BESS reads its first `workers`; the eUPF's XDP program reads them all
    assert ("rss_queues" in p) == (to in ("bess af_xdp", "bess cndp"))
    assert ("rss_all" in p) == (to == "eupf native")
    sh = netplan.script(p)
    for dev in (p["ports"] if KIND[to] == "pf" else []):
        assert f"ip link set dev {dev} xdp off" in sh                     # a dead UPF's XDP program never stays
    if to == "eupf native":
        assert "combined 1 " not in sh and "equal" not in sh

    # the release gets the whole NICs only for a user plane that takes them whole
    bp["upf"]["ports"] = ",".join(p["ports"])
    u = blueprint.release_vars(bp)["core"]["upf"]
    assert (u.get("access_iface"), u.get("core_iface")) == ((P0, P3) if to in WHOLE else (None, None))
    assert u["type"] == PLANES[to][0]
    if PLANES[to][0] == "eupf":
        assert u["eupf"]["attach"] == ("native" if to == "eupf native" else "generic")


def test_stopping_the_upf_stops_either_user_plane():
    assert "statefulset -l app=upf --replicas=0" in netplan.STOP_UPF
    assert "deployment -l app.kubernetes.io/name=eupf --replicas=0" in netplan.STOP_UPF


def test_the_record_tells_the_user_plane_not_only_the_mode():
    """eUPF native and BESS AF_XDP are both mode af_xdp on the same whole NICs: a switch between them still stops the
    one running."""
    rec = {"kind": "pf", "ports": [P0, P3], "host": {"access": {"dev": "eno1"}}}
    assert um.own_from_record(rec, {"upf_type": "eupf", "upf_mode": "af_xdp"})["own_mode"] == "eupf:af_xdp"
    assert um.own_from_record(rec, {"upf_mode": "af_xdp"})["own_mode"] == "bess:af_xdp"      # records before the type


def test_the_eupf_needs_no_af_xdp_sockets_and_has_no_dpdk_or_cndp():
    v = um.probe(Server(host=host_probe(nics=[NET, nic(P0, "ice", "up", car="1"), nic(P3, "ice", "up", car="1")],
                                        xsk="n")))
    assert um.check_mode("af_xdp", v)["verdict"] == "incompatible"                     # BESS: AF_XDP sockets
    assert um.check_mode("af_xdp", {**v, "upf_type": "eupf"})["verdict"] != "incompatible"
    for m in ("dpdk", "cndp"):
        r = um.check_mode(m, {**v, "upf_type": "eupf"})
        assert r["verdict"] == "incompatible" and "generic XDP" in r["summary"]


def test_an_eupf_that_cannot_run_even_generic_falls_back_to_bess_af_packet():
    said = []
    h = CoreHost([NET], fails=1, reason="Error")
    d = _deployer(h, "af_packet", said=said)
    d.bp["upf"]["type"] = "eupf"
    r = d.apply([])
    assert r["ok"], r.get("why")
    assert d.bp["upf"]["type"] == "bess" and d.bp["upf"]["mode"] == "af_packet"
    assert d.bp["upf"]["fallback"]["wanted"] == "eupf af_packet" and len(h.cores) == 2
    assert any("deploying BESS af_packet instead" in x for x in said)


def test_an_eupf_native_that_cannot_start_runs_eupf_generic_first():
    h = CoreHost([NET], fails=0)
    d = _deployer(h, "af_xdp")
    d.bp["upf"]["type"] = "eupf"
    assert d._upf_fallback("its XDP program did not attach")
    assert d.bp["upf"]["type"] == "eupf" and d.bp["upf"]["mode"] == engine.Deployer.FALLBACK_UPF_MODE


class _EupfNoXdp(CoreHost):
    """The eUPF pod runs, its XDP program is not on `access` (tossi-deploy's check fails the core step)."""

    def __call__(self, cmd, timeout=600):
        if cmd.startswith("apply core"):
            self.cores.append(cmd)
            if len(self.cores) <= self.fails:
                self.cmds.append(cmd)
                return 2, 'fatal: [host]: FAILED! => {"stdout": "no XDP program on access"}\n'
            return 0, ""
        if "get pods -l app.kubernetes.io/name=eupf" in cmd:
            self.cmds.append(cmd)
            return 0, '{"items": [{"status": {"phase": "Running", "containerStatuses": [{"name": "eupf", "ready": true}]}}]}'
        return super().__call__(cmd, timeout)


def test_an_eupf_running_without_its_xdp_program_falls_back_with_the_interface_named():
    """Its pod Ready, its XDP program missing: no user plane at all. The core step's own check names the interface;
    generic XDP being the eUPF's last mode, BESS AF_PACKET takes over."""
    said = []
    h = _EupfNoXdp([NET], fails=1)
    d = _deployer(h, "af_packet", said=said)
    d.bp["upf"]["type"] = "eupf"
    r = d.apply([])
    assert r["ok"], r.get("why")
    assert d.bp["upf"]["type"] == "bess" and d.bp["upf"]["mode"] == "af_packet"
    assert "the eUPF's XDP program is not on access" in d.bp["upf"]["fallback"]["why"]
    assert any("get pods -l app.kubernetes.io/name=eupf" in c for c in h.cmds)


class _NoUpfLeft(CoreHost):
    """The core step stops after the chart took the old UPF out and before the new one ran: no UPF pod at all."""

    def __call__(self, cmd, timeout=600):
        if cmd.startswith("apply core"):
            self.cores.append(cmd)
            if len(self.cores) <= self.fails:
                self.cmds.append(cmd)
                return 2, "ERROR! failed at splitting arguments\nmake: *** [5gc-core-install] Error 4\n"
            return 0, ""
        if "get pods -l app" in cmd:
            self.cmds.append(cmd)
            return 0, '{"items": []}'
        return super().__call__(cmd, timeout)


def test_a_core_step_that_leaves_no_upf_at_all_falls_back_never_ends_with_the_user_plane_down():
    said = []
    h = _NoUpfLeft([NET], fails=1)
    d = _deployer(h, "af_packet", said=said)
    d.bp["upf"]["type"] = "eupf"
    r = d.apply([])
    assert r["ok"], r.get("why")
    assert d.bp["upf"]["type"] == "bess" and "the user plane is down" in d.bp["upf"]["fallback"]["why"]
    assert len(h.cores) == 2


def test_an_eupf_on_a_shared_nic_has_fixed_macs_the_host_pins():
    """Live 2026-10-30: another UPF on the server's LAN had the same N3/N6 addresses; with random macvlan MACs the host
    ARPed for them and the other one answered first. Fixed MACs, pinned by the host plan, need no ARP at all."""
    bp = _bp(None, "eupf generic")
    p = netplan.plan("af_packet", um.probe_for(bp, _server(None)), bp, {})
    parent = p["parent"]
    want = {("192.168.252.3", netplan.eupf_mac(parent, "access"), "access"),
            ("192.168.250.3", netplan.eupf_mac(parent, "core"), "core")}
    assert {(n["ip"], n["mac"], n["dev"]) for n in p["neighbours"]} == want
    sh = netplan.script(p)
    assert all(f"ip neigh replace {ip} lladdr {mac} dev {dev} nud permanent" in sh for ip, mac, dev in want)
    bp["upf"]["ports"] = ",".join(p["ports"])
    assert blueprint.release_vars(bp)["core"]["upf"]["eupf"]["macs"] == {k: netplan.eupf_mac(parent, k)
                                                                          for k in ("access", "core")}
    assert netplan.eupf_mac(parent, "access") != netplan.eupf_mac(parent, "core")
    b = _bp(None, "bess af_packet")                                       # BESS AF_PACKET: unchanged
    assert not netplan.plan("af_packet", um.probe_for(b, _server(None)), b, {}).get("neighbours")


def _all_down():
    """server one 2026-10-30 after the eUPF generic deploy: the E810s back from the CNDP pod DOWN, the onboard ports
    DOWN and uncabled — every carrier unknown, nothing heard on any of them."""
    return Server(host=host_probe(nics=[NET, nic("eno7", "i40e"), nic("eno8", "i40e"), nic(P0, "ice", total=64),
                                        nic(P3, "ice", total=64)], hp="@@HP 1048576kB 40 40", vfio="available loaded"))


def test_ports_an_earlier_deploy_ran_the_upf_on_are_chosen_before_unproven_ones():
    bp = _bp(None, "eupf native")
    assert netplan.choose_ports("af_xdp", um.probe_for(bp, _all_down()))["ports"] == ["eno7", "eno8"]   # by name
    state = {"runs": [{"ok": True, "preflight": [{"name": "upf-mode", "need": "cndp", "ports": [P0, P3]}]},
                      {"ok": True, "preflight": [{"name": "upf-mode", "need": "af_packet", "ports": ["eno1:access"]}]}]}
    assert um.proven_ports(state) == [P0, P3]
    bp["upf"]["proven_ports"] = um.proven_ports(state)
    assert netplan.choose_ports("af_xdp", um.probe_for(bp, _all_down()))["ports"] == [P0, P3]


def test_ports_that_are_down_are_brought_up_before_any_router_is_asked(monkeypatch):
    bp = _bp(None, "eupf native")
    bp["upf"]["proven_ports"] = [P0, P3]
    p = netplan.plan("af_xdp", um.probe_for(bp, _all_down()), bp, {})
    assert p["ok"] and p["pending_l2"] and not p.get("needs") and "brought up first" in p["warn"]
    assert any(f"bring {P0} up" in st["does"] for st in p["prepare"])
    d = _deployer(CoreHost([NET], fails=0), "af_xdp")
    monkeypatch.setattr(netplan, "plan", lambda *a, **k: p)
    assert "still down after preparing" in d._netplan({}, {"steps": []}, "t")       # never applied half-known


def test_what_the_chosen_user_plane_implies_runs_without_a_yes_anything_else_waits_for_one(monkeypatch):
    """Live 2026-10-30: eUPF native stopped at preflight — "bring enp101s0f0 up and check it has link ... not
    confirmed". Bringing a spare port up is the deploy agent's own work; removing another setup's VFs is not."""
    import copy
    from deploy_agent import preflight
    seen = {"n": 0}

    def checks(bp, run, **k):
        seen["n"] += 1
        if seen["n"] > 1:
            return []
        return [{"name": "upf af_xdp: prepare", "ok": False, "fixable": True, "auto": True, "does": f"bring {P0} up",
                 "cmds": ["true"]}]
    monkeypatch.setattr(preflight, "run", checks)
    said = []
    d = engine.Deployer(copy.deepcopy(bp_with()), CoreHost([NET], fails=0), tempfile.mkdtemp(),
                        nms_factory=lambda b: FakeNms(), say=said.append, sleep=lambda s: None,
                        report=lambda *a: None, confirm=lambda steps: False)
    pre, why = d._preflight("t")
    assert why == "" and any(f"preparing: bring {P0} up" in x for x in said)
    seen["n"] = 0
    monkeypatch.setattr(preflight, "run", lambda bp, run, **k: [
        {"name": "upf af_xdp: prepare", "ok": False, "fixable": True, "does": "remove the 2 unused VF(s) an earlier "
         "setup left on p2", "cmds": ["true"]}])
    pre, why = d._preflight("t")
    assert "not confirmed" in why and "unused VF" in why
