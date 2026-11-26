# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Split 7.2 from one intent (operator 2026-10-20: "I just give my intent for 7.2 with the LiteON: it should set up the
VFs if they are not there, check which PF the LiteON is connected to first; if there is no PTP, change the config
anyway and say the LiteON is not connected").

  * the fronthaul port is MEASURED (RU MAC > PTP grandmaster > running ptp4l > the recipe's hint), with its evidence
  * VF addresses follow from the PF's SR-IOV offset / stride, so the config names them before they exist
  * the `host` adapter creates the operator's VFs (MAC, port VLAN, spoof check, vfio-pci) and a boot unit, refuses a
    port that carries the host's networking or VFs it did not create, and verifies by reading them back
  * the change: VFs are stage 0, PTP only informs, and without the radio the DU proves itself without its cell
Run:  python3 -m pytest tests/test_fronthaul_vfs.py
"""
from __future__ import annotations

import copy
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")

from TossiANAF_core import fronthaul  # noqa: E402
from TossiANAF_core.change import engine, policy  # noqa: E402
from TossiANAF_core.change.adapters import helm  # noqa: E402
from TossiANAF_core.change.adapters import host as hostad  # noqa: E402
from TossiANAF_core.change.lease import LocalLeases  # noqa: E402
from TossiANAF_core.change.model import (  # noqa: E402
    ApplyFailed,
    Change,
    Expectation,
    Op,
    Precondition,
    Resource,
    ResourceRef,
    TxnState,
)
from TossiANAF_core.change.registry import Registry  # noqa: E402
from TossiANAF_core.change.store import TxnStore  # noqa: E402

from helm_fake import KIND, T, FakeHost  # noqa: E402

REF = ResourceRef(T, "deploy", KIND, "ocudu", "ocudu")
RU = "e8:c7:4f:1e:c7:3b"
RECIPE = {"pf": "auto", "hint": "enp175s0f1", "radio": "the LiteON", "mtu": 1500, "link": "up",
          "vfs": [{"mac": "00:11:22:33:44:33", "vlan": 564, "qos": 0, "spoofchk": False, "driver": "vfio-pci"},
                  {"mac": "00:11:22:33:44:34", "vlan": 564, "qos": 0, "spoofchk": False, "driver": "vfio-pci"}]}
PRESET = {"name": "ofh-liteon", "replace": ["/du/ru", "/du/sriov"], "values": {
    "du": {"sriov": RECIPE,
           "ru": {"mode": "ofh", "ofh": {"cells": [{"network_interface": "{vf0}", "ru_mac_addr": RU,
                                                    "du_mac_addr": "00:11:22:33:44:33"}]}},
           "hal": {"eal_args": "--lcores (0-1)@(0,2,4) -a {vf0} -a {vf1} --iova-mode=pa"}},
    "ue": {"enabled": False}}}


# ---- the port ---------------------------------------------------------------------------------------------------- #
def test_vf_addresses_follow_from_the_pf_offset_and_stride():
    assert [fronthaul.vf_pci("0000:af:00.1", 79, 1, k) for k in range(2)] == ["0000:af:0a.0", "0000:af:0a.1"]
    assert fronthaul.vf_pci("0000:af:00.0", 16, 1, 0) == "0000:af:02.0"
    assert fronthaul.vf_pci("0000:18:00.0", 16, 1, 9) == "0000:18:03.1"


class Wire:
    """What each port of a host carries: carrier, frames by source MAC, PTP announces, ptp4l."""

    def __init__(self, ports):
        self.ports = ports                    # if -> {pci, offset, ips, uppers, carrier, macs, ptp}
        self.ptp4l = {}
        self.cmds = []

    def __call__(self, cmd):
        self.cmds.append(cmd)
        if "sriov_totalvfs" in cmd and "@@PF" in cmd:
            out = [f"@@PF {i} {p['pci']} 0 64 {p.get('offset', 16)} 1 {'up' if p.get('up') else 'down'} "
                   f"{p.get('ips', 0)} {p.get('uppers', 0)}" for i, p in self.ports.items()]
            out += [f"@@PTP4L ./ptp4l -i {i} -m -H -2 -s" for i in self.ptp4l]
            return "\n".join(out)
        out = []
        for i, p in self.ports.items():
            if f'look "$d"' not in cmd or f" {i} " not in f" {cmd.split('for d in ')[1].split(';')[0]} ":
                continue
            out.append(f"@@CARRIER {i} {1 if p.get('carrier') else 0} down")
            for m in p.get("macs", []):
                out.append(f"@@F {i} 14:58:04.611934 {m} > 01:1b:19:00:00:00, ethertype PTP (0x88f7), length 60")
            if p.get("ptp"):
                out.append(f"@@P {i} 14:58:04.6 {p['ptp']} > 01:1b:19:00:00:00, ethertype PTP (0x88f7), length 78")
                out.append(f"@@P {i}  domain : 24, gm clock class : 6, steps removed : 0")
        return "\n".join(out)


def _wire():
    return Wire({"eno2": {"pci": "0000:62:00.1"},
                 "enp175s0f0": {"pci": "0000:af:00.0", "offset": 16},
                 "enp175s0f1": {"pci": "0000:af:00.1", "offset": 79, "carrier": True,
                                "macs": ["00:05:80:08:37:65"], "ptp": "00:05:80:08:37:65"},
                 "enp24s0f0": {"pci": "0000:18:00.0", "uppers": 2, "carrier": True, "up": True},
                 "eno1": {"pci": "0000:62:00.0", "ips": 2, "carrier": True, "up": True}})


def test_the_port_is_the_one_the_fronthaul_ptp_grandmaster_announces_on():
    w = _wire()
    loc = fronthaul.locate(w, [RU])
    assert loc["pf"] == "enp175s0f1" and "PTP grandmaster 00:05:80:08:37:65" in loc["how"]
    assert {e["if"] for e in loc["ports"]} == {"eno2", "enp175s0f0", "enp175s0f1"}   # never the host's networking
    assert "fronthaul network is on enp175s0f1" in fronthaul.connected_text(loc, "the LiteON")


def test_the_radio_units_own_mac_wins_over_ptp():
    w = _wire()
    w.ports["enp175s0f0"].update(carrier=True, macs=[RU])
    loc = fronthaul.locate(w, [RU])
    assert loc["pf"] == "enp175s0f0" and RU in loc["how"]
    assert "is connected on enp175s0f0" in fronthaul.connected_text(loc, "the LiteON")


def test_nothing_measured_uses_the_recipes_port_and_says_the_radio_is_not_there():
    w = _wire()
    w.ports["enp175s0f1"].update(carrier=False, macs=[], ptp="")
    loc = fronthaul.locate(w, [RU], hint="enp175s0f1")
    assert loc["pf"] == "enp175s0f1" and "the port the operator's recipe names" in loc["how"]
    assert "NOT seen and no PTP" in fronthaul.connected_text(loc, "the LiteON")
    none = fronthaul.locate(w, [RU])
    assert none["pf"] == "" and "not connected to this server" in fronthaul.connected_text(none, "the LiteON")


# ---- the VFs ----------------------------------------------------------------------------------------------------- #
class Server(hostad.HostAdapter):
    """The host adapter over an in-memory server: PFs with VFs, a boot unit per PF."""

    def __init__(self, target=T):
        super().__init__(target, run=lambda s: "")
        self.pfs = {"enp175s0f1": {"pci": "0000:af:00.1", "offset": 79, "stride": 1, "totalvfs": 64, "mtu": 9000,
                                   "link": "down", "ips": 0, "uppers": 0, "vfs": [], "unit": None},
                    "enp24s0f0": {"pci": "0000:18:00.0", "offset": 16, "stride": 1, "totalvfs": 64, "mtu": 1500,
                                  "link": "up", "ips": 0, "uppers": 2, "unit": None,
                                  "vfs": [{"mac": "00:00:00:00:00:00", "driver": "vfio-pci"}] * 4}}
        self.writes = []
        self.break_next = False

    def probe(self, pf):
        p = self.pfs.get(pf)
        if p is None:
            return None
        return {**copy.deepcopy(p), "numvfs": len(p["vfs"]), "iommu": 168,
                "vfs": [{"vlan": 0, "qos": 0, "spoofchk": True, "trust": False, **v,
                         "pci": fronthaul.vf_pci(p["pci"], p["offset"], 1, k)} for k, v in enumerate(p["vfs"])]}

    def _write(self, ref, spec, live, expect_version):
        self.writes.append((ref.name, copy.deepcopy(spec)))
        p = self.pfs[ref.name]
        if spec is None:
            p.update(vfs=[], unit=None)
            return hostad.ApplyResult(ok=True, detail="removed")
        got = spec
        if self.break_next:                       # the driver bind did not take: VF 0 stays on iavf
            self.break_next = False
            got = {**spec, "vfs": [{**spec["vfs"][0], "driver": "iavf"}, *spec["vfs"][1:]]}
        p.update(mtu=got["mtu"], link=got["link"], vfs=copy.deepcopy(got["vfs"]))
        p["unit"] = ("enabled", hostad.spec_digest(self._spec_of(ref.name, self.probe(ref.name)))) \
            if got["persist"] else None
        now = self.read(ref)
        if hostad.canonical(now.spec) != hostad.canonical(self.normalize(hostad.KIND, spec)):
            raise ApplyFailed(ref, "read back differs", transient=False)
        return hostad.ApplyResult(ok=True, new_version=now.version)


def _want(pf="enp175s0f1"):
    return Server().normalize(hostad.KIND, {"name": pf, "link": "up", "mtu": 1500, "persist": True,
                                            "vfs": RECIPE["vfs"]})


def test_the_setup_is_the_operators_recipe_and_is_kept_across_reboots():
    sc = hostad.setup_script(_want())
    for want in ("echo 2 > $dev/sriov_numvfs", "vf 0 mac 00:11:22:33:44:33 vlan 564 qos 0 spoofchk off trust off",
                 "vf 1 mac 00:11:22:33:44:34 vlan 564", "modprobe vfio-pci", "echo vfio-pci > "
                 "/sys/bus/pci/devices/$p/driver_override", 'ip link set dev "$pf" mtu 1500', 'ip link set dev "$pf" up'):
        assert want in sc, want
    assert "modprobe -r iavf" not in sc                       # never the driver every other VF of the server uses
    unit = hostad._unit(_want())
    assert f"tossi-anaf-spec {hostad.spec_digest(_want())}" in unit and "WantedBy=multi-user.target" in unit


def test_never_a_port_with_the_hosts_networking_or_vfs_someone_else_made():
    s = Server()
    ok = s.validate_system({"k": Resource(ResourceRef(T, "host", hostad.KIND, "enp175s0f1"), _want())}, {})
    assert ok == []
    bad = s.validate_system({"k": Resource(ResourceRef(T, "host", hostad.KIND, "enp24s0f0"), _want("enp24s0f0"))},
                            {})
    text = json.dumps(bad)
    assert "carries the server's own networking" in text and "TossiANAF did not create" in text
    gone = s.validate_system({"k": Resource(ResourceRef(T, "host", hostad.KIND, "enp9s0"), _want("enp9s0"))}, {})
    assert "not an SR-IOV port" in json.dumps(gone)


# ---- the change -------------------------------------------------------------------------------------------------- #
def _setup(monkeypatch, tmp_path, ptp_locked: bool):
    fh, server = FakeHost(), Server()
    ad = helm.HelmAdapter(T, host=fh, charts={"ocudu-split": "/charts/ocudu-split"}, server=server)

    def pre(w, kind, text, container, pod=None):
        vf = server.probe("enp175s0f1")
        bound = vf and len(vf["vfs"]) == 2 and all(v["driver"] == "vfio-pci" for v in vf["vfs"])
        return [Precondition(id=f"host:vfio:{w}", met=bool(bound), detail="PCI device 0000:af:0a.0 does not exist "
                             "on this host" if not bound else "bound",
                             expectation=Expectation(subject=f"host:vfio:{w}", predicate="ok", within_s=0, hold_s=0)),
                Precondition(id=f"host:ptp:{w}", met=ptp_locked,
                             detail="ptp4l on enp175s0f1: s2 locked" if ptp_locked else "ptp4l is not running",
                             expectation=Expectation(subject=f"host:ptp:{w}", predicate="ok", within_s=0, hold_s=0))]
    monkeypatch.setattr(helm, "_host_preconditions", pre)
    reg = Registry()
    reg.register("deploy", lambda target: ad, role="infra-agent")
    reg.register("host", lambda target: server, role="infra-agent")
    t = [1_000_000.0]
    facts = {"nf-ready:ocudu-du": {"id": "nf-ready:ocudu-du", "status": "ok"},
             "du-f1c:ocudu-du": {"id": "du-f1c:ocudu-du", "status": "ok"},
             "du-cell:1": {"id": "du-cell:1", "status": "ok", "du": "ocudu-du"},
             "du-ue:ocudu-ue": {"id": "du-ue:ocudu-ue", "status": "ok"},
             "host:hugepages:ocudu-du": {"id": "host:hugepages:ocudu-du", "status": "ok"}}
    eng = engine.Engine(TxnStore(str(tmp_path / "c.db")), reg, leases=LocalLeases(clock=lambda: t[0]),
                        gate=policy.AllowGate(), facts=lambda: {k: dict(v) for k, v in facts.items()},
                        notify=lambda *a: None, clock=lambda: t[0], sleep=lambda s: t.__setitem__(0, t[0] + s),
                        agent="infra-agent", frozen=lambda: False)
    ad.host_run = _wire()
    patches = ad.preset_patches(REF, PRESET, ad.read(REF).spec)
    return eng, ad, server, fh, facts, patches


def test_the_preset_lands_on_the_measured_port_with_its_vf_addresses(monkeypatch, tmp_path):
    eng, ad, server, fh, facts, patches = _setup(monkeypatch, tmp_path, True)
    vals = ad.place_fronthaul(REF, PRESET["values"], run=_wire())
    assert vals["du"]["sriov"]["pf"] == "enp175s0f1"
    assert vals["du"]["ru"]["ofh"]["cells"][0]["network_interface"] == "0000:af:0a.0"
    assert vals["du"]["hal"]["eal_args"] == "--lcores (0-1)@(0,2,4) -a 0000:af:0a.0 -a 0000:af:0a.1 --iova-mode=pa"
    assert any("PTP grandmaster" in n for n in ad.notes) and any("0000:af:0a.0, 0000:af:0a.1" in n for n in ad.notes)
    assert PRESET["values"]["du"]["hal"]["eal_args"].count("{vf") == 2          # the preset itself is not changed
    w = _wire()
    for p in w.ports.values():
        p.update(carrier=False, macs=[], ptp="")
    with pytest.raises(ValueError, match="no fronthaul port"):
        ad.place_fronthaul(REF, {"du": {"sriov": {**RECIPE, "hint": ""}}}, run=w)


def test_vfs_first_then_the_du_and_ptp_only_informs(monkeypatch, tmp_path):
    eng, ad, server, fh, facts, patches = _setup(monkeypatch, tmp_path, ptp_locked=False)
    p = eng.plan("change our DU to 7.2 with the LiteON", "nitin", [Change(REF, Op.UPDATE, patch=patches)])
    if p.verdict == "clarify":
        p = eng.answer(p.id, {q["id"]: "accept" for q in p.questions})
    assert p.verdict == "ok", p.refusal
    s = eng.plan_summary(p)
    host_key = ResourceRef(T, "host", hostad.KIND, "enp175s0f1").key()
    assert s["stages"][0]["changes"] == [host_key] and REF.key() in s["stages"][-1]["changes"]
    ptp = next(x for x in s["preconditions"] if x["id"].startswith("host:ptp:"))
    assert ptp["inform"] and ptp["met"] is False and "converted anyway" in ptp["detail"]
    assert any("converted anyway" in n for n in s["notes"])                 # on top of the plan, for the operator
    vfio = next(x for x in s["preconditions"] if x["id"].startswith("host:vfio:"))
    assert vfio["fix"]
    du_verify = " ".join(s["stages"][-1]["verify"])
    assert "du-cell" not in du_verify and "du-f1c:ocudu-du" in du_verify      # no radio: the DU proves itself
    assert "du-cell:" in p.impact.excused
    facts["du-cell:1"]["status"] = "fail"                                    # no LiteON: no cell — not harm
    txn = eng.execute(p.id)
    assert txn.state is TxnState.COMMITTED, txn.error
    assert server.writes[0][0] == "enp175s0f1" and server.pfs["enp175s0f1"]["unit"][0] == "enabled"
    assert [v["mac"] for v in server.pfs["enp175s0f1"]["vfs"]] == ["00:11:22:33:44:33", "00:11:22:33:44:34"]
    assert fh.rel["values"]["du"]["ru"]["mode"] == "ofh"


def test_with_ptp_locked_the_cell_must_come_on_air(monkeypatch, tmp_path):
    eng, ad, server, fh, facts, patches = _setup(monkeypatch, tmp_path, ptp_locked=True)
    p = eng.plan("change our DU to 7.2 with the LiteON", "nitin", [Change(REF, Op.UPDATE, patch=patches)])
    if p.verdict == "clarify":
        p = eng.answer(p.id, {q["id"]: "accept" for q in p.questions})
    s = eng.plan_summary(p)
    assert "du-cell:1" in " ".join(s["stages"][-1]["verify"]) and "du-cell:" not in p.impact.excused
    # live 2026-10-21: 'cell ok' committed while every uplink frame was dropped — a 7.2 DU proves its fronthaul too
    assert "du-ofh:1" in " ".join(s["stages"][-1]["verify"])


def test_vfs_that_do_not_read_back_as_planned_roll_the_whole_change_back(monkeypatch, tmp_path):
    eng, ad, server, fh, facts, patches = _setup(monkeypatch, tmp_path, ptp_locked=True)
    p = eng.plan("change our DU to 7.2 with the LiteON", "nitin", [Change(REF, Op.UPDATE, patch=patches)])
    if p.verdict == "clarify":
        p = eng.answer(p.id, {q["id"]: "accept" for q in p.questions})
    server.break_next = True
    rev = fh.rel["revision"]
    txn = eng.execute(p.id)
    assert txn.state in (TxnState.ROLLED_BACK, TxnState.FAILED), txn.state
    assert fh.rel["revision"] == rev and fh.rel["values"]["du"]["ru"]["mode"] == "zmq"   # the DU was never touched
    assert server.pfs["enp175s0f1"]["vfs"] == []                                      # its VFs removed again


# ---- PTP read on the host ---------------------------------------------------------------------------------------- #
def _ptp_fact(lines):
    from TossiANAF_core import hostspec
    pv = {"where": "host", "ptp": lines, "netdev": {}, "pcidrv": {}, "vfio": [], "hugepages": {}, "governor": {},
          "sysctl": {}, "reach": {}, "flags": "", "isolated": "", "cpuset": ""}
    return hostspec.evaluate("ocudu-du", [{"id": "ptp", "ns": "", "pod": "", "max_ns": 100}], {}, pv, {})[0]


def test_ptp_run_by_hand_on_the_host_is_read_from_its_own_journal():
    f = _ptp_fact(["proc ./ptp4l -i enp175s0f1 -m -H -2 -s -f configs/mod_c1_e810.cfg",
                   "proc ./phc2sys -w -m -s enp175s0f1 -R 8 -f configs/mod_c1_e810.cfg"]
                  + [f"log [9.{i}] master offset {o} s2 freq -1 path delay 400" for i, o in enumerate([3, -5, 8, -2, 4])]
                  + ["log [9.9] CLOCK_REALTIME phc offset 11 s2 freq -3 delay 500"])
    assert f["status"] == "ok" and "ptp4l on enp175s0f1" in f["evidence"] and "phc2sys runs" in f["evidence"]
    none = _ptp_fact([])
    assert none["status"] == "fail" and "ptp4l is not running" in none["evidence"]
    no_phc = _ptp_fact(["proc ./ptp4l -i enp175s0f1"] + ["log master offset 2 s2 freq 1"] * 5)
    assert no_phc["status"] == "fail" and "phc2sys is not running" in no_phc["evidence"]
    quiet = _ptp_fact(["proc ./ptp4l -i enp175s0f1", "proc ./phc2sys -s enp175s0f1"])
    assert quiet["status"] not in ("ok", "fail") and "cannot be measured" in quiet["evidence"]


def test_ptp_summary_lines_count_when_the_port_is_slave():
    """Live 2026-10-21 (three): ptp4l at sync rate 8/s logs 'rms 2 max 5 ...' summaries, never 'master offset'."""
    base = ["proc ./ptp4l -i enp175s0f1 -m -H -2 -s -f configs/mod_c1_e810.cfg", "proc ./phc2sys -w -s enp175s0f1"]
    rms = [f"log [163496.{i}] rms    2 max    {m} freq  +1592 +/-   3 delay   330 +/-   0" for i, m in enumerate([5, 10, 7, 4, 6])]
    slave = _ptp_fact(base + ["state [163398.298] port 1: UNCALIBRATED to SLAVE on MASTER_CLOCK_SELECTED"] + rms
                      + ["log [1.0] CLOCK_REALTIME phc offset 3 s2 freq +8260 delay 1144"])
    assert slave["status"] == "ok" and "locked (port SLAVE)" in slave["evidence"] and "[5, 10, 7, 4, 6]" in slave["evidence"]
    listening = _ptp_fact(base + ["state [9.1] port 1: SLAVE to LISTENING on ANNOUNCE_RECEIPT_TIMEOUT_EXPIRES"] + rms)
    assert listening["status"] == "fail" and "not locked" in listening["evidence"]


def test_vfs_that_exist_but_differ_from_the_recipe_are_set_first(monkeypatch, tmp_path):
    """Live 2026-10-21: the LiteON sends to 00:11:22:33:44:55 while the VFs had another MAC. With the VFs present and
    bound to vfio-pci the vfio check is met — the MAC change must still be stage 0, not skipped."""
    eng, ad, server, fh, facts, patches = _setup(monkeypatch, tmp_path, ptp_locked=True)
    old = [{"mac": "00:11:22:33:44:77", "vlan": 564, "qos": 0, "spoofchk": False, "trust": False, "driver": "vfio-pci"},
           {"mac": "00:11:22:33:44:78", "vlan": 564, "qos": 0, "spoofchk": False, "trust": False, "driver": "vfio-pci"}]
    server.pfs["enp175s0f1"].update(vfs=old, mtu=1500, link="up", unit=("enabled", "old"))
    p = eng.plan("change our DU to split 7.2 with the LiteON", "nitin", [Change(REF, Op.UPDATE, patch=patches)])
    if p.verdict == "clarify":
        p = eng.answer(p.id, {q["id"]: "accept" for q in p.questions})
    assert p.verdict == "ok", p.refusal
    s = eng.plan_summary(p)
    drift = next(x for x in s["preconditions"] if x["id"] == "host:sriov:enp175s0f1")
    assert drift["fix"] and s["stages"][0]["changes"] == [ResourceRef(T, "host", hostad.KIND, "enp175s0f1").key()]
    facts["du-ofh:1"] = {"id": "du-ofh:1", "status": "ok"}
    txn = eng.execute(p.id)
    assert txn.state is TxnState.COMMITTED, txn.error
    assert [v["mac"] for v in server.pfs["enp175s0f1"]["vfs"]] == [v["mac"] for v in RECIPE["vfs"]]


def test_a_real_time_recommendation_not_met_is_a_risk_not_an_incident():
    """Live 2026-10-21: after the 7.2 switch the DU agent's CPU-manager / isolation / governor checks failed and opened
    three 'Host network fault' incidents the operator had accepted as risks and nothing could fix."""
    from TossiANAF_core import hostspec
    facts = [{"id": "host:cpu-manager:ocudu-du", "ok": False, "status": "fail", "evidence": "cpuManagerPolicy=none",
              "cause_measured": True},
             {"id": "host:vfio:ocudu-du", "ok": False, "status": "fail", "evidence": "0000:af:0a.0 not bound"}]
    got = {f["id"]: f for f in hostspec.as_perceived(facts)}
    assert got["host:cpu-manager:ocudu-du"]["status"] == "n/a" and "cpuManagerPolicy=none" in \
        got["host:cpu-manager:ocudu-du"]["evidence"] and "cause_measured" not in got["host:cpu-manager:ocudu-du"]
    assert got["host:vfio:ocudu-du"]["status"] == "fail"                 # a requirement stays a fault


def test_helm_nulls_kept_by_reuse_values_are_no_keys():
    """Live 2026-10-21: revision 12 read back du.ru.sdr / du.ru.zmq as null (kept from the zmq->ofh upgrade by
    --reuse-values) and the change was rolled back although it had been applied exactly."""
    assert helm._no_nulls({"du": {"ru": {"mode": "ofh", "sdr": None, "zmq": None, "ofh": {"cells": [{"a": None, "b": 1}]}}}}) \
        == {"du": {"ru": {"mode": "ofh", "ofh": {"cells": [{"b": 1}]}}}}
