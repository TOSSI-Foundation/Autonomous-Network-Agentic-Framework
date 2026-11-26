# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
What each workload depends on in its host — derived from the workload itself, recorded while the stack serves, restored
exactly after a loss, for any split on any server (operator 2026-10-21: "did you really hardcode things for ptp, hugepages,
vfs ... in future if i am running my du with other split, or in other server, what then ... it should hold our state, and
should know what things it depends on, like which vfs, where ptp is running with what files, which nic we are depended
on ... so whenever we lose that state maybe after restart, we will use that to recover").

The fake hosts below answer with what three (OCUDU CU + split-7.2 DU, LiteON) and five (TossiCore UPF) really answered on
2026-10-22; the code under test never sees a site value except through them.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import shlex
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import stackdeps  # noqa: E402

PTP_CFG = "[global]\ntwoStepFlag\t\t1\ndomainNumber\t\t24\nuse_syslog\t\t1\n"
DU_7_2 = {"du.yml": "hal:\n  eal_args: --lcores (0-1)@(0,2,4) -a 0000:af:0a.0 -a 0000:af:0a.1 --iova-mode=pa\n"
                    "ru_ofh:\n  cells:\n  - network_interface: 0000:af:0a.0\n    du_mac_addr: 00:11:22:33:44:55\n"
                    "    ru_mac_addr: e8:c7:4f:1e:c7:3b\n    vlan_tag_cp: 564\n"}
DU_8 = {"du.yml": "ru_sdr:\n  device_driver: uhd\n  device_args: type=n3xx,addr=192.168.20.2,mgmt_addr=192.168.20.2\n"}
CU = {"cu.yml": "cu_cp:\n  amf:\n    addrs: 192.168.1.115\n    bind_addrs: __POD_IP__\ncu_up:\n  ngu:\n    socket:\n"
                "    - bind_addr: 172.20.0.10\n"}
UPF = {"upf.jsonc": '{"access":{"ifname":"access"},"core":{"ifname":"core"},"cpiface":{"ue_ip_pool":"192.168.64.0/19"}}'}


# --- a Kubernetes API as kubectl -o json answers it ---------------------------------------------------------------- #
class Cluster:
    def __init__(self, ns, workloads, nads=None, node=("node1", "192.168.1.113")):
        self.ns, self.w, self.nads, self.node, self.down = ns, workloads, nads or {}, node, False

    def __call__(self, args):
        if self.down:
            return None
        if args[:2] == ["get", "network-attachment-definitions"]:
            return json.dumps({"items": [{"metadata": {"namespace": k.split("/")[0], "name": k.split("/")[1]},
                                          "spec": {"config": json.dumps(v)}} for k, v in self.nads.items()]})
        if args[:2] == ["get", "nodes"]:
            return json.dumps({"items": [{"metadata": {"name": self.node[0]},
                                          "status": {"addresses": [{"type": "InternalIP", "address": self.node[1]}]}}]})
        if args[1].startswith("deployments") and args[3] == self.ns:
            items = []
            for name, w in self.w.items():
                items.append({"kind": "ConfigMap", "metadata": {"name": f"{name}-config"}, "data": w["config"]})
                tpl = {"metadata": {"labels": {"app": name}, "annotations": w.get("annotations") or {}},
                       "spec": {"containers": [{"name": name, "resources": w.get("resources") or {},
                                                "command": ["/bin/sh", "-c", f"exec {name} -c /etc/x.yml"]}],
                                "volumes": [{"name": "config", "configMap": {"name": f"{name}-config"}}],
                                **({"hostNetwork": True} if w.get("hostNetwork") else {})}}
                items.append({"kind": w.get("kind", "Deployment"), "metadata": {"name": name},
                              "spec": {"replicas": w.get("replicas", 1), "selector": {"matchLabels": {"app": name}},
                                       "template": tpl}})
                for i in range(w.get("replicas", 1)):
                    items.append({"kind": "Pod", "metadata": {"name": f"{name}-{i}", "labels": {"app": name}},
                                  "spec": {"nodeName": w.get("node", self.node[0])},
                                  "status": {"conditions": [{"type": "Ready", "status": "True" if w.get("ready", True)
                                                             else "False"}]}})
            return json.dumps({"items": items})
        return json.dumps({"items": []})


# --- a host as bash, ip -j, sysfs, pgrep, pmc and journalctl answer it --------------------------------------------- #
def _link(addrs=(), mtu=1500, kind="", parent="", mode="", up=True, carrier=True):
    return {"addrs": list(addrs), "mtu": mtu, "kind": kind, "parent": parent, "mode": mode, "up": up, "carrier": carrier}


class Host:
    def __init__(self, links, croutes=None, phc=None, procs=None, hp=None, vfs=None, files=None, units=None,
                 port_state="SLAVE", offset=1, fwd="1", default_gw="192.168.1.1"):
        self.links, self.croutes = links, croutes or {}
        self.phc, self.procs, self.hp = phc or {}, procs or [], hp or {}
        self.vfs = vfs or {}                               # pf -> [vf dict]  (the VFs' PCI address = vf['pci'])
        self.files, self.units = files or {}, set(units or [])
        self.port_state, self.offset, self.fwd, self.gw = port_state, offset, fwd, default_gw
        self.cmds: list[str] = []

    # what the kernel answers
    def _route(self, ip):
        for n, ln in self.links.items():
            if any(a.split("/")[0] == ip for a in ln["addrs"]):
                return {"type": "local", "dst": ip, "dev": "lo", "prefsrc": ip}
        a = ipaddress.ip_address(ip)
        for n, ln in self.links.items():
            for x in ln["addrs"]:
                if ln["up"] and a in ipaddress.ip_network(x, strict=False):
                    return {"dst": ip, "dev": n, "prefsrc": x.split("/")[0]}
        return {"dst": ip, "gateway": self.gw, "dev": "eno1", "prefsrc": "192.168.1.113"}

    def _pcis(self):
        return {v["pci"]: (pf, k, v["driver"]) for pf, vs in self.vfs.items() for k, v in enumerate(vs)}

    def probe(self, s):
        q = lambda name: re.search(rf"for {name} in (.*?); do", s)                     # noqa: E731
        out = ["@@HOST three"]
        for a in shlex.split(q("a").group(1)) if q("a") else []:
            out.append(f"@@ROUTE {a} {json.dumps([self._route(a)])}")
        for c in shlex.split(q("c").group(1)) if q("c") else []:
            out.append(f"@@CROUTE {c} {json.dumps(self.croutes.get(c, []))}")
        out.append("@@LINKS " + json.dumps([
            {"ifname": n, "mtu": ln["mtu"], "flags": (["UP"] if ln["up"] else []) + (["LOWER_UP"] if ln["carrier"] else []),
             **({"link": ln["parent"], "linkinfo": {"info_kind": ln["kind"], "info_data": {"mode": ln["mode"]}}}
                if ln["kind"] else {}),
             "addr_info": [{"family": "inet", "local": x.split("/")[0], "prefixlen": int(x.split("/")[1])}
                           for x in ln["addrs"]]} for n, ln in self.links.items()]))
        pcis = self._pcis()
        for p in shlex.split(q("p").group(1)) if q("p") else []:
            out.append(f"@@PCI {p} {pcis[p][2]} {pcis[p][0]} {pcis[p][1]}" if p in pcis else f"@@PCI {p} ABSENT")
        out += [f"@@PHC {n} {c}" for n, c in self.phc.items()]
        for p in self.procs:
            out.append(f"@@TP {p['pid']} {p['comm']} {p['exe']} {p['cwd']} {p.get('unit') or '-'} 0 "
                       + "\x01".join([p["exe"], *p["args"]]) + "\x01")
        out += [f"@@HP hugepages-{kb}kB {n} {n}" for kb, n in self.hp.items()]
        out.append(f"@@FWD {self.fwd}")
        for f in shlex.split(q("f").group(1)) if q("f") else []:
            out.append(f"@@FILE {f} {'abc' if f in self.files else '-'}")
        for u in shlex.split(q("u").group(1)) if q("u") else []:
            out.append(f"@@UNIT {u} {'enabled' if u in self.units else '-'} -")
        for t in getattr(self, "tunits", []):            # services that run a timing daemon (systemd unit files)
            out.append(f"@@TU {t['unit']} {t['enabled']} {t['active']} {t['cwd']} " + "\x01".join(t["cmd"]))
        return "\n".join(out)

    def __call__(self, cmd):
        self.cmds.append(cmd)
        s = shlex.split(cmd)[2] if cmd.startswith("bash -c ") else cmd
        if "@@HOST" in s:
            return self.probe(s)
        if "GET PORT_DATA_SET" in s:
            return (f"@@PMC \t\tportState               {self.port_state}\n@@PMC \t\tmaster_offset              "
                    f"{self.offset}\n@@PMC \t\tgmPresent                  true\n")
        if "journalctl -q _PID=" in s:
            pid = int(re.search(r"_PID=(\d+)", s).group(1))
            p = next(x for x in self.procs if x["pid"] == pid)
            j = ("@@J phc2sys[1.0]: CLOCK_REALTIME phc offset         3 s2 freq   +7827 delay   1134\n"
                 if p["comm"] == "phc2sys" else "@@J ptp4l[1.0]: rms    4 max    6 freq  +1407 +/-   6 delay   332\n")
            cfg = re.search(r"f=(\S+);", s).group(1)
            cfg = shlex.split(cfg)[0] if cfg not in ("''",) else ""
            return j + (f"@@CFG {base64.b64encode(self.files[cfg].encode()).decode()}\n" if cfg in self.files else "")
        if s.startswith("[ -f /etc/systemd/system/"):
            u = re.search(r"/etc/systemd/system/(\S+) \]", s).group(1)
            return "@@U" if u in self.units else ""
        self._apply(s)
        return ""

    def _apply(self, s):                                  # the restore's commands change the host
        for m in re.finditer(r"ip link add (\S+) link (\S+) type (\S+)(?: mode (\S+))?", s):
            self.links[m.group(1)] = _link(kind=m.group(3), parent=m.group(2), mode=m.group(4) or "", up=False)
        for m in re.finditer(r"ip link set dev (\S+) mtu (\d+)", s):
            self.links[m.group(1)]["mtu"] = int(m.group(2))
        for m in re.finditer(r"ip link set dev (\S+) up", s):
            self.links[m.group(1)]["up"] = True
        for m in re.finditer(r"ip addr replace (\S+) dev (\S+)", s):
            if m.group(1) not in self.links[m.group(2)]["addrs"]:
                self.links[m.group(2)]["addrs"].append(m.group(1))
        for m in re.finditer(r"ip route replace (\S+)(?: via (\S+))? dev (\S+)", s):
            self.croutes[m.group(1)] = [{"gateway": m.group(2), "dev": m.group(3)}]
        if "sysctl -w net.ipv4.ip_forward=1" in s:
            self.fwd = "1"
        for m in re.finditer(r"echo (\d+) > /sys/kernel/mm/hugepages/hugepages-(\d+)kB/nr_hugepages", s):
            self.hp[int(m.group(2))] = int(m.group(1))
        for m in re.finditer(r"echo (\S+) \| base64 -d > (\S+)", s):
            self.files[shlex.split(m.group(2))[0]] = base64.b64decode(shlex.split(m.group(1))[0]).decode()
        for m in re.finditer(r"(?:systemctl start --no-block |systemd-run --unit=)(tossi-anaf-(ptp4l|phc2sys)-(\S+?))(?:\.service)?(?:\s|$)", s):
            self.started(m.group(2), m.group(3), m.group(1) + ".service" if "systemctl" in m.group(0) else "")

    def started(self, daemon, iface, unit):
        self.procs.append(_proc(daemon, iface, unit))


def _proc(daemon, iface, unit="", pid=None):
    args = (["-i", iface, "-m", "-H", "-2", "-s", "-f", "configs/mod_c1_e810.cfg"] if daemon == "ptp4l" else
            ["-w", "-m", "-s", iface, "-R", "8", "-f", "configs/mod_c1_e810.cfg"])
    return {"pid": pid or (2551 if daemon == "ptp4l" else 2868), "comm": daemon, "exe": f"/home/three/linuxptp/{daemon}",
            "cwd": "/home/three/linuxptp", "unit": unit, "args": args}


VFS = [{"pci": "0000:af:0a.0", "mac": "00:11:22:33:44:55", "vlan": 564, "qos": 0, "spoofchk": False, "trust": False,
        "driver": "vfio-pci"},
       {"pci": "0000:af:0a.1", "mac": "00:11:22:33:44:56", "vlan": 564, "qos": 0, "spoofchk": False, "trust": False,
        "driver": "vfio-pci"}]
CFGF = "/home/three/linuxptp/configs/mod_c1_e810.cfg"


def three(**kw):
    """Server three as it served on 2026-10-21: CU macvlan via the host's gnbaccess, N3 routed to five, LiteON 7.2 DU on
    two VFs of enp175s0f1 with PTP from the operator's linuxptp build (TossiANAF's boot units), 24 x 1G hugepages."""
    h = Host(links={"eno1": _link(["192.168.1.113/24"]),
                    "gnbaccess": _link(["172.20.0.1/24"], kind="macvlan", parent="eno1", mode="bridge"),
                    "enp175s0f1": _link([], mtu=1500), "flannel.1": _link(["10.42.0.0/32"], kind="vxlan")},
             croutes={"192.168.152.0/24": [{"gateway": "192.168.1.115", "dev": "eno1"}]},
             phc={"eno1": "ptp2", "enp175s0f1": "ptp5"},
             procs=[_proc("ptp4l", "enp175s0f1", "tossi-anaf-ptp4l-enp175s0f1.service"),
                    _proc("phc2sys", "enp175s0f1", "tossi-anaf-phc2sys-enp175s0f1.service")],
             hp={1048576: 24, 2048: 0}, vfs={"enp175s0f1": [dict(v) for v in VFS]}, files={CFGF: PTP_CFG},
             units={"tossi-anaf-ptp4l-enp175s0f1.service", "tossi-anaf-phc2sys-enp175s0f1.service"})
    for k, v in kw.items():
        setattr(h, k, v)
    return h


def three_cluster(du_cfg=DU_7_2, du_replicas=1):
    return Cluster("ocudu", {
        "ocudu-cu": {"config": CU, "annotations": {"k8s.v1.cni.cncf.io/networks": "ocudu-cu-ran"}},
        "ocudu-du": {"config": du_cfg, "replicas": du_replicas,
                     "resources": {"requests": {"cpu": "8", "hugepages-1Gi": "4Gi"},
                                   "limits": {"cpu": "16", "hugepages-1Gi": "4Gi"}}}},
        nads={"ocudu/ocudu-cu-ran": {"type": "macvlan", "master": "eno1", "mode": "bridge",
                                     "ipam": {"type": "static", "addresses": [{"address": "172.20.0.10/24"}],
                                              "routes": [{"dst": "192.168.152.0/24", "gw": "172.20.0.1"}]}}})


def probe_pf(h):
    def p(pf):
        vs = h.vfs.get(pf)
        if vs is None:
            return None
        return {"pci": "0000:af:00.1", "numvfs": len(vs), "mtu": 1500, "link": "up",
                "vfs": [{k: v[k] for k in ("pci", "mac", "vlan", "qos", "spoofchk", "trust", "driver")} for v in vs]}
    return p


def apply_vfs(h):
    def a(pf, d):
        h.vfs[pf] = [{**v, "pci": f"0000:af:0a.{k}"} for k, v in enumerate(d["vfs"])]
        return True, f"{pf}: {len(d['vfs'])} VF(s) as planned"
    return a


SERVING = {"serving": True, "since": time.time() - 900, "evidence": "UE 7489 data both ways"}


def _fresh(monkeypatch):
    monkeypatch.setattr(stackdeps, "_MEM", {})
    stackdeps._KCACHE.clear()


def _survey(h, cl, serving=SERVING, server="three"):
    stackdeps._KCACHE.clear()
    return stackdeps.survey(server, [cl.ns], cl, h, probe_pf(h), serving)


def _deps(res, wid):
    return {(d["kind"], d["key"]): d for d in next(r for r in res["rows"] if r["workload"] == wid)["deps"]}


# --- the tests ------------------------------------------------------------------------------------------------------ #
def test_the_7_2_du_and_the_cu_depend_on_what_their_own_spec_and_config_name(monkeypatch):
    _fresh(monkeypatch)
    res = _survey(three(), three_cluster())
    du = _deps(res, "ocudu/ocudu-du")
    assert set(du) == {("pci", "0000:af:0a.0"), ("pci", "0000:af:0a.1"), ("vfs", "enp175s0f1"),
                       ("timing", "ptp4l-enp175s0f1"), ("timing", "phc2sys-enp175s0f1"), ("hugepages", "hugepages-1Gi")}
    assert du[("vfs", "enp175s0f1")]["vfs"][0] == {"mac": "00:11:22:33:44:55", "vlan": 564, "qos": 0, "spoofchk": False,
                                                    "trust": False, "driver": "vfio-pci"}
    t = du[("timing", "ptp4l-enp175s0f1")]               # where PTP runs, with what files, run by whom
    assert t["exe"] == "/home/three/linuxptp/ptp4l" and t["cwd"] == "/home/three/linuxptp" and t["phc"] == "ptp5"
    assert t["config_path"] == CFGF and t["config"] == PTP_CFG and t["unit"] == "tossi-anaf-ptp4l-enp175s0f1.service"
    assert du[("hugepages", "hugepages-1Gi")]["need"] == 4 and du[("hugepages", "hugepages-1Gi")]["pages"] == 24
    cu = _deps(res, "ocudu/ocudu-cu")
    assert set(cu) == {("nic", "eno1"), ("nic", "gnbaccess"), ("route", "192.168.152.0/24"),
                       ("sysctl", "net.ipv4.ip_forward")}
    assert cu[("nic", "gnbaccess")]["addrs"] == ["172.20.0.1/24"]
    assert cu[("nic", "gnbaccess")]["link"] == {"kind": "macvlan", "parent": "eno1", "mode": "bridge", "vlan": None}
    assert cu[("route", "192.168.152.0/24")]["gateway"] == "192.168.1.115"
    assert cu[("nic", "eno1")]["addrs"] == ["192.168.1.113/24"]     # it reaches the AMF 192.168.1.115 directly
    assert ("nic", "flannel.1") not in cu                            # the cluster's own network is not the CU's


def test_the_ptp_lock_is_perceived_from_ptp4l_itself(monkeypatch):
    _fresh(monkeypatch)
    f = {x["id"]: x for x in _survey(three(), three_cluster())["facts"]}
    assert f["ptp-lock:ptp4l-enp175s0f1"]["status"] == "ok"
    assert "locked — SLAVE, offset 1 ns" in f["ptp-lock:ptp4l-enp175s0f1"]["evidence"]
    assert "pmc" in f["ptp-lock:ptp4l-enp175s0f1"]["evidence"] and CFGF in f["ptp-lock:ptp4l-enp175s0f1"]["evidence"]
    assert f["ptp-lock:phc2sys-enp175s0f1"]["status"] == "ok" and "s2, offset 3 ns" in f["ptp-lock:phc2sys-enp175s0f1"]["evidence"]
    h = three(port_state="LISTENING")
    f = {x["id"]: x for x in _survey(h, three_cluster())["facts"]}
    assert f["ptp-lock:ptp4l-enp175s0f1"]["status"] == "fail" and f["ptp-lock:ptp4l-enp175s0f1"]["cause_measured"]
    assert any("-d 24" in c for c in h.cmds)                         # pmc asked on the domain ptp4l's own config sets


def test_nothing_is_recorded_until_the_stack_has_served_and_everything_works(monkeypatch):
    _fresh(monkeypatch)
    _survey(three(), three_cluster(), serving={"serving": False})
    _survey(three(), three_cluster(), serving={"serving": True, "since": time.time() - 10})
    assert not stackdeps.records("three")
    _survey(three(port_state="LISTENING"), three_cluster())            # PTP not locked: not a DU state worth keeping
    assert {r["workload"] for r in stackdeps.records("three")} == {"ocudu/ocudu-cu"}   # the CU does not need the clock
    res = _survey(three(), three_cluster())
    assert {r["workload"] for r in stackdeps.records("three")} == {"ocudu/ocudu-cu", "ocudu/ocudu-du"}
    assert all(r["learned"] for r in res["rows"])


def _wipe(h):
    """A reboot without boot units: the host macvlan, its route and forwarding gone, no VFs, no PTP, no hugepages."""
    del h.links["gnbaccess"]
    h.croutes, h.fwd, h.vfs, h.procs, h.hp = {}, "0", {"enp175s0f1": []}, [], {1048576: 0, 2048: 0}
    h.units = set()


def test_after_a_reboot_exactly_the_recorded_state_comes_back(monkeypatch):
    _fresh(monkeypatch)
    h, cl = three(), three_cluster()
    _survey(h, cl)                                                    # served: recorded
    _wipe(h)
    items = {(i["kind"], i["key"]): i for i in _survey(h, cl, serving={"serving": False})["items"]}
    bad = {k for k, i in items.items() if i["ok"] is False}
    assert bad == {("nic", "gnbaccess"), ("route", "192.168.152.0/24"), ("sysctl", "net.ipv4.ip_forward"),
                   ("vfs", "enp175s0f1"), ("pci", "0000:af:0a.0"), ("pci", "0000:af:0a.1"),
                   ("timing", "ptp4l-enp175s0f1"), ("timing", "phc2sys-enp175s0f1"), ("hugepages", "hugepages-1Gi")}
    assert all(items[k]["fixable"] for k in bad)
    ok, done, acted = stackdeps.restore(list(items.values()), h, apply_vfs(h))
    run = " ;; ".join(h.cmds)
    assert "ip link add gnbaccess link eno1 type macvlan mode bridge" in run
    assert "ip addr replace 172.20.0.1/24 dev gnbaccess" in run
    assert "ip route replace 192.168.152.0/24 via 192.168.1.115 dev eno1" in run
    assert "sysctl -w net.ipv4.ip_forward=1" in run and "echo 24 > /sys/kernel/mm/hugepages/hugepages-1048576kB" in run
    # PTP exactly as the operator ran it: no unit any more, so the recorded binary, directory and arguments
    assert ("systemd-run --unit=tossi-anaf-ptp4l-enp175s0f1 --working-directory=/home/three/linuxptp "
            "/home/three/linuxptp/ptp4l -i enp175s0f1 -m -H -2 -s -f configs/mod_c1_e810.cfg") in run
    order = [k for k, _, _ in acted]
    assert order.index("nic") < order.index("vfs") < order.index("hugepages") < order.index("timing")   # boot order
    after = _survey(h, cl, serving={"serving": False})["items"]
    assert all(i["ok"] for i in after), [i["evidence"] for i in after if not i["ok"]]


def test_a_ptp_config_file_that_was_lost_is_written_back_from_the_record(monkeypatch):
    _fresh(monkeypatch)
    h, cl = three(), three_cluster()
    _survey(h, cl)
    h.files, h.procs = {}, []                                       # /home wiped: the operator's cfg is gone too
    items = _survey(h, cl, serving={"serving": False})["items"]
    t = next(i for i in items if i["key"] == "ptp4l-enp175s0f1")
    assert t["ok"] is False and "config file" in t["evidence"] and t["fixable"]
    stackdeps.restore(items, h, apply_vfs(h))
    assert h.files[CFGF] == PTP_CFG and any(p["comm"] == "ptp4l" for p in h.procs)


def test_another_split_keeps_its_own_record_and_never_gets_the_7_2_ones(monkeypatch):
    """Split 8 on an N310 names an address, not VFs: it must not be held to (or 'restored' with) the 7.2 VFs and PTP;
    switching back to 7.2 uses the 7.2 record again."""
    _fresh(monkeypatch)
    h = three()
    h.links["enp175s0f0"] = _link(["192.168.20.1/24"], mtu=9000)
    _survey(h, three_cluster(DU_7_2))                                 # 7.2 served: recorded
    res = _survey(h, three_cluster(DU_8))                             # the operator switches to split 8
    du8 = _deps(res, "ocudu/ocudu-du")
    assert set(du8) == {("nic", "enp175s0f0"), ("hugepages", "hugepages-1Gi")}
    assert du8[("nic", "enp175s0f0")]["addrs"] == ["192.168.20.1/24"] and du8[("nic", "enp175s0f0")]["mtu"] == 9000
    fps = {r["fp"] for r in stackdeps.records("three") if r["workload"] == "ocudu/ocudu-du"}
    assert len(fps) == 2                                              # one record per configuration
    h.vfs, h.procs = {"enp175s0f1": []}, []                           # on split 8 the VFs and PTP may go
    items = _survey(h, three_cluster(DU_8))["items"]
    assert not [i for i in items if i["kind"] in ("vfs", "pci", "timing")]
    items = _survey(h, three_cluster(DU_7_2), serving={"serving": False})["items"]   # back to 7.2
    assert {i["kind"] for i in items if not i["ok"]} == {"vfs", "pci", "timing"}


def test_a_workload_scaled_to_0_is_stopped_on_purpose(monkeypatch):
    _fresh(monkeypatch)
    h = three()
    _survey(h, three_cluster())
    _wipe(h)
    res = _survey(h, three_cluster(du_replicas=0), serving={"serving": False})
    assert not [i for i in res["items"] if "ocudu/ocudu-du" in i["workloads"]]
    f = {x["id"]: x for x in res["facts"]}
    assert f["deps:ocudu/ocudu-du"]["status"] == "n/a" and "stopped on purpose" in f["deps:ocudu/ocudu-du"]["evidence"]
    assert "2 VF(s) on enp175s0f1" in f["deps:ocudu/ocudu-du"]["evidence"]    # what it needs to start, from its record


def test_while_kubernetes_is_still_down_the_records_say_what_to_put_back(monkeypatch):
    _fresh(monkeypatch)
    h, cl = three(), three_cluster()
    _survey(h, cl)
    _wipe(h)
    cl.down = True                                                    # right after the reboot: no API yet
    items = _survey(h, cl, serving={"serving": False})["items"]
    assert {(i["kind"], i["key"]) for i in items if not i["ok"]} >= {("vfs", "enp175s0f1"), ("timing", "ptp4l-enp175s0f1"),
                                                                       ("nic", "gnbaccess")}


def test_the_core_upf_on_five_depends_on_its_host_shims_and_the_ue_pool_route(monkeypatch):
    _fresh(monkeypatch)
    h = Host(links={"eno1": _link(["192.168.1.115/24"]),
                    "access": _link(["192.168.152.1/24"], kind="macvlan", parent="eno1", mode="bridge"),
                    "core": _link(["192.168.150.1/24"], kind="macvlan", parent="eno1", mode="bridge")},
             croutes={"192.168.64.0/19": [{"gateway": "192.168.150.3", "dev": "core"}]}, hp={1048576: 100})
    cl = Cluster("aether-5gc", {"upf": {"kind": "StatefulSet", "config": UPF, "annotations": {
        "k8s.v1.cni.cncf.io/networks": json.dumps([{"name": "access-net", "interface": "access", "ips": ["192.168.152.3/24"]},
                                                   {"name": "core-net", "interface": "core", "ips": ["192.168.150.3/24"]}])}},
        "amf": {"config": {"amfcfg.yaml": "sbi:\n  bindingIPv4: 0.0.0.0\n"}}},
        nads={"aether-5gc/access-net": {"type": "macvlan", "master": "eno1"},
              "aether-5gc/core-net": {"type": "macvlan", "master": "eno1"}}, node=("node1", "192.168.1.115"))
    res = _survey(h, cl, server="five")
    upf = _deps(res, "aether-5gc/upf")
    assert set(upf) == {("nic", "eno1"), ("nic", "access"), ("nic", "core"), ("route", "192.168.64.0/19"),
                        ("sysctl", "net.ipv4.ip_forward")}
    assert upf[("nic", "core")]["addrs"] == ["192.168.150.1/24"] and upf[("nic", "core")]["link"]["parent"] == "eno1"
    assert upf[("route", "192.168.64.0/19")]["gateway"] == "192.168.150.3"
    assert "aether-5gc/amf" not in {r["workload"] for r in res["rows"]}       # no host dependency: nothing to hold
    assert not [d for d in upf.values() if d["kind"] == "hugepages"]           # the host has pages; the UPF asks none


def test_a_workload_running_on_another_node_is_not_this_hosts(monkeypatch):
    _fresh(monkeypatch)
    cl = three_cluster()
    cl.w["ocudu-du"]["node"] = "node2"
    cl.node = ("node1", "192.168.1.113")
    assert "ocudu/ocudu-du" not in {r["workload"] for r in _survey(three(), cl)["rows"]}


def test_boot_persistence_comes_from_the_records(monkeypatch):
    from TossiANAF_core import ptp_persist
    _fresh(monkeypatch)
    h, cl = three(), three_cluster()
    res = _survey(h, cl)

    class Files:
        def __init__(self):
            self.cmds = []

        def __call__(self, c):
            self.cmds.append(c)
            if c == "ls /etc/systemd/system/":
                return "tossi-anaf-ptp4l-enp175s0f1.service tossi-anaf-phc2sys-enp175s0f1.service tossi-anaf-vfs-enp175s0f1.service " \
                       "tossi-anaf-ptp4l-enp175s0f0.service rke2-server.service"
            if "systemctl is-enabled rke2-server" in c:
                return "enabled\n|\nactive"
            if "is-enabled" in c:
                return "\n|\ninactive"
            return "@@OK"
    f = Files()
    persisted = []
    out = stackdeps.persist("three", res["rows"], f, lambda pf: persisted.append(pf) or f"{pf}: boot unit")
    assert persisted == ["enp175s0f1"]
    assert "tossi-anaf-ptp4l-enp175s0f1.service: enabled for boot" in out
    assert "rke2-server: starts after PTP locks (tossi-anaf-phc2sys-enp175s0f1.service)" in out
    assert "tossi-anaf-ptp4l-enp175s0f0.service: disabled at boot (no recorded dependency names it)" in out
    unit = next(c for c in f.cmds if "tossi-anaf-ptp4l-enp175s0f1.service" in c and "printf" in c)
    assert "ExecStart=/home/three/linuxptp/ptp4l -i enp175s0f1 -m -H -2 -s -f configs/mod_c1_e810.cfg" in unit
    assert not any("tossi-anaf-host-deps" in c for c in f.cmds)            # nothing was ever lost: the host keeps its own
    _wipe(h)
    stackdeps.restore(_survey(h, cl, serving={"serving": False})["items"], h, apply_vfs(h))
    f.cmds.clear()
    out = stackdeps.persist("three", _survey(h, cl)["rows"], f, lambda pf: f"{pf}: boot unit")
    script = next(c for c in f.cmds if "tossi-anaf-host-deps.sh" in c)
    assert "ip link show dev gnbaccess >/dev/null 2>&1 || ip link add gnbaccess link eno1 type macvlan mode bridge" in script
    assert "ip route replace 192.168.152.0/24 via 192.168.1.115 dev eno1" in script and "nr_hugepages" in script
    assert ptp_persist.unit_text  # the same unit writer as the operator's live daemons


def test_the_dependency_code_holds_no_site_value():
    src = open(os.path.join(os.path.dirname(__file__), "..", "src", "TossiANAF_core", "stackdeps.py")).read()
    for site in ("enp175", "eno1", "192.168", "172.20", "three", "five", "LiteON", "N310", "ofh", "ru_ofh", "ru_sdr",
                 "7.2", "linuxptp", "mod_c1"):
        assert site not in src, site


def test_a_break_while_an_idle_phone_still_counts_as_served_never_rewrites_the_record(monkeypatch):
    """Live 2026-10-22 04:30: 'core' went down on five; for 30 s the idle phone still counted as served and the record
    was rewritten without 'core' — the restore had nothing to put back."""
    _fresh(monkeypatch)
    h = Host(links={"eno1": _link(["192.168.1.115/24"]),
                    "core": _link(["192.168.150.1/24"], kind="macvlan", parent="eno1", mode="bridge")},
             croutes={"192.168.64.0/19": [{"gateway": "192.168.150.3", "dev": "core"}]})
    cl = Cluster("aether-5gc", {"upf": {"kind": "StatefulSet", "config": UPF, "annotations": {
        "k8s.v1.cni.cncf.io/networks": json.dumps([{"name": "core-net", "interface": "core", "ips": ["192.168.150.3/24"]}])}}},
        nads={"aether-5gc/core-net": {"type": "macvlan", "master": "eno1"}}, node=("node1", "192.168.1.115"))
    _survey(h, cl, server="five")
    assert ("nic", "core") in {(d["kind"], d["key"]) for d in stackdeps.records("five")[0]["deps"]}
    h.links["core"]["up"], h.croutes = False, {}                      # the break, still 'served'
    items = _survey(h, cl, server="five")["items"]
    assert {(d["kind"], d["key"]) for d in stackdeps.records("five")[0]["deps"]} >= {("nic", "core"),
                                                                                       ("route", "192.168.64.0/19")}
    bad = {(i["kind"], i["key"]) for i in items if i["ok"] is False}
    assert bad >= {("nic", "core"), ("route", "192.168.64.0/19")}
    stackdeps.restore(items, h, apply_vfs(h))
    assert h.links["core"]["up"] and h.croutes["192.168.64.0/19"] == [{"gateway": "192.168.150.3", "dev": "core"}]


def test_an_interface_that_broke_is_the_cause_of_what_runs_over_it():
    """Live 2026-10-22: with 'core' down TossiANAF repaired the missing UE-pool route first (a route cannot go over a down
    interface) instead of the interface; the record ties the route's next hop to the interface's subnet."""
    from TossiANAF_core import causality
    nic = {"id": "known-good:nic:core", "status": "fail", "owner": "infra", "dev": "core", "addrs": ["192.168.150.1/24"],
           "evidence": "link down", "cause_measured": True}
    route = {"id": "host-ue-pool-route", "status": "fail", "owner": "infra",
             "evidence": "route 192.168.64.0/19 -> none (expected via UPF N6 192.168.150.3)"}
    n6 = {"id": "host-upf-route-n6", "status": "fail", "owner": "infra", "dev": "core",
          "evidence": "no host interface holds an address in the UPF n6 subnet 192.168.150.0/24"}
    other = {"id": "host-ue-pool-nat", "status": "fail", "owner": "infra", "evidence": "MASQUERADE for 10.0.0.0/8 missing"}
    roots = {r["fact"]["id"]: r["explains"] for r in causality.analyze([nic, route, n6, other])["roots"]}
    assert set(roots["known-good:nic:core"]) >= {"host-ue-pool-route", "host-upf-route-n6"}
    assert "host-ue-pool-nat" in roots                                   # unrelated: its own root
