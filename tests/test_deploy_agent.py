# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The deploy agent: one command, idempotent, resumable, no model. A fake server (commands -> answers, with state) and a
fake NMS (its config API in memory) stand in for the real ones.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest  # noqa: E402

from deploy_agent import blueprint, cli, engine, nms, questions, subscribers  # noqa: E402

KEY, OPC = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"


def host_probe(nics=None, iommu=10, vfio="available unloaded", hp="", mem_kb=16 * 1048576, kernel="6.8.0", xsk="y",
               flags="sse4_2 vmx", default="eno1", extra=""):
    """What upf_modes.probe() reads from a host. nics: (name, driver, state, ipv4, totalvfs, numvfs, is_vf, uppers,
    ptp, carrier)."""
    nics = nics if nics is not None else [("eno1", "i40e", "up", 1, 0, 0, 0, 0, 0, "1")]
    out = [f"@@ARCH x86_64", f"@@KERNEL {kernel}", f"@@FLAGS {flags}", "@@CMDLINE quiet", f"@@IOMMU {iommu}",
           f"@@VFIO {vfio}", f"@@MEM {mem_kb}", f"@@XSK {xsk}", f"@@DEFAULT {default}"]
    out += [hp] if hp else ["@@HP 2048kB 0 0", "@@HP 1048576kB 0 0"]
    for i, (n, d, st, ip, tot, num, vf, up, ptp, car) in enumerate(nics):
        out.append(f"@@NIC {n} {d} {st} {ip} {tot} 0000:00:{i:02d}.0 {num} {vf} {up} {ptp} {car}")
    out += [x for x in extra.splitlines() if x.strip()]          # @@IF / @@DEFAULT6 lines: other kinds of servers
    return "\n".join(out) + "\n"


HOST = host_probe()


class Server:
    where = "a test server"
    """A server: `installed` grows as apply commands run; checks read it."""

    def __init__(self, cpus=8, mem_gb=32, fail=None, host=None):
        self.installed, self.cmds, self.fail, self.cpus, self.mem = set(), [], fail or set(), cpus, mem_gb
        self.host = host or HOST
        self.k8s = {"swap": "0", "lsmod": "loaded", "sysctl": "1", "ss": "0", "runtime": "containerd", "other": ""}

    def __call__(self, cmd, timeout=600):
        self.cmds.append(cmd)
        if "@@ARCH" in cmd:                                   # the user-plane host probe (upf_modes)
            return 0, self.host
        if cmd.startswith("swapon"):
            return 0, self.k8s["swap"] + "\n"
        if cmd.startswith("lsmod"):
            return 0, self.k8s["lsmod"] + "\n"
        if cmd.startswith("sysctl -n fs.inotify"):          # a set-up server's file-watch limits
            return 0, ("8192" if "instances" in cmd else "1048576") + "\n"
        if cmd.startswith("sysctl -n"):
            return 0, self.k8s["sysctl"] + "\n"
        if cmd.startswith("ss -Hltn"):
            return 0, self.k8s["ss"] + "\n"
        if cmd.startswith("ls -1 /etc/rancher"):                # an RKE2 / K3s installed here (preflight.kubeadm)
            return 0, self.k8s["other"]
        if cmd.startswith("command -v containerd"):
            return 0, self.k8s["runtime"] + "\n"
        if cmd == "id -u":
            return 0, "0\n"
        if cmd == "nproc":
            return 0, f"{self.cpus}\n"
        if "MemTotal" in cmd:
            return 0, f"{self.mem}\n"
        if cmd.startswith("df "):
            return 0, "200\n"
        if "route show default" in cmd:
            return 0, "eno1\n"
        if "/operstate" in cmd:
            return 0, "up\n"
        if cmd.startswith("ls /sys/class/net"):
            return 0, "eno1 eno2"
        m = re.match(r"check (\w+)", cmd)
        if m:
            return (0, "") if m.group(1) in self.installed else (1, "")
        m = re.match(r"apply (\w+)", cmd)
        if m:
            if m.group(1) in self.fail:
                return 1, "something broke\n"
            self.installed.add(m.group(1))
            return 0, "ok\n"
        m = re.match(r"undo (\w+)", cmd)
        if m:
            self.installed.discard(m.group(1))
            return 0, ""
        if cmd.startswith("health"):
            return 0, ""
        return 0, ""


class FakeNms(nms.Nms):
    def __init__(self):
        super().__init__("http://nms", "svc", "pw")
        self.db: dict[str, object] = {"/config/v1/inventory/gnb": [], "/config/v1/inventory/upf": []}
        self.writes: list[tuple] = []

    def _call(self, method, path, body=None):
        if path == "/login":
            return 200, {"token": "t"}
        if method == "GET":
            if path == "/api/subscriber":
                return 200, [{"ueId": k.rsplit("/", 1)[1], "plmnID": "00101"} for k in self.db if k.startswith("/api/subscriber/")]
            return (200, self.db[path]) if path in self.db else (404, {"error": "not found"})
        # the NMS's own check (configapi/validators.go FQDN_PATTERN): a UPF only by a full name
        if path == "/config/v1/inventory/upf" and not re.match(r"^([a-zA-Z0-9][a-zA-Z0-9-]+\.){2,}([a-zA-Z]{2,6})$",
                                                                  str((body or {}).get("hostname", ""))):
            return 400, {"error": f"invalid UPF hostname '{(body or {}).get('hostname')}'"}
        self.writes.append((method, path))
        if method == "DELETE" and path.startswith("/config/v1/inventory/gnb/"):
            name = path.rsplit("/", 1)[1]
            self.db["/config/v1/inventory/gnb"] = [g for g in self.db["/config/v1/inventory/gnb"] if g.get("name") != name]
        elif method == "DELETE":
            self.db.pop(path, None)
        elif path.startswith("/config/v1/inventory/"):
            self.db[path].append(body)
        else:
            self.db[path] = body
        return 200, None


def bp_with(**apply):
    bp = blueprint.load()
    bp["release"].update(dir="/opt/tossi-deploy", user="tossi")       # what ./tossi install sets
    for s in bp["steps"]:
        if s["name"] in ("kubernetes", "images", "core", "nef", "agents", "ran-agents", "nms"):
            key = s["name"].replace("-", "_")
            s["check"] = f"check {key}"
            if "present" in s:
                s["present"] = s["check"]          # the fake host: a cluster runs once kubernetes is installed
            s["apply"] = apply.get(s["name"], f"apply {key}")
            if s["name"] == "core":
                s["health"], s["undo"], s["wait_s"] = "health core", "undo core", 0
        if s["name"] == "upf-network":
            s["check"] = "check upfnet"
            s["apply"] = "apply upfnet"
    return bp


REPORTS: list = []


def deployer(bp, srv, fake=None, tmp=None):
    fake = fake or FakeNms()
    d = engine.Deployer(bp, srv, tmp or tempfile.mkdtemp(), nms_factory=lambda _bp: fake, say=lambda *_: None,
                        sleep=lambda s: None, report=lambda *a: REPORTS.append(a))
    return d, fake


SUB = {"imsi": "001010000000099", "key": KEY, "opc": OPC, "sqn": "000000000020", "source": "entered"}


def test_one_click_deploys_in_order_and_a_second_deploy_changes_nothing():
    srv = Server()
    d, fake = deployer(bp_with(), srv)
    r = d.apply([SUB])
    assert r["ok"] and r["changed"]
    applied = [c for c in srv.cmds if c.startswith("apply")]
    # the core's settings (PLMN, slice, subscribers through the NMS) before the extras: the NRF refuses an NF while
    # the NMS has no PLMN (live 2026-11-14: the NEF refused for 4 minutes)
    assert applied == ["apply kubernetes", "apply images", "apply core", "apply nms", "apply nef"]
    names = [x["name"] for x in d.bp["steps"]]
    assert names.index("network-config") < names.index("nef") and names.index("network-config") < names.index("mcx")
    assert any("base64 -d > /var/lib/tossi/deploy/upf-net.sh" in c for c in srv.cmds)     # the network plan, written
    assert any("systemctl enable tossi-upf-net.service" in c for c in srv.cmds)          # and kept at boot
    assert "apply ran_agents" not in srv.cmds                                     # no RAN: its agents are not wanted
    assert ("POST", "/api/subscriber/imsi-001010000000099") in fake.writes
    assert fake.db["/config/v1/network-slice/tossi-slice"]["slice-id"] == {"sst": "1", "sd": "010203"}
    assert fake.db["/config/v1/device-group/tossi-dg"]["imsis"] == ["001010000000099"]
    srv.cmds.clear(), fake.writes.clear()
    r2 = d.apply([])
    assert r2["ok"] and not r2["changed"]
    assert not [c for c in srv.cmds if c.startswith("apply")] and fake.writes == []      # nothing touched


def test_a_deploy_that_changes_nothing_keeps_the_time_of_the_one_that_did():
    # the agents start their investigations afresh after a deploy (#2): a second Deploy with nothing to do must not
    # look like one, or every open investigation loses its notebook for nothing
    srv, now = Server(), [1000.0]
    d, _ = deployer(bp_with(), srv)
    d.clock = lambda: now[0]
    assert d.apply([SUB])["changed"]
    assert d.state()["record"]["deployed_at"] == 1000.0
    now[0] = 5000.0
    assert not d.apply([])["changed"]
    assert d.state()["record"]["deployed_at"] == 1000.0               # nothing changed: still the first deploy's time


def test_a_step_with_no_command_stops_with_what_to_set_and_the_rerun_resumes_there():
    bp = bp_with()
    core = next(s for s in bp["steps"] if s["name"] == "core")
    core["apply"] = None
    srv = Server()
    d, _ = deployer(bp, srv)
    r = d.apply([])
    assert not r["ok"] and r["stopped_at"] == "core" and "steps.core.apply" in r["why"]
    core["apply"] = "apply core"
    d2, _ = deployer(bp, srv, tmp=d.dir)
    srv.cmds.clear()
    assert d2.apply([])["ok"]
    assert [c for c in srv.cmds if c.startswith("apply")] == ["apply core", "apply nms", "apply nef"]  # resumed


def test_a_failed_first_install_takes_back_what_it_put_in():
    srv = Server(fail={"nms"})
    d, _ = deployer(bp_with(), srv)
    r = d.apply([])
    assert not r["ok"] and r["stopped_at"] == "nms" and "something broke" in r["why"]
    assert "undo core" in srv.cmds and "core" not in srv.installed            # owned step removed again
    assert "kubernetes" in srv.installed                                     # the cluster is never taken down


def test_a_failed_upgrade_never_takes_down_what_ran_before():
    """Live 2026-11-13: a platform update re-applied the NMS and the agents (a new release), failed at its last step,
    and its rollback removed the NMS and the agents that had run for weeks. Only what is NEW in a run is taken back."""
    srv = Server()
    d, _ = deployer(bp_with(), srv)
    assert d.apply([])["ok"] and {"core", "nef", "nms"} <= srv.installed
    srv.installed -= {"core", "nms"}                  # a new release: core and nms are applied again ...
    srv.fail = {"nms"}                                # ... and the last one fails
    srv.cmds.clear()
    r = d.apply([])
    assert not r["ok"] and r["stopped_at"] == "nms"
    assert "apply core" in srv.cmds and not [c for c in srv.cmds if c.startswith("undo")]
    assert "core" in srv.installed and "nef" in srv.installed                 # still running


def test_an_optional_step_that_fails_is_said_and_the_rest_goes_on():
    bp = bp_with()
    nef = next(x for x in bp["steps"] if x["name"] == "nef")
    nef["optional"] = True
    srv = Server(fail={"nef"})
    d, _ = deployer(bp, srv)
    r = d.apply([])
    assert r["ok"] and "apply nms" in srv.cmds and "nms" in srv.installed           # the steps after it ran
    assert not [c for c in srv.cmds if c.startswith("undo")]                       # nothing taken back
    assert any(w.startswith("nef") or "nef" in w.lower() for w in d.state()["runs"][-1]["warnings"])
    assert "nef" not in d.state()["steps"]                                         # tried again next time
    srv.fail = set()
    d.apply([])
    assert "nef" in srv.installed


def test_the_ran_extras_are_optional_on_the_platform():
    import yaml as _y
    steps = {s["name"]: s for s in _y.safe_load(open(os.path.join(os.path.dirname(__file__), "..", "src",
                                                                  "deploy_agent", "defaults", "platform.yaml")))["steps"]}
    assert steps["ran-agent"].get("optional") and steps["ran-services"].get("optional")
    # the SMO deploy agent is an extra too (it only installs the agent; the SMO is deployed from the NMS), and its undo never
    # touches the SMO
    assert steps["smo-agent"].get("optional") and steps["smo-agent"].get("owned")
    assert "tossi-smo-agent-uninstall" in steps["smo-agent"]["undo"] and "smo" in steps["smo-agent"]["check"]
    # the SMO ops agent too, in folders of its own: a new ops agent never changes the deploy agent's fingerprint (and so never
    # restarts the deploy agent, maybe in the middle of an SMO deploy)
    assert steps["smo-ops-agent"].get("optional") and steps["smo-ops-agent"].get("owned")
    assert "tossi-smo-ops-agent-uninstall" in steps["smo-ops-agent"]["undo"] and "find smo-ops deps/smo-ops" in steps["smo-ops-agent"]["check"]
    assert "smo-ops" not in steps["smo-agent"]["check"].replace("find smo deps/smo", "")
    # the Near-RT RIC deploy agent the same way, in folders of its own (ric, deps/ric): it never changes the SMO agents' fingerprints, and its
    # undo removes the agent only, never a RIC
    assert steps["ric-agent"].get("optional") and steps["ric-agent"].get("owned")
    assert "tossi-ric-agent-uninstall" in steps["ric-agent"]["undo"] and "find ric deps/ric" in steps["ric-agent"]["check"]
    assert "tossi-ric-deploy" in steps["ric-agent"]["check"] and "tossi-ric-agent-install" in steps["ric-agent"]["apply"]
    assert "ric" not in steps["smo-agent"]["check"].replace("find smo deps/smo", "").replace("tossi-smo-deploy", "").replace("fingerprint", "")
    assert "ric" not in steps["smo-ops-agent"]["check"].replace("find smo-ops deps/smo-ops", "").replace("fingerprint", "")
    # the O1 integration agent the same way, in folders of its own (o1, deps/o1): it never changes the other agents' fingerprints, and its
    # undo removes the agent only, never a RAN it connected
    assert steps["o1-agent"].get("optional") and steps["o1-agent"].get("owned")
    assert "tossi-o1-agent-uninstall" in steps["o1-agent"]["undo"] and "find o1 deps/o1" in steps["o1-agent"]["check"]
    assert "tossi-o1-agent" in steps["o1-agent"]["check"] and "tossi-o1-agent-install" in steps["o1-agent"]["apply"]
    for other, own in (("smo-agent", "find smo deps/smo"), ("smo-ops-agent", "find smo-ops deps/smo-ops"), ("ric-agent", "find ric deps/ric")):
        assert "o1" not in steps[other]["check"].replace(own, "").replace("fingerprint", "").replace("tossi-smo-deploy", "").replace("tossi-smo-ops", "").replace("tossi-ric-deploy", "")
    assert not steps["nms"].get("optional") and not steps["agents"].get("optional")
    assert "images.yml" in steps["images"]["check"] and "images.yml" in steps["images"]["apply"]   # its list loads again


def test_an_optional_step_says_its_reason_not_its_heading():
    bp = bp_with()
    nef = next(x for x in bp["steps"] if x["name"] == "nef")
    nef["optional"] = True
    srv = Server(fail={"nef"})
    d, _ = deployer(bp, srv)
    d.apply([])
    w = d.state()["runs"][-1]["warnings"][0]
    assert not w.rstrip().endswith("failed:") and len(w.split(": ", 1)[1].strip()) > 0


def test_preflight_failure_changes_nothing_and_says_the_fix():
    srv = Server(cpus=2)
    d, fake = deployer(bp_with(), srv)
    r = d.apply([SUB])
    assert not r["ok"] and r["stopped_at"] == "preflight" and "cpus: found 2, needs 4" in r["why"]
    assert not [c for c in srv.cmds if c.startswith("apply")] and fake.writes == []


def test_an_existing_subscriber_is_never_overwritten():
    srv = Server()
    d, fake = deployer(bp_with(), srv)
    fake.db["/api/subscriber/imsi-001010000000099"] = {"ueId": "imsi-001010000000099"}
    d.apply([SUB])
    assert ("POST", "/api/subscriber/imsi-001010000000099") not in fake.writes
    assert d.state()["subscribers"] == []                     # not ours: destroy will not remove it


def test_keys_never_reach_logs_state_or_output(capsys):
    srv = Server()
    d, _ = deployer(bp_with(), srv)
    d.apply([SUB])
    d.destroy(dry=True)
    blob = json.dumps(d.state())
    for root, _, files in os.walk(d.dir):
        for f in files:
            if not f.startswith("backup-"):
                blob += open(os.path.join(root, f)).read()
    blob += capsys.readouterr().out + " ".join(srv.cmds)
    assert KEY not in blob and OPC not in blob


def test_destroy_lists_first_backs_up_privately_and_removes_only_its_own():
    srv = Server()
    d, fake = deployer(bp_with(), srv)
    fake.db["/api/subscriber/imsi-001010000000050"] = {"ueId": "imsi-001010000000050"}   # the operator's own
    d.apply([SUB])
    dry = d.destroy(dry=True)
    assert dry["dry"] and any("1 subscriber(s)" in w for w in dry["would_remove"])
    assert "core" in srv.installed                                    # a dry run removes nothing
    r = d.destroy(dry=False)
    assert r["ok"] and "core" not in srv.installed and "kubernetes" in srv.installed
    assert "/api/subscriber/imsi-001010000000099" not in fake.db
    assert "/api/subscriber/imsi-001010000000050" in fake.db           # not added by the deploy: kept
    bk = [f for f in os.listdir(d.dir) if f.startswith("backup-")]
    assert bk and stat.S_IMODE(os.stat(os.path.join(d.dir, bk[0])).st_mode) == 0o600


def test_one_deploy_at_a_time():
    srv = Server()
    d, _ = deployer(bp_with(), srv)
    with d._lock():
        with pytest.raises(engine.Busy):
            d.apply([])


def test_the_subscriber_question_batch_individual_sims_and_skip():
    pre = {"tossicore": {"label": "TossiCore test SIM", "imsi": "001010100000001", "key": KEY, "opc": OPC}}
    plmn = {"mcc": "001", "mnc": "01"}
    said: list[str] = []
    # 1) a batch: first IMSI, 100 SIMs, its keys; then 1 SIM with its own keys (a bad OPc first, then a good one)
    answers = iter(["1", "001010000000100", "100", "", "1", "001010000000001", "001010000000002"])
    secrets = iter([KEY, OPC, KEY, "nothex", KEY, OPC])
    spec = subscribers.ask(pre, plmn, ask=lambda _p: next(answers), secret=lambda _p: next(secrets), say=said.append)
    assert spec["blocks"][0]["count"] == 100 and [c["imsi"] for c in spec["custom"]] == ["001010000000002"]
    assert any("OPc must be 32 hex" in x for x in said) and not any(KEY in x or OPC in x for x in said)
    sims = subscribers.expand(spec)
    assert len(sims) == 101 and sims[0]["imsi"] == "001010000000002" and sims[-1]["imsi"] == "001010000000199"
    none = subscribers.ask(pre, plmn, ask=lambda _p: "", say=said.append)          # Enter = the last option: none
    assert subscribers.expand(none) == []

def test_a_site_file_overrides_only_what_it_names():
    with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
        fh.write("network:\n  plmn: {mcc: '404', mnc: '90'}\nupf: {mode: dpdk}\nsteps:\n  - {name: core, apply: 'helm x'}\n"
                 "release: {dir: /opt/tossi-deploy, user: tossi}\n")
    bp = blueprint.load(fh.name)
    assert bp["network"]["plmn"] == {"mcc": "404", "mnc": "90"} and bp["network"]["dnn"] == "internet"
    assert next(s for s in bp["steps"] if s["name"] == "core")["apply"] == "helm x"
    assert next(s for s in bp["steps"] if s["name"] == "core")["owned"] is True        # the rest of the step kept
    assert blueprint.validate(bp) == []
    bp["release"]["dir"] = None
    assert any("release.dir is not set" in e for e in blueprint.validate(bp))            # ./tossi install sets it
    bp["release"]["dir"] = "/opt/tossi-deploy"
    bp["network"]["slice"]["sd"] = "xyz"
    assert "network.slice.sd must be 6 hex digits" in blueprint.validate(bp)
    os.unlink(fh.name)



def test_the_blueprint_refuses_a_dnn_mtu_the_n3_tunnel_cannot_carry():
    """Live 2026-11-12: DNN MTU 1460 + 44 B GTP-U = 1504 > the 1500-byte N3 link: full-size packets were dropped.
    Ping and the speed test (clamped through the host) worked; downloads from the server and MCX sign-in stalled."""
    bp = blueprint.load()
    assert bp["network"]["mtu"] == 1400 and not any("network.mtu" in e for e in blueprint.validate(bp))
    for bad in (1460, 1500, 1000, None, "x"):
        bp["network"]["mtu"] = bad
        assert any("network.mtu must be 1280-1456" in e for e in blueprint.validate(bp)), bad
    bp["network"]["mtu"] = 1456                                                           # 1456 + 44 = 1500: fits
    assert not any("network.mtu" in e for e in blueprint.validate(bp))

def test_a_core_deployed_before_answers_were_kept_is_read_back_exactly_or_not_at_all():
    """Its record (PLMN, slice, UPF, data networks) and what the deploy wrote in the NMS (each DNN's QoS, the TAC) give
    the answers back, every data network with its own QoS; a part that cannot be read gives none, never a guess."""
    rec = {"plmn": "001/01", "slice": {"name": "tossi-slice"}, "upf_type": "bess", "upf_mode": "dpdk",
           "dnns": [{"dnn": "internet", "ue_pool": "172.250.0.0/16"}, {"dnn": "ims", "ue_pool": "172.251.0.0/16"}]}

    def dg(dnn, qci, arp, ul, dl):
        return {"ip-domain-expanded": {"dnn": dnn, "ue-dnn-qos": {"dnn-mbr-uplink": ul * 1_000_000,
                "dnn-mbr-downlink": dl * 1_000_000, "traffic-class": {"qci": qci, "arp": arp}}}}
    nms_db = {"/config/v1/device-group/tossi-dg": dg("internet", 9, 6, 2000, 10000),
              "/config/v1/device-group/tossi-dg-ims": dg("ims", 5, 1, 500, 500),
              "/config/v1/network-slice/tossi-slice": {"site-info": {"gNodeBs": [{"name": "tac-1", "tac": 1}]}}}
    a = engine.derived_answers(rec, nms_db.get, "tossi-dg")
    assert (a["plmn"], a["tac"], a["upf_type"], a["upf_mode"], a["dnn"], a["five_qi"]) == ("00101", 1, "bess", "dpdk", "internet", 9)
    assert a["dnns"] == [{"dnn": "internet", "ue_pool": "172.250.0.0/16", "five_qi": 9, "arp": 6, "ambr_ul_mbps": 2000, "ambr_dl_mbps": 10000},
                         {"dnn": "ims", "ue_pool": "172.251.0.0/16", "five_qi": 5, "arp": 1, "ambr_ul_mbps": 500, "ambr_dl_mbps": 500}]
    assert not questions.validate({**questions.defaults(), **a})                     # a deployable answer set
    gone = {k: v for k, v in nms_db.items() if not k.endswith("tossi-dg-ims")}
    assert engine.derived_answers(rec, gone.get, "tossi-dg") is None                  # a DNN's QoS unreadable
    assert engine.derived_answers({**rec, "upf_mode": "af_xdp"}, nms_db.get, "tossi-dg") is None   # gateway unknown
    assert engine.derived_answers({}, nms_db.get, "tossi-dg") is None


def test_a_deploy_never_drops_a_running_data_network_by_omission():
    """An older or stale form (one network only) or a file missing one would cut the phones on it off: refused unless
    named in remove_dnns (removed on purpose); nothing deployed, nothing to protect."""
    rec = {"dnns": [{"dnn": "internet"}, {"dnn": "ims"}]}
    only_internet = {"dnn": "internet", "dnns": [{"dnn": "internet"}]}
    assert engine.dropped_dnns(rec, only_internet) == ["ims"]
    assert "ims" in engine.dropped_says(["ims"])
    assert engine.dropped_dnns(rec, {**only_internet, "remove_dnns": ["ims"]}) == []
    assert engine.dropped_dnns(rec, {"dnns": [{"dnn": "internet"}, {"dnn": "ims"}, {"dnn": "iot"}]}) == []
    assert engine.dropped_dnns({"dnn": "internet"}, {"dnn": "internet"}) == []          # an older record: one DNN
    assert engine.dropped_dnns(None, only_internet) == [] and engine.dropped_dnns({}, only_internet) == []
    assert "remove_dnns" not in engine.kept_answers({**only_internet, "remove_dnns": ["ims"]})
    args = argparse.Namespace(answers=None, preset=None, subscribers=None, yes=True, plmn=None, upf_mode=None,
                              skip_subscribers=True)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(only_internet, fh)
    args.answers = fh.name

    class D:
        fp = "new"
        def state(self): return {"fingerprint": "old", "record": rec}
        def plan(self): return [{"status": "will-run"}]
        def deployed_answers(self): return None
    said: list[str] = []
    assert cli._answers(args, D(), None, said.append) is None and "ims" in said[-1]      # its settings unknown
    ims = {"dnn": "ims", "ue_pool": "172.251.0.0/16", "five_qi": 5, "arp": 1, "ambr_ul_mbps": 500, "ambr_dl_mbps": 500}
    D.deployed_answers = lambda self: {"dnns": [{"dnn": "internet"}, ims]}
    a = cli._answers(args, D(), None, said.append)                                      # known: kept as it runs
    assert [x["dnn"] for x in a["dnns"]] == ["internet", "ims"] and a["dnns"][1] == ims and "Kept as they run" in said[-1]
    kept, names, lost = engine.keep_running(only_internet, rec, {"dnns": [ims]})
    assert names == ["ims"] and lost == [] and kept["dnns"][-1] == ims


def test_a_namespace_the_release_does_not_deploy_into_is_refused():
    """The release deploys the core into tossi-core: a blueprint naming another is refused in words, never followed
    by half the steps (MCX and the checks there, the core here)."""
    bp = blueprint.load()
    assert not [e for e in blueprint.validate(bp) if "namespace" in e]
    bp["namespace"] = "my-core"
    assert any("namespace must be tossi-core" in e for e in blueprint.validate(bp))


def test_a_deploy_keeps_its_answers_without_the_subscribers():
    """The answers a deploy went through with are kept (the next deploy without answers makes the same core); the
    subscribers are not (they can carry SIM keys; the NMS keeps them)."""
    srv = Server()
    a = {**questions.defaults(), "upf_mode": "dpdk", "subscribers": {"custom": [{"imsi": "001010000000099", "key": KEY}]}}
    d = engine.Deployer(bp_with(), srv, tempfile.mkdtemp(), nms_factory=lambda _bp: FakeNms(), say=lambda *_: None,
                        sleep=lambda s: None, report=lambda *a: None, answers=a)
    assert d.apply([])["ok"]
    kept = engine.saved_answers(d.state())
    assert kept["upf_mode"] == "dpdk" and "subscribers" not in kept and KEY not in json.dumps(d.state())
    assert d.status()["answers"] == kept
    # a deploy that does not go through keeps nothing new
    d2 = engine.Deployer(bp_with(), Server(fail={"core"}), tempfile.mkdtemp(), nms_factory=lambda _bp: FakeNms(),
                         say=lambda *_: None, sleep=lambda s: None, report=lambda *a: None, answers=a)
    assert not d2.apply([])["ok"] and engine.saved_answers(d2.state()) is None


def test_a_redeploy_without_answers_makes_the_same_core_never_the_defaults():
    """No --answers and no one to ask: the answers kept from the last deploy; a core deployed before they were kept is
    refused (the defaults would deploy a different core); a new server takes the defaults; --answers still wins."""
    class D:
        fp = "new"
        def __init__(self, st): self.st = st
        def state(self): return self.st
        def plan(self): return [{"status": "will-run"}]
        def deployed_answers(self): return engine.saved_answers(self.st)     # read back: unreadable here
    args = argparse.Namespace(answers=None, preset=None, subscribers=None, yes=True, plmn=None, upf_mode=None,
                              skip_subscribers=False)
    said: list[str] = []
    kept = {**engine.kept_answers(questions.defaults()), "upf_mode": "dpdk", "dnn": "internet"}
    a = cli._answers(args, D({"fingerprint": "old", "record": {}, "answers": {"at": 1, "values": kept}}), None, said.append)
    assert a["upf_mode"] == "dpdk" and a["subscribers"] == {} and "the deployed core was made from" in said[-1]
    assert cli._answers(args, D({"fingerprint": "old", "record": {"upf_mode": "dpdk"}}), None, said.append) is None
    assert "--answers" in said[-1]
    assert cli._answers(args, D({}), None, said.append)["upf_mode"] == questions.defaults()["upf_mode"]
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump({"upf_mode": "af_xdp"}, fh)
    args.answers = fh.name
    assert cli._answers(args, D({"fingerprint": "old", "record": {}, "answers": {"at": 1, "values": kept}}),
                        None, said.append)["upf_mode"] == "af_xdp"


def test_the_cli_on_an_already_deployed_core_asks_nothing(monkeypatch, capsys):
    srv = Server()
    tmp = tempfile.mkdtemp()
    d, fake = deployer(bp_with(), srv, tmp=tmp)
    d.apply([])
    import copy
    b = bp_with()
    monkeypatch.setattr(cli.blueprint, "load", lambda _site=None, kind="core": copy.deepcopy(b))
    monkeypatch.setattr(cli.runner, "Local", lambda: srv)
    monkeypatch.setattr(cli.engine.nmsmod.Nms, "from_blueprint", classmethod(lambda cls, bp: fake))
    monkeypatch.setattr(cli.subscribers, "ask", lambda *a, **k: pytest.fail("asked on an already deployed core"))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    assert cli.main(["deploy", "--state-dir", tmp]) == 0
    assert "already deployed — nothing to do" in capsys.readouterr().out


def test_every_run_reaches_the_master_with_what_was_deployed_and_no_key():
    """The agents diagnose with it: which release, UPF mode and NIC, PLMN, slice — and how each step ended."""
    REPORTS.clear()
    d, _ = deployer(bp_with(), Server(fail={"nms"}))
    d.apply([SUB])
    started, ended = REPORTS[0], REPORTS[-1]
    assert started[2]["phase"] == "started" and ended[2]["phase"] == "ended" and ended[2]["ok"] is False
    dep = ended[2]["deployment"]
    assert dep["upf_mode"] == "af_packet" and dep["upf_nic"] == "eno1" and dep["plmn"] == "001/01"
    assert dep["slice"] == {"name": "tossi-slice", "sst": 1, "sd": "010203"} and ended[2]["stopped_at"] == "nms"
    assert {"step": "core", "result": "applied"} in ended[2]["steps"]
    assert KEY not in json.dumps(REPORTS) and OPC not in json.dumps(REPORTS)


def test_a_block_can_name_a_preset_and_its_keys_are_filled_in_here_never_sent():
    """The NMS sends {preset, first_imsi, count}: the keys come from the agent's own presets file, not the browser."""
    pre = blueprint.presets()["tossicore"]
    spec = {"blocks": [{"preset": "tossicore", "first_imsi": "001010100007487", "count": 3}]}
    assert subscribers.problems(spec, "00101") == []
    sims = subscribers.expand(spec)
    assert [s["imsi"] for s in sims] == ["001010100007487", "001010100007488", "001010100007489"]
    assert all(s["key"] == str(pre["key"]) and s["opc"] == str(pre["opc"]) for s in sims)
    assert subscribers.expand({"blocks": [{"preset": "oai", "count": 1}]})[0]["imsi"] == str(blueprint.presets()["oai"]["imsi"])
    assert subscribers.problems({"blocks": [{"preset": "nope", "count": 1}]}, "00101") == \
        [f"block 1: no preset 'nope' — one of: {', '.join(blueprint.presets())}"]


def test_the_lmf_gets_the_deployed_plmn_and_the_sites_cells():
    """The LMF registers at the NRF with the deployed PLMN; its cells come from the site file only (none by default),
    and a changed cell list is a new fingerprint: the next deploy rolls it out."""
    bp = blueprint.load()
    lmf = blueprint.release_vars(bp)["core"]["lmf"]
    pl = bp["network"]["plmn"]
    assert lmf == {"enabled": True, "cells": [], "plmns": [{"mcc": str(pl["mcc"]), "mnc": str(pl["mnc"])}]}
    before = blueprint.fingerprint(bp)
    cell = {"nrCellId": "000670000", "latitude": 28.61, "longitude": 77.21, "radius": 200, "pci": 1, "arfcn": 630048}
    bp["lmf"]["cells"] = [cell]
    assert blueprint.release_vars(bp)["core"]["lmf"]["cells"] == [cell]
    assert blueprint.fingerprint(bp) != before
    bp["lmf"]["enabled"] = False
    assert blueprint.release_vars(bp)["core"]["lmf"]["enabled"] is False
    bp["network"]["plmn"] = {}                      # no PLMN in the blueprint: the release's own default stays
    assert "plmns" not in blueprint.release_vars(bp)["core"]["lmf"]


def test_mcx_is_deployed_with_the_core_and_can_take_over_a_hand_run_server(tmp_path):
    """TossiCore MCX gets the deployed PLMN (its SIP domain) and the core's namespace, and nothing about a server (its
    address, node and data are found there); its Deployment is stamped with the fingerprint the step checks, and a
    change in how the release deploys it is a new fingerprint."""
    bp = blueprint.load()
    pl = bp["network"]["plmn"]
    assert blueprint.release_vars(bp)["mcx"] == {"enabled": True, "namespace": bp["namespace"],
                                                 "plmn": {"mcc": str(pl["mcc"]), "mnc": str(pl["mnc"])}}
    before = blueprint.fingerprint(bp)
    bp["mcx"]["enabled"] = False
    assert blueprint.release_vars(bp)["mcx"]["enabled"] is False
    assert blueprint.fingerprint(bp) != before
    bp["mcx"]["enabled"] = True
    step = next(s for s in bp["steps"] if s["name"] == "mcx")
    assert step["when"] == "mcx.enabled"
    bp["release"]["dir"] = "/rel"
    extra = {"fingerprint": "abc123def456", "state_dir": "/st", "release_vars": "{}"}
    apply = blueprint.render(step["apply"], bp, extra)
    assert """printf '{"mcx_blueprint":"%s"}' abc123def456 > /st/mcx-stamp.json""" in apply
    assert apply.endswith("tossi-mcx-install /st/release-vars.json /st/mcx-stamp.json")
    check = blueprint.render(step["check"], bp, extra)
    assert "jsonpath='{.metadata.annotations.tossi\\.org/blueprint}'" in check and check.endswith(" = abc123def456")
    # how the release deploys it (deps/mcx) is part of the release's digest, like deps/5gc
    (tmp_path / "deps" / "5gc").mkdir(parents=True)
    (tmp_path / "deps" / "mcx").mkdir()
    (tmp_path / "deps" / "5gc" / "core.yml").write_text("a")
    (tmp_path / "deps" / "mcx" / "mcx.yml").write_text("b")
    rel = {"release": {"dir": str(tmp_path)}}
    first = blueprint.release_files(rel)
    (tmp_path / "deps" / "mcx" / "mcx.yml").write_text("c")
    assert first and blueprint.release_files(rel) != first


def test_the_core_gets_the_answers_in_the_releases_own_settings():
    """The release's playbooks get the user plane and the UE pool in their own names; PLMN, slice and subscribers go
    to the NMS instead (the network functions take their configuration from it). The one exception: the NWDAF's slice
    and the PDU sessions it is sized for (the SIMs deployed, else the UE pool's addresses)."""
    bp = blueprint.load()
    bp["network"]["ue_pool"], bp["upf"]["mode"] = "172.250.0.0/16", "af_xdp"
    core = blueprint.release_vars(bp)["core"]
    assert core["upf"] == {"type": "eupf", "eupf": {"attach": "native"},
                           "default_upf": {"ue_ip_pool": "172.250.0.0/16",
                                           "ip": {"access": "192.168.252.3", "core": "192.168.250.3"}},
                           "access_subnet": "192.168.252.1/24", "core_subnet": "192.168.250.1/24",
                           "ue_pools": ["172.250.0.0/16"]}
    sl = bp["network"]["slice"]
    assert core["nwdaf"] == {"slices": [{"sst": sl["sst"], "sd": str(sl["sd"]).lower(), "capacity": 65534}],
                             "upf": True}     # the user plane's usage per slice: always collected
    bp["network"]["sims"] = 89
    assert blueprint.release_vars(bp)["core"]["nwdaf"]["slices"][0]["capacity"] == 89
    bp["upf"].update(mode="dpdk", nic="enp1s0f0")
    core = blueprint.release_vars(bp)["core"]
    pl = bp["network"]["plmn"]
    assert core["upf"] == {"type": "bess", "mode": "dpdk",
                           "default_upf": {"ue_ip_pool": "172.250.0.0/16",
                                           "ip": {"access": "192.168.252.3", "core": "192.168.250.3"}},
                           "access_subnet": "192.168.252.1/24", "core_subnet": "192.168.250.1/24",
                           "ue_pools": ["172.250.0.0/16"],
                           # NRF registration + Nupf_EventExposure (the NWDAF's user-plane usage): always on
                           "nrf": {"enable": True, "plmns": [{"mcc": str(pl["mcc"]), "mnc": str(pl["mnc"])}],
                                   "slices": [{"sst": sl["sst"], "sd": str(sl["sd"]).lower(),
                                               "dnns": [d["dnn"] for d in blueprint.dnns(bp)]}]},
                           "nupf": {"enable": True}}
    assert core["data_iface"] == "enp1s0f0"
    d, _ = deployer(bp_with(), Server())
    cmd = d._cmd(next(s for s in d.bp["steps"] if s["name"] == "core")["apply"].replace("apply core", "x {release_vars}"))
    assert '"ue_ip_pool"' in cmd


def test_the_nms_gets_one_fixed_address_kept_at_boot_and_taken_back_on_destroy():
    bp = bp_with()
    d, _ = deployer(bp, Server())
    assert not d._wanted(next(s for s in bp["steps"] if s["name"] == "nms-address"))        # empty: the server's own
    d.bp["nms"]["address"] = "192.0.2.50"
    step = next(s for s in d.bp["steps"] if s["name"] == "nms-address")
    assert d._wanted(step)
    setup, undo, check = d._cmd(step["apply"]), d._cmd(step["undo"]), d._cmd(step["check"])
    assert "systemctl enable tossi-nms-address.service" in setup and "base64 -d" in setup
    import base64
    script = base64.b64decode(setup.split("echo ")[1].split(" |")[0]).decode()
    assert "ip addr add 192.0.2.50/32" in script and "exit 0" in script                     # idempotent
    assert "ip addr del 192.0.2.50/32" in undo and " 192.0.2.50/" in check and "{" in check


def test_a_deploy_to_another_server_runs_the_releases_playbooks_here_and_checks_there(monkeypatch):
    """Deploying TossiCore to five from the host: the release's playbooks (`on: host`) run on the deploy agent's server,
    which reaches five itself; checks, the UPF network and the record run on five; the master is told what runs where."""
    told = []
    monkeypatch.setattr(engine.reportmod, "deployed",
                        lambda server, stack, on, this_host=False: told.append((server, stack, on, this_host)) or "")
    five, host = Server(), Server()
    bp = blueprint.for_target(bp_with(), {"name": "five", "address": "192.0.2.15", "user": "five", "port": 22})
    bp["nms"]["remote_cores"] = True                    # the machinery, for when the NMS is reachable from there
    assert bp["target"]["ssh"] == "five@192.0.2.15" and bp["nms"]["url"] == "http://127.0.0.1:5000"
    d = engine.Deployer(bp, five, tempfile.mkdtemp(), nms_factory=lambda _bp: FakeNms(), say=lambda *_: None,
                        sleep=lambda s: None, report=lambda *a: None, host_run=host)
    r = d.apply([])
    assert r["ok"], r
    assert [c for c in host.cmds if c.startswith("apply")] == ["apply kubernetes", "apply images", "apply core",
                                                                "apply nms", "apply nef"]
    assert [c for c in five.cmds if c.startswith("apply")] == []                # every release step runs on the host
    assert any(c.startswith("check core") for c in five.cmds)                      # its state is read on five
    assert any("create configmap tossi-deploy" in c and "base64 -d" in c for c in five.cmds)   # the record, inline
    assert told == [("five", "tossicore", True, False)]                 # five, not this host
    d.destroy(dry=False)
    assert told[-1] == ("five", "tossicore", False, False)


def test_one_nms_configures_every_core_wherever_it_runs():
    """One NMS: a core has no NMS of its own; the operator's TOSSI NMS is where its settings and subscribers are
    written, on this server or another."""
    host = {"name": "one", "address": "192.0.2.11", "host": True}
    five = {"name": "five", "address": "192.0.2.15", "user": "five", "port": 22}
    assert blueprint.for_target(blueprint.load(), host)["nms"]["url"] == "http://127.0.0.1:5000"
    assert blueprint.for_target(blueprint.load(), five)["nms"]["url"] == "http://127.0.0.1:5000"
    assert blueprint.for_target(blueprint.load(kind="platform"), host)["nms"]["url"] == "http://127.0.0.1:5000"


def test_a_core_on_another_server_is_refused_until_the_nms_is_reachable_from_there():
    five = {"name": "five", "address": "192.0.2.15", "user": "five", "port": 22}
    bp = blueprint.for_target(blueprint.load(), five)
    assert any("another server is not ready yet" in e for e in blueprint.validate(bp))
    bp["nms"]["remote_cores"] = True
    assert not any("another server" in e for e in blueprint.validate(bp))
    assert not any("another server" in e for e in blueprint.validate(blueprint.load()))      # this server: fine


def test_the_platform_installs_nms_and_agents_with_no_user_plane_checks():
    bp = blueprint.load(kind="platform")
    assert [s["name"] for s in bp["steps"]] == ["target", "kubernetes", "images", "agent-control", "nms", "nms-address", "monitoring", "agents", "ran-agent",
                                               "ran-services", "smo-agent", "smo-ops-agent", "ric-agent", "o1-agent", "learning"]
    from deploy_agent import preflight
    names = [c["name"] for c in preflight.run(bp, Server())]
    assert not any(n.startswith("upf") or n == "earlier core's host network" for n in names)


def test_a_long_step_shows_each_ansible_task_as_it_runs_and_logs_every_line():
    """The CLI shows what a long step is doing (the task Ansible is on); the step's log is written as it runs."""
    class Streaming(Server):
        def __call__(self, cmd, timeout=600, on_line=None):
            if on_line and cmd == "apply kubernetes":
                for line in ("TASK [kubeadm : kernel modules at boot (sctp is the AMF N2)] ***", "ok: [node1]",
                             "TASK [kubeadm : kubeadm init] ***", "TASK [core : set_fact] ***", "ok: [node1]",
                             "TASK [core : fail when helm is unavailable] ***", "skipping: [node1]",
                             "TASK [core : running and ready] ***",
                             "ok: [node1] => (item=mongodb)", "changed: [node1] => (item=nrf)",
                             "skipping: [node1] => (item=amf)"):
                    on_line(line)
            return super().__call__(cmd, timeout)
    bp = blueprint.load(kind="platform")
    bp["nms"]["address"] = ""
    for s in bp["steps"]:
        s.update(check=f"check {s['name']}", apply=f"apply {s['name']}")
        s.pop("undo", None)
    seen, d, srv = [], tempfile.mkdtemp(), Streaming()
    dep = engine.Deployer(bp, srv, d, say=lambda *_: None, sleep=lambda s: None, report=lambda *a: None,
                          host_run=srv, progress=lambda title, task: seen.append((title, task)))
    assert dep.apply([])["ok"]
    assert ("Kubernetes", "kernel modules at boot") in seen and ("Kubernetes", "kubeadm init") in seen
    # a loop shows each item as it is done; a skipped one is not shown
    items = [t for _, t in seen if t.startswith("running and ready")]
    assert items == ["running and ready", "running and ready: mongodb", "running and ready: nrf"]
    # an unnamed task (Ansible shows its module) is not shown; a skipped one is shown, then taken back
    tasks = [t for _, t in seen]
    assert "set_fact" not in tasks and tasks[tasks.index("fail when helm is unavailable") + 1] == ""
    logs = os.path.join(d, "logs")
    log = open(os.path.join(logs, next(f for f in sorted(os.listdir(logs)) if f.endswith("-kubernetes.log")))).read()
    assert "ok: [node1]" in log and "TASK [kubeadm : kubeadm init]" in log


def test_off_a_terminal_every_task_is_a_line_and_a_step_ends_with_its_time():
    import io
    from deploy_agent import cli
    out = io.StringIO()
    say = cli._Steps(out)
    say("  Kubernetes …")
    say.progress("Kubernetes", "kubeadm init")
    say.progress("Images", "not this step")
    say("  Kubernetes: done")
    lines = out.getvalue().splitlines()
    assert lines[0] == "  Kubernetes …" and lines[1] == "      kubeadm init"
    assert lines[2].startswith("  Kubernetes: done · ") and len(lines) == 3


def test_a_failed_loop_names_its_first_failed_item_with_its_own_output():
    """Ansible prints a loop's failure as `failed: [h] (item=x) => {..}` (no colon before =>); the items after the first
    often failed only because of it, so the first one's output is the reason."""
    first = {"msg": "non-zero return code", "rc": 1,
             "stdout_lines": ["statefulset.apps/mongodb in tossi-core: it cannot start", "  mongodb-0 0/1 ImagePullBackOff"]}
    after = {"msg": "non-zero return code", "rc": 1, "stdout_lines": ["deployment.apps/amf not waited for: mongodb could not start first"]}
    out = "\n".join([
        "TASK [core : the core's workloads] ***", "ok: [node1]",
        "TASK [core : running and ready] ***",
        "failed: [node1] (item=mongodb) => " + json.dumps(first),
        "failed: [node1] (item=amf) => " + json.dumps(after),
        "PLAY RECAP ***", "node1 : ok=3 changed=0 unreachable=0 failed=1"])
    why = engine._reason(out, 2)
    assert "mongodb in tossi-core: it cannot start" in why and "ImagePullBackOff" in why and "not waited for" not in why
    # a single task's failure is still read as before; an earlier task's failure is not taken for the last one's
    fatal = "fatal: [node1]: FAILED! => " + json.dumps({"msg": "the chart could not be found"})
    assert engine._reason("TASK [core : a] ***\n" + "failed: [node1] (item=x) => " + json.dumps(after)
                          + "\nTASK [core : b] ***\n" + fatal, 2) == "the chart could not be found"
    assert engine._reason("make: *** [Makefile:9: x] Error 2", 2) == "exit 2: make: *** [Makefile:9: x] Error 2"


def test_the_upf_goes_to_the_nms_by_its_full_cluster_name_in_the_inventory_and_the_slice():
    """The NMS refuses a bare `upf` (it wants an FQDN); the slice must name the UPF exactly as the inventory does."""
    fake, bp = FakeNms(), blueprint.load()
    nms.seed(fake, bp, [])
    host = "upf.tossi-core.svc.cluster.local"
    assert [u["hostname"] for u in fake.db["/config/v1/inventory/upf"]] == [host]
    slices = [v for k, v in fake.db.items() if k.startswith("/config/v1/network-slice/")]
    assert slices and all(v["site-info"]["upf"]["upf-name"] == host for v in slices)
    bp["network"]["upf"]["name"] = "upf.core.example.net"                # a full name is kept as it is
    assert nms.desired(bp, [])["upf"]["hostname"] == "upf.core.example.net"


def test_the_master_is_told_which_server_got_the_core_and_a_refusal_is_said(monkeypatch):
    import http.server
    import threading
    from deploy_agent import report
    got, answer = [], {"ok": True}

    class Master(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            b = json.dumps(answer).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), Master)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("TOSSIANAF_MASTER_URL", f"http://127.0.0.1:{srv.server_address[1]}")
    try:
        assert report.deployed("host", "tossicore", True, this_host=True) == ""
        assert got[-1] == {"server": "", "stack": "tossicore", "deployed": True, "self": True}
        assert report.deployed("192-168-1-113", "tossicore", True) == ""
        assert got[-1]["server"] == "192-168-1-113" and got[-1]["self"] is False
        said: list[str] = []
        bp = blueprint.load()
        bp["target"] = {"name": "host", "server": "host"}                  # the core on the TossiANAF host itself
        engine.Deployer(bp, Server(), tempfile.mkdtemp(), say=said.append)._tell_agents(True)
        assert got[-1]["self"] is True and got[-1]["server"] == "" and not said
        answer.update(ok=False, error="nine is not a server TossiANAF reaches")
        bp["target"] = {"name": "nine", "server": "nine"}
        engine.Deployer(bp, Server(), tempfile.mkdtemp(), say=said.append)._tell_agents(True)
        assert got[-1]["server"] == "nine" and any("not a server TossiANAF reaches" in x and "Servers page" in x for x in said)
    finally:
        srv.shutdown()
    monkeypatch.setenv("TOSSIANAF_MASTER_URL", "http://127.0.0.1:9")      # nothing there: said, never raised
    assert "did not answer" in report.deployed("host", "tossicore", True, this_host=True)


def test_a_newly_pinned_image_makes_the_next_deploy_roll_the_core_out():
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "release.yaml"), "w") as fh:
        fh.write("release:\n  version: 0.1.0-dev\n  images:\n    upf_pfcp: docker.io/tossi/upf-pfcp:2.6.3-a\n")
    bp = blueprint.load()
    bp["release"]["dir"] = d
    before = blueprint.fingerprint(bp)
    assert blueprint.release_images(bp) == {"upf_pfcp": "docker.io/tossi/upf-pfcp:2.6.3-a"}
    with open(os.path.join(d, "release.yaml"), "w") as fh:
        fh.write("release:\n  version: 0.1.0-dev\n  images:\n    upf_pfcp: docker.io/tossi/upf-pfcp:2.6.3-b\n")
    assert blueprint.fingerprint(bp) != before
    bp["release"]["dir"] = os.path.join(d, "gone")                  # no release file: still a fingerprint
    assert blueprint.release_images(bp) == {} and blueprint.fingerprint(bp)


class OldCoreNms(FakeNms):
    """The NMS a core had before one NMS (its webui): subscribers in the NMS's own read format, and its device group."""
    def __init__(self, subs):
        super().__init__()
        self.subs = subs
        self.db["/config/v1/device-group/tossi-dg"] = {"group-name": "tossi-dg", "imsis": [i for i, _, _ in subs]}

    def _call(self, method, path, body=None):
        if method == "GET" and path == "/api/subscriber":
            return 200, [{"ueId": f"imsi-{i}", "plmnID": "00101"} for i, _, _ in self.subs]
        if method == "GET" and path.startswith("/api/subscriber/imsi-"):
            i = path.rsplit("-", 1)[1]
            k, o = next((k, o) for x, k, o in self.subs if x == i)
            return 200, {"ueId": f"imsi-{i}", "AuthenticationSubscription": {
                "permanentKey": {"permanentKeyValue": k}, "opc": {"opcValue": o}, "sequenceNumber": "000000000021"}}
        return super()._call(method, path, body)


def test_switching_to_one_nms_moves_the_cores_subscribers_with_their_keys_and_keeps_them_in_the_device_group():
    old = OldCoreNms([("001010100007487", KEY, OPC), ("001010100007488", KEY, OPC)])
    new = FakeNms()
    moved, keep = nms.carry(old, new, "tossi-dg")
    assert len(moved) == 2 and keep == ["001010100007487", "001010100007488"]
    body = new.db["/api/subscriber/imsi-001010100007487"]
    assert body["key"] == KEY and body["opc"] == OPC and body["sequenceNumber"] == "000000000021"
    assert KEY not in " ".join(moved) and OPC not in " ".join(moved)            # what is said never holds a key
    assert nms.carry(old, new, "tossi-dg")[0] == []                              # once: they are here now
    nms.seed(new, blueprint.load(), [], keep_imsis=keep)
    assert new.db["/config/v1/device-group/tossi-dg"]["imsis"] == ["001010100007487", "001010100007488"]


def test_with_no_earlier_core_nms_there_is_nothing_to_move():
    class Gone(FakeNms):
        def login(self):
            raise nms.NmsError("the NMS at http://127.0.0.1:5002 does not answer: connection refused")
    d = engine.Deployer(blueprint.load(), Server(), tempfile.mkdtemp(), nms_factory=lambda bp: Gone()
                        if bp["nms"]["url"].endswith(":5002") else FakeNms(), say=lambda *_: None)
    assert d._carry() == ([], [])


def test_a_release_that_deploys_the_core_differently_rolls_it_out_on_the_next_deploy():
    d = tempfile.mkdtemp()
    os.makedirs(os.path.join(d, "deps", "5gc", "roles"))
    f = os.path.join(d, "deps", "5gc", "roles", "values.yaml")
    with open(f, "w") as fh:
        fh.write("webui: {deploy: true}\n")
    bp = blueprint.load()
    bp["release"]["dir"] = d
    before = blueprint.fingerprint(bp)
    with open(f, "w") as fh:
        fh.write("webui: {deploy: false}\n")
    assert blueprint.fingerprint(bp) != before


def test_no_gnodeb_is_configured_only_the_tracking_area_and_leftover_records_go():
    """A gNodeB is never configured: the TAC is kept as one record named after it (TossiCore's AMF reads its TAC from
    the slice's gNB records); records no slice uses (added by hand, or an earlier name) are removed."""
    fake = FakeNms()
    fake.db["/config/v1/inventory/gnb"] = [{"name": "gnb-1", "tac": 1}, {"name": "HI", "tac": 1010},
                                           {"name": "gnb1", "tac": 1}]
    bp = blueprint.load()
    said = nms.seed(fake, bp, [])
    assert [g["name"] for g in fake.db["/config/v1/inventory/gnb"]] == ["tac-1"]
    sl = fake.db[f"/config/v1/network-slice/{bp['network']['slice']['name']}"]
    assert sl["site-info"]["gNodeBs"] == [{"name": "tac-1", "tac": 1}]
    assert "tracking area TAC 1 set" in said and sum("removed (no slice uses it)" in x for x in said) == 3
    assert not [x for x in nms.seed(fake, bp, []) if "removed" in x or "tracking area" in x]   # once


def test_a_running_cluster_missing_a_new_setting_is_upgraded_not_refused_as_a_fresh_install():
    """The Kubernetes step's check also asks for settings a newer release adds; its `present` probe says a cluster
    runs. A cluster that runs but lacks the new setting is configured again, never refused for its ports in use."""
    bp = blueprint.load(kind="platform")
    k8s = next(s for s in bp["steps"] if s["name"] == "kubernetes")
    assert "get nodes" in k8s["present"] and "iptablesMarkMask" in k8s["check"]
    ran = []

    class Runs(Server):
        def __call__(self, cmd, timeout=600, on_line=None):
            ran.append(cmd)
            if cmd == "present k8s":
                return 0, ""
            return super().__call__(cmd, timeout)
    for s in bp["steps"]:
        s.update(check=f"check {s['name']}", apply=f"apply {s['name']}")
        s.pop("undo", None)
    k8s = next(s for s in bp["steps"] if s["name"] == "kubernetes")
    k8s["present"] = "present k8s"
    bp["nms"]["address"] = ""
    d = engine.Deployer(bp, Runs(), tempfile.mkdtemp(), say=lambda *_: None, sleep=lambda s: None,
                        report=lambda *a: None, host_run=Runs())
    pre, stop = d._preflight("t")
    assert "present k8s" in ran and not any("port" in str(c.get("why", "")) for c in pre if not c["ok"])


def test_the_user_plane_is_bess_in_four_modes_or_the_eupf():
    """Operator 2026-10-29: 'either eUPF or normal UPF (four modes)'. Before the type was asked, AF_XDP meant the
    eUPF — a request without a type keeps that meaning."""
    from deploy_agent import blueprint as b
    assert b.release_upf({"type": "bess", "mode": "af_xdp"}) == {"type": "bess", "mode": "af_xdp"}
    assert b.release_upf({"type": "bess", "mode": "cndp"}) == {"type": "bess", "mode": "cndp"}
    assert b.release_upf({"type": "eupf", "mode": "af_xdp"}) == {"type": "eupf", "eupf": {"attach": "native"}}
    assert b.release_upf({"type": "eupf", "mode": "af_packet"}) == {"type": "eupf", "eupf": {"attach": "generic"}}
    assert b.upf_type({"mode": "af_xdp"}) == "eupf" and b.upf_type({"mode": "dpdk"}) == "bess"   # older requests
    rv = b.release_vars({"upf": {"type": "bess", "mode": "af_xdp", "ports": ["enp1s0f0", "enp1s0f1"]},
                         "network": {"ue_pool": "172.250.0.0/16"}})
    assert rv["core"]["upf"]["access_iface"] == "enp1s0f0" and rv["core"]["upf"]["core_iface"] == "enp1s0f1"
    # no PLMN or DNN given: the NRF part stays off (the UPF would refuse to start with an empty one)
    assert rv["core"]["upf"]["nrf"]["enable"] is False and rv["core"]["upf"]["nupf"] == {"enable": False}


def test_a_user_plane_the_release_cannot_run_is_refused_in_words(tmp_path):
    from deploy_agent import blueprint as b
    (tmp_path / "release.yaml").write_text("release:\n  images:\n    upf_bess: x\n")

    def errs(upf):
        return " | ".join(e for e in b.validate({"upf": upf, "release": {"dir": str(tmp_path)}}) if "upf" in e.lower())
    assert "eUPF runs XDP" in errs({"type": "eupf", "mode": "dpdk"})
    # a release that does not declare its UPF image's modes: the three images ran before CNDP was compiled in
    assert "does not run cndp (release.yaml upf_modes: af_packet, af_xdp, dpdk)" in errs({"type": "bess", "mode": "cndp"})
    (tmp_path / "release.yaml").write_text("release:\n  upf_modes: [af_packet, af_xdp, dpdk, cndp]\n"
                                           "  images:\n    upf_bess: x\n")
    assert errs({"type": "bess", "mode": "cndp"}) == ""                                # one image, every mode
    assert errs({"type": "bess", "mode": "af_xdp"}) == "" and errs({"type": "eupf", "mode": "af_packet"}) == ""
    assert "upf.type must be" in errs({"type": "vpp", "mode": "af_packet"})


def test_the_core_gets_the_ports_this_servers_host_plan_chose():
    """Whatever server: DPDK's VFs are on the PF the host plan picked (the chart's SR-IOV pool = core.data_iface); the
    whole NICs of AF_XDP / CNDP are access and core — from the engine's "a,b" string as well as from a list."""
    bp = blueprint.load()
    bp["upf"].update(type="bess", mode="dpdk", ports="ens5f1:vf0,ens5f1:vf1")
    assert blueprint.release_vars(bp)["core"]["data_iface"] == "ens5f1"
    bp["upf"].update(mode="af_xdp", ports="ens6,ens7")
    up = blueprint.release_vars(bp)["core"]["upf"]
    assert (up["access_iface"], up["core_iface"]) == ("ens6", "ens7")
    bp["upf"].update(mode="cndp", ports=["ens6", "ens7"])
    assert blueprint.release_vars(bp)["core"]["upf"]["core_iface"] == "ens7"
    bp["upf"].update(mode="af_packet", ports="ens3:access,ens3:core")
    assert "data_iface" not in blueprint.release_vars(bp)["core"]


def test_whole_port_bess_gets_its_gateways_mac_and_nothing_else_does():
    """Live 2026-11-11: AF_XDP and CNDP had no internet — BESS reads every frame on its whole ports, the gateways' ARP
    replies too, so the UPF pod never learned the gateways' MAC. The host plan measured it; the core is given it for
    whole-port BESS only, and only when it is a MAC."""
    mac = "3c:ec:ef:be:35:f5"
    for mode in ("af_xdp", "cndp"):
        bp = blueprint.load()
        bp["upf"].update(type="bess", mode=mode, ports="ens6,ens7", gateway_mac=mac.upper())
        assert blueprint.release_vars(bp)["core"]["upf"]["gateway_mac"] == mac, mode
    for upf in ({"type": "bess", "mode": "dpdk", "ports": "ens5f1:vf0,ens5f1:vf1"},
                {"type": "bess", "mode": "af_packet", "ports": "eno1:access,eno1:core"},
                {"type": "eupf", "mode": "af_xdp", "ports": "ens6,ens7"},                 # the eUPF passes ARP on
                {"type": "bess", "mode": "af_xdp", "ports": "ens6,ens7", "gateway_mac": "not-a-mac"},
                {"type": "bess", "mode": "af_xdp", "ports": "ens6,ens7"}):              # a router: none measured
        bp = blueprint.load()
        bp["upf"].update(**upf)
        assert "gateway_mac" not in blueprint.release_vars(bp)["core"]["upf"], upf


def test_the_gateways_mac_reaches_the_core_when_the_host_network_is_already_in_place(monkeypatch):
    """Live 2026-11-11: an AF_XDP redeploy found the host network as planned and skipped it — and with it the step that
    gave the core the gateways' MAC: the UPF pod pinned nothing, no internet. Every path gives it now."""
    import hashlib
    from deploy_agent import netplan, upf_modes as um
    srv = Server(host=host_probe())
    d, _ = deployer(bp_with(), srv)
    plan = {"ok": True, "kind": "pf", "ports": ["p0", "p3"], "upf_gateway_mac": "3c:ec:ef:00:00:01"}
    monkeypatch.setattr(um, "probe_for", lambda bp, run: {"nics": []})
    monkeypatch.setattr(netplan, "plan", lambda *a, **k: dict(plan))
    monkeypatch.setattr(netplan, "script", lambda p: "same script")
    monkeypatch.setattr(netplan, "verify", lambda p: [])
    st = d.state()
    st.setdefault("steps", {})["upf-network"] = {"script_sha": hashlib.sha256(b"same script").hexdigest()[:16]}
    st["netplan"] = {"kind": "pf", "ports": ["p0", "p3"]}
    d._save(st)

    assert d._netplan_in_place("t")                                       # nothing to do on the host ...
    assert d.bp["upf"]["gateway_mac"] == "3c:ec:ef:00:00:01"              # ... and the core still gets the MAC
    assert d.bp["upf"]["ports"] == "p0,p3"

    plan.pop("upf_gateway_mac")                                           # a plan without one (DPDK, AF_PACKET) clears it
    d._netplan_in_place("t")
    assert "gateway_mac" not in d.bp["upf"]



def test_the_cores_extras_never_roll_back_the_core():
    """Live 2026-11-14: the NEF's registration check failed and the deploy agent rolled back the whole core. The NEF
    and MCX are extras: a failure is said as a warning, the core (AMF, SMF, UPF...) stays."""
    import yaml as _yaml
    bp = _yaml.safe_load(open(os.path.join(os.path.dirname(__file__), "..", "src", "deploy_agent", "defaults",
                                           "tossi-core.yaml")))
    steps = {s["name"]: s for s in bp["steps"]}
    assert steps["nef"].get("optional") is True and steps["mcx"].get("optional") is True
    assert not steps["core"].get("optional")                       # the core itself is never optional


def test_linked_gnbs_on_other_servers_become_upf_routes_and_a_core_without_them_is_unchanged():
    """Live 2026-11-14: a gNB on three was linked to the core on one; the UPF had no route back to it."""
    bp = blueprint.load()
    assert "ran_routes" not in blueprint.release_vars(bp)["core"]["upf"]
    bp.setdefault("upf", {})["ran_n3"] = ["192.168.1.113", "not-an-address", "192.168.1.113"]
    assert blueprint.release_vars(bp)["core"]["upf"]["ran_routes"] == ["192.168.1.113"]


def test_the_cores_blueprint_takes_its_linked_remote_gnbs(tmp_path):
    import json as _json
    from deploy_agent import api as _api, targets as _targets
    (tmp_path / "links.json").write_text(_json.dumps({
        "a": {"core": _targets.HOST["name"], "ran": "three", "stack": "split72-gnb", "gnb_n3": "192.168.1.113"},
        "b": {"core": "five", "ran": "three", "stack": "x", "gnb_n3": "10.9.9.9"}}))
    svc = _api.Service(run=Server(), state_dir=str(tmp_path))
    assert svc._bp(None)["upf"]["ran_n3"] == ["192.168.1.113"]           # this core's links only


def test_on_a_terminal_a_step_is_one_line_with_its_time_never_the_task():
    # operator 2026-11-18: a task wider than the terminal wrapped, and every redraw left a broken line ("useless data")
    import io
    from deploy_agent import cli

    class Tty(io.StringIO):
        def isatty(self):
            return True
    out = Tty()
    say = cli._Steps(out)
    say("  TOSSI RAN services (live RAN data, RAN layer agents) …")
    say.progress("TOSSI RAN services (live RAN data, RAN layer agents)", "their token, kept in a Secret of the platform")
    say("  TOSSI RAN services (live RAN data, RAN layer agents): done")
    text = out.getvalue()
    assert "their token" not in text                     # an instant task is never shown (2026-12-06: only what takes time)
    last = text.rsplit("\033[J", 1)[-1]                   # the step's own line, once it is done (Compose style)
    assert "TOSSI RAN services (live RAN data, RAN layer agents)" in last and last.rstrip().endswith("0s\033[0m")


def test_the_install_waits_only_for_the_nms_and_a_second_run_does_the_rest():
    """./tossi install ends after the NMS and its address (operator 2026-12-03: "max 2-3 min"); the run it starts in
    the background then installs the rest, and touches nothing the first one did."""
    bp = blueprint.load(kind="platform")
    bp["nms"]["address"] = "10.0.0.5"
    for s in bp["steps"]:
        key = s["name"].replace("-", "_")
        s.update(check=f"check {key}", apply=f"apply {key}")
        s.pop("undo", None)
    srv, d = Server(), tempfile.mkdtemp()
    dep = engine.Deployer(bp, srv, d, say=lambda *_: None, sleep=lambda s: None, report=lambda *a: None, host_run=srv)
    dep.bp["until"] = "nms-address"
    r = dep.apply([])
    first = [c for c in srv.cmds if c.startswith("apply")]
    assert r["ok"] and first[-2:] == ["apply nms", "apply nms_address"]
    assert "apply agents" not in first and "apply learning" not in first
    assert dep.state().get("fingerprint") is None                  # not the whole platform yet
    srv.cmds.clear()
    dep.bp["until"] = ""
    r = dep.apply([])
    second = [c for c in srv.cmds if c.startswith("apply")]
    assert r["ok"] and "apply agents" in second and "apply learning" in second
    assert not set(first) & set(second)                             # what the first run did is not done again
    assert dep.state().get("fingerprint") == dep.fp


def test_the_install_starts_the_agents_and_leaves_only_the_learning_memory_for_later():
    """./tossi install waits for the agents (the NMS deploys nothing without them) and leaves only the learning memory
    (its 2.3 GB model) to the run it starts in the background (operator 2026-12-03)."""
    bp = blueprint.load(kind="platform")
    bp["nms"]["address"] = ""
    for s in bp["steps"]:
        key = s["name"].replace("-", "_")
        s.update(check=f"check {key}", apply=f"apply {key}")
        s.pop("undo", None)
    srv, d = Server(), tempfile.mkdtemp()
    dep = engine.Deployer(bp, srv, d, say=lambda *_: None, sleep=lambda s: None, report=lambda *a: None, host_run=srv)
    dep.bp["later"] = ["learning"]
    r = dep.apply([])
    first = [c for c in srv.cmds if c.startswith("apply")]
    assert r["ok"] and "apply agents" in first and "apply o1_agent" in first and "apply learning" not in first
    assert dep.state().get("fingerprint") is None
    srv.cmds.clear()
    dep.bp["later"] = []
    r = dep.apply([])
    assert r["ok"] and [c for c in srv.cmds if c.startswith("apply")] == ["apply learning"]
    assert dep.state().get("fingerprint") == dep.fp


def test_the_background_is_said_only_for_what_is_not_in_place_yet():
    """A second install says nothing about the background when every step left for it is in place already."""
    bp = blueprint.load(kind="platform")
    bp["nms"]["address"] = ""
    for s in bp["steps"]:
        key = s["name"].replace("-", "_")
        s.update(check=f"check {key}", apply=f"apply {key}")
        s.pop("undo", None)
    srv, d, said = Server(), tempfile.mkdtemp(), []
    dep = engine.Deployer(bp, srv, d, say=said.append, sleep=lambda s: None, report=lambda *a: None, host_run=srv)
    dep.bp["later"] = ["agents", "learning"]
    assert dep.apply([])["ok"]
    assert any(x.startswith("  In the background: Agents, Learning memory") for x in said)
    dep.bp["later"] = []
    assert dep.apply([])["ok"]                                       # the background run: both in place now
    said.clear()
    dep.bp["later"] = ["agents", "learning"]
    assert dep.apply([])["ok"]
    assert not any("In the background" in x for x in said)
    assert dep.state().get("fingerprint") == dep.fp


def test_the_platform_keeps_what_works_when_a_later_step_fails():
    """Live 2026-12-03 .62: the agents step stopped on a slow image and the run took Metrics down on its way out."""
    bp = blueprint.load(kind="platform")
    bp["nms"]["address"] = ""
    for s in bp["steps"]:
        key = s["name"].replace("-", "_")
        s.update(check=f"check {key}", apply=f"apply {key}", undo=f"undo {key}")
    srv, d = Server(fail={"agents"}), tempfile.mkdtemp()
    dep = engine.Deployer(bp, srv, d, say=lambda *_: None, sleep=lambda s: None, report=lambda *a: None, host_run=srv)
    r = dep.apply([])
    assert not r["ok"] and r["stopped_at"] == "agents"
    assert "monitoring" in srv.installed and "nms" in srv.installed          # kept
    assert not [c for c in srv.cmds if c.startswith("undo")]
