# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Multi-server (operator 2026-10-15: "add servers in the dashboard; TossiANAF finds which workloads to watch; a wire issue at
an edge site is known instantly"), offline: the registry, discovery parsing (real output of server three), the
classification of workloads, the watch facts (NIC carrier, flapping, links between sites) and their causality.
Run:  python3 -m pytest tests/test_servers.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ.setdefault("AGENT_NAME", "master-agent")

from TossiANAF_core import causality, servers  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "discovery-three.txt")


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


def test_a_server_record_is_validated():
    assert servers.validate({"name": "five", "address": "100.103.12.113", "user": "five"}) == ""
    assert "name" in servers.validate({"name": "Five!", "address": "x", "user": "u"})
    assert "address" in servers.validate({"name": "five", "address": "a b", "user": "u"})
    assert "user" in servers.validate({"name": "five", "address": "h", "user": "$(rm)"})
    assert "port" in servers.validate({"name": "five", "address": "h", "user": "u", "port": 70000})


def test_ssh_never_prompts_and_reuses_one_connection():
    cmd = servers.ssh_command({"name": "five", "address": "five.example", "user": "five", "port": 22}, "echo hi")
    for opt in ("BatchMode=yes", "ControlMaster=auto", "ControlPersist=", "ConnectTimeout=", "StrictHostKeyChecking=accept-new"):
        assert opt in cmd
    assert cmd.endswith("five@five.example 'echo hi'")


def test_the_real_discovery_of_server_three_is_classified():
    d = servers.parse_discovery(open(FIX).read())
    assert d["host"]["hostname"] == "three" and d["host"]["cpus"] == 24 and d["k8s"]
    s = servers.summary(d)
    assert any(n.startswith("amf-") for n in s["core-cp"]) and "upf-0" in s["upf"]
    assert any(n.startswith("ocudu-cu-") for n in s["cu"]) and len(s["du"]) == 2 and len(s["ue"]) == 2
    assert any(n.startswith("infra-agent-") for n in s["tossi-anaf"]) and s.get("gnb") == ["gnbsim-1"]
    assert "bessd" not in s["upf"]                       # an NF in a pod is counted once, as its pod
    assert d["nics"]["eno1"]["carrier"] is True and d["nics"]["eno1"]["ips"]


def test_a_gnb_in_the_default_namespace_is_the_ran_it_is():
    """Live 2026-11-15: the TossiRAN deploy agent runs the gNB in 'default'; every pod there was 'platform', so server
    three showed no RAN, the watched TossiRAN stack 'waited' and the CU / DU agents never started."""
    out = ("@@HOST\nthree\n6.8\n32\n65000000\nUbuntu\n@@NIC\n@@K8S\n"
           "default\tgnb-tossi-ran-94b8d8cfc-jd2ff\tRunning\t192.168.1.113\tdocker.io/x/tossi-ran-commercial-mono:latest \n"
           "default\tnginx-test\tRunning\t10.42.0.9\tnginx:1.27 \n"
           "kube-system\tkube-proxy-node1\tRunning\t192.168.1.113\trancher/hardened-kubernetes:v1.36 \n"
           "@@DOCKER\n@@PROC\n@@END\n")
    w = {x["name"]: x for x in servers.parse_discovery(out)["workloads"]}
    assert w["gnb-tossi-ran-94b8d8cfc-jd2ff"]["kind"] == "gnb" and w["gnb-tossi-ran-94b8d8cfc-jd2ff"]["stack"] == "tossiran"
    assert w["kube-proxy-node1"]["kind"] == "platform" and w["nginx-test"]["kind"] == "platform"   # the rest stays out


def test_a_bare_metal_nf_is_found_by_its_process():
    out = "@@HOST\nfive\n6.8\n32\n65000000\nUbuntu\n@@NIC\n@@K8S\n@@DOCKER\n@@PROC\nbash\nsrscu\nsrsdu\nsshd\n@@END\n"
    s = servers.summary(servers.parse_discovery(out))
    assert s == {"cu": ["srscu"], "du": ["srsdu"]}


def test_a_pulled_cable_and_a_flapping_link_are_measured():
    base = {"eno1": {"carrier": True, "ips": ["10.0.0.5/24"]}, "eno2": {"carrier": None, "ips": []},
            "enp1": {"carrier": True, "ips": []}}
    prev = {"eno1": {"carrier": True, "carrier_changes": 2}, "enp1": {"carrier": True, "carrier_changes": 10}}
    now = {"eno1": {"carrier": False, "carrier_changes": 3}, "enp1": {"carrier": True, "carrier_changes": 16}}
    f = {x["id"]: x for x in servers.nic_watch_facts("five", "edge-1", base, now, prev, fact)}
    assert f["server-nic:five/eno1"]["status"] == "fail" and "NO CARRIER" in f["server-nic:five/eno1"]["evidence"]
    assert f["server-nic:five/eno1"].get("cause_measured")
    assert f["server-nic:five/enp1"]["status"] == "fail" and "FLAPPING" in f["server-nic:five/enp1"]["evidence"]
    assert "server-nic:five/eno2" not in f                # never used: not a fault


def test_links_between_sites_and_their_cause():
    pings = {"10.8.0.4": {"loss": 100.0, "rtt_ms": None}, "10.8.0.2": {"loss": 0.0, "rtt_ms": 0.4}}
    peers = {"10.8.0.4": "three", "10.8.0.2": "one"}
    f = {x["id"]: x for x in servers.link_facts("five", "edge-1", pings, peers, fact)}
    assert f["site-link:five~three"]["status"] == "fail" and f["site-link:five~three"]["peer"] == "three"
    assert f["site-link:five~one"]["status"] == "ok" and f["site-link:five~one"]["rtt_ms"] == 0.4
    nic = fact("server-nic:five/eno1", False, "infra", "no carrier", server="five", cause_measured=True)
    other = fact("server-nic:one/eno1", False, "infra", "no carrier", server="one")
    assert causality._explains(nic, f["site-link:five~three"])
    assert not causality._explains(other, f["site-link:five~three"])
    roots = [r["fact"]["id"] for r in causality.analyze([nic, f["site-link:five~three"]])["roots"]]
    assert roots == ["server-nic:five/eno1"]


def test_the_watch_reads_carrier_and_pings():
    out = ("@@UP\n@@NIC eno1 1 7\n@@NIC eno2 0 3\n"
           "@@PING 10.8.0.4 3 packets transmitted, 3 received, 0% packet loss, time 401ms "
           "rtt min/avg/max/mdev = 0.312/0.402/0.511/0.080 ms\n@@PING 10.8.0.9 3 packets transmitted, 0 received, "
           "100% packet loss, time 2050ms\n")
    w = servers.parse_watch(out)
    assert w["nics"]["eno1"] == {"carrier": True, "carrier_changes": 7} and w["nics"]["eno2"]["carrier"] is False
    assert w["pings"]["10.8.0.4"] == {"loss": 0.0, "rtt_ms": 0.402} and w["pings"]["10.8.0.9"]["loss"] == 100.0


def test_the_registry_add_remove_and_report():
    from master_agent import servers_api
    r = servers_api.operator({"op": "add", "name": "five", "address": "100.103.12.113", "user": "five", "site": "lab"})
    assert r["ok"]
    assert not servers_api.operator({"op": "add", "name": "Bad Name", "address": "x", "user": "u"})["ok"]
    reg = servers_api.registry()
    assert [s["name"] for s in reg["servers"]] == ["five"] and reg["rediscover"] == ["five"]
    assert servers_api.registry()["rediscover"] == []                       # asked once
    servers_api.report({"pubkey": "ssh-ed25519 AAAA tossi-anaf",
                        "discovery": {"five": servers.parse_discovery(open(FIX).read())},
                        "watch": {"five": {"reachable": True, "ssh_ms": 40, "nics": {}, "pings": {}}}})
    lst = servers_api.listing()
    s = lst["servers"][0]
    assert lst["pubkey"].startswith("ssh-ed25519") and s["reachable"] and s["site"] == "lab"
    assert s["workloads"] == {} and {"sdcore", "ocudu"} <= {st["id"] for st in s["stacks"]}   # nothing chosen yet
    servers_api.operator({"op": "stacks", "name": "five", "stacks": ["ocudu"]})
    s = servers_api.listing()["servers"][0]
    assert "cu" in s["workloads"] and "upf" not in s["workloads"]
    assert servers_api.operator({"op": "remove", "name": "five"})["ok"] and servers_api.listing()["servers"] == []


_SCAN = (
    "@@SELF\nhub\nSHA256:selfkey\n"
    '@@NETS\n[{"ifname":"eno1","addr_info":[{"family":"inet","local":"192.168.1.113","prefixlen":24,"scope":"global"}]},'
    '{"ifname":"wg0","addr_info":[{"family":"inet","local":"10.8.0.4","prefixlen":24,"scope":"global"}]},'
    '{"ifname":"tailscale0","addr_info":[{"family":"inet","local":"100.124.80.82","prefixlen":32,"scope":"global"}]},'
    '{"ifname":"cali123","addr_info":[{"family":"inet","local":"10.42.0.1","prefixlen":32,"scope":"global"}]}]\n'
    '@@ROUTE\n[{"dst":"default","gateway":"192.168.1.1","dev":"eno1"}]\n'
    "@@TS\n100.103.12.113\tedge-a\tedge-a.tailnet.ts.net.\tlinux\tTrue\n100.88.70.103\tlaptop\tlaptop.tailnet.ts.net.\tlinux\tTrue\n"
    "@@WG\n10.8.0.6\n"
    "@@PROBE\n"
    "@@SSH\t192.168.1.115\tSHA256:edgeA\t\t0.145\tSSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\n"
    "@@SSH\t10.8.0.6\tSHA256:edgeA\t\t6.91\tSSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\n"
    "@@SSH\t100.103.12.113\tSHA256:edgeA\t\t0.72\tSSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\n"
    "@@SSH\t192.168.1.101\tSHA256:switch1\t\t0.51\tSSH-2.0-dropbear_2019.78\n"
    "@@SSH\t100.88.70.103\tSHA256:laptop\t\t16.2\tSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\n"
    "@@END\n")


def test_the_host_networks_scan_finds_one_box_per_machine():
    d = servers.parse_scan(_SCAN)
    assert d["self"] == {"hostname": "hub", "key": "SHA256:selfkey"}
    assert [(n["iface"], n["kind"]) for n in d["networks"]] == [("eno1", "lan"), ("wg0", "wireguard"),
                                                                ("tailscale0", "tailscale")]   # cali* skipped
    by = {s["name"]: s for s in d["servers"]}
    a = by["edge-a"]                                        # one machine, three networks (same host key)
    assert [x["kind"] for x in a["addresses"]] == ["lan", "wireguard", "tailscale"] and a["os"] == "Ubuntu 22.04"
    assert a["addresses"][0]["ip"] == "192.168.1.115" and a["addresses"][0]["rtt_ms"] == 0.145
    assert by["192.168.1.101"]["banner"].startswith("SSH-2.0-dropbear") and by["192.168.1.101"]["os"] == "network device"
    assert [n["iface"] for n in d["networks"] if n["uplink"]] == ["eno1"]          # the default route's LAN


def test_a_machine_with_two_addresses_on_one_lan_keeps_one_name():
    """2026-10-19: three answers on 192.168.1.113 and .119 (one NIC); it was shown as .119 because that one answered
    faster in that scan. One box, named by the lower address, whatever the round trips."""
    scan = _SCAN.replace("@@END\n", "@@SSH\t192.168.1.119\tSHA256:three\t\t0.579\tSSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\n"
                         "@@SSH\t192.168.1.114\tSHA256:three\t\t0.769\tSSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\n@@END\n")
    by = {s["name"]: s for s in servers.parse_scan(scan)["servers"]}
    assert [x["ip"] for x in by["192.168.1.114"]["addresses"]] == ["192.168.1.114", "192.168.1.119"]
    # a VPN interface classed as a LAN (one's 'one', 10.8.0.0/24) does not name a machine: the default route's LAN does
    nets = _SCAN.replace('{"ifname":"wg0"', '{"ifname":"one"').replace("@@WG\n10.8.0.6\n", "@@WG\n")
    by = {s["name"]: s for s in servers.parse_scan(nets.replace("@@END\n", "@@SSH\t10.8.0.3\tSHA256:two\t\t8.7\tSSH-2.0-OpenSSH_8.9p1"
                                                                "\n@@SSH\t192.168.1.112\tSHA256:two\t\t1.1\tSSH-2.0-OpenSSH_8.9p1\n@@END\n"))["servers"]}
    assert [x["ip"] for x in by["192.168.1.112"]["addresses"]] == ["192.168.1.112", "10.8.0.3"]


def test_the_servers_tab_marks_which_machines_tossi_anaf_manages():
    from master_agent import servers_api
    servers_api.report({"scan": servers.parse_scan(_SCAN)})
    servers_api.operator({"op": "add", "name": "edge-a", "address": "10.8.0.6", "user": "ubuntu", "site": "edge"})
    sc = servers_api.listing()["scan"]
    m = {x["name"]: x for x in sc["machines"]}                       # shown by address, never by host name
    assert m["192.168.1.115"]["managed"] == "edge-a"
    assert "192.168.1.101" not in m and sc["not_shown"] == {"network device": 1}   # a switch is not a server
    assert "self" not in sc and not any("hub" in str(x) for x in sc["machines"])
    assert servers_api.operator({"op": "scan"})["ok"] and servers_api.registry()["scan"] is True
    assert servers_api.registry()["scan"] is False                                   # asked once
    servers_api.operator({"op": "remove", "name": "edge-a"})


def test_the_server_tossi_anaf_runs_on_is_a_server_in_the_list():
    from master_agent import servers_api
    servers_api.report({"scan": servers.parse_scan(_SCAN),
                        "self_discovery": servers.parse_discovery(open(FIX).read()),
                        "self_watch": {"reachable": True, "nics": {"eno1": {"carrier": True, "carrier_changes": 1}}}})
    me = servers_api.listing()["tossi_anaf_server"]
    assert me["self"] and me["name"] == "192.168.1.113" and me["reachable"]
    assert "core-cp" not in me["workloads"]                     # a stack on the host counts only once the operator ticks it
    assert servers_api.operator({"op": "stacks", "self": True, "stacks": ["sdcore"]})["ok"]
    assert "core-cp" in servers_api.listing()["tossi_anaf_server"]["workloads"]
    servers_api.operator({"op": "stacks", "self": True, "stacks": []})
    assert "hostname" not in me["host"] and me["host"].get("cpus")                 # its address, not its host name
    assert {a["kind"] for a in me["addresses"]} == {"lan"} and me["watch_nics"]["eno1"]["carrier"]   # the LAN only


def test_the_tab_offers_the_lan_only():
    """Operator 2026-10-16: "focus on the LAN — it shows my laptop and random Tailscale IPs"."""
    from master_agent import servers_api
    servers_api.report({"scan": servers.parse_scan(_SCAN)})
    sc = servers_api.listing()["scan"]
    names = {m["name"] for m in sc["machines"]}
    assert names == {"192.168.1.115"}                                         # VPN-only (the laptop): not offered
    edge = next(m for m in sc["machines"] if m["name"] == "192.168.1.115")
    assert [a["kind"] for a in edge["addresses"]] == ["lan"]                  # its VPN addresses are not shown
    assert {n["kind"] for n in sc["networks"]} == {"lan"}
    me = servers_api.listing()["tossi_anaf_server"]
    assert me is None or {a["kind"] for a in me["addresses"]} == {"lan"}


def test_a_scan_is_pending_from_the_click_until_its_result():
    from master_agent import servers_api
    servers_api.report({"scan": {**servers.parse_scan(_SCAN), "scanned_at": 1.0}})
    servers_api.operator({"op": "scan"})
    sc = servers_api.listing()["scan"]
    assert sc["pending"] and sc["asked_at"] and sc["started_at"] is None
    servers_api.registry()                                         # the infra agent takes the request ...
    assert servers_api.listing()["scan"]["pending"]                # ... and it is still pending until the result
    import time
    servers_api.report({"scan_started_at": time.time()})
    assert servers_api.listing()["scan"]["started_at"]
    servers_api.report({"scan": {**servers.parse_scan(_SCAN), "scanned_at": time.time() + 1, "took_s": 9.6}})
    sc = servers_api.listing()["scan"]
    assert not sc["pending"] and sc["took_s"] == 9.6 and not sc["error"]
    servers_api._SEEN["scan_asked_at"] = sc["scanned_at"] + 1                  # asked again, never comes back
    real = time.time
    try:
        time.time = lambda: real() + servers_api.SCAN_GIVE_UP_S + 60
        sc = servers_api.listing()["scan"]
    finally:
        time.time = real
    assert not sc["pending"] and "did not come back" in sc["error"]
    servers_api._SEEN["scan_asked_at"] = 0.0


def test_a_server_added_before_it_is_connected_is_not_a_fault():
    """Operator 2026-10-16: "server six is not connected right now, but will be on the LAN — we want to add it"."""
    from infra_agent import remote
    from master_agent import servers_api
    remote._ST["started"] = True                                    # no background watch in a test
    assert servers_api.operator({"op": "add", "name": "six", "address": "192.168.1.120", "user": "six"})["ok"]
    assert not servers_api.listing()["servers"][-1]["connected"]
    srv = servers_api.registry()["servers"]
    one = {"name": "one", "address": "192.168.1.111", "user": "one", "connected_at": 1.0}
    remote._ST["servers"] = srv + [one]
    remote._ST["watch"] = {"six": {"reachable": False, "error": "No route to host", "at": 9e12},
                           "one": {"reachable": True, "ssh_ms": 40, "nics": {},
                                   "pings": {"192.168.1.120": {"loss": 100.0, "rtt_ms": None}}, "at": 9e12}}
    ids = {f["id"]: f for f in remote.facts()}
    assert "server:six" not in ids and not any(i.startswith("site-link:") for i in ids)   # no fault, no dead link
    assert ids["server:one"]["status"] == "ok"
    # six comes online: the master records the first contact; from then on it is watched like any server
    servers_api.report({"watch": {"six": {"reachable": True, "ssh_ms": 30, "nics": {}, "pings": {}}}})
    six = next(s for s in servers_api.listing()["servers"] if s["name"] == "six")
    assert six["connected"] and six["reachable"]
    remote._ST["servers"] = servers_api.registry()["servers"] + [one]
    remote._ST["watch"]["six"] = {"reachable": False, "error": "No route to host", "at": 9e12}
    ids = {f["id"]: f for f in remote.facts()}
    assert ids["server:six"]["status"] == "fail" and ids["server:six"].get("cause_measured")
    assert ids["site-link:one~six"]["status"] == "fail"
    servers_api.operator({"op": "remove", "name": "six"})
    remote._ST.update(servers=[], watch={}, up=set())


def test_a_server_s_stacks_are_found_and_only_the_chosen_ones_are_watched():
    """Operator 2026-10-16: "my server runs normal things, AI things, some stack, and TossiCore or OCUDU or OAI — how does
    TossiANAF know to watch only those?" — stacks by namespace / name / image; the operator ticks which ones."""
    d = servers.parse_discovery(open(FIX).read())
    found = {st["id"]: st for st in servers.stacks(d)}
    assert {"sdcore", "ocudu", "tossi-anaf"} <= set(found) and "tossicore" not in found     # SD-Core is not TossiCore
    assert "aether-5gc" in found["sdcore"]["where"] and "ocudu" in found["ocudu"]["where"]
    assert found["sdcore"]["roles"].get("upf") and found["ocudu"]["roles"].get("du") == 2
    by_name = {w["name"]: w["stack"] for w in d["workloads"]}
    assert by_name["sdcore-cp-agent-785b579b9-lvmch"] == "tossi-anaf"          # TossiANAF's own agents are not TossiCore
    assert by_name["gnbsim-1"] == "sdcore" and by_name["ocudu-ue-dd4b9cc49-c9q88"] == "ocudu"
    assert not by_name["prometheus-6f854fbf68-24wgf"] and not by_name["chaos-daemon-wqfw9"]   # not a 5G stack: ignored
    # an AI app's MongoDB and an OAI gNB on the same server
    extra = servers.parse_discovery("@@HOST\nfive\n6.8\n8\n1000\nUbuntu\n@@K8S\n"
                                    "llm\tmongodb-0\tRunning\t10.0.0.9\tbitnami/mongodb:7\n"
                                    "llm\tvllm-0\tRunning\t10.0.0.8\tvllm/vllm-openai:0.6\n"
                                    "ran\toai-gnb-0\tRunning\t10.0.0.7\toaisoftwarealliance/oai-gnb:2024.w40\n@@END\n")
    ids = {st["id"]: st for st in servers.stacks(extra)}
    assert set(ids) == {"oai", "other-5g"} and ids["oai"]["roles"] == {"gnb": 1}   # vllm: not listed at all
    assert servers.summary(extra, only=["oai"]) == {"gnb": ["oai-gnb-0"]}           # the MongoDB not ticked: not shown
    from master_agent import servers_api
    servers_api.operator({"op": "add", "name": "five", "address": "192.168.1.115", "user": "five"})
    servers_api.report({"discovery": {"five": extra}})
    five = next(x for x in servers_api.listing()["servers"] if x["name"] == "five")
    assert five["watch_stacks"] is None and five["workloads"] == {} and len(five["stacks"]) == 2   # not chosen yet
    r = servers_api.operator({"op": "stacks", "name": "five", "stacks": ["oai"]})
    assert r["ok"] and "OAI" in r["note"]
    five = next(x for x in servers_api.listing()["servers"] if x["name"] == "five")
    assert five["watch_stacks"] == ["oai"] and five["workloads"] == {"gnb": ["oai-gnb-0"]}
    assert not servers_api.operator({"op": "stacks", "name": "five", "stacks": "oai; rm -rf"})["ok"]
    servers_api.operator({"op": "remove", "name": "five"})


def test_the_key_is_installed_once_with_a_password_that_is_never_kept():
    """Operator 2026-10-16: "I have to add these things? I didn't even know — how will any client know?" — type the
    server's password once; TossiANAF installs its own restricted key and forgets the password."""
    import json
    from master_agent import servers_api
    servers_api.report({"pubkey": "ssh-ed25519 AAAAkey tossi-anaf", "scan": servers.parse_scan(_SCAN)})
    r = servers_api.operator({"op": "add", "name": "one", "address": "192.168.1.111", "user": "one", "password": "s3cr'et"})
    assert r["ok"] and "installing" in r["note"]
    lst = servers_api.listing()
    assert "s3cr" not in json.dumps(lst) and "s3cr" not in json.dumps(dict(servers_api._reg().items()))   # never kept
    one = next(x for x in lst["servers"] if x["name"] == "one")
    assert one["key_install"]["state"] == "installing"
    assert lst["key_line"].startswith('from="192.168.1.113",no-port-forwarding') and lst["key_line"].endswith("tossi-anaf")
    jobs = servers_api.registry()["install"]                       # handed to the infra agent ONCE
    assert jobs == [{"name": "one", "password": "s3cr'et", "line": lst["key_line"]}]
    assert servers_api.registry()["install"] == [] and "s3cr" not in json.dumps(servers_api._SEEN, default=str)
    servers_api.report({"install": {"one": {"ok": False, "error": "wrong password, or one does not allow password login"}}})
    one = next(x for x in servers_api.listing()["servers"] if x["name"] == "one")
    assert one["key_install"]["state"] == "error" and "wrong password" in one["key_install"]["error"]
    assert servers_api.operator({"op": "connect", "name": "one", "password": "right"})["ok"]
    assert not servers_api.operator({"op": "connect", "name": "one"})["ok"]            # no password: nothing to do
    servers_api.report({"install": {"one": {"ok": True}}})
    assert next(x for x in servers_api.listing()["servers"] if x["name"] == "one")["key_install"]["state"] == "ok"
    servers_api.operator({"op": "remove", "name": "one"})
    # the host command reads the password from stdin: it is not in the command
    cmd = servers.install_key_command({"user": "one", "address": "192.168.1.111", "port": 22}, lst["key_line"])
    assert "s3cr" not in cmd and "read -r TOSSIANAF_PW" in cmd and "SSH_ASKPASS_REQUIRE=force" in cmd
    import subprocess
    assert subprocess.run(["bash", "-n", "-c", cmd]).returncode == 0
    assert "wrong password" in servers.install_key_error("one@1.2.3.4: Permission denied (publickey,password).", "one")
    # a server with password login off (five, 2026-10-19): no password can work — say so, and what to do instead
    e = servers.install_key_error("ubuntu@192.168.1.115: Permission denied (publickey).", "192-168-1-115", "ubuntu")
    assert "does not accept SSH passwords" in e and "user ubuntu" in e
    assert "cannot reach" in servers.install_key_error("ssh: connect to host 1.2.3.4 port 22: No route to host", "one")


def test_how_and_where_each_stack_runs():
    """Operator 2026-10-16: "show where it is running, how — e.g. in k8s in this namespace"; on server one OCUDU runs as
    two hand-started programs and TossiCore in MicroK8s (which the discovery did not read: it showed as "Other 5G")."""
    assert servers._proc("./ocu -c ../../../configs/cu_b210.yaml") == ("ocu", "./ocu · cu_b210.yaml")
    assert servers._proc("bessd -m 0 --iova=va -f --grpc_url=0.0.0.0:10514") == ("bessd", "bessd")
    assert servers._proc("/bin/sh /opt/amf-run.sh") == ("", "")                       # a wrapper: not a workload
    assert servers._proc("mysql -u root -pSECRET")[1] == "mysql"                       # never the command line
    assert "microk8s kubectl" in servers.DISCOVER_SCRIPT
    one = servers.parse_discovery(
        "@@HOST\none\n5.15\n48\n1000\nUbuntu\n@@K8SFLAVOR\nsudo -n microk8s kubectl\n@@K8S\n"
        "crl-core\tamf-0\tRunning\t10.1.0.5\tghcr.io/canonical/sdcore-amf:1.5\n"
        "crl-core\tupf-0\tRunning\t10.1.0.6\tghcr.io/canonical/sdcore-upf-bess:1.5\n"
        "@@PROC\n./ocu -c ../../../configs/cu_b210.yaml\n./odu -c ../../../configs/du_b210.yaml\n"
        "/bin/sh /opt/amf-run.sh\namf -cfg /home/amfcfg.yaml\n@@END\n")
    assert one["k8s_flavour"] == {"name": "MicroK8s", "readable": True}
    by = {st["id"]: st for st in servers.stacks(one)}
    assert set(by) == {"sdcore", "ocudu"}                               # the AMF process is its pod: counted once
    assert by["sdcore"]["via"] == {"k8s": 2} and by["sdcore"]["where"] == ["crl-core"]
    assert by["ocudu"]["via"] == {"process": 2} and [i["how"] for i in by["ocudu"]["items"]] == [
        "./ocu · cu_b210.yaml", "./odu · du_b210.yaml"]
    assert by["sdcore"]["items"][0]["how"] == "sdcore-amf:1.5"
    unread = servers.parse_discovery("@@HOST\none\n@@K8SFLAVOR\nunreadable microk8s kubectl\n@@K8S\n@@PROC\namf\n@@END\n")
    assert unread["k8s_flavour"] == {"name": "MicroK8s", "readable": False}
    stopped = servers.parse_discovery("@@HOST\nthree\n@@K8SFLAVOR\nstopped /var/lib/rancher/rke2/bin/kubectl --kubeconfig "
                                      "/etc/rancher/rke2/rke2.yaml\n@@K8S\n@@PROC\n@@END\n")
    assert stopped["k8s_flavour"] == {"name": "RKE2", "readable": False, "stopped": True}   # not a permission problem


def test_when_a_server_was_lost_is_known():
    from master_agent import servers_api
    servers_api.operator({"op": "add", "name": "one", "address": "192.168.1.111", "user": "one"})
    servers_api.report({"watch": {"one": {"reachable": True, "nics": {}, "pings": {}}}})
    servers_api.report({"watch": {"one": {"reachable": False, "error": "timed out"}}})
    first = next(x for x in servers_api.listing()["servers"] if x["name"] == "one")["down_since"]
    servers_api.report({"watch": {"one": {"reachable": False, "error": "timed out"}}})
    assert next(x for x in servers_api.listing()["servers"] if x["name"] == "one")["down_since"] == first   # kept
    servers_api.report({"watch": {"one": {"reachable": True, "nics": {}, "pings": {}}}})
    assert next(x for x in servers_api.listing()["servers"] if x["name"] == "one")["down_since"] is None
    servers_api.operator({"op": "remove", "name": "one"})


_LAN = ("@@SELF\nhub\nSHA256:selfkey\n"
        '@@NETS\n[{"ifname":"eno1","addr_info":[{"family":"inet","local":"192.168.1.113","prefixlen":24,"scope":"global"}]}]\n'
        '@@ROUTE\n[{"dst":"default","gateway":"192.168.1.1","dev":"eno1"}]\n'
        "@@TS\n100.1.1.1\tcoranlabss-Mac-Studio\tcoranlabss-mac-studio.tailnet.ts.net.\tmacOS\tTrue\n@@WG\n@@PROBE\n"
        "@@SSH\t192.168.1.154\tSHA256:a\taditya-ubuntu\t0.4\tSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.19\n"
        "@@SSH\t192.168.1.195\tSHA256:m\tcoranlabss-Mac-Studio\t0.5\tSSH-2.0-OpenSSH_10.2\n"
        "@@SSH\t100.1.1.1\tSHA256:m\t\t3.1\tSSH-2.0-OpenSSH_10.2\n"
        "@@SSH\t192.168.1.137\tSHA256:h\tkriishs-hp\t0.6\tSSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.6\n"
        "@@SSH\t192.168.1.101\tSHA256:s\t\t0.5\tSSH-2.0-dropbear_2019.78\n"
        "@@SSH\t192.168.1.102\tSHA256:x\t\t0.5\tSSH-2.0-OpenSSH_8.5\n"
        "@@SSH\t192.168.1.193\tSHA256:p\tsushant\t0.5\tSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.16\n"
        "@@SSH\t192.168.1.115\tSHA256:f\tfive\t0.3\tSSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18\n"
        "@@SSH\t192.168.1.116\tSHA256:u\t\t0.3\tSSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.15\n@@END\n")


def test_the_lan_offers_servers_by_ip_and_no_personal_computers():
    """Operator 2026-10-16: "I want just their IPs ... aditya-ubuntu, krissh-hp, coran-mac-studio — specially a personal
    laptop — don't show them"."""
    from master_agent import servers_api
    for k in list(servers_api._hidden()):
        del servers_api._hidden()[k]
    servers_api.report({"scan": servers.parse_scan(_LAN)})
    sc = servers_api.listing()["scan"]
    shown = {m["name"]: m for m in sc["machines"]}
    assert set(shown) == {"192.168.1.193", "192.168.1.115", "192.168.1.116"}
    assert sc["not_shown"] == {"personal computer": 3, "network device": 1, "unknown system": 1}
    flat = json.dumps(sc)
    assert not any(n in flat for n in ("aditya", "kriishs", "Mac-Studio", "sushant", "five\"", "hub"))   # no host names
    # one the scan cannot tell from a server: the operator hides it, for good
    r = servers_api.operator({"op": "hide", "key": shown["192.168.1.193"]["key"], "address": "192.168.1.193"})
    assert r["ok"] and "192.168.1.193" in r["note"]
    sc = servers_api.listing()["scan"]
    assert {m["name"] for m in sc["machines"]} == {"192.168.1.115", "192.168.1.116"}
    assert sc["not_shown"]["hidden by you"] == 1
    assert servers_api.operator({"op": "unhide"})["ok"]
    assert "192.168.1.193" in {m["name"] for m in servers_api.listing()["scan"]["machines"]}
    # added by its address: no name to type, none shown
    r = servers_api.operator({"op": "add", "address": "192.168.1.116", "user": "ubuntu"})
    assert r["ok"] and r["server"] == "192-168-1-116" and r["note"].startswith("192.168.1.116 added")
    m = next(x for x in servers_api.listing()["scan"]["machines"] if x["name"] == "192.168.1.116")
    assert m["managed"] == "192-168-1-116"
    servers_api.operator({"op": "remove", "name": "192-168-1-116"})


def test_the_tossi_anaf_host_can_be_looked_at_again():
    """2026-10-19: Refresh did nothing on the TossiANAF host (not in the registry: 'no such server')."""
    from master_agent import servers_api
    r = servers_api.operator({"op": "rediscover", "self": True})
    assert r["ok"] and servers_api.SELF_REDISCOVER in servers_api.registry()["rediscover"]
    assert servers_api.registry()["rediscover"] == []                       # asked once


def test_deploy_targets_are_this_host_and_the_servers_the_agents_reach(monkeypatch):
    """The deploy agent's choice of where to deploy: the host, and every added server, with how to reach it. Reading it
    never consumes the infra agent's queued work (rescans, one-time key installs)."""
    from master_agent import servers_api
    monkeypatch.setattr(servers_api, "self_name", lambda: "one")
    monkeypatch.setattr(servers_api, "_self_addrs", lambda: ["10.8.0.2"])
    reg = {"five": {"address": "192.168.1.115", "user": "five", "port": 22, "connected_at": 1.0}}
    monkeypatch.setattr(servers_api, "_reg", lambda: reg)
    monkeypatch.setattr(servers_api, "_is_self", lambda rec: False)
    servers_api._SEEN["install"]["five"] = {"password": "x", "line": "k", "at": 9e9}
    t = servers_api.targets()["targets"]
    assert t[0] == {"name": "one", "address": "10.8.0.2", "user": "", "port": 22, "host": True, "connected": True,
                    "reachable": True}
    assert t[1]["name"] == "five" and t[1]["user"] == "five" and t[1]["connected"] and not t[1]["host"]
    assert "five" in servers_api._SEEN["install"]                     # untouched: only registry() hands it over
    servers_api._SEEN["install"].clear()


def test_a_deployed_stack_is_watched_where_it_was_deployed_and_dropped_when_removed(monkeypatch):
    from master_agent import servers_api
    reg = {"five": {"address": "192.168.1.115", "user": "five", "watch_stacks": ["ocudu"]}}
    monkeypatch.setattr(servers_api, "_reg", lambda: reg)
    monkeypatch.setattr(servers_api, "self_name", lambda: "one")
    r = servers_api.deployed({"server": "five", "stack": "tossicore", "deployed": True})
    assert r["ok"] and reg["five"]["watch_stacks"] == ["ocudu", "tossicore"]          # the operator's choice stays
    assert servers_api.deployed({"server": "five", "stack": "tossicore", "deployed": True})["ok"]   # idempotent
    servers_api.deployed({"server": "five", "stack": "tossicore", "deployed": False})
    assert reg["five"]["watch_stacks"] == ["ocudu"]
    assert not servers_api.deployed({"server": "nine", "stack": "tossicore", "deployed": True})["ok"]
    assert not servers_api.deployed({"server": "five", "stack": "../x", "deployed": True})["ok"]


def test_a_core_deployed_on_the_tossianaf_host_is_watched_there_by_any_of_its_names(monkeypatch):
    """The deploy agent calls its own server "host" (and says self); the master knows it by its id."""
    from master_agent import servers_api
    me: dict = {}
    monkeypatch.setattr(servers_api, "_reg", lambda: {})
    monkeypatch.setattr(servers_api, "self_name", lambda: "192-168-1-111")
    monkeypatch.setattr(servers_api, "_self_rec", lambda: me)
    for body in ({"server": "host"}, {"server": "", "self": True}, {"server": "192-168-1-111"}):
        r = servers_api.deployed({**body, "stack": "tossicore", "deployed": True})
        assert r["ok"] and r["server"] == "192-168-1-111" and me["watch"]["watch_stacks"] == ["tossicore"]
    servers_api.deployed({"server": "host", "stack": "tossicore", "deployed": False})
    assert me["watch"]["watch_stacks"] == []


def test_the_core_the_tossi_deploy_agent_deployed_is_tossicore_not_other_5g():
    """Our own deploy puts the core in namespace tossi-core with TOSSI-built images: it is TossiCore (its agents bind)."""
    from TossiANAF_core import servers
    amf = {"namespace": "tossi-core", "name": "amf-666559b9f9-wlz9b", "kind": "core-cp",
           "images": ["docker.io/tossi/amf:3.3.2-edcb4bb-ims-1338"]}
    assert servers.stack_of(amf) == servers.CORE
    assert servers.stack_of({**amf, "namespace": "tossicore"}) == servers.CORE
    # only what is named TossiCore / TossiRAN is ours (operator 2026-11-13: SD-Core in aether-5gc showed as TossiCore)
    sd = {"namespace": "aether-5gc", "name": "amf-0", "kind": "core-cp", "images": ["omecproject/5gc-amf:rel-1.4.3"]}
    assert servers.stack_of(sd) == "sdcore" and servers.STACK_LABEL["sdcore"] == "SD-Core"
    gnb = {"namespace": "tossi-ran-test", "name": "rfsim-gnb-6bc4bb8cff-g8t8g", "kind": "ran-gnb",
           "images": ["docker.io/adityagairola23/tossi-ran-rfsim-mono:ocudu-dev_26_10-0fc9ea0"]}
    assert servers.stack_of(gnb) == "tossiran" and servers.STACK_LABEL["tossiran"] == "TossiRAN"     # not OCUDU
    assert servers.stack_of({"namespace": "ocudu", "name": "ocudu-cu-0", "kind": "ran-cu", "images": ["x/ocudu-cu:1"]}) == "ocudu"
    from TossiANAF_core import fleet
    assert fleet.roles_for("sdcore") == fleet.roles_for(servers.CORE) and fleet.roles_for("tossiran") == fleet.roles_for("ocudu")
    # the platform NMS's own database is not the core
    assert servers.stack_of({"namespace": "tossi-nms", "name": "mongodb-0", "kind": "core-cp",
                             "images": ["docker.io/library/mongo:7.0"]}) != servers.CORE


def test_before_the_first_scan_the_tossianaf_host_is_named_by_its_lan_address(monkeypatch):
    """Right after the master starts there is no scan yet: the host's own LAN address names it, never the cluster's
    pod-network interface (live 2026-10-28: Calico's vxlan 10.42.166.128 sorted first and named the host for good)."""
    from master_agent import servers_api
    monkeypatch.setitem(servers_api._SEEN, "scan", None)
    monkeypatch.setitem(servers_api._SEEN, "self_discovery", {"addrs": {
        "vxlan.calico": ["10.42.166.128/32"], "eno1": ["192.168.1.111/24"], "tailscale0": ["100.74.189.47/32"],
        "docker0": ["172.17.0.1/16"]}})
    assert servers_api._self_addrs() == ["192.168.1.111"] and servers_api.self_name() == "192-168-1-111"


def test_what_the_agents_last_saw_is_kept_across_a_master_restart():
    """Live 2026-11-13/14: after every install (a master restart) the Servers page had no host and no available servers
    for minutes, until the first LAN scan. The last scan and discoveries are kept; a newer report replaces them."""
    from master_agent import servers_api
    servers_api.report({"scan": servers.parse_scan(_SCAN), "self_discovery": servers.parse_discovery(open(FIX).read())})
    before = servers_api.listing()
    assert before["scan"]["machines"] and before["tossi_anaf_server"]["address"]
    servers_api._SEEN["scan"], servers_api._SEEN["self_discovery"] = {}, {}      # a restart: memory empty
    servers_api._KEPT = None
    after = servers_api.listing()
    assert after["scan"]["machines"] == before["scan"]["machines"]
    assert after["tossi_anaf_server"]["address"] == before["tossi_anaf_server"]["address"]
    servers_api.report({"scan": {"networks": [], "servers": []}})                   # a newer scan wins at once
    servers_api._SEEN["scan"] = {}
    servers_api._KEPT = None
    assert servers_api.listing()["scan"]["machines"] == []


def test_a_master_with_no_scan_asks_for_one_at_once():
    """Live 2026-11-14: after an install the new master had no LAN scan for up to 10 min (the infra agent's scan went to
    the master being replaced). A master with none asks the infra agent's next registry read for one, once a minute."""
    from master_agent import servers_api
    servers_api._SEEN["scan"], servers_api._SEEN["scan_now"] = {}, False
    servers_api._SEEN.pop("scan_auto_at", None)
    assert servers_api.registry()["scan"] is True
    assert servers_api.registry()["scan"] is False                                  # not again within the minute
    servers_api.report({"scan": servers.parse_scan(_SCAN)})
    servers_api._SEEN.pop("scan_auto_at", None)
    assert servers_api.registry()["scan"] is False                                  # it has one: the normal rhythm


def test_an_image_build_tool_is_the_platform_s_never_a_stack():
    # live 2026-11-18: docker buildx's builder "buildx_buildkit_tossi-ran0" showed as "TossiRAN found on it"
    assert servers.classify("buildx_buildkit_tossi-ran0", "moby/buildkit:buildx-stable-1") == "platform"
    w = {"name": "buildx_buildkit_tossi-ran0", "images": ["moby/buildkit:buildx-stable-1"], "kind": "platform"}
    assert servers.stack_of(w) == ""


def test_a_kubectl_program_alone_is_no_stopped_cluster(tmp_path):
    # live 2026-11-18: three after its RKE2 was removed kept /usr/local/bin/kubectl and was reported "kubeadm, stopped"
    import re as _re
    import subprocess
    s = servers.DISCOVER_SCRIPT
    part = s[s.index('K=""; F=""'):s.index("echo '@@K8S'\n")]
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for prog, body in (("kubectl", "exit 1"), ("sudo", "exit 1"), ("systemctl", 'case "$1" in list-unit-files) echo "$UNITS";; *) exit 3;; esac')):
        (bindir / prog).write_text(f"#!/bin/bash\n{body}\n")
        (bindir / prog).chmod(0o755)

    def flavour(units):
        out = subprocess.run(["bash", "-c", part], capture_output=True, text=True, timeout=20,
                             env={"PATH": f"{bindir}:/usr/bin:/bin", "UNITS": units}).stdout
        return servers.k8s_flavour(out.split("@@K8SFLAVOR", 1)[1].strip())
    assert flavour("") == {}                                                    # no Kubernetes service: nothing
    assert flavour("kubelet.service enabled") == {"name": "kubeadm", "readable": False, "stopped": True}
    assert flavour("rke2-server.service enabled") == {"name": "RKE2", "readable": False, "stopped": True}
    assert _re.search(r"list-unit-files", part)
