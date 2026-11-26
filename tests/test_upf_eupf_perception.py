# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The UPF agent on an eUPF (the deploy agent's record: upf_type eupf). It has no bessd, pfcp-agent or bessctl: read
as BESS it is "no UPF datapath pod", a false outage the repairs then act on. Read as itself: its pod, its XDP program on
each interface (its start-up log), its PFCP association and sessions (its REST API)."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import datapath, model, tools  # noqa: E402
from tossicore_upf_agent import domain  # noqa: E402

POD = "eupf-6d8f9c7b5-x2k4q"
START = ('2026/10/30 03:18:01 Startup config: map[api_address::8080 interface_name:[access core] '
         'xdp_attach_mode:generic]\n'
         '\x1b[90m2026/10/30 03:18:01\x1b[0m \x1b[32mINF\x1b[0m Attached XDP program to iface "access" (index 2)\n'
         '\x1b[90m2026/10/30 03:18:01\x1b[0m \x1b[32mINF\x1b[0m Attached XDP program to iface "core" (index 3)\n')


def _eupf(monkeypatch, log=START, api=None, record=None):
    api = {"pfcp_associations": {"10.0.1.7": {"ID": "10.0.1.7", "Addr": "10.0.1.7", "NextSessionID": 3}},
           "pfcp_sessions": [{"LocalSEID": 1}, {"LocalSEID": 2}],
           "xdp_stats": {"Aborted": 0, "Drop": 0, "Pass": 12, "Tx": 0, "Redirect": 4410}} if api is None else api
    asked = []
    monkeypatch.setattr(datapath, "deploy_record", lambda: {"upf_type": "eupf", "upf_mode": "af_packet"}
                        if record is None else record)

    def with_container(container, substr=""):
        asked.append(container)
        return POD if container == "eupf" else None
    monkeypatch.setattr(tools, "pod_with_container", with_container)
    monkeypatch.setattr(tools, "pod_phase", lambda pod: "Running")
    monkeypatch.setattr(tools, "pod_readiness", lambda pod: {"ready": 1, "total": 1, "failing": {}, "not_ready": {}})
    monkeypatch.setattr(tools, "_kubectl", lambda args, *a, **k: log if args[0] == "logs" else json.dumps(
        {"status": {"containerStatuses": [{"name": "eupf", "restartCount": 0, "state": {"running": {"startedAt": "x"}}}]}}))

    def pod_exec(substr, cmd, container=None, pod=None):
        path = cmd[-1].rsplit("/api/v1/", 1)[-1]
        return json.dumps(api[path]) if path in api else "[stderr] wget: can't connect to remote host"
    monkeypatch.setattr(tools, "_pod_exec", pod_exec)
    return asked


def _facts(probes):
    return {f["id"]: f for f in domain._pod_facts(model.Signals(probes=probes))}


def test_an_eupf_is_read_as_itself_never_as_a_missing_bess_pod(monkeypatch):
    asked = _eupf(monkeypatch)
    p = domain._probe_primary()
    assert asked == ["eupf"]                                              # never looked for bessd
    assert p["upf_type"] == "eupf" and p["datapath_pod"] == POD and p["datapath_status"] == "Running"
    assert p["eupf_attached"] == ["access", "core"] and p["eupf_attach_mode"] == "generic"
    assert p["eupf_associations"] == {"10.0.1.7": "10.0.1.7"} and p["eupf_sessions"] == 2
    f = _facts(p)
    assert f["upf-datapath-pod"]["status"] == "ok"
    assert f["eupf-xdp-attached"]["status"] == "ok" and "access, core" in f["eupf-xdp-attached"]["evidence"]
    assert f["eupf-pfcp-association"]["status"] == "ok" and f["eupf-sessions"]["sessions"] == 2
    assert not [k for k in f if k.startswith("bess")]                    # no BESS fact about an eUPF


def test_an_interface_without_its_xdp_program_is_named(monkeypatch):
    _eupf(monkeypatch, log=START.split('\n')[0] + "\n" + START.split("\n")[1] + "\n")      # only access attached
    f = _facts(domain._probe_primary())["eupf-xdp-attached"]
    assert f["status"] == "fail" and "no XDP program on core" in f["evidence"] and f["missing"] == ["core"]


def test_no_association_is_a_fault_an_unanswered_api_is_unknown(monkeypatch):
    _eupf(monkeypatch, api={"pfcp_associations": {}, "pfcp_sessions": []})
    f = _facts(domain._probe_primary())
    assert f["eupf-pfcp-association"]["status"] == "fail" and "no PFCP association" in f["eupf-pfcp-association"]["evidence"]
    _eupf(monkeypatch, api={})
    f = _facts(domain._probe_primary())
    assert f["eupf-pfcp-association"]["status"] == "unknown" and "eupf-sessions" not in f


def test_a_missing_eupf_pod_is_the_datapath_down_fault(monkeypatch):
    _eupf(monkeypatch)
    monkeypatch.setattr(tools, "pod_with_container", lambda c, s="": None)
    p = domain._probe_primary()
    assert p == {"upf_type": "eupf", "datapath_pod": None, "datapath_status": "missing"}
    assert domain._datapath_down(model.Signals(probes=p)).score > 0


def test_the_bess_log_analysis_is_not_run_on_an_eupf(monkeypatch):
    from tossicore_upf_agent import live
    _eupf(monkeypatch)
    monkeypatch.setattr(live, "facts", lambda *a: (_ for _ in ()).throw(AssertionError("BESS log analysis on an eUPF")))
    monkeypatch.setattr(live, "poll", lambda: None)
    out = domain._facts(model.Signals(probes=domain._probe_primary()))
    ids = {f["id"] for f in out}
    assert {"upf-datapath-pod", "eupf-xdp-attached", "eupf-pfcp-association"} <= ids
    assert all(f.get("upf") == POD for f in out if f.get("owner") == "upf" and f["id"] != "watched-nfs")


def test_without_a_record_the_upf_is_bess(monkeypatch):
    asked = _eupf(monkeypatch, record={})
    assert domain._upf_kind() == "bess"
    domain._probe_primary()
    assert asked[0] == "bessd"


# --- the infra agent's host checks on an eUPF (datapath.upf_facts / invariants) ------------------------------------
def _neigh_fact(monkeypatch, entries):
    f = {"pod": POD, "upf_type": "eupf", "answers_arp": True, "n3_ip": "192.168.252.3", "n3_prefix": 24,
         "n3_mac": "6e:60:09:40:cf:4f", "n3_ifname": "access", "n3_kind": "macvlan"}
    monkeypatch.setattr(datapath, "_node", lambda cmd, *a, **k: "[]")
    monkeypatch.setattr(datapath, "_subnet_owner", lambda ip, prefix, addrs: ("access", "192.168.252.1"))
    monkeypatch.setattr(datapath, "_route_get", lambda ip: {"dev": "access"})
    monkeypatch.setattr(datapath, "_neigh", lambda ip: entries)
    out = [i for i in datapath._check_invariants(f) if i["id"] == "host-neighbor-n3"]
    return out[0]


def test_a_pin_to_the_previous_upfs_mac_is_wrong_and_its_fix_pins_the_current_one(monkeypatch):
    """Live 2026-10-30: the CNDP UPF's MAC pinned for 192.168.252.3 after the switch to the eUPF — every GTP-U frame
    went to a NIC that was no longer there."""
    f = _neigh_fact(monkeypatch, [{"dev": "access", "lladdr": "50:7c:6f:4a:b3:6c", "state": ["PERMANENT"]}])
    assert f["status"] == "fail" and "not the UPF" in f["evidence"] and not f["foreign_macs"]
    monkeypatch.setattr(datapath, "check_invariants", lambda fresh=False: [f])
    assert datapath.fix_upf_neighbors(dry=True)[1] == \
        "[dry-run] ip neigh replace 192.168.252.3 lladdr 6e:60:09:40:cf:4f dev access nud permanent"


def test_another_device_answering_arp_for_the_upfs_address_is_named(monkeypatch):
    """Live 2026-10-30: a UPF on another LAN server also had 192.168.250.3 and kept winning the host's ARP entry."""
    f = _neigh_fact(monkeypatch, [{"dev": "access", "lladdr": "82:02:3e:95:98:81", "state": ["STALE"]}])
    assert f["status"] == "fail" and f["foreign_macs"] == ["82:02:3e:95:98:81"]
    assert "another device on this L2 network holds the UPF's address" in f["evidence"]


def test_an_eupf_resolved_by_arp_or_not_yet_resolved_is_fine(monkeypatch):
    assert _neigh_fact(monkeypatch, [])["status"] == "ok"                                   # no entry yet: ARP will
    assert _neigh_fact(monkeypatch, [{"dev": "access", "lladdr": "6e:60:09:40:cf:4f", "state": ["REACHABLE"]}])[
        "status"] == "ok"


def test_the_bess_hop_trace_is_not_run_on_an_eupf():
    tr = datapath.trace_uplink({"pod": POD, "upf_type": "eupf", "n3_ip": "192.168.252.3"})
    assert tr["inconclusive"] and tr["hops"][0]["status"] == "unknown"


def test_gtp_u_reaching_the_eupf_is_measured_and_silence_is_unknown_never_health(monkeypatch):
    domain._EUPF_SEEN.clear()
    api = {"pfcp_associations": {"10.0.1.7": {"Addr": "10.0.1.7"}}, "pfcp_sessions": [{"LocalSEID": 4}],
           "xdp_stats": {}, "packet_stats": {"rx_gtp_pdu": 0}, "route_stats": {"fib_lookup_ip4_ok": 0}}
    _eupf(monkeypatch, api=api)
    domain._probe_primary()                                               # first look: nothing to compare yet
    domain._EUPF_SEEN[POD] = (domain._EUPF_SEEN[POD][0] - 30, 0)
    f = _facts(domain._probe_primary())["eupf-uplink-arriving"]
    assert f["status"] == "unknown" and "no GTP-U packet reached the eUPF" in f["evidence"] and "neighbour" in f["evidence"]
    api["packet_stats"] = {"rx_gtp_pdu": 120}
    domain._EUPF_SEEN[POD] = (domain._EUPF_SEEN[POD][0] - 30, 0)
    f = _facts(domain._probe_primary())["eupf-uplink-arriving"]
    assert f["status"] == "ok" and f["gtp_in"] == 120


def test_the_same_text_is_embedded_once_and_only_its_head(monkeypatch):
    """Live 2026-10-30: TEI on ~18 cores embedding the same incident texts every cycle, up to 8000 characters each."""
    import io
    import urllib.request
    from TossiANAF_core import semantic
    semantic._CACHE.clear()
    sent = []

    def urlopen(req, timeout=0):
        sent.append(json.loads(req.data)["inputs"])
        return io.BytesIO(json.dumps([[0.1, 0.2]]).encode())
    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    text = "host-neighbor-n3 FAILED " + "x" * 9000
    assert semantic.tei_embed(text) == [0.1, 0.2] and semantic.tei_embed(text) == [0.1, 0.2]
    assert len(sent) == 1 and len(sent[0]) == semantic.EMBED_CHARS


# --- the downlink half: without it nothing was ever 'served' on the eUPF, so no known-good stack was recorded ----------
def _counters(monkeypatch, gtp, red):
    api = {"pfcp_associations": {"10.0.1.7": {"Addr": "10.0.1.7"}}, "pfcp_sessions": [{"LocalSEID": 4}],
           "xdp_stats": {"aborted": 0, "drop": 0, "pass": 9, "tx": 0, "redirect": red},   # the live (lower-case) keys
           "packet_stats": {"rx_gtp_pdu": gtp}, "route_stats": {"fib_lookup_ip4_ok": 0}}
    _eupf(monkeypatch, api=api)
    return api


def test_downlink_through_the_eupf_is_what_it_redirected_beyond_the_uplink(monkeypatch):
    domain._EUPF_SEEN.clear()
    api = _counters(monkeypatch, 15093, 32280)
    domain._probe_primary()
    domain._EUPF_SEEN[POD] = (domain._EUPF_SEEN[POD][0] - 13, 15093, 32280)
    api["packet_stats"]["rx_gtp_pdu"], api["xdp_stats"]["redirect"] = 15143, 32480    # 50 up, 200 forwarded in all
    f = _facts(domain._probe_primary())
    assert f["eupf-uplink-arriving"]["status"] == "ok"
    dl = f["eupf-downlink-leaving"]
    assert dl["status"] == "ok" and dl["dl_out"] == 150 and "went down to the gNB" in dl["evidence"]
    domain._EUPF_SEEN[POD] = (domain._EUPF_SEEN[POD][0] - 13, 15143, 32480)           # idle: nothing forwarded
    dl = _facts(domain._probe_primary())["eupf-downlink-leaving"]
    assert dl["status"] == "unknown" and dl["dl_out"] == 0                             # silence is not health


def test_the_eupf_counters_make_the_service_count_as_served():
    from TossiANAF_core import service_truth
    service_truth._DATA_SEEN.clear()
    now = 1000.0
    facts = [{"id": "ue:001010100007488", "status": "ok"}, {"id": "pdu:001010100007488", "status": "ok"},
             {"id": "eupf-uplink-arriving", "status": "ok", "collected_at": now},
             {"id": "eupf-downlink-leaving", "status": "ok", "collected_at": now}]
    ok, why = service_truth.serving(facts, now=now)
    assert ok and "eupf-uplink-arriving" in why and "eupf-downlink-leaving" in why
    service_truth._DATA_SEEN.clear()                                                    # (no idle hold from the call above)
    assert not service_truth.serving(facts[:3], now=now)[0]                             # uplink alone is not served
