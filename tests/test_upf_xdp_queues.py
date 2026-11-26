# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""An AF_XDP-family UPF reads each port on its first `workers` NIC queues only. Live 2026-10-29: the NIC had 48 queues,
BESS read 1 — the phone had a session, its packets were hashed to another queue, reached the pod's kernel and were
lost: no internet. The check runs only when the deploy record (or the UPF's own config) says the UPF uses AF_XDP; it
reads the setting itself (the RSS table) and, as a second way, the packets landing where BESS does not read."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import datapath  # noqa: E402


def _table(queues):
    rows = [f"{i:5}: " + " ".join(f"{q:5}" for q in queues[i:i + 8]) for i in range(0, len(queues), 8)]
    return "RX flow hash indirection table for x with 48 RX ring(s):\n" + "\n".join(rows) + "\nRSS hash key:\n00:11\n"


class NIC:
    def __init__(self, mode="af_xdp", record_mode="af_xdp", rss=48, per_queue=True, table=True):
        self.conf = {"mode": mode, "workers": 1, "access": {"ifname": "access"}, "core": {"ifname": "core"}}
        self.record = {"upf_mode": record_mode} if record_mode else {}
        self.rss = {"access": list(range(rss)), "core": list(range(rss))}
        self.rx = {"access": {0: 100, 5: 10}, "core": {0: 100}}
        self.noports, self.per_queue, self.table, self.ran = 10, per_queue, table, []
        self.refuse_x = self.refuse_l = self.bess_dead = False
        self.bess_rx, self.nic_rx = 1000, 5000

    def pod(self, pod, container, cmd):
        if cmd[:2] == ["cat", datapath.UPF_CONF]:
            return json.dumps(self.conf)
        if cmd[:2] == ["cat", "/proc/net/snmp"]:
            return f"Udp: InDatagrams NoPorts InErrors\nUdp: 5 {self.noports} 0\n"
        if cmd[:2] == ["ethtool", "-x"]:
            return _table(self.rss[cmd[2]]) if self.table else "[stderr] Operation not supported"
        if cmd[:2] == ["ethtool", "-S"]:
            total = f"     rx_unicast: {self.nic_rx}\n     rx_broadcast: 3\n"
            return total + "\n".join(f"     rx_queue_{q}_packets: {n}" for q, n in self.rx[cmd[2]].items()) \
                if self.per_queue else total
        if cmd[:2] == ["ethtool", "-X"]:
            self.ran.append(cmd)
            if self.refuse_x:
                return "\n[stderr] Cannot set RX flow hash configuration: Invalid argument"
            self.rss[cmd[2]] = [q % int(cmd[4]) for q in range(48)]
            return ""
        if cmd[:2] == ["ethtool", "-L"]:
            self.ran.append(cmd)
            if self.refuse_l:
                return "\n[stderr] Cannot set device channel parameters: Device or resource busy"
            self.rss[cmd[2]] = [0] * 48
            return ""
        if cmd[:3] == ["bessctl", "show", "port"]:
            self.bess_rx += 0 if self.bess_dead else 50
            self.nic_rx += 60
            for side in self.rx:                     # the NIC keeps taking packets in on the queue BESS reads
                self.rx[side][0] += 60
            return f"  accessFast  Driver PMDPort\n       Inc/RX  packets: {self.bess_rx:,}   bytes: 1\n"
        if cmd[:3] == ["ip", "-j", "link"]:
            return json.dumps([{"ifname": cmd[4], "ifalias": {"access": "enp101s0f0", "core": "enp101s0f3"}[cmd[4]]}])
        return ""


def _use(monkeypatch, nic):
    datapath._QSEEN.clear()
    datapath._RXSEEN.clear()
    monkeypatch.setattr(datapath, "_pod", nic.pod)
    monkeypatch.setattr(datapath, "_upf_pod", lambda: "upf-0")
    monkeypatch.setattr(datapath.tools, "configmap_data",
                        lambda name: {"record": json.dumps(nic.record)} if name == "tossi-deploy" else None)


def test_an_af_packet_or_dpdk_upf_is_not_checked_at_all(monkeypatch):
    for mode in ("af_packet", "dpdk"):
        _use(monkeypatch, NIC(mode=mode, record_mode=mode))
        assert datapath._xdp_queue_facts("upf-0") == []


def test_rss_spreading_past_the_queues_bess_reads_is_the_measured_cause(monkeypatch):
    _use(monkeypatch, NIC())
    f = datapath._xdp_queue_facts("upf-0")[0]
    assert f["id"] == "upf-xdp-queues" and f["status"] == "fail" and f["fix"] == "fix-upf-xdp-queues"
    assert f["cause_measured"] and f["datapath"] and "48 queues, BESS reads 1" in f["evidence"]
    assert "deploy record" in f["evidence"]


def test_rss_on_the_read_queues_only_is_healthy(monkeypatch):
    nic = NIC()
    nic.rss = {"access": [0] * 48, "core": [0] * 48}
    _use(monkeypatch, nic)
    assert datapath._xdp_queue_facts("upf-0")[0]["status"] == "ok"


def test_second_way_packets_measured_on_unread_queues_when_the_table_cannot_be_read(monkeypatch):
    nic = NIC(table=False)
    _use(monkeypatch, nic)
    assert datapath._xdp_queue_facts("upf-0")[0]["ok"] is None          # first reading: nothing to compare yet
    nic.rx["access"][5] += 7                                             # 7 packets where BESS does not read
    f = datapath._xdp_queue_facts("upf-0")[0]
    assert f["status"] == "fail" and "7 packet(s) landed where BESS does not read" in f["evidence"]


def test_without_per_queue_counters_the_pod_kernel_shows_what_bess_missed(monkeypatch):
    nic = NIC(table=False, per_queue=False)
    _use(monkeypatch, nic)
    datapath._xdp_queue_facts("upf-0")
    nic.noports += 3
    f = datapath._xdp_queue_facts("upf-0")[0]
    assert f["status"] == "fail" and "NoPorts" in f["evidence"]


def test_the_upfs_own_config_decides_when_there_is_no_deploy_record(monkeypatch):
    _use(monkeypatch, NIC(record_mode=None))
    f = datapath._xdp_queue_facts("upf-0")[0]
    assert f["status"] == "fail" and "the UPF's upf.jsonc" in f["evidence"]


def test_the_repair_sets_the_rss_table_to_the_read_queues_and_rechecks(monkeypatch):
    nic = NIC()
    _use(monkeypatch, nic)
    ok, why = datapath.fix_upf_xdp_queues()
    assert ok, why
    assert ["ethtool", "-X", "access", "equal", "1"] in nic.ran and ["ethtool", "-X", "core", "equal", "1"] in nic.ran
    assert datapath.fix_upf_xdp_queues()[1].endswith("(no-op)")
    _use(monkeypatch, NIC(mode="af_packet", record_mode="af_packet"))
    assert datapath.fix_upf_xdp_queues() == (True, "the UPF does not read its ports through AF_XDP (no-op)")


def _restart_stubs(monkeypatch, nic):
    kube, host = [], []

    def kubectl(args, timeout=30, stdin=None):
        kube.append(args)
        if args[:2] == ["get", "pod"] and "ownerReferences" in args[-1]:
            return "StatefulSet/upf"
        if args[:2] == ["get", "pod"] and args[-1] == "name":
            return "\n[stderr] Error from server (NotFound): pods \"upf-0\" not found"
        if args[:2] == ["get", "pod"]:
            return "True"
        if args[:2] == ["patch", "statefulset"] and '"replicas": 1' in args[-1]:
            nic.rss = {"access": [0] * 48, "core": [0] * 48}      # the restarted UPF took ports set on the host
            nic.bess_dead = False
        return ""

    def node(cmd, **k):
        host.append(cmd)
        if cmd.startswith("test -e"):
            return "here"
        if cmd.startswith("ip link set dev"):
            return "Pre-set maximums:\nCombined: 48\nCurrent hardware settings:\nCombined: 1\n3: x: <UP> mtu 1500\n"
        return ""
    monkeypatch.setattr(datapath.tools, "_kubectl", kubectl)
    monkeypatch.setattr(datapath, "_node", node)
    monkeypatch.setattr(datapath.time, "sleep", lambda s: None)
    return kube, host


def test_a_refused_table_restarts_the_upf_never_changes_the_queue_count_under_it(monkeypatch):
    """Live 2026-10-29: the table was refused ("Invalid argument"); the queue count changed under the running UPF
    rebuilt the rings and BESS received nothing after."""
    nic = NIC()
    nic.refuse_x = True
    _use(monkeypatch, nic)
    kube, host = _restart_stubs(monkeypatch, nic)
    ok, why = datapath.fix_upf_xdp_queues()
    assert ok, why
    assert not [c for c in nic.ran if c[1] == "-L"]                        # never in the UPF pod
    assert "refused: Cannot set RX flow hash configuration: Invalid argument" in why
    assert any("ip link set dev enp101s0f0 xdp off" in h for h in host)


def test_a_dead_af_xdp_socket_is_perceived_and_the_upf_restarted(monkeypatch):
    nic = NIC()
    nic.rss = {"access": [0] * 48, "core": [0] * 48}                       # queues fine...
    nic.bess_dead = True                                                   # ...but BESS receives nothing
    _use(monkeypatch, nic)
    datapath._xdp_queue_facts("upf-0")                                     # first reading
    f = datapath._xdp_queue_facts("upf-0")[0]
    assert f["status"] == "fail" and "AF_XDP socket receives nothing" in f["evidence"] and f["cause_measured"]
    kube, host = _restart_stubs(monkeypatch, nic)
    ok, why = datapath.fix_upf_xdp_queues()
    assert ok and "BESS receives nothing" in why
    assert ["patch", "statefulset", "upf", "--type", "merge", "-p", '{"spec": {"replicas": 0}}'] in kube
    assert "BESS receiving on all ports" in why


def test_when_the_port_cannot_be_changed_in_place_the_upf_restarts_with_the_queues_set(monkeypatch):
    nic = NIC()
    nic.refuse_x = nic.refuse_l = True
    _use(monkeypatch, nic)
    kube, host = _restart_stubs(monkeypatch, nic)
    ok, why = datapath.fix_upf_xdp_queues()
    assert ok, why
    assert [a[-1] for a in kube if a[:2] == ["patch", "statefulset"]] == ['{"spec": {"replicas": 0}}',
                                                                          '{"spec": {"replicas": 1}}']
    assert any("ip link set dev enp101s0f0 xdp off" in h and "ethtool -L enp101s0f0 combined 1" in h for h in host)
    assert any("ip link set dev enp101s0f3 xdp off" in h and "ethtool -X enp101s0f3 equal 1" in h for h in host)


def test_the_upf_is_never_left_stopped_when_the_ports_cannot_be_set(monkeypatch):
    nic = NIC()
    nic.refuse_x = True
    _use(monkeypatch, nic)
    kube, host = _restart_stubs(monkeypatch, nic)
    real = datapath._node
    monkeypatch.setattr(datapath, "_node", lambda cmd, **k: "Current hardware settings:\nCombined: 48\n"
                        if cmd.startswith("ip link set dev") else real(cmd))
    ok, why = datapath.fix_upf_xdp_queues()
    assert not ok and [a[-1] for a in kube if a[:2] == ["patch", "statefulset"]][-1] == '{"spec": {"replicas": 1}}'


def test_a_refused_repair_says_why(monkeypatch):
    nic = NIC()
    real = nic.pod
    nic.pod = lambda pod, c, cmd: ("\n[stderr] Cannot set RX flow hash configuration: Device or resource busy"
                                   if cmd[:2] == ["ethtool", "-X"] else real(pod, c, cmd))
    _use(monkeypatch, nic)
    _restart_stubs(monkeypatch, nic)
    ok, why = datapath.fix_upf_xdp_queues()
    assert ok and "refused: Cannot set RX flow hash configuration: Device or resource busy" in why


def test_the_nic_counter_is_what_lands_on_the_queues_bess_reads():
    st = "     rx_unicast: 7\n     rx_queue_0_packets: 131071\n     rx_queue_1_packets: 5\n"
    assert datapath._nic_rx(st, 1) == 131071 and datapath._nic_rx(st, 2) == 131076
    assert datapath._nic_rx("     rx_unicast: 7\n     rx_multicast: 13\n", 1) == 20          # ice: no rx_packets
    assert datapath._nic_rx("     rx_packets: 9\n", 1) == 9


def test_the_deploy_agent_sets_the_rss_table_before_the_upf_takes_the_ports():
    from deploy_agent import netplan
    sh = netplan.script({"kind": "pf", "ports": ["enp101s0f0", "enp101s0f3"], "rss_queues": 1})
    assert "ethtool -L enp101s0f0 combined 1" in sh and "ethtool -X enp101s0f3 equal 1" in sh
    assert sh.index("ip link set dev enp101s0f0 xdp off") < sh.index("ethtool -L enp101s0f0 combined 1")
    assert "ethtool -X" not in netplan.script({"kind": "pf", "ports": ["enp101s0f0", "enp101s0f3"]})


def test_it_is_a_live_service_repair():
    from master_agent import incidents
    from TossiANAF_core import service_truth
    assert incidents._repair_priority("upf-xdp-queues") == 3 and service_truth.is_user_level("upf-xdp-queues")


def test_bess_deaf_while_the_nic_receives_is_a_structural_fault_the_harm_check_sees(monkeypatch):
    """Live 2026-10-29: a repair left BESS receiving nothing; the harm check skips traffic facts, so it saw no harm."""
    from TossiANAF_core import remediation
    nic = NIC()
    nic.rss = {"access": [0] * 48, "core": [0] * 48}
    _use(monkeypatch, nic)
    datapath._PORTSEEN.clear()
    assert datapath._upf_ports_receiving("upf-0") == []                  # first reading
    assert datapath._upf_ports_receiving("upf-0")[0]["status"] == "ok"
    nic.bess_dead = True
    f = datapath._upf_ports_receiving("upf-0")[0]
    assert f["status"] == "fail" and f["cause_measured"] and f["fix"] == "fix-upf-xdp-queues"
    assert not f["id"].startswith(remediation._TRAFFIC)                    # judged by the harm check


def test_a_dpdk_upf_has_nothing_to_compare(monkeypatch):
    _use(monkeypatch, NIC(mode="dpdk", record_mode="dpdk"))
    assert datapath._upf_ports_receiving("upf-0") == []


def test_a_datapath_fix_is_not_learned_while_the_service_is_down(monkeypatch):
    from types import SimpleNamespace
    from TossiANAF_core import memory, remediation, service_truth
    saved = []
    monkeypatch.setattr(remediation, "_winning_steps", lambda trail, final: [{"action": "fix-upf-xdp-queues"}])
    monkeypatch.setattr(remediation, "_harm", lambda *a: "")
    monkeypatch.setattr(remediation, "confounded", lambda fid: "")
    monkeypatch.setattr(remediation, "fix_context", lambda *a: {})
    monkeypatch.setattr(memory, "save_learned_runbook", lambda *a, **k: saved.append(a) or True)
    diag = SimpleNamespace(fault_id="fact:upf-xdp-queues", evidence=[], rca_struct={})
    dom = SimpleNamespace(name="infra-agent")
    monkeypatch.setattr(service_truth, "serving_now", lambda ttl=20.0: {"serving": False, "evidence": "no UE data"})
    assert remediation._learn_fix(diag, dom, []) == "" and saved == []
    monkeypatch.setattr(service_truth, "serving_now", lambda ttl=20.0: {"serving": True})
    remediation._learn_fix(diag, dom, [])
    assert saved
