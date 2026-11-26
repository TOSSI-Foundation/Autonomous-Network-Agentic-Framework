# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A step that failed on its arguments is run again with them taken from its own request (operator 2026-10-18: "if
something failing why its not trying like you do?"). Live: read-reference got path '' while its instruction named
/home/three/ran-charms/three-n310-split8.yaml; the run failed and every later step was skipped.
Run:  python3 -m pytest tests/test_selfrepair.py
"""
from __future__ import annotations

import json
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")

from TossiANAF_core import selfrepair, skills  # noqa: E402
from TossiANAF_core.change import reference  # noqa: E402
from TossiANAF_core.model import SkillResult  # noqa: E402

FILE = "/home/three/ran-charms/three-n310-split8.yaml"
STEP = {"path": "", "instruction": f"Read reference configuration from {FILE}"}
SKILL = types.SimpleNamespace(id="read-reference", tags=["changes", "read-only"],
                              description="params {path, words}: the operator's reference configurations")


def call_log():
    seen = []

    def call(p):
        seen.append(dict(p))
        ok = p.get("path") == FILE
        return SkillResult(ok=ok, outputs={} if ok else {"error": "not a plain absolute path: ''"},
                           message="1 matching file" if ok else "not a plain absolute path: ''")
    call.seen = seen
    return call


def test_a_bad_argument_is_fixed_from_the_steps_own_request_and_run_again():
    call = call_log()
    r = selfrepair.run(SKILL, STEP, {}, call, ask=lambda t: json.dumps({"path": FILE}))
    assert r.ok and len(call.seen) == 2 and call.seen[1]["path"] == FILE
    assert r.outputs["repaired"]["arguments"] == {"path": FILE} and "retried with path" in r.message


def test_a_value_the_request_does_not_write_is_never_used():
    call = call_log()
    r = selfrepair.run(SKILL, STEP, {}, call, ask=lambda t: json.dumps({"path": "/etc/invented.yaml"}))
    assert not r.ok and len(call.seen) == 1                       # nothing invented, nothing retried


def test_a_skill_that_changes_the_network_is_never_retried():
    call = call_log()
    writer = types.SimpleNamespace(id="execute", tags=["actuation", "changes-network"], description="x")
    r = selfrepair.run(writer, STEP, {}, call, ask=lambda t: json.dumps({"path": FILE}))
    assert not r.ok and len(call.seen) == 1


def test_a_failure_that_is_not_about_arguments_is_left_as_it_is():
    seen = []

    def call(p):
        seen.append(p)
        return SkillResult(ok=False, message="the knowledge base is not reachable")
    r = selfrepair.run(SKILL, STEP, {}, call, ask=lambda t: json.dumps({"path": FILE}))
    assert not r.ok and len(seen) == 1


def test_read_reference_takes_the_path_its_instruction_names_and_reads_a_named_file(monkeypatch):
    from TossiANAF_core.change import service
    monkeypatch.setattr(service, "is_executor", lambda name: True)
    cmds = []

    def run(cmd):
        cmds.append(cmd)
        if cmd.startswith("find "):
            return "three-n310-split8.yaml\t900\t1790000000.0"
        if cmd.startswith("cat "):
            return "ru_sdr:\n  device_args: type=n3xx,addr=192.168.20.2\n"
        return ""
    real = reference.read
    monkeypatch.setattr(reference, "read", lambda path, words, run_=None: real(path, words, run))
    r = skills.REGISTRY["read-reference"].run(STEP, {}, types.SimpleNamespace(name="infra-agent"))
    assert r.ok, r.message
    assert "-name three-n310-split8.yaml" in cmds[0] and cmds[0].startswith("find /home/three/ran-charms ")
    assert cmds[1] == "cat /home/three/ran-charms/three-n310-split8.yaml"     # the file, not file/file
    assert [f["name"] for f in r.outputs["files"]] == ["three-n310-split8.yaml"]


def test_the_kubelets_cpu_settings_are_read_on_the_host_when_the_api_will_not_say():
    from TossiANAF_core import hostspec
    files = {"/etc/kubelet.yaml": "cpuManagerPolicy: static\nreservedSystemCPUs: 0-1\n"}

    def run(cmd):
        if cmd.startswith("ps "):
            return "/usr/bin/kubelet --config=/etc/kubelet.yaml --topology-manager-policy=single-numa-node"
        return files.get(cmd.split()[-1].strip("'"), "")
    kc = hostspec.kubelet_from_host(run)
    assert kc["cpuManagerPolicy"] == "static" and kc["topologyManagerPolicy"] == "single-numa-node"
    assert hostspec.kubelet_from_host(lambda c: "/bin/kubelet --kubeconfig=/x")["cpuManagerPolicy"] == "none"
    assert hostspec.qos_of([{"resources": {"limits": {"cpu": "4", "memory": "4Gi"},
                                           "requests": {"cpu": "4", "memory": "4Gi"}}}]) == "Guaranteed"
    assert hostspec.qos_of([{"resources": {"limits": {"cpu": "4"}, "requests": {"cpu": "2"}}}]) == "Burstable"


def test_a_planned_pod_is_measured_on_the_host_and_tuning_is_advisory(monkeypatch):
    from TossiANAF_core import hostspec, ocudu, tools
    from TossiANAF_core.change.adapters import helm
    monkeypatch.setattr(tools, "pods_in", lambda ns: ([], ""))
    monkeypatch.setattr(hostspec, "target_node", lambda pj, env: "node1")
    monkeypatch.setattr(hostspec, "node_view", lambda node: {"node": node, "kubelet": None})
    monkeypatch.setattr(hostspec, "kubelet_from_host", lambda: {"cpuManagerPolicy": "none"})
    monkeypatch.setattr(hostspec, "host_view", lambda pcis, reach: {
        "flags": "", "isolated": "0-15", "cpuset": "", "hugepages": {}, "governor": {"ondemand": 12, "performance": 28},
        "sysctl": {"rmem_max": 33554432, "wmem_max": 33554432}, "netdev": {}, "vfio": [], "pcidrv": {},
        "reach": {r: True for r in reach}})
    monkeypatch.setattr(ocudu, "du_split", lambda cfg: {"split": "8", "ru": "uhd",
                                                        "device_args": {"addr": "192.168.20.2"}})
    pre = helm._host_preconditions("ocudu-du-2", "ocudu-du", "ru_sdr: {}\n",
                                   {"resources": {"limits": {"cpu": "4"}, "requests": {"cpu": "2"}}})
    by = {p.id.split(":")[1]: p for p in pre}
    assert by["radio-reach"].met is True and not by["radio-reach"].advisory and "from the node" in \
        by["radio-reach"].detail
    assert by["cpu-manager"].met is False and by["cpu-manager"].advisory
    assert by["cpu-governor"].met is False and by["cpu-isolation"].met is False
    assert all(p.met is not None for p in pre)                              # nothing "not measurable"
    # live 2026-10-18: a pod's own network namespace has no rmem_max — the host's 32 MB do not reach UHD there
    sb = by["uhd-sockbuf"]
    assert sb.met is False and not sb.advisory and "host network" in sb.detail
    on_host = helm._host_preconditions("ocudu-du-2", "ocudu-du", "ru_sdr: {}\n", {"resources": {}},
                                       pod={"hostNetwork": True, "networks": ""})
    assert next(p for p in on_host if p.id.startswith("host:uhd-sockbuf")).met is True
