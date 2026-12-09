# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The commands the models propose: their class by what they do, a confidence that does not drift, and who decides."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest  # noqa: E402

from TossiANAF_core import cmdrisk  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_record(monkeypatch):
    monkeypatch.setattr(cmdrisk, "_RECORD", {})


K = lambda *a: {"args": list(a)}           # noqa: E731
N = lambda c: {"cmd": c}                    # noqa: E731


def test_the_class_is_what_the_command_does():
    assert cmdrisk.classify("kubectl", K("get", "pods"))[0] == "read"
    assert cmdrisk.classify("kubectl", K("patch", "configmap", "ocudu-cu-config", "-p", "{}"))[0] == "scoped"
    assert cmdrisk.classify("kubectl", K("rollout", "restart", "deploy/ocudu-cu"))[0] == "scoped"
    assert cmdrisk.classify("kubectl", K("delete", "pod", "x"))[0] == "dangerous"
    assert cmdrisk.classify("kubectl", K("patch", "deploy", "x", "--all"))[0] == "dangerous"
    assert cmdrisk.classify("kubectl", K("patch", "statefulset", "mongodb", "-p", "{}"))[0] == "dangerous"
    assert cmdrisk.classify("node", N("ip route show"))[0] == "read"
    assert cmdrisk.classify("node", N("ip route replace 172.250.0.0/16 via 192.168.252.3"))[0] == "scoped"
    assert cmdrisk.classify("node", N("ip route del 172.250.0.0/16"))[0] == "dangerous"
    assert cmdrisk.classify("node", N("rm -rf /var/lib/x"))[0] == "dangerous"
    assert cmdrisk.classify("node", N("systemctl restart kubelet"))[0] == "dangerous"
    assert cmdrisk.classify("node", N("echo 1 > /proc/sys/net/ipv4/ip_forward"))[0] == "dangerous"


def test_the_same_inputs_give_the_same_score_and_a_scoped_proven_command_runs():
    a = K("patch", "configmap", "ocudu-cu-config", "-p", "{}")
    s1 = cmdrisk.confidence("kubectl", a, proven=True, dry_ok=True)[0]
    s2 = cmdrisk.confidence("kubectl", a, proven=True, dry_ok=True)[0]
    assert s1 == s2 == 0.95
    assert cmdrisk.decide("kubectl", a, proven=True, dry_ok=True)[0] == "run"
    assert cmdrisk.decide("kubectl", a, proven=False, dry_ok=False)[0] == "approve"     # 0.70: not proven, no dry run


def test_dangerous_waits_for_the_operator_unless_it_is_a_learned_fix_or_approved():
    d = K("delete", "pod", "upf-0")
    assert cmdrisk.decide("kubectl", d, proven=True, dry_ok=True)[0] == "approve"
    assert cmdrisk.decide("kubectl", d, proven=True, dry_ok=True, learned=True)[0] == "run"
    assert cmdrisk.decide("kubectl", d, proven=False, dry_ok=None, approved=True)[0] == "run"


def test_a_failure_lowers_only_its_own_kind_of_command():
    patch = K("patch", "configmap", "a", "-p", "{}")
    scale = K("scale", "deploy", "b", "--replicas=1")
    before = cmdrisk.confidence("kubectl", scale, proven=True, dry_ok=True)[0]
    cmdrisk.record("kubectl", patch, ok=False)
    assert cmdrisk.confidence("kubectl", patch, proven=True, dry_ok=True)[0] < 0.95
    assert cmdrisk.confidence("kubectl", scale, proven=True, dry_ok=True)[0] == before        # another kind: untouched
    for _ in range(4):
        cmdrisk.record("kubectl", scale, ok=True)
    assert cmdrisk.confidence("kubectl", scale, proven=False, dry_ok=True)[0] == 0.9         # earned, capped at +0.10


def test_a_scoped_kubectl_change_keeps_the_object_as_it_was_for_the_undo():
    got = []

    def get(argv):
        got.append(argv)
        return 0, "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n  resourceVersion: '9'\ndata: {a: b}\n"
    u = cmdrisk.snapshot_undo("kubectl", K("patch", "configmap", "c", "-p", "{}"), get)
    assert got == [["get", "configmap/c", "-o", "yaml"]] and u["action"] == "restore-object"
    assert "resourceVersion" not in u["args"]["yaml"] and "a: b" in u["args"]["yaml"]


def test_checking_what_is_installed_is_a_read():
    # operator 2026-12-09: the intent "docker compose v2 on this server" waited for an approval just to look
    probe = 'docker-compose version 2>&1; which docker-compose 2>&1; docker compose version 2>&1 || echo "docker compose (v2) not found"'
    assert cmdrisk.classify("node", N(probe))[0] == "read"
    for c in ("ls /usr/local/lib/docker/cli-plugins 2>/dev/null", "command -v docker", "dpkg-query -W containerd",
              "apt-cache policy docker.io", "docker info", "kubectl version", "containerd --version"):
        assert cmdrisk.classify("node", N(c))[0] == "read", c
    for c in ("helm upgrade --version", "docker compose up -d", "apt-get install -y docker.io",
              "curl -L https://example.org/x -o /usr/local/bin/docker-compose", "echo 1 > /proc/sys/net/ipv4/ip_forward"):
        assert cmdrisk.classify("node", N(c))[0] != "read", c
