# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Another Kubernetes on the server (deploy_agent/k8s_other.py), offline, against a pretend server:
  * nothing runs, or a kubeadm cluster: nothing asked
  * one runs: asked; Enter = use; use passes the safety checks and keeps the choice; a later run asks nothing
  * use refuses (changing nothing) when Multus cannot run, TOSSI's namespaces or NodePorts are taken
  * replace lists every namespace, deletes only after "delete" is typed, then checks the ports are free
  * without a terminal nothing is ever deleted
Run:  python3 -m pytest tests/test_deploy_k8s_other.py
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from deploy_agent import k8s_other as ko  # noqa: E402

PODS = "default amf-1\ndefault smf-2\ndefault upf-0\nkube-system cilium-x\n"


class Server:
    def __init__(self, kind="canonical-k8s", nodes="crl-20 Ready control-plane 9d v1.32\n", ds="daemonset.apps/kube-multus-ds\n",
                 ns="namespace/default\nnamespace/kube-system\n", svc="default amf-ngap 31592\n", port5000="0", exclusive=""):
        self.running = kind
        self.pods, self.secrets = PODS, ""
        self.kept = ""
        self.ran: list[str] = []
        self.ports_free_after = True
        self.nodes, self.ds, self.ns, self.svc, self.port5000, self.exclusive = nodes, ds, ns, svc, port5000, exclusive

    def __call__(self, cmd: str):
        self.ran.append(cmd)
        if cmd.startswith("systemctl is-active"):
            unit = cmd.split()[2]
            return (0, "active") if self.running and ko.KINDS[self.running]["unit"] == unit else (3, "inactive")
        if cmd.startswith("cat "):
            return (0, self.kept) if self.kept else (1, "")
        if "printf" in cmd and ko.CHOICE in cmd:
            self.kept = cmd.split("printf '%s\\n' ", 1)[1].rsplit(" > ", 1)[0].strip("'")
            return 0, ""
        if cmd.startswith("rm -f " + ko.CHOICE):
            self.kept = ""
            return 0, ""
        if " get pods -A" in cmd:
            return 0, self.pods
        if " get secret" in cmd:
            return 0, self.secrets
        if " get nodes" in cmd:
            return 0, self.nodes
        if " get ds -A" in cmd:
            return 0, self.ds
        if "cilium-config" in cmd:
            return 0, self.exclusive
        if " get ns " in cmd:
            return 0, self.ns
        if " get svc -A" in cmd:
            return 0, self.svc
        if "sport = :5000" in cmd:
            return 0, self.port5000
        if "sport = :" in cmd:
            return 0, "0" if self.ports_free_after else "1"
        if cmd in ko.KINDS.get(self.running or "", {}).get("remove", []):
            self.running = None
            return 0, ""
        return 0, ""


def go(srv, typed=(), flag="", tty=True):
    said, typed = [], list(typed)
    ask = (lambda p: typed.pop(0) if typed else "") if tty else None
    return ko.decide(srv, flag, ask, said.append), said


def test_nothing_runs_or_kubeadm_asks_nothing():
    (mode, why), said = go(Server(kind=None))
    assert (mode, why, said) == ("none", "", [])


def test_enter_is_use_and_a_later_run_asks_nothing():
    srv = Server()
    (mode, why), said = go(srv, typed=[""])
    assert (mode, why) == ("use", "") and any("another 5G core (default)" in s for s in said)
    assert '"mode": "use"' in srv.kept
    (mode, why), said = go(srv)
    assert (mode, why, said) == ("use", "", [])


def test_use_refuses_and_changes_nothing_when_tossi_cannot_run_there():
    for srv, word in ((Server(ds="", exclusive="true"), "Multus"), (Server(ns="namespace/tossi-nms\n"), "tossi-nms"),
                      (Server(svc="x web 5000\n"), "NodePort 5000"), (Server(nodes="n NotReady w 1d v1\n"), "Ready"),
                      (Server(port5000="1"), "port 5000")):
        (mode, why), _ = go(srv, typed=["use"])
        assert word in why and "Nothing changed" in why and srv.kept == ""
        assert not any(c in srv.ran for c in ko.KINDS["canonical-k8s"]["remove"])


def test_replace_deletes_only_after_delete_is_typed():
    srv = Server()
    (mode, why), said = go(srv, typed=["replace", "yes"])
    assert why == "not deleted: nothing changed" and srv.running == "canonical-k8s"
    (mode, why), said = go(srv, typed=["replace", "delete"])
    assert (mode, why) == ("replace", "") and srv.running is None
    assert any("default: 3 pods" in s for s in said)
    assert any("rm -rf /etc/kubernetes" in c for c in srv.ran)


def test_replace_stops_when_the_cluster_is_not_fully_gone():
    srv = Server()
    srv.ports_free_after = False
    (mode, why), _ = go(srv, typed=["replace", "delete"])
    assert "not fully gone" in why and "6443" in why


def test_without_a_terminal_nothing_is_deleted_and_use_needs_its_checks():
    srv = Server()
    (mode, why), _ = go(srv, tty=False)
    assert (mode, why) == ("use", "") and srv.running == "canonical-k8s"
    srv2 = Server(ns="namespace/tossi-core\n")
    (mode, why), _ = go(srv2, tty=False)
    assert "tossi-core" in why and srv2.running == "canonical-k8s"
    (mode, why), _ = go(Server(), tty=False, flag="replace")
    assert (mode, why) == ("replace", "")


def test_stop_changes_nothing():
    srv = Server()
    (mode, why), _ = go(srv, typed=["stop"])
    assert "nothing changed" in why and srv.kept == "" and srv.running == "canonical-k8s"


def test_a_cluster_running_tossi_is_used_without_a_question():
    srv = Server(kind="rke2", ns="namespace/default\nnamespace/tossi-ran\n")
    srv.pods = PODS + "tossi-ran du-0\ntossi-ran cu-0\n"
    asked, said = [], []
    mode, why = ko.decide(srv, "", lambda q: asked.append(q) or "replace", said.append)
    assert (mode, why) == ("use", "") and asked == []
    assert any("already runs TOSSI (tossi-ran)" in x for x in said)
    assert not any(c for c in srv.ran if "uninstall" in c or "rke2-killall" in c)


def test_a_hand_deployed_tossicore_is_named_with_its_fix():
    srv = Server(kind="rke2", ns="namespace/default\nnamespace/tossi-core\n")
    srv.pods = PODS + "tossi-core amf-1\n"
    srv.secrets = "secret/sh.helm.release.v1.tossi-core.v2\n"
    mode, why = ko.decide(srv, "", lambda q: "use", lambda x: None)
    assert mode == "use" and "make remove in TOSSI-CORE/deploy" in why and "did not make" not in why
    assert srv.kept == ""


def test_tossis_own_rke2_is_never_another_kubernetes():
    srv = Server(kind="rke2")
    srv.kept = json.dumps({"kind": "rke2", "mode": "own"})
    asked = []
    assert ko.decide(srv, "", lambda q: asked.append(q) or "replace", lambda x: None) == ("none", "")
    assert asked == [] and not any("uninstall" in c for c in srv.ran)
