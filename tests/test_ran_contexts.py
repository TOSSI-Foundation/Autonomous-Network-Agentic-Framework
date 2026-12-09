# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Every server with Kubernetes becomes a context of the TOSSI RAN deploy agent (deploy_agent/ran_contexts.py)."""
from __future__ import annotations

import os
import stat
import sys

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from deploy_agent import ran_contexts as rc  # noqa: E402


def admin(server="https://127.0.0.1:6443", ctx="kubernetes-admin@kubernetes"):
    return yaml.safe_dump({"apiVersion": "v1", "kind": "Config", "current-context": ctx,
                           "clusters": [{"name": "kubernetes", "cluster": {"server": server, "certificate-authority-data": "Q0E="}}],
                           "users": [{"name": "kubernetes-admin", "user": {"client-certificate-data": "Q0VSVA==", "client-key-data": "S0VZ"}}],
                           "contexts": [{"name": ctx, "context": {"cluster": "kubernetes", "user": "kubernetes-admin"}}]})


def test_a_servers_cluster_becomes_its_own_context_at_its_address():
    one = rc.from_server(admin(), "three", "192.0.2.4")
    assert one["contexts"] == [{"name": "three", "context": {"cluster": "three", "user": "three"}}]
    assert one["clusters"][0]["cluster"]["server"] == "https://192.0.2.4:6443"          # loopback -> its address
    kept = rc.from_server(admin(server="https://10.0.0.7:6443"), "five", "192.0.2.5")
    assert kept["clusters"][0]["cluster"]["server"] == "https://10.0.0.7:6443"          # the cluster's own: kept


def test_merging_keeps_the_others_and_replaces_the_same_name(tmp_path):
    path = str(tmp_path / "kubeconfig")
    rc.merge(path, rc.from_server(admin(), "host", "192.0.2.1"))
    rc.merge(path, rc.from_server(admin(), "three", "192.0.2.4"))
    rc.merge(path, rc.from_server(admin(server="https://127.0.0.1:7443"), "three", "192.0.2.4"))
    doc = yaml.safe_load(open(path))
    assert [c["name"] for c in doc["contexts"]] == ["host", "three"]
    assert [c["cluster"]["server"] for c in doc["clusters"]] == ["https://192.0.2.1:6443", "https://192.0.2.4:7443"]
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and doc["current-context"] == "host"


def test_refresh_adds_reachable_servers_with_kubernetes_and_says_the_others(tmp_path):
    path = str(tmp_path / "kubeconfig")
    servers = [{"name": "host", "host": True, "connected": True},
               {"name": "three", "address": "192.0.2.4", "connected": True},
               {"name": "seven", "address": "192.0.2.7", "connected": True},
               {"name": "nine", "address": "192.0.2.9", "connected": False}]

    def run_for(t):
        return lambda cmd, timeout=600: (0, admin()) if t["name"] == "three" else (1, "cat: no such file")
    said = rc.refresh(servers, run_for, path)
    assert said == ["three: added", "seven: no Kubernetes there yet"]
    assert [c["name"] for c in yaml.safe_load(open(path))["contexts"]] == ["three"]
    assert rc.refresh(servers, run_for, str(tmp_path / "absent" / "kubeconfig")) == []    # RAN agent not installed


def test_a_login_without_passwordless_sudo_is_named_not_mistaken_for_no_kubernetes(tmp_path):
    # RAN team 2026-11-17: a server added with a non-root SSH user runs everything through sudo -n; when that user has
    # no passwordless sudo the read fails, and "no Kubernetes there yet" would send the operator the wrong way
    path = str(tmp_path / "kubeconfig")
    servers = [{"name": "host", "host": True, "connected": True},
               {"name": "six", "address": "192.0.2.6", "user": "kriish", "connected": True},
               {"name": "eight", "address": "192.0.2.8", "connected": True}]

    def run_for(t):
        return lambda cmd, timeout=600: (1, "sudo: a password is required") if t["name"] in ("six", "eight") else (0, admin())
    said = rc.refresh(servers, run_for, path)
    assert said == ["six: not added (kriish needs passwordless sudo there)",
                    "eight: not added (its SSH user needs passwordless sudo there)"]
    doc = yaml.safe_load(open(path)) if os.path.exists(path) else None
    assert not (doc or {}).get("contexts")                  # neither was added to the RAN agents' kubeconfig


def test_a_server_whose_kubernetes_was_removed_loses_its_context_but_an_ssh_failure_keeps_it(tmp_path):
    # live 2026-11-18: three's RKE2 uninstalled; its old context stayed, so TossiRAN showed it as usable and never
    # offered Install Kubernetes
    path = str(tmp_path / "kubeconfig")
    rc.merge(path, rc.from_server(admin(), "three", "192.0.2.4"))
    rc.merge(path, rc.from_server(admin(), "five", "192.0.2.5"))
    servers = [{"name": "three", "address": "192.0.2.4", "connected": True},
               {"name": "five", "address": "192.0.2.5", "connected": True}]

    def run_for(t):   # three: no admin kubeconfig at all (READ_ADMIN's exit 3); five: SSH did not connect (255)
        return lambda cmd, timeout=600: (3, "") if t["name"] == "three" else (255, "ssh: connect timed out")
    said = rc.refresh(servers, run_for, path)
    assert "three: removed (no Kubernetes there any more)" in said
    doc = yaml.safe_load(open(path))
    assert [c["name"] for c in doc["contexts"]] == ["five"] and [c["name"] for c in doc["clusters"]] == ["five"]
    assert doc["current-context"] == "five"
    assert "three: removed (no Kubernetes there any more)" not in rc.refresh(servers, run_for, path)   # once


def test_a_server_off_the_servers_page_loses_its_context_only_when_the_nms_answered(tmp_path):
    # operator 2026-12-09: seven stayed on RAN Deploy after it left the Servers page
    path = str(tmp_path / "kubeconfig")
    for name in ("host", "three", "seven", "nine"):
        rc.merge(path, rc.from_server(admin(), name, "192.0.2.1"))
    servers = [{"name": "host", "host": True, "connected": True},
               {"name": "three", "address": "192.0.2.4", "connected": True},
               {"name": "nine", "address": "192.0.2.9", "connected": False}]       # on the page, not connected

    def run_for(t):
        return lambda cmd, timeout=600: (0, admin())
    rc.refresh(servers, run_for, path)                                                # the NMS did not answer
    assert sorted(rc.names(path)) == ["host", "nine", "seven", "three"]
    said = rc.refresh(servers, run_for, path, known={"host", "three", "nine"})
    assert "seven: removed (no longer on the Servers page)" in said
    assert sorted(rc.names(path)) == ["host", "nine", "three"]                             # nine kept: shown greyed out
