# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Distributed TossiANAF (design §16, operator 2026-10-18: "TossiANAF on server one manages the RAN on three and the core on
five"), offline: the access an agent gets on a watched server's cluster, the fleet supervisor binding agent roles to the
stacks the operator watches (one per role; a second core WAITS), the instances it renders, how a bound agent reaches its
target (kubeconfig, SSH host commands, port-forwards), and the master asking the right server's executor.
Run:  python3 -m pytest tests/test_fleet.py
"""
from __future__ import annotations

import base64
import json
import re
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ.setdefault("AGENT_NAME", "master-agent")

import yaml  # noqa: E402

from TossiANAF_core import fleet, servers, target  # noqa: E402

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "discovery-three.txt")
# three as another install sees it: its stacks, without a TOSSI Agents master of its own (one with its own: OWN below)
DISC = servers.parse_discovery("".join(l for l in open(FIX) if "\tmaster-agent-" not in l))


# --- the access on the target cluster --------------------------------------------------------------------------- #
def _items(stacks):
    return json.loads(fleet.rbac_manifest(stacks))["items"]


def test_access_gives_each_role_its_catalog_rules_on_the_stacks_namespaces_only():
    items = _items({"ocudu": ["ocudu"], "tossicore": ["aether-5gc"]})
    sas = {i["metadata"]["name"] for i in items if i["kind"] == "ServiceAccount"}
    assert sas == {"tossi-anaf-ran-layers-agent", "tossi-anaf-tossicore-cp-agent",
                   "tossi-anaf-tossicore-upf-agent", "tossi-anaf-infra-agent"}
    roles = {(i["metadata"]["namespace"], i["metadata"]["name"]) for i in items if i["kind"] == "Role"}
    assert ("ocudu", "tossi-anaf-ran-layers-agent") in roles and ("aether-5gc", "tossi-anaf-ran-layers-agent") not in roles
    assert ("aether-5gc", "tossi-anaf-tossicore-upf-agent") in roles and ("ocudu", "tossi-anaf-tossicore-upf-agent") not in roles
    # the server's executor works on every watched namespace
    assert {("ocudu", "tossi-anaf-infra-agent"), ("aether-5gc", "tossi-anaf-infra-agent")} <= roles
    # every binding is to the access namespace's own ServiceAccount
    for b in (i for i in items if i["kind"] in ("RoleBinding", "ClusterRoleBinding")):
        assert b["subjects"] == [{"kind": "ServiceAccount", "name": b["metadata"]["name"].replace(
            f"{fleet.ACCESS_NS}-", "tossi-anaf-") if b["kind"] == "ClusterRoleBinding" else b["metadata"]["name"],
            "namespace": fleet.ACCESS_NS}]


def test_an_agent_outside_the_cluster_may_port_forward_and_the_cp_agent_may_not_exec():
    items = _items({"ocudu": ["ocudu"], "tossicore": ["aether-5gc"]})
    rules = {i["metadata"]["name"]: i["rules"] for i in items if i["kind"] == "Role" and i["metadata"]["namespace"]
             in ("ocudu", "aether-5gc")}
    def can(role, res, verb):
        return any(res in r["resources"] and verb in r["verbs"] for r in rules[role])
    for role in ("tossi-anaf-ran-layers-agent", "tossi-anaf-tossicore-cp-agent", "tossi-anaf-tossicore-upf-agent",
                 "tossi-anaf-infra-agent"):
        assert can(role, "pods/portforward", "create"), role
    assert not can("tossi-anaf-tossicore-cp-agent", "pods/exec", "create")       # as it ran before: read-only
    assert can("tossi-anaf-tossicore-upf-agent", "pods/exec", "create")          # bessctl
    assert not can("tossi-anaf-tossicore-cp-agent", "secrets", "get")


def test_bootstrap_mints_one_token_per_role_and_a_failure_never_echoes_a_token():
    s = fleet.bootstrap_script(["cu-agent", "infra-agent"])
    assert "create token tossi-anaf-cu-agent" in s and "create token tossi-anaf-infra-agent" in s
    assert f"--duration={fleet.TOKEN_S}s" in s and "apply -f -" in s
    out = "@@CA Q0E=\n@@API https://127.0.0.1:6443\n@@TOKEN cu-agent eyJabc.def\n@@TOKEN infra-agent eyJxyz.uvw\n"
    r = fleet.parse_bootstrap(out)
    assert r == {"ca": "Q0E=", "port": 6443, "tokens": {"cu-agent": "eyJabc.def", "infra-agent": "eyJxyz.uvw"}}
    assert fleet.parse_bootstrap("@@CA Q0E=\n@@API https://127.0.0.1:16443/\n@@TOKEN cu-agent t\n")["port"] == 16443
    bad = fleet.parse_bootstrap("@@TOKEN cu-agent eyJsecret.part\nsomething broke")
    assert "error" in bad and "eyJsecret" not in bad["error"]
    assert fleet.parse_bootstrap("@@ERR no kubectl on this server can administer its cluster") == {
        "error": "no kubectl on this server can administer its cluster"}


def test_a_role_kubeconfig_reaches_the_api_by_the_servers_address_with_its_own_ca():
    kc = yaml.safe_load(fleet.kubeconfig("three", "192.168.1.113", 6443, "Q0E=", "tok", "ocudu"))
    cl = kc["clusters"][0]["cluster"]
    assert cl == {"server": "https://192.168.1.113:6443", "certificate-authority-data": "Q0E=",
                  "tls-server-name": "kubernetes"}
    assert kc["users"][0]["user"] == {"token": "tok"} and kc["contexts"][0]["context"]["namespace"] == "ocudu"


# --- an instance and its target ------------------------------------------------------------------------------------ #
def test_instance_names():
    assert target.role_of("infra-agent@three") == "infra-agent" and target.server_of("infra-agent@three") == "three"   # 1.59 names
    assert target.role_of("infra-agent-192-168-1-115") == "infra-agent"
    assert target.server_of("infra-agent-192-168-1-115") == "192-168-1-115"
    assert target.role_of("tossicore-cp-agent") == "tossicore-cp-agent" and target.server_of("tossicore-cp-agent") == ""
    assert target.role_of("cu-agent") == "cu-agent" and target.server_of("du-agent") == ""
    # the Registry Center takes only letters, digits, '-', '_' and spaces in a card's name (it refused '@': HTTP 422)
    assert re.fullmatch(r"[A-Za-z0-9_\- ]+", target.instance("infra-agent", "192-168-1-115"))
    assert target.role_of("du-agent") == "du-agent" and target.server_of("du-agent") == ""
    assert target.instance("infra-agent", "five") == "infra-agent-five"
    assert target.k8s_name("infra-agent@five") == "infra-agent-five"


def test_host_commands_of_another_servers_executor_go_over_ssh_as_root(monkeypatch):
    monkeypatch.setattr(target, "HOST_SERVER", "")
    assert target.host_command("ip -j route") == "ip -j route"
    monkeypatch.setattr(target, "HOST_SERVER", "three")
    monkeypatch.setenv("TOSSIANAF_HOST_ADDRESS", "192.168.1.113")
    monkeypatch.setenv("TOSSIANAF_HOST_USER", "three")
    cmd = target.host_command("ip -j route")
    assert cmd.startswith("ssh ") and "three@192.168.1.113" in cmd and "sudo -n bash -lc" in cmd
    assert "BatchMode=yes" in cmd and "ControlMaster=auto" in cmd
    monkeypatch.setenv("TOSSIANAF_HOST_USER", "")
    assert "[target-error]" in target.host_command("true")


def test_node_exec_runs_on_the_bound_server_but_the_server_watch_stays_local(monkeypatch):
    from TossiANAF_core import node_tools
    ran = []

    class R:
        returncode, stdout, stderr = 0, "ok", ""
    monkeypatch.setattr(node_tools.subprocess, "run", lambda argv, **kw: ran.append(argv[-1]) or R())
    monkeypatch.setattr(target, "HOST_SERVER", "three")
    monkeypatch.setenv("TOSSIANAF_HOST_ADDRESS", "192.168.1.113")
    monkeypatch.setenv("TOSSIANAF_HOST_USER", "three")
    node_tools.node_exec("helm list -A")
    node_tools.node_exec("cat /var/lib/tossi-anaf/ssh/id_ed25519.pub", local=True)
    assert ran[0].startswith("ssh ") and "helm list -A" in ran[0]
    assert ran[1] == "cat /var/lib/tossi-anaf/ssh/id_ed25519.pub"


def test_service_urls_of_a_remote_target_go_through_a_forward_and_TossiANAFs_own_never(monkeypatch):
    monkeypatch.setattr(target, "TARGET", "")
    assert target.http_url("http://webui.aether-5gc:5000/api") == "http://webui.aether-5gc:5000/api"
    monkeypatch.setattr(target, "TARGET", "five/tossicore")
    monkeypatch.setenv("KUBECONFIG", "/var/run/tossi-anaf-target/kubeconfig")
    asked = []
    monkeypatch.setattr(target, "_forward", lambda ns, ref, port: asked.append((ns, ref, port)) or (41001, ""))
    assert target.http_url("http://webui.aether-5gc:5000/api/x?y=1") == "http://127.0.0.1:41001/api/x?y=1"
    assert target.http_url("http://prometheus-operated.monitoring.svc.cluster.local:9090") == "http://127.0.0.1:41001"
    assert target.http_url("http://master-agent.tossi-anaf:8090/api") == "http://master-agent.tossi-anaf:8090/api"
    assert target.http_url("http://10.43.0.5:5000/") == "http://10.43.0.5:5000/"
    assert asked == [("aether-5gc", "svc/webui", 5000), ("monitoring", "svc/prometheus-operated", 9090)]
    assert target.endpoint("ocudu", "ocudu-cu-0", "10.42.0.9", 8001) == ("127.0.0.1", 41001, "")
    monkeypatch.setattr(target, "_forward", lambda *a: (None, "port-forward failed: no such service"))
    try:
        target.http_url("http://prometheus-operated.monitoring:9090/api")
        raise AssertionError("an unreachable service must be an error, not a silent wrong URL")
    except OSError as e:
        assert "no such service" in str(e)


def test_a_local_instance_reaches_pods_by_their_address(monkeypatch):
    monkeypatch.setattr(target, "TARGET", "")
    assert target.endpoint("ocudu", "ocudu-cu-0", "10.42.0.9", 8001) == ("10.42.0.9", 8001, "")


# --- the fleet supervisor ------------------------------------------------------------------------------------------ #
def _fleet(monkeypatch, reg, disc):
    from master_agent import servers_api, supervisor
    r = servers_api._reg()
    for k in list(r):
        del r[k]
    for k, v in reg.items():
        r[k] = v
    servers_api._SEEN["discovery"] = dict(disc)
    # what another test file left behind (servers_api is shared): no host discovery, no stacks chosen on the host
    servers_api._SEEN["self_discovery"] = {}
    servers_api._SEEN["scan"] = {}                               # its networks are the host's own addresses too
    servers_api._self_rec().pop("watch", None)
    servers_api._self_rec().pop("name", None)                    # the host's name is kept once given (self_name)
    b = supervisor._bindings()
    for k in list(b):
        del b[k]
    return supervisor


THREE = {"address": "192.168.1.113", "user": "three", "port": 22, "connected_at": 1.0}
FIVE = {"address": "192.168.1.115", "user": "five", "port": 22, "connected_at": 1.0}


def test_watching_the_ran_on_three_and_the_core_on_five_binds_each_role_and_one_executor_per_server(monkeypatch):
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"]},
                              "five": {**FIVE, "watch_stacks": ["tossicore"]}}, {"three": DISC, "five": DISC})
    inst, status = sv.plan()
    assert set(inst) == {"ran-layers-agent", "tossicore-cp-agent", "tossicore-upf-agent",
                         "infra-agent-three", "infra-agent-five"}
    du, cp = inst["ran-layers-agent"], inst["tossicore-cp-agent"]
    assert (du["server"], du["stack"], du["deploy"]) == ("three", "ocudu", "ran-layers-agent")
    assert du["env"]["TOSSIANAF_TARGET"] == "three/ocudu" and du["env"]["INFRA_AGENT_NAME"] == "infra-agent-three"
    assert du["env"]["TOSSIANAF_EXECUTORS"] == "infra-agent-three,ran-layers-agent"
    assert du["env"]["TOSSICORE_NS"] == "ocudu" and du["secret"] == "tossi-anaf-access-three-ran-layers-agent"
    assert cp["env"]["TOSSIANAF_EXECUTORS"] == "infra-agent-five" and cp["env"]["TOSSICORE_NS"] == "tossi-core"
    i5 = inst["infra-agent-five"]
    assert i5["deploy"] == "infra-agent-five" and i5["env"]["TOSSIANAF_HOST_SERVER"] == "five"
    assert i5["env"]["TOSSIANAF_HOST_ADDRESS"] == "192.168.1.115" and i5["env"]["TOSSIANAF_HOST_USER"] == "five"
    assert i5["env"]["TOSSIANAF_INFRA_SCOPE"] == "tossicore" and inst["infra-agent-three"]["env"]["TOSSIANAF_INFRA_SCOPE"] == "ocudu"
    assert i5["env"]["AGENT_ADVERTISE_URL"] == "http://infra-agent-five.tossi-anaf:8000"
    assert status["three/ocudu"]["state"] == "bound" and status["five/tossicore"]["state"] == "bound"
    assert sv.infra_for("tossicore") is None                 # nothing reconciled yet: the snapshot is the last cycle's


def test_every_watched_stack_gets_its_own_agents_and_the_first_keeps_the_plain_names(monkeypatch):
    """Operator 2026-11-27: "two stacks ... a third, a fourth: I want all". The first stack of a kind keeps the plain
    role names (ran-layers-agent); each further one gets <role>-<server> for ALL its roles, its own executors and its server's infra agent."""
    sv = _fleet(monkeypatch, {"five": {**FIVE, "watch_stacks": ["tossicore"]}}, {"five": DISC, "three": DISC})
    sv.plan()
    from master_agent import servers_api
    servers_api._reg()["three"] = {**THREE, "watch_stacks": ["ocudu", "tossicore"]}
    inst, status = sv.plan()
    assert inst["tossicore-cp-agent"]["server"] == "five"                    # the running one never moves
    cp3 = inst["tossicore-cp-agent-three"]
    assert (cp3["server"], cp3["stack"], cp3["role"], cp3["deploy"]) == ("three", "tossicore", "tossicore-cp-agent", "tossicore-cp-agent-three")
    assert cp3["env"]["AGENT_NAME"] == "tossicore-cp-agent-three"
    assert cp3["env"]["AGENT_ADVERTISE_URL"] == "http://tossicore-cp-agent-three.tossi-anaf:8000"
    assert "tossicore-upf-agent-three" in inst and status["three/tossicore"]["state"] == "bound"
    assert status["three/ocudu"]["state"] == "bound" and inst["ran-layers-agent"]["server"] == "three"    # the first RAN: plain names
    assert inst["ran-layers-agent"]["env"]["TOSSIANAF_EXECUTORS"] == "infra-agent-three,ran-layers-agent"
    servers_api._reg()["four"] = {**THREE, "address": "192.168.1.114", "watch_stacks": ["ocudu"]}
    servers_api._SEEN["discovery"] = {"five": DISC, "three": DISC, "four": DISC}
    inst, _ = sv.plan()
    du4 = inst["ran-layers-agent-four"]                                             # a second RAN: its own, executors its own
    assert du4["env"]["TOSSIANAF_EXECUTORS"] == "infra-agent-four,ran-layers-agent-four" and "ran-layers-agent-four" in inst
    # each keeps what the agents it took over from learned, named for its own stack (the CU and DU agents, 2026-12-07)
    assert inst["ran-layers-agent"]["env"]["AGENT_FORMER_NAMES"] == "cu-agent,du-agent"
    assert du4["env"]["AGENT_FORMER_NAMES"] == "cu-agent-four,du-agent-four"
    assert inst["tossicore-cp-agent"]["env"]["AGENT_FORMER_NAMES"] == ""
    servers_api._reg()["five"] = {**FIVE, "watch_stacks": []}              # the operator stops watching five's core
    inst, _ = sv.plan()
    assert "tossicore-cp-agent" not in inst and "infra-agent-five" not in inst and "tossicore-cp-agent-three" in inst


def test_a_stack_without_agents_or_not_on_kubernetes_is_said_never_half_watched(monkeypatch):
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["open5gs", "oai"]}}, {"three": DISC})
    inst, status = sv.plan()
    assert inst == {} and status["three/open5gs"]["state"] == "unsupported"
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"]}}, {})
    inst, status = sv.plan()
    assert inst == {} and status["three/ocudu"]["state"] == "waiting"
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"], "connected_at": None}}, {"three": DISC})
    assert sv.plan() == ({}, {})


def test_a_stopped_cluster_keeps_its_servers_infra_agent_to_start_it_and_its_bindings(monkeypatch):
    """Three after a power cut (2026-11-27): rke2 installed, not started at boot. Its watched RAN is not gone: the
    infra agent stays (its restore-known-good starts the cluster), the RAN's own agents wait, nothing is unbound."""
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"]}}, {"three": DISC})
    inst, _ = sv.plan()
    assert {"ran-layers-agent", "infra-agent-three"} <= set(inst)
    from master_agent import servers_api
    down = {"host": {}, "addrs": [], "nics": [], "k8s": False, "workloads": [], "discovered_at": 2e9,
            "k8s_flavour": {"name": "RKE2", "readable": False, "stopped": True}}
    servers_api._SEEN["discovery"] = {"three": down}
    for _ in range(3):                                            # long past GONE_S: still not gone
        inst, status = sv.plan()
    assert set(inst) == {"infra-agent-three"} and inst["infra-agent-three"]["env"]["TOSSIANAF_HOST_ADDRESS"] == "192.168.1.113"
    assert status["three/ocudu"]["state"] == "waiting" and "RKE2 on 192.168.1.113 is stopped" in status["three/ocudu"]["why"]
    assert {x["stack"] for x in sv._bindings().values()} == {"ocudu"}     # kept: back as soon as the cluster runs
    servers_api._SEEN["discovery"] = {"three": DISC}
    inst, status = sv.plan()
    assert {"ran-layers-agent", "infra-agent-three"} <= set(inst) and status["three/ocudu"]["state"] == "bound"


def test_a_server_never_watched_gets_no_agent_even_with_its_cluster_stopped(monkeypatch):
    down = {"host": {}, "addrs": [], "nics": [], "k8s": False, "workloads": [], "discovered_at": 2e9,
            "k8s_flavour": {"name": "RKE2", "readable": False, "stopped": True}}
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": []}}, {"three": down})
    assert sv.plan() == ({}, {})


def _dep(name, env=(), labels=None):
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name, "namespace": "tossi-anaf", "resourceVersion": "7", "uid": "u",
                         "labels": labels or {"app": name}, "annotations": {}},
            "spec": {"replicas": 0, "selector": {"matchLabels": {"app": name}},
                     "template": {"metadata": {"labels": {"app": name}}, "spec": {
                         "containers": [{"name": "agent", "image": "tossi-anaf-agents:1.59",
                                         "env": [{"name": k, "value": v} for k, v in env],
                                         "envFrom": [{"configMapRef": {"name": "tossi-anaf-config"}}],
                                         "volumeMounts": [{"name": "store", "mountPath": "/var/lib/tossi-anaf"}]}],
                         "volumes": [{"name": "store", "persistentVolumeClaim": {"claimName": "tossi-anaf-store"}}]}}},
            "status": {"replicas": 0}}


def test_a_bound_deployment_gets_its_target_its_access_and_the_site_values_win(monkeypatch):
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"]}}, {"three": DISC})
    inst, _ = sv.plan()
    base = _dep("ran-layers-agent", [("AGENT_NAME", "ran-layers-agent"), ("TOSSIANAF_CHARTS", "x=/home/three/c"),
                             ("TOSSIANAF_EXECUTORS", "infra-agent")])
    d = sv._bound(base, inst["ran-layers-agent"], 1, {"TOSSIANAF_CHARTS"})
    c = d["spec"]["template"]["spec"]["containers"][0]
    env = {e["name"]: e["value"] for e in c["env"]}
    assert env["AGENT_NAME"] == "ran-layers-agent" and "TOSSIANAF_CHARTS" not in env          # the operator's site file sets it
    assert env["TOSSIANAF_EXECUTORS"] == "infra-agent-three,ran-layers-agent"
    assert env["KUBECONFIG"] == "/var/run/tossi-anaf-target/kubeconfig"
    assert [e["name"] for e in c["env"]].count("TOSSIANAF_EXECUTORS") == 1
    assert c["envFrom"][-1] == {"configMapRef": {"name": "tossi-anaf-site-three", "optional": True}}
    assert {"name": "target-access", "secret": {"secretName": "tossi-anaf-access-three-ran-layers-agent", "defaultMode": 0o444}} \
        in d["spec"]["template"]["spec"]["volumes"]
    assert d["spec"]["replicas"] == 1 and "status" not in d and "uid" not in d["metadata"]
    assert d["metadata"]["annotations"]["agents.tossi.org/target"] == "three/ocudu"
    again = sv._bound(d, inst["ran-layers-agent"], 1, {"TOSSIANAF_CHARTS"})                    # idempotent: same hash
    assert again["metadata"]["annotations"]["agents.tossi.org/fleet-hash"] == d["metadata"]["annotations"]["agents.tossi.org/fleet-hash"]
    assert again["spec"] == d["spec"]


class _Kube:
    """A fake kubectl for the tossi-anaf namespace: deployments, services, secrets, configmaps."""

    def __init__(self, deps, secrets=(), site=None):
        self.objs = {("deployment", d["metadata"]["name"]): d for d in deps}
        for s in secrets:
            self.objs[("secret", s["metadata"]["name"])] = s
        if site:
            self.objs[("configmap", site["metadata"]["name"])] = site
        self.calls = []
        self.refuse_patch = False

    def __call__(self, args, stdin=None, timeout=30):
        self.calls.append(" ".join(args))
        verb = args[0]
        if verb == "get":
            kind = {"deploy": "deployment", "secret": "secret", "configmap": "configmap", "service": "service"}[args[1]]
            if len(args) > 2 and not args[2].startswith("-"):
                o = self.objs.get((kind, args[2]))
                return (0, json.dumps(o)) if o else (1, "NotFound")
            items = [o for (k, _), o in self.objs.items() if k == kind]
            return 0, json.dumps({"items": items})
        if verb in ("create", "replace", "apply"):
            o = json.loads(stdin)
            o.setdefault("metadata", {})["resourceVersion"] = "8"
            self.objs[(o["kind"].lower(), o["metadata"]["name"])] = o
            return 0, "ok"
        if verb == "scale":      # like the live cluster: the master's Role has no deployments/scale (2026-11-13)
            return 1, 'Error from server (Forbidden): cannot patch resource "deployments/scale"'
        if verb == "patch":
            if self.refuse_patch:
                return 1, "Error from server (Forbidden): patch refused"
            self.objs[("deployment", args[2])]["spec"].update(json.loads(args[args.index("-p") + 1])["spec"])
            return 0, "patched"
        if verb == "delete":
            for n in args[1].split(","):
                self.objs.pop(({"deploy": "deployment"}.get(n, n), args[2]), None)
            return 0, "deleted"
        return 1, f"unexpected {args}"


def _secret(server, role, ttl=3600):
    return {"kind": "Secret", "metadata": {"name": fleet.secret_name(server, role),
                                           "labels": {"agents.tossi.org/server": server, "agents.tossi.org/role": role},
                                           "annotations": {"agents.tossi.org/expires-at": str(int(time.time() + ttl))}}}


def test_reconcile_starts_an_instance_only_with_its_access_then_changes_nothing(monkeypatch):
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"]}}, {"three": DISC})
    kube = _Kube([_dep("ran-layers-agent"), _dep("infra-agent", [("AGENT_NAME", "infra-agent")])])
    monkeypatch.setattr(sv, "_kubectl", kube)
    monkeypatch.setattr(sv, "_secrets", lambda: {k: v for k, v in (
        ((o["metadata"]["labels"]["agents.tossi.org/server"], o["metadata"]["labels"]["agents.tossi.org/role"]),
         float(o["metadata"]["annotations"]["agents.tossi.org/expires-at"]))
        for (kind, _), o in kube.objs.items() if kind == "secret")})
    sv.reconcile()
    assert not any(c.startswith(("create", "replace")) for c in kube.calls)          # no access yet: nothing runs
    assert sv.snapshot()["status"]["three/ocudu"]["state"] == "access"
    for role in ("ran-layers-agent", "infra-agent"):
        s = _secret("three", role)
        kube.objs[("secret", s["metadata"]["name"])] = s
    sv.reconcile()
    assert kube.objs[("deployment", "ran-layers-agent")]["spec"]["replicas"] == 1
    i3 = kube.objs[("deployment", "infra-agent-three")]
    env = {e["name"]: e["value"] for e in i3["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["AGENT_NAME"] == "infra-agent-three" and env["TOSSIANAF_HOST_SERVER"] == "three"
    assert i3["spec"]["selector"] == {"matchLabels": {"app": "infra-agent-three"}}
    assert ("service", "infra-agent-three") in kube.objs
    assert kube.objs[("deployment", "infra-agent")]["spec"]["replicas"] == 0          # the TossiANAF host's own: untouched
    assert sv.snapshot()["status"]["three/ocudu"]["state"] == "bound"
    assert sv.executors() == {"infra-agent-three"} and sv.infra_for("ocudu") == "infra-agent-three"
    n = len(kube.calls)
    sv.reconcile()
    assert not any(c.startswith(("create", "replace", "scale", "patch", "delete")) for c in kube.calls[n:])
    # a new image on the TossiANAF host's infra Deployment reaches every server's executor (2026-10-19: they stayed on
    # 1.59 — an executor was rebuilt from itself, never from the base)
    kube.objs[("deployment", "infra-agent")]["spec"]["template"]["spec"]["containers"][0]["image"] = "tossi-anaf-agents:9.99"
    sv.reconcile()
    assert kube.objs[("deployment", "infra-agent-three")]["spec"]["template"]["spec"]["containers"][0]["image"] == \
        "tossi-anaf-agents:9.99"
    from master_agent import servers_api
    servers_api._reg()["three"] = {**THREE, "watch_stacks": []}                       # unwatched
    sv.reconcile()
    assert kube.objs[("deployment", "ran-layers-agent")]["spec"]["replicas"] == 0
    assert ("deployment", "infra-agent-three") not in kube.objs


def test_access_is_kept_in_a_secret_per_role_and_only_known_roles(monkeypatch):
    from master_agent import supervisor as sv
    kube = _Kube([])
    monkeypatch.setattr(sv, "_kubectl", kube)
    r = sv.store_access({"server": "five", "kubeconfigs": {"tossicore-cp-agent": "apiVersion: v1\n", "evil": "x"}})
    assert r["stored"] == ["tossicore-cp-agent"] and "evil" in r["failed"]
    s = kube.objs[("secret", "tossi-anaf-access-five-tossicore-cp-agent")]
    assert base64.b64decode(s["data"]["kubeconfig"]).decode() == "apiVersion: v1\n"
    assert s["metadata"]["labels"]["agents.tossi.org/role"] == "tossicore-cp-agent"
    assert sv.store_access({"server": "../x", "kubeconfigs": {"ran-layers-agent": "x"}})["ok"] is False


# --- the master asks the right server's executor -------------------------------------------------------------------- #
def test_the_executor_on_the_server_of_the_agents_the_intent_is_about_is_asked_first(monkeypatch):
    from master_agent import supervisor, understand
    monkeypatch.setattr(supervisor, "instances", lambda: {
        "ran-layers-agent": {"server": "three", "role": "ran-layers-agent", "stack": "ocudu"},
        "tossicore-cp-agent": {"server": "five", "role": "tossicore-cp-agent", "stack": "tossicore"},
        "infra-agent-three": {"server": "three", "role": "infra-agent", "stack": "ocudu"},
        "infra-agent-five": {"server": "five", "role": "infra-agent", "stack": "tossicore"}})
    assert understand.executors(["tossicore-cp-agent"]) == ["infra-agent-five", "infra-agent-three"]
    assert understand.executors(["ran-layers-agent"]) == ["infra-agent-three", "infra-agent-five"]
    assert "infra-agent" not in understand.executors()          # the TossiANAF host's own knows neither server
    monkeypatch.setattr(supervisor, "instances", lambda: {})
    from TossiANAF_core import config
    assert understand.executors(["ran-layers-agent"]) == sorted(config.EXECUTORS)    # one cluster: as before


def test_the_judge_needs_the_infra_agent_on_the_cores_server_for_ue_internet():
    from master_agent import judge
    now = time.time()
    f = {"id": "hop:nat-out", "status": "ok", "owner": "infra", "collected_at": now}
    store = {"tossicore-cp-agent": {"ts": now, "facts": []}, "infra-agent": {"ts": now, "facts": []},
             "infra-agent-five": {"ts": now - 999, "facts": [f]}}
    v = judge.judge(store, now, expected={"tossicore-cp-agent", "infra-agent", "infra-agent-five"},
                    infra="infra-agent-five")
    assert v["services"]["ue-internet"]["health"] == "unknown"
    assert "no facts from infra-agent-five" in v["services"]["ue-internet"]["unknown"]
    store["infra-agent-five"]["ts"] = now
    v = judge.judge(store, now, expected={"tossicore-cp-agent", "infra-agent", "infra-agent-five"},
                    infra="infra-agent-five")
    assert v["services"]["ue-internet"]["health"] == "ok"
    f2 = {**f, "status": "fail"}
    store["infra-agent-five"]["facts"] = [f2]
    v = judge.judge(store, now, expected={"infra-agent-five"}, infra="infra-agent-five")
    assert v["services"]["ue-internet"]["first_failure"]["agent"] == "infra-agent-five"


def test_the_tossi_anaf_host_registered_as_a_server_is_never_reached_over_ssh_from_itself():
    from master_agent import servers_api
    r = servers_api._reg()
    for k in list(r):
        del r[k]
    r["one"] = {"address": "192.168.1.111", "user": "one", "port": 22}
    r["three"] = dict(THREE)
    servers_api._SEEN["self_discovery"] = {"addrs": {"eno1": ["192.168.1.111/24"]}}
    assert [s["name"] for s in servers_api.registry()["servers"]] == ["three"]
    assert [s["name"] for s in servers_api.listing()["servers"]] == ["three"]
    servers_api._SEEN["self_discovery"] = {}


# --- the infra agent sets the access up, renews it, takes it away ---------------------------------------------------- #
def test_access_is_set_up_once_renewed_at_half_life_and_revoked_when_unwatched(monkeypatch):
    from infra_agent import remote
    srv = {"name": "three", **THREE, "watch_stacks": ["ocudu"]}
    remote._ST.update(disc={"three": DISC}, watch={"three": {"reachable": True}}, access={}, access_busy=set())
    ran, sent = [], []

    def node_exec(cmd, timeout=30, stdin=None, local=False):
        ran.append((cmd, stdin, local))
        if "REVOKED" in cmd:
            return "@@REVOKED"
        return "@@CA Q0E=\n@@API https://127.0.0.1:6443\n" + "".join(
            f"@@TOKEN {r} tok-{r}\n" for r in ("ran-layers-agent", "infra-agent"))
    monkeypatch.setattr(remote.node_tools, "node_exec", node_exec)
    monkeypatch.setattr(remote, "_master", lambda path, body=None: sent.append((path, body)) or {"ok": True})

    class Now:                                          # threads run inline
        def __init__(self, target, args, **kw):
            self.t, self.a = target, args

        def start(self):
            self.t(*self.a)
    monkeypatch.setattr(remote.threading, "Thread", Now)
    t0 = time.time()
    remote._access_cycle([srv], t0)
    assert len(ran) == 1 and ran[0][2] is True and "ssh " in ran[0][0]            # from the TossiANAF host, over SSH
    assert json.loads(ran[0][1])["kind"] == "List"                                  # the RBAC goes on stdin
    path, body = next(x for x in sent if x[0] == "/api/v1/agents/fleet/access")   # the access upload, whatever else was read first
    assert path == "/api/v1/agents/fleet/access" and set(body["kubeconfigs"]) == {"ran-layers-agent", "infra-agent"}
    kc = yaml.safe_load(body["kubeconfigs"]["ran-layers-agent"])
    assert kc["clusters"][0]["cluster"]["server"] == "https://192.168.1.113:6443"
    assert kc["users"][0]["user"]["token"] == "tok-ran-layers-agent"
    remote._access_cycle([srv], t0 + 60)
    assert len(ran) == 1                                                            # fresh: nothing again
    remote._access_cycle([srv], t0 + remote.RENEW_S + 1)
    assert len(ran) == 2                                                            # renewed at half life
    remote._ST["disc"] = {}
    remote._access_cycle([srv], t0 + 2 * remote.RENEW_S + 2)
    assert len(ran) == 2                                                            # discovery unknown: kept, untouched
    remote._access_cycle([{**srv, "watch_stacks": []}], t0 + 2 * remote.RENEW_S + 3)
    assert "@@REVOKED" in ran[-1][0] and "three" not in remote._ST["access"]


def test_an_infra_instance_scoped_to_the_ran_never_traces_the_core():
    import importlib
    os.environ["TOSSIANAF_INFRA_SCOPE"] = "ocudu"
    try:
        import infra_agent.domain as d
        d = importlib.reload(d)
        assert d._serves("ocudu") and not d._serves("tossicore")
        assert d.DOMAIN.kpis == [d.node_ready]
        assert d._sentinel() == []
    finally:
        os.environ.pop("TOSSIANAF_INFRA_SCOPE", None)
        importlib.reload(d)


# --- review 2026-10-19: what a remote instance reaches, what it remembers, the TossiANAF host's own stacks ------------- #
def test_the_cores_mongodb_on_a_remote_target_goes_through_a_direct_forward(monkeypatch):
    monkeypatch.setattr(target, "TARGET", "five/tossicore")
    monkeypatch.setenv("KUBECONFIG", "/var/run/tossi-anaf-target/kubeconfig")
    asked = []
    monkeypatch.setattr(target, "_forward", lambda ns, ref, port: asked.append((ns, ref, port)) or (40123, ""))
    assert target.mongo_uri("mongodb://mongodb-headless.aether-5gc:27017/?replicaSet=rs0") == \
        "mongodb://127.0.0.1:40123/?directConnection=true"           # never replica-set discovery from outside
    assert target.mongo_uri("mongodb://u:p@mongodb.aether-5gc:27017") == "mongodb://u:p@127.0.0.1:40123/?directConnection=true"
    assert target.mongo_uri("mongodb://10.43.1.2:27017") == "mongodb://10.43.1.2:27017"
    assert asked == [("aether-5gc", "svc/mongodb-headless", 27017), ("aether-5gc", "svc/mongodb", 27017)]
    monkeypatch.setattr(target, "TARGET", "")
    assert target.mongo_uri("mongodb://mongodb-headless.aether-5gc:27017/?replicaSet=rs0").endswith("replicaSet=rs0")


def test_a_fix_learned_on_another_server_is_a_hint_until_verified_here(monkeypatch):
    from TossiANAF_core import memory
    steps = [{"action": "set-upf-route", "args": {"dst": "192.168.252.0/24"}}]
    fid = "host-ue-pool-route-missing-review"
    monkeypatch.setenv("AGENT_NAME", "infra-agent")
    monkeypatch.setattr(target, "HOST_SERVER", "")
    monkeypatch.setattr(target, "SERVER", "")
    monkeypatch.delenv("TOSSIANAF_SERVER_NAME", raising=False)
    assert memory.save_learned_runbook(fid, steps, True, "route back, pings ok", {"result": "ok"})   # on three, before
    monkeypatch.setenv("AGENT_NAME", "infra-agent-five")
    monkeypatch.setattr(target, "HOST_SERVER", "five")
    assert memory.get_learned_runbook(fid) is None                   # not replayed on five on three's word
    hint = memory.get_learned_runbook(fid, min_score=0)
    assert hint and not hint["trusted"] and hint["success_rate"] == 1.0
    assert hint["verified_elsewhere"] == ["(before multi-server)"]
    assert memory.save_learned_runbook(fid, steps, True, "verified on five", {"result": "ok"})
    lrb = memory.get_learned_runbook(fid)
    assert lrb and lrb["trusted"] and lrb["score"] == 1               # verified here once: the fast path from now on
    monkeypatch.setattr(target, "HOST_SERVER", "three")
    monkeypatch.setenv("AGENT_NAME", "infra-agent-three")
    assert memory.get_learned_runbook(fid) is None                   # three never verified it under multi-server


def test_only_the_cores_own_infra_agent_carries_the_core_baseline():
    import importlib
    import infra_agent.domain as d
    for scope, base in (("ocudu", "host"), ("", "host"), ("tossicore,ocudu", "core")):
        os.environ["TOSSIANAF_INFRA_SCOPE"] = scope
        try:
            assert importlib.reload(d).DOMAIN.baseline == base, scope
        finally:
            os.environ.pop("TOSSIANAF_INFRA_SCOPE", None)
    assert importlib.reload(d).DOMAIN.baseline == "core"            # one cluster: as before


def _self_host(sapi, chosen):
    sapi._SEEN["scan"] = {"networks": [{"ip": "192.168.1.111", "iface": "eno1", "kind": "lan", "cidr": "192.168.1.0/24"}]}
    sapi._SEEN["self_discovery"] = DISC
    return sapi.operator({"op": "stacks", "self": True, "stacks": chosen})


def test_the_operator_chooses_stacks_on_the_tossi_anaf_host_too(monkeypatch):
    from master_agent import servers_api as sapi
    sv = _fleet(monkeypatch, {"five": {**FIVE, "watch_stacks": ["tossicore"]}}, {"five": DISC})
    assert _self_host(sapi, ["ocudu"])["ok"]
    me = sapi.self_name()
    assert me == "192-168-1-111" and sapi.registry()["self"] == {"name": me, "address": "192.168.1.111",
                                                                 "watch_stacks": ["ocudu"], "self": True}
    inst, status = sv.plan()
    assert f"infra-agent-{me}" not in inst                       # no second infra agent on the TossiANAF host
    i = inst["infra-agent"]                                      # its own infra agent executes the host's stacks
    assert i["deploy"] == "infra-agent" and i["env"]["TOSSIANAF_INFRA_SCOPE"] == "ocudu"
    assert i["env"]["TOSSIANAF_HOST_SERVER"] == "" and i["env"]["TOSSIANAF_HOST_ADDRESS"] == ""   # local: never SSH to itself
    assert "tossi-anaf" in i["env"]["TOSSIANAF_NAMESPACES"].split(",")   # it still looks after TossiANAF's own pods
    assert inst["ran-layers-agent"]["env"]["INFRA_AGENT_NAME"] == "infra-agent"
    assert inst["ran-layers-agent"]["server"] == me and status[f"{me}/ocudu"]["state"] == "bound"
    assert sapi.listing()["tossi_anaf_server"]["watch_stacks"] == ["ocudu"]
    assert _self_host(sapi, ["tossicore"])["ok"]                          # five's core is watched: the host's gets its own
    inst, status = sv.plan()
    assert status[f"{me}/tossicore"]["state"] == "bound" and inst["tossicore-cp-agent"]["server"] == "five"
    assert inst[f"tossicore-cp-agent-{me}"]["server"] == me                # the second core's own agents (2026-11-27)
    assert _self_host(sapi, [])["ok"]
    sapi._self_rec()["watch"] = {"watch_stacks": []}


def test_the_tossi_anaf_hosts_access_is_set_up_locally_never_over_ssh(monkeypatch):
    from infra_agent import remote
    me = {"name": "192-168-1-111", "address": "192.168.1.111", "watch_stacks": ["ocudu"], "self": True}
    remote._ST.update(self=DISC, disc={}, watch={}, access={}, access_busy=set(), self_rec=me)
    ran = []
    monkeypatch.setattr(remote.node_tools, "node_exec", lambda cmd, timeout=30, stdin=None, local=False: ran.append(
        (cmd, local)) or "@@CA Q0E=\n@@API https://127.0.0.1:16443\n@@TOKEN ran-layers-agent t1\n@@TOKEN ran-layers-agent t2\n"
        "@@TOKEN infra-agent t3\n")
    sent = []
    monkeypatch.setattr(remote, "_master", lambda path, body=None: sent.append(body) or {"ok": True})

    class Now:
        def __init__(self, target, args, **kw):
            self.t, self.a = target, args

        def start(self):
            self.t(*self.a)
    monkeypatch.setattr(remote.threading, "Thread", Now)
    remote._access_cycle([], time.time())
    assert len(ran) == 1 and not ran[0][0].startswith("ssh ") and ran[0][1] is True
    kc = yaml.safe_load(sent[0]["kubeconfigs"]["ran-layers-agent"])
    assert kc["clusters"][0]["cluster"]["server"] == "https://192.168.1.111:16443"
    remote._ST["self_rec"] = {**me, "watch_stacks": []}
    ran.clear()
    monkeypatch.setattr(remote.node_tools, "node_exec", lambda cmd, timeout=30, stdin=None, local=False: ran.append(
        (cmd, local)) or "@@REVOKED")
    remote._access_cycle([], time.time())
    assert ran and "REVOKED" in ran[0][0] and not ran[0][0].startswith("ssh ")
    remote._ST["self_rec"] = None


def test_the_tossi_anaf_hosts_infra_agent_is_patched_in_place_and_never_stopped(monkeypatch):
    from master_agent import servers_api as sapi
    sv = _fleet(monkeypatch, {}, {})
    assert _self_host(sapi, ["ocudu"])["ok"]
    me = sapi.self_name()
    kube = _Kube([_dep("ran-layers-agent"), {**_dep("infra-agent", [("AGENT_NAME", "infra-agent")]),
                                                       "spec": {**_dep("infra-agent")["spec"], "replicas": 1}}])
    monkeypatch.setattr(sv, "_kubectl", kube)
    monkeypatch.setattr(sv, "_secrets", lambda: {(me, r): time.time() + 3600 for r in ("ran-layers-agent", "infra-agent")})
    sv.reconcile()
    loc = kube.objs[("deployment", "infra-agent")]
    env = {e["name"]: e["value"] for e in loc["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["AGENT_NAME"] == "infra-agent" and env["TOSSIANAF_INFRA_SCOPE"] == "ocudu" and loc["spec"]["replicas"] == 1
    assert not any(k[1].startswith("infra-agent-") for k in kube.objs)                  # nothing created beside it
    n = len(kube.calls)
    sv.reconcile()
    assert not any(c.startswith(("create", "replace", "scale", "patch", "delete")) for c in kube.calls[n:])   # stable
    assert _self_host(sapi, [])["ok"]
    sv.reconcile()
    loc = kube.objs[("deployment", "infra-agent")]
    env = {e["name"]: e["value"] for e in loc["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert loc["spec"]["replicas"] == 1 and env["TOSSIANAF_INFRA_SCOPE"] == "" and "KUBECONFIG" not in env
    assert "agents.tossi.org/target" not in (loc["metadata"].get("annotations") or {})
    sapi._self_rec()["watch"] = {"watch_stacks": []}


def test_a_service_peer_resolves_through_the_target_cluster_not_local_dns(monkeypatch):
    """2026-10-19: the DU's F1-C peer 'ocudu-cu.ocudu.svc' did not resolve on the TossiANAF host (server one), so the
    ESTABLISHED association to the CU pod read as 'NO F1-C association'. The target cluster's API resolves it."""
    from TossiANAF_core import ocudu, tools
    calls = []

    def fake(ns, args, timeout=30):
        calls.append((ns, args[:3]))
        if args[1] == "svc":
            return json.dumps({"spec": {"clusterIP": "None", "clusterIPs": ["None"]}})        # headless, like the CU's
        return json.dumps({"subsets": [{"addresses": [{"ip": "10.42.0.124"}]}]})
    monkeypatch.setattr(tools, "kubectl_in", fake)
    ocudu._SVC_IPS.clear()
    assert ocudu._resolve("ocudu-cu.ocudu.svc") == {"10.42.0.124"}
    assert calls[0] == ("ocudu", ["get", "svc", "ocudu-cu"])
    ep = {"role": "client", "peer": ["ocudu-cu.ocudu.svc"], "port": 38472}
    assoc = {"established": True, "rport": 38472, "lport": 40848, "remote": ["10.42.0.124"], "local": ["10.42.0.133"]}
    monkeypatch.setattr(ocudu, "_alive", lambda a: True)
    assert ocudu.assoc_state(ep, [assoc])["up"]
    assert ocudu._resolve("10.0.0.1") == {"10.0.0.1"}                          # an address stays as it is


def test_a_remote_mongo_write_goes_to_the_primary_pod(monkeypatch):
    """Live 2026-10-21: the Service forward landed on the secondary; the operator's AMF purge failed NotPrimaryError."""
    import sys
    import types
    from TossiANAF_core import target
    monkeypatch.setattr(target, "remote", lambda: True)
    fwd = []
    monkeypatch.setattr(target, "_forward", lambda ns, ref, port: (fwd.append(ref) or (40000 + len(fwd)), ""))

    class Client:
        def __init__(self, uri, **k):
            self.admin = types.SimpleNamespace(command=lambda c: {
                "isWritablePrimary": False, "primary": "mongodb-0.mongodb-headless.aether-5gc.svc.cluster.local:27017"})

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    monkeypatch.setitem(sys.modules, "pymongo", types.SimpleNamespace(MongoClient=Client))
    uri = target.mongo_uri("mongodb://mongodb-headless.aether-5gc:27017/?replicaSet=rs0")
    assert fwd == ["svc/mongodb-headless", "pod/mongodb-0"] and uri.endswith(":40002/?directConnection=true")


def test_a_stop_the_cluster_refuses_is_never_said_as_done(monkeypatch):
    """Live 2026-11-13: after a destroy the master logged "tossicore-cp-agent stopped" every 20 s while the cluster
    refused it, and the core agents kept running blind. A refused stop is kept as the reason, never said as done."""
    from master_agent import servers_api
    monkeypatch.setitem(servers_api._SEEN, "self_discovery", {})          # three is not the TossiANAF host here
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"]}}, {"three": DISC})
    kube = _Kube([_dep("ran-layers-agent"), _dep("infra-agent", [("AGENT_NAME", "infra-agent")])])
    monkeypatch.setattr(sv, "_kubectl", kube)
    for role in ("ran-layers-agent", "infra-agent"):
        x = _secret("three", role)
        kube.objs[("secret", x["metadata"]["name"])] = x
    monkeypatch.setattr(sv, "_secrets", lambda: {k: v for k, v in (
        ((o["metadata"]["labels"]["agents.tossi.org/server"], o["metadata"]["labels"]["agents.tossi.org/role"]),
         float(o["metadata"]["annotations"]["agents.tossi.org/expires-at"]))
        for (kind, _), o in kube.objs.items() if kind == "secret")})
    sv.reconcile()
    assert kube.objs[("deployment", "ran-layers-agent")]["spec"]["replicas"] == 1, sv.snapshot()
    said = []
    monkeypatch.setattr(sv, "_say", said.append)
    servers_api._reg()["three"] = {**THREE, "watch_stacks": []}
    kube.refuse_patch = True
    sv.reconcile()
    assert kube.objs[("deployment", "ran-layers-agent")]["spec"]["replicas"] == 1
    assert not any("stopped" in s for s in said) and "patch refused" in sv.snapshot()["errors"]["ran-layers-agent"]
    kube.refuse_patch = False
    sv.reconcile()
    assert kube.objs[("deployment", "ran-layers-agent")]["spec"]["replicas"] == 0 and any("ran-layers-agent stopped" in s for s in said)
    # stopped: not on the Agents page at all (never "not reporting"); watched again: back
    from master_agent import status_api
    monkeypatch.setitem(status_api._kpis, "ran-layers-agent", {"kpis": {}, "ts": 1.0})
    sv.reconcile()
    assert "ran-layers-agent" in sv.hidden() and "ran-layers-agent" not in status_api.shown_kpis()
    servers_api._reg()["three"] = {**THREE, "watch_stacks": ["ocudu"]}
    sv.reconcile()
    assert kube.objs[("deployment", "ran-layers-agent")]["spec"]["replicas"] == 1
    assert "ran-layers-agent" not in sv.hidden() and "ran-layers-agent" in status_api.shown_kpis()


def test_a_watched_stack_that_is_gone_stops_its_agents_after_a_grace(monkeypatch):
    """Live 2026-11-13: OCUDU was uninstalled on three while TossiANAF watched it; its CU and DU agents stayed bound and
    watched nothing. Gone for GONE_S: they stop; a shorter gap (one empty discovery) never stops them; back: bound again."""
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"]}}, {"three": DISC})
    sv._MISSING.clear()
    inst, status = sv.plan()
    assert status["three/ocudu"]["state"] == "bound" and "ran-layers-agent" in inst
    from master_agent import servers_api
    empty = {**DISC, "workloads": [w for w in DISC["workloads"] if servers.stack_of(w) != "ocudu"]}
    servers_api._SEEN["discovery"] = {"three": empty}
    inst, status = sv.plan()
    assert "ran-layers-agent" in inst and status["three/ocudu"]["state"] == "bound"        # within the grace: still bound
    monkeypatch.setattr(sv, "GONE_S", 0)
    inst, status = sv.plan()
    assert "ran-layers-agent" not in inst and "ran-layers-agent" not in inst
    assert status["three/ocudu"]["state"] == "waiting" and "stopped" in status["three/ocudu"]["why"]
    servers_api._SEEN["discovery"] = {"three": DISC}                               # it runs again
    inst, status = sv.plan()
    assert status["three/ocudu"]["state"] == "bound" and "ran-layers-agent" in inst and "three/ocudu" not in sv._MISSING
    for k in list(servers_api._reg()):                                             # leave the shared registry empty
        del servers_api._reg()[k]
    servers_api._SEEN["discovery"] = {}


def test_an_old_discovery_never_stops_the_agents_of_a_stack_that_is_back(monkeypatch):
    """Live 2026-11-14: TossiCore destroyed, deployed again 3 minutes later; the last discovery still predated the new
    deploy when 5 minutes had passed on the clock, so its agents were stopped and started again. Gone is measured on
    the discoveries: only one taken GONE_S after the first miss, still missing it, stops them."""
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"]}}, {"three": DISC})
    sv._MISSING.clear()
    monkeypatch.setattr(sv, "GONE_S", 300)
    from master_agent import servers_api
    empty = {**DISC, "workloads": [w for w in DISC["workloads"] if servers.stack_of(w) != "ocudu"]}
    clock = [10_000.0]
    monkeypatch.setattr(sv.time, "time", lambda: clock[0])
    servers_api._SEEN["discovery"] = {"three": {**DISC, "discovered_at": 9_900.0}}
    assert "ran-layers-agent" in sv.plan()[0]                                   # it runs: its agents bound
    servers_api._SEEN["discovery"] = {"three": {**empty, "discovered_at": 10_000.0}}
    sv.plan()                                                           # destroyed: first miss
    clock[0] += 3600                                                    # an hour on the clock, no new discovery
    inst, status = sv.plan()
    assert "ran-layers-agent" in inst, status                                   # old evidence: never stopped on it
    servers_api._SEEN["discovery"] = {"three": {**empty, "discovered_at": 10_200.0}}
    assert "ran-layers-agent" in sv.plan()[0]                                   # missed again, only 200 s later
    servers_api._SEEN["discovery"] = {"three": {**DISC, "discovered_at": 10_250.0}}
    assert "ran-layers-agent" in sv.plan()[0] and "three/ocudu" not in sv._MISSING          # back before the grace
    servers_api._SEEN["discovery"] = {"three": {**empty, "discovered_at": 11_000.0}}
    sv.plan()
    servers_api._SEEN["discovery"] = {"three": {**empty, "discovered_at": 11_300.0}}
    inst, status = sv.plan()
    assert "ran-layers-agent" not in inst and "stopped" in status["three/ocudu"]["why"]       # 300 s of discoveries: gone
    for k in list(servers_api._reg()):
        del servers_api._reg()[k]
    servers_api._SEEN["discovery"] = {}


def test_a_stack_its_own_ops_agent_repairs_is_watched_by_the_infra_agent_and_said_watched(monkeypatch):
    """Operator 2026-12-04: the SMO ticked on a server stayed "Waiting" for ever: SMO and RIC have no role here, and
    their stack never got a verdict. Now the server's infra agent watches them (read only) and they are bound."""
    from TossiANAF_core import servers
    sv = _fleet(monkeypatch, {"four": {**THREE, "address": "192.168.1.114", "watch_stacks": ["smo", "ric"]}},
                {"four": {"discovered_at": 1.0}})
    monkeypatch.setattr(servers, "stacks", lambda d: [{"id": "smo", "where": ["onap", "smo"]},
                                                      {"id": "ric", "where": ["ricplt"]}])
    inst, status = sv.plan()
    assert set(inst) == {"infra-agent-four"}                          # no SMO/RIC role of ours: only the watch
    assert status["four/smo"] == {"state": "bound", "why": "", "instances": ["infra-agent-four"]}
    assert status["four/ric"]["state"] == "bound"
    env = inst["infra-agent-four"]["env"]
    assert env["TOSSIANAF_INFRA_SCOPE"] == "ric,smo"
    assert set(env["TOSSIANAF_NAMESPACES"].split(",")) == {"onap", "smo", "ricplt"}
    assert sv._bindings() == {}                                        # nothing bound that the ops agent repairs


def test_a_retired_role_lets_its_binding_go_and_its_agent_stops(monkeypatch):
    """The CU and DU agents retired for the RAN layers agent (2026-12-07): a binding kept from before is released, so the
    old agent stops and only the stack's current role runs."""
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu"]}}, {"three": DISC})
    sv._bindings()["cu-agent"] = {"server": "three", "stack": "ocudu", "role": "cu-agent", "namespaces": ["ocudu"], "at": 1.0}
    sv._bindings()["du-agent-four"] = {"server": "three", "stack": "ocudu", "role": "du-agent", "namespaces": ["ocudu"], "at": 1.0}
    inst, status = sv.plan()
    assert "cu-agent" not in sv._bindings() and "du-agent-four" not in sv._bindings()
    assert "ran-layers-agent" in inst and "cu-agent" not in inst and status["three/ocudu"]["state"] == "bound"


# --- a server with its own TOSSI Agents is theirs (live 12-11: four repaired three's core beside three's own agents, and
# four's revoke deleted the access three's agents used: three's infra agent was blind until a restart) ------------------ #
OWN = servers.parse_discovery(open(FIX).read())            # three as it is: its own master runs there


def test_a_server_running_its_own_agents_gets_none_from_another_install(monkeypatch):
    assert servers.own_agents(OWN) and not servers.own_agents(DISC)
    sv = _fleet(monkeypatch, {"three": {**THREE, "watch_stacks": ["ocudu", "tossicore"]},
                              "five": {**FIVE, "watch_stacks": ["tossicore"]}}, {"three": OWN, "five": DISC})
    inst, status = sv.plan()
    assert all(x["server"] != "three" for x in inst.values())             # no agent of this install on three
    assert {k: v["state"] for k, v in status.items() if k.startswith("three/")} == {"three/ocudu": "own-agents",
                                                                                    "three/tossicore": "own-agents"}
    assert any(x["server"] == "five" for x in inst.values())               # five, without its own, is still looked after


def test_no_access_is_set_up_or_revoked_on_a_server_with_its_own_agents(monkeypatch):
    from infra_agent import remote
    srv = {"name": "three", **THREE, "watch_stacks": ["ocudu"]}
    remote._ST.update(disc={"three": OWN}, watch={"three": {"reachable": True}},
                      access={"three": {"at": 1.0, "sig": "{}", "srv": srv, "retry": 0}}, access_busy=set())
    ran = []
    monkeypatch.setattr(remote.node_tools, "node_exec", lambda cmd, timeout=30, stdin=None, local=False: ran.append(cmd) or "")
    monkeypatch.setattr(remote, "_master", lambda path, body=None: {"ok": True})
    remote._access_cycle([srv], time.time())
    assert ran == [] and "three" not in remote._ST["access"]             # nothing set up, nothing revoked: theirs
    assert "get deploy master-agent" in fleet.revoke_script(foreign=True)    # and the script itself refuses on such a server
    assert "master-agent" not in fleet.revoke_script()                     # the TossiANAF host's own revoke is unchanged


def test_a_blind_agents_access_is_renewed_with_its_last_stacks_without_a_discovery(monkeypatch):
    from infra_agent import remote
    srv = {"name": "three", **THREE, "watch_stacks": ["ocudu"]}
    remote._ST.update(disc={}, watch={"three": {"reachable": True}}, access_busy=set(),
                      access={"three": {"at": 0.0, "sig": json.dumps({"ocudu": ["tossi-ran"]}), "srv": srv, "retry": 0}})
    got = []
    monkeypatch.setattr(remote, "_access", lambda s, stacks: got.append(stacks))

    class Now:
        def __init__(self, target, args, **kw):
            self.t, self.a = target, args

        def start(self):
            self.t(*self.a)
    monkeypatch.setattr(remote.threading, "Thread", Now)
    monkeypatch.setattr(remote, "_renew_blind", lambda now: [])
    remote._access_cycle([srv], time.time())
    assert got == [{"ocudu": ["tossi-ran"]}]                               # renewed now, with the stacks it had

