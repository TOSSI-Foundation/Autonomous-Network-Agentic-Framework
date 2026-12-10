# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
import filecmp
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from smo_agent import aif, unms_ops, unms_view


def local_sh(cmd, timeout=60):
    p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout + p.stderr


class UnmsOps(unittest.TestCase):
    def test_a_folder_arrives_whole_in_pieces(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            src = Path(a) / "src"
            (src / "agents").mkdir(parents=True)
            (src / "agents" / "sla-manager.yaml").write_text("name: sla\n")
            (src / "big.bin").write_bytes(os.urandom(700 * 1024))      # > 2 pieces of base64
            (src / ".git").mkdir()
            (src / ".git" / "HEAD").write_text("ref")
            unms_ops.put_tree(local_sh, src, f"{b}/dst")
            self.assertTrue(filecmp.cmp(src / "big.bin", f"{b}/dst/big.bin", shallow=False))
            self.assertEqual(Path(f"{b}/dst/agents/sla-manager.yaml").read_text(), "name: sla\n")
            self.assertFalse(Path(f"{b}/dst/.git").exists())
            self.assertFalse(Path(f"{b}/dst.b64").exists())

    def test_the_node_with_the_servers_address_is_picked(self):
        nodes = {"items": [{"metadata": {"name": "a"}, "status": {"conditions": [{"type": "Ready", "status": "True"}], "addresses": [{"type": "InternalIP", "address": "192.0.2.1"}]}},
                           {"metadata": {"name": "b"}, "status": {"conditions": [{"type": "Ready", "status": "True"}], "addresses": [{"type": "InternalIP", "address": "192.0.2.2"}]}}]}
        sh = lambda cmd, t=60: (0, json.dumps(nodes))  # noqa: E731
        self.assertEqual(unms_ops.node_of(sh, "192.0.2.2"), ("b", "192.0.2.2"))
        self.assertEqual(unms_ops.node_of(sh, ""), ("a", "192.0.2.1"))

    def test_operators_are_names_and_roles_only(self):
        self.assertEqual(unms_ops.operators("admin:admin:s1:scrypt$ab,ana:viewer:s2:scrypt$cd,bad\n"), [{"name": "admin", "role": "admin"}, {"name": "ana", "role": "viewer"}])
        self.assertEqual(unms_ops.operators(""), [])

    def test_look_reads_the_deployment_and_says_when_nothing_runs(self):
        dep = {"spec": {"replicas": 1, "template": {"spec": {"containers": [{"image": "docker.io/coranlabs/unms:1.0.0", "env": [{"name": "AIF_ENABLED", "value": "true"}]}]}}},
               "status": {"readyReplicas": 1}}
        pods = aif_pods("keycloak", "peer0-securityorg", "cc-agentregistry", down=("peer0-securityorg",))
        sh = lambda cmd, t=60: (0, json.dumps(dep)) if "get deploy" in cmd else (0, "192.0.2.2 100.64.0.9 fd00::1\n") if "hostname" in cmd else (0, pods) if "tossi-aif get pods" in cmd else (0, "")  # noqa: E731
        got = unms_ops.look(sh, "192.0.2.2")
        self.assertEqual((got["installed"], got["ready"], got["aif"], got["aif_containers"], got["aif_total"], got["url"]), (True, True, True, 2, 3, "http://192.0.2.2:3000"))
        self.assertEqual(got["host_ips"], ["192.0.2.2", "100.64.0.9"])
        none = unms_ops.look(lambda cmd, t=60: (1, ""), "192.0.2.2")
        self.assertEqual((none["installed"], none["url"]), (False, ""))



class Owner(unittest.TestCase):
    def test_aif_needs_a_safe_owner_name_before_anything_is_done(self):
        logs = []
        job = type("J", (), {"log": lambda self, t: logs.append(t), "step": lambda self, t: logs.append(t)})()
        ran = []
        ok = unms_ops.install(job, lambda *a, **k: ran.append(a) or (0, ""), lambda c, t=60: ran.append(c) or (0, ""),
                              "192.0.2.2", "a-good-password", True, "/nowhere", owner="x'; reboot")
        self.assertFalse(ok)
        self.assertEqual(ran, [])
        self.assertIn("owner", logs[-1])
        self.assertTrue(unms_ops.OWNER.fullmatch("ops.team@example.org"))
        self.assertTrue(unms_ops.OWNER.fullmatch(unms_ops.DEFAULT_OWNER))     # what an empty owner becomes
        self.assertTrue(unms_ops.OWNER.fullmatch("admin"))                    # a plain name is fine (operator 12-10)
        for bad in ("a/b", "a b", "a:b", "a#b", "-x", "a&b", "a\\b"):
            self.assertFalse(unms_ops.OWNER.fullmatch(bad), bad)


class RemoteSmo(unittest.TestCase):
    def test_a_loopback_api_address_becomes_the_smo_servers_own(self):
        self.assertEqual(unms_ops.public_server("https://127.0.0.1:6443", "192.0.2.9"), "https://192.0.2.9:6443")
        self.assertEqual(unms_ops.public_server("https://localhost:6443", "192.0.2.9"), "https://192.0.2.9:6443")
        self.assertEqual(unms_ops.public_server("https://192.0.2.5:6443", "192.0.2.9"), "https://192.0.2.5:6443")

    def test_the_kubeconfig_names_the_account_and_the_cluster(self):
        k = json.loads(unms_ops.kubeconfig_text("https://192.0.2.9:6443", "Q0E=", "tok"))
        self.assertEqual(k["clusters"][0]["cluster"], {"server": "https://192.0.2.9:6443", "certificate-authority-data": "Q0E="})
        self.assertEqual(k["users"][0]["user"]["token"], "tok")
        self.assertEqual(k["current-context"], "smo")

    def test_the_access_is_made_from_the_charts_own_role_and_its_token_is_never_logged(self):
        import base64
        cmds, logs, n = [], [], {"i": 0}
        secret = {"data": {"token": base64.b64encode(b"s3cret-token").decode(), "ca.crt": "Q0E="}}

        def sh(cmd, t=60):
            cmds.append(cmd)
            if "get secret" in cmd:
                n["i"] += 1
                return (0, json.dumps(secret if n["i"] > 1 else {"data": {}}))   # filled in a moment later
            if "config view" in cmd:
                return (0, "https://127.0.0.1:6443")
            return (0, "")
        job = type("J", (), {"log": lambda self, t: logs.append(t), "step": lambda self, t: logs.append(t)})()
        k = json.loads(unms_ops.smo_access(job, sh, "192.0.2.9", pause=lambda s: None))
        self.assertTrue(any("--show-only templates/rbac.yaml" in c and unms_ops.ACCESS in c for c in cmds))
        self.assertEqual(k["users"][0]["user"]["token"], "s3cret-token")
        self.assertEqual(k["clusters"][0]["cluster"]["server"], "https://192.0.2.9:6443")
        self.assertFalse(any("s3cret" in x for x in logs + cmds))

    def test_no_token_is_an_error_not_a_hang(self):
        job = type("J", (), {"log": lambda self, t: None, "step": lambda self, t: None})()
        sh = lambda cmd, t=60: (0, json.dumps({"data": {}})) if "get secret" in cmd else (0, "")  # noqa: E731
        with self.assertRaises(ValueError):
            unms_ops.smo_access(job, sh, "192.0.2.9", tries=3, pause=lambda s: None)

    def test_the_chart_gets_the_smos_access_and_address(self):
        from smo_agent import unms
        args = unms.helm_args("n1", smo_secret="tossi-unms-smo", smo_address="192.0.2.9")
        self.assertIn("smo.kubeconfigSecret=tossi-unms-smo", args)
        self.assertIn("smo.address=192.0.2.9", args)
        self.assertFalse(any(a.startswith("smo.") for a in unms.helm_args("n1")))       # next to the SMO: nothing set


OURS = "/var/lib/tossi-aif/AgentIdentityFabric"
OLD = "/opt/old-aif"


def row(name, state, project="", folder=""):
    return f"{name}|{state}|{'Up' if state == 'running' else 'Exited (1)'}|{project}|{folder}"


class HostSh:
    def __init__(self, **by):
        self.by, self.cmds = by, []

    def __call__(self, cmd, timeout=60):
        self.cmds.append(cmd)
        for key, val in self.by.items():
            if key.replace("_", " ") in cmd:
                return val if isinstance(val, tuple) else (0, val)
        return (1, "")


def pod_json(ready=True, reason="", restarts=0, name="tossi-unms-7d9f-abc"):
    st = {"ready": ready, "restartCount": restarts, "state": {"waiting": {"reason": reason}} if reason else {"running": {}}}
    return json.dumps({"items": [{"metadata": {"name": "other"}, "status": {}},
                                 {"metadata": {"name": name}, "status": {"phase": "Running", "startTime": "2026-11-26T10:00:00Z", "containerStatuses": [st]}}]})


def aif_pods(*apps, down=()):
    """AIF's pods on Kubernetes, as kubectl -n tossi-aif get pods -o json gives them (labels app=<workload>)."""
    items = []
    for a in apps:
        ok = a not in down
        st = {"ready": ok, "restartCount": 0, "state": {"running": {}} if ok else {"waiting": {"reason": "CrashLoopBackOff"}}}
        items.append({"metadata": {"name": f"{a}-5d8-x", "labels": {"app": a}, "creationTimestamp": "2026-12-10T10:00:00Z"},
                      "status": {"phase": "Running", "startTime": "2026-12-10T10:00:00Z", "containerStatuses": [st]}})
    return json.dumps({"items": items})


OURS_PODS = aif_pods("ca-securityorg", "peer0-securityorg", "cc-agentregistry", "keycloak", "gateway", down=("keycloak",))
DEPLOY = json.dumps({"spec": {"replicas": 1, "template": {"spec": {"containers": [{"image": "i:1", "env": []}]}}}, "status": {"readyReplicas": 1}})
OURS_ROWS = "\n".join([row("agent-identity-fabric-gateway-1", "running", "agent-identity-fabric", OURS),
                       row("agent-identity-fabric-keycloak-1", "exited", "agent-identity-fabric", OURS + "/sub"),
                       row("peer0.org1", "running", "network", OURS + "/network"), row("dev-peer0-x", "running"), row("unrelated", "running")])


def look_with(rows="", pod="", expires="", units="", deploy=DEPLOY, aif=""):
    sh = HostSh()
    sh.by = {"get deploy": deploy, "tossi-aif get pods": aif, "get pods": pod, "docker ps -a": rows, "python3 -c": expires, "systemctl cat": units}
    return unms_ops.look(sh, "192.0.2.2"), sh


class LookMore(unittest.TestCase):
    def test_the_pod_is_read(self):
        got, _ = look_with(pod=pod_json(False, "CrashLoopBackOff", 4))
        self.assertEqual({k: got["pod"][k] for k in ("name", "phase", "ready", "restarts", "reason")},
                         {"name": "tossi-unms-7d9f-abc", "phase": "Running", "ready": False, "restarts": 4, "reason": "CrashLoopBackOff"})
        self.assertEqual(got["pod"]["since"], 1795687200.0)
        self.assertIsNone(look_with(pod="")[0]["pod"])

    def test_our_aif_and_its_containers_are_grouped_and_expiry_and_lifetime_are_read(self):
        got, _ = look_with(aif=OURS_PODS, expires="expires 1800000000\nhours 720\n")
        info = got["aif_info"]
        self.assertEqual((info["home"], info["installed"], info["expires"], info["hours"]), (OURS, True, 1800000000, 720))
        self.assertEqual({c["name"]: (c["group"], c["state"]) for c in info["containers"]},
                         {"ca-securityorg": ("fabric", "running"), "peer0-securityorg": ("fabric", "running"), "cc-agentregistry": ("chaincode", "running"),
                          "keycloak": ("service", "crashloopbackoff"), "gateway": ("service", "running")})
        self.assertEqual(set(info["containers"][0]), {"name", "state", "status", "group"})
        self.assertIsNone(got["outside"]["aif"])

    def test_expiry_and_lifetime_are_none_when_unreadable(self):
        info = look_with(aif=OURS_PODS, expires="garbage\nhours x\n")[0]["aif_info"]
        self.assertEqual((info["expires"], info["hours"]), (None, None))
        self.assertIn("agent.json", unms_view.EXPIRES_CMD)

    def test_no_aif_means_no_containers_and_no_expiry(self):
        got, _ = look_with(rows=row("dev-peer0-x", "running"))
        self.assertEqual((got["aif_info"]["installed"], got["aif_info"]["containers"], got["aif_info"]["expires"]), (False, [], None))
        self.assertIsNone(got["outside"]["aif"])

    def test_an_aif_outside_is_found_by_its_folder_and_counts_chaincode_when_ours_is_not_installed(self):
        rows = "\n".join([row("a-gateway-1", "running", "agent-identity-fabric", OLD), row("a-kc-1", "exited", "agent-identity-fabric", OLD),
                          row("orderer", "running", "network", OLD + "/network"), row("dev-peer0-x", "running")])
        out = look_with(rows=rows)[0]["outside"]["aif"]
        self.assertEqual(out, {"home": OLD, "running": 3, "total": 4})
        self.assertEqual(look_with(rows=rows, aif=OURS_PODS)[0]["outside"]["aif"], {"home": OLD, "running": 2, "total": 3})
        # the NMS's own AIF from before it moved to Kubernetes (2026-12-10) is an old one too
        self.assertEqual(look_with(rows=row("g", "running", "agent-identity-fabric", OURS))[0]["outside"]["aif"], {"home": OURS, "running": 1, "total": 1})

    def test_outside_unms_units(self):
        got, _ = look_with(units="unms-backend active enabled\nunms-frontend inactive disabled\n")
        self.assertEqual(got["outside"]["unms_units"], [{"name": "unms-backend", "active": True, "enabled": True},
                                                        {"name": "unms-frontend", "active": False, "enabled": False}])
        self.assertEqual(look_with()[0]["outside"]["unms_units"], [])


def status(**kw):
    base = {"installed": True, "ready": True, "pod": None, "aif_info": {"home": OURS, "installed": False, "expires": None, "containers": []},
            "outside": {"unms_units": [], "aif": None}}
    base.update(kw)
    return base


def ids(found):
    return [i["id"] for i in found]


def detect(st, source="", **by):
    from smo_agent import unms_issues
    sh = HostSh()
    sh.by = {"openssl x509": by.get("probe", ""), "logs deploy": by.get("logs", "boom line\n")}
    return unms_issues.detect(st, sh, source), sh


class Issues(unittest.TestCase):
    def setUp(self):
        self.src = tempfile.TemporaryDirectory()
        (Path(self.src.name) / "agents").mkdir()
        (Path(self.src.name) / "agents" / "a.yaml").write_text("x")
        self.addCleanup(self.src.cleanup)

    def test_nothing_is_wrong(self):
        self.assertEqual(detect(status(), self.src.name)[0], [])

    def test_outside_unms_only_when_a_unit_is_active(self):
        off = status(outside={"unms_units": [{"name": "unms-backend", "active": False, "enabled": True}], "aif": None})
        on = status(outside={"unms_units": [{"name": "unms-backend", "active": True, "enabled": True}], "aif": None})
        self.assertEqual(detect(off, self.src.name)[0], [])
        found = detect(on, self.src.name)[0]
        self.assertEqual(ids(found), ["outside-unms"])
        self.assertTrue(found[0]["fixable"] and found[0]["confirm"])

    def test_outside_aif_unless_ours_is_installed(self):
        old = {"home": OLD, "running": 1, "total": 4}
        self.assertEqual(ids(detect(status(outside={"unms_units": [], "aif": old}), self.src.name)[0]), ["outside-aif"])
        ours = status(outside={"unms_units": [], "aif": old}, aif_info={"home": OURS, "installed": True, "expires": None, "containers": []})
        self.assertEqual(detect(ours, self.src.name)[0], [])

    def test_a_crashing_pod_shows_its_last_log_lines(self):
        pod = {"name": "p", "phase": "Running", "ready": False, "restarts": 1, "reason": "CrashLoopBackOff", "since": None}
        found, sh = detect(status(pod=pod), self.src.name)
        self.assertEqual((ids(found), found[0]["detail"]), (["unms-crash"], "boom line"))
        self.assertTrue(any("--tail=12" in c for c in sh.cmds))
        many = dict(pod, reason="", restarts=3)
        self.assertEqual(ids(detect(status(pod=many), self.src.name)[0]), ["unms-crash"])
        self.assertEqual(detect(status(pod=dict(pod, ready=True, reason="", restarts=1)), self.src.name)[0], [])
        self.assertEqual(detect(status(pod=dict(pod, ready=True, reason="", restarts=9)), self.src.name)[0], [])

    def test_an_image_that_cannot_be_pulled(self):
        pod = {"name": "p", "phase": "Pending", "ready": False, "restarts": 0, "reason": "ImagePullBackOff", "since": None}
        self.assertEqual(ids(detect(status(pod=pod), self.src.name)[0]), ["unms-pull"])
        self.assertEqual(ids(detect(status(pod=dict(pod, reason="ErrImagePull")), self.src.name)[0]), ["unms-pull"])

    def aif_status(self, state="running", expires=None):
        return status(aif_info={"home": OURS, "installed": True, "expires": expires,
                                "containers": [{"name": "g", "state": state, "status": "", "group": "service"}]})

    def test_aif_containers_down(self):
        self.assertEqual(detect(self.aif_status(), self.src.name)[0], [])
        found = detect(self.aif_status("exited"), self.src.name)[0]
        self.assertEqual((ids(found), found[0]["detail"]), (["aif-down"], "g"))

    def test_delegations_expiring_within_three_days_or_past(self):
        now = time.time()
        self.assertEqual(detect(self.aif_status(expires=now + 10 * 86400), self.src.name)[0], [])
        self.assertEqual(ids(detect(self.aif_status(expires=now + 2 * 86400), self.src.name)[0]), ["aif-delegations"])
        self.assertEqual(ids(detect(self.aif_status(expires=now - 5), self.src.name)[0]), ["aif-delegations"])
        self.assertEqual(detect(status(aif_info={"home": OURS, "installed": False, "expires": now - 5, "containers": []}), self.src.name)[0], [])

    def test_the_tool_certificate_checkend(self):
        self.assertEqual(ids(detect(self.aif_status(), self.src.name, probe="compose=0\ncert=1\n")[0]), ["aif-tool-cert"])
        self.assertEqual(detect(self.aif_status(), self.src.name, probe="compose=0\ncert=0\n")[0], [])
        self.assertEqual(detect(self.aif_status(), self.src.name, probe="compose=0\n")[0], [])
        self.assertEqual(detect(status(), self.src.name, probe="compose=0\ncert=1\n")[0], [])

    def test_no_docker_is_no_issue_any_more(self):
        # AIF runs on Kubernetes (2026-12-10): a server without Docker is fine
        self.assertEqual(detect(status(), self.src.name, probe="docker=1\ncompose=1\n")[0], [])
        from smo_agent import unms_issues
        self.assertNotIn("compose-missing", unms_issues.IDS)

    def test_the_aif_source_is_missing_and_not_fixable(self):
        for source in ("", "/nowhere", tempfile.gettempdir()):
            found = detect(status(), source)[0]
            self.assertEqual((ids(found), found[0]["fixable"]), (["aif-source"], False))

    def test_every_fixable_issue_has_steps_labelled_unms_or_aif(self):
        from smo_agent import unms_issues
        pod = {"name": "p"}
        st = status(pod=pod, outside={"unms_units": [], "aif": {"home": OLD, "running": 1, "total": 2}})
        for i in unms_issues.IDS:
            for title, cmd in unms_issues.fix_steps(i, st):
                self.assertTrue(title.startswith(("UNMS", "AIF")), title)
                self.assertTrue(cmd)
        self.assertEqual(unms_issues.fix_steps("aif-source", status()), [])
        self.assertEqual(len(unms_issues.fix_steps("aif-delegations", status())), 3)
        self.assertEqual(len(unms_issues.fix_steps("aif-delegations", status(installed=False))), 1)
        self.assertIn("rm -f", unms_issues.fix_steps("aif-tool-cert", status())[0][1])

    def test_credentials_unreadable_in_the_pod_is_an_issue_with_a_fix(self):
        from smo_agent import unms_issues
        st = {"ready": True, "aif": True, "aif_info": {"installed": True}}
        bad = lambda c, t=30: (0, "bad /x/agents/provisioned/a/agent.crt\nchecked\n")  # noqa: E731
        good = lambda c, t=30: (0, "checked\n")  # noqa: E731
        self.assertEqual([i["id"] for i in unms_issues.creds_issues(st, bad)], ["aif-agent-creds"])
        self.assertEqual(unms_issues.creds_issues(st, good), [])
        self.assertEqual(unms_issues.creds_issues({**st, "aif": False}, bad), [])
        self.assertIn("chown -R 1000:1000 agents/provisioned", unms_issues.fix_steps("aif-agent-creds", status())[0][1])

    def test_new_agent_credentials_are_handed_to_the_unms_user(self):
        from smo_agent import aif, unms_issues
        self.assertTrue(unms_issues.fix_steps("aif-delegations", status())[0][1].endswith("chown -R 1000:1000 agents/provisioned"))
        self.assertTrue(aif.steps()[-1][1].endswith("chown -R 1000:1000 agents/provisioned"))


class Replace(unittest.TestCase):
    def test_the_two_replace_steps(self):
        a, b = unms_ops.replace_steps(OLD, "20261126-101500")
        self.assertEqual(a[0], "AIF: back up the old AIF's data to /var/lib/tossi-aif/backup-20261126-101500")
        self.assertIn("tar czf", a[1])
        self.assertIn("docker volume inspect -f", a[1])
        self.assertEqual(b[0], "AIF: remove the old AIF (containers, volumes, networks; its folder is kept)")
        for w in ("docker rm -f", "dev-peer", "docker volume rm", "docker network rm"):
            self.assertIn(w, b[1])

    def test_refusals(self):
        old = {"home": OLD, "running": 1, "total": 2}
        unit = {"unms_units": [{"name": "unms-backend", "active": True, "enabled": False}], "aif": None}
        with self.assertRaises(ValueError) as e:
            unms_ops.refuse_outside(status(outside=unit), True, False)
        self.assertIn("(unms-backend): stop it first", str(e.exception))
        out = status(outside={"unms_units": [], "aif": old})
        with self.assertRaises(ValueError) as e:
            unms_ops.refuse_outside(out, True, False)
        self.assertIn(OLD, str(e.exception))
        self.assertIn("ledger", str(e.exception))
        unms_ops.refuse_outside(out, True, True)
        unms_ops.refuse_outside(out, False, False)
        self.assertTrue(unms_ops.needs_replace(out, True, True))
        self.assertFalse(unms_ops.needs_replace(out, True, False))
        self.assertFalse(unms_ops.needs_replace(status(), True, True))

    def test_the_owner_line_is_replaced_whole(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.yaml"
            f.write_text("name: a\nowner: someone@old.example\nnotowner: keep\n")
            rc, _ = local_sh(unms_ops.owner_cmd("ops.team@example.org", [str(f)]))
            self.assertEqual((rc, f.read_text()), (0, "name: a\nowner: ops.team@example.org\nnotowner: keep\n"))

    def test_planned_steps(self):
        from smo_agent import aif
        n = len(aif.steps())
        self.assertEqual(unms_ops.plan_install(False, False, False), 2)
        self.assertEqual(unms_ops.plan_install(True, False, False), 2 + n + 2)
        self.assertEqual(unms_ops.plan_install(True, False, True), 2 + n + 4)
        self.assertEqual(unms_ops.plan_install(False, True, False), 4)
        self.assertEqual(unms_ops.plan_remove(True), 3)
        self.assertEqual(unms_ops.plan_remove(False), 1)

    def test_install_runs_the_replace_steps_after_its_checks_and_makes_one_step_per_planned(self):
        with tempfile.TemporaryDirectory() as src:
            (Path(src) / "agents").mkdir()
            (Path(src) / "agents" / "a.yaml").write_text("owner: \n")
            steps = []
            job = type("J", (), {"log": lambda self, t: None, "step": lambda self, t: steps.append(t)})()
            nodes = json.dumps({"items": [{"metadata": {"name": "n"}, "status": {"conditions": [{"type": "Ready", "status": "True"}], "addresses": []}}]})
            sh = lambda c, t=60: (0, nodes if "get nodes" in c else "")
            unms_ops.install(job, lambda j, c, t=0: (0, ""), sh, "192.0.2.2", "a-good-password", True, src, pre=unms_ops.replace_steps(OLD, "x"))
            self.assertEqual(len(steps), unms_ops.plan_install(True, False, True))
            self.assertTrue(steps[0].startswith("AIF: back up"))
            self.assertTrue(all(s.startswith(("UNMS", "AIF")) for s in steps))
            self.assertEqual(steps[-3], "AIF: the SDK UNMS signs with (built in a pod)")
            bad = []
            unms_ops.install(job, lambda j, c, t=0: bad.append(c) or (0, ""), sh, "192.0.2.2", "a-good-password", True, src, owner="x'; y", pre=unms_ops.replace_steps(OLD, "x"))
            self.assertEqual(bad, [])


class Review(unittest.TestCase):
    def test_only_the_admin_entry_is_replaced_and_everyone_is_signed_out(self):
        from smo_agent import unms
        v = unms.operator_entry("viewer1", "viewer", "viewer-pass-1")
        a = unms.operator_entry("admin", "admin", "the-old-password")
        new = unms.rotate_admin({"OPERATORS": f"{a},{v}", "OPERATOR_SESSION_SECRET": "old"}, "the-new-password")
        ops = new["OPERATORS"].split(",")
        self.assertEqual(len(ops), 2)
        self.assertTrue(unms.verify_password(unms.admin_entry(new["OPERATORS"]), "the-new-password"))
        self.assertFalse(unms.verify_password(unms.admin_entry(new["OPERATORS"]), "the-old-password"))
        self.assertIn(v, ops)
        self.assertNotEqual(new["OPERATOR_SESSION_SECRET"], "old")

    def test_a_network_project_counts_only_under_that_aifs_own_network_folder(self):
        rows = [row("g", "running", "agent-identity-fabric", OLD), row("o", "running", "network", OLD + "/network"),
                row("x", "running", "network", "/srv/other/network"), row("y", "exited", "network", OURS + "/network")]
        self.assertEqual(look_with(rows="\n".join(rows))[0]["outside"]["aif"], {"home": OLD, "running": 2, "total": 2})
        self.assertFalse(look_with(rows="\n".join(rows))[0]["aif_info"]["installed"])
        only = "\n".join([row("x", "running", "network", "/srv/other/network")])
        self.assertIsNone(look_with(rows=only)[0]["outside"]["aif"])
        mine = "\n".join([row("g", "running", "agent-identity-fabric", OURS), row("n", "running", "network", OURS + "/network"),
                          row("x", "running", "network", "/srv/other/network")])
        self.assertEqual(look_with(rows=mine)[0]["aif_info"]["containers"], [])
        self.assertEqual(look_with(rows=mine)[0]["outside"]["aif"], {"home": OURS, "running": 2, "total": 2})

    def test_the_pod_is_the_newest_live_one(self):
        def p(name, created, phase="Running", gone=False):
            m = {"name": name, "creationTimestamp": created, **({"deletionTimestamp": "2026-11-26T11:00:00Z"} if gone else {})}
            return {"metadata": m, "status": {"phase": phase, "containerStatuses": []}}
        items = [p("tossi-unms-a", "2026-11-26T09:00:00Z"), p("tossi-unms-b", "2026-11-26T10:00:00Z"),
                 p("tossi-unms-c", "2026-11-26T11:00:00Z", gone=True), p("tossi-unms-d", "2026-11-26T12:00:00Z", "Failed")]
        self.assertEqual(look_with(pod=json.dumps({"items": items}))[0]["pod"]["name"], "tossi-unms-b")

    def test_aif_down_ignores_chaincode_containers(self):
        st = status(aif_info={"home": OURS, "installed": True, "expires": None, "containers": [
            {"name": "dev-peer0", "state": "exited", "status": "", "group": "chaincode"}]})
        self.assertEqual(detect(st, tempfile.gettempdir())[0][0]["id"], "aif-source")

    def test_the_provisioned_identities_never_travel_and_the_outside_aif_prompt_points_to_the_fix(self):
        with tempfile.TemporaryDirectory() as a:
            (Path(a) / "agents" / "provisioned" / "x").mkdir(parents=True)
            (Path(a) / "agents" / "provisioned" / "x" / "agent.env").write_text("secret")
            (Path(a) / "agents" / "a.yaml").write_text("x")
            import io, base64, tarfile
            names = tarfile.open(fileobj=io.BytesIO(base64.b64decode(unms_ops.tar_b64(Path(a)))), mode="r:gz").getnames()
            self.assertEqual(names, ["agents/a.yaml"])
        out = status(outside={"unms_units": [], "aif": {"home": OLD, "running": 1, "total": 2}})
        with self.assertRaises(ValueError) as e:
            unms_ops.refuse_outside(out, True, None)
        self.assertIn("outside-aif", str(e.exception))

    def test_gateway_is_recreated_and_commands_do_not_end_in_true(self):
        from smo_agent import aif, unms_issues
        steps = unms_issues.fix_steps("aif-tool-cert", status())
        self.assertIn("aif.yml --tags install", steps[1][1])
        for _, c in aif.restart_steps() + aif.start_steps():
            self.assertFalse(c.rstrip().endswith("true"), c)

    def test_the_replace_steps_work_on_this_aifs_containers_only(self):
        import stat, os
        with tempfile.TemporaryDirectory() as d:
            log = Path(d) / "log"
            fake = Path(d) / "docker"
            fake.write_text(
                "#!/bin/bash\necho \"$*\" >> " + str(log) + "\n"
                "case \"$1\" in\n"
                "ps) case \"$*\" in\n"
                "  *project=agent-identity-fabric*) printf 'a1 " + OLD + "\\na2 /other\\n';;\n"
                "  *project=network*) printf 'n1 " + OLD + "/network/c\\nn2 /other/network\\n';;\n"
                "  *dev-peer*) echo p1;;\nesac;;\n"
                "inspect) case \"$*\" in *Mounts*) echo vol1; echo vol1;; *) echo bridge; echo net1;; esac;;\n"
                "volume) [ \"$2\" = inspect ] && echo " + d + "/data;;\nesac\nexit 0\n")
            fake.chmod(0o755)
            (Path(d) / "data").mkdir()
            (Path(d) / "data" / "f").write_text("x")
            bk = Path(d) / "bk"
            a, b = unms_ops.replace_steps(OLD, "t")
            env = {"PATH": d + ":/usr/bin:/bin"}
            for _, cmd in (a, b):
                cmd = cmd.replace("/var/lib/tossi-aif/backup-t", str(bk)).replace("$S ", "")
                r = subprocess.run(["bash", "-c", cmd], env=env, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
            text = log.read_text()
            self.assertIn("stop a1 n1 p1", text)
            self.assertIn("rm -f a1 n1 p1", text)
            self.assertIn("volume rm -f vol1", text)
            self.assertIn("network rm net1", text)
            self.assertNotIn("a2", text.replace("a2 /other", ""))
            self.assertTrue((bk / "vol1.tgz").exists())


if __name__ == "__main__":
    unittest.main()
