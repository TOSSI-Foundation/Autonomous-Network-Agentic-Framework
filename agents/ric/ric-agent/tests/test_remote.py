# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The RIC on another server: the servers the agents reach, the commands that go over SSH (the REAL RemoteRunner, through a fake ssh
that runs the command here), a state of its own per server, and nothing of the target touched from the agent's own server."""
import json
import os
import shlex
import time
import unittest

import yaml

from ric_agent import api
from ric_agent.config import Config
from ric_agent.engine import Busy, Deployer
from ric_agent.runner import REMOTE_WRAPPER, RemoteRunner, Runner
from ric_agent.targets import Targets
from tests.fakes import World, _script, pod
from tests.test_agent import cfg_for, finish

EDGE = {"name": "edge1", "address": "10.1.2.3", "user": "root"}


def setup(scenario="ok", servers=(EDGE,), cfg=None, **kw):
    w = World(scenario, **kw)
    os.environ.update(w.env)
    c = cfg_for(w, **(cfg or {}))
    c.state_dir.mkdir(parents=True, exist_ok=True)
    (c.state_dir / "servers.json").write_text(json.dumps({"servers": list(servers)}))
    return w, Deployer(c, sleep=lambda s: None)


class RecordRunners:
    """Wraps the deployer's Targets: which kind of runner every command of a server got."""

    def __init__(self, d):
        self.kinds: list[tuple[str, str]] = []
        orig = d.targets_of.runner

        def runner(t, env=None):
            r = orig(t, env)
            self.kinds.append((t["name"], type(r).__name__))
            return r
        d.targets_of.runner = runner


class Servers(unittest.TestCase):
    def test_this_server_comes_first_then_the_servers_the_agents_reach(self):
        w, d = setup(servers=[EDGE, {"name": "edge2", "address": "10.1.2.4", "user": "ops", "port": 2222}])
        ts = d.targets_of.listing()
        self.assertEqual([t["name"] for t in ts], ["host", "edge1", "edge2"])
        self.assertEqual((ts[2]["user"], ts[2]["port"]), ("ops", 2222))
        self.assertEqual(d.targets()["targets"], ["host", "edge1", "edge2"])

    def test_names_addresses_and_users_that_could_be_options_or_shell_words_are_dropped(self):
        w, d = setup(servers=[EDGE, {"name": "bad name", "address": "10.0.0.1"}, {"name": "evil", "address": "-oProxyCommand=x"},
                              {"name": "evil2", "address": "10.0.0.2", "user": "root; rm -rf /"}, {"name": "-flag", "address": "10.0.0.3"},
                              {"name": "evil3", "address": "10.0.0.4", "user": "-oProxyCommand=x"}, {"name": "edge1", "address": "10.9.9.9"}])
        self.assertEqual([t["name"] for t in d.targets_of.listing()], ["host", "edge1"])
        self.assertEqual(d.targets_of.find("edge1")["address"], "10.1.2.3", "the first of two servers of one name wins")

    def test_the_master_is_the_source_when_there_is_one_and_the_file_when_it_does_not_answer(self):
        w, d = setup()

        class R:
            def __init__(self, t): self.t = t
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self): return json.dumps({"targets": self.t}).encode()
        seen = []

        def opener(req, timeout=0):
            seen.append((req.full_url, req.headers.get("Authorization")))
            return R([{"name": "host", "host": True}, {"name": "from-master", "address": "10.5.5.5", "user": "root", "connected": True}])
        d.cfg.master_url, d.cfg.master_token = "http://master:30890", "tok"
        self.assertEqual([x["name"] for x in Targets(d.cfg, opener).listing()], ["host", "from-master"])
        self.assertEqual(seen[0], ("http://master:30890/api/v1/agents/servers/targets", "Bearer tok"))

        def down(req, timeout=0): raise OSError("refused")
        self.assertEqual([x["name"] for x in Targets(d.cfg, down).listing()], ["host", "edge1"])

    def test_a_server_nobody_reaches_is_an_error_that_says_how_to_add_it(self):
        w, d = setup()
        with self.assertRaises(ValueError) as cm:
            d.targets_of.find("nowhere")
        self.assertIn("add it on the NMS Servers page first", str(cm.exception))
        w2, d2 = setup(servers=[{**EDGE, "connected": False}])
        with self.assertRaises(ValueError) as cm:
            d2.targets_of.find("edge1")
        self.assertIn("not reached yet", str(cm.exception))

    def test_the_selection_is_kept_and_cannot_change_during_a_job(self):
        w, d = setup()
        self.assertEqual(d.selected(), "host")
        d.select("edge1")
        self.assertEqual(Deployer(d.cfg, sleep=lambda s: None).selected(), "edge1")
        self.assertEqual(d.target(), "edge1")
        with self.assertRaises(ValueError):
            d.select("nowhere")
        job = d.deploy()
        with self.assertRaises(Busy):
            d.select("host")
        finish(d, job)


class Runners(unittest.TestCase):
    def argv(self, **spec):
        return RemoteRunner({"target": "root@10.1.2.3", **spec})._argv()

    def test_the_ssh_command_has_the_key_the_known_hosts_and_a_timeout(self):
        a = self.argv(port=2222, key="/k/id", known_hosts="/k/kh")
        self.assertEqual(a[0], "ssh")
        for x in ("BatchMode=yes", "ConnectTimeout=8", "UserKnownHostsFile=/k/kh", "StrictHostKeyChecking=accept-new", "IdentitiesOnly=yes"):
            self.assertIn(x, a)
        self.assertEqual(a[a.index("-p") + 1], "2222")
        self.assertEqual(a[a.index("-i") + 1], "/k/id")

    def test_root_runs_bash_and_another_user_runs_sudo_n_so_it_never_waits_for_a_password(self):
        self.assertTrue(self.argv()[-1].startswith("bash -c "))
        self.assertTrue(RemoteRunner({"target": "ops@10.1.2.3"})._argv()[-1].startswith("sudo -n bash -c "))

    def test_the_script_and_its_secrets_are_never_in_the_argument_list(self):
        r = RemoteRunner({"target": "root@10.1.2.3"}, {"KUBECONFIG": "/x/config", "HELM_CONFIG_HOME": "/var/lib/tossi/ric-agent/helm/config"})
        a = r._argv()
        self.assertNotIn("kubectl", " ".join(a))
        self.assertNotIn("HELM_CONFIG_HOME", " ".join(a))
        self.assertEqual(a[-1], "bash -c " + shlex.quote(REMOTE_WRAPPER))
        self.assertIn("</dev/null", REMOTE_WRAPPER)            # a command that reads stdin cannot swallow the rest of the script
        script = r.script("kubectl get nodes -o json", cwd="/opt/ric dep")
        self.assertIn("export KUBECONFIG=/x/config", script)
        self.assertIn("cd '/opt/ric dep' || exit 97", script)
        self.assertTrue(script.rstrip().endswith("kubectl get nodes -o json"))
        for kc in ("/root/.kube/config", "/etc/kubernetes/admin.conf", "/etc/rancher/rke2/rke2.yaml", "/etc/rancher/k3s/k3s.yaml"):
            self.assertIn(kc, script)                           # the admin kubeconfig wherever kubeadm / RKE2 / K3s keep it
        self.assertIn("HOME=/root", script)

    def test_this_server_gets_the_local_runner_and_a_server_gets_the_ssh_one(self):
        w, d = setup()
        self.assertIsInstance(d.targets_of.runner(d.targets_of.find("host")), Runner)
        self.assertNotIsInstance(d.targets_of.runner(d.targets_of.find("host")), RemoteRunner)
        r = d.targets_of.runner(d.targets_of.find("edge1"))
        self.assertIsInstance(r, RemoteRunner)
        self.assertTrue(r.spec["key"].endswith("id_ed25519"))
        self.assertEqual(r.spec["target"], "root@10.1.2.3")

    def test_this_server_is_reached_with_the_same_prelude_as_another_one(self):
        w, d = setup()
        r = d.targets_of.runner(d.targets_of.find("host"))
        self.assertTrue(r.prelude)
        rc, out = r.run('echo "$HOME"; echo "${KUBECONFIG:-none}"', 10)       # root's home; the admin kubeconfig when one can be read
        self.assertEqual(out.splitlines()[0], "/root")
        r2 = d.targets_of.runner(d.targets_of.find("host"), {"KUBECONFIG": "/x/admin.conf"})
        self.assertEqual(r2.run('echo "$KUBECONFIG"', 10)[1].strip(), "/x/admin.conf")         # a kubeconfig that is set wins

    def test_a_command_over_ssh_runs_and_ssh_failing_is_said_in_its_own_words(self):
        w, d = setup()
        d.select("edge1")
        self.assertEqual(d.sh("echo hello", 10), (0, "hello\n"))
        self.assertIn("root@10.1.2.3", w.ssh_calls()[-1])
        (w.fake / "ssh_fail").write_text("ssh: connect to host 10.1.2.3 port 22: No route to host")
        rc, out = d.sh("echo hello", 10)
        self.assertEqual(rc, 255)
        self.assertIn("No route to host", out)

    def test_a_command_that_reads_stdin_does_not_swallow_the_rest_of_the_script(self):
        w, d = setup()
        d.select("edge1")
        rc, out = d.sh("cat; echo after", 10)                # `cat` reads stdin: /dev/null, not the script
        self.assertEqual((rc, out), (0, "after\n"))

    def test_a_timeout_on_a_server_is_said_as_such(self):
        w, d = setup()
        d.select("edge1")
        rc, out = d.sh("sleep 5", 1)
        self.assertEqual(rc, 124)
        self.assertIn("timed out after 1 s on root@10.1.2.3", out)


class Deploy(unittest.TestCase):
    def test_a_deploy_on_a_server_goes_over_ssh_and_keeps_a_state_of_its_own(self):
        w, d = setup("ok")
        d.select("edge1")
        rec = RecordRunners(d)
        job = finish(d, d.deploy())
        self.assertEqual(job.state, "ok", job.log_path.read_text()[-2000:])
        self.assertEqual(job.target, "edge1")
        self.assertEqual(d.state()["phase"], "healthy")
        self.assertTrue((d.cfg.state_dir / "targets" / "edge1" / "state.json").exists())
        self.assertFalse((d.cfg.state_dir / "state.json").exists(), "this server's state is not touched")
        with d.use("host"):
            self.assertEqual(d.state()["phase"], "idle")
        calls = w.ssh_calls()
        self.assertGreater(len(calls), 30, "kubectl, helm, git, the recipe, the patch and bin/install all ran on the server")
        self.assertTrue(all("root@10.1.2.3" in c for c in calls))
        self.assertEqual(w.ran("install"), 1)
        # EVERY command of that server got the SSH runner: nothing about the RIC ran here
        self.assertTrue(rec.kinds)
        self.assertEqual({k for k in rec.kinds if k[0] == "edge1"}, {("edge1", "RemoteRunner")})
        self.assertFalse([k for k in rec.kinds if k[0] != "edge1"], rec.kinds)

    def test_the_recipe_and_the_patch_are_written_on_the_server_through_its_commands(self):
        w, d = setup("ok")
        d.select("edge1")
        writes = []
        orig = d.sh

        def sh(cmd, timeout=60):
            if "base64 -d" in cmd:
                writes.append((d.target(), cmd.split("> ")[-1].split(".tmp")[0]))
            return orig(cmd, timeout)
        d.sh = sh
        job = finish(d, d.deploy())
        self.assertEqual(job.state, "ok", job.log_path.read_text()[-1500:])
        self.assertIn(("edge1", f"{w.remote}/recipe.yaml"), writes)
        self.assertIn(("edge1", f"{w.remote}/ric-dep-m-release-ingress.patch"), writes)
        r = yaml.safe_load((w.remote / "recipe.yaml").read_text())
        self.assertEqual((r["kong"]["proxy"]["http"]["nodePort"], r["kong"]["ingressController"]["ingressClass"]), (32180, "ric-kong"))
        self.assertEqual(oct((w.remote / "recipe.yaml").stat().st_mode & 0o777), "0o600")

    def test_the_chart_repository_on_the_server_is_always_stopped_also_when_cancelled(self):
        w, d = setup("ok")
        d.select("edge1")
        job = finish(d, d.deploy())
        self.assertEqual(job.state, "ok")
        with self.assertRaises(ProcessLookupError):
            os.kill(int((w.fake / "server.pid").read_text()), 0)
        self.assertFalse((w.remote / "chartrepo" / "server.pid").exists())
        w2, d2 = setup("ok")
        d2.select("edge1")
        (w2.dep / "bin" / "install").write_text('#!/bin/bash\necho started >> "$FAKE/markers"\nsleep 30\n')
        job = d2.deploy()
        end = time.time() + 20
        while w2.ran("started") == 0 and time.time() < end:
            time.sleep(0.05)
        d2.cancel(job.id)
        finish(d2, job)
        self.assertEqual(job.state, "cancelled")
        with self.assertRaises(ProcessLookupError):
            os.kill(int((w2.fake / "server.pid").read_text()), 0)

    def test_a_port_in_use_on_the_server_stops_the_install_before_the_repository_starts(self):
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen()
        try:
            w, d = setup("none", cfg={"chart_port": s.getsockname()[1], "max_cycles": 1})
            d.select("edge1")
            job = finish(d, d.deploy())
            self.assertIn("is in use on this server", job.log_path.read_text())
            self.assertEqual(w.ran("install"), 0)
            self.assertFalse((w.fake / "server.pid").exists())
        finally:
            s.close()

    def test_two_servers_have_two_rics_with_their_own_phases_and_registrations(self):
        w, d = setup("ok", cfg={"names": {"edge1": "ric-edge"}})
        with d.use("edge1"):
            finish(d, d.deploy())
            self.assertEqual(d.state()["phase"], "healthy")
        with d.use("host"):
            self.assertEqual(d.status()["phase"], "idle")
            self.assertEqual([r["target"] for r in d.registration()["rics"]], ["edge1"])
            job = finish(d, d.deploy())
            self.assertEqual((job.target, job.state), ("host", "ok"), job.log_path.read_text()[-1500:])
        reg = {r["target"]: r for r in d.registration()["rics"]}
        self.assertEqual({t: r["name"] for t, r in reg.items()}, {"host": "tossi-nrt-ric", "edge1": "ric-edge"})
        self.assertEqual(reg["edge1"]["a1"]["external_url"], "http://10.9.9.9:32180/a1mediator")
        w2, d2 = setup("ok")
        with d2.use("edge1"):
            finish(d2, d2.deploy())
        self.assertEqual([r["name"] for r in d2.registration()["rics"]], ["tossi-nrt-ric-edge1"])

    def test_a_job_is_about_the_server_it_was_started_for_even_if_another_is_selected_meanwhile(self):
        w, d = setup("ok")
        with d.use("edge1"):
            job = d.deploy()
        finish(d, job)
        self.assertEqual(job.target, "edge1")
        self.assertEqual(d.state()["phase"], "idle", "the selected server (this one) was not touched")
        with d.use("edge1"):
            self.assertEqual(d.state()["phase"], "healthy")

    def test_one_job_at_a_time_across_servers(self):
        w, d = setup("ok")
        (w.dep / "bin" / "install").write_text('#!/bin/bash\nsleep 3\n')
        with d.use("edge1"):
            job = d.deploy()
        with d.use("host"):
            with self.assertRaises(Busy):
                d.deploy()
        d.cancel(job.id)
        finish(d, job)

    def test_a_server_that_cannot_be_reached_stops_the_deploy_before_anything_is_changed(self):
        w, d = setup("ok")
        (w.fake / "ssh_fail").write_text("ssh: connect to host 10.1.2.3 port 22: Connection timed out")
        d.select("edge1")
        job = finish(d, d.deploy())
        self.assertEqual(job.state, "failed")
        self.assertIn("Cannot deploy", d.state()["reason"])
        self.assertEqual(w.ran("install"), 0)
        self.assertFalse(d.state().get("installed"))

    def test_stop_on_a_server_removes_only_that_servers_ric(self):
        w, d = setup("ok")
        with d.use("edge1"):
            finish(d, d.deploy())
            n = len(w.ssh_calls())
            finish(d, d.stop())
            self.assertEqual(d.state()["phase"], "idle")
            self.assertGreater(len(w.ssh_calls()), n, "the clean-up ran on that server")
        self.assertFalse((d.cfg.state_dir / "state.json").exists())
        log = "\n".join(w.calls())
        self.assertNotIn("delete pv --all", log)
        for ns in ("onap", "nonrtric", "smo", "openebs", "tossi-core"):
            self.assertNotIn(f"delete ns {ns}", log)

    def test_a_deploy_cut_off_on_a_server_is_found_failing_when_the_agent_starts(self):
        w, d = setup("ok")
        with d.use("edge1"):
            d._set(phase="deploying")
        d2 = Deployer(d.cfg, sleep=lambda s: None)
        with d2.use("edge1"):
            self.assertEqual(d2.state()["phase"], "failing")

    def test_the_watcher_looks_at_every_server_with_a_ric_and_only_those(self):
        w, d = setup("ok")
        with d.use("edge1"):
            finish(d, d.deploy())
        n = len(w.ssh_calls())
        d.watch_all()
        self.assertGreater(len(w.ssh_calls()), n, "the RIC on edge1 was looked at through ssh")
        w2, d2 = setup("ok")
        d2.watch_all()
        self.assertEqual(w2.ssh_calls(), [], "no RIC of ours anywhere: nothing is looked at")


class Kubernetes(unittest.TestCase):
    def test_a_bare_server_gets_kubernetes_only_when_asked(self):
        w, d = setup("ok", no_cluster=True)
        d.select("edge1")
        job = finish(d, d.deploy())
        self.assertEqual(job.state, "failed")
        self.assertIn("Kubernetes", d.state()["reason"])
        self.assertFalse([m for m in w.markers() if m.startswith("k8s ")])
        w2, d2 = setup("ok", no_cluster=True)
        d2.select("edge1")
        job = finish(d2, d2.deploy(install_k8s=True))
        self.assertEqual(job.state, "ok", job.log_path.read_text()[-2000:])
        k = [m for m in w2.markers() if m.startswith("k8s ")]
        self.assertEqual(k, ["k8s --ip-address 10.9.9.9 --kube-version 1.32.8 user=root answer=y"])
        git = "\n".join(w2.calls("git"))
        self.assertIn(f"checkout -f {d2.cfg.itdep_sha}", git)          # it/dep's installer at the pinned commit, on the server
        self.assertEqual(d2.state()["kubeconfig"], "/root/.kube/config")
        self.assertTrue(all("root@10.1.2.3" in c for c in w2.ssh_calls()))

    def test_ric_deps_own_kubernetes_installer_is_never_run(self):
        w, d = setup("ok", no_cluster=True)
        d.select("edge1")
        finish(d, d.deploy(install_k8s=True))
        everything = "\n".join(w.ssh_calls() + w.calls("sudo") + w.calls("git") + w.markers())
        self.assertNotIn("install_k8s_and_helm", everything)
        self.assertNotIn("install_common_templates_to_helm", everything)
        log = d.jobs[0].log_path.read_text()
        self.assertNotIn("install_k8s_and_helm", log)

    def test_kubernetes_parts_without_a_cluster_are_never_installed_over(self):
        w, d = setup("ok", no_cluster=True, cfg={"k8s_leftovers": ("fake-kubeadm",)})
        _script(w.bin / "fake-kubeadm", "exit 0\n")
        d.select("edge1")
        job = finish(d, d.deploy(install_k8s=True))
        self.assertEqual(job.state, "failed")
        self.assertIn("would remove them", d.state()["reason"])
        self.assertFalse([m for m in w.markers() if m.startswith("k8s ")])

    def test_packages_the_kubernetes_script_would_autoremove_block_the_install(self):
        w, d = setup("ok", no_cluster=True)
        (w.fake / "autoremove").write_text("Remv libfoo [1.0]\n")
        d.select("edge1")
        rep = d.check(install_k8s=True)
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("autoremove" in p["text"] for p in rep["problems"]))


class Routes(unittest.TestCase):
    def test_target_in_the_query_or_the_body_scopes_the_call(self):
        w, d = setup("ok")
        c, out = api.route(d, "GET", "/api/ric/status", {"target": ["edge1"]}, {})
        self.assertEqual((c, out["target"]), (200, "edge1"))
        c, out = api.route(d, "GET", "/api/ric/status", {}, {})
        self.assertEqual(out["target"], "host")
        c, out = api.route(d, "POST", "/api/ric/check", {}, {"target": "edge1"})
        self.assertEqual((c, out["target"]), (200, "edge1"))

    def test_a_server_nobody_reaches_is_a_400_with_the_way_to_add_it(self):
        w, d = setup("ok")
        c, out = api.route(d, "GET", "/api/ric/status", {"target": ["nowhere"]}, {})
        self.assertEqual(c, 400)
        self.assertIn("Servers page", out["detail"])
        self.assertEqual(api.route(d, "POST", "/api/ric/deploy", {}, {"target": "nowhere"})[0], 400)

    def test_targets_lists_servers_and_selects_one(self):
        w, d = setup("ok")
        c, out = api.route(d, "GET", "/api/ric/targets", {}, {})
        self.assertEqual((out["targets"], out["selected"]), (["host", "edge1"], "host"))
        self.assertEqual(api.route(d, "POST", "/api/ric/targets", {}, {"name": "edge1"})[1], {"selected": "edge1"})
        self.assertEqual(api.route(d, "POST", "/api/ric/targets", {}, {"name": "x y"})[0], 400)

    def test_the_smo_address_is_a_setting_reported_never_assumed(self):
        w, d = setup("ok", cfg={"smo_url": "http://10.20.30.40:30094"})
        self.assertEqual(d.status()["smo_url"], "http://10.20.30.40:30094")
        self.assertEqual(Config().smo_url, "")


if __name__ == "__main__":
    unittest.main()
