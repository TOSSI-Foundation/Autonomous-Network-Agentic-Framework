# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SMO on another server: the servers the agents reach, the commands that go over SSH, a state of its own per server, the look at a
server before it is chosen, and the checks of a cluster that already runs other things."""
import json
import os
import time
import unittest
import urllib.error

from smo_agent import api, components, preflight
from smo_agent.config import Config
from smo_agent.engine import Busy, Deployer
from smo_agent.runner import REMOTE_WRAPPER, RemoteRunner, Runner
from smo_agent.targets import Targets
from tests.fakes import World, dns_pod, pod
from tests.test_agent import finish

EDGE = {"name": "edge1", "address": "10.1.2.3", "user": "root"}


def setup(scenario="ok", servers=(EDGE,), **kw):
    w = World(scenario, **{k: kw.pop(k) for k in ("no_cluster", "k8s") if k in kw})
    os.environ.update(w.env)
    cfg = Config(state_dir=w.state, dep_dir=w.dep, poll_s=0, settle_samples=2, fail_grace_s=0, converge_s=3600, gone_s=5, monitor_s=0,
                 k8s_leftovers=("fake-kubeadm",), k8s_folders=("/nonexistent-smo-test",), kubelet_config=str(w.root / "kubelet-config.yaml"),
                 ssh_dir=str(w.root / "ssh"), **kw)
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    (cfg.state_dir / "servers.json").write_text(json.dumps({"servers": list(servers)}))
    return w, Deployer(cfg, sleep=lambda s: None)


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
                              {"name": "edge1", "address": "10.9.9.9"}])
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
        t = Targets(d.cfg, opener)
        self.assertEqual([x["name"] for x in t.listing()], ["host", "from-master"])
        self.assertEqual(seen[0], ("http://master:30890/api/v1/agents/servers/targets", "Bearer tok"))
        def down(req, timeout=0): raise OSError("refused")
        self.assertEqual([x["name"] for x in Targets(d.cfg, down).listing()], ["host", "edge1"])

    def test_a_page_never_waits_for_the_master_after_its_first_answer(self):
        w, d = setup()
        class R:
            def __init__(self, t): self.t = t
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self): return json.dumps({"targets": self.t}).encode()
        asked, now = [], [100.0]
        answer = {"down": False, "names": ["first"]}
        def opener(req, timeout=0):
            asked.append(now[0])
            if answer["down"]:
                raise OSError("timed out")
            return R([{"name": n, "address": "10.5.5.5", "user": "root", "connected": True} for n in answer["names"]])
        d.cfg.master_url, d.cfg.master_token = "http://master:30890", "tok"
        t = Targets(d.cfg, opener, clock=lambda: now[0])
        self.assertEqual([x["name"] for x in t.listing()], ["host", "first"])
        self.assertEqual([x["name"] for x in t.listing()], ["host", "first"])
        self.assertEqual(len(asked), 1, "a fresh list is not asked for again")
        now[0] += 31; answer.update(down=True)
        self.assertEqual([x["name"] for x in t.listing()], ["host", "first"], "an old list answers at once while the master is asked")
        t._refresh.join(5)
        self.assertEqual([x["name"] for x in t.listing()], ["host", "first"], "a master that does not answer keeps the last good list")
        now[0] += 31; answer.update(down=False, names=["second"])
        t.listing(); t._refresh.join(5)
        self.assertEqual([x["name"] for x in t.listing()], ["host", "second"], "the refreshed list is used once it came")

    def test_a_server_nobody_reaches_is_an_error_that_says_how_to_add_it(self):
        w, d = setup()
        with self.assertRaises(ValueError) as cm:
            d.targets_of.find("nowhere")
        self.assertIn("Servers page", str(cm.exception))
        w2, d2 = setup(servers=[{**EDGE, "connected": False}])
        with self.assertRaises(ValueError) as cm:
            d2.targets_of.find("edge1")
        self.assertIn("not reached yet", str(cm.exception))

    def test_the_selection_is_kept_and_another_server_can_be_chosen_during_a_job(self):
        w, d = setup()
        self.assertEqual(d.selected(), "host")
        d.select("edge1")
        self.assertEqual(Deployer(d.cfg, sleep=lambda s: None).selected(), "edge1")
        self.assertEqual(d.target(), "edge1")
        with self.assertRaises(ValueError):
            d.select("nowhere")
        job = d.deploy({})
        d.select("host")                                  # operator 2026-12-07: another server is chosen and checked meanwhile
        self.assertEqual(d.selected(), "host")
        with self.assertRaises(Busy):
            d.deploy({})                                  # a second deploy still waits for the first
        finish(d, job)
        self.assertEqual(job.target, "edge1")             # the job stayed on the server it was started for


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
        a = RemoteRunner({"target": "ops@10.1.2.3"})._argv()
        self.assertTrue(a[-1].startswith("sudo -n bash -c "))

    def test_the_script_is_never_in_the_argument_list(self):
        r = RemoteRunner({"target": "root@10.1.2.3"}, {"KUBECONFIG": "/x/config"})
        a = r._argv()
        self.assertNotIn("kubectl", " ".join(a))
        self.assertEqual(a[-1], "bash -c " + __import__("shlex").quote(REMOTE_WRAPPER))
        self.assertIn("</dev/null", REMOTE_WRAPPER)            # a command that reads stdin cannot swallow the rest of the script
        script = r.script("kubectl get nodes -o json", cwd="/opt/it dep")
        self.assertIn("export KUBECONFIG=/x/config", script)
        self.assertIn("cd '/opt/it dep' || exit 97", script)
        self.assertTrue(script.rstrip().endswith("kubectl get nodes -o json"))
        self.assertIn("/etc/kubernetes/admin.conf", script)     # the admin kubeconfig wherever kubeadm / RKE2 / K3s keep it

    def test_this_server_gets_the_local_runner_and_a_server_gets_the_ssh_one(self):
        w, d = setup()
        self.assertIsInstance(d.targets_of.runner(d.targets_of.find("host")), Runner)
        r = d.targets_of.runner(d.targets_of.find("edge1"))
        self.assertIsInstance(r, RemoteRunner)
        self.assertTrue(r.spec["key"].endswith("id_ed25519"))
        self.assertEqual(r.spec["target"], "root@10.1.2.3")

    def test_a_command_over_ssh_runs_and_ssh_failing_is_said_in_its_own_words(self):
        w, d = setup()
        d.select("edge1")
        self.assertEqual(d.sh("echo hello", 10), (0, "hello\n"))
        self.assertIn("root@10.1.2.3", w.ssh_calls()[-1])
        (w.fake / "ssh_fail").write_text("ssh: connect to host 10.1.2.3 port 22: No route to host")
        rc, out = d.sh("echo hello", 10)
        self.assertEqual(rc, 255)
        self.assertIn("No route to host", out)


class Deploy(unittest.TestCase):
    def test_a_deploy_on_a_server_goes_over_ssh_and_keeps_a_state_of_its_own(self):
        w, d = setup("ok")
        d.select("edge1")
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertEqual(job.target, "edge1")
        self.assertEqual(d.state()["phase"], "healthy")
        self.assertTrue((d.cfg.state_dir / "targets" / "edge1" / "state.json").exists())
        self.assertFalse((d.cfg.state_dir / "state.json").exists(), "this server's state is not touched")
        with d.use("host"):
            self.assertEqual(d.state()["phase"], "idle")
        calls = w.ssh_calls()
        self.assertGreater(len(calls), 10, "kubectl, helm and the scripts all ran on the server")
        self.assertTrue(all("root@10.1.2.3" in c for c in calls))
        self.assertTrue(w.ran("install-oran") >= 0)

    def test_the_flavour_is_written_on_the_server_through_its_commands(self):
        w, d = setup("ok")
        d.select("edge1")
        sel = components.selection({})
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        name = components.flavour_name(sel)
        self.assertTrue((w.dep / "smo-install" / "helm-override" / name / "oran-flavour-config.yaml").exists())
        local = components.write_flavour(w.dep, sel)           # the same files this server would have written itself
        self.assertEqual(local, name)

    def test_two_servers_have_two_smos_with_their_own_phases(self):
        w, d = setup("ok")
        with d.use("edge1"):
            finish(d, d.deploy({}))
            self.assertEqual(d.state()["phase"], "healthy")
        with d.use("host"):
            self.assertEqual(d.status()["phase"], "idle")
        w.set_pods(True)
        with d.use("host"):
            job = finish(d, d.deploy({}))
            self.assertEqual(job.target, "host")
        with d.use("edge1"):
            self.assertEqual(d.status()["target"], "edge1")

    def test_a_job_is_about_the_server_it_was_started_for_even_if_another_is_selected_meanwhile(self):
        w, d = setup("ok")
        with d.use("edge1"):
            job = d.deploy({})
        finish(d, job)
        self.assertEqual(job.target, "edge1")
        self.assertEqual(d.state()["phase"], "idle", "the selected server (this one) was not touched")
        with d.use("edge1"):
            self.assertEqual(d.state()["phase"], "healthy")

    def test_a_server_that_cannot_be_reached_stops_the_deploy_before_anything_is_changed(self):
        w, d = setup("ok")
        (w.fake / "ssh_fail").write_text("ssh: connect to host 10.1.2.3 port 22: Connection timed out")
        d.select("edge1")
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "failed")
        self.assertIn("Cannot deploy", d.state()["reason"])
        self.assertEqual(w.ran("install-oran"), 0)

    def test_stop_on_a_server_removes_only_that_servers_smo(self):
        w, d = setup("ok")
        with d.use("edge1"):
            finish(d, d.deploy({}))
            finish(d, d.stop())
            self.assertEqual(d.state()["phase"], "idle")
        self.assertFalse((d.cfg.state_dir / "state.json").exists())

    def test_a_deploy_cut_off_on_a_server_is_found_failing_when_the_agent_starts(self):
        w, d = setup("ok")
        with d.use("edge1"):
            d._set(phase="deploying")
        d2 = Deployer(d.cfg, sleep=lambda s: None)
        with d2.use("edge1"):
            self.assertEqual(d2.state()["phase"], "failing")

    def test_the_watcher_looks_at_every_server_with_an_smo_and_only_those(self):
        w, d = setup("ok")
        with d.use("edge1"):
            finish(d, d.deploy({}))
        n = len(w.ssh_calls())
        d.watch_all()
        self.assertGreater(len(w.ssh_calls()), n, "the SMO on edge1 was looked at through ssh")
        w2, d2 = setup("ok")
        d2.watch_all()
        self.assertEqual(w2.ssh_calls(), [], "no SMO of ours anywhere: nothing is looked at")


class Routes(unittest.TestCase):
    def test_target_in_the_query_or_the_body_scopes_the_call(self):
        w, d = setup("ok")
        c, out = api.route(d, "GET", "/api/smo/status", {"target": ["edge1"]}, {})
        self.assertEqual((c, out["target"]), (200, "edge1"))
        c, out = api.route(d, "GET", "/api/smo/status", {}, {})
        self.assertEqual(out["target"], "host")
        c, out = api.route(d, "POST", "/api/smo/check", {}, {"target": "edge1"})
        self.assertEqual((c, out["target"]), (200, "edge1"))

    def test_a_server_nobody_reaches_is_a_400_with_the_way_to_add_it(self):
        w, d = setup("ok")
        c, out = api.route(d, "GET", "/api/smo/status", {"target": ["nowhere"]}, {})
        self.assertEqual(c, 400)
        self.assertIn("Servers page", out["detail"])
        self.assertEqual(api.route(d, "POST", "/api/smo/deploy", {}, {"target": "nowhere"})[0], 400)

    def test_targets_lists_servers_and_selects_one(self):
        w, d = setup("ok")
        c, out = api.route(d, "GET", "/api/smo/targets", {}, {})
        self.assertEqual((out["targets"], out["selected"]), (["host", "edge1"], "host"))
        self.assertEqual([s["name"] for s in out["servers"]], ["host", "edge1"])
        self.assertEqual(api.route(d, "POST", "/api/smo/targets", {}, {"name": "edge1"})[1], {"selected": "edge1"})
        self.assertEqual(api.route(d, "POST", "/api/smo/targets", {}, {"name": "x y"})[0], 400)


if __name__ == "__main__":
    unittest.main()


class KubeconfigPick(unittest.TestCase):
    def test_the_first_kubeconfig_whose_cluster_answers_wins_over_a_stale_one(self):
        import subprocess, tempfile
        from smo_agent.runner import REMOTE_PRELUDE
        with tempfile.TemporaryDirectory() as d:
            stale, good = os.path.join(d, "stale"), os.path.join(d, "rke2.yaml")
            for f in (stale, good):
                open(f, "w").write("x")
            os.mkdir(os.path.join(d, "bin"))
            kc = os.path.join(d, "bin", "kubectl")       # answers only for the good file
            open(kc, "w").write(f'#!/bin/sh\n[ "$2" = "{good}" ]\n')
            os.chmod(kc, 0o755)
            env = {"PATH": os.path.join(d, "bin") + ":/usr/bin:/bin", "HOME": d, "TOSSI_KUBECONFIG_CANDIDATES": f"{stale} {good}"}
            out = subprocess.run(["bash", "-c", REMOTE_PRELUDE + 'echo "$KUBECONFIG"'], env=env, capture_output=True, text=True).stdout
            self.assertEqual(out.strip(), good)
            open(kc, "w").write("#!/bin/sh\nexit 1\n")     # the choice is kept (cache), even when the cluster is slow to answer
            out = subprocess.run(["bash", "-c", REMOTE_PRELUDE + 'echo "$KUBECONFIG"'], env=env, capture_output=True, text=True).stdout
            self.assertEqual(out.strip(), good)
            os.remove(os.path.join(d, ".cache", "tossi-kubeconfig"))   # nothing answers, no cache: the first readable, as before
            out = subprocess.run(["bash", "-c", REMOTE_PRELUDE + 'echo "$KUBECONFIG"'], env=env, capture_output=True, text=True).stdout
            self.assertEqual(out.strip(), stale)
