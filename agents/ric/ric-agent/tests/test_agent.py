# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
import json
import os
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import yaml

from ric_agent import api, health, recipe
from ric_agent.config import RELEASES, Config
from ric_agent.engine import ADAPTER_CLASS, Busy, Deployer
from tests.fakes import World, pod


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cfg_for(w: World, **kw) -> Config:
    for k, v in {"chart_port": free_port(), "k8s_leftovers": ("fake-kubeadm",), "k8s_folders": ("/nonexistent-ric-test",),
                 "kubelet_config": str(w.root / "kubelet-config.yaml")}.items():
        kw.setdefault(k, v)
    return Config(state_dir=w.state, dep_dir=str(w.dep), remote_dir=str(w.remote), itdep_dir=str(w.itdep), ssh_dir=str(w.root / "ssh"),
                  poll_s=0, settle_samples=2, fail_grace_s=0, converge_s=3600, verify_s=30, verify_poll_s=10, monitor_s=0, gone_s=5,
                  chart_server_cmd=f"echo $BASHPID > {w.fake}/server.pid; exec sleep 600", **kw)


def deployer(w: World, **kw) -> Deployer:
    os.environ.update(w.env)                       # the fake kubectl, helm, sudo ... come first on PATH
    return Deployer(cfg_for(w, **kw), sleep=lambda s: None)


def finish(d: Deployer, job, timeout=30):
    end = time.time() + timeout
    while job.state == "running" and time.time() < end:
        time.sleep(0.02)
    assert job.state != "running", "the job did not end"
    return job


class Base(unittest.TestCase):
    def world(self, scenario="ok", missing=(), cfg=None, **kw):
        w = World(scenario, missing=missing, **kw)
        d = deployer(w, **(cfg or {}))
        # the fake sudo must be the one found: a real sudo here could delete real folders
        self.assertEqual(d.sh("command -v sudo", 5)[1].strip(), str(w.bin / "sudo"))
        return w, d

    def healthy(self, scenario="ok", **kw):
        w, d = self.world(scenario, **kw)
        job = finish(d, d.deploy())
        self.assertEqual((job.state, d.state()["phase"]), ("ok", "healthy"), job.log_path.read_text()[-1500:])
        return w, d



class PullFix(Base):
    """Q130: placeholder Docker Hub credentials in the RIC's pull secrets are emptied and the pod restarted, once."""

    def test_a_pod_refused_by_placeholder_hub_credentials_gets_them_emptied_and_is_restarted_once(self):
        import base64 as b64
        w, d = self.world()
        ns = d.cfg.namespaces[0]
        cfg = {"docker.io": {"auth": b64.b64encode(b"docker:docker").decode()}}
        secrets = {"items": [
            {"metadata": {"namespace": ns, "name": "placeholder-key"}, "type": "kubernetes.io/dockercfg",
             "data": {".dockercfg": b64.b64encode(json.dumps(cfg).encode()).decode()}},
            {"metadata": {"namespace": ns, "name": "real-login"}, "type": "kubernetes.io/dockercfg",
             "data": {".dockercfg": b64.b64encode(json.dumps({"docker.io": {"auth": b64.b64encode(b"alice:pw").decode()}}).encode()).decode()}},
            {"metadata": {"namespace": "tossi-core", "name": "not-ours"}, "type": "kubernetes.io/dockercfg",
             "data": {".dockercfg": b64.b64encode(json.dumps(cfg).encode()).decode()}}]}
        calls = []
        d.sh = lambda cmd, t=60: (calls.append(cmd), (0, json.dumps(secrets) if cmd.startswith("kubectl get secret") else ""))[1]
        logs = []
        job = type("J", (), {"log": lambda self, x: logs.append(x)})()
        snap = {"namespaces": [{"name": ns, "pods": [{"name": "e2term-1", "why": "e2term: ImagePullBackOff"}, {"name": "ok-1", "why": ""}]}]}
        tried = set()
        self.assertTrue(d._pull_fix(job, snap, tried))
        patched = [c for c in calls if "patch secret" in c]
        self.assertEqual(len(patched), 1)
        self.assertIn("placeholder-key", patched[0])
        self.assertTrue(any("delete pod e2term-1" in c for c in calls))
        self.assertFalse(any("ok-1" in c for c in calls))
        self.assertFalse(d._pull_fix(job, snap, tried))                               # once per pod


class Health(unittest.TestCase):
    def test_states(self):
        self.assertEqual(health.classify(pod("n", "a", True))[0], "running")
        self.assertEqual(health.classify(pod("n", "a", False)), ("failed", "c: CrashLoopBackOff"))
        self.assertEqual(health.classify({"status": {"phase": "Succeeded"}})[0], "completed")
        pull = {"status": {"phase": "Pending", "containerStatuses": [{"name": "c", "state": {"waiting": {"reason": "ImagePullBackOff"}}}]}}
        self.assertEqual(health.classify(pull)[0], "failed")
        starting = {"status": {"phase": "Running", "containerStatuses": [{"name": "c", "ready": False, "state": {"running": {}}}]}}
        self.assertEqual(health.classify(starting)[0], "pending")

    def test_errors_are_judged_only_a_grace_after_the_install_returned(self):
        good = health.snapshot([pod("ricplt", "a", True)], ("ricplt",))
        bad = health.snapshot([pod("ricplt", "a", False)], ("ricplt",))
        s = health.Settle(0, samples=3, grace_s=600, converge_s=3600)
        self.assertEqual(s.look(bad, 1)[0], "wait")                 # the rtmgr restarts until appmgr is up: not judged at once
        self.assertEqual(s.look(bad, 599)[0], "wait")
        self.assertEqual(s.look(bad, 600)[0], "failed")
        s = health.Settle(0, 3, 600, 3600)
        self.assertEqual([s.look(good, t)[0] for t in (1, 2, 3)], ["wait", "wait", "up"])
        s = health.Settle(0, 3, 600, 60)
        self.assertEqual(s.look(health.snapshot([{"metadata": {"namespace": "ricplt", "name": "a"}, "status": {"phase": "Pending"}}], ("ricplt",)), 61)[0], "failed")

    def test_a_failed_job_pod_with_a_success_or_a_retry_is_not_a_fault(self):
        def jobpod(name, phase):
            return {"metadata": {"namespace": "ricinfra", "name": name, "ownerReferences": [{"kind": "Job", "name": "tiller-secret-generator"}]},
                    "status": {"phase": phase}}
        ns = ("ricplt", "ricinfra")
        self.assertEqual(health.snapshot([jobpod("t-a", "Failed")], ns)["failed"][0]["name"], "t-a")
        self.assertEqual(health.snapshot([jobpod("t-a", "Failed"), jobpod("t-b", "Succeeded")], ns)["failed"], [])
        self.assertEqual(health.snapshot([jobpod("t-a", "Failed"), jobpod("t-b", "Pending")], ns)["failed"], [])

    def test_other_namespaces_are_not_the_ric(self):
        snap = health.snapshot([pod("onap", "sdnc", False), pod("ricplt", "a", True)], ("ricplt", "ricinfra", "ricxapp"))
        self.assertEqual((snap["total"], snap["failed"]), (1, []))


class Recipe(Base):
    def test_the_recipe_gives_the_ric_its_own_ports_class_and_an_internal_kong_manager(self):
        w, d = self.world()
        out = recipe.write(d.fs, d.cfg, "10.9.9.9", str(w.remote / "r.yaml"))       # read and written on the target, through its commands
        r = yaml.safe_load(open(out).read())
        self.assertEqual(r["common"]["releasePrefix"], "r4")
        self.assertEqual(r["common"]["ingresscontroller"], {"port": {"http": 32180, "https": 32543}})
        self.assertEqual(r["kong"]["proxy"], {"http": {"nodePort": 32180}, "tls": {"nodePort": 32543}})
        self.assertEqual(r["kong"]["ingressController"]["ingressClass"], "ric-kong")
        self.assertEqual(r["kong"]["manager"], {"type": "ClusterIP"})
        self.assertEqual(r["extsvcplt"], {"ricip": "10.9.9.9", "auxip": "10.9.9.9"})
        self.assertEqual(r["a1mediator"]["image"]["tag"], "3.2.3")        # the rest of the m-release recipe is kept

    def test_settings_of_another_port_and_class_reach_the_recipe(self):
        w, d = self.world(cfg={"kong_http": 32190, "kong_tls": 32590, "ingress_class": "my-kong"})
        r = yaml.safe_load(open(recipe.write(d.fs, d.cfg, "1.2.3.4", str(w.remote / "r.yaml"))).read())
        self.assertEqual((r["kong"]["proxy"]["http"]["nodePort"], r["kong"]["ingressController"]["ingressClass"]), (32190, "my-kong"))

    def test_the_smos_kong_class_and_bad_ports_are_refused(self):
        for bad in ({"ingress_class": "kong"}, {"kong_http": 80}, {"kong_tls": 32180}):
            w, d = self.world(cfg=bad)
            with self.assertRaises(ValueError):
                d.deploy()
            self.assertEqual(w.ran("install"), 0)


class Check(Base):
    def test_ready_on_a_good_cluster_and_nothing_changed(self):
        w, d = self.world()
        rep = d.check()
        self.assertEqual(rep["verdict"], "ready", rep["problems"])
        self.assertEqual(w.ran("install"), 0)
        self.assertFalse([c for c in w.calls() if c.startswith(("apply", "delete", "create"))])
        self.assertEqual(w.calls("sudo"), ["sudo -n true", "sudo -n ufw status verbose"])     # only reads: nothing was changed

    def test_too_old_kubernetes_blocks(self):
        w, d = self.world(k8s="v1.28.4")
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("Kubernetes" in p["text"] for p in rep["problems"]))

    def test_no_cluster_blocks_unless_the_deploy_may_install_kubernetes(self):
        w, d = self.world()
        (w.bin / "kubectl").write_text("#!/bin/bash\necho refused >&2; exit 1\n")
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("ask the deploy to install it" in p["fix"] for p in rep["problems"]))
        rep = d.check(install_k8s=True)
        self.assertEqual(rep["verdict"], "prepare", rep["problems"])
        self.assertTrue(any("setup_k8s.sh" in x for x in rep["prepare"]))

    def test_helm4_blocks_and_is_never_replaced(self):
        w, d = self.world()
        (w.fake / "helm_version").write_text("v4.0.1")
        self.assertEqual(d.check()["verdict"], "incompatible")

    def test_missing_helm_and_git_are_prepared_not_blocked(self):
        w, d = self.world(missing=("helm", "git"))
        rep = d.check()
        self.assertEqual(rep["verdict"], "prepare")
        self.assertEqual(len(rep["prepare"]), 2)
        self.assertTrue(any("Helm" in x for x in rep["prepare"]))

    def test_no_passwordless_sudo_blocks(self):
        w, d = self.world()
        (w.fake / "nosudo").write_text("")
        self.assertEqual(d.check()["verdict"], "incompatible")

    def test_a_cluster_too_small_blocks(self):
        w, d = self.world(cfg={"need_cpu": 128})
        self.assertTrue(any("CPUs" in p["text"] for p in d.check()["problems"]))

    def test_a_ric_that_is_not_ours_blocks_the_deploy(self):
        w, d = self.world()
        w.namespaces("ricplt")
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("No RIC already on this cluster" in p["text"] and "ricplt" in p["text"] for p in rep["problems"]))

    def test_a_namespace_still_being_deleted_blocks(self):
        w, d = self.world()
        w.namespaces("ricinfra", phase="Terminating")
        self.assertTrue(any("Earlier uninstall" in p["text"] for p in d.check()["problems"]))

    def test_a_nodeport_in_use_blocks_with_the_fix(self):
        for port, who in ((32180, "the RIC's Kong"), (30830, "o1mediator"), (32222, "e2term")):
            w, d = self.world()
            w.svc("nonrtric", "something", port)
            rep = d.check()
            self.assertEqual(rep["verdict"], "incompatible", port)
            p = next(p for p in rep["problems"] if "NodePorts free" in p["text"])
            self.assertIn(f"{port} held by nonrtric/something", p["text"])
            self.assertIn("TOSSI_RIC_KONG_HTTP", p["fix"])

    def test_the_smos_own_kong_ports_are_no_clash(self):
        w, d = self.world()
        for port in (32080, 32081, 32444):
            w.svc("nonrtric", "oran-nonrtric-kong-proxy", port)
        self.assertEqual(d.check()["verdict"], "ready")

    def test_an_ingress_class_that_exists_blocks_but_the_smos_kong_class_does_not(self):
        w, d = self.world()
        w.ingressclasses("kong")
        self.assertEqual(d.check()["verdict"], "ready")
        w.ingressclasses("kong", "ric-kong")
        self.assertTrue(any("Ingress class free" in p["text"] for p in d.check()["problems"]))

    def test_an_image_that_is_not_on_our_hub_blocks_and_names_it(self):
        w, d = self.world()
        w.hub_drops("tossifoundation/ric-plt-appmgr:0.5.10")
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("Images exist" in p["text"] and "docker.io/tossifoundation/ric-plt-appmgr:0.5.10 is missing" in p["text"]
                            for p in rep["problems"]))
        w2, d2 = self.world()
        w2.hub_drops("tossifoundation/kong:3.6")
        self.assertEqual(d2.check()["verdict"], "incompatible")

    def test_an_image_the_hub_does_not_answer_for_is_only_said(self):
        w, d = self.world()
        w.route("/v2/tossifoundation/ric-plt-a1/manifests/", 500)
        rep = d.check()
        self.assertEqual(rep["verdict"], "ready")
        self.assertTrue(any(p["level"] == "warn" and "ric-plt-a1:3.2.3" in p["text"] for p in rep["problems"]))

    def test_docker_hub_is_the_only_registry_that_has_to_answer(self):
        w, d = self.world()
        by = {c["name"]: c for c in d.check()["checks"]}
        self.assertEqual([n for n in by if n.startswith("Registry")], ["Registry registry-1.docker.io"])
        w2, d2 = self.world()
        w2.route("registry-1.docker.io/v2/", 0)
        rep = d2.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("Registry registry-1.docker.io" in p["text"] for p in rep["problems"]))
        # the upstream registries are neither asked nor needed: even a dead one changes nothing
        w3, d3 = self.world()
        w3.route("nexus3.o-ran-sc.org", 0)
        w3.route("ghcr.io", 0)
        w3.route("quay.io", 0)
        self.assertEqual(d3.check()["verdict"], "ready")
        self.assertFalse(any(("nexus3" in u or "ghcr.io" in u or "quay.io" in u) for u in w3.calls("curl")))

    def test_gerrit_may_be_down_when_github_answers_but_not_both(self):
        w, d = self.world()
        w.route("gerrit.o-ran-sc.org", 0)
        rep = d.check()
        self.assertEqual(rep["verdict"], "ready")
        w.route("github.com", 0)
        self.assertTrue(any("Reach the ric-dep repository" in p["text"] for p in d.check()["problems"]))


class Deploy(Base):
    def test_one_click_deploys_completely_and_checks_that_the_ric_answers(self):
        w, d = self.healthy()
        log = d.jobs[0].log_path.read_text()
        self.assertEqual(w.ran("install"), 1)
        self.assertIn("The RIC is up", log)
        st = d.state()
        self.assertTrue(st["installed"] and st["healthy_once"] and st["a1_ok"])
        self.assertEqual((st["cycle"], len(st["attempts"]), st["attempts"][0]["result"]), (1, 1, "healthy"))
        # the checks through Kong, on the node's address and the RIC's own port
        urls = [u for u in (w.fake / "curl.log").read_text().splitlines() if ":32180/" in u]
        for path in ("/appmgr/ric/v1/health/ready", "/a1mediator/A1-P/v2/healthcheck", "/a1mediator/A1-P/v2/policytypes", "/e2mgr/v1/health"):
            self.assertIn(f"http://10.9.9.9:32180{path}", urls)
        self.assertEqual([s["label"] for s in d.jobs[0].steps][:6], [
            "Check host", "Install the prerequisites", "Fetch ric-dep", "Patch the ingress charts", "Write the recipe", "Install the RIC (attempt 1 of 2)"])

    def test_the_install_gets_the_recipe_the_chart_repository_and_the_rics_own_helm_state(self):
        w, d = self.healthy()
        marks = w.markers()
        self.assertIn(f"install-recipe {w.remote / 'recipe.yaml'}", marks)
        self.assertIn("install-repo-up", marks)                     # `local` existed while bin/install ran
        self.assertIn(f"install-env HELM_CONFIG_HOME={w.remote / 'helm' / 'config'}", marks)
        r = yaml.safe_load((w.remote / "recipe.yaml").read_text())
        self.assertEqual(r["kong"]["proxy"]["http"]["nodePort"], 32180)

    def test_every_helm_call_uses_the_rics_own_helm_state_never_roots(self):
        w, d = self.healthy()
        lines = (w.fake / "helm.log").read_text().splitlines()
        self.assertTrue(lines)
        for ln in lines:
            self.assertTrue(ln.startswith(f"{w.remote / 'helm' / 'config'}|"), ln)
        subs = [ln.split("|", 1)[1] for ln in lines]
        self.assertTrue(any(s.startswith("package") for s in subs))
        self.assertIn(f"repo add local http://127.0.0.1:{d.cfg.chart_port}/charts", subs)
        self.assertFalse(any("install_common_templates_to_helm" in c or "install_k8s_and_helm" in c for c in w.calls("git") + w.calls("sudo")))

    def test_the_chart_repository_is_always_stopped(self):
        w, d = self.healthy()
        pid = int((w.fake / "server.pid").read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)
        self.assertFalse((w.fake / "repo_local").exists())          # and `local` is removed from the RIC's helm repositories
        # also when the install fails
        w2, d2 = self.world("none")
        (w2.fake / "install_exit").write_text("1")
        finish(d2, d2.deploy())
        pid = int((w2.fake / "server.pid").read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    def test_the_chart_repository_is_stopped_when_the_job_is_cancelled_during_the_install(self):
        w, d = self.world()
        # the install takes long: the job is cancelled while it runs
        (w.dep / "bin" / "install").write_text(f'#!/bin/bash\necho started >> "$FAKE/markers"\nsleep 30\n')
        job = d.deploy()
        end = time.time() + 20
        while w.ran("started") == 0 and time.time() < end:
            time.sleep(0.05)
        d.cancel(job.id)
        finish(d, job)
        self.assertEqual(job.state, "cancelled")
        with self.assertRaises(ProcessLookupError):
            os.kill(int((w.fake / "server.pid").read_text()), 0)

    def test_the_ingress_patch_is_applied_once_and_is_idempotent(self):
        w, d = self.healthy()
        self.assertEqual(w.ran("patch-applied"), 1)
        finish(d, d.stop())
        self.assertEqual(d.state()["phase"], "idle")
        job = finish(d, d.deploy())
        self.assertEqual(job.state, "ok")
        self.assertEqual(w.ran("patch-applied"), 1)                 # already applied: not applied twice
        self.assertIn("applied already", job.log_path.read_text())

    def test_a_patch_that_does_not_apply_stops_the_deploy(self):
        w, d = self.world()
        (w.bin / "git").write_text('#!/bin/bash\ncase "$*" in *apply*) exit 1;; esac\nexit 0\n')
        job = finish(d, d.deploy())
        self.assertEqual(job.state, "failed")
        self.assertIn("does not apply", d.state()["reason"])
        self.assertEqual(w.ran("install"), 0)

    def test_ric_dep_is_fetched_at_the_pinned_commit_unless_it_is_there(self):
        w, d = self.world()
        finish(d, d.deploy())
        self.assertTrue(any(f"checkout -f {d.cfg.sha}" in c for c in w.calls("git")))
        w2, d2 = self.world()
        (w2.fake / "head").write_text(d2.cfg.sha)
        job = finish(d2, d2.deploy())
        self.assertFalse(any("checkout" in c for c in w2.calls("git")))
        self.assertIn("already", job.log_path.read_text())

    def test_missing_prerequisites_are_installed_and_present_ones_are_not(self):
        w, d = self.world(missing=("helm", "git"))
        job = finish(d, d.deploy())
        self.assertEqual(job.state, "ok", job.log_path.read_text()[-1200:])
        self.assertEqual(w.ran("helm-installed"), 1)
        self.assertTrue(any("apt-get install -y git" in c for c in w.calls("sudo")))
        self.assertFalse(any("apt-get install" in c and "curl" in c for c in w.calls("sudo")))     # curl was there
        self.assertTrue(any("helm-v3.18.6-linux" in c for c in w.calls("sudo")))
        w2, d2 = self.healthy()
        self.assertEqual(w2.ran("helm-installed"), 0)
        self.assertFalse(any("apt-get" in c for c in w2.calls("sudo")))

    def test_the_install_script_failing_does_not_end_the_deploy_while_the_pods_come_up(self):
        w, d = self.world("ok")
        (w.fake / "install_exit").write_text("1")
        job = finish(d, d.deploy())
        self.assertEqual(d.state()["phase"], "healthy")
        self.assertIn("exited with an error", job.log_path.read_text())
        self.assertEqual(w.ran("install"), 1)

    def test_the_install_script_failing_with_nothing_deployed_is_an_attempt_that_failed(self):
        w, d = self.world("none")
        (w.fake / "install_exit").write_text("1")
        finish(d, d.deploy())
        st = d.state()
        self.assertEqual(st["phase"], "failing")
        self.assertIn("nothing was deployed", st["attempts"][0]["reason"])
        self.assertEqual(w.ran("install"), 2)                       # healed: a clean-up and a second attempt

    def test_routes_that_come_late_are_waited_for(self):
        w, d = self.world()
        w.route("/appmgr/ric/v1/health/ready", 200, fail_first=2)   # Kong syncs after the pods: 404, 404, then 200
        job = finish(d, d.deploy())
        self.assertEqual((job.state, d.state()["phase"]), ("ok", "healthy"))
        self.assertEqual(w.ran("install"), 1)                       # no second attempt for a late Kong

    def test_pods_up_but_a_route_404_is_not_healthy(self):
        w, d = self.world()
        w.route("/appmgr/ric/v1/health/ready", 404)
        job = finish(d, d.deploy())
        st = d.status()
        self.assertNotEqual(st["phase"], "healthy")
        self.assertEqual(st["phase"], "partial")                    # every pod is up: up with problems, the operator decides
        self.assertEqual(w.ran("install"), 2)                       # healed once: a clean-up and a second attempt
        text = job.log_path.read_text()
        self.assertIn("Kong has no route for /appmgr/ric/v1/health/ready", text)
        self.assertEqual(st["problems"][-1]["name"], "RIC routes")
        self.assertTrue(st["can_accept"])
        self.assertEqual(w.ran("namespaces-deleted"), 1)            # between the attempts, not after the last
        # a partial RIC whose A1 mediator answers is still available to the SMO; one whose A1 does not, is not
        self.assertTrue(d.registration()["rics"][0]["available"])
        w.route("/a1mediator/A1-P/v2/healthcheck", 404)
        d._set(a1_ok=d._a1_ok())
        self.assertFalse(d.registration()["rics"][0]["available"])

    def test_a_policy_types_answer_that_is_not_a_list_is_not_healthy(self):
        w, d = self.world()
        w.route("/a1mediator/A1-P/v2/policytypes", 200, '{"detail":"oops"}')
        finish(d, d.deploy())
        self.assertNotEqual(d.state()["phase"], "healthy")

    def test_an_error_state_is_healed_by_a_clean_up_and_a_second_attempt(self):
        w, d = self.world("crash,ok")
        job = finish(d, d.deploy())
        text = job.log_path.read_text()
        self.assertEqual(d.state()["phase"], "healthy")
        self.assertEqual((w.ran("install"), d.state()["cycle"]), (2, 2))
        self.assertIn("-- evidence: ricplt/deployment-ricplt-a1mediator", text)        # kept before the wipe
        self.assertIn("Clean up (uninstall) before attempt 2", text)
        self.assertEqual(sum(1 for m in w.markers() if m.startswith("helm-delete")), len(RELEASES))

    def test_two_failed_attempts_show_failing_with_the_reason(self):
        w, d = self.world("down,down")
        finish(d, d.deploy())
        st = d.state()
        self.assertEqual(st["phase"], "failing")
        self.assertTrue(st["reason"].startswith("the RIC did not come up after 2 attempts"))
        self.assertEqual(w.ran("install"), 2)
        self.assertTrue(st["installed"])
        self.assertEqual(w.ran("namespaces-deleted"), 1)            # cleaned up once, between the attempts; the failed RIC stays to be looked at

    def test_most_of_it_up_is_up_with_problems_and_the_operator_keeps_it(self):
        w, d = self.world("crash,crash")
        finish(d, d.deploy())
        st = d.status()
        self.assertEqual(st["phase"], "partial")
        self.assertTrue(st["can_accept"])
        before = w.ran("namespaces-deleted")
        out = d.accept("ann")
        self.assertEqual((out["phase"], out["accepted"]), ("degraded", True))
        self.assertEqual(w.ran("namespaces-deleted"), before)       # keeping it cleans nothing
        self.assertEqual(w.ran("install"), 2)

    def test_there_is_nothing_to_keep_when_nothing_is_wrong_or_nothing_is_there(self):
        w, d = self.healthy()
        with self.assertRaises(ValueError):
            d.accept()
        w2, d2 = self.world()
        with self.assertRaises(ValueError):
            d2.accept()

    def test_a_missing_image_is_not_retried_and_says_why(self):
        w, d = self.world("pullfail,pullfail")
        (w.fake / "events.json").write_text(json.dumps({"items": [
            {"reason": "Failed", "involvedObject": {"fieldPath": "spec.containers{c}"},
             "message": 'Failed to pull image "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-appmgr:0.5.10": rpc error: code = NotFound desc = failed to pull'}]}))
        job = finish(d, d.deploy())
        self.assertEqual(w.ran("install"), 1)                       # a reinstall cannot fix it: no second attempt
        self.assertEqual(w.ran("namespaces-deleted"), 0)            # and nothing was wiped
        self.assertIn("a reinstall cannot fix", job.log_path.read_text())
        st = d.status()
        self.assertEqual(st["phase"], "partial")
        p = st["problems"][0]
        self.assertFalse(p["reinstall_helps"])
        self.assertIn("ric-plt-appmgr:0.5.10", p["hint"])
        self.assertIn("does not exist in the registry", p["hint"])

    def test_a_pull_failure_that_is_the_network_is_retried(self):
        w, d = self.world("pullfail,ok")
        (w.fake / "events.json").write_text(json.dumps({"items": [
            {"reason": "Failed", "involvedObject": {"fieldPath": "spec.containers{c}"},
             "message": 'Failed to pull image "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-appmgr:0.5.10": dial tcp: i/o timeout'}]}))
        finish(d, d.deploy())
        self.assertEqual((d.state()["phase"], w.ran("install")), ("healthy", 2))

    def test_a_blocked_cluster_stops_before_anything_is_installed_or_removed(self):
        w, d = self.world()
        w.namespaces("ricplt")
        job = finish(d, d.deploy())
        self.assertEqual((job.state, d.state()["phase"]), ("failed", "failing"))
        self.assertFalse(d.state().get("installed"))
        self.assertEqual(w.ran("install") + w.ran("namespaces-deleted") + w.ran("patch-applied"), 0)
        self.assertEqual([m for m in w.markers() if m.startswith("helm-delete")], [])
        finish(d, d.deploy())                                       # again: still nothing removed, and a stop refuses
        self.assertEqual(w.ran("namespaces-deleted"), 0)
        with self.assertRaises(ValueError):
            d.stop()

    def test_one_job_at_a_time_and_no_second_deploy_over_a_ric(self):
        w, d = self.world()
        job = d.deploy()
        with self.assertRaises(Busy):
            d.deploy()
        finish(d, job)
        with self.assertRaises(Busy):
            d.deploy()                                              # a RIC is deployed: reinstall or stop it first

    def test_cancel_stops_the_job_before_anything_is_installed(self):
        w, d = self.world()
        job = d.deploy()
        d.cancel(job.id)
        finish(d, job)
        self.assertEqual(job.state, "cancelled")
        self.assertEqual(w.ran("install"), 0)

    def test_a_restart_in_the_middle_of_a_deploy_is_not_trusted(self):
        w, d = self.world()
        d._set(phase="deploying")
        d2 = deployer(w)
        self.assertEqual(d2.state()["phase"], "failing")
        self.assertIn("restarted", d2.state()["reason"])

    def test_jobs_are_still_listed_after_the_agent_restarts(self):
        w, d = self.healthy()
        d2 = deployer(w)
        self.assertEqual(d2.jobs[0].id, d.jobs[0].id)
        self.assertIn("Check host", d2.jobs[0].view(0)["log"])

    def test_a_user_name_is_a_short_word_never_a_log_line(self):
        w, d = self.world()
        job = finish(d, d.deploy("bob\n$(rm -rf /)\nFAKE LINE"))
        self.assertNotIn("\n", job.user)
        self.assertLessEqual(len(job.user), 40)


class Reinstall(Base):
    def test_reinstall_cleans_up_then_deploys_again(self):
        w, d = self.healthy()
        job = finish(d, d.deploy("ann", reinstall=True))
        self.assertEqual((job.state, d.state()["phase"]), ("ok", "healthy"))
        self.assertEqual(w.ran("install"), 2)
        self.assertEqual(w.ran("namespaces-deleted"), 1)
        self.assertIn("Clean up what an earlier deploy left", job.log_path.read_text())

    def test_a_deploy_after_a_failure_cleans_the_leftovers_first(self):
        w, d = self.world("down,down,ok")
        finish(d, d.deploy())
        self.assertEqual(d.state()["phase"], "failing")
        before = w.ran("namespaces-deleted")
        job = finish(d, d.deploy())
        self.assertEqual(d.state()["phase"], "healthy", job.log_path.read_text()[-800:])
        self.assertEqual(w.ran("namespaces-deleted"), before + 1)


class Stop(Base):
    def test_stop_removes_only_the_rics_things_and_returns_to_idle(self):
        w, d = self.healthy()
        job = finish(d, d.stop())
        self.assertEqual((job.state, d.state()["phase"], d.state()["installed"]), ("ok", "idle", False))
        kube = w.calls("kubectl")
        deletes = [c for c in kube if c.startswith("delete")]
        self.assertIn("delete ns ricxapp ricinfra ricplt --ignore-not-found --wait=false", deletes)
        self.assertIn("delete pv pv-ricplt-e2term-alpha --wait=false", deletes)
        self.assertIn("delete ingressclass ric-kong --ignore-not-found", deletes)
        for c in deletes:
            for smo in ("onap", "nonrtric", "strimzi", "mariadb", "openebs", "tossi-core"):
                self.assertNotIn(smo, c)                                                 # no namespace or volume of anything else
        self.assertFalse([c for c in deletes if "--all" in c])                       # never `kubectl delete pv --all`
        self.assertNotIn("delete pv smo-pv-1 --wait=false", deletes)                  # the SMO's volumes are not ours
        self.assertNotIn("delete pv other-pv --wait=false", deletes)
        self.assertNotIn("delete ingressclass kong --ignore-not-found", deletes)      # the SMO's class stays
        helm = [ln.split("|", 1)[1] for ln in (w.fake / "helm.log").read_text().splitlines() if "|delete" in ln]
        self.assertEqual(helm, [f"delete -n ricplt r4-{c}" for c in RELEASES])
        self.assertTrue(any(c == "sudo -n bash -c rm -rf /mnt/pv-ricplt-*" for c in w.calls("sudo")))   # this server is a node of the cluster

    def test_the_hosts_folders_are_wiped_only_when_this_host_is_a_node(self):
        w, d = self.healthy()
        nodes = json.loads((w.fake / "nodes.json").read_text())
        nodes["items"][0]["status"]["addresses"][0]["address"] = "10.1.1.1"           # another machine's node
        (w.fake / "nodes.json").write_text(json.dumps(nodes))
        job = finish(d, d.stop())
        self.assertFalse([c for c in w.calls("sudo") if "rm -rf" in c])
        self.assertIn("not a node of the cluster", job.log_path.read_text())

    def test_a_stop_says_what_it_would_remove_and_never_the_smo(self):
        w, d = self.healthy()
        text = " ".join(d.would_remove())
        self.assertIn("never touched", text)
        self.assertIn("pv-ricplt-", text)

    def test_a_ric_that_was_not_installed_by_the_agent_is_never_stopped(self):
        w, d = self.world()
        w.namespaces("ricplt", "ricinfra", "ricxapp")
        with self.assertRaises(ValueError):
            d.stop()
        self.assertEqual(w.ran("namespaces-deleted"), 0)


class Watch(Base):
    def test_a_later_fault_is_watched_never_repaired(self):
        w, d = self.healthy()
        (w.fake / "pods.json").write_text(json.dumps({"items": [pod("ricplt", "a", True), pod("ricplt", "b", False)]}))
        self.assertEqual([d.watch_once() for _ in range(3)], ["healthy", "healthy", "degraded"])      # three looks in a row
        self.assertIn("b (c: CrashLoopBackOff)", d.state()["reason"])
        self.assertEqual((w.ran("install"), w.ran("namespaces-deleted")), (1, 0))
        (w.fake / "pods.json").write_text(json.dumps({"items": [pod("ricplt", "a", True), pod("ricplt", "b", True)]}))
        self.assertEqual(d.watch_once(), "healthy")                                                    # it recovers by itself

    def test_the_a1_interface_going_away_degrades_it(self):
        w, d = self.healthy()
        (w.fake / "pods.json").write_text(json.dumps({"items": [pod("ricplt", "a", True)]}))
        w.route("/a1mediator/A1-P/v2/healthcheck", 503)
        self.assertEqual([d.watch_once() for _ in range(3)][-1], "degraded")
        self.assertFalse(d.state()["a1_ok"])
        self.assertIn("A1 mediator", d.state()["reason"])
        reg = d.registration()["rics"][0]
        self.assertEqual((reg["phase"], reg["available"]), ("degraded", False))

    def test_it_does_not_watch_while_a_job_runs_or_when_idle(self):
        w, d = self.world()
        self.assertEqual(d.watch_once(), "idle")


class Registration(Base):
    def test_the_contract_the_smo_agent_reads(self):
        w, d = self.healthy()
        reg = d.registration()
        self.maxDiff = None
        self.assertEqual(list(reg), ["rics"])
        self.assertEqual(reg["rics"], [{
            "name": "tossi-nrt-ric", "target": "host", "address": "10.9.9.9", "phase": "healthy", "available": True, "release": "m-release", "sha": d.cfg.sha,
            "cluster_uid": "uid-kube-system-1", "cluster_server": "https://10.9.9.9:6443",
            "a1": {"in_cluster_url": "http://service-ricplt-a1mediator-http.ricplt:10000",
                   "external_url": "http://10.9.9.9:32180/a1mediator",
                   "adapter_class": "org.onap.ccsdk.oran.a1policymanagementservice.clients.A1MediatorAdapterI$Factory"},
            "ports": {"kong_http": 32180, "kong_tls": 32543, "o1_netconf": 30830, "e2term_sctp": 32222}}])
        self.assertEqual(ADAPTER_CLASS, reg["rics"][0]["a1"]["adapter_class"])
        st = d.status()
        self.assertEqual(st["registration"], reg["rics"][0])
        self.assertEqual(st["ports"], reg["rics"][0]["ports"])

    def test_a_ric_that_is_not_deployed_is_not_registered(self):
        w, d = self.world()
        self.assertEqual(d.registration(), {"rics": []})
        w2, d2 = self.world("down,down")
        finish(d2, d2.deploy())
        self.assertEqual(d2.state()["phase"], "failing")
        self.assertEqual(d2.registration(), {"rics": []})
        w3, d3 = self.healthy()
        finish(d3, d3.stop())
        self.assertEqual(d3.registration(), {"rics": []})

    def test_the_name_and_the_external_address_are_settings(self):
        w, d = self.healthy(cfg={"name": "ric-two", "external_ip": "203.0.113.7"})
        r = d.registration()["rics"][0]
        self.assertEqual(r["name"], "ric-two")
        self.assertEqual(r["a1"]["external_url"], "http://203.0.113.7:32180/a1mediator")

    def test_a_degraded_ric_is_available_only_while_its_a1_mediator_answers(self):
        w, d = self.healthy()
        d._set(phase="degraded", a1_ok=True)
        self.assertTrue(d.registration()["rics"][0]["available"])
        d._set(a1_ok=False)
        self.assertFalse(d.registration()["rics"][0]["available"])


class Api(Base):
    def test_token_and_routes(self):
        w, d = self.world()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), api.handler(d, "secret"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}/api/ric"

        def call(path, body=None, token="secret"):
            req = urllib.request.Request(base + path, json.dumps(body).encode() if body is not None else None,
                                         {"Authorization": f"Bearer {token}"} if token else {})
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, json.load(r)
            except urllib.error.HTTPError as e:
                return e.code, json.load(e)
        try:
            self.assertEqual(call("/flavours", token="")[0], 401)
            self.assertEqual(call("/registration", token="wrong")[0], 401)
            code, fl = call("/flavours")
            self.assertEqual((code, fl["flavours"][0]["name"]), (200, "m-release"))
            self.assertEqual(fl["ports"]["kong_http"], 32180)
            self.assertEqual(call("/status")[1]["phase"], "idle")
            self.assertEqual(call("/registration")[1], {"rics": []})
            self.assertEqual(call("/check", {})[1]["verdict"], "ready")
            self.assertEqual(call("/nope")[0], 404)
            code, job = call("/deploy", {})
            self.assertEqual(code, 200)
            self.assertEqual(call("/deploy", {})[0], 409)
            finish(d, d.jobs[0])
            code, j = call(f"/jobs/{job['id']}?offset=0")
            self.assertEqual((code, j["state"]), (200, "ok"))
            self.assertIn("The RIC is up", j["log"])
            self.assertEqual(call("/status")[1]["phase"], "healthy")
            self.assertEqual(call("/registration")[1]["rics"][0]["name"], "tossi-nrt-ric")
            code, r = call("/reinstall", {})                         # a reinstall and a stop say what they will wipe before they do anything
            self.assertIn("wiped", r["warning"])
            self.assertEqual(w.ran("namespaces-deleted"), 0)
            self.assertIn("would_remove", call("/stop", {})[1])
            self.assertEqual(w.ran("namespaces-deleted"), 0)
            self.assertEqual(call("/accept", {})[0], 400)
        finally:
            srv.shutdown()

    def test_the_agent_does_not_start_without_a_token(self):
        os.environ.pop("TOSSI_RIC_DEPLOY_TOKEN", None)
        with self.assertRaises(SystemExit):
            api.main()


if __name__ == "__main__":
    unittest.main()


class ARicThatIsNotOurs(Base):
    """A RIC somebody installed by hand: the agent never takes it over, but the pages show what runs there (read only)."""

    def test_the_pods_of_a_hand_made_ric_are_shown_read_only_and_never_adopted(self):
        w, d = self.world()
        w.set_pods([pod("ricplt", "deployment-ricplt-appmgr-549d488cb8-45tmd"), pod("ricplt", "deployment-ricplt-a1mediator-f4888dfd7-xvvxr"),
                    pod("ricinfra", "tiller-secret-generator-x", ok=False)])
        st = d.status()
        self.assertEqual((st["phase"], st["foreign"], st["deployed"]), ("idle", True, False))
        self.assertEqual(sorted(n["name"] for n in st["namespaces"]), ["ricinfra", "ricplt"])
        self.assertIn(("ricplt", "deployment-ricplt-appmgr"), [(c["namespace"], c["name"]) for c in st["components"]])
        self.assertIsNone(st["registration"], "it is not registered for the SMO: it is not ours")
        self.assertEqual([c for c in w.calls("kubectl") if c.startswith(("apply", "delete", "patch", "create"))], [], "reading only")
        self.assertFalse(d.state().get("installed"))

    def test_no_pods_in_the_rics_namespaces_is_not_a_ric(self):
        w, d = self.world()
        w.set_pods([pod("onap", "sdnc-0")])
        st = d.status()
        self.assertEqual((st["foreign"], st["namespaces"], st["components"]), (False, [], []))

    def test_our_own_ric_is_not_called_foreign(self):
        w, d = self.world()
        d._set(phase="healthy", installed=True)
        w.set_pods([pod("ricplt", "deployment-ricplt-appmgr-549d488cb8-45tmd")])
        st = d.status()
        self.assertFalse(st["foreign"])
        self.assertTrue(st["components"])

    def test_the_look_is_kept_for_30_seconds_because_the_page_polls(self):
        w, d = self.world()
        w.set_pods([pod("ricplt", "deployment-ricplt-appmgr-549d488cb8-45tmd")])
        now = [1000.0]
        d.clock = lambda: now[0]
        d.status()
        n = len(w.calls("kubectl"))
        d.status()
        self.assertEqual(len(w.calls("kubectl")), n)
        now[0] += 31
        d.status()
        self.assertGreater(len(w.calls("kubectl")), n)

    def test_a_server_that_cannot_be_read_shows_nothing_rather_than_an_error(self):
        w, d = self.world(no_cluster=True) if "no_cluster" in World.__init__.__code__.co_varnames else self.world()
        (w.bin / "kubectl").write_text("#!/bin/bash\necho refused >&2; exit 1\n")
        st = d.status()
        self.assertEqual((st["foreign"], st["namespaces"]), (False, []))
