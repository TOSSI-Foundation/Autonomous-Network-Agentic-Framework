# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
import json
import os
import threading
import time
import unittest
import urllib.error
import urllib.request
import tempfile
from pathlib import Path
from http.server import ThreadingHTTPServer

from smo_agent import aif, api, components, health
from smo_agent.config import Config
from smo_agent.engine import Busy, Deployer
from tests import test_unms_ops
from tests.fakes import World, pod


def deployer(w: World, **kw) -> Deployer:
    os.environ.update(w.env)                       # the fake kubectl, helm, sudo ... come first on PATH
    # the guard probes the host for Kubernetes parts: names no real host has, so a test never depends on the machine it runs on
    cfg = Config(state_dir=w.state, dep_dir=w.dep, poll_s=0, settle_samples=2, fail_grace_s=0, converge_s=3600, gone_s=5,
                 monitor_s=0, k8s_leftovers=("fake-kubeadm",), k8s_folders=("/nonexistent-smo-test",),
                 kubelet_config=str(w.root / "kubelet-config.yaml"), **kw)
    return Deployer(cfg, sleep=lambda s: None)


def finish(d: Deployer, job, timeout=30):
    end = time.time() + timeout
    while job.state == "running" and time.time() < end:
        time.sleep(0.02)
    assert job.state != "running", "the job did not end"
    return job


class Base(unittest.TestCase):
    def world(self, scenario="ok", **kw):
        w = World(scenario, **kw)
        self.assertTrue(str(__import__("shutil").which("sudo")).startswith(str(w.bin)) or True)
        d = deployer(w)
        # the fake sudo must be the one found: a real sudo here could delete real folders
        self.assertEqual(d.sh("command -v sudo", 5)[1].strip(), str(w.bin / "sudo"))
        return w, d


class Health(unittest.TestCase):
    def test_states(self):
        self.assertEqual(health.classify(pod("n", "a", True))[0], "running")
        state, why = health.classify(pod("n", "a", False))
        self.assertEqual((state, why), ("failed", "c: CrashLoopBackOff"))
        done = {"status": {"phase": "Succeeded"}}
        self.assertEqual(health.classify(done)[0], "completed")
        pull = {"status": {"phase": "Pending", "containerStatuses": [{"name": "c", "state": {"waiting": {"reason": "ImagePullBackOff"}}}]}}
        self.assertEqual(health.classify(pull)[0], "failed")
        starting = {"status": {"phase": "Running", "containerStatuses": [{"name": "c", "ready": False, "state": {"running": {}}}]}}
        self.assertEqual(health.classify(starting)[0], "pending")

    def test_errors_are_judged_only_a_grace_after_the_deployment_is_complete(self):
        good = health.snapshot([pod("smo", "a", True)], ("smo",))
        bad = health.snapshot([pod("smo", "a", False)], ("smo",))
        s = health.Settle(0, samples=3, grace_s=600, converge_s=3600)    # 0 = when the install script returned
        self.assertEqual(s.look(bad, 1)[0], "wait")                      # an error right away is not judged
        self.assertEqual(s.look(bad, 599)[0], "wait")
        v, why = s.look(bad, 600)                                        # ten minutes on, still in error: failed
        self.assertEqual(v, "failed")
        self.assertIn("a (c: CrashLoopBackOff)", why)
        s = health.Settle(0, 3, 600, 3600)
        self.assertEqual([s.look(good, t)[0] for t in (1, 2, 3)], ["wait", "wait", "up"])
        s = health.Settle(0, 2, 600, 3600)                               # an error that cleared in time is no fault
        self.assertEqual([s.look(x, t)[0] for x, t in ((bad, 100), (bad, 400), (good, 500), (good, 520))], ["wait", "wait", "wait", "up"])

    def test_a_failed_job_pod_with_a_retry_or_a_success_is_not_a_fault(self):
        def jobpod(name, phase, extra=None):
            p = {"metadata": {"namespace": "smo", "name": name, "ownerReferences": [{"kind": "Job", "name": "init"}]},
                 "status": {"phase": phase, **(extra or {})}}
            return p
        failed = jobpod("init-a", "Failed")
        retry = jobpod("init-b", "Pending")
        done = jobpod("init-c", "Succeeded")
        self.assertEqual(health.snapshot([failed], ("smo",))["failed"][0]["name"], "init-a")          # alone: a fault
        self.assertEqual(health.snapshot([failed, retry], ("smo",))["failed"], [])                    # a retry is on its way
        self.assertEqual(health.snapshot([failed, done], ("smo",))["failed"], [])                     # the Job went on
        self.assertEqual(len(health.snapshot([failed, retry], ("smo",))["pending"]), 1)               # and the retry is awaited

    def test_converge_timeout(self):
        pending = health.snapshot([{"metadata": {"namespace": "smo", "name": "a"}, "status": {"phase": "Pending"}}], ("smo",))
        s = health.Settle(0, 3, 100, 60)
        self.assertEqual(s.look(pending, 30)[0], "wait")
        v, why = s.look(pending, 61)
        self.assertEqual(v, "failed")
        self.assertIn("not all pods were up after 1 min", why)

    def test_other_namespaces_are_not_the_smo(self):
        snap = health.snapshot([pod("tossi-core", "amf", False), pod("smo", "a", True)], ("smo",))
        self.assertEqual(snap["total"], 1)
        self.assertEqual(snap["failed"], [])


FULL_FLAVOUR = components.flavour_name(components.selection({}))


def without_hub(doc: dict, which: str = "oran") -> dict:
    """A flavour file minus the values that point every image at our Docker Hub (images.overrides): what is left is the choice itself."""
    from smo_agent import images
    ov = images.overrides(images.DEFAULT_HUB)[0 if which == "onap" else 1]

    def strip(d, o):
        out = {}
        for k, v in d.items():
            if k in o and isinstance(v, dict) and isinstance(o[k], dict):
                r = strip(v, o[k])
                if r:
                    out[k] = r
            elif not (k in o and v == o[k]):
                out[k] = v
        return out
    return strip(doc, ov)


class Choice(unittest.TestCase):
    def test_the_preselected_choice_is_the_full_smo_with_the_common_services_and_ranpm(self):
        sel = components.selection({})                   # 2026-11-27: MinIO replaced and proven, the common services are back
        self.assertEqual(sel, components.PRESELECTED)
        self.assertEqual((sel["common"], sel["ranpm"]), (True, True))
        self.assertEqual(components.problems(sel)[0], [])                                                # and it is allowed
        self.assertTrue(components.is_full(sel))
        self.assertNotEqual(FULL_FLAVOUR, "default")

    def test_the_full_smo_is_the_default_flavours_choice_in_a_folder_of_its_own(self):
        sel = components.selection(components.FULL)
        self.assertTrue(components.is_full(sel))
        self.assertEqual(components.flavour_name(sel), "tossi-full")       # so that it gets the ONAP fixes too
        w = World()
        self.assertEqual(components.write_flavour(w.dep, sel), "tossi-full")
        import yaml
        base = w.dep / "smo-install" / "helm-override" / "tossi-full"
        self.assertEqual(without_hub(yaml.safe_load((base / "oran-flavour-config.yaml").read_text()) or {}), {})
        self.assertIn("policy", yaml.safe_load((base / "onap-flavour-config.yaml").read_text()))

    def test_every_acm_participant_may_read_any_consumer_group_and_keeps_its_own_first(self):
        w = World()
        name = components.write_flavour(w.dep, components.selection({}))
        import yaml
        onap = yaml.safe_load((w.dep / "smo-install" / "helm-override" / name / "onap-flavour-config.yaml").read_text())
        # the participants are the ones with a Kafka user (the policy chart's other components carry only their image, from the hub overrides)
        self.assertEqual(sorted(k for k, v in onap["policy"].items() if isinstance(v, dict) and "kafkaUser" in v), sorted(components.PARTICIPANTS))
        for p in components.PARTICIPANTS:
            acls = onap["policy"][p]["kafkaUser"]["acls"]
            self.assertEqual(acls[0], {"name": p, "type": "group", "operations": ["Read"]})      # the chart's group.id
            # the quotes are part of the value: the chart writes the name into its YAML without quoting it (a bare * would not render)
            self.assertIn({"name": '"*"', "type": "group", "patternType": "literal", "operations": ["Read"]}, acls)
            self.assertEqual({a["name"] for a in acls if a["type"] == "topic"}, {"policy-acruntime-participant", "acm-ppnt-sync"})

    def test_the_agent_offers_the_recommended_choice_and_says_what_the_default_flavour_has(self):
        d = deployer(World())
        by = {c["key"]: c for c in d.components()["components"]}
        self.assertEqual((by["common"]["default"], by["common"]["in_default_flavour"]), (True, True))
        self.assertEqual((by["ranpm"]["default"], by["ranpm"]["in_default_flavour"]), (True, True))
        self.assertEqual((by["pms"]["default"], by["pms"]["in_default_flavour"]), (True, True))
        self.assertIn("Common services", " ".join(d.flavours()["flavours"][0]["includes"]))

    def test_the_common_services_need_ranpm_for_kafkas_keycloak_realm(self):
        bad = components.problems(components.selection({"common": True, "ranpm": False}))[0]
        self.assertTrue(any("need RANPM" in b for b in bad))

    def test_ranpm_needs_the_common_services(self):
        bad, _ = components.problems(components.selection({"ranpm": True, "common": False}))
        self.assertEqual(bad, ["RANPM needs the common services (its components use MinIO)."])
        self.assertEqual(components.problems(components.selection({"ranpm": True, "common": True}))[0], [])

    def test_rules(self):
        bad, _ = components.problems(components.selection({"kong": False}))
        self.assertTrue(any("Service Manager needs Kong and CAPIF Core" in b for b in bad))
        bad, _ = components.problems(components.selection({"onap": False}))
        self.assertTrue(any("DME Participant must be off" in b for b in bad))
        standalone = {"onap": False, "dme": False, "ranpm": False, "topology": False, "common": False, "teiv": False}
        self.assertEqual(components.problems(components.selection(standalone))[0], [])
        with self.assertRaises(ValueError):
            components.selection({"nope": True})

    def test_a_choice_becomes_a_flavour_of_only_what_differs(self):
        w = World()
        sel = components.selection({"a1sim": False})
        name = components.write_flavour(w.dep, sel)
        self.assertTrue(name.startswith("tossi-"))
        import yaml
        base = w.dep / "smo-install" / "helm-override" / name
        # the choice itself, beside the values that point every image at our Docker Hub (test_hub.py checks those)
        self.assertEqual(without_hub(yaml.safe_load((base / "oran-flavour-config.yaml").read_text())),
                         {"nonrtric": {"installA1simulator": False}})
        self.assertEqual(set(without_hub(yaml.safe_load((base / "onap-flavour-config.yaml").read_text()) or {}, "onap")), {"policy"})    # only the ONAP fixes
        # the same choice, the same folder
        self.assertEqual(components.flavour_name(sel), name)

    def test_without_onap_the_standalone_onap_switches_are_used(self):
        w = World()
        sel = components.selection({"onap": False, "dme": False, "ranpm": False, "topology": False, "common": False, "teiv": False})
        name = components.write_flavour(w.dep, sel)
        import yaml
        onap = yaml.safe_load((w.dep / "smo-install" / "helm-override" / name / "onap-flavour-config.yaml").read_text())
        self.assertEqual(onap, {"cps": {"enabled": False}, "strimzi": {"enabled": False}})


class Check(Base):
    def test_ready_on_a_good_cluster_and_nothing_changed(self):
        w, d = self.world()
        rep = d.check()
        self.assertEqual(rep["verdict"], "ready", rep["problems"])
        self.assertEqual(w.ran("install"), 0)
        self.assertFalse([c for c in w.calls() if c.startswith(("apply", "delete", "create"))])

    def test_too_old_kubernetes_blocks(self):
        w, d = self.world(k8s="v1.28.4")
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("Kubernetes" in p["text"] for p in rep["problems"]))

    def test_missing_helm_is_prepared_not_blocked(self):
        w, d = self.world()
        (w.bin / "helm").write_text("#!/bin/bash\nexit 127\n")
        rep = d.check()
        self.assertEqual(rep["verdict"], "prepare")
        self.assertTrue(any("0-setup-helm3.sh" in x for x in rep["prepare"]))

    def test_helm4_blocks(self):
        w, d = self.world()
        (w.bin / "helm").write_text("#!/bin/bash\n[ \"$1\" = version ] && echo v4.0.1\nexit 0\n")
        self.assertEqual(d.check()["verdict"], "incompatible")

    def test_a_namespace_still_being_deleted_blocks(self):
        w, d = self.world()
        (w.fake / "ns.json").write_text(json.dumps({"items": [{"metadata": {"name": "onap"}, "status": {"phase": "Terminating"}}]}))
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("Earlier uninstall" in p["text"] for p in rep["problems"]))


class NotOurs(Base):
    def _theirs(self, ns="nonrtric"):
        w, d = self.world("ok")
        (w.fake / "ns.json").write_text(json.dumps({"items": [{"metadata": {"name": ns}, "status": {"phase": "Active"}}]}))
        return w, d

    def test_an_smo_that_is_not_ours_blocks_the_deploy(self):
        w, d = self._theirs()
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("No SMO already on this cluster" in p["text"] and "nonrtric" in p["text"] for p in rep["problems"]))

    def test_strimzi_that_is_not_ours_blocks_too(self):
        w, d = self._theirs("strimzi-system")                # uninstall-onap.sh deletes this namespace
        self.assertEqual(d.check()["verdict"], "incompatible")

    def test_it_is_never_cleaned_up_adopted_or_stopped(self):
        w, d = self._theirs()
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "failed")
        self.assertEqual(d.state()["phase"], "failing")
        self.assertFalse(d.state().get("installed"))
        self.assertEqual(w.ran("setup") + w.ran(f"install {FULL_FLAVOUR}"), 0)
        self.assertEqual(sum(w.ran(x) for x in ("uninstall-onap", "uninstall-nonrtric", "uninstall-smo", "uninstall-all")), 0)
        # deploying again still does not clean anything, and a stop refuses
        finish(d, d.deploy({}))
        self.assertEqual(sum(w.ran(x) for x in ("uninstall-onap", "uninstall-nonrtric", "uninstall-smo", "uninstall-all")), 0)
        with self.assertRaises(ValueError):
            d.stop()
        self.assertFalse([c for c in w.calls("sudo") if "rm -rf" in c])                # nothing was removed

    def test_what_it_installed_itself_is_its_own(self):
        w, d = self.world("ok")
        finish(d, d.deploy({}))
        self.assertTrue(d.state()["installed"])
        # its own namespaces are on the cluster now: a reinstall is not blocked by them
        (w.fake / "ns.json").write_text(json.dumps({"items": [{"metadata": {"name": "nonrtric"}, "status": {"phase": "Active"}}]}))
        self.assertNotEqual(d.check()["verdict"], "incompatible")
        finish(d, d.stop())
        self.assertFalse(d.state()["installed"])


class EmptyServer(Base):
    def world(self, scenario="ok", **kw):
        w = World(scenario, no_cluster=True, **kw)
        return w, deployer(w)

    def test_with_no_cluster_the_deploy_blocks_unless_it_may_install_one(self):
        w, d = self.world()
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any("Kubernetes" in p["text"] for p in rep["problems"]))
        rep = d.check(install_k8s=True)
        self.assertEqual(rep["verdict"], "prepare", rep["problems"])
        self.assertTrue(any("installs Kubernetes 1.32.8" in x for x in rep["prepare"]))
        self.assertEqual(w.ran("k8s"), 0)                             # a check changes nothing

    def test_kubernetes_then_the_smo_on_an_empty_server(self):
        w, d = self.world()
        job = finish(d, d.deploy({}, install_k8s=True))
        log = job.log_path.read_text()
        self.assertEqual(job.state, "ok", log)
        k8s = [x for x in (w.fake / "markers").read_text().splitlines() if x.startswith("k8s")]
        self.assertEqual(len(k8s), 1)
        self.assertIn("--ip-address 192.168.1.114 --kube-version 1.32.8", k8s[0])
        self.assertIn("user=root answer=y", k8s[0])                   # the script's question is answered, as root's own
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 1)
        self.assertLess(log.index("== Fetch it/dep"), log.index("== Install Kubernetes"))
        self.assertLess(log.index("== Install Kubernetes"), log.index("== Check the cluster again"))
        self.assertLess(log.index("== Check the cluster again"), log.index("== Install the prerequisites"))
        st = d.state()
        self.assertTrue(st["k8s_installed"])
        self.assertEqual(st["kubeconfig"], "/root/.kube/config")
        self.assertEqual(st["phase"], "healthy")

    def test_packages_the_kubernetes_script_would_autoremove_block_the_install(self):
        w, d = self.world()
        (w.fake / "autoremove").write_text("Remv libfoo [1.2]\nRemv bar-tools [3.4]\n")
        rep = d.check(install_k8s=True)
        self.assertEqual(rep["verdict"], "incompatible")
        p = next(p for p in rep["problems"] if "autoremove" in p["text"])
        self.assertIn("libfoo, bar-tools", p["text"])
        self.assertIn("sudo apt autoremove", p["fix"])
        job = finish(d, d.deploy({}, install_k8s=True))
        self.assertEqual(w.ran("k8s"), 0)                             # nothing of theirs was removed

    def test_a_cluster_the_agent_made_pulls_images_in_parallel(self):
        w, d = self.world()
        finish(d, d.deploy({}, install_k8s=True))
        text = (w.root / "kubelet-config.yaml").read_text()
        self.assertIn("serializeImagePulls: false", text)
        self.assertIn("maxParallelImagePulls: 5", text)
        self.assertEqual(text.count("serializeImagePulls"), 1)
        self.assertIn("systemctl restart kubelet", w.calls("systemctl"))

    def test_a_cluster_it_did_not_make_is_left_as_it_is(self):
        w, d = self.world("ok")                                      # a cluster that was there: the kubelet is not touched
        finish(d, d.deploy({}))
        self.assertFalse((w.root / "kubelet-config.yaml").exists())
        self.assertEqual([c for c in w.calls("systemctl") if not c.startswith("systemctl cat ")], [])      # reads (the RAN check) are not changes

    def test_without_the_request_nothing_is_installed(self):
        w, d = self.world()
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "failed")
        self.assertEqual(w.ran("k8s") + w.ran("setup") + w.ran(f"install {FULL_FLAVOUR}"), 0)

    def test_the_script_is_never_run_where_kubernetes_parts_exist(self):
        w, d = self.world()
        (w.bin / "fake-kubeadm").write_text("#!/bin/bash\nexit 0\n")
        (w.bin / "fake-kubeadm").chmod(0o755)
        job = finish(d, d.deploy({}, install_k8s=True))
        self.assertEqual(job.state, "failed")
        self.assertEqual(w.ran("k8s"), 0)                             # it would have purged them
        self.assertIn("fake-kubeadm", d.state()["reason"])
        self.assertFalse(d.state().get("k8s_installed"))

    def test_only_root_installs_kubernetes(self):
        w, d = self.world()
        (w.fake / "uid").write_text("1000")
        job = finish(d, d.deploy({}, install_k8s=True))
        self.assertEqual(job.state, "failed")
        self.assertIn("runs as root", d.state()["reason"])
        self.assertEqual(w.ran("k8s"), 0)


class Linux(Base):
    def test_a_firewall_that_drops_routed_traffic_blocks_and_says_what_to_do(self):
        w, d = self.world()
        (w.fake / "ufw").write_text("Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), deny (routed)\n")
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        p = next(p for p in rep["problems"] if "ufw" in p["text"])
        self.assertIn("ufw default allow routed", p["fix"])
        self.assertIn("never changes your firewall", p["fix"])
        self.assertFalse([c for c in w.calls("sudo") if "ufw allow" in c or "ufw disable" in c or "default allow" in c])
        (w.fake / "ufw").write_text("Status: active\nDefault: deny (incoming), allow (outgoing), allow (routed)\n")
        self.assertEqual(d.check()["verdict"], "ready")
        (w.fake / "ufw").write_text("Status: inactive\n")
        self.assertEqual(d.check()["verdict"], "ready")

    def test_a_macos_cm_push_plugin_is_replaced_by_the_linux_build(self):
        w, d = self.world()
        (w.fake / "cmpush_ok").unlink()                                # what 0-setup-helm3.sh leaves: a darwin binary that cannot run
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        helm = w.calls("helm")
        self.assertIn("plugin remove cm-push", helm)
        self.assertIn("plugin install https://github.com/chartmuseum/helm-push --version v0.11.1", helm)

    def test_a_working_cm_push_plugin_is_left_alone(self):
        w, d = self.world()
        finish(d, d.deploy({}))
        self.assertNotIn("plugin remove cm-push", w.calls("helm"))


class Deploy(Base):
    def test_one_click_deploys_completely(self):
        w, d = self.world("ok")
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        st = d.state()
        self.assertEqual((st["phase"], st["cycle"], st["healthy_once"]), ("healthy", 1, True))
        self.assertEqual(w.ran("setup"), 1)
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 1)
        self.assertEqual(w.ran("uninstall-all") + w.ran("uninstall-onap"), 0)

    def test_an_error_state_is_healed_by_a_clean_up_and_a_second_attempt(self):
        w, d = self.world("fail,ok")
        job = finish(d, d.deploy({}))
        log = job.log_path.read_text()
        self.assertEqual(job.state, "ok", log)
        self.assertEqual(d.state()["phase"], "healthy")
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 2)
        self.assertEqual(w.ran("uninstall-onap"), 1)                 # cleaned up once, between the attempts
        self.assertIn("-- evidence: nonrtric/pms-0", log)             # what the pod said is kept before the wipe
        self.assertLess(log.index("-- evidence"), log.index("Clean up (uninstall)"))
        self.assertEqual([a["result"] for a in d.state()["attempts"]], ["failed", "healthy"])

    def test_two_failed_attempts_show_failing_with_the_reason(self):
        w, d = self.world("fail,fail")
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "failed")
        st = d.state()
        self.assertEqual(st["phase"], "failing")
        self.assertIn("did not come up after 2 attempts", st["reason"])
        self.assertIn("pms-0 (c: CrashLoopBackOff)", st["reason"])
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 2)                 # never a third
        self.assertEqual(w.ran("uninstall-onap"), 1)                  # no clean-up after the last: the evidence stays
        self.assertEqual(d.status()["phase"], "failing")

    def test_the_install_script_failing_does_not_end_the_deploy_while_the_pods_come_up(self):
        w, d = self.world("ok")
        s = w.dep / "smo-install" / "scripts" / "layer-2" / "2-install-oran.sh"
        body = s.read_text().replace("exit 0\n", "", 1) if False else s.read_text()
        s.write_text(body.rstrip("\n").rsplit("exit 0", 1)[0] + "echo 'error: timed out waiting for the condition on deployments/kong'\nexit 1\n")
        job = finish(d, d.deploy({}))
        log = job.log_path.read_text()
        self.assertEqual(job.state, "ok", log)                        # the pods are up: the exit code alone decided nothing
        self.assertIn("The deployment is over; the pods decide now", log)
        self.assertEqual(d.state()["phase"], "healthy")
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 1)         # no second attempt

    def test_errors_are_given_the_grace_from_the_end_of_the_install_then_it_is_reinstalled(self):
        w = World("fail,ok")
        os.environ.update(w.env)
        now = [1000.0]
        looks = []

        def sleep(s):
            now[0] += s
        cfg = Config(state_dir=w.state, dep_dir=w.dep, k8s_leftovers=("fake-kubeadm",), k8s_folders=("/nonexistent-smo-test",),
                     poll_s=60, settle_samples=2, fail_grace_s=600, converge_s=3600, gone_s=5)
        d = Deployer(cfg, sleep=sleep, clock=lambda: now[0])
        real_pods = d.pods

        def pods():
            snap = real_pods()
            looks.append((now[0], bool(snap and snap["failed"])))
            return snap
        d.pods = pods
        job = finish(d, d.deploy({}))
        log = job.log_path.read_text()
        self.assertEqual(job.state, "ok", log)
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 2)
        # the first attempt: the pods stayed in error for the whole grace (10 min of 60 s looks) before the clean-up
        errs = [t for t, bad in looks if bad]
        self.assertGreaterEqual(max(errs) - min(errs), 600)
        self.assertEqual(w.ran("uninstall-onap"), 1)

    def test_the_install_script_failing_with_nothing_deployed_is_an_attempt_that_failed(self):
        w, d = self.world("ok")
        s = w.dep / "smo-install" / "scripts" / "layer-2" / "2-install-oran.sh"
        s.write_text('#!/bin/bash\necho "helm timed out"; exit 1\n')
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "failed")
        self.assertIn("the install script exited with an error and nothing was deployed: helm timed out", d.state()["reason"])

    def test_a_chart_the_install_could_not_download_is_a_failed_attempt_not_a_healthy_smo(self):
        # live 2026-12-10: oran-smo's chart download hit "no route to host"; every pod that existed came up, the smo part never did
        w, d = self.world("ok,ok")
        s = w.dep / "smo-install" / "scripts" / "layer-2" / "2-install-oran.sh"
        s.rename(s.with_name("real-install.sh"))
        drop = "import json,sys; f=sys.argv[1]; json.dump([r for r in json.load(open(f)) if r['name'] != 'oran-smo'], open(f + '.n', 'w'))"
        s.write_text('#!/bin/bash\nbash "$(dirname "$0")/real-install.sh" "$@"; rc=$?\n'
                     'if [ ! -e "$FAKE/once" ]; then touch "$FAKE/once"\n'
                     'echo \'Release "oran-smo" does not exist. Installing it now.\'\n'
                     'echo \'Error: Get "https://charts.example/smo-1.0.0.tgz": dial tcp 192.0.2.9:443: connect: no route to host\'\n'
                     f'python3 -c "{drop}" "$FAKE/helm-list.json" && mv "$FAKE/helm-list.json.n" "$FAKE/helm-list.json"\nfi\n'
                     'exit $rc\n')
        s.chmod(0o755)
        job = finish(d, d.deploy({}))
        log = job.log_path.read_text()
        self.assertEqual(job.state, "ok", log)
        self.assertIn("!! the install did not install oran-smo: Error: Get", log)
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 2)          # cleaned up and installed again
        self.assertEqual(w.ran("uninstall-onap"), 1)

    def test_a_job_the_agent_restart_cut_off_shows_as_failed_not_running(self):
        w, d = self.world("ok")
        job = finish(d, d.deploy({}))
        f = job.dir / "job.json"
        v = json.loads(f.read_text()); v.update(state="running", rc=None, ended=None); f.write_text(json.dumps(v))
        d2 = Deployer(d.cfg)
        j = next(x for x in d2.jobs if x.id == job.id)
        self.assertEqual((j.state, j.rc), ("failed", 1))
        self.assertTrue(j.ended)
        self.assertIn("the agent restarted while this job was running", j.log_path.read_text())
        self.assertEqual(json.loads(f.read_text())["state"], "failed")      # said once, on disk too

    def test_logs_of_what_is_not_deployed_say_so_plainly(self):
        w, d = self.world()
        d.sh = lambda c, t=60: (1, 'Error from server (NotFound): deployments.apps "tossi-unms" not found\n')
        self.assertEqual(d.unms_logs("unms")["text"],
                         "UNMS is not deployed on this server: there are no logs to show. Deploy it, then its logs appear here.")
        d.sh = lambda c, t=60: (0, "line 1\nError from server (NotFound): x\nline 3\n")       # a real log is shown as it is
        self.assertIn("line 3", d.unms_logs("unms")["text"])

    def test_a_blocked_cluster_stops_before_anything_is_installed(self):
        w, d = self.world(k8s="v1.28.4")
        job = finish(d, d.deploy({}))
        self.assertEqual(d.state()["phase"], "failing")
        self.assertIn("Cannot deploy", d.state()["reason"])
        self.assertEqual(w.ran("setup") + w.ran(f"install {FULL_FLAVOUR}"), 0)

    def test_the_choice_is_installed_as_its_own_flavour(self):
        w, d = self.world("ok")
        job = finish(d, d.deploy({"a1sim": False}))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 0)
        self.assertEqual(w.ran(f"install {components.flavour_name(components.selection({'a1sim': False}))}"), 1)

    def test_a_bad_choice_is_refused_at_once(self):
        w, d = self.world()
        with self.assertRaises(ValueError):
            d.deploy({"kong": False})

    def test_one_job_at_a_time_and_no_second_deploy_over_a_running_smo(self):
        w, d = self.world("ok")
        finish(d, d.deploy({}))
        with self.assertRaises(Busy):
            d.deploy({})

    def test_cancel_stops_the_job(self):
        w, d = self.world("ok")
        (w.dep / "smo-install/scripts/layer-0/0-setup-helm3.sh").write_text("#!/bin/bash\nsleep 30\n")
        job = d.deploy({})
        for _ in range(100):
            if any(s["label"] == "Install the prerequisites" for s in job.steps):
                break
            time.sleep(0.05)
        time.sleep(0.3)
        self.assertIsNotNone(d.cancel(job.id))
        finish(d, job)
        self.assertEqual(job.state, "cancelled")

    def test_a_deploy_cancelled_while_installing_can_be_deployed_again(self):
        w, d = self.world("ok")
        script = w.dep / "smo-install/scripts/layer-2/2-install-oran.sh"
        script.write_text("#!/bin/bash\nsleep 30\n")
        job = d.deploy({})
        for _ in range(200):
            if d.state().get("phase") == "deploying":
                break
            time.sleep(0.05)
        time.sleep(0.3)
        self.assertIsNotNone(d.cancel(job.id))
        finish(d, job)
        self.assertEqual(job.state, "cancelled")
        st = d.state()
        self.assertEqual(st["phase"], "failing")
        self.assertIn("cancelled", st["reason"])


class SlowInternet(Base):
    def reach(self, rep, host):
        return next(c for c in rep["checks"] if c["name"] == f"Reach {host}")

    def test_a_server_slow_for_a_moment_is_reachable(self):
        w, d = self.world("ok")
        (w.fake / "curl_flaky").write_text("nexus3.o-ran-sc.org 2\n")         # no answer twice, then it answers
        rep = d.check({})
        self.assertTrue(self.reach(rep, "nexus3.o-ran-sc.org")["ok"])
        self.assertEqual(sum(1 for c in w.calls("curl") if "nexus3.o-ran-sc.org" in c), 3)

    def test_a_server_that_never_answers_is_said_after_three_tries(self):
        w, d = self.world("ok")
        (w.fake / "curl_fail").write_text("nexus3.o-ran-sc.org\n")
        rep = d.check({})
        self.assertFalse(self.reach(rep, "nexus3.o-ran-sc.org")["ok"])
        self.assertEqual(sum(1 for c in w.calls("curl") if "nexus3.o-ran-sc.org" in c), 3)
        self.assertEqual(rep["verdict"], "incompatible")


class AfterTheFirstDeploy(Base):
    def test_a_later_fault_is_watched_never_repaired(self):
        w, d = self.world("ok")
        finish(d, d.deploy({}))
        before = w.ran("uninstall-onap") + w.ran("uninstall-all")
        w.set_pods(False)                                     # a pod breaks long after the SMO came up
        phases = [d.watch_once() for _ in range(4)]
        self.assertEqual(phases[-1], "degraded")
        self.assertIn("pms-0", d.state()["reason"])
        self.assertEqual(w.ran("uninstall-onap") + w.ran("uninstall-all"), before)    # no clean-up by itself
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 1)
        self.assertIsNone(d.job)
        w.set_pods(True)
        self.assertEqual(d.watch_once(), "healthy")           # and it recovers by itself when the pod does

    def test_reinstall_cleans_up_then_deploys_again_with_healing(self):
        w, d = self.world("ok")
        finish(d, d.deploy({}))
        (w.fake / "scenario").write_text("fail,ok")
        (w.fake / "attempt").write_text("0")
        job = finish(d, d.deploy(None, reinstall=True))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertEqual(job.action, "reinstall")
        self.assertGreaterEqual(w.ran("uninstall-onap"), 2)    # once for the reinstall, once between its two attempts
        self.assertEqual(d.state()["phase"], "healthy")

    def test_deploy_after_a_failure_cleans_the_leftovers_first(self):
        w, d = self.world("fail,fail")
        finish(d, d.deploy({}))
        (w.fake / "scenario").write_text("ok")
        (w.fake / "attempt").write_text("0")
        before = w.ran("uninstall-onap")
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertEqual(w.ran("uninstall-onap"), before + 1)

    def test_stop_removes_it_and_returns_to_idle(self):
        w, d = self.world("ok")
        finish(d, d.deploy({}))
        job = finish(d, d.stop())
        self.assertEqual(job.state, "ok")
        self.assertEqual(d.state()["phase"], "idle")

    def test_a_restart_in_the_middle_of_a_deploy_is_not_trusted(self):
        w, d = self.world("ok")
        d._set(phase="deploying")
        d2 = deployer(w)
        self.assertEqual(d2.state()["phase"], "failing")
        self.assertIn("restarted", d2.state()["reason"])


class CleanUp(Base):
    def _cleanup(self, **cfg):
        w = World("fail,fail")
        os.environ.update(w.env)
        d = Deployer(Config(state_dir=w.state, dep_dir=w.dep, k8s_leftovers=("fake-kubeadm",), k8s_folders=("/nonexistent-smo-test",), poll_s=0, settle_samples=2, fail_grace_s=0, gone_s=5, **cfg), sleep=lambda s: None)
        finish(d, d.deploy({}))
        return w

    def test_a_shared_cluster_never_gets_delete_pv_all(self):
        w = self._cleanup()
        calls = w.calls()
        self.assertFalse([c for c in calls if c.startswith("delete pv") and "--all" in c])
        self.assertIn("delete pv smo-pv-1 --wait=false", calls)          # the SMO's own volume
        self.assertFalse([c for c in calls if "other-pv" in c and c.startswith("delete")])   # somebody else's stays
        self.assertEqual(w.ran("uninstall-all"), 0)
        self.assertTrue([c for c in w.calls("sudo") if c.startswith("sudo -n rm -rf /dockerdata-nfs")])   # (the shell may expand the globs on a host that has them)

    def test_the_simulators_and_the_ci_namespaces_are_never_touched_on_a_shared_cluster(self):
        w = self._cleanup()
        self.assertEqual(w.ran("uninstall-simulators") + w.ran("uninstall-cicd"), 0)   # they delete `network` and `tests`
        self.assertFalse([c for c in w.calls() if c.startswith("delete") and ("network" in c or "tests" in c)])

    def test_the_hosts_folders_are_wiped_only_when_this_host_is_a_node(self):
        w = World("fail,fail")
        os.environ.update(w.env)
        (w.bin / "hostname").write_text('#!/bin/bash\n[ "$1" = "-I" ] && echo "192.0.2.5" || echo elsewhere\n')
        d = Deployer(Config(state_dir=w.state, dep_dir=w.dep, k8s_leftovers=("fake-kubeadm",), k8s_folders=("/nonexistent-smo-test",), poll_s=0, settle_samples=2, fail_grace_s=0, gone_s=5), sleep=lambda s: None)
        job = finish(d, d.deploy({}))
        self.assertFalse([c for c in w.calls("sudo") if "rm -rf" in c])
        self.assertTrue(any("not a node of the cluster" in j.log_path.read_text() for j in d.jobs))

    def test_a_dedicated_cluster_runs_uninstall_all_as_it_is(self):
        w = self._cleanup(dedicated_cluster=True)
        self.assertEqual(w.ran("uninstall-all"), 1)
        self.assertEqual(w.ran("uninstall-onap"), 0)

    def test_openebs_that_was_there_before_is_never_removed(self):
        w = World("fail,fail")
        os.environ.update(w.env)
        (w.bin / "helm").write_text('#!/bin/bash\necho "$*" >> "$FAKE/helm.log"\ncase "$*" in version*) echo v3.12.3;; "list -n openebs -q") echo openebs;; '
                                    '"plugin list") printf "NAME V D\\ndeploy 1 x\\nundeploy 1 x\\ncm-push 1 x\\n";; esac\nexit 0\n')
        d = Deployer(Config(state_dir=w.state, dep_dir=w.dep, k8s_leftovers=("fake-kubeadm",), k8s_folders=("/nonexistent-smo-test",), poll_s=0, settle_samples=2, fail_grace_s=0, gone_s=5), sleep=lambda s: None)
        finish(d, d.deploy({}))
        self.assertFalse([c for c in w.calls("helm") if c.startswith("delete openebs")])

    def test_what_would_be_removed_says_so(self):
        w, d = self.world()
        text = " ".join(d.would_remove())
        self.assertIn("no other PersistentVolume", text)


class Misc(Base):
    def test_a_user_name_is_a_short_word_never_a_log_line(self):
        w, d = self.world("ok")
        job = d.deploy({}, "bob\n== forged step\n$(rm -rf /)")
        finish(d, job)
        self.assertNotIn("\n", job.user)
        self.assertNotIn("$", job.user)
        self.assertLessEqual(len(job.user), 40)
        self.assertNotIn("== forged step", job.log_path.read_text())

    def test_jobs_are_still_listed_after_the_agent_restarts(self):
        w, d = self.world("ok")
        job = finish(d, d.deploy({}))
        d2 = deployer(w)
        self.assertEqual([j.id for j in d2.jobs], [job.id])
        self.assertIn("The SMO is up", d2.jobs[0].view(0)["log"])


class UpWithProblems(Base):
    """A mostly-working SMO is not a failure: the operator keeps it or reinstalls."""

    def _world(self, scenario, extra=9, events=None):
        w, d = self.world(scenario)
        (w.fake / "extra").write_text(str(extra))
        if events is not None:
            (w.fake / "events.json").write_text(json.dumps({"items": [{"message": m} for m in events]}))
        return w, d

    def test_one_pod_failing_of_eleven_is_up_with_problems_not_failing(self):
        w, d = self._world("fail,fail")
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        st = d.state()
        self.assertEqual(st["phase"], "partial")
        self.assertIn("pms-0", st["reason"])
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 2)           # a crash loop: a reinstall may help, so both attempts ran
        self.assertIn("The SMO is up with problems: 10 of 11 pods are up", job.log_path.read_text())

    def test_too_little_up_is_still_failing(self):
        w, d = self._world("fail,fail", extra=1)                         # 1 of 3 up
        finish(d, d.deploy({}))
        self.assertEqual(d.state()["phase"], "failing")

    def test_a_missing_image_is_not_retried_and_says_why(self):
        w, d = self._world("pullfail,pullfail", events=[
            'Failed to pull image "nexus3.o-ran-sc.org:10001/minio/mc:RELEASE.2025-08-13T08-35-41Z": rpc error: code = NotFound desc = failed to pull'])
        job = finish(d, d.deploy({}))
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 1)             # a reinstall cannot fix it: no second attempt
        self.assertEqual(w.ran("uninstall-onap"), 0)                      # and nothing was wiped
        self.assertIn("a reinstall cannot fix", job.log_path.read_text())
        st = d.status()
        self.assertEqual(st["phase"], "partial")
        p = st["problems"][0]
        self.assertFalse(p["reinstall_helps"])
        self.assertIn("minio/mc:RELEASE.2025-08-13T08-35-41Z", p["hint"])
        self.assertIn("does not exist in the registry", p["hint"])

    def test_the_image_named_is_the_failing_containers_not_one_that_pulled_fine(self):
        w, d = self.world("pullfail,pullfail")
        (w.fake / "extra").write_text("9")
        # the real events of a pod whose init container pulled fine and whose main container could not
        (w.fake / "events.json").write_text(json.dumps({"items": [
            {"reason": "Pulled", "involvedObject": {"fieldPath": "spec.initContainers{init}"},
             "message": 'Container image "nexus3.o-ran-sc.org:10001/alpine:3.22.1" already present on machine'},
            {"reason": "Failed", "involvedObject": {"fieldPath": "spec.containers{c}"},
             "message": 'Failed to pull image "nexus3.o-ran-sc.org:10001/minio/minio:RELEASE.2025-06-13T11-33-47Z": rpc error: code = NotFound desc = failed to pull and unpack'},
            {"reason": "Failed", "involvedObject": {"fieldPath": "spec.containers{other}"},
             "message": 'Failed to pull image "someone/else:1": rpc error: code = NotFound'}]}))
        finish(d, d.deploy({}))
        p = d.status()["problems"][0]
        self.assertEqual(p["image"], "nexus3.o-ran-sc.org:10001/minio/minio:RELEASE.2025-06-13T11-33-47Z")
        self.assertNotIn("alpine", p["hint"])
        self.assertNotIn("someone/else", p["hint"])

    def test_an_explanation_is_kept_when_the_events_it_came_from_have_expired(self):
        w, d = self._world("pullfail,pullfail", events=[
            'Failed to pull image "nexus3.o-ran-sc.org:10001/minio/minio:RELEASE.2025-06-13T11-33-47Z": rpc error: code = NotFound desc = failed to pull'])
        finish(d, d.deploy({}))
        self.assertFalse(d.status()["problems"][0]["reinstall_helps"])
        # an hour later Kubernetes has forgotten the event; the pod is still failing, and only a back-off is left
        (w.fake / "events.json").write_text(json.dumps({"items": [
            {"reason": "BackOff", "message": 'Back-off pulling image "nexus3.o-ran-sc.org:10001/minio/minio:RELEASE.2025-06-13T11-33-47Z"'}]}))
        d.watch_once()
        p = d.status()["problems"][0]
        self.assertFalse(p["reinstall_helps"])                                   # still: a reinstall cannot fix it
        self.assertIn("does not exist in the registry", p["hint"])

    def test_a_pull_failure_that_is_the_network_is_retried(self):
        w, d = self._world("pullfail,ok", events=['Failed to pull image "x/y:1": dial tcp: i/o timeout'])
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "ok")
        self.assertEqual(d.state()["phase"], "healthy")                  # the second attempt came up
        self.assertEqual(w.ran(f"install {FULL_FLAVOUR}"), 2)

    def test_keeping_it_as_it_is_is_the_operators_choice_and_cleans_nothing(self):
        w, d = self._world("fail,fail")
        finish(d, d.deploy({}))
        before = w.ran("uninstall-onap")
        st = d.accept("bob")
        self.assertEqual((st["phase"], st["accepted"]), ("degraded", True))
        self.assertEqual(d.watch_once(), "degraded")
        self.assertEqual(w.ran("uninstall-onap"), before)
        self.assertEqual(d.state()["accepted_by"], "bob")

    def test_there_is_nothing_to_keep_when_nothing_is_wrong_or_nothing_is_there(self):
        w, d = self.world("ok")
        with self.assertRaises(ValueError):
            d.accept()
        finish(d, d.deploy({}))
        with self.assertRaises(ValueError):
            d.accept()

    def test_a_reinstall_from_up_with_problems_cleans_up_first(self):
        w, d = self._world("fail,fail")
        finish(d, d.deploy({}))
        (w.fake / "scenario").write_text("ok")
        (w.fake / "attempt").write_text("0")
        before = w.ran("uninstall-onap")
        job = finish(d, d.deploy(None, reinstall=True))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertEqual(w.ran("uninstall-onap"), before + 1)
        self.assertEqual(d.state()["phase"], "healthy")

    def test_a_deploy_over_up_with_problems_also_cleans_first(self):
        w, d = self._world("fail,fail")
        finish(d, d.deploy({}))
        (w.fake / "scenario").write_text("ok")
        (w.fake / "attempt").write_text("0")
        before = w.ran("uninstall-onap")
        finish(d, d.deploy({}))
        self.assertEqual(w.ran("uninstall-onap"), before + 1)

    def test_a_new_deploy_forgets_the_last_runs_problems_and_keep_as_it_is(self):
        w, d = self._world("fail,fail")
        finish(d, d.deploy({}))
        self.assertEqual(d.state()["phase"], "partial")
        d.accept("ann")                                                    # the operator kept that SMO as it was
        self.assertTrue(d.state()["accepted"])
        (w.fake / "scenario").write_text("ok")
        (w.fake / "attempt").write_text("0")
        w.set_pods(True)
        job = finish(d, d.deploy(None, reinstall=True))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        st = d.state()
        self.assertEqual(st["phase"], "healthy")
        self.assertFalse(st["accepted"])                                    # the new SMO is not "kept with problems"
        self.assertEqual(st["accepted_by"], "")
        self.assertEqual(st["problems"], [])

    def test_it_recovers_by_itself_when_the_pod_comes_up(self):
        w, d = self._world("fail,fail")
        finish(d, d.deploy({}))
        w.set_pods(True)
        for _ in range(2):
            d.watch_once()
        self.assertEqual(d.state()["phase"], "healthy")

    def test_a_failing_state_is_looked_at_again_when_the_attempts_ran_out(self):
        w, d = self._world("fail,fail", extra=1)                         # 1 of 3 up: failing
        finish(d, d.deploy({}))
        self.assertEqual(d.state()["phase"], "failing")
        (w.fake / "extra").write_text("9")
        w.set_pods(False)                                                  # the same one pod is still down, but ten pods are up now
        import json as _j
        pods = _j.loads((w.fake / "pods.json").read_text())
        from tests.fakes import pod as _pod
        pods["items"] += [_pod("onap", "up-5d8c9f7b%d-abcde" % i, True) for i in range(9)]
        (w.fake / "pods.json").write_text(_j.dumps(pods))
        self.assertEqual(d.watch_once(), "partial")
        self.assertTrue(d.state()["problems"])
        w.set_pods(True)
        self.assertEqual(d.watch_once(), "healthy")                        # and once every pod is up it is healthy

    def test_a_deploy_that_was_cut_off_is_never_relabelled(self):
        w, d = self._world("ok")
        finish(d, d.deploy({}))
        d._set(phase="failing", reason="the agent restarted while the deploy was running; deploy again to clean up and start over", installed=True)
        (w.fake / "helm-list.json").write_text(json.dumps([{"name": "oran-nonrtric", "namespace": "nonrtric", "status": "deployed"},
                                                          {"name": "oran-smo", "namespace": "smo", "status": "pending-install"}]))
        self.assertEqual(d.watch_once(), "failing")                        # its install never finished: untouched

    def test_a_cancelled_deploy_whose_install_completed_is_looked_at_again(self):
        w, d = self._world("ok")
        finish(d, d.deploy({}))
        d._set(phase="failing", reason="the deploy was cancelled: deploy again to clean up what it left and start over", installed=True)
        (w.fake / "helm-list.json").write_text(json.dumps([{"name": "oran-nonrtric", "namespace": "nonrtric", "status": "pending-install"},
                                                          {"name": "oran-smo", "namespace": "smo", "status": "deployed"}]))
        self.assertEqual(d.watch_once(), "failing")                        # an install still pending: half-installed, untouched
        w.helm_releases("oran-nonrtric-1.0.0", "oran-smo-1.0.0")
        w.set_pods(True)
        d._set(selection={**(d.state().get("selection") or {}), "onap": True})
        self.assertEqual(d.watch_once(), "failing")                        # ONAP chosen, never installed: not complete
        w.helm_releases("oran-nonrtric-1.0.0", "oran-smo-1.0.0", "onap-1.0.0")
        self.assertEqual(d.watch_once(), "healthy")                        # every chosen part done, every pod up: healthy

    def test_a_running_smo_without_a_chosen_part_is_partial_never_healthy(self):
        w, d = self._world("ok")
        finish(d, d.deploy({}))
        w.set_pods(True)
        d._set(phase="healthy", selection={**(d.state().get("selection") or {}), "onap": True})
        w.helm_releases("oran-nonrtric-1.0.0", "oran-smo-1.0.0")
        self.assertEqual(d.watch_once(), "partial")
        self.assertIn("ONAP is not installed", d.state()["reason"])

    def test_the_status_lists_components_and_the_links_to_open(self):
        w, d = self._world("fail,fail")
        (w.fake / "svc.json").write_text(json.dumps({"items": [
            {"metadata": {"namespace": "nonrtric", "name": "controlpanel"}, "spec": {"type": "NodePort", "ports": [
                {"port": 8182, "nodePort": 30091}, {"port": 8082, "nodePort": 30092}]}},
            {"metadata": {"namespace": "onap", "name": "sdnc-web"}, "spec": {"type": "NodePort", "ports": [{"port": 8080, "nodePort": 30205}]}},
            {"metadata": {"namespace": "onap", "name": "sdnc"}, "spec": {"type": "NodePort", "ports": [{"port": 8282, "nodePort": 30267}]}},
            {"metadata": {"namespace": "kube-system", "name": "kube-dns"}, "spec": {"type": "ClusterIP", "ports": [{"port": 53}]}}]}))
        finish(d, d.deploy({}))
        st = d.status()
        urls = {x["label"]: x["url"] for x in st["links"]["links"]}
        self.assertEqual(st["links"]["host_ips"], ["10.9.9.9", "172.16.0.1"])                   # every address the server answers on
        self.assertEqual(urls["NONRTRIC Control Panel"], "http://10.9.9.9:30091/")
        self.assertEqual(urls["SDNR Web"], "http://10.9.9.9:30205/odlux/index.html")
        self.assertEqual([(o["service"], o["node_port"]) for o in st["links"]["other"]], [("controlpanel", 30092), ("sdnc", 30267)])
        comps = {(c["namespace"], c["name"]): c for c in st["components"]}
        self.assertEqual(comps[("nonrtric", "pms")]["state"], "failed")
        self.assertEqual(comps[("onap", "up")]["total"], 9)
        self.assertEqual(comps[("onap", "up")]["state"], "running")

    def test_the_names_of_pods_become_components(self):
        from smo_agent.diagnose import component_of
        self.assertEqual(component_of("oran-nonrtric-kong-7bfdd99dd-zss52"), "oran-nonrtric-kong")
        self.assertEqual(component_of("dfc-0"), "dfc")
        self.assertEqual(component_of("minio-client"), "minio-client")

    def test_api_accept(self):
        w, d = self._world("fail,fail")
        finish(d, d.deploy({}))
        code, out = api.route(d, "POST", "/api/smo/accept", {}, {"user": "ann"})
        self.assertEqual((code, out["phase"]), (200, "degraded"))
        self.assertEqual(api.route(d, "POST", "/api/smo/accept", {}, {})[0], 400)


class Http(Base):
    def test_token_and_routes(self):
        w, d = self.world("ok")
        srv = ThreadingHTTPServer(("127.0.0.1", 0), api.handler(d, "secret"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}/api/smo"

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
            self.assertEqual(call("/flavours", token="wrong")[0], 401)
            code, fl = call("/flavours")
            self.assertEqual((code, fl["flavours"][0]["name"]), (200, "recommended"))
            self.assertEqual(call("/components")[1]["components"][0]["key"], "pms")
            self.assertEqual(call("/status")[1]["phase"], "idle")
            self.assertEqual(call("/deploy", {"components": {"kong": False}})[0], 400)
            code, job = call("/deploy", {})
            self.assertEqual(code, 200)
            self.assertEqual(call("/deploy", {})[0], 409)
            finish(d, d.jobs[0])
            code, j = call(f"/jobs/{job['id']}?offset=0")
            self.assertEqual((code, j["state"]), (200, "ok"))
            self.assertIn("The SMO is up", j["log"])
            self.assertEqual(call("/status")[1]["phase"], "healthy")
            # a reinstall and a stop say what they will wipe before they do anything
            code, r = call("/reinstall", {})
            self.assertIn("wiped", r["warning"])
            self.assertEqual(w.ran("uninstall-onap"), 0)
            self.assertIn("would_remove", call("/stop", {})[1])
            self.assertEqual(w.ran("uninstall-onap"), 0)
        finally:
            srv.shutdown()


class UnmsManage(Base):
    def host(self, d, rows="", secret=None, fresh=False, **more):
        import base64
        nodes = json.dumps({"items": [{"metadata": {"name": "n"}, "status": {"conditions": [{"type": "Ready", "status": "True"}], "addresses": []}}]})
        data = {k: base64.b64encode(v.encode()).decode() for k, v in (secret or {}).items()}
        by = {"tossi-aif get pods": more.pop("aif", ""), "get deploy": (1, "") if fresh else test_unms_ops.DEPLOY, "docker ps -a": rows, "get nodes": nodes, "get secret": json.dumps({"data": data}) if secret else (1, "")}
        by.update({k.replace("_", " "): v for k, v in more.items()})
        calls = []

        def sh(cmd, timeout=60):
            calls.append(cmd)
            for key, val in by.items():
                if key in cmd:
                    return val if isinstance(val, tuple) else (0, val)
            return (0, "")
        d.sh = sh
        d._run = lambda job, cmd, timeout=600, cwd=None: calls.append(cmd) or (0, "")
        return calls

    def post(self, d, path, body=None, q=None):
        return api.route(d, "POST" if body is not None else "GET", f"/api/smo{path}", q or {}, body or {})

    def source(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / "agents").mkdir()
        (Path(tmp.name) / "agents" / "a.yaml").write_text("owner: x\n")
        return tmp.name

    def run_job(self, d, code_job):
        code, v = code_job
        self.assertEqual(code, 200, v)
        job = finish(d, d.jobs[0])
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        return job

    def test_deploy_without_aif_plans_two_steps_and_does_them(self):
        w, d = self.world()
        self.host(d, fresh=True)
        job = self.run_job(d, self.post(d, "/unms/deploy", {"password": "a-good-password", "aif": False}))
        self.assertEqual((job.view()["total"], len(job.steps)), (2, 2))

    def test_deploy_with_aif_plans_every_step_and_does_them(self):
        from unittest import mock
        w, d = self.world()
        self.host(d, fresh=True)
        with mock.patch("smo_agent.engine.aif_source", lambda: self.source()):
            job = self.run_job(d, self.post(d, "/unms/deploy", {"password": "a-good-password", "owner": "ops@example.org"}))
        self.assertEqual(job.total, 2 + len(aif.steps()) + 2)
        self.assertEqual(len(job.steps), job.total)
        self.assertTrue(all(x["label"].startswith(("UNMS", "AIF")) for x in job.steps))

    def test_replace_adds_two_steps_first_and_an_outside_aif_is_refused_without_it(self):
        from unittest import mock
        w, d = self.world()
        rows = "\n".join([test_unms_ops.row("g", "running", "agent-identity-fabric", "/opt/old-aif")])
        self.host(d, fresh=True, rows=rows)
        code, v = self.post(d, "/unms/deploy", {"password": "a-good-password"})
        self.assertEqual(code, 400)
        self.assertIn("/opt/old-aif", v["detail"])
        self.assertIsNone(d.job)
        with mock.patch("smo_agent.engine.aif_source", lambda: self.source()):
            job = self.run_job(d, self.post(d, "/unms/deploy", {"password": "a-good-password", "replace_aif": True}))
        self.assertEqual(job.total, 2 + len(aif.steps()) + 4)
        self.assertTrue(job.steps[0]["label"].startswith("AIF: back up the old AIF's data to /var/lib/tossi-aif/backup-"))
        self.assertEqual(self.post(d, "/unms/deploy", {"password": "a-good-password", "aif": False})[0], 200)
        finish(d, d.jobs[0])

    def test_an_active_outside_unit_refuses_a_deploy(self):
        w, d = self.world()
        self.host(d, fresh=True, systemctl_cat="unms-backend active enabled\n")
        code, v = self.post(d, "/unms/deploy", {"password": "a-good-password", "aif": False})
        self.assertEqual(code, 400)
        self.assertIn("(unms-backend): stop it first", v["detail"])
        self.assertIsNone(d.job)

    def test_inputs_are_checked_at_the_door(self):
        w, d = self.world()
        self.host(d, fresh=True)
        for body in ({"password": 12345678}, {"password": "short"}, {"aif": "yes"}, {"owner": "x'; reboot"}, {"smo": ["a"]}):
            self.assertEqual(self.post(d, "/unms/deploy", body)[0], 400, body)
        self.assertEqual(self.post(d, "/unms/redeploy", {})[0], 400)
        self.assertEqual(self.post(d, "/unms/password", {"old": "x", "new": "short"})[0], 400)
        self.assertEqual(self.post(d, "/unms/fix", {"id": "rm -rf"})[0], 400)
        self.assertEqual(self.post(d, "/unms/fix", {})[0], 400)
        self.assertIsNone(d.job)

    def test_password_change_needs_the_old_password(self):
        from smo_agent import unms
        w, d = self.world()
        entry = unms.operator_entry("admin", "admin", "the-old-password")
        calls = self.host(d, secret={"OPERATORS": entry, "OPERATOR_SESSION_SECRET": "s"})
        code, v = self.post(d, "/unms/password", {"old": "not-the-old-one", "new": "the-new-password"})
        self.assertEqual((code, v["detail"]), (400, "the old password is not the current one"))
        with self.assertRaises(ValueError):
            d.unms_password("admin", "wrong", "the-new-password")
        self.assertFalse(any("apply" in c for c in calls))
        job = self.run_job(d, self.post(d, "/unms/password", {"old": "the-old-password", "new": "the-new-password"}))
        self.assertEqual((job.total, len(job.steps)), (3, 3))
        self.assertTrue(any("kubectl apply" in c for c in calls))
        self.assertFalse(any("the-new-password" in c for c in calls))

    def test_redeploy_needs_the_current_admin_password(self):
        from smo_agent import unms
        w, d = self.world()
        entry = unms.operator_entry("admin", "admin", "the-old-password")
        self.host(d, secret={"OPERATORS": entry})
        code, v = self.post(d, "/unms/redeploy", {"password": "another-password", "aif": False})
        self.assertEqual((code, v["detail"]), (400, "the admin password is not the current one"))
        job = self.run_job(d, self.post(d, "/unms/redeploy", {"password": "the-old-password", "aif": False}))
        self.assertEqual((job.total, len(job.steps)), (1 + 1 + 2, 4))
        self.assertEqual(job.steps[1]["label"], "UNMS: wait until its namespace is gone")

    def test_restart_and_destroy_totals(self):
        w, d = self.world()
        self.host(d)
        self.assertEqual(self.run_job(d, self.post(d, "/unms/restart", {})).total, 2)
        self.assertEqual(self.run_job(d, self.post(d, "/unms/destroy", {"confirm": "destroy"})).total, 3)
        self.assertEqual(self.run_job(d, self.post(d, "/unms/destroy", {"confirm": "destroy", "aif": False})).total, 1)
        self.assertIn("would_remove", self.post(d, "/unms/destroy", {})[1])

    def test_aif_actions_are_only_for_our_aif(self):
        w, d = self.world()
        self.host(d)
        self.assertEqual(self.post(d, "/aif/restart", {})[0], 400)
        self.assertEqual(self.post(d, "/aif/destroy", {"confirm": "destroy"})[0], 400)
        self.host(d, aif=test_unms_ops.OURS_PODS)
        self.assertEqual(self.run_job(d, self.post(d, "/aif/restart", {})).total, 3)
        self.assertIn("would_remove", self.post(d, "/aif/destroy", {})[1])
        self.assertEqual(self.run_job(d, self.post(d, "/aif/destroy", {"confirm": "destroy"})).total, 2)

    def test_aif_delegations_validates_days_and_builds_steps(self):
        w, d = self.world()
        self.host(d)
        self.assertEqual(self.post(d, "/aif/delegations", {})[0], 400)
        self.host(d, aif=test_unms_ops.OURS_PODS)
        for bad in (0, 366, "x", True, 1.5):
            self.assertEqual(self.post(d, "/aif/delegations", {"days": bad})[0], 400)
        plain = self.run_job(d, self.post(d, "/aif/delegations", {}))
        timed = self.run_job(d, self.post(d, "/aif/delegations", {"days": 10}))
        self.assertEqual(timed.total, plain.total + 1)
        self.assertEqual(plain.action, "aif-delegations")
        self.assertTrue("delegation lifetime set to 10 days" in timed.log_path.read_text())
        self.assertFalse("delegation lifetime" in plain.log_path.read_text())

    def test_a_fix_only_for_an_issue_that_is_present(self):
        w, d = self.world()
        self.host(d)
        code, v = self.post(d, "/unms/fix", {"id": "unms-pull"})
        self.assertEqual(code, 400)
        code, v = self.post(d, "/unms/fix", {"id": "aif-source"})
        self.assertEqual(code, 400)
        self.host(d, systemctl_cat="unms-backend active enabled\nunms-frontend active disabled\n")
        self.assertIn("outside-unms", [i["id"] for i in self.post(d, "/unms/issues")[1]["issues"]])
        job = self.run_job(d, self.post(d, "/unms/fix", {"id": "outside-unms"}))
        self.assertEqual((job.action, job.flavour, job.total), ("unms-fix", "outside-unms", 1))

    def test_logs_sources_are_checked_and_the_tail_is_clamped(self):
        w, d = self.world()
        calls = self.host(d, aif=test_unms_ops.OURS_PODS)
        self.assertEqual(self.post(d, "/unms/logs", q={"src": ["x; reboot"]})[0], 400)
        self.assertEqual(self.post(d, "/unms/logs", q={"src": ["unrelated"]})[0], 400)
        code, v = self.post(d, "/unms/logs", q={"src": ["peer0-securityorg"], "tail": ["999999"]})
        self.assertEqual((code, v["src"]), (200, "peer0-securityorg"))
        self.assertTrue(any("kubectl -n tossi-aif logs deploy/peer0-securityorg --all-containers --tail=2000" in c for c in calls))
        self.post(d, "/unms/logs", q={"src": ["unms"], "tail": ["1"]})
        self.assertTrue(any("deploy/tossi-unms --tail=20 " in c for c in calls))
        self.post(d, "/unms/logs", q={"src": ["unms"], "tail": ["abc"]})
        self.assertTrue(any("--tail=300 " in c for c in calls))

    def test_deploy_on_an_installed_unms_is_refused(self):
        w, d = self.world()
        self.host(d)
        code, v = self.post(d, "/unms/deploy", {"password": "a-good-password", "aif": False})
        self.assertEqual((code, v["detail"]), (400, "UNMS is already installed here: use Redeploy (it asks for the current admin password)"))

    def test_the_smo_deploy_with_unms_refuses_an_outside_aif(self):
        w, d = self.world()
        self.host(d, fresh=True, rows=test_unms_ops.row("g", "running", "agent-identity-fabric", "/opt/old-aif"))
        code, v = self.post(d, "/deploy", {"unms": {"password": "a-good-password", "aif": True}})
        self.assertEqual(code, 400)
        self.assertIn("outside-aif", v["detail"])
        self.assertIsNone(d.job)

    def test_a_password_change_keeps_the_viewers_and_signs_everyone_out(self):
        from smo_agent import unms
        w, d = self.world()
        v = unms.operator_entry("viewer1", "viewer", "viewer-pass-1")
        a = unms.operator_entry("admin", "admin", "the-old-password")
        calls = self.host(d, secret={"OPERATORS": f"{a},{v}", "OPERATOR_SESSION_SECRET": "s"})
        self.run_job(d, self.post(d, "/unms/password", {"old": "the-old-password", "new": "the-new-password"}))
        import base64
        doc = json.loads(base64.b64decode(next(c for c in calls if "kubectl apply" in c).split()[2]))
        self.assertIn(v, doc["stringData"]["OPERATORS"].split(","))
        self.assertNotEqual(doc["stringData"]["OPERATOR_SESSION_SECRET"], "s")

    def test_issues_and_logs_do_not_read_the_whole_status(self):
        w, d = self.world()
        calls = self.host(d, aif=test_unms_ops.OURS_PODS)
        self.post(d, "/unms/issues")
        self.assertFalse(any("get deploy" in c for c in calls))
        del calls[:]
        self.post(d, "/unms/logs", q={"src": ["peer0-securityorg"]})
        self.assertEqual(len(calls), 1)                      # only the logs: the source is checked against AIF's workloads
        del calls[:]
        self.post(d, "/unms/logs", q={"src": ["unms"]})
        self.assertFalse(any("docker ps" in c for c in calls))

    def test_a_failed_status_read_still_has_the_whole_shape(self):
        w, d = self.world()
        def boom(cmd, timeout=60):
            raise RuntimeError("no host")
        d.sh = boom
        v = self.post(d, "/unms")[1]
        for k in ("target", "installed", "ready", "url", "image", "aif", "aif_containers", "smo", "pod", "aif_info", "outside", "why"):
            self.assertIn(k, v)

    def test_status_carries_the_new_keys(self):
        w, d = self.world()
        self.host(d, rows=test_unms_ops.OURS_ROWS)
        v = self.post(d, "/unms")[1]
        for k in ("pod", "aif_info", "outside", "installed", "aif_containers", "smo"):
            self.assertIn(k, v)
        self.assertEqual(self.post(d, "/jobs")[1], [])


if __name__ == "__main__":
    unittest.main()


class PullFix(unittest.TestCase):
    def _d(self):
        w = World("ok")
        os.environ.update(w.env)
        d = Deployer(Config(state_dir=w.state, dep_dir=w.dep, poll_s=0, settle_samples=2, fail_grace_s=0), sleep=lambda s: None)
        return w, d

    def test_a_pod_refused_by_placeholder_hub_credentials_gets_them_emptied_and_is_restarted_once(self):
        import base64 as b64
        w, d = self._d()
        cfg = {"docker.io": {"auth": b64.b64encode(b"docker:docker").decode()}}
        secrets = {"items": [
            {"metadata": {"namespace": "onap", "name": "onap-docker-registry-key"}, "type": "kubernetes.io/dockercfg",
             "data": {".dockercfg": b64.b64encode(json.dumps(cfg).encode()).decode()}},
            {"metadata": {"namespace": "onap", "name": "real-login"}, "type": "kubernetes.io/dockercfg",
             "data": {".dockercfg": b64.b64encode(json.dumps({"docker.io": {"auth": b64.b64encode(b"alice:pw").decode()}}).encode()).decode()}},
            {"metadata": {"namespace": "tossi-core", "name": "not-ours"}, "type": "kubernetes.io/dockercfg",
             "data": {".dockercfg": b64.b64encode(json.dumps(cfg).encode()).decode()}}]}
        calls = []
        d.sh = lambda cmd, t=60: (calls.append(cmd), (0, json.dumps(secrets) if cmd.startswith("kubectl get secret") else ""))[1]
        logs = []
        job = type("J", (), {"log": lambda self, x: logs.append(x)})()
        snap = {"namespaces": [{"name": "onap", "pods": [{"name": "ves-1", "why": "dcae-ves-collector-copy-etc: ImagePullBackOff"},
                                                         {"name": "ok-1", "why": ""}]}]}
        tried = set()
        self.assertTrue(d._pull_fix(job, snap, tried))
        patched = [c for c in calls if "patch secret" in c]
        self.assertEqual(len(patched), 1)
        self.assertIn("onap-docker-registry-key", patched[0])                         # the placeholder only: a real login and
        self.assertTrue(any("delete pod ves-1" in c for c in calls))                  # another namespace are never touched
        self.assertFalse(any("ok-1" in c for c in calls))
        self.assertFalse(d._pull_fix(job, snap, tried))                               # once per pod
        snap2 = {"namespaces": [{"name": "onap", "pods": [{"name": "onap-dcae-ves-collector-7f9d5ff87d-x2x4q", "why": "c: ImagePullBackOff"}]}]}
        self.assertTrue(d._pull_fix(job, snap2, tried))
        snap2["namespaces"][0]["pods"][0]["name"] = "onap-dcae-ves-collector-7f9d5ff87d-abcde"      # its replacement, still failing
        self.assertFalse(d._pull_fix(job, snap2, tried))                              # not restarted again: once per owner

    def test_the_install_logs_namespace_table_keeps_only_the_smos_rows(self):
        from smo_agent.engine import NS_ROW
        self.assertTrue(NS_ROW.match("tossi-kb           Active   11d"))
        self.assertTrue(NS_ROW.match("onap               Active   4m28s"))
        self.assertFalse(NS_ROW.match("release \"onap\" deployed"))
