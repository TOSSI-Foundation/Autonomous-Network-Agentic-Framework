# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A cluster that is already there: every reason the SMO cannot share it is a scenario, and the look at a server before it is chosen."""
import json
import unittest

from smo_agent import api, components
from smo_agent.engine import Deployer
from tests.fakes import World, dns_pod, pod, _script
from tests.test_remote import EDGE, setup
from tests.test_agent import finish


def check(w, d, **kw):
    return {c["name"]: c for c in d.check(None, **kw)["checks"]}


def svc(ns, name, port):
    return {"metadata": {"namespace": ns, "name": name}, "spec": {"type": "NodePort", "ports": [{"port": 80, "nodePort": port}]}}


class SharedCluster(unittest.TestCase):
    def test_a_free_cluster_passes_every_new_check(self):
        w, d = setup()
        c = check(w, d)
        for n in ("Cluster-admin rights", "Nodes under pressure", "Cluster DNS", "Pod slots", "The SMO's NodePorts free",
                  "No operator or storage class of the SMO's already there"):
            self.assertTrue(c[n]["ok"], c[n])
        self.assertEqual(d.check(None)["verdict"], "ready")

    def test_without_cluster_admin_rights_the_deploy_is_blocked_and_says_which_kubeconfig_to_use(self):
        w, d = setup()
        (w.fake / "rights").write_text("no")
        rep = d.check(None)
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertIn("Cluster-admin rights", rep["problems"][0]["text"])
        self.assertIn("admin kubeconfig", rep["problems"][0]["fix"])

    def test_a_node_under_disk_pressure_is_a_block_that_names_it(self):
        w, d = setup()
        nodes = json.loads((w.fake / "nodes.json").read_text())
        nodes["items"][0]["status"]["conditions"].append({"type": "DiskPressure", "status": "True"})
        (w.fake / "nodes.json").write_text(json.dumps(nodes))
        c = check(w, d)["Nodes under pressure"]
        self.assertFalse(c["ok"])
        self.assertIn("n1: DiskPressure", c["found"])

    def test_a_second_node_that_is_not_ready_is_said_but_does_not_block(self):
        w, d = setup()
        nodes = json.loads((w.fake / "nodes.json").read_text())
        nodes["items"].append({"metadata": {"name": "n2"}, "spec": {}, "status": {"conditions": [{"type": "Ready", "status": "False"}],
                                                                                  "addresses": [], "allocatable": {"cpu": "8", "memory": "8Gi", "pods": "110"}}})
        (w.fake / "nodes.json").write_text(json.dumps(nodes))
        rep = d.check(None)
        c = {x["name"]: x for x in rep["checks"]}["Other nodes"]
        self.assertTrue(c["ok"] and c["advisory"])
        self.assertIn("n2", c["found"])
        self.assertEqual(rep["verdict"], "ready")

    def test_no_dns_is_a_block(self):
        w, d = setup()
        (w.fake / "dns.json").write_text(json.dumps({**dns_pod(), "status": {"phase": "Pending"}}))
        c = check(w, d)["Cluster DNS"]
        self.assertFalse(c["ok"])
        self.assertIn("0 of 1 running", c["found"])

    def test_too_few_pod_slots_are_a_block_that_names_the_kubelets_limit(self):
        w, d = setup()
        (w.fake / "pods.json").write_text(json.dumps({"items": [pod("tossi-core", f"p{i}", True) for i in range(60)]}))
        c = check(w, d)["Pod slots"]
        self.assertFalse(c["ok"])
        self.assertIn("maxPods", c["fix"])

    def test_the_smos_own_pods_do_not_count_against_the_room_for_the_smo(self):
        w, d = setup()
        (w.fake / "pods.json").write_text(json.dumps({"items": [pod("onap", f"p{i}", True) for i in range(70)]}))
        self.assertTrue(check(w, d)["Pod slots"]["ok"])

    def test_a_nodeport_another_service_holds_blocks_and_names_the_service(self):
        w, d = setup()
        (w.fake / "svc.json").write_text(json.dumps({"items": [svc("tossi-core", "upf-api", 30267), svc("tossi-core", "other", 31000)]}))
        c = check(w, d)["The SMO's NodePorts free"]
        self.assertFalse(c["ok"])
        self.assertEqual(c["found"], "30267 (tossi-core/upf-api)")

    def test_a_service_in_the_smos_own_namespace_is_not_a_clash_that_is_the_smo_already_there(self):
        w, d = setup()
        (w.fake / "svc.json").write_text(json.dumps({"items": [svc("onap", "sdnc", 30267)]}))
        self.assertTrue(check(w, d)["The SMO's NodePorts free"]["ok"])

    def test_someone_elses_strimzi_or_mariadb_operator_or_storage_class_blocks(self):
        w, d = setup()
        (w.fake / "crd.txt").write_text("customresourcedefinition.apiextensions.k8s.io/kafkas.kafka.strimzi.io\ncustomresourcedefinition.apiextensions.k8s.io/foos.example.com\n")
        (w.fake / "deploy-names.txt").write_text("deployment.apps/strimzi-cluster-operator\n")       # someone's Strimzi runs: in use
        c = check(w, d)["No operator or storage class of the SMO's already there"]
        self.assertFalse(c["ok"])
        self.assertFalse(c["fixable"])
        self.assertIn("kafkas.kafka.strimzi.io", c["found"])
        (w.fake / "deploy-names.txt").write_text("")                     # no operator, no object: an earlier SMO's leftovers
        c = check(w, d)["No operator or storage class of the SMO's already there"]
        self.assertTrue(c["fixable"])
        self.assertIn("unused CRDs", c["found"])
        (w.fake / "crd.txt").write_text("")
        (w.fake / "sc.txt").write_text("storageclass.storage.k8s.io/smo-storage\n")
        c = check(w, d)["No operator or storage class of the SMO's already there"]
        self.assertFalse(c["ok"])
        self.assertIn("smo-storage", c["found"])

    def test_what_the_agent_installed_itself_is_not_someone_elses(self):
        w, d = setup()
        (w.fake / "crd.txt").write_text("customresourcedefinition.apiextensions.k8s.io/kafkas.kafka.strimzi.io\n")
        d._set(installed=True, phase="healthy")
        self.assertNotIn("No operator or storage class of the SMO's already there", check(w, d))

    def test_only_docker_hub_has_to_be_reachable_the_other_registries_are_not_asked(self):
        w, d = setup()
        names = check(w, d)
        self.assertEqual([n for n in names if n.startswith("Registry ")], ["Registry registry-1.docker.io"])
        (w.fake / "curl_fail").write_text("nexus3.onap.org")             # a registry nobody pulls from any more: no effect
        self.assertTrue(check(w, d)["Registry registry-1.docker.io"]["ok"])
        (w.fake / "curl_fail").write_text("registry-1.docker.io")
        c = check(w, d)["Registry registry-1.docker.io"]
        self.assertFalse(c["ok"])
        self.assertIn("mirror", c["fix"])

    def test_the_report_says_what_the_smo_adds_and_what_it_leaves_alone_on_a_shared_cluster(self):
        w, d = setup()
        (w.fake / "pods.json").write_text(json.dumps({"items": [pod("tossi-core", "amf-0", True), pod("tossi-nms", "nms-0", True)]}))
        cl = d.check(None)["cluster"]
        self.assertTrue(cl["shared"])
        self.assertEqual(cl["other_namespaces"], ["tossi-core", "tossi-nms"])
        self.assertEqual(cl["other_pods"], 2)
        self.assertTrue(any("NodePorts" in x for x in cl["adds"]))
        self.assertIn("tossi-core", cl["leaves"])
        self.assertIn("every other namespace", cl["leaves"])

    def test_openebs_is_the_smos_own_storage_and_does_not_make_a_cluster_shared(self):
        w, d = setup()
        (w.fake / "pods.json").write_text(json.dumps({"items": [pod("openebs", "openebs-localpv", True)]}))
        self.assertFalse(d.check(None)["cluster"]["shared"])
        self.assertEqual(d.survey("edge1")["kind"], "cluster")

    def test_a_blocked_shared_cluster_changes_nothing(self):
        w, d = setup()
        (w.fake / "svc.json").write_text(json.dumps({"items": [svc("tossi-core", "upf-api", 30267)]}))
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "failed")
        self.assertIn("NodePorts", d.state()["reason"])
        self.assertEqual(w.ran("install-oran"), 0)
        self.assertEqual([c for c in w.calls("kubectl") if c.startswith(("apply", "delete", "create", "patch"))], [])


class Survey(unittest.TestCase):
    def look(self, w, d, name="edge1"):
        return d.survey(name)

    def test_an_empty_server_is_recommended_as_a_dedicated_one(self):
        w, d = setup(no_cluster=True)
        s = self.look(w, d)
        self.assertEqual(s["kind"], "empty")
        self.assertTrue(s["fits"] and s["recommended"])
        self.assertIn("install", s["summary"])

    def test_a_cluster_with_nothing_else_on_it_is_recommended(self):
        w, d = setup()
        s = self.look(w, d)
        self.assertEqual((s["kind"], s["recommended"]), ("cluster", True))

    def test_a_shared_cluster_fits_but_is_not_the_recommendation_and_says_what_it_shares(self):
        w, d = setup()
        (w.fake / "pods.json").write_text(json.dumps({"items": [pod("tossi-core", "amf-0", True)]}))
        s = self.look(w, d)
        self.assertEqual(s["kind"], "shared")
        self.assertTrue(s["fits"])
        self.assertFalse(s["recommended"])
        self.assertIn("tossi-core", s["summary"])
        self.assertEqual(s["facts"]["cluster"]["other_pods"], 1)

    def test_a_shared_cluster_that_cannot_hold_the_smo_says_why_in_the_words_of_the_check(self):
        w, d = setup()
        (w.fake / "pods.json").write_text(json.dumps({"items": [pod("tossi-core", "amf-0", True)]}))
        (w.fake / "svc.json").write_text(json.dumps({"items": [svc("tossi-core", "upf-api", 30267)]}))
        s = self.look(w, d)
        self.assertEqual((s["kind"], s["fits"]), ("shared", False))
        self.assertTrue(any("NodePorts" in b for b in s["blocks"]))

    def test_an_smo_that_is_not_ours_is_never_taken_over(self):
        w, d = setup()
        (w.fake / "ns.json").write_text(json.dumps({"items": [{"metadata": {"name": "onap"}, "status": {"phase": "Active"}}]}))
        s = self.look(w, d)
        self.assertEqual((s["kind"], s["fits"]), ("has-smo", False))

    def test_the_smo_this_agent_installed_is_shown_as_ours_with_its_phase(self):
        w, d = setup("ok")
        with d.use("edge1"):
            finish(d, d.deploy({}))
        s = self.look(w, d)
        self.assertEqual(s["kind"], "ours")
        self.assertEqual(s["facts"]["phase"], "healthy")

    def test_kubernetes_parts_without_a_cluster_are_never_installed_over(self):
        w, d = setup(no_cluster=True)
        _script(w.bin / "fake-kubeadm", "exit 0\n")
        s = self.look(w, d)
        self.assertEqual((s["kind"], s["fits"]), ("has-parts", False))
        self.assertIn("never runs", " ".join(s["blocks"]))

    def test_a_server_that_cannot_be_reached_says_what_ssh_said_and_what_to_do(self):
        w, d = setup()
        (w.fake / "ssh_fail").write_text("ssh: connect to host 10.1.2.3 port 22: Connection timed out")
        s = self.look(w, d)
        self.assertEqual((s["kind"], s["fits"]), ("unreachable", False))
        self.assertIn("Connection timed out", s["blocks"][0])
        self.assertIn("Servers page", s["fix"])

    def test_a_user_without_passwordless_sudo_is_said(self):
        w, d = setup()
        (w.bin / "sudo").write_text("#!/bin/bash\nexit 1\n")
        s = self.look(w, d)
        self.assertEqual((s["kind"], s["fits"]), ("no-sudo", False))

    def test_the_survey_of_all_servers_is_one_call_and_one_bad_server_does_not_spoil_it(self):
        w, d = setup(servers=[EDGE, {"name": "edge2", "address": "10.1.2.4", "user": "root"}])
        c, out = api.route(d, "GET", "/api/smo/servers", {}, {})
        self.assertEqual(c, 200)
        self.assertEqual([s["name"] for s in out["servers"]], ["host", "edge1", "edge2"])
        self.assertEqual(out["selected"], "host")
        self.assertTrue(all("kind" in s and "fits" in s for s in out["servers"]))

    def test_a_look_is_reused_for_a_minute_and_fresh_asks_again(self):
        w, d = setup()
        d.survey_all()
        n = len(w.calls("kubectl"))
        d.survey_all()
        self.assertEqual(len(w.calls("kubectl")), n)
        d.survey_all(fresh=True)
        self.assertGreater(len(w.calls("kubectl")), n)

    def test_the_survey_changes_nothing(self):
        w, d = setup()
        d.survey_all(fresh=True)
        self.assertEqual([c for c in w.calls("kubectl") if c.startswith(("apply", "delete", "create", "patch"))], [])
        self.assertFalse((d.cfg.state_dir / "state.json").exists() and d.state().get("installed"))


class Rke2Dns(unittest.TestCase):
    def test_rke2s_coredns_is_found_by_its_standard_label(self):
        w, d = setup()
        p = dns_pod()
        p["metadata"]["name"] = "rke2-coredns-rke2-coredns-7d6b8c9f5-x2x4q"
        p["metadata"]["labels"] = {"k8s-app": "kube-dns"}
        (w.fake / "dns.json").write_text(json.dumps(p))
        self.assertTrue(check(w, d)["Cluster DNS"]["ok"])


if __name__ == "__main__":
    unittest.main()
