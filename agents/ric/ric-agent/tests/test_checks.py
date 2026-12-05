# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A cluster that is already there: every reason the RIC cannot share it is a scenario, and the look at a server before it is chosen
(including a Near-RT RIC somebody installed by hand: shown as has-ric, never touched)."""
import json
import unittest

from ric_agent import api
from tests.fakes import _script, dns_pod, pod
from tests.test_agent import finish
from tests.test_remote import EDGE, setup


def check(d, **kw):
    with d.use("edge1"):
        return {c["name"]: c for c in d.check(**kw)["checks"]}


def svc(ns, name, port):
    return {"metadata": {"namespace": ns, "name": name}, "spec": {"type": "NodePort", "ports": [{"port": 80, "nodePort": port}]}}


class SharedCluster(unittest.TestCase):
    def test_a_free_cluster_passes_every_check(self):
        w, d = setup()
        c = check(d)
        for n in ("Cluster-admin rights", "Nodes under pressure", "Cluster DNS", "Pod slots", "The RIC's NodePorts free",
                  "Ingress class free", "No cluster role or webhook of another RIC", "No RIC already on this cluster"):
            self.assertTrue(c[n]["ok"], c[n])
        with d.use("edge1"):
            self.assertEqual(d.check()["verdict"], "ready")

    def test_without_cluster_admin_rights_the_deploy_is_blocked_and_says_which_kubeconfig_to_use(self):
        w, d = setup()
        (w.fake / "rights").write_text("no")
        with d.use("edge1"):
            rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        p = next(p for p in rep["problems"] if "Cluster-admin" in p["text"])
        self.assertIn("admin kubeconfig", p["fix"])

    def test_a_node_under_memory_pressure_is_a_block_that_names_it(self):
        w, d = setup()
        nodes = json.loads((w.fake / "nodes.json").read_text())
        nodes["items"][0]["status"]["conditions"].append({"type": "MemoryPressure", "status": "True"})
        (w.fake / "nodes.json").write_text(json.dumps(nodes))
        c = check(d)["Nodes under pressure"]
        self.assertFalse(c["ok"])
        self.assertIn("n1: MemoryPressure", c["found"])

    def test_a_second_node_that_is_not_ready_is_said_but_does_not_block(self):
        w, d = setup()
        nodes = json.loads((w.fake / "nodes.json").read_text())
        nodes["items"].append({"metadata": {"name": "n2"}, "spec": {}, "status": {"conditions": [{"type": "Ready", "status": "False"}],
                                                                                  "addresses": [], "allocatable": {"cpu": "8", "memory": "8Gi", "pods": "110"}}})
        (w.fake / "nodes.json").write_text(json.dumps(nodes))
        with d.use("edge1"):
            rep = d.check()
        self.assertEqual(rep["verdict"], "ready")
        self.assertTrue(any("n2" in p["text"] and p["level"] == "warn" for p in rep["problems"]))

    def test_no_dns_is_a_block(self):
        w, d = setup()
        (w.fake / "dns.json").write_text(json.dumps(pod("kube-system", "coredns-1", ok=False)))
        self.assertFalse(check(d)["Cluster DNS"]["ok"])

    def test_too_few_pod_slots_are_a_block_that_names_the_kubelets_limit(self):
        w, d = setup()
        nodes = json.loads((w.fake / "nodes.json").read_text())
        nodes["items"][0]["status"]["allocatable"]["pods"] = "30"
        (w.fake / "nodes.json").write_text(json.dumps(nodes))
        w.set_pods([pod("tossi-core", f"p-{i}") for i in range(15)])
        c = check(d)["Pod slots"]
        self.assertFalse(c["ok"])
        self.assertIn("maxPods", c["fix"])

    def test_the_rics_own_pods_do_not_count_against_the_room_for_the_ric(self):
        w, d = setup()
        nodes = json.loads((w.fake / "nodes.json").read_text())
        nodes["items"][0]["status"]["allocatable"]["pods"] = "30"
        (w.fake / "nodes.json").write_text(json.dumps(nodes))
        w.set_pods([pod("ricplt", f"p-{i}") for i in range(15)])
        self.assertTrue(check(d)["Pod slots"]["ok"])

    def test_too_little_memory_or_cpu_is_a_block(self):
        w, d = setup(cfg={"need_mem_gb": 1000})
        self.assertFalse(check(d)["Memory"]["ok"])
        w, d = setup(cfg={"need_cpu": 500})
        with d.use("edge1"):
            self.assertEqual(d.check()["verdict"], "incompatible")

    def test_a_nodeport_another_service_holds_blocks_and_names_the_service(self):
        for port in (32180, 32543, 30830, 32222):
            w, d = setup()
            (w.fake / "svc.json").write_text(json.dumps({"items": [svc("tossi-core", "upf-api", port)]}))
            c = check(d)["The RIC's NodePorts free"]
            self.assertFalse(c["ok"], port)
            self.assertIn(f"{port} held by tossi-core/upf-api", c["found"])

    def test_the_smos_fixed_nodeports_are_no_clash(self):
        w, d = setup()
        (w.fake / "svc.json").write_text(json.dumps({"items": [svc("nonrtric", "oran-nonrtric-kong-proxy", 32080), svc("onap", "sdnc", 30267),
                                                               svc("nonrtric", "policymanagementservice", 30094)]}))
        self.assertTrue(check(d)["The RIC's NodePorts free"]["ok"])

    def test_settings_that_take_an_smo_port_are_refused_before_anything_runs(self):
        for bad in ({"kong_http": 32080}, {"kong_tls": 30094}, {"kong_http": 30830}):
            w, d = setup(cfg=bad)
            with d.use("edge1"):
                with self.assertRaises(ValueError):
                    d.deploy()
                self.assertFalse(check(d)["Settings"]["ok"])
            self.assertEqual(w.ran("install"), 0)

    def test_a_service_in_the_rics_own_namespace_is_not_a_clash_that_is_the_ric_already_there(self):
        w, d = setup()
        (w.fake / "svc.json").write_text(json.dumps({"items": [svc("ricplt", "r4-infrastructure-kong-proxy", 32180)]}))
        self.assertTrue(check(d)["The RIC's NodePorts free"]["ok"])

    def test_someone_elses_ingress_class_cluster_roles_or_webhook_block(self):
        cases = [("ic", None), ("clusterrole.txt", "clusterrole.rbac.authorization.k8s.io/r4-infrastructure-kong\n"),
                 ("clusterrolebinding.txt", "clusterrolebinding.rbac.authorization.k8s.io/r4-infrastructure-prometheus-server\n"),
                 ("webhook.txt", "validatingwebhookconfiguration.admissionregistration.k8s.io/r4-infrastructure-kong-validations\n"),
                 ("clusterrole.txt", "clusterrole.rbac.authorization.k8s.io/svcacct-ricplt-appmgr-ricxapp-access\n")]
        for f, text in cases:
            w, d = setup()
            if f == "ic":
                w.ingressclasses("ric-kong")
            else:
                (w.fake / f).write_text(text)
            with d.use("edge1"):
                rep = d.check()
            self.assertEqual(rep["verdict"], "incompatible", f)

    def test_the_smos_kong_class_and_the_kong_crds_are_shared_never_a_block(self):
        w, d = setup()
        w.ingressclasses("kong")
        (w.fake / "crd.txt").write_text("customresourcedefinition.apiextensions.k8s.io/kongplugins.configuration.konghq.com\n"
                                        "customresourcedefinition.apiextensions.k8s.io/kongingresses.configuration.konghq.com\n")
        with d.use("edge1"):
            rep = d.check()
        self.assertEqual(rep["verdict"], "ready", rep["problems"])
        self.assertIn("2 *.configuration.konghq.com", rep["cluster"]["shares"])
        self.assertIn("never changed or removed", rep["cluster"]["shares"])

    def test_what_the_agent_installed_itself_is_not_someone_elses(self):
        w, d = setup("ok")
        with d.use("edge1"):
            finish(d, d.deploy())
        w.namespaces("ricplt", "ricinfra", "ricxapp")
        w.ingressclasses("ric-kong")
        (w.fake / "clusterrole.txt").write_text("clusterrole.rbac.authorization.k8s.io/r4-infrastructure-kong\n")
        c = check(d)
        self.assertNotIn("No RIC already on this cluster", c)
        self.assertNotIn("No cluster role or webhook of another RIC", c)

    def test_the_registry_the_images_come_from_that_cannot_be_reached_blocks(self):
        w, d = setup()
        w.route("https://registry-1.docker.io/v2/", 0)
        c = check(d)
        self.assertFalse(c["Registry registry-1.docker.io"]["ok"])
        self.assertEqual([n for n in c if n.startswith("Registry")], ["Registry registry-1.docker.io"])    # no other registry is needed or asked

    def test_an_image_missing_from_our_hub_blocks_for_each_of_the_18(self):
        from ric_agent import images
        for name, tag in images.hub_images("tossifoundation"):
            w, d = setup()
            w.hub_drops(f"{name}:{tag}")
            c = check(d)["Images exist"]
            self.assertFalse(c["ok"], name)
            self.assertIn(f"docker.io/{name}:{tag}", c["found"])
            self.assertIn("/home/four/sushant/images-oci", c["fix"])

    def test_the_report_says_what_the_ric_adds_and_what_it_leaves_alone_on_a_shared_cluster(self):
        w, d = setup()
        w.set_pods([pod("onap", "sdnc-0"), pod("nonrtric", "pms-0")])
        with d.use("edge1"):
            rep = d.check()
        cl = rep["cluster"]
        self.assertTrue(cl["shared"])
        self.assertEqual(cl["other_namespaces"], ["nonrtric", "onap"])
        adds = " ".join(cl["adds"])
        for x in ("ricplt", "32180", "32543", "30830", "32222", "ric-kong", "r4-infrastructure-kong-validations", "pv-ricplt-e2term-alpha"):
            self.assertIn(x, adds)
        self.assertIn("onap", cl["leaves"])

    def test_a_deploy_on_a_shared_cluster_logs_what_it_adds_shares_and_leaves(self):
        w, d = setup("ok")
        w.set_pods([pod("onap", "sdnc-0")])
        with d.use("edge1"):
            job = finish(d, d.deploy())
        log = job.log_path.read_text()
        self.assertIn("the RIC adds:", log)
        self.assertIn("it leaves alone: every other namespace", log)

    def test_a_blocked_shared_cluster_changes_nothing(self):
        w, d = setup("ok")
        (w.fake / "rights").write_text("no")
        with d.use("edge1"):
            job = finish(d, d.deploy())
        self.assertEqual(job.state, "failed")
        self.assertEqual([c for c in w.calls("kubectl") if c.startswith(("apply", "delete", "create", "patch"))], [])
        self.assertEqual([c for c in w.calls("helm") if "|install" in c or "|delete" in c], [])
        self.assertFalse(w.calls("git"))
        self.assertEqual(w.ran("install"), 0)


class HandMadeRic(unittest.TestCase):
    """A Near-RT RIC this agent did not install (the one an earlier session put on the SMO server by hand)."""

    def hand_made(self):
        w, d = setup("ok")
        w.namespaces("ricplt", "ricinfra", "ricxapp")
        w.ingressclasses("kong", "ric-kong")
        (w.fake / "clusterrole.txt").write_text("clusterrole.rbac.authorization.k8s.io/r4-infrastructure-kong\n")
        (w.fake / "svc.json").write_text(json.dumps({"items": [svc("ricplt", "r4-infrastructure-kong-proxy", 32180)]}))
        return w, d

    def test_it_is_shown_as_has_ric_and_does_not_fit(self):
        w, d = self.hand_made()
        s = d.survey("edge1")
        self.assertEqual((s["kind"], s["fits"], s["recommended"]), ("has-ric", False, False))
        self.assertIn("never taken over", s["summary"])

    def test_a_deploy_over_it_stops_at_the_check_and_touches_nothing(self):
        w, d = self.hand_made()
        with d.use("edge1"):
            job = finish(d, d.deploy())
            self.assertEqual(job.state, "failed")
            self.assertIn("No RIC already on this cluster", d.state()["reason"])
            self.assertFalse(d.state().get("installed"))
        self.assertEqual([c for c in w.calls("kubectl") if c.startswith(("apply", "delete", "create", "patch"))], [])
        self.assertFalse([c for c in w.calls("helm") if "|delete" in c or "|install" in c])
        self.assertEqual(w.ran("install"), 0)

    def test_it_is_never_stopped_reinstalled_or_cleaned(self):
        w, d = self.hand_made()
        with d.use("edge1"):
            with self.assertRaises(ValueError):
                d.stop()
            with self.assertRaises(ValueError):
                d.deploy(reinstall=True)
        c, out = api.route(d, "POST", "/api/ric/stop", {}, {"target": "edge1", "confirm": "stop"})
        self.assertEqual(c, 400)
        self.assertIn("never removes one it did not install", out["detail"])
        self.assertFalse([c for c in w.calls("kubectl") if c.startswith("delete")])

    def test_leftover_cluster_roles_alone_are_a_ric_that_is_not_ours(self):
        w, d = setup()
        (w.fake / "webhook.txt").write_text("validatingwebhookconfiguration.admissionregistration.k8s.io/r4-infrastructure-kong-validations\n")
        self.assertEqual(d.survey("edge1")["kind"], "has-ric")


class Survey(unittest.TestCase):
    def test_an_empty_server_is_recommended_as_a_server_of_its_own(self):
        w, d = setup(no_cluster=True)
        s = d.survey("edge1")
        self.assertEqual(s["kind"], "empty")
        self.assertTrue(s["fits"] and s["recommended"])
        self.assertIn("if you ask it to", s["summary"])

    def test_a_cluster_with_nothing_else_on_it_is_recommended(self):
        w, d = setup()
        s = d.survey("edge1")
        self.assertEqual((s["kind"], s["recommended"]), ("cluster", True))

    def test_a_shared_cluster_fits_but_is_not_the_recommendation_and_says_what_it_shares(self):
        w, d = setup()
        w.set_pods([pod("tossi-core", "amf-0")])
        s = d.survey("edge1")
        self.assertEqual(s["kind"], "shared")
        self.assertTrue(s["fits"])
        self.assertFalse(s["recommended"])
        self.assertIn("tossi-core", s["summary"])
        self.assertEqual(s["facts"]["cluster"]["other_pods"], 1)

    def test_a_shared_cluster_that_cannot_hold_the_ric_says_why_in_the_words_of_the_check(self):
        w, d = setup()
        w.set_pods([pod("tossi-core", "amf-0")])
        (w.fake / "svc.json").write_text(json.dumps({"items": [svc("tossi-core", "netconf", 30830)]}))
        s = d.survey("edge1")
        self.assertEqual((s["kind"], s["fits"]), ("shared", False))
        self.assertTrue(any("NodePorts" in b for b in s["blocks"]))

    def test_the_ric_this_agent_installed_is_shown_as_ours_with_its_phase(self):
        w, d = setup("ok")
        with d.use("edge1"):
            finish(d, d.deploy())
        s = d.survey("edge1")
        self.assertEqual(s["kind"], "ours")
        self.assertEqual(s["facts"]["phase"], "healthy")

    def test_kubernetes_parts_without_a_cluster_are_never_installed_over(self):
        w, d = setup(no_cluster=True, cfg={"k8s_leftovers": ("fake-kubeadm",)})
        _script(w.bin / "fake-kubeadm", "exit 0\n")
        s = d.survey("edge1")
        self.assertEqual((s["kind"], s["fits"]), ("has-parts", False))
        self.assertIn("never runs", " ".join(s["blocks"]))

    def test_a_server_that_cannot_be_reached_says_what_ssh_said_and_what_to_do(self):
        w, d = setup()
        (w.fake / "ssh_fail").write_text("ssh: connect to host 10.1.2.3 port 22: Connection timed out")
        s = d.survey("edge1")
        self.assertEqual((s["kind"], s["fits"]), ("unreachable", False))
        self.assertIn("Connection timed out", s["blocks"][0])
        self.assertIn("Servers page", s["fix"])

    def test_a_user_without_passwordless_sudo_is_said(self):
        w, d = setup()
        (w.fake / "nosudo").write_text("")
        s = d.survey("edge1")
        self.assertEqual((s["kind"], s["fits"]), ("no-sudo", False))

    def test_the_survey_of_all_servers_is_one_call_and_one_bad_server_does_not_spoil_it(self):
        w, d = setup(servers=[EDGE, {"name": "edge2", "address": "10.1.2.4", "user": "root"}])
        orig = d.survey

        def survey(name):
            if name == "edge2":
                raise RuntimeError("boom")
            return orig(name)
        d.survey = survey
        c, out = api.route(d, "GET", "/api/ric/servers", {}, {})
        self.assertEqual(c, 200)
        self.assertEqual([s["name"] for s in out["servers"]], ["host", "edge1", "edge2"])
        self.assertEqual(out["servers"][2]["kind"], "unreachable")
        self.assertEqual(out["servers"][1]["kind"], "cluster")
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
        self.assertFalse(w.calls("git"))
        self.assertEqual([c for c in w.calls("sudo") if c not in ("sudo -n true", "sudo -n ufw status verbose")], [])
        # helm is asked two things, both reads: its version, and (the RAN probe) which charts are installed
        self.assertEqual([c for c in w.calls("helm") if "version" not in c and not c.endswith("|list -A -o json")], [])


class Rke2Dns(unittest.TestCase):
    def test_rke2s_coredns_is_found_by_its_standard_label(self):
        w, d = setup()
        p = dns_pod()
        p["metadata"]["name"] = "rke2-coredns-rke2-coredns-7d6b8c9f5-x2x4q"
        p["metadata"]["labels"] = {"k8s-app": "kube-dns"}
        (w.fake / "dns.json").write_text(json.dumps(p))
        self.assertTrue(check(d)["Cluster DNS"]["ok"])


if __name__ == "__main__":
    unittest.main()
