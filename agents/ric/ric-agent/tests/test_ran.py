# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The RAN MAY run on the RIC's server, with a warning (operator 2026-11-29: everything may run on one server): the signals that say "the RAN runs here", what the guard does and does not
touch, and the servers that are NOT RAN servers (the SMO + RIC server; the platform host with the agents that manage the RAN)."""
import json
import re
import unittest

from ric_agent import api, preflight
from ric_agent.config import Config
from ric_agent.targets import Targets
from tests.fakes import _script, pod
from tests.test_agent import finish
from tests.test_remote import EDGE, setup

RAN_EDGE = {**EDGE, "role": "ran"}
SMO_NAMESPACES = ("onap", "nonrtric", "smo", "strimzi-system", "mariadb-operator")
NO_MUTATION = ("apply", "delete", "create", "patch", "label", "annotate", "replace", "scale", "rollout", "drain", "cordon")


def changed_nothing(t: unittest.TestCase, w) -> None:
    """A deploy that was refused changed nothing on the server: nothing installed, patched, written to the cluster."""
    t.assertEqual([c for c in w.calls("kubectl") if c.startswith(NO_MUTATION)], [])
    t.assertEqual([c for c in w.calls("helm") if "|install" in c or "|delete" in c or "|repo add" in c or "|upgrade" in c], [])
    t.assertFalse(w.calls("git"))
    t.assertEqual(w.ran("install"), 0)
    t.assertEqual([m for m in w.markers() if m.startswith(("patch-applied", "apt-installed", "helm-installed", "k8s", "namespaces-deleted"))], [])
    t.assertEqual([c for c in w.calls("sudo") if c not in ("sudo -n true", "sudo -n ufw status verbose")], [], "only the two reads go through sudo")


def refused(t: unittest.TestCase, d, w, reason: str, name: str = "edge1") -> None:
    """A RAN server: the check names why (a warning), and the RAN is never a reason to refuse the deploy."""
    with d.use(name):
        rep = d.check()
        c = next(c for c in rep["checks"] if c["name"] == "RAN on this server")
        t.assertFalse(c["ok"])
        t.assertIn(reason, c["found"])
        t.assertIn("a warning", c["need"])
        t.assertIn("Allowed", c["fix"])
        t.assertFalse(any("RAN on this server" in p["text"] for p in rep["problems"] if p["level"] == "block"))


class Signals(unittest.TestCase):
    def test_s1_a_server_declared_ran_by_its_role_is_refused(self):
        w, d = setup(servers=[RAN_EDGE])
        refused(self, d, w, "declared a RAN server")

    def test_s1_a_server_named_in_the_setting_is_refused(self):
        w, d = setup(cfg={"ran_servers": ("edge1",)})
        refused(self, d, w, "TOSSI_RIC_RAN_SERVERS")

    def test_s1_this_server_can_be_declared_too_by_name(self):
        w, d = setup(cfg={"ran_servers": ("host",)})
        with d.use("host"):
            c = next(c for c in d.check()["checks"] if c["name"] == "RAN on this server")
        self.assertFalse(c["ok"])
        self.assertIn("TOSSI_RIC_RAN_SERVERS", c["found"])

    def test_s3_a_ran_chart_is_refused_each_one_by_its_exact_name(self):
        for chart in ("tossi-ran-0.1.0", "tossi-ran-cu-0.1.0", "tossi-ran-du-0.1.0", "tossi-ran-ru-emulator-0.1.0", "tossi-ran-rfsim-testbed-0.1.0",
                      "oai-nrue-rfsim-0.2.0", "srsue-zmq-1.0.0", "isac-node-0.1.0", "leo-tracker-0.1.0", "tossi-ptp-0.1.0"):
            with self.subTest(chart=chart):
                w, d = setup()
                w.helm_charts("kong-2.38.0", chart)
                w.set_pods([pod("default", "rel1-0")])                 # the RAN release (rel1) runs a pod
                with d.use("edge1"):
                    c = next(c for c in d.check()["checks"] if c["name"] == "RAN on this server")
                self.assertFalse(c["ok"], chart)
                self.assertIn(f"the RAN is running: Helm release rel1 ({chart.rsplit('-', 1)[0]}), 1 pod running", c["found"])

    def test_s3_a_ran_chart_that_runs_no_pod_is_allowed(self):
        w, d = setup()
        w.helm_charts("tossi-ran-cu-0.1.0", "tossi-ran-du-0.1.0")
        w.set_pods([pod("default", "rel0-0", job="x", phase="Pending"), pod("other", "rel1-0"), pod("default", "rel10-0")])
        with d.use("edge1"):
            c = next(c for c in d.check()["checks"] if c["name"] == "RAN on this server")
        self.assertTrue(c["ok"], c["found"])

    def test_s3_a_chart_that_only_looks_like_one_is_not_a_signal(self):
        w, d = setup()
        w.helm_charts("tossi-ran-5g-0.1.0", "my-tossi-ran-0.1.0", "tossi-rancher-1.2.3", "oai-nrue-0.1.0", "kong-2.38.0", "onap-1.0.0")
        with d.use("edge1"):
            c = next(c for c in d.check()["checks"] if c["name"] == "RAN on this server")
        self.assertTrue(c["ok"], c["found"])
        self.assertEqual(preflight.chart_name("tossi-ran-cu-0.1.0-rc1"), "tossi-ran-cu")
        self.assertEqual(preflight.chart_name("tossi-ran-5g-0.1.0"), "tossi-ran-5g")

    def test_the_agents_that_manage_the_ran_are_not_the_ran(self):
        """The platform host: the RAN deploy agent, the NMS's RAN agents, TossiANAF's cu/du agent templates, the O1 namespace."""
        w, d = setup()
        w.units("tossi-ran-deploy.service")
        w.namespaces("tossi-o1", "tossi-nms", "tossi-anaf")
        w.deployments("tossi-nms/ran-agents", "tossi-nms/ran-live", "tossi-anaf/cu-agent", "tossi-anaf/du-agent", "tossi-anaf/master-agent", "tossi-nms/nms")
        with d.use("edge1"):
            c = next(c for c in d.check()["checks"] if c["name"] == "RAN on this server")
        self.assertTrue(c["ok"], c["found"])

    def test_s4_a_gnb_process_is_refused_and_only_by_its_exact_name(self):
        w, d = setup()
        w.processes("systemd", "gnb")
        refused(self, d, w, "a gNB process (gnb)")
        w2, d2 = setup()
        w2.processes("gnb-monitor", "mygnb", "gnb2", "netopeer2-server", "ptp4l")
        with d2.use("edge1"):
            c = next(c for c in d2.check()["checks"] if c["name"] == "RAN on this server")
        self.assertTrue(c["ok"], c["found"])

    def test_every_reason_is_named_when_there_are_several(self):
        w, d = setup(servers=[RAN_EDGE])
        w.processes("gnb")
        w.helm_charts("tossi-ptp-0.1.0")
        w.set_pods([pod("default", "rel0-abc")])
        with d.use("edge1"):
            found = next(c for c in d.check()["checks"] if c["name"] == "RAN on this server")["found"]
        for part in ("declared", "gNB process", "tossi-ptp"):
            self.assertIn(part, found)

    def test_a_ran_server_is_allowed_with_a_warning(self):
        """Operator 2026-11-29: a deploy on a RAN server is not refused for the RAN (it is said as a warning)."""
        w, d = setup(servers=[RAN_EDGE])
        with d.use("edge1"):
            rep = d.check()
        self.assertTrue(any("RAN on this server" in p["text"] for p in rep["problems"] if p["level"] == "warn"))
        self.assertFalse(any("RAN on this server" in p["text"] for p in rep["problems"] if p["level"] == "block"))


class NotRan(unittest.TestCase):
    def smo_and_ric_server(self, **kw):
        """What the SMO + RIC server has (read off it, 2026-11-20): the SMO's namespaces and charts, the O1 AGENT service, netopeer2, the deploy
        agents, the TossiANAF master, the NMS: none of it is the RAN."""
        w, d = setup(**kw)
        w.namespaces("default", "kube-system", *SMO_NAMESPACES, "openebs", "tossi-anaf", "tossi-nms")
        w.set_pods([pod(ns, f"{ns}-app-{i}") for ns in SMO_NAMESPACES for i in range(3)] + [pod("tossi-nms", "nms-1"), pod("tossi-anaf", "master-agent-1")])
        w.units("tossi-o1-agent.service", "tossi-smo-deploy.service", "tossi-smo-ops.service", "tossi-ric-deploy.service", "tossi-deploy.service")
        w.processes("systemd", "netopeer2-server", "kubelet", "containerd", "python3")
        w.helm_charts("onap-1.0.0", "onap-sdnc-1.0.0", "oran-nonrtric-1.0.0", "oran-smo-1.0.0", "strimzi-kafka-operator-0.45.0", "mariadb-operator-0.38.0",
                      "openebs-4.3.0", "kong-2.38.0")
        w.deployments("tossi-anaf/master-agent", "tossi-anaf/infra-agent", "tossi-anaf/tossicore-cp-agent", "tossi-nms/nms", "nonrtric/a1controller")
        return w, d

    def test_the_server_that_has_the_smo_and_the_o1_agent_is_not_a_ran_server_and_the_ric_checks_pass(self):
        w, d = self.smo_and_ric_server()
        with d.use("edge1"):
            rep = d.check()
        c = next(c for c in rep["checks"] if c["name"] == "RAN on this server")
        self.assertTrue(c["ok"], c["found"])
        self.assertEqual(c["found"], "none")
        self.assertEqual(rep["ran"], [])
        self.assertEqual(rep["verdict"], "ready", [p["text"] for p in rep["problems"]])
        s = d.survey("edge1")
        self.assertEqual((s["kind"], s["fits"]), ("shared", True))
        self.assertFalse(s["recommended"], "a shared cluster is allowed, never the recommendation")

    def test_the_ric_is_deployed_on_the_server_that_has_the_smo(self):
        w, d = self.smo_and_ric_server()
        with d.use("edge1"):
            job = finish(d, d.deploy())
            self.assertEqual(job.state, "ok", job.log_path.read_text()[-800:])
            self.assertEqual(d.state()["phase"], "healthy")

    def test_this_server_and_a_ran_server_side_by_side_in_the_survey(self):
        w, d = self.smo_and_ric_server(servers=[EDGE, {"name": "ran1", "address": "10.1.2.9", "user": "root", "role": "ran"}])
        got = {s["name"]: s for s in d.survey_all(fresh=True)["servers"]}
        self.assertEqual(got["ran1"]["kind"], "has-ran")
        self.assertEqual(got["edge1"]["kind"], "shared")
        self.assertEqual(got["host"]["kind"], "shared")

    def test_the_probe_only_reads(self):
        for word in ("apply", "create", "delete", "patch", "rm ", "kill", "systemctl start", "systemctl stop", "systemctl restart", "helm install",
                     "helm upgrade", "apt", "tee ", ">>", "mkdir"):
            self.assertNotIn(word, preflight.RAN_PROBE, word)
        self.assertEqual(re.findall(r"^\s*(\w+)", preflight.RAN_PROBE, re.M), ["ps", "true"])
        self.assertIn("grep -qx gnb", preflight.RAN_PROBE)
        self.assertNotIn("pgrep", preflight.RAN_PROBE)
        self.assertNotIn("pkill", preflight.RAN_PROBE)

    def test_a_probe_that_cannot_run_is_no_signal_never_ran(self):
        w, d = setup(missing=("helm",))                     # no helm on the server: its probe prints nothing
        w.helm_charts("tossi-ran-0.1.0")
        with d.use("edge1"):
            c = next(c for c in d.check()["checks"] if c["name"] == "RAN on this server")
        self.assertTrue(c["ok"], c["found"])
        self.assertEqual(c["found"], "none")

        def failing(cmd, timeout=60):                       # the whole probe fails (exit 1) while its output mentions a RAN signal
            return 1, "chart tossi-ran-0.1.0\nunit tossi-ran-deploy.service\nproc gnb\n"
        self.assertEqual(preflight.ran_reasons(Config(), failing, "edge1", {}), [])
        self.assertEqual(preflight.ran_reasons(Config(), lambda cmd, timeout=60: (255, "ssh: connect to host failed"), "edge1", {}), [])

    def test_the_probe_ignores_anything_that_is_not_one_of_its_lines(self):
        noise = "chart tossi-ran-0.1.0 and more\nunit other.service\nns other\nproc gnb2\ndeploy x/y\n  \n$ chart tossi-ran-0.1.0\nwarning: tossi-ran\n"
        self.assertEqual(preflight.ran_reasons(Config(), lambda cmd, timeout=60: (0, noise), "edge1", {}), [])
        self.assertEqual(len(preflight.ran_reasons(Config(), lambda cmd, timeout=60: (0, "  proc gnb  \nproc gnb\n"), "edge1", {})), 1)


class Survey(unittest.TestCase):
    def test_has_ran_beats_empty_cluster_shared_and_has_ric(self):
        # no Kubernetes at all (empty), a gNB running: has-ran
        w, d = setup(no_cluster=True)
        w.processes("gnb")
        self.assertEqual(d.survey("edge1")["kind"], "has-ran")
        # a cluster with nothing else on it
        w, d = setup()
        w.processes("gnb")
        s = d.survey("edge1")
        self.assertEqual((s["kind"], s["fits"], s["recommended"]), ("has-ran", True, False))
        self.assertIn("can go here too", s["summary"])
        self.assertIn("a gNB process", s["summary"])
        self.assertTrue(any("RAN on this server" in x for x in s["warns"]))
        # a shared cluster
        w, d = setup(servers=[RAN_EDGE])
        w.set_pods([{"metadata": {"namespace": "tossi-core", "name": "p-1"}, "spec": {"containers": [{"name": "c"}]}, "status": {"phase": "Running"}}])
        self.assertEqual(d.survey("edge1")["kind"], "has-ran")
        # a RIC that is not ours
        w, d = setup(servers=[RAN_EDGE])
        w.namespaces("ricplt", "ricinfra", "ricxapp")
        self.assertEqual(d.survey("edge1")["kind"], "has-ran")

    def test_has_ran_does_not_beat_unreachable_no_sudo_or_has_parts(self):
        w, d = setup(servers=[RAN_EDGE])
        (w.fake / "ssh_fail").write_text("ssh: connect to host 10.1.2.3 port 22: Connection timed out")
        self.assertEqual(d.survey("edge1")["kind"], "unreachable")
        w, d = setup(servers=[RAN_EDGE])
        (w.fake / "nosudo").write_text("")
        self.assertEqual(d.survey("edge1")["kind"], "no-sudo")
        w, d = setup(servers=[RAN_EDGE], no_cluster=True, cfg={"k8s_leftovers": ("fake-kubeadm",)})
        _script(w.bin / "fake-kubeadm", "exit 0\n")
        self.assertEqual(d.survey("edge1")["kind"], "has-parts")

    def test_the_survey_changes_nothing_on_a_ran_server(self):
        w, d = setup(servers=[RAN_EDGE])
        w.processes("gnb")
        d.survey("edge1")
        changed_nothing(self, w)

    def test_the_api_lists_the_role_and_the_kind(self):
        w, d = setup(servers=[RAN_EDGE])
        code, out = api.route(d, "GET", "/api/ric/servers", {}, {})
        self.assertEqual(code, 200)
        self.assertEqual({s["name"]: s["kind"] for s in out["servers"]}["edge1"], "has-ran")
        code, out = api.route(d, "GET", "/api/ric/targets", {}, {})
        self.assertEqual({s["name"]: s.get("role") for s in out["servers"]}["edge1"], "ran")


class AlreadyOurs(unittest.TestCase):
    def test_a_ric_this_agent_installed_stays_when_a_ran_signal_appears_later_and_only_a_warning_is_said(self):
        w, d = setup("ok")
        with d.use("edge1"):
            self.assertEqual(finish(d, d.deploy()).state, "ok")
        before = (len(w.calls("kubectl")), [m for m in w.markers() if m.startswith(("helm-delete", "namespaces-deleted"))])
        w.processes("gnb")
        with d.use("edge1"):
            rep = d.check()
            self.assertNotEqual(rep["verdict"], "incompatible")
            warn = [p for p in rep["problems"] if p["level"] == "warn" and "RAN on this server" in p["text"]]
            self.assertEqual(len(warn), 1)
            self.assertIn("RAN on this server", warn[0]["text"])
            self.assertFalse([p for p in rep["problems"] if p["level"] == "block"])
            s = d.survey("edge1")
            self.assertEqual(s["kind"], "ours")
            self.assertTrue(any("RAN on this server" in x for x in s["warns"]))
            self.assertEqual(d.state()["phase"], "healthy")
            d.watch_once()
            self.assertEqual(d.state()["phase"], "healthy")
        self.assertEqual([m for m in w.markers() if m.startswith(("helm-delete", "namespaces-deleted"))], before[1], "nothing was removed because of it")


class Validation(unittest.TestCase):
    def test_a_role_is_a_short_word_and_anything_else_is_dropped(self):
        w, d = setup(servers=[{**EDGE, "role": "ran"}, {"name": "e2", "address": "10.1.2.4", "user": "root", "role": "RAN"},
                              {"name": "e3", "address": "10.1.2.5", "user": "root", "role": "ran; rm -rf /"},
                              {"name": "e4", "address": "10.1.2.6", "user": "root", "role": "a" * 21}, {"name": "e5", "address": "10.1.2.7", "user": "root", "role": 5}])
        roles = {t["name"]: t.get("role") for t in d.targets_of.listing()}
        self.assertEqual(roles, {"host": None, "edge1": "ran", "e2": None, "e3": None, "e4": None, "e5": None})
        self.assertEqual(roles["host"], None)

    def test_the_masters_role_field_is_kept(self):
        w, d = setup()

        class R:
            def __init__(self, t): self.t = t
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self): return json.dumps({"targets": self.t}).encode()
        d.cfg.master_url, d.cfg.master_token = "http://master:30890", "tok"
        got = Targets(d.cfg, lambda req, timeout=0: R([{"name": "host", "host": True}, {"name": "seven", "address": "10.5.5.5", "user": "root",
                                                                                      "connected": True, "role": "ran"}])).listing()
        self.assertEqual({t["name"]: t.get("role") for t in got}, {"host": None, "seven": "ran"})

    def test_the_declared_names_are_read_and_a_bad_entry_is_said_and_blocks(self):
        import os
        old = os.environ.get("TOSSI_RIC_RAN_SERVERS")
        try:
            os.environ["TOSSI_RIC_RAN_SERVERS"] = "seven, edge-1 ,Bad Name,-x, host;rm"
            c = Config.from_env()
            self.assertEqual(c.ran_servers, ("seven", "edge-1"))
            self.assertEqual(len(c.ran_servers_bad), 3)
            self.assertTrue(any("TOSSI_RIC_RAN_SERVERS" in p and "Bad Name" in p for p in c.problems()))
            os.environ["TOSSI_RIC_RAN_SERVERS"] = ""
            self.assertEqual(Config.from_env().ran_servers, ())
            self.assertFalse([p for p in Config.from_env().problems() if "RAN" in p])
        finally:
            if old is None:
                os.environ.pop("TOSSI_RIC_RAN_SERVERS", None)
            else:
                os.environ["TOSSI_RIC_RAN_SERVERS"] = old

    def test_a_bad_declared_name_stops_a_deploy_before_anything_changes(self):
        w, d = setup(cfg={"ran_servers_bad": ("Bad Name",)})
        with d.use("edge1"):
            with self.assertRaises(ValueError):
                d.deploy()
        changed_nothing(self, w)


if __name__ == "__main__":
    unittest.main()
