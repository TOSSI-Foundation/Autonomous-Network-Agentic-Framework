# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SMO MAY share a server with the RAN, with a warning (operator 2026-11-29: everything may run on one server): every deploy checks, read-only, before anything changes."""
import os
import unittest

from smo_agent import components
from smo_agent.config import Config
from smo_agent.engine import Deployer
from tests.fakes import World
from tests.test_agent import deployer, finish

NAME = "No RAN on this server"


def ran(rep):
    return next(c for c in rep["checks"] if c["name"] == NAME)


class Base(unittest.TestCase):
    def world(self, **kw):
        w = World("ok")
        os.environ.update(w.env)
        return w, deployer(w, **kw)


class Signals(Base):
    def blocked(self, w, d, why):
        rep = d.check({})
        c = ran(rep)
        self.assertFalse(c["ok"])
        self.assertIn(why, c["found"])
        self.assertNotIn(NAME, " ".join(p["text"] for p in rep["problems"] if p["level"] == "block"))   # never a block
        self.assertIn(NAME, " ".join(p["text"] for p in rep["problems"] if p["level"] == "warn"))      # said as a warning
        self.assertIn("Allowed", c["fix"])

    def allowed(self, d):
        c = ran(d.check({}))
        self.assertTrue(c["ok"], c["found"])
        self.assertEqual(c["found"], "none")

    def test_a_gnb_process_is_a_ran_server(self):
        w, d = self.world()
        w.run_process("gnb")
        self.blocked(w, d, "a gNB process runs")

    def test_a_running_ran_release_is_a_ran_server(self):
        w, d = self.world()
        w.helm_releases("tossi-ptp-0.1.0")
        w.running_pods("default", "tossi-ptp-7d9f8-abcde")
        self.blocked(w, d, "the RAN is running: Helm release tossi-ptp (tossi-ptp), 1 pod running")

    def test_a_ran_chart_that_runs_no_pod_is_not_a_ran_server(self):
        w, d = self.world()
        w.helm_releases("tossi-ran-cu-0.1.0", "tossi-ran-du-0.1.0")
        w.running_pods("default", "tossi-ran-cu-0", phase="Pending")       # not running yet
        w.running_pods("other", "tossi-ran-du-0")                          # another namespace's pod of the same name
        self.allowed(d)

    def test_every_ran_chart_counts(self):
        for chart in ("tossi-ran-0.1.0", "tossi-ran-du-0.1.0", "tossi-ran-ru-emulator-0.1.0", "tossi-ran-cu-1.2.3", "tossi-ran-rfsim-testbed-0.1.0", "oai-nrue-rfsim-0.1.0", "srsue-zmq-0.1.0", "isac-node-0.2.0", "leo-tracker-0.1.0"):
            w, d = self.world()
            w.helm_releases(chart)
            w.running_pods("default", chart.rsplit("-", 1)[0] + "-0")
            self.assertFalse(ran(d.check({}))["ok"], chart)

    def test_the_agents_that_manage_the_ran_are_not_the_ran(self):
        # the platform host: the RAN deploy agent, the NMS's RAN agents, TossiANAF's cu/du agent templates, the O1 namespace
        w, d = self.world()
        w.install_unit("tossi-ran-deploy.service")
        w.namespaces("tossi-o1", "kube-system", "tossi-nms", "tossi-anaf")
        w.deployments(("tossi-nms", "ran-agents"), ("tossi-nms", "ran-live"), ("tossi-anaf", "cu-agent"), ("tossi-anaf", "du-agent"))
        self.allowed(d)

    def test_the_operators_declaration_is_a_ran_server(self):
        w, d = self.world(is_ran=True)
        self.blocked(w, d, "TOSSI_SMO_IS_RAN=1")
        self.assertTrue(Config.from_env().is_ran is False)
        os.environ["TOSSI_SMO_IS_RAN"] = "1"
        try:
            self.assertTrue(Config.from_env().is_ran)
        finally:
            del os.environ["TOSSI_SMO_IS_RAN"]

    def test_all_the_signals_are_said_together(self):
        w, d = self.world(is_ran=True)
        w.run_process("gnb")
        w.helm_releases("tossi-ran-du-0.1.0")
        w.running_pods("default", "tossi-ran-du-0")
        found = ran(d.check({}))["found"]
        for part in ("TOSSI_SMO_IS_RAN", "gNB", "tossi-ran-du"):
            self.assertIn(part, found)

    def test_a_probe_that_cannot_run_is_no_signal_never_a_ran(self):
        w, d = self.world()
        for t in ("systemctl", "ps"):                       # the tool is missing: the fake answers like a shell without it
            (w.bin / t).write_text("#!/bin/bash\nexit 127\n")
        (w.bin / "helm").write_text('#!/bin/bash\n[ "$1" = version ] && echo v3.12.3\nexit 127\n')
        self.assertTrue(ran(d.check({}))["ok"])

    def test_a_cluster_that_does_not_answer_leaves_the_host_signals_only(self):
        w = World("ok", no_cluster=True)
        os.environ.update(w.env)
        d = deployer(w)
        w.run_process("gnb")
        self.assertFalse(ran(d.check({}, install_k8s=True))["ok"])


class NotRan(Base):
    def test_this_server_with_the_smo_and_the_ric_beside_the_agents_is_not_a_ran_server(self):
        # what the SMO + RIC server really runs: the O1 agent, the RIC and SMO deploy agents, netopeer2, the core's deploy agent, the RIC's namespaces
        w, d = self.world()
        for u in ("tossi-o1-agent.service", "tossi-ric-deploy.service", "tossi-smo-deploy.service", "tossi-smo-ops.service", "tossi-deploy.service"):
            w.install_unit(u)
        w.run_process("netopeer2-serve")
        w.run_process("python3")
        w.namespaces("kube-system", "ricplt", "ricinfra", "ricxapp", "openebs")
        w.deployments(("ricplt", "deployment-ricplt-a1mediator"), ("tossi-anaf", "master-agent"), ("tossi-anaf", "toolgateway"))
        w.helm_releases("r4-a1mediator-3.0.0", "openebs-4.3.0")
        rep = d.check({})
        self.assertTrue(ran(rep)["ok"])
        self.assertEqual(ran(rep)["found"], "none")
        self.assertEqual(rep["verdict"], "ready")

    def test_an_smo_beside_a_ric_is_allowed_and_deploys(self):
        w, d = self.world()
        w.namespaces("ricplt", "ricinfra", "ricxapp")
        w.helm_releases("r4-infrastructure-3.0.0", "r4-e2term-3.0.0")
        job = d.deploy({})
        finish(d, job)
        self.assertEqual(job.state, "ok", job.log_path.read_text()[-600:])


class Blocked(Base):
    def test_a_deploy_on_a_ran_server_is_not_refused_for_the_ran(self):
        w, d = self.world()
        w.run_process("gnb")
        rep = d.check({})
        self.assertFalse(ran(rep)["ok"])                                              # the RAN is said
        self.assertNotIn(NAME, " ".join(p["text"] for p in rep["problems"] if p["level"] == "block"))


class Owned(Base):
    def test_an_smo_the_agent_installed_gets_a_warning_never_a_block_and_is_never_removed(self):
        w, d = self.world()
        finish(d, d.deploy({}))
        self.assertEqual(d.state()["phase"], "healthy")
        w.run_process("gnb")                                    # a RAN appears on the SMO's server later
        rep = d.check({})
        self.assertFalse(ran(rep)["ok"])
        self.assertNotEqual(rep["verdict"], "incompatible")
        self.assertIn(NAME, " ".join(p["text"] for p in rep["problems"] if p["level"] == "warn"))
        self.assertFalse(any(p["level"] == "block" and NAME in p["text"] for p in rep["problems"]))
        before = len(w.calls("kubectl"))
        d.watch_once()
        self.assertEqual(d.state()["phase"], "healthy")                                    # watching never repairs, never removes
        self.assertFalse(any(c.startswith(("delete", "uninstall")) for c in w.calls("kubectl")[before:]))
        self.assertTrue(d.state()["installed"])
