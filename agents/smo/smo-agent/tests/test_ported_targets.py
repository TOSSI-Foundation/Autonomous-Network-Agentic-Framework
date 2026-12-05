# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The PMS configuration and the "never on a RAN server" rule on the servers the agents reach: each is about ONE server, its commands
go over SSH to it, and its state is that server's own."""
import json
import os
import unittest

from smo_agent import api, pms
from smo_agent.config import Config
from tests.fakes import World
from tests.test_agent import finish
from tests.test_pms import ric
from tests.test_remote import EDGE, setup

NAME = "No RAN on this server"
RAN_EDGE = {**EDGE, "role": "ran"}


def check(rep, name=NAME):
    return next(c for c in rep["checks"] if c["name"] == name)


class PmsPerServer(unittest.TestCase):
    def world(self, reg=None, **kw):
        w, d = setup("ok", ric_url="http://ric.test:8102", ric_token="tok", pms_wait_s=60, **kw)
        w.install_pms()
        self.reg = reg if reg is not None else {"rics": []}
        d.http = lambda url, token="", timeout=5: self.reg if "/api/ric/registration" in url else (_ for _ in ()).throw(OSError("not faked"))
        return w, d

    def test_the_pms_of_a_server_is_configured_through_ssh_and_its_state_is_that_servers_own(self):
        w, d = self.world({"rics": [ric()]})
        before = len(w.ssh_calls())
        with d.use("edge1"):
            d._set(a1_rics=["nearrt-ric-m"])                 # the operator chose it for this SMO (A1, never automatic)
            job = finish(d, d.deploy({}))
            st = d.state()
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertGreater(len(w.ssh_calls()), before)
        sent = w.ssh_scripts()                                # what ran ON the server: the write into the PMS pod, the PMS ConfigMaps, the pod restart
        for part in ("base64 -d | kubectl exec -i -n nonrtric", "kubectl patch cm policymanagementservice-application-configmap",
                     "kubectl delete pod policymanagementservice-0", "kubectl get ns kube-system"):
            self.assertIn(part, sent)
        self.assertEqual((st["pms"]["ok"], st["pms_managed"]), (True, ["nearrt-ric-m"]))
        self.assertIn("nearrt-ric-m", {r["name"] for r in w.pms_file()["config"]["ric"]})
        with d.use("host"):                                    # this server was never asked for anything
            h = d.state()
        self.assertEqual((h["phase"], h.get("pms"), h.get("pms_managed")), ("idle", None, None))
        self.assertTrue((d.cfg.state_dir / "targets" / "edge1" / "state.json").exists())

    def test_the_in_cluster_address_is_for_a_ric_in_the_cluster_of_that_server_and_the_kong_one_for_any_other(self):
        w, d = self.world({"rics": [ric(uid="uid-smo"), ric(name="far-ric", uid="uid-other")]})
        with d.use("edge1"):
            d._set(a1_rics=["nearrt-ric-m", "far-ric"])
            finish(d, d.deploy({}))
        urls = {r["name"]: r["baseUrl"] for r in w.pms_file()["config"]["ric"] if r["name"] in ("nearrt-ric-m", "far-ric")}
        self.assertEqual(urls["nearrt-ric-m"], "http://service-ricplt-a1mediator-http.ricplt:10000")
        self.assertEqual(urls["far-ric"], "http://10.1.1.1:32180/a1mediator")

    def test_a_server_where_this_agent_installed_no_smo_is_never_given_a_pms_configuration(self):
        w, d = self.world({"rics": [ric()]})
        before = w.pms_events("restart")
        with d.use("edge1"):
            code, out = api.route(d, "POST", "/api/smo/pms/sync", {}, {})
        self.assertEqual(code, 400)
        self.assertIn("installed no SMO", out["detail"])
        code, out = api.route(d, "POST", "/api/smo/pms/sync", {"target": ["edge1"]}, {})
        self.assertEqual(code, 400)
        self.assertEqual(w.pms_events("restart"), before)
        self.assertEqual(w.pms_file(), World.PMS_BASE)

    def test_the_watcher_gives_the_pms_of_the_server_that_has_an_smo_its_new_rics_and_leaves_the_others(self):
        w, d = self.world({"rics": []})
        with d.use("edge1"):
            d._set(a1_rics=["tossi-nrt-ric"])                # chosen under the new name; the RIC reports the former one
            finish(d, d.deploy({}))
        self.assertEqual(w.pms_file(), World.PMS_BASE)
        self.reg = {"rics": [ric()]}
        d.cfg.pms_sync_min_s = 0
        d.watch_all()
        self.assertIn("nearrt-ric-m", {r["name"] for r in w.pms_file()["config"]["ric"]})
        with d.use("edge1"):
            self.assertEqual(d.state()["pms_managed"], ["nearrt-ric-m"])
        with d.use("host"):
            self.assertEqual(d.state().get("pms_managed"), None)

    def test_the_pms_is_asked_on_the_server_not_from_the_agent(self):
        w, d = self.world({"rics": [ric()]})
        w.set_pods(True)
        (w.fake / "svc.json").write_text(json.dumps({"items": [{"metadata": {"namespace": "nonrtric", "name": "policymanagementservice"},
                                                                "spec": {"type": "NodePort", "ports": [{"port": 8081, "nodePort": 30094}]}}]}))
        w.route(":30094/a1-policy/v2/rics", 200, json.dumps({"rics": [{"ric_id": "nearrt-ric-m", "state": "AVAILABLE", "policytype_ids": []}]}))
        with d.use("edge1"):
            finish(d, d.deploy({}))
            n = len(w.ssh_calls())
            live, why = d.pms.live()
        self.assertEqual(why, "")
        self.assertEqual(live[0]["state"], "AVAILABLE")
        self.assertGreater(len(w.ssh_calls()), n)          # the question went over ssh to the server


class RanRulePerServer(unittest.TestCase):
    def world(self, servers=(RAN_EDGE,), **kw):
        return setup("ok", servers=servers, **kw)

    def assert_nothing_changed(self, w, d):
        self.assertFalse(d.state().get("installed"))
        for marker in ("install", "namespaces-deleted"):
            self.assertEqual(w.ran(marker), 0)
        self.assertFalse(any("clone" in c or "checkout" in c for c in w.calls("git")))

    def test_the_role_ran_of_a_server_is_kept_validated_and_said_as_a_warning(self):
        w, d = self.world()
        self.assertEqual(d.targets_of.listing()[1]["role"], "ran")
        with d.use("edge1"):
            rep = d.check({})
            c = check(rep)
            self.assertFalse(c["ok"])
            self.assertIn("its role is ran", c["found"])
            self.assertNotIn(NAME, " ".join(p["text"] for p in rep["problems"] if p["level"] == "block"))

    def test_a_role_that_could_be_a_shell_word_is_dropped_so_the_server_is_not_declared_by_it(self):
        w, d = self.world(servers=({**EDGE, "role": "ran; rm -rf /"}, {**EDGE, "name": "edge2", "address": "10.1.2.4", "role": "RAN"}))
        self.assertTrue(all("role" not in t for t in d.targets_of.listing()[1:]))

    def test_a_server_named_in_the_setting_is_a_ran_server_and_a_bad_entry_blocks_everything(self):
        w, d = self.world(servers=(EDGE,), ran_servers=("edge1",))
        with d.use("edge1"):
            self.assertIn("TOSSI_SMO_RAN_SERVERS", check(d.check({}))["found"])   # said (a warning)
        w, d = self.world(servers=(EDGE,), ran_servers_bad=("edge 1; rm",))
        with d.use("edge1"):
            rep = d.check({})
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertTrue(any(c["name"] == "Settings" and not c["ok"] for c in rep["checks"]))

    def test_the_env_setting_is_read_and_a_name_that_is_not_a_name_is_kept_to_be_said(self):
        os.environ["TOSSI_SMO_RAN_SERVERS"] = "ran-a, ran-b ,Bad Name;x"
        try:
            c = Config.from_env()
        finally:
            del os.environ["TOSSI_SMO_RAN_SERVERS"]
        self.assertEqual(c.ran_servers, ("ran-a", "ran-b"))
        self.assertEqual(len(c.ran_servers_bad), 1)

    def test_the_survey_says_has_ran_allows_it_never_recommends_it_and_changes_nothing(self):
        w, d = self.world()
        s = d.survey("edge1")
        self.assertEqual((s["kind"], s["fits"], s["recommended"]), ("has-ran", True, False))   # fits, never recommended
        self.assertIn("can go here too", s["summary"])
        self.assertFalse(any(NAME in b for b in s["blocks"]))
        self.assertEqual(w.ran("install"), 0)
        self.assertEqual(w.calls("helm"), [c for c in w.calls("helm") if "install" not in c and "upgrade" not in c])

    def test_has_ran_comes_before_the_cluster_kinds_but_not_before_unreachable_or_no_sudo(self):
        w, d = self.world()
        self.assertEqual(d.survey("edge1")["kind"], "has-ran")
        w2, d2 = self.world()
        (w2.fake / "ssh_fail").write_text("ssh: connect to host 10.1.2.3 port 22: No route to host\n")
        self.assertEqual(d2.survey("edge1")["kind"], "unreachable")

    def test_an_smo_this_agent_installed_stays_ours_and_gets_a_warning_not_a_removal(self):
        w, d = self.world(servers=(EDGE,))
        with d.use("edge1"):
            finish(d, d.deploy({}))
            self.assertEqual(d.state()["phase"], "healthy")
        w.run_process("gnb")                                    # a gNB starts there later
        s = d.survey("edge1")
        self.assertEqual(s["kind"], "ours")
        with d.use("edge1"):
            rep = d.check({})
            self.assertFalse(check(rep)["ok"])
            self.assertFalse(any(NAME in p["text"] for p in rep["problems"] if p["level"] == "block"))
            self.assertTrue(any(NAME in p["text"] for p in rep["problems"] if p["level"] == "warn"))
            self.assertEqual(d.state()["phase"], "healthy")      # nothing was removed

    def test_the_operators_own_declaration_is_about_this_server_only(self):
        w, d = self.world(servers=(EDGE,), is_ran=True)
        with d.use("host"):
            self.assertIn("TOSSI_SMO_IS_RAN", check(d.check({}))["found"])
        with d.use("edge1"):
            self.assertEqual(check(d.check({}))["found"], "none")

    def test_the_signals_are_looked_for_on_the_server_over_ssh(self):
        w, d = self.world(servers=(EDGE,))
        w.run_process("gnb")
        before = len(w.ssh_calls())
        with d.use("edge1"):
            c = check(d.check({}))
        self.assertFalse(c["ok"])
        self.assertIn("a gNB process runs", c["found"])
        self.assertGreater(len(w.ssh_calls()), before)


class HubPerServer(unittest.TestCase):
    """The images of the SMO come from our Docker Hub on every server: the check asks the hub FROM that server, a missing image stops a
    deploy there before anything is changed, and the patch and the flavour files are written on that server."""

    def test_the_hub_is_asked_from_the_server_over_ssh(self):
        w, d = setup("ok")
        n = len(w.ssh_calls())
        with d.use("edge1"):
            rep = d.check({})
        self.assertEqual(next(c for c in rep["checks"] if c["name"].startswith("Images on Docker Hub"))["found"], "all there")
        self.assertGreater(len(w.ssh_calls()), n)
        sent = w.ssh_scripts()                                               # the lookup itself (a token for the repositories, a manifest per image) is inside it
        self.assertIn("auth.docker.io/token?service=registry.docker.io&scope=repository:tossifoundation/", sent)
        self.assertIn("/manifests/$tag", sent)

    def test_a_missing_image_stops_a_deploy_on_a_server_and_changes_nothing_there(self):
        w, d = setup("ok")
        (w.fake / "hub-private").write_text("tossifoundation/sdnc-image:2.6.1\n")      # not pushed yet: the real hub answers 401
        with d.use("edge1"):
            job = finish(d, d.deploy({}))
            st = d.state()
        self.assertEqual(job.state, "failed")
        self.assertIn("tossifoundation/sdnc-image:2.6.1", job.log_path.read_text())
        self.assertFalse(st.get("installed"))
        self.assertEqual(w.ran("install"), 0)
        self.assertFalse(any("clone" in c or "checkout" in c or "apply" in c for c in w.calls("git")))
        self.assertNotIn("base64 -d > '/", "".join(l for l in w.ssh_scripts().splitlines() if ".hub.patch" in l))     # not even the patch was written there

    def test_the_patch_and_the_flavour_are_written_and_applied_on_the_server(self):
        w, d = setup("ok")
        with d.use("edge1"):
            job = finish(d, d.deploy({}))
            st = d.state()
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        sent = w.ssh_scripts()
        import re
        self.assertTrue(re.search(r"base64 -d > '?[^ ']*\.hub\.patch", sent), "the patch is written on the server, through its runner")
        self.assertIn("apply --check", sent)
        self.assertIn("oran-flavour-config.yaml", sent)
        self.assertEqual(st["hub_patch"], {"hub": "tossifoundation", "v": 2})
        with d.use("host"):
            self.assertNotIn("hub_patch", d.state())                           # this server's own state was not touched


if __name__ == "__main__":
    unittest.main()
