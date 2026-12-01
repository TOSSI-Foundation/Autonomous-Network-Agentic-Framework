# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The PMS configuration the agent makes (pms.py): the chart's own list kept, the RICs of the RIC agent added, the PMS restarted once."""
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from smo_agent import api, pms
from tests.test_agent import Base, deployer, finish
from tests.fakes import World

ADAPTER = pms.ADAPTER


def ric(name="nearrt-ric-m", uid="uid-smo", available=True, **kw):
    return {"name": name, "phase": "healthy" if available else "failing", "available": available, "release": "m-release", "sha": "d9298b0",
            "cluster_uid": uid, "cluster_server": "https://10.9.9.9:6443",
            "a1": {"in_cluster_url": "http://service-ricplt-a1mediator-http.ricplt:10000", "external_url": "http://10.1.1.1:32180/a1mediator",
                   "adapter_class": ADAPTER}, "ports": {"kong_http": 32180}, **kw}


class Case(Base):
    """A world with the PMS the chart installs, and a RIC agent that answers what `self.reg` holds."""

    def setUp(self):
        self.reg = {"rics": []}
        self.asked = []

    def pms_world(self, with_agent=True, install=True, scenario="ok"):
        w = World(scenario)
        if install:
            w.install_pms()
        d = deployer(w, ric_url="http://ric.test:8102" if with_agent else "", ric_token="tok", pms_wait_s=60)

        def http(url, token="", timeout=5):
            self.asked.append((url, token))
            if "/api/ric/registration" in url:
                if self.reg is None:
                    raise OSError("connection refused")
                return self.reg
            raise OSError("not faked")
        d.http = http
        return w, d

    def deployed(self, **kw):
        w, d = self.pms_world(**kw)
        # A1 is the operator's choice (2026-11-26): the RICs this test registers are chosen for the SMO, as an operator would
        d._set(a1_rics=[r.get("name") for r in (getattr(self, "reg", None) or {}).get("rics") or [] if isinstance(r, dict)])
        job = finish(d, d.deploy({}))
        return w, d, job

    def rics(self, w):
        return {r["name"]: r for r in w.pms_file()["config"]["ric"]}


class Structural(Case):
    def test_the_deploy_makes_the_pms_read_a_file_that_is_there_and_restarts_it_once(self):
        w, d, job = self.deployed()
        log = job.log_path.read_text()
        self.assertEqual(job.state, "ok", log)
        self.assertIn("Configure PMS", [s["label"] for s in job.steps])
        self.assertIn("Restart the PMS once", [s["label"] for s in job.steps])
        self.assertEqual(w.pms_events("restart"), 1)
        # application.yml reads the file on the volume, and nothing else in it changed
        yml = w.pms_cm("application")["application.yml"]
        self.assertIn("filepath: /var/policy-management-service/application_configuration.json", yml)
        self.assertIn("database-enabled: false", yml)
        self.assertNotIn("/opt/app/policy-agent/data", yml)
        # the file on the pod and the data ConfigMap (for a fresh volume) hold the same
        self.assertEqual(json.loads(w.pms_cm("data")["application_configuration.json"]), w.pms_file())
        self.assertEqual(w.pms_file(), World.PMS_BASE)                     # no RIC agent here: the chart's own list, as it was
        st = d.state()
        self.assertEqual((st["phase"], st["pms"]["ok"], st["pms"]["restarted"], st["pms_managed"]), ("healthy", True, True, []))

    def test_a_second_run_changes_nothing_and_restarts_nothing(self):
        w, d, job = self.deployed()
        writes, patches = w.pms_events("write"), w.pms_events("patch")
        rec = d.pms.sync()
        self.assertTrue(rec["ok"])
        self.assertEqual((w.pms_events("restart"), w.pms_events("write"), w.pms_events("patch")), (1, writes, patches))
        # the operator's "sync now" writes the file again (it may have been lost) but never restarts the pod
        j = finish(d, d.pms_sync())
        self.assertEqual(j.state, "ok", j.log_path.read_text())
        self.assertEqual(j.action, "pms-sync")
        self.assertEqual(w.pms_events("restart"), 1)
        self.assertGreater(w.pms_events("write"), writes)

    def test_the_chart_s_own_list_is_kept_in_the_state_and_in_the_configmap(self):
        w, d, _ = self.deployed()
        self.assertEqual(d.state()["pms_base"], World.PMS_BASE)
        self.assertEqual(json.loads(w.pms_cm("data")[pms.BASE_KEY]), World.PMS_BASE)

    def test_the_pms_gets_time_to_be_ready_after_its_restart_and_a_pod_that_never_is_said(self):
        w, d = self.pms_world()
        w.set_pods(True)
        (w.fake / "notready").write_text("3")
        d._set(installed=True, phase="healthy", selection={"pms": True})
        rec = d.pms.sync()
        self.assertTrue(rec["ok"], rec)
        self.assertEqual(w.pms_events("restart"), 1)
        w2, d2 = self.pms_world()
        d2.cfg.pms_wait_s = 0
        (w2.fake / "notready").write_text("99")
        d2._set(installed=True, phase="healthy", selection={"pms": True})
        rec = d2.pms.sync()
        self.assertFalse(rec["ok"])
        self.assertIn("not ready", rec["error"])
        self.assertFalse(d2.state().get("pms_applied"))                      # not applied: the next try does it again

    def test_a_pms_that_is_not_there_is_said_and_the_deploy_still_succeeds(self):
        w, d, job = self.deployed(install=False)
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertEqual(d.state()["phase"], "healthy")                      # the SMO itself is up
        self.assertIn("!!", job.log_path.read_text())
        st = d.state()
        self.assertFalse(st["pms"]["ok"])
        self.assertIn("not installed", st["pms"]["error"])
        self.assertEqual(w.pms_events("restart"), 0)

    def test_a_pod_that_cannot_be_written_to_is_said_and_the_deploy_still_succeeds(self):
        w, d = self.pms_world()
        (w.fake / "exec-fails").write_text("")
        job = finish(d, d.deploy({}))
        self.assertEqual((job.state, d.state()["phase"]), ("ok", "healthy"))
        self.assertFalse(d.state()["pms"]["ok"])
        self.assertIn("could not be written", d.state()["pms"]["error"])
        self.assertEqual(w.pms_events("restart"), 0)                         # nothing restarted over a file that was not written

    def test_a_choice_without_the_pms_leaves_its_configuration_alone(self):
        w, d = self.pms_world()
        job = finish(d, d.deploy({"pms": False}))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertNotIn("Configure PMS", [s["label"] for s in job.steps])
        self.assertEqual(w.pms_events("patch") + w.pms_events("write") + w.pms_events("restart"), 0)

    def test_an_smo_this_agent_did_not_install_is_never_touched(self):
        w, d = self.pms_world()
        with self.assertRaises(ValueError):
            d.pms.sync()
        with self.assertRaises(ValueError):
            d.pms_sync()
        d._set(installed=False, phase="healthy")
        self.assertEqual(d.watch_once(), "healthy")
        self.assertEqual(w.pms_events("patch") + w.pms_events("write") + w.pms_events("restart"), 0)

    def test_a_fresh_deploy_forgets_the_failed_pods_and_the_keep_it_of_the_install_before(self):
        w, d = self.pms_world()
        d._set(problems=[{"name": "old-pod", "why": "Evicted"}], accepted=True, pms_applied="old", pms_base={"config": {"ric": []}})
        job = finish(d, d.deploy({}))
        st = d.state()
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertEqual((st["problems"], st["accepted"]), ([], False))
        self.assertEqual(st["pms_base"], World.PMS_BASE)                     # the new install's own, not the old one's


class Rics(Case):
    def test_a_ric_of_the_same_cluster_is_reached_inside_it_with_the_adapter_and_no_controller(self):
        self.reg = {"rics": [ric()]}
        w, d, job = self.deployed()
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        r = self.rics(w)
        self.assertEqual(sorted(r), ["nearrt-ric-m", "ric1", "ric2"])         # the chart's simulators are kept
        e = r["nearrt-ric-m"]
        self.assertEqual(e["baseUrl"], "http://service-ricplt-a1mediator-http.ricplt:10000")
        self.assertEqual(e["customAdapterClass"], ADAPTER)
        self.assertNotIn("controller", e)
        self.assertEqual(r["ric1"], World.PMS_BASE["config"]["ric"][0])       # a chart entry is exactly what it was
        self.assertEqual(w.pms_file()["config"]["controller"], World.PMS_BASE["config"]["controller"])
        self.assertEqual(d.state()["pms_managed"], ["nearrt-ric-m"])
        self.assertEqual(d.state()["pms"]["rics"][0]["base_url"], e["baseUrl"])
        self.assertEqual(self.asked[0], ("http://ric.test:8102/api/ric/registration", "tok"))     # asked with the token

    def test_a_ric_of_another_cluster_is_reached_by_its_external_address(self):
        self.reg = {"rics": [ric(uid="uid-somewhere-else")]}
        w, d, _ = self.deployed()
        self.assertEqual(self.rics(w)["nearrt-ric-m"]["baseUrl"], "http://10.1.1.1:32180/a1mediator")

    def test_a_ric_that_is_not_available_or_has_a_bad_name_is_left_out(self):
        self.reg = {"rics": [ric("down-one", available=False), ric("Bad Name"), ric("no-address", a1={"adapter_class": ADAPTER}), ric("ok-one")]}
        w, d, _ = self.deployed()
        self.assertEqual(sorted(self.rics(w)), ["ok-one", "ric1", "ric2"])
        self.assertEqual(len(d.state()["pms"]["left_out"]), 3)

    def test_the_agent_never_edits_an_entry_of_the_chart(self):
        self.reg = {"rics": [ric("ric1")]}                                    # the chart has a RIC of that name
        w, d, _ = self.deployed()
        self.assertEqual(self.rics(w)["ric1"], World.PMS_BASE["config"]["ric"][0])
        self.assertEqual((d.state()["pms_managed"], d.state()["pms"]["conflicts"]), ([], ["ric1"]))

    def test_a_ric_that_goes_away_is_removed_and_only_the_agents_own_entry(self):
        self.reg = {"rics": [ric()]}
        w, d, _ = self.deployed()
        t = [d.state()["pms_synced_at"]]
        d.clock = lambda: t[0]
        self.reg = {"rics": [ric(available=False)]}
        t[0] += 61
        d.watch_once()
        self.assertEqual(sorted(self.rics(w)), ["ric1", "ric2"])              # the agent's own entry is gone, the chart's stay
        self.assertEqual(d.state()["pms_managed"], [])
        self.assertEqual(w.pms_events("restart"), 1)                          # a change of the list never restarts the PMS

    def test_the_watch_syncs_only_on_a_change_and_at_most_once_a_minute(self):
        self.reg = {"rics": [ric()]}
        w, d, _ = self.deployed()
        t = [d.state()["pms_synced_at"]]
        d.clock = lambda: t[0]
        writes = w.pms_events("write")
        for _ in range(3):
            t[0] += 61
            d.watch_once()                                                   # nothing changed: nothing written
        self.assertEqual(w.pms_events("write"), writes)
        self.reg = {"rics": [ric(), ric("second-ric", uid="elsewhere")]}
        d._set(a1_rics=["nearrt-ric-m", "second-ric"])   # the operator chooses the new RIC for this SMO
        t[0] += 61
        d.watch_once()                                                       # a change: written
        self.assertEqual(w.pms_events("write"), writes + 1)
        self.reg = {"rics": [ric(), ric("second-ric", uid="elsewhere"), ric("third-ric", uid="elsewhere")]}
        d._set(a1_rics=["nearrt-ric-m", "second-ric", "third-ric"])
        t[0] += 10
        d.watch_once()
        self.assertEqual(w.pms_events("write"), writes + 1)                   # another change, but a sync was made a moment ago
        t[0] += 61
        d.watch_once()
        self.assertEqual(w.pms_events("write"), writes + 2)
        self.assertEqual(sorted(self.rics(w)), ["nearrt-ric-m", "ric1", "ric2", "second-ric", "third-ric"])
        self.assertEqual(w.pms_events("restart"), 1)

    def test_a_ric_agent_that_is_down_changes_nothing_that_was_applied(self):
        self.reg = {"rics": [ric()]}
        w, d, _ = self.deployed()
        self.reg = None                                                      # the RIC agent stops answering
        rec = d.pms.sync(force=True)
        self.assertFalse(rec["ok"])
        self.assertIn("RIC agent could not be asked", rec["error"])
        self.assertIn("nearrt-ric-m", self.rics(w))                          # the RIC applied last time stays
        self.assertEqual(w.pms_events("restart"), 1)

    def test_a_ric_agent_that_is_down_at_deploy_time_is_not_a_failed_deploy(self):
        self.reg = None
        w, d, job = self.deployed()
        self.assertEqual((job.state, d.state()["phase"]), ("ok", "healthy"))
        self.assertEqual(w.pms_file(), World.PMS_BASE)                       # the structural fix is made anyway
        self.assertIn("RIC agent could not be asked", d.state()["pms"]["error"])
        self.reg = {"rics": [ric()]}                                         # and it comes up later: the watch adds the RIC
        d._set(a1_rics=["nearrt-ric-m"])                                     # once the operator chose it for this SMO
        d.clock = lambda: 1e12
        d.watch_once()
        self.assertIn("nearrt-ric-m", self.rics(w))
        self.assertEqual(w.pms_events("restart"), 1)

    def test_with_no_ric_agent_set_only_the_structural_fix_runs(self):
        w, d, job = self.deployed(with_agent=False)
        self.assertEqual(self.asked, [])
        self.assertEqual(w.pms_file(), World.PMS_BASE)
        self.assertFalse(d.pms_status()["ric_agent"])

    def test_the_chart_s_list_is_still_the_base_when_the_state_was_lost(self):
        self.reg = {"rics": [ric()]}
        w, d, _ = self.deployed()
        d._set(pms_base=None, pms_applied="", pms_entries=[], pms_managed=[])            # the agent's state is gone, the ConfigMap is not
        rec = d.pms.sync(force=True)
        self.assertTrue(rec["ok"], rec)
        self.assertEqual(sorted(self.rics(w)), ["nearrt-ric-m", "ric1", "ric2"])           # no second copy of the RIC in the base
        self.assertEqual(d.state()["pms_base"], World.PMS_BASE)

    def test_the_api_shows_what_was_made_and_what_the_pms_says(self):
        self.reg = {"rics": [ric()]}
        w, d, _ = self.deployed()
        (w.fake / "svc.json").write_text(json.dumps({"items": [{"metadata": {"namespace": "nonrtric", "name": "policymanagementservice"},
                                                                "spec": {"type": "NodePort", "ports": [{"port": 8081, "nodePort": 30094}]}}]}))
        # the PMS is asked ON the target (curl through its runner), never from the agent's own server
        w.route(":30094/a1-policy/v2/rics", 200, json.dumps({"rics": [{"ric_id": "nearrt-ric-m", "state": "AVAILABLE", "policytype_ids": ["999001"]}]}))
        code, out = api.route(d, "GET", "/api/smo/pms", {}, {})
        self.assertEqual(code, 200)
        self.assertEqual((out["managed"], out["synced"], out["ric_agent"]), (["nearrt-ric-m"], True, True))
        self.assertEqual(out["live"], [{"ric_id": "nearrt-ric-m", "state": "AVAILABLE", "policytype_ids": ["999001"]}])
        code, job = api.route(d, "POST", "/api/smo/pms/sync", {}, {"user": "admin"})
        self.assertEqual((code, job["action"]), (200, "pms-sync"))
        finish(d, d.jobs[0])
        self.assertEqual(d.jobs[0].state, "ok")
        self.assertEqual(d.state()["phase"], "healthy")                      # a sync never changes what the SMO is
        self.assertIn("pms", d.status())

    def test_the_api_refuses_a_sync_where_this_agent_installed_nothing(self):
        w, d = self.pms_world()
        self.assertEqual(api.route(d, "POST", "/api/smo/pms/sync", {}, {})[0], 400)
        code, out = api.route(d, "GET", "/api/smo/pms", {}, {})
        self.assertEqual((code, out["live"]), (200, None))


class Wire(unittest.TestCase):
    """The RIC agent is asked over HTTP with the bearer token (stdlib), and a closed port is an error that is said, not a crash."""

    def test_http_json_sends_the_token_and_reads_the_document(self):
        seen = {}

        class H(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                seen["auth"], seen["path"] = self.headers.get("Authorization"), self.path
                body = json.dumps({"rics": []}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            self.assertEqual(pms.http_json(f"http://127.0.0.1:{srv.server_address[1]}/api/ric/registration", "tok"), {"rics": []})
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(seen, {"auth": "Bearer tok", "path": "/api/ric/registration"})
        with self.assertRaises(OSError):
            pms.http_json("http://127.0.0.1:1/api/ric/registration", "tok", 2)

    def test_application_yml_is_fixed_once_and_a_file_without_the_line_is_refused(self):
        new, changed = pms.fix_yml(World.PMS_YML)
        self.assertTrue(changed)
        self.assertEqual(pms.fix_yml(new), (new, False))
        with self.assertRaises(pms.PmsError):
            pms.fix_yml("app:\n  x: 1\n")


if __name__ == "__main__":
    unittest.main()


class Rename(unittest.TestCase):
    def test_the_former_default_name_and_the_new_one_are_the_same_ric(self):
        from smo_agent import pms
        self.assertEqual(pms.ric_key("nearrt-ric-m"), "tossi-nrt-ric")
        self.assertEqual(pms.ric_key("nearrt-ric-m-edge1"), "tossi-nrt-ric-edge1")
        self.assertEqual(pms.ric_key("tossi-nrt-ric"), "tossi-nrt-ric")
        self.assertEqual(pms.ric_key("nearrt-ric-mx"), "nearrt-ric-mx")              # another name is left alone
        self.assertEqual(pms.ric_key("ric1"), "ric1")
