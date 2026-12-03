# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The O1 integration agent against a fake world: every failure the agent must explain is a scenario here."""
from __future__ import annotations

import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from o1_agent import api, diagnose, hops, manifests, wsprobe
from o1_agent.config import Config
from o1_agent.engine import Busy, Integrator
from tests.fakes import FakeWorld

KUBECONFIG = """apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://192.168.1.117:6443", insecure-skip-tls-verify: true}}]
users: [{name: u, user: {token: abcdefghijklmnopqrstuvwxyz0123456789}}]
contexts: [{name: x, context: {cluster: c, user: u, namespace: tossi-o1}}]
current-context: x
"""
RAN = {"name": "ran1", "node_ip": "192.168.1.117", "ws_host": "192.168.1.117", "ws_port": 8001, "kubeconfig": KUBECONFIG}


def agent(**cfg) -> tuple[Integrator, FakeWorld]:
    tmp = tempfile.mkdtemp(prefix="o1agent-")
    c = Config(state_dir=Path(tmp), ves_host="192.168.1.114", sdnc_password="pw", **cfg)
    fw = FakeWorld()
    return Integrator(c, fw, sleep=fw.sleep, clock=fw.clock), fw


def deployed(d: Integrator, name: str = "ran1") -> dict:
    d.deploy(name)
    d.join()
    return d.status(name)


def hop(st: dict, id_: str) -> dict:
    return next(h for h in st["hops"] if h["id"] == id_)


class Happy(unittest.TestCase):
    def test_deploy_connects_the_ran_and_every_check_passes(self):
        d, fw = agent()
        d.add_ran(RAN)
        st = deployed(d)
        self.assertEqual(st["phase"], "healthy", st["reason"])
        self.assertEqual([h["state"] for h in st["hops"] if h["id"] != "pm"], ["ok"] * 6)
        self.assertEqual(hop(st, "pm")["state"], "warn")          # no consumer named: a warning, not a fault
        self.assertEqual(fw._node_status(), "connected")
        self.assertEqual(fw.policy, 0, "the test change is put back")
        self.assertEqual(len(st["attempts"]), 1)
        self.assertTrue(st["healthy_once"])
        self.assertIn("no PM consumer", st["reason"])

    def test_deploy_job_has_its_steps_in_order(self):
        d, fw = agent()
        d.add_ran(RAN)
        d.deploy("ran1")
        d.join()
        labels = [s["label"].split(":")[0] for s in d.jobs[0].steps]
        self.assertEqual(labels, ["Check", "Attempt 1 of 2", "Apply", "Start", "Adapter", "Register in SDNC", "PM", "Verify"])
        self.assertEqual(d.jobs[0].state, "ok")

    def test_pm_consumer_named_is_set_and_delivering(self):
        d, fw = agent()
        d.add_ran({**RAN, "pm_target": "http://192.168.1.50:8080/pm"})
        st = deployed(d)
        self.assertEqual(st["phase"], "healthy", st["reason"])
        self.assertEqual(hop(st, "pm")["state"], "ok")
        self.assertEqual(fw.job["administrativeState"], "UNLOCKED")
        self.assertEqual(fw.job["streamTarget"], "http://192.168.1.50:8080/pm")

    def test_pm_consumer_set_later_is_applied_at_once(self):
        d, fw = agent()
        d.add_ran(RAN)
        deployed(d)
        out = d.set_pm_target("ran1", "http://192.168.1.50:8080/pm")
        self.assertTrue(out["applied"]["ok"])
        self.assertEqual(fw.job["administrativeState"], "UNLOCKED")
        fw.sleep(5)
        self.assertEqual(hop(d.verify("ran1", deep=False), "pm")["state"], "ok")
        d.set_pm_target("ran1", "")
        self.assertEqual(fw.job["administrativeState"], "LOCKED")

    def test_manifests_are_what_the_design_says(self):
        d, fw = agent()
        d.add_ran(RAN)
        deployed(d)
        dep, svc = fw.manifests
        spec = dep["spec"]["template"]["spec"]
        self.assertEqual(spec["securityContext"]["sysctls"][0]["name"], "net.ipv4.ip_unprivileged_port_start")
        cmd = spec["containers"][1]["command"]
        self.assertIn("--no_restart", cmd)
        self.assertIn("--registration", cmd)
        self.assertEqual(cmd[cmd.index("--ves_scheme") + 1], "http")
        self.assertEqual(cmd[cmd.index("--health_port") + 1], "5100")
        self.assertTrue(spec["containers"][0]["image"].endswith("0.1.0-c3e17d3"))
        self.assertEqual(svc["spec"]["ports"][0]["nodePort"], 30830)


class RanIsNotRunning(unittest.TestCase):
    def test_gnb_down_is_a_blocker_and_nothing_is_touched(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.gnb_up = False
        st = deployed(d)
        self.assertEqual(st["phase"], "failing")
        self.assertIn("gNB", st["reason"])
        self.assertIn("remote_control", st["fix"])
        self.assertFalse([c for c in fw.calls if c.startswith("kubectl apply")], "a blocker must stop before anything is changed")
        self.assertIsNone(fw.node)

    def test_zmq_without_ue_is_explained(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.gnb_up, fw.gnb_stage, fw.gnb_reason = False, "metrics", "the gNB answered but sent no metrics"
        st = deployed(d)
        self.assertIn("ru_dummy", st["fix"] + st["reason"])

    def test_check_reports_found_against_expected_and_changes_nothing(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.gnb_up = False
        r = d.check("ran1")
        self.assertFalse(r["ok"])
        self.assertEqual(r["blockers"], ["gnb"])
        self.assertTrue(all("expected" in c and "found" in c for c in r["checks"]))
        self.assertFalse([c for c in fw.calls if c.startswith("kubectl apply")])


class FailuresTheAdminFixes(unittest.TestCase):
    def test_image_missing_is_reported_at_once_without_healing(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.image_error = "manifest unknown"
        st = deployed(d)
        self.assertEqual(st["phase"], "failing")
        self.assertEqual(len(st["attempts"]), 1, "an image that does not exist is not healed by trying again")
        self.assertEqual(fw.deleted_pods, 0)
        self.assertIn("does not exist", st["attempts"][0]["problem"]["cause"])
        self.assertEqual(st["attempts"][0]["problem"]["who"], "admin")

    def test_sdnc_login_refused_is_a_blocker_that_names_the_setting(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.sdnc_status = 401
        st = deployed(d)
        self.assertEqual(st["phase"], "failing")
        self.assertIn("TOSSI_O1_SDNC_PASSWORD", st["fix"])

    def test_missing_permissions_are_named(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.rbac_deny = ["get pods/proxy"]
        r = d.check("ran1")
        self.assertIn("get pods/proxy", next(c for c in r["checks"] if c["id"] == "rbac")["found"])

    def test_pod_cannot_reach_the_gnb_although_the_server_can(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.adapter_ws_blocked = True
        st = deployed(d)
        self.assertEqual(st["phase"], "failing")
        a = st["attempts"][-1]["problem"]
        self.assertEqual(a["id"], "adapter")
        self.assertIn("although this server can", a["cause"])
        self.assertEqual(len(st["attempts"]), 1, "the RAN's address is the RAN's to fix, not the agent's")

    def test_ves_scheme_mismatch_is_explained(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.ves_error = "ssl"
        st = deployed(d)
        self.assertEqual(st["phase"], "failing")
        p = st["attempts"][0]["problem"]
        self.assertEqual(p["id"], "fm")
        self.assertIn("https to a collector that speaks http", p["cause"])

    def test_pm_consumer_unreachable_is_explained(self):
        d, fw = agent()
        d.add_ran({**RAN, "pm_target": "http://192.168.1.50:8080/pm"})
        fw.pm_consumer_up = False
        st = deployed(d)
        self.assertEqual(st["phase"], "failing")
        p = st["attempts"][0]["problem"]
        self.assertEqual(p["id"], "pm")
        self.assertIn("cannot reach the PM consumer", p["cause"])


    def test_a_consumer_that_dies_after_working_is_noticed_even_though_the_counter_grew(self):
        d, fw = agent()
        d.add_ran({**RAN, "pm_target": "http://192.168.1.50:8080/pm"})
        deployed(d)
        fw.sleep(5)
        self.assertEqual(hop(d.verify("ran1", deep=False), "pm")["state"], "ok")
        fw.pm_consumer_up, fw.pm_consumer_died_at = False, fw.t
        fw.sleep(30)
        st = d.verify("ran1", deep=False)
        self.assertEqual(hop(st, "pm")["state"], "problem")
        self.assertIn("cannot reach the PM consumer", hop(st, "pm")["cause"])
        self.assertIn("the last good one", hop(st, "pm")["found"])

    def test_a_stream_that_just_stops_without_an_error_is_noticed(self):
        d, fw = agent()
        d.add_ran({**RAN, "pm_target": "http://192.168.1.50:8080/pm"})
        deployed(d)
        fw.sleep(5)
        orig = fw._adapter_json
        stale = orig()
        fw._adapter_json = lambda: {**orig(), "pm": {**stale["pm"], "last_error": None}, "now": fw._iso(fw.t + 60)}
        st = d.verify("ran1", deep=False)
        self.assertEqual(hop(st, "pm")["state"], "problem")
        self.assertIn("no delivery for", hop(st, "pm")["found"])


class FailuresTheAgentHeals(unittest.TestCase):
    def test_stuck_mount_is_healed_by_restarting_sdnc_on_the_second_attempt(self):
        d, fw = agent(mount_s=60)
        d.add_ran(RAN)
        fw.mount_stuck = 1
        st = deployed(d)
        self.assertEqual(st["phase"], "healthy", st["reason"])
        self.assertEqual(len(st["attempts"]), 2)
        self.assertFalse(st["attempts"][0]["ok"])
        self.assertEqual(st["attempts"][0]["problem"]["id"], "mount")
        self.assertEqual(fw.sdnc_restarts, 1)
        self.assertTrue(any(e["kind"] == "fix" for e in st["events"]))

    def test_a_mount_that_never_holds_ends_failing_after_two_attempts(self):
        d, fw = agent(mount_s=60)
        d.add_ran(RAN)
        fw.mount_stuck, fw.restart_cures = 1, False
        st = deployed(d)
        self.assertEqual(st["phase"], "failing")
        self.assertEqual(len(st["attempts"]), 2)
        self.assertIn("Registration in SDNC", st["reason"])
        self.assertEqual(fw.sdnc_restarts, 1, "SDNC is restarted once, as the last resort")

    def test_after_the_first_success_a_deploy_is_a_single_attempt(self):
        d, fw = agent(mount_s=60)
        d.add_ran(RAN)
        deployed(d)
        fw.mount_stuck, fw.restart_cures = 1, False
        d.deploy("ran1")
        d.join()
        st = d.status("ran1")
        self.assertEqual(st["phase"], "failing")
        self.assertEqual(len(st["attempts"]), 1, "healing is for the first deploy only")

    def test_unusable_modules_are_listed(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.mount_unavailable = ["(urn:x?revision=2026-01-01)_3gpp-nr-nrm-rrmpolicy"]
        st = deployed(d)
        p = st["attempts"][0]["problem"]
        self.assertEqual(p["id"], "mount")
        self.assertIn("rrmpolicy", p["found"])

    def test_a_change_the_gnb_never_acknowledges_is_a_problem_and_the_value_is_restored(self):
        d, fw = agent(cm_s=20)
        d.add_ran(RAN)
        fw.cm_acks = False
        st = deployed(d)
        p = st["attempts"][0]["problem"]
        self.assertEqual(p["id"], "cm")
        self.assertEqual(fw.policy, 0, "the test change must be put back even when the gNB did not answer")


class RedeployAfterStop(unittest.TestCase):
    def test_stop_waits_until_the_pod_is_gone_and_a_dying_pod_is_never_taken_for_the_new_one(self):
        d, fw = agent()
        d.add_ran(RAN)
        deployed(d)
        fw.linger_s = 60
        d.stop("ran1")
        d.join()
        self.assertEqual(d.status("ran1")["phase"], "idle")
        self.assertEqual(fw._old_pod(), [], "the stop must wait for the pod to be gone")
        fw.linger_s = 0
        st = deployed(d)
        self.assertEqual(st["phase"], "healthy", st["reason"])
        self.assertIn("o1-x-abc", hop(st, "pod")["found"])

    def test_a_pod_still_terminating_when_the_deploy_starts_is_ignored(self):
        d, fw = agent()
        d.add_ran(RAN)
        fw.old_pod_until = fw.t + 600          # an earlier run's pod, shutting down for a long time
        st = deployed(d)
        self.assertEqual(st["phase"], "healthy", st["reason"])
        self.assertNotIn("o1-x-old", json.dumps(st["hops"]))


class Verdict(unittest.TestCase):
    def test_a_link_the_agent_cannot_see_is_not_a_pass(self):
        d, fw = agent(pm_s=10)
        d.add_ran(RAN)
        fw.adapter_unreadable = True            # the adapter's status cannot be read, so FM and PM cannot be judged
        st = deployed(d)
        self.assertEqual(st["phase"], "failing", "unknown must not be reported as success")

    def test_a_ran_without_the_usual_slice_policy_still_passes_with_a_note(self):
        d, fw = agent()
        d.add_ran(RAN)
        orig = fw.http
        fw.http = lambda m, u, *a, **k: (404, "{}") if "RRMPolicyRatio" in u else orig(m, u, *a, **k)
        st = deployed(d)
        self.assertEqual(st["phase"], "healthy", st["reason"])
        self.assertEqual(hop(st, "cm")["state"], "warn")


class FixThenVerify(unittest.TestCase):
    def test_after_the_admin_fixes_the_cause_verify_makes_the_ran_healthy_without_a_redeploy(self):
        d, fw = agent(pm_s=10)
        d.add_ran({**RAN, "pm_target": "http://192.168.1.50:8080/pm"})
        fw.pm_consumer_up = False
        st = deployed(d)
        self.assertEqual(st["phase"], "failing")
        self.assertEqual(st["first_problem"], "pm")
        applies = len([c for c in fw.calls if c.startswith("kubectl apply")])
        fw.pm_consumer_up, fw.pm_consumer_died_at = True, None
        fw.pm_unlocked_at = fw.t - 5
        fw.sleep(3)
        st = d.verify("ran1")
        self.assertEqual(st["phase"], "healthy", st["reason"])
        self.assertEqual(len([c for c in fw.calls if c.startswith("kubectl apply")]), applies)


class Watching(unittest.TestCase):
    def test_a_ran_that_goes_down_is_degraded_after_three_looks_and_recovers(self):
        d, fw = agent()
        d.add_ran({**RAN, "pm_target": "http://192.168.1.50:8080/pm"})
        deployed(d)
        applies = len([c for c in fw.calls if c.startswith("kubectl apply")])
        fw.gnb_up = False
        for _ in range(2):
            fw.sleep(60)
            d.watch_once()
        self.assertEqual(d.state("ran1")["phase"], "healthy", "one or two bad looks are not yet a fault")
        fw.sleep(60)
        d.watch_once()
        st = d.status("ran1")
        self.assertEqual(st["phase"], "degraded")
        self.assertEqual(st["first_problem"], "ran")
        self.assertIn("gNB", st["reason"])
        self.assertEqual(hop(st, "mount")["state"], "ok", "the mount is still fine and says so")
        fw.gnb_up = True
        fw.sleep(60)
        d.watch_once()
        self.assertEqual(d.status("ran1")["phase"], "healthy")
        self.assertEqual(len([c for c in fw.calls if c.startswith("kubectl apply")]), applies, "a watched RAN is never redeployed")

    def test_skipped_checks_name_the_broken_link(self):
        d, fw = agent()
        d.add_ran(RAN)
        deployed(d)
        fw.pod_applied_at = None                    # the pod disappears
        st = d.verify("ran1", deep=False)
        self.assertEqual(hop(st, "pod")["state"], "problem")
        self.assertEqual(hop(st, "adapter")["state"], "skipped")
        self.assertIn("not ok", hop(st, "adapter")["found"])
        self.assertEqual(st["first_problem"], "pod")

    def test_the_timeline_keeps_the_changes(self):
        d, fw = agent()
        d.add_ran(RAN)
        deployed(d)
        self.assertTrue(any("connected" in e["text"] for e in d.status("ran1")["events"]))


class StopAndRegistry(unittest.TestCase):
    def test_stop_removes_the_node_and_the_pod(self):
        d, fw = agent()
        d.add_ran(RAN)
        deployed(d)
        d.stop("ran1")
        d.join()
        st = d.status("ran1")
        self.assertEqual(st["phase"], "idle")
        self.assertIsNone(fw.node)
        self.assertIsNone(fw.pod_applied_at)
        self.assertFalse(st["healthy_once"])

    def test_names_ips_and_consumer_are_validated(self):
        d, fw = agent()
        for bad, why in (({"name": "Bad Name"}, "name"), ({"node_ip": "999.1.1.1"}, "node_ip"), ({"ws_port": "x"}, "ws_port"),
                         ({"pm_target": "http://user:pw@host/pm"}, "pm_target"), ({"pm_target": "ftp://host/pm"}, "pm_target"),
                         ({"pm_target": "http://host/pm; rm -rf /"}, "pm_target")):
            with self.assertRaises(ValueError, msg=str(bad)) as cm:
                d.add_ran({**RAN, **bad})
            self.assertIn(why, str(cm.exception))

    def test_a_kubeconfig_that_runs_programs_or_reads_files_is_refused(self):
        d, fw = agent()
        exec_cfg = KUBECONFIG.replace("token: abcdefghijklmnopqrstuvwxyz0123456789", "exec: {apiVersion: client.authentication.k8s.io/v1, command: /bin/sh}")
        file_cfg = KUBECONFIG.replace("token: abcdefghijklmnopqrstuvwxyz0123456789", "tokenFile: /etc/shadow")
        for text, word in ((exec_cfg, "program"), (file_cfg, "files"), ("not a kubeconfig at all", "kubeconfig"), ("x" * 70000, "big")):
            with self.assertRaises(ValueError) as cm:
                d.add_ran({**RAN, "kubeconfig": text})
            self.assertIn(word, str(cm.exception))

    def test_each_ran_gets_its_own_node_port(self):
        d, fw = agent()
        a = d.add_ran(RAN)
        b = d.add_ran({**RAN, "name": "ran2"})
        self.assertEqual((a["netconf_node_port"], b["netconf_node_port"]), (30830, 30831))
        with self.assertRaises(ValueError):
            d.add_ran({**RAN, "name": "ran3", "netconf_node_port": 30830})

    def test_the_kubeconfig_is_never_shown(self):
        d, fw = agent()
        d.add_ran(RAN)
        self.assertNotIn("kubeconfig", json.dumps(d.rans()))
        self.assertNotIn("abcdefghijkl", json.dumps(d.status("ran1")))

    def test_only_one_job_at_a_time(self):
        d, fw = agent()
        d.add_ran(RAN)
        d.add_ran({**RAN, "name": "ran2"})
        gate = threading.Event()
        orig = fw.sleep
        fw.sleep = lambda s: (gate.wait(2), orig(s))[1]
        d.sleep = fw.sleep
        d.deploy("ran1")
        with self.assertRaises(Busy):
            d.deploy("ran2")
        gate.set()
        d.join()

    def test_an_agent_that_restarted_mid_deploy_says_so(self):
        d, fw = agent()
        d.add_ran(RAN)
        d._set("ran1", phase="deploying")
        d2 = Integrator(d.cfg, fw, sleep=fw.sleep, clock=fw.clock)
        self.assertEqual(d2.state("ran1")["phase"], "failing")


class Bundle(unittest.TestCase):
    def test_the_support_bundle_has_the_evidence_and_no_secrets(self):
        d, fw = agent()
        d.add_ran(RAN)
        deployed(d)
        b = d.bundle("ran1")
        text = json.dumps(b)
        self.assertIn("hops", b)
        self.assertIn("logs", b)
        self.assertIn("sdnc_node", b)
        self.assertNotIn("abcdefghijkl", text)
        self.assertNotIn('"pw"', text)


class Api(unittest.TestCase):
    def test_routes(self):
        d, fw = agent()
        code, out = api.route(d, "POST", "/api/o1/rans", {}, RAN)
        self.assertEqual(code, 201)
        self.assertEqual(api.route(d, "GET", "/api/o1/rans", {}, {})[0], 200)
        self.assertEqual(api.route(d, "POST", "/api/o1/rans/ran1/stop", {}, {})[1]["ok"], True)     # no confirm: only says what it would remove
        self.assertEqual(api.route(d, "GET", "/api/o1/rans/nope/status", {}, {})[0], 400)
        self.assertEqual(api.route(d, "GET", "/api/o1/elsewhere", {}, {})[0], 404)
        self.assertIn("pm_example", api.route(d, "GET", "/api/o1/config", {}, {})[1])
        code, out = api.route(d, "POST", "/api/o1/rans/ran1/deploy", {}, {})
        self.assertEqual(code, 200)
        d.join()
        self.assertEqual(api.route(d, "DELETE", "/api/o1/rans/ran1", {}, {})[0], 409)             # a RAN that is up is stopped first

    def test_handler_needs_the_token(self):
        d, fw = agent()
        from http.server import ThreadingHTTPServer
        import urllib.request
        srv = ThreadingHTTPServer(("127.0.0.1", 0), api.handler(d, "secret"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}/api/o1/rans"
        try:
            urllib.request.urlopen(url)
            self.fail("no token must be refused")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 401)
        r = urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": "Bearer secret"}))
        self.assertEqual(r.status, 200)
        srv.shutdown()


class Catalogue(unittest.TestCase):
    def test_every_known_failure_has_a_cause_a_fix_and_an_owner(self):
        cases = [diagnose.gnb_ws({"stage": s, "reason": r}) for s, r in (("connect", "refused: x"), ("connect", "timeout: x"), ("handshake", "x"), ("metrics", ""), ("subscribe", ""))]
        cases += [diagnose.pod(w, m) for w, m in (("ImagePullBackOff", "manifest unknown"), ("ImagePullBackOff", "unauthorized"), ("ImagePullBackOff", "i/o timeout"),
                                                    ("CrashLoopBackOff", ""), ("Unschedulable", "Insufficient cpu"))]
        cases += [diagnose.ves({"last_error": e}) for e in ("SSLError: wrong version number", "ConnectionError: Connection refused", "HTTP 401")]
        cases += [diagnose.mount(0, None, "x"), diagnose.mount(401, None), diagnose.mount(404, None), diagnose.mount(200, {"netconf-node-topology:connection-status": "connecting"})]
        for c in cases:
            self.assertTrue(c["cause"] and c["fix"] and c["who"] in ("agent", "ran", "admin", "smo"), c)

    def test_netopeer_notifications_is_the_only_harmless_unavailable_module(self):
        node = {"netconf-node-topology:unavailable-capabilities": {"unavailable-capability": [
            {"capability": "(urn:cesnet:netopeer-notifcations?revision=2026-01-05)netopeer-notifications"}, {"capability": "(urn:x)_3gpp-foo"}]}}
        self.assertEqual(diagnose.unavailable_capabilities(node), ["(urn:x)_3gpp-foo"])


class WsProbe(unittest.TestCase):
    """The probe's own protocol code, against a small WebSocket server."""

    def serve(self, behaviour: str) -> int:
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)

        def run():
            c, _ = srv.accept()
            head = c.recv(4096)
            if behaviour == "http":
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                c.close()
                srv.close()
                return
            import base64, hashlib
            key = [l.split(b": ")[1] for l in head.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key")][0]
            acc = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + b"\r\n\r\n")
            wsprobe._read_frame(c)            # the subscription
            ack = json.dumps({"cmd": "metrics_subscribe", "timestamp": "t"}).encode()
            c.sendall(b"\x81" + bytes([len(ack)]) + ack)
            if behaviour == "metrics":
                m = json.dumps({"du": {"x": 1}, "timestamp": "t"}).encode()
                c.sendall(b"\x81" + bytes([len(m)]) + m)
            import time
            time.sleep(1.5)
            c.close()
            srv.close()
        threading.Thread(target=run, daemon=True).start()
        return srv.getsockname()[1]

    def test_metrics_flow(self):
        r = wsprobe.probe("127.0.0.1", self.serve("metrics"), 3)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["keys"], ["du"])

    def test_answers_but_no_metrics(self):
        r = wsprobe.probe("127.0.0.1", self.serve("ack"), 1)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "metrics")

    def test_not_a_websocket(self):
        r = wsprobe.probe("127.0.0.1", self.serve("http"), 2)
        self.assertEqual((r["ok"], r["stage"]), (False, "handshake"))

    def test_nothing_listens(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        r = wsprobe.probe("127.0.0.1", port, 2)
        self.assertEqual((r["ok"], r["stage"]), (False, "connect"))
        self.assertIn("refused", r["reason"])


if __name__ == "__main__":
    unittest.main()
