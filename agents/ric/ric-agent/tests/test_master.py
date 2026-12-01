# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The TossiANAF master learns where a RIC of this agent's is (ric_agent/master.py)."""
import io
import json
import types
import unittest

from ric_agent import master


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _cfg(url="http://127.0.0.1:30890", token="agent-token"):
    return types.SimpleNamespace(master_url=url, master_token=token)


class Announce(unittest.TestCase):
    def setUp(self):
        self.sent = []

        def opener(req, timeout=0):
            self.sent.append((req.full_url, dict(req.header_items()), json.loads(req.data)))
            return _Resp(b'{"ok": true}')
        self.opener = opener

    def test_this_server_is_the_tossianaf_host(self):
        self.assertEqual(master.announce(_cfg(), "host", True, opener=self.opener), "")
        url, hdr, body = self.sent[0]
        self.assertEqual(url, "http://127.0.0.1:30890/api/v1/agents/servers/deployed")
        self.assertEqual(hdr["Authorization"], "Bearer agent-token")
        self.assertEqual(body, {"server": "", "stack": "ric", "deployed": True, "self": True})

    def test_another_server_by_the_masters_name_and_a_removal(self):
        master.announce(_cfg(), "edge-1", False, opener=self.opener)
        self.assertEqual(self.sent[0][2], {"server": "edge-1", "stack": "ric", "deployed": False, "self": False})

    def test_the_context_goes_to_the_activity_feed(self):
        master.context(_cfg(), "edge-1", "ric-deployed", "the RIC is up", {"release": "m-release"}, opener=self.opener)
        url, _, body = self.sent[0]
        self.assertTrue(url.endswith("/api/v1/agents/activity"))
        self.assertEqual((body["kind"], body["agent"], body["server"], body["release"]),
                         ("ric-deployed", "ric-deploy-agent", "edge-1", "m-release"))

    def test_no_master_and_a_master_that_does_not_answer_are_said_never_raised(self):
        self.assertIn("no TossiANAF master", master.announce(_cfg(url=""), "host", True, opener=self.opener))
        self.assertEqual(self.sent, [])

        def down(req, timeout=0):
            raise OSError("connection refused")
        self.assertIn("did not answer", master.announce(_cfg(), "host", True, opener=down))

    def test_a_refusal_is_its_reason(self):
        self.assertEqual(master.announce(_cfg(), "x", True, opener=lambda r, timeout=0: _Resp(
            b'{"ok": false, "error": "stack must be a stack id"}')), "stack must be a stack id")


class Introduce(unittest.TestCase):
    def test_each_skill_says_how_the_master_calls_it_and_the_token_goes_with_it(self):
        import os
        from unittest import mock
        sent = []

        def opener(req, timeout=0):
            sent.append(json.loads(req.data))
            return _Resp(b'{"ok": true}')
        with mock.patch.dict(os.environ, {"TOSSI_RIC_AGENT_ADDR": "192.0.2.5:8100", "TOSSI_RIC_DEPLOY_TOKEN": "api-tok"}):
            self.assertEqual(master.introduce(_cfg(), opener=opener), "")
        body = sent[0]
        self.assertEqual(body["token"], "api-tok")
        calls = {s["id"]: s.get("call") for s in body["skills"]}
        self.assertEqual(calls["status"], {"method": "GET", "path": "/status"})
        self.assertEqual(calls["deploy"], {"method": "POST", "path": "/deploy"})
        self.assertTrue(set(master.CALLS) <= set(calls))
        xa = next(s for s in body["skills"] if s["id"] == "xapps")
        self.assertIn("handover-xapp", xa["params"]["xapp"]["values"])
        self.assertEqual(xa["params"]["op"]["values"], ["install", "remove"])


class Lease(unittest.TestCase):
    def _opener(self, answer):
        self.sent = []

        def opener(req, timeout=0):
            self.sent.append(json.loads(req.data))
            if answer is None:
                raise OSError("down")
            return _Resp(json.dumps(answer).encode())
        return opener

    def test_granted_the_work_runs_then_the_lock_is_given_back_as_changed(self):
        op = self._opener({"granted": True})
        ran = []
        with master.held(_cfg(), "edge-1", "reinstall", opener=op, renew_s=3600):
            ran.append(1)
        self.assertEqual(ran, [1])
        self.assertEqual((self.sent[0]["op"], self.sent[0]["holder"], self.sent[0]["root"]), ("acquire", "ric-edge-1", "ric:edge-1"))
        self.assertIs(self.sent[0]["operator"], True)        # the operator's own Stop / Reinstall: never held for the repair slots
        self.assertIn("ricplt", self.sent[0]["addresses"])
        self.assertEqual((self.sent[-1]["op"], self.sent[-1]["changed"]), ("release", True))

    def test_refused_nothing_runs_and_the_reason_is_raised(self):
        op = self._opener({"granted": False, "reason": "a repair of ricplt is in flight"})
        with self.assertRaises(master.NotGranted) as e:
            with master.held(_cfg(), "host", "stop", opener=op):
                self.fail("must not run")
        self.assertIn("ricplt", str(e.exception))

    def test_a_master_that_does_not_answer_does_not_stop_the_operators_action(self):
        said = []
        with master.held(_cfg(), "host", "stop", log=said.append, opener=self._opener(None)):
            pass
        self.assertTrue(said and "did not answer" in said[0])

    def test_a_long_job_renews_the_lease(self):
        import time
        op = self._opener({"granted": True})
        with master.held(_cfg(), "host", "reinstall", opener=op, renew_s=0.05):
            time.sleep(0.2)
        self.assertGreaterEqual(sum(1 for b in self.sent if b["op"] == "acquire"), 3)


if __name__ == "__main__":
    unittest.main()
