# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The platform's one change lock (the TossiANAF master): taken before every change, given back after, fail closed."""
import os
import unittest
from unittest import mock

from smo_ops_agent import llm, master_lease
from tests.test_ops import EVICTED, world
from tests.fakes import pod

URL = "http://127.0.0.1:30890/api/v1/agents/lease"


class FakeMaster:
    """Answers the lease like the master: grants, refuses with a reason, or does not answer (None)."""

    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def __call__(self, body):
        self.calls.append(body)
        if body["op"] == "release":
            return {"granted": False, "released": True}
        return self.answer


def one_dead_pod(cl):
    cl.pods = [pod("onap", "onap-x-ppnt-0", **EVICTED), pod("onap", "onap-x-ppnt-live", ready=True)]


class LeaseTests(unittest.TestCase):
    def run_fix(self, answer, url=URL):
        d, cl, clock, o = world()
        one_dead_pod(cl)
        o.tick()
        iid = o.notifications()[0]["id"]
        fake = FakeMaster(answer)
        with mock.patch.dict(os.environ, {"TOSSI_MASTER_LEASE_URL": url}), mock.patch.object(master_lease, "_post", fake):
            o.approve(iid, "ann")
            o.tick()
        return cl, o, fake

    def test_granted_the_fix_runs_and_the_lease_is_given_back_as_changed(self):
        cl, o, fake = self.run_fix({"granted": True})
        self.assertEqual(len(cl.writes()), 1)
        self.assertEqual([c["op"] for c in fake.calls], ["acquire", "release"])
        acq, rel = fake.calls
        self.assertEqual(acq["holder"], "smo-ops-agent")
        self.assertEqual(acq["root"], "smo:onap/deployment/onap-x-ppnt")
        self.assertEqual(acq["fault"], "clear_failed_pods")
        self.assertTrue(rel["changed"])

    def test_refused_nothing_is_changed_and_it_waits(self):
        cl, o, fake = self.run_fix({"granted": False, "reason": "a repair touching onap is in flight (cp-agent on x)"})
        self.assertEqual(cl.writes(), [])
        self.assertEqual([c["op"] for c in fake.calls], ["acquire"])          # nothing taken: nothing to give back
        said = " ".join(e["text"] for e in next(iter(o.incidents.values()))["log"])
        self.assertIn("waiting for the platform's change lock", said)

    def test_a_master_that_does_not_answer_changes_nothing(self):
        cl, o, fake = self.run_fix(None)                                      # fail closed
        self.assertEqual(cl.writes(), [])

    def test_without_a_master_it_acts_alone_as_before(self):
        cl, o, fake = self.run_fix({"granted": False}, url="")
        self.assertEqual(len(cl.writes()), 1)
        self.assertEqual(fake.calls, [])

    def test_a_guard_refusal_gives_the_lease_back_unchanged(self):
        fake = FakeMaster({"granted": True})
        with mock.patch.dict(os.environ, {"TOSSI_MASTER_LEASE_URL": URL}), mock.patch.object(master_lease, "_post", fake):
            with self.assertRaises(RuntimeError):
                with master_lease.held("onap", "deployment", "x", "restart_workload") as lease:
                    raise RuntimeError("guard")
        self.assertFalse(fake.calls[-1]["changed"])
        self.assertEqual(fake.calls[-1]["op"], "release")

    def test_the_status_says_whether_it_is_connected_never_the_token(self):
        with mock.patch.dict(os.environ, {"TOSSI_MASTER_LEASE_URL": URL, "TOSSI_MASTER_LEASE_TOKEN": "s3cr3t-tok"}):
            v = master_lease.view()
        self.assertTrue(v["connected"])
        self.assertNotIn("s3cr3t-tok", str(v))


class BusyModelTests(unittest.TestCase):
    def test_a_busy_gateway_does_not_open_the_breaker(self, tmp=None):
        import tempfile
        from pathlib import Path
        m = llm.Model(Path(tempfile.mkdtemp()) / "llm.json")
        env = {"TOSSI_OPS_LLM_URL": "http://127.0.0.1:30890/api/v1/agents/llm/v1", "TOSSI_OPS_LLM_MODEL": "tossi"}
        with mock.patch.dict(os.environ, env), mock.patch.object(llm, "_openai", side_effect=llm.Busy("busy")):
            for _ in range(3):
                with self.assertRaises(llm.Busy):
                    m.complete("s", [{"role": "user", "text": "x"}], [])
            self.assertTrue(m.available())                                    # still asked next time
        with mock.patch.dict(os.environ, env), mock.patch.object(llm, "_openai", side_effect=llm.LLMError("down")):
            for _ in range(2):
                with self.assertRaises(llm.LLMError):
                    m.complete("s", [{"role": "user", "text": "x"}], [])
            self.assertFalse(m.available())                                   # a real failure still opens it


class GatewaySourceTests(unittest.TestCase):
    def test_the_page_says_the_model_comes_from_the_ai_gateway(self):
        import tempfile
        from pathlib import Path
        m = llm.Model(Path(tempfile.mkdtemp()) / "llm.json")
        with mock.patch.dict(os.environ, {"TOSSI_OPS_LLM_URL": "http://127.0.0.1:30890/api/v1/agents/llm/v1", "TOSSI_OPS_LLM_MODEL": "tossi-ai-gateway",
                                          "TOSSI_OPS_LLM_KEY": "s3cr3t-tok"}):
            v = m.view()
        self.assertIn("AI Gateway", v["source"])
        self.assertNotIn("s3cr3t-tok", str(v))


if __name__ == "__main__":
    unittest.main()
