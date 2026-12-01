# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""This agent introduces itself to the master (the MDO), which keeps it in the registry."""
import json
import os
import unittest

from ric_agent import master


class Introduce(unittest.TestCase):
    def test_it_sends_its_address_domain_and_skills_to_the_master(self):
        sent = []
        class R:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"ok": true}'
        cfg = type("C", (), {"master_url": "http://master.test", "master_token": "t"})()
        os.environ["TOSSI_RIC_AGENT_ADDR"] = "192.0.2.5:8102"
        try:
            why = master.introduce(cfg, opener=lambda req, timeout=5: sent.append(req) or R())
        finally:
            os.environ.pop("TOSSI_RIC_AGENT_ADDR", None)
        self.assertEqual(why, "")
        self.assertTrue(sent[0].full_url.endswith("/api/v1/agents/domain-agents"))
        body = json.loads(sent[0].data)
        self.assertEqual((body["domain"], body["url"], body["server"]), ("ric", "http://192.0.2.5:8102/api/ric", "192.0.2.5"))
        self.assertIn("status", [s["id"] for s in body["skills"]])

    def test_an_agent_on_the_loopback_only_does_not_advertise_itself(self):
        cfg = type("C", (), {"master_url": "http://master.test", "master_token": "t"})()
        os.environ["TOSSI_RIC_AGENT_ADDR"] = "127.0.0.1:8102"
        try:
            self.assertIn("loopback", master.introduce(cfg, opener=lambda *a, **k: 1 / 0))
        finally:
            os.environ.pop("TOSSI_RIC_AGENT_ADDR", None)


if __name__ == "__main__":
    unittest.main()
