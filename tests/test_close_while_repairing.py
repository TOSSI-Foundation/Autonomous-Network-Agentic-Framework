# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""An incident that clears while its repair runs is closed by that repair's result, not as "cleared, no fix" (live
12-12, three: the agent restored the route in 9 s and verified it; the incident closed before, as cleared on its own)."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from master_agent import incidents  # noqa: E402


class CloseWhileRepairing(unittest.TestCase):
    def setUp(self):
        self.saved = dict(incidents._STATE.get("leases") or {})

    def tearDown(self):
        incidents._STATE["leases"] = self.saved

    def test_a_held_lease_is_a_repair_in_flight(self):
        incidents._STATE["leases"] = {"fact:host-ue-pool-route": {"holder": "infra-agent", "since": time.time()}}
        self.assertEqual(incidents.repair_in_flight("host-ue-pool-route")["holder"], "infra-agent")

    def test_an_expired_or_missing_lease_is_none(self):
        incidents._STATE["leases"] = {"host-ue-pool-route": {"holder": "x", "since": time.time() - incidents.LEASE_TTL_S - 5}}
        self.assertIsNone(incidents.repair_in_flight("host-ue-pool-route"))
        incidents._STATE["leases"] = {}
        self.assertIsNone(incidents.repair_in_flight("host-ue-pool-route"))


class DiagnosedText(unittest.TestCase):
    def test_the_measured_cause_is_said(self):
        d = "fact:host-ue-pool-route — route 172.250.0.0/16 -> none (expected via UPF N6 192.168.250.3)"
        self.assertEqual(incidents.diagnosed_text("causal-measured", d),
                         "Cause measured directly (no model needed): route 172.250.0.0/16 -> none (expected via UPF N6 "
                         "192.168.250.3)")

    def test_without_a_cause_it_says_as_before(self):
        self.assertEqual(incidents.diagnosed_text("causal-measured", "fact:x"), "Cause measured directly; no LLM needed.")


if __name__ == "__main__":
    unittest.main()
