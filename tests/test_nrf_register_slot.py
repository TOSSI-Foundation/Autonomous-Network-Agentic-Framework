# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""A function that cannot register at the NRF gets a live-service repair slot, and an investigation always gets its
second round (live 12-11, three: a UDR with a wrong nrfUri, right cause found, never confirmed, never repaired)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from master_agent import incidents  # noqa: E402
from TossiANAF_core import investigate  # noqa: E402


class NrfRegisterSlot(unittest.TestCase):
    def test_a_function_out_of_service_discovery_is_a_live_fault(self):
        self.assertEqual(incidents._repair_priority("nrf-register:UDR"), 3)

    def test_housekeeping_stays_low(self):
        self.assertLess(incidents._repair_priority("rollouts:pcf"), 3)

    def test_two_rounds_at_least(self):
        self.assertGreaterEqual(investigate.MIN_ROUNDS, 2)


if __name__ == "__main__":
    unittest.main()
