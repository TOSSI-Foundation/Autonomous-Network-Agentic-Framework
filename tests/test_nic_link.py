# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The host NIC the UPF's N3/N6 cross is judged by its carrier (live 12-11, three: enp175s0f0 had no link after a
power cut; routes and pinned neighbours read ok, no fact named the dead port)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import datapath, layers  # noqa: E402


class NicLink(unittest.TestCase):
    def test_no_carrier_is_a_measured_platform_fault(self):
        f = datapath.nic_link_fact("enp175s0f0", "n3", "192.168.252.3", "0\n")
        self.assertEqual(f["status"], "fail")
        self.assertIn("NO CARRIER", f["evidence"])
        self.assertEqual(layers.LAYERS[layers.layer(f["id"])][0], "platform")

    def test_a_link_is_ok(self):
        self.assertEqual(datapath.nic_link_fact("enp175s0f0", "n6", "192.168.250.3", "1")["status"], "ok")

    def test_unreadable_says_nothing(self):
        self.assertIsNone(datapath.nic_link_fact("x", "n3", "1.2.3.4", "[tool-error] no such file"))


if __name__ == "__main__":
    unittest.main()
