# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The UPF's next hops are checked against the gateways' real MACs, in the UPF's neighbour table and in BESS's route
table (live 12-12, three: BESS sent the UE's packets to another device's MAC; the check only asked "resolved?")."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import datapath  # noqa: E402

REAL = {"192.168.250.1": "c2:db:56:1e:19:7a", "192.168.252.1": "82:03:ca:81:84:1f"}
CORE = """  coreRoutes::IPLookup()
    Output gates:
        0: batches 18 packets 18 -> 0:coreDstMAC260A5769EBF6\tTrack::track0
      8191: batches 0 packets 0 -> 0:corebad_route\tTrack::track0
"""


def gw(ip, dev, mac):
    return {"gw": ip, "dev": dev, "resolved": bool(mac), "mac": mac}


class GatewayMac(unittest.TestCase):
    def test_bess_names_its_next_hops_by_mac(self):
        self.assertEqual(datapath.bess_next_hop_macs(CORE), ["26:0a:57:69:eb:f6"])

    def test_all_right_is_no_problem(self):
        gws = [gw("192.168.250.1", "core", REAL["192.168.250.1"]), gw("192.168.252.1", "access", REAL["192.168.252.1"])]
        bess = {"core": [REAL["192.168.250.1"]], "access": [REAL["192.168.252.1"]]}
        self.assertEqual(datapath.gateway_mac_problems(gws, REAL, bess), [])

    def test_a_wrong_mac_in_the_upf_is_found(self):
        p = datapath.gateway_mac_problems([gw("192.168.250.1", "core", "02:00:00:00:00:01")], REAL, {})
        self.assertIn("the UPF holds MAC 02:00:00:00:00:01", p[0])

    def test_a_wrong_mac_in_bess_is_found(self):
        p = datapath.gateway_mac_problems([gw("192.168.250.1", "core", REAL["192.168.250.1"])], REAL,
                                          {"core": datapath.bess_next_hop_macs(CORE)})
        self.assertIn("BESS sends to 26:0a:57:69:eb:f6", p[0])

    def test_a_gateway_on_another_server_is_judged_by_resolution_only(self):
        self.assertEqual(datapath.gateway_mac_problems([gw("10.0.0.1", "core", "aa:bb:cc:dd:ee:ff")], REAL, {}), [])
        self.assertIn("unresolved", datapath.gateway_mac_problems([gw("10.0.0.1", "core", "")], REAL, {})[0])


class StaleModules(unittest.TestCase):
    def test_the_module_of_a_wrong_next_hop_is_named(self):
        gws = [gw("192.168.250.1", "core", REAL["192.168.250.1"]), gw("192.168.252.1", "access", REAL["192.168.252.1"])]
        bess = {"core": ["26:0a:57:69:eb:f6"], "access": [REAL["192.168.252.1"]]}
        self.assertEqual(datapath.stale_next_hop_modules(gws, REAL, bess), ["coreDstMAC260A5769EBF6"])

    def test_nothing_stale_when_bess_is_right_or_the_gateway_is_elsewhere(self):
        self.assertEqual(datapath.stale_next_hop_modules([gw("192.168.250.1", "core", "x")], REAL,
                                                         {"core": [REAL["192.168.250.1"]]}), [])
        self.assertEqual(datapath.stale_next_hop_modules([gw("10.0.0.1", "core", "x")], REAL,
                                                         {"core": ["aa:aa:aa:aa:aa:aa"]}), [])


if __name__ == "__main__":
    unittest.main()
