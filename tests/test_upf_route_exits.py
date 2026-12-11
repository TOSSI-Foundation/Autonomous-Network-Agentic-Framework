# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""BESS route tables read from the live module, not only from routectl's log times (live 12-11: a clock difference
made full tables read EMPTY, and the NMS said the UPF keeps restarting)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from tossicore_upf_agent import live  # noqa: E402

FULL = """  accessRoutes::IPLookup()
    Input gates:
        0: batches 0           packets 0            pfcpPI_timestamp:0 ->, postDLQosFlowMeasure:0 ->, echoOuterIPCksum:0 ->
    Output gates:
        0: batches 0           packets 0            -> 0:accessDstMAC26671143F748\tTrack::track0
      8191: batches 0           packets 0            -> 0:accessbad_route\tTrack::track0
    Deadends: 0
"""
EMPTY = """  coreRoutes::IPLookup()
    Input gates:
        0: batches 0 packets 0 x:0 ->
    Output gates:
      8191: batches 9 packets 9 -> 0:corebad_route\tTrack::track0
    Deadends: 0
"""


class RouteExits(unittest.TestCase):
    def test_a_table_with_a_next_hop_has_routes(self):
        self.assertEqual(live.route_exits(FULL), ["accessDstMAC26671143F748"])

    def test_only_the_default_exit_is_an_empty_table(self):
        self.assertEqual(live.route_exits(EMPTY), [])

    def test_input_gate_arrows_are_not_exits(self):
        self.assertEqual(live.route_exits(FULL.split("Output gates")[0]), [])

    def test_unreadable_is_empty(self):
        self.assertEqual(live.route_exits(""), [])


if __name__ == "__main__":
    unittest.main()
