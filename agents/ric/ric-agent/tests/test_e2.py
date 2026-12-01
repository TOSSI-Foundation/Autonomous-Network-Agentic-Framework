# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
import json
import unittest

from ric_agent import e2

# the E2 Manager on four with the SMO team's gNB on seven connected (all three E2 agents), 2026-11-24
STATES = [{"inventoryName": "gnbd_001_001_00019b_0", "globalNbId": {"plmnId": "00f110", "nbId": "0000000000000000000110011011"}, "connectionStatus": "CONNECTED"},
          {"inventoryName": "gnb_001_001_00019b", "connectionStatus": "CONNECTED"},
          {"inventoryName": "gnbc_001_001_00019b_0", "connectionStatus": "DISCONNECTED"}]


class E2Nodes(unittest.TestCase):
    def test_the_three_parts_of_one_gnb_are_named_and_grouped(self):
        got = e2.nodes(json.dumps(STATES))
        self.assertEqual([(n["part"], n["status"]) for n in got], [("CU-CP", "CONNECTED"), ("CU-UP", "DISCONNECTED"), ("DU", "CONNECTED")])
        self.assertEqual({n["gnb"] for n in got}, {"001-001/00019b"})

    def test_anything_but_a_list_is_an_error_and_an_empty_list_is_no_node(self):
        self.assertEqual(e2.nodes("[]"), [])
        with self.assertRaises(ValueError):
            e2.nodes('{"errorCode": 500}')


if __name__ == "__main__":
    unittest.main()
