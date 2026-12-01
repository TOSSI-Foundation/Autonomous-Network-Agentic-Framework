# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The chart's RICs go through an A1 controller (SDNC); a choice without it reaches them directly (smo_agent/pms.py)."""
import types
import unittest

from smo_agent import pms

CHART = {"config": {
    "controller": [{"name": "controller1", "baseUrl": "http://sdnc.onap:8282", "userName": "admin", "password": "x"}],
    "ric": [{"name": "ric1", "baseUrl": "http://a1-sim-osc-0.nonrtric:8085", "controller": "controller1", "managedElementIds": ["kista_1"]},
            {"name": "ric9", "baseUrl": "http://other:8085", "managedElementIds": []}]}}


class Direct(unittest.TestCase):
    def test_a_missing_controller_leaves_its_rics_reached_directly(self):
        cfg, changed = pms.direct(CHART, {"controller1"})
        self.assertEqual(changed, ["ric1"])
        self.assertNotIn("controller", cfg["config"])
        self.assertEqual(cfg["config"]["ric"][0], {"name": "ric1", "baseUrl": "http://a1-sim-osc-0.nonrtric:8085", "managedElementIds": ["kista_1"]})
        self.assertEqual(CHART["config"]["ric"][0]["controller"], "controller1")        # the chart's own configuration is not changed

    def test_an_installed_controller_changes_nothing(self):
        self.assertEqual(pms.direct(CHART, set()), (CHART, []))

    def test_the_controllers_service_is_looked_up_on_the_cluster(self):
        asked = []

        def sh(cmd, timeout=30):
            asked.append(cmd)
            return (1, "NotFound") if "svc sdnc -n onap" in cmd else (0, "service/x")
        p = pms.Pms(types.SimpleNamespace(sh=sh))
        self.assertEqual(p.missing_controllers(CHART), {"controller1"})
        self.assertEqual(asked, ["kubectl get svc sdnc -n onap -o name"])
        with_other = {"config": {"controller": [{"name": "c2", "baseUrl": "https://a1controller.nonrtric.svc.cluster.local:8383"}]}}
        self.assertEqual(p.missing_controllers(with_other), set())


if __name__ == "__main__":
    unittest.main()
