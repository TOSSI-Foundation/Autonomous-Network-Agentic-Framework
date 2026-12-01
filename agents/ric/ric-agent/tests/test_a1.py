# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A1 policies and xApp settings changed by hand from the NMS: values checked against the type's schema before they are sent,
and only the A1 mediator's own paths called."""
import json
import types
import unittest

from ric_agent import a1, engine, xapps

SCHEMA = xapps.HANDOVER_TYPE["create_schema"]
GOOD = {"amf_ue_ngap_id": 7, "target_nr_cell_id": "0x1", "plmn": "00101"}


class Checks(unittest.TestCase):
    def test_a_good_value_has_no_problem(self):
        self.assertEqual(a1.check_value(GOOD, SCHEMA), [])

    def test_missing_unknown_and_wrong_type_fields_are_each_named(self):
        bad = a1.check_value({"amf_ue_ngap_id": "7", "plmn": "00101", "colour": 1}, SCHEMA)
        self.assertIn("'target_nr_cell_id' is needed", bad)
        self.assertTrue(any("'colour' is not a field" in b for b in bad))
        self.assertTrue(any("'amf_ue_ngap_id' must be integer" in b for b in bad))
        self.assertEqual(a1.check_value([1], SCHEMA), ["the policy value must be a JSON object ({...})"])

    def test_true_is_not_an_integer(self):
        self.assertTrue(a1.check_value({**GOOD, "amf_ue_ngap_id": True}, SCHEMA))

    def test_ids(self):
        self.assertEqual(a1.type_id("20100"), 20100)
        self.assertEqual(a1.policy_id("ho-1"), "ho-1")
        for bad in ("", "../x", "a b", "-x", "x" * 65):
            with self.assertRaises(ValueError):
                a1.policy_id(bad)
        with self.assertRaises(ValueError):
            a1.type_id("x")

    def test_controls_keep_their_keys_and_types(self):
        have = {"policy_type_id": 20100, "threshold": 0.5, "on": True}
        self.assertEqual(a1.check_controls({"threshold": 1}, have), [])           # a number stays a number
        self.assertTrue(a1.check_controls({"policy_type_id": "x"}, have))
        self.assertTrue(a1.check_controls({"on": 1}, have))
        self.assertTrue(a1.check_controls({"new": 1}, have))
        self.assertTrue(a1.check_controls({}, have))


class Calls(unittest.TestCase):
    def world(self, answers):
        ran, told = [], []

        def sh(cmd, timeout=0):
            ran.append(cmd)
            for sub, code, body in answers:
                if sub in cmd:
                    return 0, f"{body}\n{code}"
            return 0, "\n404"
        me = types.SimpleNamespace(node_ip=lambda: "10.0.0.9", cfg=types.SimpleNamespace(kong_http=32080), sh=sh,
                                   target=lambda: "srv", _tell_master=lambda *a, **k: told.append(a))
        me._a1 = lambda m, p, v=None: engine.Deployer._a1(me, m, p, v)
        return me, ran, told

    def test_a_bad_value_is_never_sent(self):
        me, ran, _ = self.world([("/policytypes/20100", 200, json.dumps({"create_schema": SCHEMA}))])
        out = engine.Deployer.a1_put(me, "20100", "ho-1", {"plmn": "00101"})
        self.assertFalse(out["ok"])
        self.assertIn("is needed", out["why"])
        self.assertFalse(any("-X PUT" in c for c in ran))

    def test_a_good_value_is_put_on_the_policy_path(self):
        me, ran, told = self.world([("/policytypes/20100/policies/ho-1", 202, ""),
                                    ("/policytypes/20100", 200, json.dumps({"create_schema": SCHEMA}))])
        out = engine.Deployer.a1_put(me, "20100", "ho-1", GOOD)
        self.assertTrue(out["ok"], out)
        put = [c for c in ran if "-X PUT" in c][0]
        self.assertIn("http://10.0.0.9:32080/a1mediator/A1-P/v2/policytypes/20100/policies/ho-1", put)
        self.assertEqual(told[0][0], True)                    # the master is never told the RIC is gone

    def test_the_listing_reads_types_policies_and_values(self):
        me, _, _ = self.world([("/policies/ho-1/status", 200, '{"instance_status": "IN EFFECT"}'),
                               ("/policies/ho-1", 200, json.dumps(GOOD)),
                               ("/20100/policies", 200, '["ho-1"]'),
                               ("/policytypes/20100", 200, json.dumps(xapps.HANDOVER_TYPE)),
                               ("/policytypes", 200, "[20100]")])
        out = engine.Deployer.a1_policies(me)
        self.assertTrue(out["ok"])
        t = out["types"][0]
        self.assertEqual((t["id"], t["name"]), (20100, "handover-command"))
        self.assertEqual(t["policies"], [{"id": "ho-1", "value": GOOD, "status": {"instance_status": "IN EFFECT"}}])


if __name__ == "__main__":
    unittest.main()
