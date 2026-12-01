# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A1: the operator chooses which Near-RT RICs each SMO controls; one RIC, one SMO (operator 2026-11-26)."""
import unittest

from smo_agent import pms
from smo_agent.engine import Deployer


def deployer(here, states, reg=None):
    d = Deployer.__new__(Deployer)
    saved, synced = {}, []
    d.target = lambda: here
    d.state = lambda: {**states[here], **saved}
    d._set = lambda **kw: saved.update(kw) or {**states[here], **saved}
    d._smo_targets = lambda: [(n, f"192.0.2.{i}", st) for i, (n, st) in enumerate(states.items()) if st.get("installed")]
    d.pms_sync = lambda user="admin": synced.append(user) or type("J", (), {"view": lambda self: {"ok": True}})()
    d.pms = type("P", (), {"registration": lambda self: reg or {"rics": []}})()
    return d, saved, synced


class A1(unittest.TestCase):
    def test_an_smo_from_before_the_choice_keeps_the_rics_its_pms_has(self):
        self.assertEqual(pms.chosen_rics({"pms_managed": ["ric-a"]}), ["ric-a"])
        self.assertEqual(pms.chosen_rics({"pms_managed": ["ric-a"], "a1_rics": []}), [])     # a choice made: it wins

    def test_a_ric_another_smo_controls_is_refused_and_releasing_frees_it(self):
        states = {"smo1": {"installed": True, "a1_rics": ["ric-a"]}, "smo2": {"installed": True, "a1_rics": []}}
        d, saved, synced = deployer("smo2", states)
        with self.assertRaises(ValueError) as e:
            d.a1_set("ric-a", True)
        self.assertIn("controlled by the SMO on smo1", str(e.exception))
        self.assertEqual(synced, [])                                           # nothing changed, nothing synced
        d.a1_set("ric-b", True)
        self.assertEqual((saved["a1_rics"], len(synced)), (["ric-b"], 1))
        d1, saved1, _ = deployer("smo1", states)
        d1.a1_set("ric-a", False)
        self.assertEqual(saved1["a1_rics"], [])

    def test_the_view_says_which_smo_holds_each_ric(self):
        states = {"smo1": {"installed": True, "a1_rics": ["ric-a"]}, "smo2": {"installed": True, "a1_rics": ["old-ric"]}}
        reg = {"rics": [{"name": "ric-a", "target": "four", "available": True}, {"name": "ric-b", "target": "one", "available": True}]}
        d, _, _ = deployer("smo2", states, reg)
        v = {r["name"]: r for r in d.a1_view()["rics"]}
        self.assertEqual(v["ric-a"]["held_by"], ["smo1"])
        self.assertFalse(v["ric-b"]["chosen"]) and self.assertEqual(v["ric-b"]["held_by"], [])
        self.assertTrue(v["old-ric"]["gone"] and v["old-ric"]["chosen"])     # chosen, no longer reported: can be released

    def test_no_smo_here_no_choice(self):
        d, _, _ = deployer("smo1", {"smo1": {"installed": False}})
        with self.assertRaises(ValueError):
            d.a1_set("ric-a", True)


if __name__ == "__main__":
    unittest.main()
