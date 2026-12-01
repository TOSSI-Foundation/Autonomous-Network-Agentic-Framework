# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The RIC ops agent (2026-11-28): its round repairs only the RICs that are up, never during a deploy; its unit runs
while any RIC of the deploy agent's is up and stops when none is."""
import contextlib
import types
import unittest

from ric_agent import engine, ops_unit


def deployer(phases, unit="tossi-ric-ops"):
    did, cur = [], {"name": None}

    @contextlib.contextmanager
    def use(name):
        prev = cur["name"]
        cur["name"] = name
        try:
            yield
        finally:
            cur["name"] = prev
    me = types.SimpleNamespace(cfg=types.SimpleNamespace(ops_unit=unit), use=use,
                               _servers_with_state=lambda: list(phases),
                               state=lambda: {"installed": phases[cur["name"]] != "idle", "phase": phases[cur["name"]]},
                               _a1_repair=lambda: did.append(("a1", cur["name"])),
                               _route_repair=lambda: did.append(("routes", cur["name"])))
    return me, did


class Ops(unittest.TestCase):
    def test_a_round_repairs_only_the_rics_that_are_up(self):
        me, did = deployer({"host": "healthy", "edge1": "deploying", "edge2": "degraded", "edge3": "idle"})
        engine.Deployer.repair_all(me)
        self.assertEqual(did, [("a1", "host"), ("routes", "host"), ("a1", "edge2"), ("routes", "edge2")])

    def test_the_unit_runs_while_any_ric_is_up(self):
        seen = []
        orig = ops_unit.follow
        ops_unit.follow = lambda unit, on, kubeconfig="", **k: seen.append((unit, on, k.get("what"))) or ""
        try:
            for phases, want in (({"host": "idle", "edge1": "healthy"}, True), ({"host": "idle"}, False)):
                me, _ = deployer(phases)
                engine.Deployer._ops_follow(me)
                self.assertEqual(seen[-1], ("tossi-ric-ops", want, "RIC"))
            me, _ = deployer({"host": "healthy"}, unit="")
            self.assertEqual(engine.Deployer._ops_follow(me), "")
        finally:
            ops_unit.follow = orig


if __name__ == "__main__":
    unittest.main()
