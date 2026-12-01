# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A part the Routing Manager cannot push routes to is restarted, so it asks for them again (once per 10 min)."""
import types
import unittest

from ric_agent import engine

LOG = "\n".join([
    '{"msg":"Updating Routes to Endpoint: service-ricplt-submgr-rmr.ricplt:4560 failed, call_id: 74"}',
    '{"msg":"Updating Routes to Endpoint: service-ricplt-submgr-rmr.ricplt:4560 failed, call_id: 75"}',
    '{"msg":"Updating Routes to Endpoint: service-ricplt-submgr-rmr.ricplt:4560 failed, call_id: 76"}',
    '{"msg":"Updating Routes to Endpoint: service-ricplt-a1mediator-rmr.ricplt:4562 failed, call_id: 76"}',
])


class RouteRepair(unittest.TestCase):
    def world(self, phase="healthy", job=None):
        ran, state = [], {"installed": True, "phase": phase}
        now = [1000.0]

        def sh(cmd, timeout=0):
            ran.append(cmd)
            return (0, LOG) if "logs" in cmd else (0, "")
        me = types.SimpleNamespace(
            ROUTE_FAILS=engine.Deployer.ROUTE_FAILS, ROUTE_WINDOW=engine.Deployer.ROUTE_WINDOW, ROUTE_EVERY_S=engine.Deployer.ROUTE_EVERY_S,
            cfg=types.SimpleNamespace(namespaces=["ricplt"]), job=job, sh=sh, clock=lambda: now[0], state=lambda: state,
            _set=lambda **kw: state.update(kw), _tell_master=lambda *a, **k: None)
        return me, ran, now

    def test_the_part_that_keeps_missing_its_routes_is_restarted_once_per_ten_minutes(self):
        me, ran, now = self.world()
        self.assertEqual(engine.Deployer._route_repair(me), ["deployment-ricplt-submgr"])     # 3 failures: restarted
        self.assertIn("kubectl rollout restart deployment/deployment-ricplt-submgr -n ricplt", ran)
        self.assertFalse(any("a1mediator" in c and "restart" in c for c in ran))              # 1 failure: left alone
        now[0] += 60
        self.assertEqual(engine.Deployer._route_repair(me), [])                               # not again within 10 min
        now[0] += 600
        self.assertEqual(engine.Deployer._route_repair(me), ["deployment-ricplt-submgr"])

    def test_nothing_is_touched_while_a_job_runs_or_the_ric_is_not_up(self):
        for kw in ({"job": object()}, {"phase": "deploying"}):
            me, ran, _ = self.world(**kw)
            self.assertEqual(engine.Deployer._route_repair(me), [])
            self.assertFalse(any("restart" in c for c in ran))


if __name__ == "__main__":
    unittest.main()
