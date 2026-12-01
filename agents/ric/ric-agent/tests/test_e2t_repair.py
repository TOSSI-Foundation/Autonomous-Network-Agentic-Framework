# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""E2 Termination running but unknown to the E2 Manager is restarted after a grace time, once per 10 min (live 2026-11-30)."""
import types
import unittest

from ric_agent import engine


class E2tRepair(unittest.TestCase):
    def world(self, e2t="[]", phase="healthy", job=None, deps="deployment.apps/deployment-ricplt-e2term-alpha"):
        ran, state = [], {"installed": True, "phase": phase}
        now = [1000.0]

        def sh(cmd, timeout=0):
            ran.append(cmd)
            if "e2t/list" in cmd:
                return 0, f"{e2t}\n200"
            if "get deploy" in cmd:
                return 0, deps
            return 0, ""
        me = types.SimpleNamespace(
            E2T_GRACE_S=engine.Deployer.E2T_GRACE_S, E2T_EVERY_S=engine.Deployer.E2T_EVERY_S,
            cfg=types.SimpleNamespace(namespaces=["ricplt"], kong_http=32180), job=job, sh=sh, clock=lambda: now[0],
            state=lambda: state, node_ip=lambda: "10.0.0.1", _set=lambda **kw: state.update(kw),
            _tell_master=lambda *a, **k: None)
        return me, ran, now, state

    def restarts(self, ran):
        return [c for c in ran if "rollout restart" in c]

    def test_unknown_e2t_is_restarted_after_the_grace_time_once_per_ten_minutes(self):
        me, ran, now, _ = self.world()
        self.assertEqual(engine.Deployer._e2t_repair(me), [])               # first seen: only noted
        now[0] += 60
        self.assertEqual(engine.Deployer._e2t_repair(me), [])               # within the grace time
        now[0] += 70
        self.assertEqual(engine.Deployer._e2t_repair(me), ["deployment-ricplt-e2term-alpha"])
        self.assertIn("kubectl rollout restart deployment/deployment-ricplt-e2term-alpha -n ricplt", ran)
        now[0] += 200
        engine.Deployer._e2t_repair(me)
        now[0] += 200
        self.assertEqual(engine.Deployer._e2t_repair(me), [])               # not again within 10 min
        self.assertEqual(len(self.restarts(ran)), 1)

    def test_a_known_e2t_is_left_alone(self):
        me, ran, now, state = self.world(e2t='[{"e2tAddress": "10.43.48.201:38000"}]')
        for _ in range(4):
            engine.Deployer._e2t_repair(me)
            now[0] += 300
        self.assertEqual(self.restarts(ran), [])
        self.assertFalse(state.get("e2t_unknown_since"))

    def test_nothing_is_touched_while_a_job_runs_or_the_ric_is_not_up(self):
        for kw in ({"job": object()}, {"phase": "deploying"}):
            me, ran, now, _ = self.world(**kw)
            for _ in range(3):
                engine.Deployer._e2t_repair(me)
                now[0] += 300
            self.assertEqual(self.restarts(ran), [])

    def test_no_e2t_deployment_no_restart(self):
        me, ran, now, _ = self.world(deps="")
        for _ in range(3):
            engine.Deployer._e2t_repair(me)
            now[0] += 300
        self.assertEqual(self.restarts(ran), [])


if __name__ == "__main__":
    unittest.main()
