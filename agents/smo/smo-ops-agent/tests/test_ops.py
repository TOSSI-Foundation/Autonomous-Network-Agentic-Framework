# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
import fcntl
import json
import unittest

from smo_ops_agent import gate as gatemod
from smo_ops_agent.engine import Ops
from smo_ops_agent.kube import Kube
from tests.fakes import Cluster, Deploy, ScriptedModel, config, pod

ORIG_TCP = Kube.tcp

EVICTED = dict(phase="Failed", reason="Evicted", message='Usage of EmptyDir volume "logs" exceeds the limit "500Mi".')


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


def world(autonomy="L3", model=None, **deploy_state):
    d, cl, clock = Deploy(**deploy_state), Cluster(), Clock()
    cfg = config(d)
    o = Ops(cfg, model=model, clock=clock, kube_factory=lambda kc: Kube(cfg, kc, runner=cl.run), threaded=False, sleep=lambda s: None)
    o.gov.set("test", autonomy=autonomy)
    return d, cl, clock, o


class GateTests(unittest.TestCase):
    def test_acts_only_when_the_deploy_agent_is_idle_and_the_smo_was_up_before(self):
        d = Deploy()
        self.assertTrue(gatemod.check(config(d)).may_act)

    def test_waits_while_the_deploy_agent_deploys(self):
        d = Deploy(phase="deploying")
        g = gatemod.check(config(d))
        self.assertFalse(g.may_act)
        self.assertTrue(g.quiet)

    def test_waits_while_a_deploy_job_holds_the_lock(self):
        d = Deploy()
        f = open(d.dir / "lock", "a+")
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            g = gatemod.check(config(d))
            self.assertFalse(g.may_act)
            self.assertTrue(g.quiet)
            with self.assertRaises(gatemod.Held):
                with gatemod.deploy_lock(config(d)):
                    pass
        finally:
            f.close()

    def test_first_deployment_unsettled_is_left_to_the_deploy_agent_and_the_operator(self):
        for phase in ("failing", "partial"):
            d = Deploy(phase=phase, healthy_once=False, accepted=False)
            g = gatemod.check(config(d))
            self.assertFalse(g.may_act, phase)
            self.assertTrue(g.quiet, phase)

    def test_kept_as_it_is_counts_as_settled(self):
        d = Deploy(phase="degraded", healthy_once=False, accepted=True)
        self.assertTrue(gatemod.check(config(d)).may_act)

    def test_an_smo_the_deploy_agent_did_not_install_is_only_watched(self):
        d = Deploy(installed=False)
        g = gatemod.check(config(d))
        self.assertFalse(g.may_act)
        self.assertFalse(g.quiet)           # it still tells; it does not act
        self.assertTrue(gatemod.check(config(d, adopt=True)).may_act)

    def test_waits_after_a_deploy_job_ended(self):
        d = Deploy()
        d.job_ended(1000.0)
        self.assertFalse(gatemod.check(config(d), now=1100.0).may_act)
        self.assertTrue(gatemod.check(config(d), now=1400.0).may_act)

    def test_while_the_ops_agent_changes_something_a_deploy_cannot_start(self):
        d = Deploy()
        with gatemod.deploy_lock(config(d)):
            f = open(d.dir / "lock", "a+")
            with self.assertRaises(OSError):         # what smo-agent's _start would hit: "another deploy is running"
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            f.close()

    def test_the_lock_is_refused_if_a_deploy_started_after_the_last_look(self):
        d = Deploy()
        c = config(d)
        self.assertTrue(gatemod.check(c).may_act)
        d.set(phase="deploying")
        with self.assertRaises(gatemod.Held):
            with gatemod.deploy_lock(c):
                pass


class KnownIssueTests(unittest.TestCase):
    def evicted(self, cl, n=2, **kw):
        cl.pods = [pod("onap", f"onap-x-ppnt-{i}", **EVICTED, **kw) for i in range(n)] + [pod("onap", "onap-x-ppnt-live", ready=True)]

    def test_removing_dead_pods_always_waits_for_the_operator_even_at_l3(self):
        d, cl, clock, o = world()
        self.evicted(cl)
        o.tick()
        n = o.notifications()
        self.assertEqual([x["kind"] for x in n], ["question"])      # no model here: asked, with the tidy-up as the only offer
        self.assertIsNone(n[0]["countdown_s"])
        self.assertIn("nothing is recovered", n[0]["question"]["not_established"])
        self.assertIn("apply", [x["id"] for x in n[0]["question"]["options"]])
        clock.advance(100_000)
        o.tick()
        self.assertEqual(cl.writes(), [])
        o.approve(n[0]["id"], "ann")
        o.tick()
        self.assertEqual(len(cl.writes()), 2)                         # only the two dead pods
        self.assertNotIn("onap-x-ppnt-live", " ".join(" ".join(w) for w in cl.writes()))
        clock.advance(31)
        o.tick()
        self.assertEqual(o.incidents_view(include_closed=True)[0]["status"], "resolved")

    def test_a_known_restart_fix_still_proceeds_after_ten_minutes_at_l3(self):
        d, cl, clock, o = world()
        cl.pods = [pod("nonrtric", "pms-7d9f6b5c8-abcde", waiting="CrashLoopBackOff", ready=False, restarts=7)]
        o.learned.append({"cause": "crash-loop", "workload": "pms", "namespace": "nonrtric", "action": "restart_workload", "ok": 2, "fail": 0})
        cl.logs["pms-7d9f6b5c8-abcde"] = "x"
        o.tick()
        n = o.notifications()[0]
        self.assertEqual(n["kind"], "notice")
        self.assertEqual(n["countdown_s"], 600)
        clock.advance(601)
        o.tick()                                                       # the logs were never read for this incident: the guard refuses, it does not restart blind
        self.assertEqual(cl.writes(), [])

    def test_the_operator_can_apply_now_or_hold(self):
        d, cl, clock, o = world()
        self.evicted(cl, 1)
        o.tick()
        iid = o.notifications()[0]["id"]
        o.approve(iid, "ann")
        o.tick()
        self.assertEqual(len(cl.writes()), 1)
        d2, cl2, clock2, o2 = world()
        self.evicted(cl2, 1)
        o2.tick()
        o2.hold(o2.notifications()[0]["id"], "ann")
        clock2.advance(5000)
        o2.tick()
        self.assertEqual(cl2.writes(), [])

    def test_at_l2_nothing_proceeds_without_the_operator(self):
        d, cl, clock, o = world("L2")
        self.evicted(cl, 1)
        o.tick()
        self.assertIsNone(o.notifications()[0]["countdown_s"])
        clock.advance(5000)
        o.tick()
        self.assertEqual(cl.writes(), [])
        o.approve(o.notifications()[0]["id"], "ann")
        o.tick()
        self.assertEqual(len(cl.writes()), 1)

    def test_at_l1_it_only_tells(self):
        d, cl, clock, o = world("L1")
        self.evicted(cl, 1)
        o.tick()
        with self.assertRaises(ValueError):
            o.approve(o.notifications()[0]["id"], "ann")
        clock.advance(5000)
        o.tick()
        self.assertEqual(cl.writes(), [])

    def test_the_kill_switch_stops_a_fix(self):
        d, cl, clock, o = world()
        self.evicted(cl, 1)
        o.tick()
        o.gov.set("ann", frozen=True)
        clock.advance(5000)
        o.tick()
        self.assertEqual(cl.writes(), [])

    def test_a_notice_does_not_run_down_while_the_deploy_agent_works(self):
        d, cl, clock, o = world()
        cl.pods = [pod("nonrtric", "pms-7d9f6b5c8-abcde", waiting="CrashLoopBackOff", ready=False, restarts=7)]
        o.learned.append({"cause": "crash-loop", "workload": "pms", "namespace": "nonrtric", "action": "restart_workload", "ok": 2, "fail": 0})
        o.tick()
        d.set(phase="deploying")
        clock.advance(3000)
        o.tick()
        d.set(phase="healthy")
        o.tick()
        self.assertEqual(cl.writes(), [])
        self.assertGreater(o.notifications()[0]["countdown_s"], 500)       # the clock started again

    def test_nothing_is_opened_while_the_first_deployment_is_unsettled(self):
        d, cl, clock, o = world(phase="deploying", healthy_once=False)
        cl.pods = [pod("onap", "a-1", waiting="CrashLoopBackOff", ready=False, restarts=9)]
        o.tick()
        self.assertEqual(o.incidents_view(include_closed=True), [])
        self.assertFalse(any(c[:3] == ["kubectl", "get", "pods"] for c in cl.calls))      # it does not even look

    def test_a_dead_pod_of_a_data_workload_is_cleared_but_its_live_pod_is_never_restarted_unasked(self):
        d, cl, clock, o = world()
        cl.pods = [pod("smo", "db-0", **EVICTED, owner=("StatefulSet", "db"), pvc=True), pod("smo", "db-1", owner=("StatefulSet", "db"), pvc=True)]
        o.tick()
        self.assertEqual(o.notifications()[0]["countdown_s"], None)        # a data workload waits for the operator
        clock.advance(5000)
        o.tick()
        self.assertEqual(cl.writes(), [])

    def test_a_namespace_outside_the_three_is_never_looked_at_or_touched(self):
        d, cl, clock, o = world()
        cl.pods = [pod("kube-system", "coredns-1", **EVICTED), pod("strimzi-system", "op-1", **EVICTED)]
        o.tick()
        self.assertEqual(o.incidents_view(include_closed=True), [])

    def test_a_missing_image_is_a_notice_without_a_fix(self):
        d, cl, clock, o = world()
        cl.pods = [pod("smo", "minio-1", waiting="ImagePullBackOff", ready=False)]
        cl.events["minio-1"] = [{"type": "Warning", "reason": "Failed", "message": 'Failed to pull image "minio/minio:RELEASE.X": manifest unknown: not found'}]
        o.tick()
        n = o.notifications()[0]
        self.assertEqual(n["kind"], "info")
        clock.advance(5000)
        o.tick()
        self.assertEqual(cl.writes(), [])

    def test_a_cleared_cause_closes_its_incident(self):
        d, cl, clock, o = world()
        self.evicted(cl, 1)
        o.tick()
        cl.pods = []
        cl.pods = [pod("onap", "onap-x-ppnt-live")]
        o.tick()
        self.assertEqual(o.notifications(), [])


class DeadPodTests(unittest.TestCase):
    def test_phase_unknown_is_never_dead_because_it_may_still_run(self):
        d, cl, clock, o = world()
        cl.pods = [pod("onap", "a-1", phase="Unknown")]
        o.tick()
        self.assertEqual(o.incidents_view()[0]["cause"], "state-unknown")
        self.assertEqual(o.notifications()[0]["kind"], "question")
        clock.advance(9999)
        o.tick()
        self.assertEqual(cl.writes(), [])

    def test_the_guard_refuses_dead_pods_when_nothing_of_the_workload_serves_unless_the_operator_approved(self):
        from smo_ops_agent import actions
        d, cl, clock, o = world()
        cl.pods = [pod("onap", "w-ppnt-1", **EVICTED)]            # the only trace; no live pod
        prop = {"action": "clear_failed_pods", "namespace": "onap", "workload": "w-ppnt", "kind": "deployment"}
        kube = Kube(o.cfg, "", runner=cl.run)
        with self.assertRaises(actions.Refused):
            actions.execute(o.cfg, kube, prop, operator_approved=False, logs_read=True, history=[], key="k")
        self.assertEqual(cl.writes(), [])
        actions.execute(o.cfg, kube, prop, operator_approved=True, logs_read=True, history=[], key="k")
        self.assertEqual(len(cl.writes()), 1)

    def test_a_lone_pod_nobody_recreates_is_refused_by_the_guard_unasked(self):
        from smo_ops_agent import actions
        d, cl, clock, o = world()
        cl.pods = [pod("onap", "debug-tool", **EVICTED, owner=("", None)), pod("onap", "other-1")]
        cl.pods[0]["metadata"]["ownerReferences"] = []
        prop = {"action": "clear_failed_pods", "namespace": "onap", "workload": "debug-tool", "kind": "pod"}
        with self.assertRaises(actions.Refused):
            actions.execute(o.cfg, Kube(o.cfg, "", runner=cl.run), prop, operator_approved=False, logs_read=True, history=[], key="k")
        self.assertEqual(cl.writes(), [])

    def test_the_pods_record_is_saved_before_it_is_removed(self):
        d, cl, clock, o = world()
        cl.pods = [pod("onap", "w-ppnt-1", **EVICTED), pod("onap", "w-ppnt-2")]
        cl.logs["w-ppnt-1"] = "last words"
        o.tick()
        o.approve(o.notifications()[0]["id"], "ann")
        o.tick()
        rec = [a for a in o.store.audit_tail() if a["what"].startswith("kept the record")]
        self.assertEqual(len(rec), 1)
        self.assertIn("last words", rec[0]["log_tail"])
        self.assertIn("EmptyDir", rec[0]["message"])


class DeadPodRecoveryTests(unittest.TestCase):
    def conclude(self, d, proposal, quotes, explain):
        return ScriptedModel([
            {"text": "", "calls": [{"id": "1", "name": "pod_describe", "input": {"namespace": "onap", "pod": "w-ppnt-1"}}]},
            {"text": "", "calls": [{"id": "2", "name": "list_pods", "input": {"namespace": "onap", "workload": "w-ppnt"}}]},
            {"text": "", "calls": [{"id": "4", "name": "pod_logs", "input": {"namespace": "onap", "pod": "w-ppnt-1"}}]},
            {"text": "", "calls": [{"id": "5", "name": "workload_spec", "input": {"namespace": "onap", "kind": "deployment", "name": "w-ppnt"}}]},
            {"text": "", "calls": [{"id": "3", "name": "conclude", "input": {"cause": "evicted: the logs emptyDir passed its limit", "quotes": quotes,
                                                                             "proposal": proposal, "explain": explain}}]}], d.dir)

    def run_it(self, pods, proposal, quotes):
        d = Deploy()
        m = self.conclude(d, proposal, quotes, "e")
        d2, cl, clock, o = world(model=m)
        cl.pods = pods
        o.tick()
        return cl, clock, o, m

    def test_the_model_is_asked_about_dead_pods_and_told_to_recover_first(self):
        cl, clock, o, m = self.run_it([pod("onap", "w-ppnt-1", **EVICTED), pod("onap", "w-ppnt-2")], "clear_failed_pods", [])
        self.assertEqual(m.asked, 5)
        inc = o.incidents_view()[0]
        self.assertEqual(inc["status"], "asked")
        self.assertFalse(inc["known"])
        q = o.notifications()[0]
        self.assertEqual(q["kind"], "question")
        self.assertEqual(q["question"]["proposal"].startswith("remove"), True)
        self.assertIn("recovers nothing", q["question"]["proposal"])        # cleanup is labelled as cleanup, never as a recovery
        clock.advance(100_000)
        o.tick()
        self.assertEqual(cl.writes(), [])

    def test_when_nothing_serves_the_model_proposes_a_restart_and_the_operator_applies_it(self):
        cl, clock, o, m = self.run_it([pod("onap", "w-ppnt-1", **EVICTED)], "restart_workload", [])
        q = o.notifications()[0]["question"]
        self.assertIn("restart", q["proposal"])
        self.assertIn("apply", [x["id"] for x in q["options"]])
        o.answer(o.notifications()[0]["id"], "apply", "ann")
        o.tick()
        self.assertEqual(cl.writes()[0][:3], ["kubectl", "rollout", "restart"])

    def test_the_investigation_task_tells_the_model_a_dead_pod_cannot_be_revived(self):
        seen = []
        d = Deploy()
        m = self.conclude(d, "none", [], "e")
        orig = m.complete
        m.complete = lambda system, items, tools: (seen.append(items[0]["text"]), orig(system, items, tools))[1]
        d2, cl, clock, o = world(model=m)
        cl.pods = [pod("onap", "w-ppnt-1", **EVICTED), pod("onap", "w-ppnt-2")]
        o.tick()
        self.assertIn("cannot be revived", seen[0])
        self.assertIn("emptyDir", seen[0])


class AgentRecoveryTests(unittest.TestCase):
    """The model acts, as the dashboard's fault-fix agent does: it reads, asks for a change, sees the result, checks, concludes."""

    def turns(self, *calls):
        return [{"text": "thinking", "calls": [{"id": f"c{i}", "name": n, "input": a}]} for i, (n, a) in enumerate(calls)]

    def setup(self, autonomy="L3"):
        d = Deploy()
        calls = [("pod_describe", {"namespace": "onap", "pod": "w-ppnt-1"}), ("pod_logs", {"namespace": "onap", "pod": "w-ppnt-1"}),
                 ("workload_spec", {"namespace": "onap", "kind": "deployment", "name": "w-ppnt"}),
                 ("set_emptydir_limit", {"namespace": "onap", "kind": "deployment", "name": "w-ppnt", "volume": "logs", "size": "2Gi", "why": "the logs volume passed 500Mi"}),
                 ("list_pods", {"namespace": "onap", "workload": "w-ppnt"}),
                 ("conclude", {"cause": "the logs emptyDir passed 500Mi", "quotes": ["exceeds the limit"], "recovered": True, "person_must": "raise the logs sizeLimit in the chart values",
                               "proposal": "none", "explain": "done"})]
        m = ScriptedModel(self.turns(*calls), d.dir)
        d2, cl, clock, o = world(autonomy, model=m)
        cl.workloads["w-ppnt"] = {"spec": {"replicas": 1, "template": {"spec": {"volumes": [{"name": "logs", "emptyDir": {"sizeLimit": "500Mi"}}], "containers": []}}}, "status": {}}
        cl.pods = [pod("onap", "w-ppnt-1", **EVICTED), pod("onap", "w-ppnt-2")]
        cl.logs["w-ppnt-1"] = "last words"
        cl.describe = None
        return cl, clock, o, m

    def test_the_model_asks_for_the_root_cause_fix_and_continues_after_it(self):
        cl, clock, o, m = self.setup()
        o.tick()
        n = o.notifications()[0]
        self.assertEqual(n["kind"], "question")
        self.assertIn("raise the emptyDir 'logs' limit", n["question"]["proposal"])
        self.assertEqual(cl.writes(), [])                                  # nothing is changed before the operator says so
        o.answer(n["id"], "apply", "ann")
        o.tick()
        self.assertEqual(cl.writes()[0][:2], ["kubectl", "patch"])
        self.assertIn("2Gi", " ".join(cl.writes()[0]))
        inc = o.incidents_view(include_closed=True)[0] if o.incidents_view(include_closed=True) else None
        full = o.view(o._get(inc["id"]), full=True)
        self.assertTrue(full["investigation"]["recovered"])
        inc = next(iter(o.incidents.values()))
        self.assertEqual(inc["status"], "verifying")                         # recovered counts only once it has stayed clear
        self.assertTrue(any("raise the logs sizeLimit" in l["text"] for l in inc["log"]))      # what a person must still do is said

    def test_at_l3_a_change_the_model_backs_with_evidence_is_applied_after_the_notice_then_checked(self):
        cl, clock, o, m = self.setup()
        m.turns[3]["calls"][0]["input"]["evidence"] = ['Usage of EmptyDir volume "logs" exceeds the limit "500Mi".']
        o.tick()
        n = o.notifications()[0]
        self.assertEqual(n["kind"], "notice")
        self.assertEqual(n["countdown_s"], 600)
        self.assertEqual(cl.writes(), [])
        clock.advance(601)
        o.tick()
        self.assertEqual(cl.writes()[0][:2], ["kubectl", "patch"])            # applied by the agent: the notice stood unanswered
        inc = next(iter(o.incidents.values()))
        self.assertTrue(inc["investigation"]["recovered"])                    # the model went on, checked, and concluded
        self.assertTrue(str(inc["fixed_by"]).startswith("agent"))

    def test_after_a_change_the_incident_is_watched_before_it_counts_as_resolved_and_no_tidy_up_is_asked_for_a_terminating_pod(self):
        d = Deploy()
        calls = [("pod_events", {"namespace": "nonrtric", "pod": "pms-7d9f6b5c8-abcde"}), ("pod_logs", {"namespace": "nonrtric", "pod": "pms-7d9f6b5c8-abcde"}),
                 ("pod_describe", {"namespace": "nonrtric", "pod": "pms-7d9f6b5c8-abcde"}),
                 ("restart_workload", {"namespace": "nonrtric", "kind": "deployment", "name": "pms", "evidence": ["a restart clears the hang"]}),
                 ("clear_failed_pods", {"namespace": "nonrtric", "workload": "pms", "kind": "deployment"})]
        m = ScriptedModel(self.turns(*calls), d.dir)
        d2, cl, clock, o = world(model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "ERROR worker hung; a restart clears the hang"
        old = pod("nonrtric", "pms-7d9f6b5c8-abcde", ready=False, age=600)
        cl.pods = [old]
        o.tick()
        self.assertEqual(o.notifications()[0]["countdown_s"], 600)
        clock.advance(601)
        import time as _t

        def rolled():                                                        # what a rollout restart does: a new pod, the old one terminating
            old["metadata"]["deletionTimestamp"] = _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(clock()))
            cl.pods = [old, pod("nonrtric", "pms-7d9f6b5c8-zzzzz")]
        cl.on_restart = rolled
        o.tick()
        inc = next(iter(o.incidents.values()))
        self.assertIn("1 of 1 pod(s)", inc["applied"]["detail"])            # the terminating pod is not counted
        sess = inc["session"]["items"]
        self.assertTrue(any("Terminating is already going away" in str(i.get("result", "")) for i in sess))
        cl.pods = [pod("nonrtric", "pms-7d9f6b5c8-zzzzz")]
        o.tick()
        self.assertEqual(inc["status"], "verifying")                         # not resolved at once
        clock.advance(61)
        o.tick()
        self.assertEqual(inc["status"], "resolved")

    def test_at_l1_the_change_is_refused_and_the_model_is_told_to_put_it_in_its_conclusion(self):
        cl, clock, o, m = self.setup("L1")
        o.tick()
        self.assertEqual(cl.writes(), [])
        self.assertNotIn("raise the emptyDir", " ".join(x["question"]["proposal"] for x in o.notifications() if x["question"]))

    def test_a_change_before_the_logs_were_read_is_not_even_asked(self):
        d = Deploy()
        m = ScriptedModel(self.turns(("restart_workload", {"namespace": "onap", "kind": "deployment", "name": "w-ppnt"}),
                                     ("conclude", {"cause": "c", "quotes": [], "proposal": "none", "explain": "e"})), d.dir)
        d2, cl, clock, o = world(model=m)
        cl.pods = [pod("onap", "w-ppnt-1", **EVICTED)]
        o.tick()
        self.assertEqual(cl.writes(), [])
        self.assertTrue(any("not yet" in str(i.get("result", "")) for i in o.incidents[next(iter(o.incidents))]["session"]["items"]))

    def test_a_guard_refusal_goes_back_to_the_model_which_changes_its_plan(self):
        cl, clock, o, m = self.setup()
        cl.workloads["w-ppnt"]["spec"]["template"]["spec"]["volumes"][0]["emptyDir"]["sizeLimit"] = "3Gi"      # already above what it asks for
        o.tick()
        o.answer(o.notifications()[0]["id"], "apply", "ann")
        o.tick()
        self.assertEqual(cl.writes(), [])
        refused = [i for i in o.incidents[next(iter(o.incidents))]["session"]["items"] if i["role"] == "tool" and "NOT made" in i["result"]]
        self.assertTrue(refused)

    def test_the_operator_can_decline_and_tell_the_model_something(self):
        cl, clock, o, m = self.setup()
        o.tick()
        o.answer(o.notifications()[0]["id"], "ask", "ann", "do not touch limits, restart it instead")
        self.assertEqual(cl.writes(), [])
        sess = o.incidents[next(iter(o.incidents))]["session"]
        self.assertTrue(any(i["role"] == "user" and "restart it instead" in i.get("text", "") for i in sess["items"]))

    def test_the_emptydir_limit_is_only_raised_and_capped(self):
        from smo_ops_agent import actions
        cl, clock, o, m = self.setup()
        kube = Kube(o.cfg, "", runner=cl.run)
        base = {"action": "set_emptydir_limit", "namespace": "onap", "workload": "w-ppnt", "kind": "deployment", "volume": "logs"}
        for size in ("100Mi", "500Mi", "64Gi", "lots"):
            with self.assertRaises(actions.Refused):
                actions.execute(o.cfg, kube, {**base, "size": size}, operator_approved=True, logs_read=True, history=[], key="k")
        self.assertEqual(cl.writes(), [])


class UnknownIssueTests(unittest.TestCase):
    CRASH = [pod("nonrtric", "pms-7d9f6b5c8-abcde", waiting="CrashLoopBackOff", ready=False, restarts=7)]

    def concluding(self, state_dir, quotes, proposal="restart_workload", logs=True):
        turns = [{"text": "", "calls": [{"id": "e", "name": "pod_events", "input": {"namespace": "nonrtric", "pod": "pms-7d9f6b5c8-abcde"}}]},
                 {"text": "", "calls": [{"id": "s", "name": "workload_spec", "input": {"namespace": "nonrtric", "kind": "deployment", "name": "pms"}}]}]
        if logs:
            turns.append({"text": "", "calls": [{"id": "1", "name": "pod_logs", "input": {"namespace": "nonrtric", "pod": "pms-7d9f6b5c8-abcde"}}]})
        turns.append({"text": "", "calls": [{"id": "2", "name": "conclude", "input": {"cause": "it lost its database connection", "quotes": quotes,
                                                                                         "proposal": proposal, "explain": "restart once the database is back"}}]})
        return ScriptedModel(turns, state_dir)

    def test_a_fix_the_model_found_with_evidence_proceeds_at_l3_after_its_notice(self):
        d = Deploy()
        m = self.concluding(d.dir, ["connection refused to postgres:5432"])
        d2, cl, clock, o = world(model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "ERROR connection refused to postgres:5432\nretrying"
        cl.pods = self.CRASH
        o.tick()
        n = o.notifications()[0]
        self.assertEqual(n["kind"], "notice")                       # found = known now: the autonomy level decides
        self.assertEqual(n["countdown_s"], 600)
        clock.advance(599)
        o.tick()
        self.assertEqual(cl.writes(), [])
        clock.advance(2)
        o.tick()
        self.assertEqual(cl.writes()[0][:3], ["kubectl", "rollout", "restart"])

    def test_the_same_found_fix_waits_for_approval_at_l2_and_is_only_proposed_at_l1(self):
        for level in ("L2", "L1"):
            d = Deploy()
            m = self.concluding(d.dir, ["connection refused to postgres:5432"])
            d2, cl, clock, o = world(level, model=m)
            cl.logs["pms-7d9f6b5c8-abcde"] = "ERROR connection refused to postgres:5432"
            cl.pods = self.CRASH
            o.tick()
            n = o.notifications()[0]
            self.assertEqual(n["kind"], "notice" if level == "L2" else "info", level)
            self.assertIsNone(n["countdown_s"])
            clock.advance(10_000)
            o.tick()
            self.assertEqual(cl.writes(), [], level)
            if level == "L2":
                o.approve(n["id"], "ann")
                o.tick()
                self.assertEqual(cl.writes()[0][:3], ["kubectl", "rollout", "restart"])
            else:
                with self.assertRaises(ValueError):
                    o.approve(n["id"], "ann")

    def test_a_fix_found_at_l1_is_offered_once_the_level_is_raised(self):
        d = Deploy()
        m = self.concluding(d.dir, ["connection refused to postgres:5432"])
        d2, cl, clock, o = world("L1", model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "ERROR connection refused to postgres:5432"
        cl.pods = self.CRASH
        o.tick()
        self.assertEqual(o.notifications()[0]["kind"], "info")
        o.gov.set("ann", autonomy="L3")
        o.tick()
        n = o.notifications()[0]
        self.assertEqual(n["kind"], "notice")
        self.assertEqual(n["countdown_s"], 600)
        clock.advance(601)
        o.tick()
        self.assertEqual(cl.writes()[0][:3], ["kubectl", "rollout", "restart"])

    def test_a_fix_without_matching_evidence_is_a_question_not_an_action(self):
        d = Deploy()
        m = self.concluding(d.dir, ["something the logs never said"])
        d2, cl, clock, o = world(model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "ERROR connection refused to postgres:5432"
        cl.pods = self.CRASH
        o.tick()
        q = o.notifications()[0]
        self.assertEqual(q["kind"], "question")
        clock.advance(10_000)
        o.tick()
        self.assertEqual(cl.writes(), [])

    def test_a_quote_that_is_not_in_the_evidence_is_dropped_and_said_so(self):
        d = Deploy()
        m = self.concluding(d.dir, ["connection refused to postgres:5432", "disk is full"])
        d2, cl, clock, o = world(model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "ERROR connection refused to postgres:5432"
        cl.pods = self.CRASH
        o.tick()
        q = o.notifications()[0]["question"]
        self.assertEqual(q["verdict"], "PARTLY EVIDENCED")
        self.assertEqual(q["quotes_dropped"], 1)

    def test_a_restart_proposed_without_reading_the_logs_cannot_be_applied(self):
        d = Deploy()
        m = self.concluding(d.dir, [], logs=False)
        d2, cl, clock, o = world(model=m)
        cl.pods = self.CRASH
        o.tick()
        q = o.notifications()[0]["question"]
        self.assertNotIn("apply", [x["id"] for x in q["options"]])

    def test_the_model_cannot_name_another_pod(self):
        d = Deploy()
        m = self.concluding(d.dir, [], proposal="delete_pod")
        m.turns[-1]["calls"][0]["input"]["pod"] = "some-other-pod"
        d2, cl, clock, o = world(model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "x"
        cl.pods = self.CRASH
        o.tick()
        self.assertEqual(o.incidents_view()[0]["proposal"]["action"], "manual")

    def test_without_a_model_the_operator_is_asked_with_the_evidence(self):
        d, cl, clock, o = world()
        cl.pods = self.CRASH
        o.tick()
        q = o.notifications()[0]
        self.assertEqual(q["kind"], "question")
        self.assertEqual([x["id"] for x in q["question"]["options"]][0], "skip")

    def test_a_fix_that_did_not_hold_asks_again_and_is_not_repeated_in_a_loop(self):
        d = Deploy()
        m = self.concluding(d.dir, ["connection refused to postgres:5432"])
        d2, cl, clock, o = world(model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "ERROR connection refused to postgres:5432"
        cl.pods = self.CRASH
        o.tick()
        o.answer(o.notifications()[0]["id"], "apply", "ann")
        o.tick()
        clock.advance(100)
        o.tick()
        n = o.notifications()[0]
        self.assertEqual(n["kind"], "question")
        self.assertIn("did not hold", n["question"]["text"])
        self.assertEqual(len(cl.writes()), 1)

    def test_a_fix_the_operator_approved_and_that_held_is_learned_and_then_noticed_not_asked(self):
        d = Deploy()
        m = self.concluding(d.dir, ["connection refused to postgres:5432"])
        d2, cl, clock, o = world(model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "ERROR connection refused to postgres:5432"
        cl.pods = self.CRASH
        o.tick()
        o.answer(o.notifications()[0]["id"], "apply", "ann")
        o.tick()
        cl.pods = [pod("nonrtric", "pms-7d9f6b5c8-zzzzz")]
        clock.advance(100)
        o.tick()
        self.assertEqual(len(o.learned), 1)
        cl.pods = self.CRASH
        clock.advance(10)
        o.tick()
        self.assertEqual(o.notifications()[0]["kind"], "notice")


class RateTests(unittest.TestCase):
    def test_two_fixes_in_an_hour_then_a_third_is_refused(self):
        from smo_ops_agent import actions
        cfg = config(Deploy())
        hist = [{"key": "k", "at": 1000.0}, {"key": "k", "at": 2000.0}]
        with self.assertRaises(actions.Refused):
            actions.check_rate(cfg, hist, "k", 2500.0)
        actions.check_rate(cfg, hist, "k", 1000.0 + 3700)           # the first has left the hour; the second is past the cooldown
        with self.assertRaises(actions.Refused):
            actions.check_rate(cfg, [{"key": "k", "at": 1000.0}], "k", 1500.0)    # cooldown
        actions.check_rate(cfg, hist, "other", 2500.0)

    def test_a_restart_is_refused_on_a_workload_that_was_just_restarted(self):
        d = Deploy()
        m = ScriptedModel([{"text": "", "calls": [{"id": "e", "name": "pod_events", "input": {"namespace": "nonrtric", "pod": "pms-7d9f6b5c8-abcde"}}]},
                           {"text": "", "calls": [{"id": "s", "name": "workload_spec", "input": {"namespace": "nonrtric", "kind": "deployment", "name": "pms"}}]},
                           {"text": "", "calls": [{"id": "1", "name": "pod_logs", "input": {"namespace": "nonrtric", "pod": "pms-7d9f6b5c8-abcde"}}]},
                           {"text": "", "calls": [{"id": "2", "name": "conclude", "input": {"cause": "c", "quotes": ["boom"], "proposal": "restart_workload", "explain": "e"}}]}], d.dir)
        d2, cl, clock, o = world(model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "boom"
        cl.pods = UnknownIssueTests.CRASH
        o.history.append({"key": "nonrtric/deployment/pms:crash-loop", "at": clock() - 60, "action": "restart_workload"})
        o.tick()
        o.answer(o.notifications()[0]["id"], "apply", "ann")
        o.tick()
        self.assertEqual(cl.writes(), [])
        self.assertIn("waiting 900 s", o.notifications()[0]["question"]["text"])



class ProbeTests(unittest.TestCase):
    """A pod can be Running and ready while its API is dead; the probes call every Service with pods behind it."""

    def world_with_service(self, answer):
        d, cl, clock, o = world()
        cl.pods = [pod("smo", "adapter-6ffc7446c8-pj9x6")]
        svc = {"metadata": {"name": "adapter"}, "spec": {"clusterIP": "10.0.0.9", "type": "ClusterIP", "ports": [{"port": 8080, "protocol": "TCP"}]}}
        ep = {"metadata": {"name": "adapter"}, "subsets": [{"addresses": [{"targetRef": {"kind": "Pod", "name": "adapter-6ffc7446c8-pj9x6"}}]}]}
        lonely = {"metadata": {"name": "alias"}, "spec": {"clusterIP": "10.0.0.8", "ports": [{"port": 5432}]}}
        orig = cl.run

        def run(args, timeout):
            if args[:3] == ["kubectl", "get", "svc"]:
                return 0, json.dumps({"items": [svc, lonely] if args[4] == "smo" else []})
            if args[:3] == ["kubectl", "get", "endpoints"]:
                return 0, json.dumps({"items": [ep, {"metadata": {"name": "alias"}}] if args[4] == "smo" else []})
            return orig(args, timeout)
        cl.run = run
        Kube.tcp = staticmethod(lambda ip, port, timeout=3: answer(ip, port))
        return d, cl, clock, o

    def tearDown(self):
        Kube.tcp = staticmethod(ORIG_TCP)

    def test_a_port_that_never_answered_is_not_a_fault(self):
        d, cl, clock, o = self.world_with_service(lambda ip, port: (False, "Connection refused"))
        for _ in range(5):
            o.tick()
        self.assertEqual(o.incidents_view(), [])                          # e.g. a Spring app with no web server
        self.assertEqual(o.status()["probes"][0]["state"], "never-answered")

    def test_a_ready_pod_whose_port_stopped_answering_becomes_a_finding_after_three_looks(self):
        state = {"ok": True}
        d, cl, clock, o = self.world_with_service(lambda ip, port: (state["ok"], "Connection refused"))
        o.tick()                                                             # it answered once: it is expected to answer
        state["ok"] = False
        for i in range(2):
            o.tick()
            self.assertEqual(o.incidents_view(), [], i)              # one or two failed probes are not a finding yet
        o.tick()
        inc = o.incidents_view()[0]
        self.assertEqual(inc["cause"], "api-down")
        self.assertIn("does not accept connections", inc["detail"])

    def test_a_service_with_no_pods_behind_it_is_never_called(self):
        called = []
        d, cl, clock, o = self.world_with_service(lambda ip, port: (called.append(ip), (True, "open"))[1])
        o.tick()
        self.assertNotIn("10.0.0.8", called)
        self.assertIn("10.0.0.9", called)
        self.assertEqual(o.status()["probes"][0]["state"], "ok")

    def test_an_answering_api_clears_the_count(self):
        state = {"ok": True}
        d, cl, clock, o = self.world_with_service(lambda ip, port: (state["ok"], "x"))
        o.tick(); o.tick()
        state["ok"] = True
        o.tick()
        state["ok"] = False
        o.tick(); o.tick()
        self.assertEqual(o.incidents_view(), [])


    def test_a_component_with_one_answering_port_is_serving(self):
        d, cl, clock, o = self.world_with_service(lambda ip, port: (port == 8080, "x"))
        o.prober.answered.add(("smo", "adapter", 5005))                     # even a port that once answered
        svc = {"metadata": {"name": "adapter"}, "spec": {"clusterIP": "10.0.0.9", "ports": [{"port": 8080}, {"port": 5005}]}}
        orig = cl.run
        cl.run = lambda a, t: (0, json.dumps({"items": [svc] if a[4] == "smo" else []})) if a[:3] == ["kubectl", "get", "svc"] else orig(a, t)
        for _ in range(4):
            o.tick()
        self.assertEqual(o.incidents_view(), [])                     # the debug port 5005 never answers; 8080 does


class EvidenceRuleTests(unittest.TestCase):
    def test_a_restart_for_a_cause_the_model_says_a_person_must_fix_is_not_a_found_fix(self):
        d = Deploy()
        pre = [{"text": "", "calls": [{"id": n, "name": n, "input": {"namespace": "nonrtric", "pod": "pms-7d9f6b5c8-abcde", "kind": "deployment", "name": "pms"}}]}
               for n in ("pod_events", "pod_logs", "workload_spec")]
        m = ScriptedModel(pre + [{"text": "", "calls": [{"id": "c", "name": "conclude", "input": {
            "cause": "it cannot resolve its upstream", "quotes": ["UnknownHostException"], "person_must": "set the right upstream host in the chart",
            "proposal": "restart_workload", "explain": "e"}}]}], d.dir)
        d2, cl, clock, o = world(model=m)
        cl.logs["pms-7d9f6b5c8-abcde"] = "java.net.UnknownHostException: focom-cluster-control-plane"
        cl.pods = [pod("nonrtric", "pms-7d9f6b5c8-abcde", waiting="CrashLoopBackOff", ready=False, restarts=7)]
        o.tick()
        n = o.notifications()[0]
        self.assertEqual(n["kind"], "question")                    # asked, not a countdown: a restart would only churn
        clock.advance(10_000)
        o.tick()
        self.assertEqual(cl.writes(), [])

    def test_the_model_cannot_conclude_a_crash_loop_without_reading_events_logs_and_spec(self):
        d = Deploy()
        m = ScriptedModel([{"text": "", "calls": [{"id": "1", "name": "conclude", "input": {"cause": "guess", "quotes": [], "proposal": "restart_workload", "explain": "e"}}]}], d.dir)
        d2, cl, clock, o = world(model=m)
        cl.pods = [pod("nonrtric", "pms-7d9f6b5c8-abcde", waiting="CrashLoopBackOff", ready=False, restarts=7)]
        o.tick()
        items = next(iter(o.incidents.values()))["session"]["items"]
        self.assertTrue(any("not yet: for a crash-loop read pod_events, pod_logs, workload_spec first" in str(i.get("result", "")) for i in items))
        self.assertEqual(cl.writes(), [])

    def test_the_same_call_three_times_is_refused(self):
        d = Deploy()
        same = {"text": "", "calls": [{"id": "x", "name": "pod_events", "input": {"namespace": "nonrtric", "pod": "pms-7d9f6b5c8-abcde"}}]}
        m = ScriptedModel([same, same, same], d.dir)
        d2, cl, clock, o = world(model=m)
        cl.pods = [pod("nonrtric", "pms-7d9f6b5c8-abcde", waiting="CrashLoopBackOff", ready=False, restarts=7)]
        o.tick()
        items = next(iter(o.incidents.values()))["session"]["items"]
        self.assertTrue(any("already called pod_events with these exact arguments 2 times" in str(i.get("result", "")) for i in items))


class RevertTests(unittest.TestCase):
    def test_an_emptydir_change_can_be_undone_and_a_restart_cannot(self):
        from smo_ops_agent import actions
        d, cl, clock, o = world()
        cl.workloads["w"] = {"spec": {"template": {"spec": {"volumes": [{"name": "logs", "emptyDir": {"sizeLimit": "1Gi"}}]}}}}
        kube = Kube(o.cfg, "", runner=cl.run)
        res = actions.revert(o.cfg, kube, {"undo": {"action": "set_emptydir_limit", "namespace": "onap", "kind": "deployment", "workload": "w", "volume": "logs", "was": "500Mi", "now": "1Gi"}})
        self.assertIn("back to 500Mi", res["did"])
        self.assertIn("500Mi", " ".join(cl.writes()[0]))
        with self.assertRaises(actions.Refused):
            actions.revert(o.cfg, kube, {"undo": None})

    def test_an_undo_is_refused_when_somebody_changed_the_limit_since(self):
        from smo_ops_agent import actions
        d, cl, clock, o = world()
        cl.workloads["w"] = {"spec": {"template": {"spec": {"volumes": [{"name": "logs", "emptyDir": {"sizeLimit": "3Gi"}}]}}}}
        with self.assertRaises(actions.Refused):
            actions.revert(o.cfg, Kube(o.cfg, "", runner=cl.run), {"undo": {"action": "set_emptydir_limit", "namespace": "onap", "kind": "deployment", "workload": "w", "volume": "logs", "was": "500Mi", "now": "1Gi"}})
        self.assertEqual(cl.writes(), [])


if __name__ == "__main__":
    unittest.main()
