"""The network builder's plan (Q104): checked, turned into steps, run in order through each domain's own deploy agent;
what is already right is skipped; a failing optional part never undoes the core and the RAN."""
import json

from deploy_agent import plan as pl


def base(**more):
    return {"core": {"server": "host", "answers": None}, "ran": {"server": "host", "stack": "sim-ues"}, **more}


def test_core_and_ran_are_required():
    _, errs = pl.validate({})
    assert any("no core" in e for e in errs) and any("no RAN stack" in e for e in errs)
    _, errs = pl.validate(base())
    assert errs == []


def test_xapps_need_a_ric_and_good_names():
    _, errs = pl.validate(base(xapps=["kpimon"]))
    assert any("add the RIC" in e for e in errs)
    _, errs = pl.validate(base(ric={}, xapps=["KPI mon", "kpimon", "kpimon"]))
    assert any("lowercase" in e for e in errs) and any("named twice" in e for e in errs)


def test_steps_follow_the_order_and_only_what_was_chosen():
    p, _ = pl.validate(base())
    assert [s["id"] for s in pl.steps(p)] == ["agents", "core", "ran-link", "ran", "check"]
    p, _ = pl.validate(base(ric={"server": "two"}, smo={}, xapps=["kpimon", "hw-go"]))
    assert [s["id"] for s in pl.steps(p)] == ["agents", "core", "ran-link", "ran", "ric", "e2", "smo", "a1",
                                             "xapp:kpimon", "xapp:hw-go", "check"]
    assert pl.units(p) == ["tossi-ran-deploy.service", "tossi-ric-deploy.service", "tossi-smo-deploy.service",
                           "tossi-xapp-deploy.service"]


# ---- the runner, with fakes ----

class Thread:                                  # runs the target at once: the test reads the job when it has ended
    def __init__(self, target, daemon=True):
        self.target = target

    def start(self):
        self.target()


class Linker:
    def __init__(self, calls):
        self.calls = calls

    def prepare(self, core, server, stack, say=print):
        self.calls.append(("prepare", core, server, stack))


class Svc:
    def __init__(self, calls, deployed=True):
        self.calls, self.deployed, self.running, self.last = calls, deployed, None, {}

    def status(self, target):
        return {"deployed": self.deployed}

    def apply(self, answers, prepare, target):
        self.calls.append(("core-apply", target))
        self.last, self.deployed = {"ok": True}, True
        return 202, {"ok": True}

    def linker(self):
        return Linker(self.calls)


class FakeAgent:
    def __init__(self, name, calls, fail=(), running=(), phase="idle", xapps=()):
        self.name, self.calls, self.fail, self.run, self.phase, self.xapps = name, calls, fail, running, phase, xapps

    def call(self, method, path, body=None, timeout=60):
        self.calls.append((self.name, method, path.split("?")[0]))
        if path == "/running":
            return {"running": list(self.run)}
        if path == "/targets":
            return {"selected": "host"}
        if path == "/status":
            return {"phase": self.phase}
        if path == "/e2" and method == "GET":
            return {"rics": [{"name": "ric-host", "context": "host", "addr": "10.0.0.5", "port": 36422}],
                    "stacks": [{"stack": "sim-ues", "connected_to": "ric-host" if self.phase == "healthy" else None}]}
        if path.startswith("/xapps?"):
            return {"xapps": list(self.xapps)}
        if method == "POST" and (path.endswith("/deploy") or path.endswith("/install") or path == "/pms/sync"):
            return {"id": f"{self.name}-1", "state": "running"}
        return {}

    def wait(self, job, say, sleep=None, clock=None, timeout_s=0):
        if self.name in self.fail:
            raise RuntimeError(f"the {self.name} job failed: boom")


def runner(tmp_path, agents, svc, control_calls):
    def control(unit, action):
        control_calls.append((unit, action))
        return 200, {"ok": True, "changed": False}
    return pl.Runner(svc, str(tmp_path), agent_for=lambda n: agents.get(n), control=control,
                     sleep=lambda s: None, thread=Thread)


def test_a_whole_network_in_order(tmp_path):
    calls, ctl = [], []
    agents = {n: FakeAgent(n, calls, xapps=[{"name": "kpimon", "installed": False}]) for n in ("ran", "ric", "smo", "xapp")}
    r = runner(tmp_path, agents, Svc(calls, deployed=False), ctl)
    code, body = r.start(base(ric={}, smo={"components": {"unms": True}}, xapps=["kpimon"]))
    assert code == 202
    j = r.job
    assert j["state"] == "ok", j["lines"]
    assert [s["state"] for s in j["steps"]] == ["ok"] * len(j["steps"])
    assert ("core-apply", "host") in calls and ("prepare", "host", "host", "sim-ues") in calls
    order = [c for c in calls if c[1:3] in (("POST", "/stacks/sim-ues/deploy"), ("POST", "/deploy"), ("POST", "/pms/sync"),
                                            ("POST", "/xapps/kpimon/install"))]
    assert [c[0] for c in order] == ["ran", "ric", "smo", "smo", "xapp"]
    assert ("ran", "POST", "/e2") in calls
    assert ("tossi-xapp-deploy.service", "start") in ctl
    saved = json.load(open(tmp_path / pl.PLAN_FILE))
    assert saved["state"] == "ok"


def test_what_is_right_is_skipped(tmp_path):
    calls, ctl = [], []
    agents = {"ran": FakeAgent("ran", calls, running=[{"stack": "sim-ues", "server": "host", "state": "running"}]),
              "ric": FakeAgent("ric", calls, phase="healthy")}
    r = runner(tmp_path, agents, Svc(calls, deployed=True), ctl)
    r.start(base(ric={}))
    assert r.job["state"] == "ok"
    assert not any(c[0] == "core-apply" for c in calls)
    assert not any(c[1:] == ("POST", "/stacks/sim-ues/deploy") or c[1:] == ("POST", "/deploy") for c in calls)
    said = {s["id"]: s["said"] for s in r.job["steps"]}
    assert "kept" in said["core"] and "kept" in said["ran"] and "kept" in said["ric"]


def test_a_failing_optional_part_keeps_core_and_ran(tmp_path):
    calls, ctl = [], []
    agents = {n: FakeAgent(n, calls, fail=("smo",)) for n in ("ran", "ric", "smo")}
    r = runner(tmp_path, agents, Svc(calls), ctl)
    r.start(base(ric={}, smo={}))
    st = {s["id"]: s["state"] for s in r.job["steps"]}
    assert r.job["state"] == "failed"
    assert st["core"] == st["ran"] == st["ric"] == "ok" and st["smo"] == "failed"
    assert st["a1"] == "failed" or st["a1"] == "ok"          # the A1 step runs on its own: the SMO may be up partly


def test_a_failing_ran_skips_the_rest(tmp_path):
    calls, ctl = [], []
    agents = {n: FakeAgent(n, calls, fail=("ran",)) for n in ("ran", "ric")}
    r = runner(tmp_path, agents, Svc(calls), ctl)
    r.start(base(ric={}))
    st = {s["id"]: s["state"] for s in r.job["steps"]}
    assert st["ran"] == "failed" and st["ric"] == "skipped" and st["check"] == "ok"


def test_a_missing_agent_is_said_in_words(tmp_path):
    calls, ctl = [], []
    r = runner(tmp_path, {}, Svc(calls), ctl)
    r.start(base())
    ran = next(s for s in r.job["steps"] if s["id"] == "ran")
    assert ran["state"] == "failed" and "not installed" in ran["said"]


def test_a_restart_mid_plan_is_said(tmp_path):
    (tmp_path / pl.PLAN_FILE).write_text(json.dumps({"state": "running", "lines": [], "steps": [{"id": "core", "state": "running"}]}))
    r = pl.Runner(Svc([]), str(tmp_path), agent_for=lambda n: None, control=lambda u, a: (200, {}), thread=Thread)
    assert r.job["state"] == "interrupted" and r.job["steps"][0]["state"] == "interrupted"
    assert "run it again" in r.job["lines"][-1]


def test_one_plan_at_a_time_and_problems_refused(tmp_path):
    r = pl.Runner(Svc([]), str(tmp_path), agent_for=lambda n: None, control=lambda u, a: (200, {}), thread=Thread)
    assert r.start({})[0] == 400
    r.job = {"state": "running"}
    assert r.start(base())[0] == 409
