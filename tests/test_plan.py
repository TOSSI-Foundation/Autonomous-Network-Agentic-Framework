# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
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
    # Q186: the RIC lane (RIC, E2, xApps) and the SMO lane run at the same time; A1 after both
    assert [s["id"] for s in pl.steps(p)] == ["agents", "core", "ran-link", "ran", "ric", "e2", "xapp:kpimon", "xapp:hw-go",
                                             "smo", "a1", "check"]
    assert pl.units(p) == ["tossi-ran-deploy.service", "tossi-ric-deploy.service", "tossi-smo-deploy.service",
                           "tossi-xapp-deploy.service"]


def test_fit_counts_every_part_on_a_server():
    p, _ = pl.validate(base(ric={}, smo={"server": "two"}, xapps=["kpimon", "hw-go"]))
    big = {"cpus": 48, "mem_gb": 156, "disk_free_gb": 260}
    rows = {r["server"]: r for r in pl.fit(p, {"host": big, "two": {"cpus": 8, "mem_gb": 20, "disk_free_gb": 40}})}
    assert rows["host"]["parts"] == ["core", "ran", "ric", "xapp", "xapp"] and rows["host"]["level"] == "ok"
    assert rows["two"]["level"] == "low" and "GB RAM: 20 of 32 recommended" in rows["two"]["says"]
    rows = {r["server"]: r for r in pl.fit(p, {"host": big, "two": {"cpus": 8, "mem_gb": 8, "disk_free_gb": 40}})}
    assert rows["two"]["level"] == "no" and "GB RAM: 8 of 16 needed" in rows["two"]["says"]
    rows = {r["server"]: r for r in pl.fit(p, {"host": big, "two": None})}
    assert rows["two"]["level"] == "unknown"


def test_core_and_ran_fit_the_operators_disk_guide():
    p, _ = pl.validate(base())
    (r,) = pl.fit(p, {"host": {"cpus": 8, "mem_gb": 16, "disk_free_gb": 30}})
    assert r["min"][2] == 30 and r["level"] != "no"                    # core + RAN on 20-30 GB disk
    p, _ = pl.validate(base(ric={}, smo={}, xapps=["kpimon"]))
    (r,) = pl.fit(p, {"host": {"cpus": 48, "mem_gb": 156, "disk_free_gb": 60}})
    assert 50 <= r["min"][2] <= 60 and r["level"] != "no"              # everything on 50-60 GB
    (r,) = pl.fit(p, {"host": {"cpus": 48, "mem_gb": 156, "disk_free_gb": 10}}, kept={"core"})
    assert r["min"][2] == 36                                           # a core that runs uses no more disk


def test_facts_are_read_from_the_three_lines():
    assert pl.parse_facts("48\n156\n261\n") == {"cpus": 48, "mem_gb": 156, "disk_free_gb": 261}
    assert pl.parse_facts("sudo: no tty\n") is None


def test_unms_needs_its_password_and_it_is_never_kept(tmp_path):
    _, errs = pl.validate(base(smo={"unms": True}))
    assert any("UNMS needs its admin password" in e for e in errs)
    calls, ctl = [], []
    agents = {n: FakeAgent(n, calls) for n in ("ran", "smo")}
    seen = []
    agents["smo"].call = (lambda orig: (lambda m, path, body=None, timeout=60: (seen.append(body), orig(m, path, body))[1]))(agents["smo"].call)
    r = runner(tmp_path, agents, Svc(calls), ctl)
    r.start(base(smo={"unms": True, "unms_password": "s3cret-pass"}))
    assert r.job["state"] == "ok", r.job["lines"]
    # Q186: UNMS (+ AIF) is its own background step after A1, through the SMO agent's /unms/deploy
    assert {"password": "s3cret-pass", "aif": True} in seen and not any(isinstance(b, dict) and "unms" in b for b in seen)
    assert [s["id"] for s in r.job["steps"]][-2:] == ["unms", "check"] and r.job["steps"][-2]["state"] == "ok"
    assert "s3cret-pass" not in (tmp_path / pl.PLAN_FILE).read_text() and r.job["plan"]["smo"]["unms_password"] == "hidden"
    assert r.job["lines"][0].startswith("=== [1/") and r.job["lines"][-1].startswith("=== DONE in") and "TOSSI RAN" in r.job["lines"][-1]


def test_core_configs_are_checked_by_the_cores_rules():
    _, errs = pl.validate({**base(), "core": {"server": "host", "answers": {"tac": 0}}})
    assert any("TAC" in e or "tracking" in e.lower() for e in errs), errs
    _, errs = pl.validate({**base(), "core": {"server": "host", "answers": {"tac": 7}}})
    assert errs == []


def test_edited_ran_settings_are_saved_and_a_running_stack_redeployed(tmp_path):
    calls, ctl = [], []
    ran = FakeAgent("ran", calls, running=[{"stack": "sim-ues", "server": "host", "state": "running"}])
    orig = ran.call
    ran.call = lambda m, path, body=None, timeout=60: ({"settings": {"BAND": "78"}} if path.endswith("/configs") else orig(m, path, body))
    r = runner(tmp_path, {"ran": ran}, Svc(calls), ctl)
    r.start({**base(), "ran": {"server": "host", "stack": "sim-ues", "settings": {"BAND": "n41"}}})
    assert r.job["state"] == "ok", r.job["lines"]
    said = {s["id"]: s["said"] for s in r.job["steps"]}
    assert "deployed" in said["ran"] and "kept" not in said["ran"]
    assert any("settings saved (BAND)" in line for line in r.job["lines"])


def test_e2_and_a1_default_to_this_deploy_and_take_our_other_stacks():
    p, _ = pl.validate(base(ric={}, smo={}))
    assert p["ric"]["e2"] == [{"stack": "here", "server": "here"}] and p["smo"]["a1"] == ["here"]
    p, errs = pl.validate(base(ric={"e2": [{"stack": "isac-live-sim", "server": "192-168-1-11"}]}, smo={"a1": ["tossi-nrt-ric-five"]}))
    assert errs == [] and [s["title"] for s in pl.steps(p) if s["id"] in ("e2", "a1")] == \
        ["E2 to that RIC: isac-live-sim on 192-168-1-11", "A1 from the SMO: tossi-nrt-ric-five"]
    p, _ = pl.validate(base(ric={"e2": []}, smo={"a1": []}))
    assert "e2" not in [s["id"] for s in pl.steps(p)] and "a1" not in [s["id"] for s in pl.steps(p)]
    _, errs = pl.validate(base(smo={"a1": ["here"]}))
    assert any("A1 to the RIC of this deploy" in e for e in errs)


def test_sensing_on_or_off_is_a_step_only_when_chosen(tmp_path, monkeypatch):
    p, _ = pl.validate(base())
    assert "senf" not in [s["id"] for s in pl.steps(p)]
    p, _ = pl.validate({**base(), "core": {"server": "host", "answers": None, "senf": False}})
    assert [s for s in pl.steps(p) if s["id"] == "senf"][0]["title"] == "Sensing (SenF) off"
    from deploy_agent import senf_site
    saved = []
    monkeypatch.setattr(senf_site, "set_enabled", lambda d, on: saved.append(on))
    calls, ctl = [], []
    r = runner(tmp_path, {"ran": FakeAgent("ran", calls)}, Svc(calls), ctl)
    r.start({**base(), "core": {"server": "host", "answers": None, "senf": False}})
    assert r.job["state"] == "ok", r.job["lines"]
    assert saved == [False] and ("senf", "192-168-1-111", False) in calls   # the real name (Q180)


def test_the_sensing_page_keeps_the_on_off_choice(tmp_path):
    from deploy_agent import senf_site
    senf_site.set_enabled(str(tmp_path), False)
    assert senf_site.load(str(tmp_path))["enabled"] is False
    assert senf_site.save(str(tmp_path), {"areas": [], "afs": []})[0] == 200
    assert senf_site.load(str(tmp_path))["enabled"] is False          # the area/AF save did not turn SenF back on


def test_host_is_this_servers_real_name_for_the_link(tmp_path):
    """Q9 live 11-30: the link was asked for a core named host and found none"""
    calls, ctl = [], []
    r = runner(tmp_path, {"ran": FakeAgent("ran", calls)}, Svc(calls), ctl)
    r.start(base())
    assert ("prepare", "192-168-1-111", "host", "sim-ues") in calls


def test_a_sims_keys_are_never_kept_with_the_job(tmp_path):
    calls, ctl = [], []
    r = runner(tmp_path, {"ran": FakeAgent("ran", calls)}, Svc(calls), ctl)
    sims = {"blocks": [{"first_imsi": "001010000000001", "key": "465B5CE8B199B49FAA5F0A2EE238A6BC", "opc": "E8ED289DEBA952E4283B54E88E6183CA", "count": 2}], "custom": [], "preset": None}
    r.start({**base(), "core": {"server": "host", "answers": {"subscribers": sims}}})
    disk = (tmp_path / pl.PLAN_FILE).read_text()
    assert "465B5CE8B199B49FAA5F0A2EE238A6BC" not in disk and "E8ED289DEBA952E4283B54E88E6183CA" not in disk and "hidden" in disk
    # ... but the core is deployed with the real ones (Q174: it got "hidden" and refused: "K must be 32 hex characters")
    assert r.job["state"] == "ok", r.job["lines"]
    assert r.svc.answers["subscribers"]["blocks"][0]["key"] == "465B5CE8B199B49FAA5F0A2EE238A6BC"


def test_destroy_takes_down_only_what_the_deploy_made_in_reverse(tmp_path):
    calls, ctl = [], []
    agents = {n: FakeAgent(n, calls, xapps=[{"name": "kpimon", "installed": False}]) for n in ("ran", "ric", "smo", "xapp")}
    r = runner(tmp_path, agents, Svc(calls, deployed=True), ctl)        # TossiCore runs already: kept, never destroyed
    r.start(base(ric={}, smo={}, xapps=["kpimon"]))
    assert r.job["state"] == "ok", r.job["lines"]
    undo = [s["id"] for s in pl.undo_steps(r.job)]
    assert undo == ["undo-xapp:kpimon", "undo-smo", "undo-ric", "undo-ran"]          # reverse; no core (it was kept)
    assert r.destroy("")[1]["would_remove"][0]["title"] == "xApp kpimon removed"     # a preview changes nothing
    calls.clear()
    code, _ = r.destroy("destroy")
    assert code == 202 and r.job["kind"] == "destroy" and r.job["state"] == "ok", r.job["lines"]
    posts = [c[0] + " " + c[2] for c in calls if c[1] == "POST" and c[2] != "/targets"]
    assert posts == ["xapp /xapps/kpimon/remove", "smo /stop", "ric /stop", "ran /stacks/sim-ues/stop"]
    assert pl.undo_steps(r.job) == []                                                  # a destroy is not undone again


def test_nothing_made_nothing_to_destroy(tmp_path):
    calls, ctl = [], []
    agents = {"ran": FakeAgent("ran", calls, running=[{"stack": "sim-ues", "server": "host", "state": "running"}])}
    r = runner(tmp_path, agents, Svc(calls, deployed=True), ctl)
    r.start(base())
    assert pl.undo_steps(r.job) == [] and r.destroy("destroy")[0] == 400


def test_a_running_stack_whose_settings_were_saved_is_deployed_again(tmp_path):
    calls, ctl = [], []
    ran = FakeAgent("ran", calls, running=[{"stack": "sim-ues", "server": "host", "state": "running"}])
    r = runner(tmp_path, {"ran": ran}, Svc(calls), ctl)
    r.start({**base(), "ran": {"server": "host", "stack": "sim-ues", "redeploy": True}})
    assert ("ran", "POST", "/stacks/sim-ues/deploy") in calls, r.job["lines"]


def test_mcx_is_a_step_only_when_picked(tmp_path):
    p, _ = pl.validate(base())
    assert "mcx" not in [s["id"] for s in pl.steps(p)]
    p, _ = pl.validate({**base(), "core": {"server": "host", "answers": None, "mcx": True}})
    assert [s["id"] for s in pl.steps(p)][:3] == ["agents", "core", "mcx"]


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
        self.answers = answers
        self.last, self.deployed = {"ok": True}, True
        return 202, {"ok": True}

    def linker(self):
        return Linker(self.calls)

    def targets(self):
        return {"targets": [{"name": "192-168-1-111", "host": True}, {"name": "three", "host": False}]}

    mcx_job = {"state": "none"}
    dir = "/nonexistent-plan-test"

    def senf_switch(self, on, target):
        self.calls.append(("senf", target, on))
        return {"ok": True, "changed": True}

    def mcx_view(self, target):
        return {"running": False}

    def mcx_set(self, body):
        self.calls.append(("mcx", body["target"], body["enabled"]))
        self.mcx_job = {"state": "done"}
        return 202, {"ok": True}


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
        if path == "/e2/nodes":
            return {"ok": True, "nodes": [{"name": "gnb_001_001_00019b", "status": "CONNECTED"}]}
        if path == "/a1" and method == "GET":
            return {"rics": [{"name": "tossi-nrt-ric", "server": "host", "chosen": False}]}
        if path == "/a1" and method == "POST":
            return {"id": "smo-a1", "state": "running"}
        if path.startswith("/xapps?"):
            return {"xapps": list(self.xapps)}
        if method == "POST" and (path.endswith("/deploy") or path.endswith("/install") or path == "/pms/sync" or path.endswith("/stop")
                                 or path.endswith("/remove")):
            return {"id": f"{self.name}-1", "state": "running"}
        return {}

    def wait(self, job, say, sleep=None, clock=None, timeout_s=0):
        if self.name in self.fail:
            raise RuntimeError(f"the {self.name} job failed: boom")


def runner(tmp_path, agents, svc, control_calls):
    def control(unit, action):
        control_calls.append((unit, action))
        return 200, {"ok": True, "changed": False}
    r = pl.Runner(svc, str(tmp_path), agent_for=lambda n: agents.get(n), control=control,
                  sleep=lambda s: None, thread=Thread)
    r.facts = lambda servers: {s: {"cpus": 48, "mem_gb": 156, "disk_free_gb": 260} for s in servers}
    return r


def test_a_server_that_cannot_run_the_plan_is_refused_and_low_is_not(tmp_path):
    r = pl.Runner(Svc([]), str(tmp_path), agent_for=lambda n: None, control=lambda u, a: (200, {}), thread=Thread)
    r.facts = lambda servers: {s: {"cpus": 2, "mem_gb": 4, "disk_free_gb": 10} for s in servers}
    code, body = r.start(base())
    assert code == 400 and "cannot run there" in body["problems"][0]
    code, body = r.check(base())
    assert code == 200 and body["fit"][0]["level"] == "no"


def test_a_whole_network_in_order(tmp_path):
    calls, ctl = [], []
    agents = {n: FakeAgent(n, calls, xapps=[{"name": "kpimon", "installed": False}]) for n in ("ran", "ric", "smo", "xapp")}
    r = runner(tmp_path, agents, Svc(calls, deployed=False), ctl)
    code, body = r.start(base(ric={}, smo={"components": {"unms": True}}, xapps=["kpimon"]))
    assert code == 202
    j = r.job
    assert j["state"] == "ok", j["lines"]
    assert [s["state"] for s in j["steps"]] == ["ok"] * len(j["steps"])
    assert ("core-apply", "host") in calls and ("prepare", "192-168-1-111", "host", "sim-ues") in calls
    order = [c for c in calls if c[1:3] in (("POST", "/stacks/sim-ues/deploy"), ("POST", "/deploy"), ("POST", "/a1"),
                                            ("POST", "/xapps/kpimon/install"))]
    assert [c[0] for c in order] == ["ran", "ric", "xapp", "smo", "smo"]        # RIC lane, SMO lane, then A1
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
    assert st["a1"] == "skipped"                                # Q186: A1 needs the SMO: said, not tried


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


def test_mcx_is_turned_on_after_the_core(tmp_path):
    calls, ctl = [], []
    r = runner(tmp_path, {"ran": FakeAgent("ran", calls)}, Svc(calls), ctl)
    r.start({**base(), "core": {"server": "host", "answers": None, "mcx": True}})
    assert r.job["state"] == "ok", r.job["lines"]
    assert ("mcx", "192-168-1-111", True) in calls


def test_a_restart_mid_plan_is_said(tmp_path):
    (tmp_path / pl.PLAN_FILE).write_text(json.dumps({"state": "running", "lines": [], "steps": [{"id": "core", "state": "running"}]}))
    r = pl.Runner(Svc([]), str(tmp_path), agent_for=lambda n: None, control=lambda u, a: (200, {}), thread=Thread)
    assert r.job["state"] == "interrupted" and r.job["steps"][0]["state"] == "interrupted"
    assert "run it again" in r.job["lines"][-1]


def test_one_plan_at_a_time_and_problems_refused(tmp_path):
    r = pl.Runner(Svc([]), str(tmp_path), agent_for=lambda n: None, control=lambda u, a: (200, {}), thread=Thread)
    r.facts = lambda servers: {s: {"cpus": 48, "mem_gb": 156, "disk_free_gb": 260} for s in servers}
    assert r.start({})[0] == 400
    r.job = {"state": "running"}
    assert r.start(base())[0] == 409


def test_log_says_the_part_of_every_line_and_the_failed_part():
    assert pl.part_of("ran") == "TOSSI RAN" and pl.part_of("undo-ric") == "TOSSI NRT RIC" and pl.part_of("xapp:kpimon") == "XAPP kpimon"
    st = [{"id": "agents", "title": "a", "state": "ok"}, {"id": "core", "title": "TossiCore on host", "state": "ok"},
          {"id": "ran", "title": "sim on host", "state": "failed"}, {"id": "ric", "title": "RIC", "state": "skipped"},
          {"id": "check", "title": "c", "state": "ok"}]
    line = pl.final_line(st, "3 s")
    assert line.startswith("=== FAILED") and "TOSSI RAN failed (sim on host)" in line and "Deployed: TOSSI CORE" in line \
        and "Skipped: TOSSI NRT RIC" in line
    assert pl.final_line([{**s, "state": "ok"} for s in st], "3 s") == \
        "=== DONE in 3 s: everything is deployed: TOSSI CORE, TOSSI RAN, TOSSI NRT RIC"


def test_earlier_plan_jobs_are_kept_and_read_by_id(tmp_path):
    r = pl.Runner(None, str(tmp_path), control=lambda u, a: (200, {}))
    for i in range(3):
        r.job = {"id": f"2026113{i}-000000", "state": "ok", "lines": [f"job {i}"], "steps": []}
        r._save()
    assert r.job_by_id("20261130-000000") == (200, {"job": {"id": "20261130-000000", "state": "ok", "lines": ["job 0"], "steps": []}})
    assert r.job_by_id("20261132-000000")[1]["job"]["lines"] == ["job 2"]
    assert r.job_by_id("../etc")[0] == 400 and r.job_by_id("20261199-000000")[0] == 404


def test_ric_a1_from_an_smo_that_runs_and_the_one_smo_rule():
    base = {"core": {"server": "host"}, "ran": {"server": "host", "stack": "sim-ues"}, "xapps": []}
    p, errs = pl.validate({**base, "ric": {"server": "host", "a1_from": "edge1"}})
    assert errs == [] and [s for s in pl.steps(p) if s["id"] == "a1-ric"][0]["title"] == "A1: the SMO on edge1 controls this Near-RT RIC"
    assert "tossi-smo-deploy.service" in pl.units(p)
    p, errs = pl.validate({**base, "ric": {"server": "host", "a1_from": "edge1"}, "smo": {"server": "host", "a1": ["here"]}})
    assert any("one SMO only" in e for e in errs)
    p, errs = pl.validate({**base, "ric": {"server": "host", "a1_from": "here"}, "smo": {"server": "host", "a1": []}})
    assert errs == [] and p["smo"]["a1"] == ["here"]                    # one link, said in both sections
    p, errs = pl.validate({**base, "ric": {"server": "host", "a1_from": "here"}})
    assert any("add the SMO" in e for e in errs)


def test_the_core_step_says_the_core_deploys_own_steps_not_their_details(tmp_path):
    calls, ctl = [], []
    svc = Svc(calls)
    svc.lines = ["09:00:00   Kubernetes: already in place", "09:00:01       kubectl version"]

    def apply(answers, prepare, target):
        svc.lines += ["09:00:02   TossiCore network functions \u2026", "09:00:03       helm upgrade core",
                      "09:00:09   TossiCore network functions: done"]
        svc.last, svc.deployed = {"ok": True}, True
        return 202, {"ok": True}
    svc.apply = apply
    r = runner(tmp_path, {"ran": FakeAgent("ran", calls)}, svc, ctl)
    r.start({**base(), "core": {"server": "host", "answers": {}}})
    core = [x for x in r.job["lines"] if "TOSSI CORE |" in x]
    assert core == ["  TOSSI CORE | TossiCore network functions \u2026", "  TOSSI CORE | helm upgrade core",
                    "  TOSSI CORE | TossiCore network functions: done"], r.job["lines"]
    assert all(s.get("started") for s in r.job["steps"] if s["state"] in ("ok", "failed"))


def test_a_cancel_stops_after_the_running_step_and_takes_down_what_was_made(tmp_path):
    # Q182: Cancel mid-deploy: no new step starts, the running agent job is cancelled, what was made is taken down
    calls, ctl = [], []
    agents = {n: FakeAgent(n, calls) for n in ("ran", "ric", "smo")}
    r = runner(tmp_path, agents, Svc(calls, deployed=True), ctl)
    real_step = r._step

    def step(sid, p):
        out = real_step(sid, p)
        if sid == "ran":                                   # the operator presses Cancel while the RAN deploys
            assert r.cancel("")[1]["ok"] and r.cancel("cancel")[0] == 202
        return out
    r._step = step
    r.start(base(ric={}, smo={}))
    assert r.job["state"] == "cancelled", r.job["lines"]
    st = {s["id"]: s["state"] for s in r.job["steps"]}
    assert st["ran"] == "ok" and st["ric"] == "skipped" and st["smo"] == "skipped"
    assert ("ran", "POST", "/stacks/sim-ues/stop") in calls          # what it made (the RAN) is taken down
    assert any("CANCELLED after" in x for x in r.job["lines"])
    assert r.cancel("cancel")[0] == 409                                # nothing runs any more


def test_a_long_agent_step_says_its_latest_log_line():
    # Q184 (live 11-30: the SMO's AIF step ran 20+ min with one line): every ~30 s the latest log line is said
    said, t = [], [0.0]
    jobs = iter([{"state": "running", "steps": [{"label": "AIF", "state": "current"}], "log": "a\nInstalling peer0"}] * 3
                + [{"state": "ok", "log": ""}])
    a = pl.Agent("smo", "http://x", "", "/api/smo")
    a.call = lambda m, p, b=None, timeout=60: next(jobs)

    def sleep(s):
        t[0] += 20
    a.wait({"id": "j1"}, said.append, sleep, lambda: t[0])
    assert "   smo: AIF" in said and any("Installing peer0" in x for x in said)


def test_an_agent_jobs_new_progress_lines_are_said_as_they_come():
    # Q185: [INFO]/[SUCCESS] lines of the job's log go to the plan log as they come; plain output does not
    said, t = [], [0.0]
    logs = ["[INFO] start", "[INFO] start\n[INFO] Installing on peer0\nsome raw output\n[SUCCESS] Network is up"]
    jobs = iter([{"state": "running", "log": logs[0]}, {"state": "running", "log": logs[1]}, {"state": "ok", "log": logs[1]}])
    a = pl.Agent("smo", "http://x", "", "/api/smo")
    a.call = lambda m, p, b=None, timeout=60: next(jobs)
    a.wait({"id": "j1"}, said.append, lambda s: None, lambda: t[0])
    assert "      [INFO] Installing on peer0" in said and "      [SUCCESS] Network is up" in said
    assert not any("raw output" in x for x in said)


def test_the_ric_and_smo_lanes_run_at_once_with_real_threads(tmp_path):
    # Q186 with real threads: both lanes run together, the job ends, every lane line keeps its own part tag
    import threading as th
    import time as tm
    calls, ctl = [], []
    agents = {n: FakeAgent(n, calls, xapps=[{"name": "kpimon", "installed": False}]) for n in ("ran", "ric", "smo", "xapp")}
    for a in agents.values():                       # each agent job takes a moment, so the lanes overlap
        orig = a.wait
        a.wait = (lambda o: (lambda *x, **k: (tm.sleep(0.05), o(*x, **k))[1]))(orig)
    r = pl.Runner(Svc(calls), str(tmp_path), agent_for=lambda n: agents.get(n),
                  control=lambda u, a: (200, {"ok": True, "changed": False}), sleep=lambda s: None, thread=th.Thread)
    r.facts = lambda servers: {s: {"cpus": 48, "mem_gb": 156, "disk_free_gb": 260} for s in servers}
    assert r.start(base(ric={}, smo={}, xapps=["kpimon"]))[0] == 202
    for _ in range(200):
        if r.job["state"] != "running":
            break
        tm.sleep(0.05)
    assert r.job["state"] == "ok", r.job["lines"]
    heads = [x for x in r.job["lines"] if x.startswith("=== [")]
    assert any("TOSSI NRT RIC" in h for h in heads) and any("TOSSI SMO" in h for h in heads)
    for x in r.job["lines"]:                        # a lane's own lines carry that lane's tag, never the other's
        if x.startswith("  TOSSI SMO |"):
            assert "ric" not in x.lower().split("|", 1)[1][:6]



def test_a_failed_xapp_does_not_stop_a1(tmp_path):
    # A1 needs the RIC and the SMO, not every xApp (found with real threads 11-30)
    calls, ctl = [], []
    agents = {n: FakeAgent(n, calls) for n in ("ran", "ric", "smo", "xapp")}     # kpimon unknown: its step fails
    r = runner(tmp_path, agents, Svc(calls), ctl)
    r.start(base(ric={}, smo={}, xapps=["kpimon"]))
    st = {s["id"]: s["state"] for s in r.job["steps"]}
    assert st["xapp:kpimon"] == "failed" and st["a1"] == "ok"


def test_e2_is_ok_only_when_the_ric_says_connected(tmp_path):
    """live 2026-11-30: the E2 step said OK while the RIC's E2 Manager had no node (E2 Setups dropped)."""
    calls = []
    ric = FakeAgent("ric", calls)
    r = runner(tmp_path, {"ric": ric}, Svc([]), [])
    r.sleep, r.job = (lambda s: None), {"lines": []}
    assert "gnb_001_001_00019b" in r._e2_seen("host")
    seen = [{"ok": True, "nodes": []}] * 3 + [{"ok": True, "nodes": [{"name": "gnb_a", "status": "CONNECTED"}]}]
    ric.call = lambda m, p, b=None, timeout=60: seen.pop(0) if p == "/e2/nodes" else {}
    assert "gnb_a" in r._e2_seen("host")
    ric.call = lambda m, p, b=None, timeout=60: {"ok": True, "nodes": [{"name": "gnb_a", "status": "DISCONNECTED"}]} if p == "/e2/nodes" else {}
    try:
        r._e2_seen("host")
        raise AssertionError("no CONNECTED node must fail the step")
    except RuntimeError as x:
        assert "no E2 node is CONNECTED" in str(x) and "gnb_a DISCONNECTED" in str(x)
