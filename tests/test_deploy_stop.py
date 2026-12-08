# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The operator's Stop of a running TossiCore deploy (Q260): as Ctrl+C in a terminal, the command that runs ends with
its children, no further step starts, what is done stays, and Deploy again goes on from there."""
from __future__ import annotations

import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
from deploy_agent import runner  # noqa: E402
from test_deploy_agent import Server, bp_with, deployer  # noqa: E402


def setup_function():
    runner.STOP.clear()


def teardown_function():
    runner.STOP.clear()


def test_a_stop_ends_the_running_command_and_its_children_at_once():
    out: dict = {}
    t0 = time.time()
    th = threading.Thread(target=lambda: out.update(r=runner._stream(
        ["bash", "-c", "sleep 60 & echo started; wait"], 120, lambda line: None)))
    th.start()
    for _ in range(50):                                       # the command (and its child sleep) runs
        if runner._GROUPS:
            break
        time.sleep(0.05)
    runner.STOP.set()
    assert runner.stop_all(grace=2.0) == 1
    th.join(10)
    rc, text = out["r"]
    assert rc == runner.STOPPED_RC and "stopped by the operator" in text
    assert time.time() - t0 < 8 and not runner._GROUPS          # not the 60 s of its child
    assert runner._stream(["true"], 5, lambda line: None)[0] == runner.STOPPED_RC   # nothing new starts


def test_after_a_stop_no_step_starts_nothing_is_undone_and_deploy_again_goes_on():
    srv = Server()
    d, _ = deployer(bp_with(), srv)
    seen = []

    def stop_at_core(cmd, timeout=600):
        seen.append(cmd)
        if cmd == "apply core":                   # the Stop comes while the core step runs
            runner.STOP.set()
            srv.cmds.append(cmd)
            return runner.STOPPED_RC, "stopped by the operator"
        return Server.__call__(srv, cmd, timeout)
    d.run = d.host_run = stop_at_core                # the steps run on the host runner
    r = d.apply([])
    assert not r["ok"] and r["stopped_at"] == "core" and "stopped by the operator" in r["why"]
    assert "apply nms" not in seen and not [c for c in seen if c.startswith("undo")]   # no next step, no undo
    assert "kubernetes" in srv.installed
    runner.STOP.clear()                           # Deploy again: on from where it stopped
    d.run = d.host_run = srv
    srv.cmds.clear()
    assert d.apply([])["ok"]
    assert [c for c in srv.cmds if c.startswith("apply")] == ["apply core", "apply nms", "apply nef"]


def test_the_api_stops_only_a_running_deploy_and_never_a_destroy():
    from deploy_agent import api
    svc = api.Service.__new__(api.Service)
    svc.lock, svc.running, svc.action, svc.last_target = threading.Lock(), None, None, "host"
    svc.lines = []
    svc._say = lambda text: svc.lines.append(text)
    assert svc.cancel("stop")[0] == 409                                  # nothing runs
    gate = threading.Event()
    svc.running = threading.Thread(target=gate.wait, daemon=True)
    svc.running.start()
    try:
        svc.action = "destroy"
        assert svc.cancel("stop")[0] == 409 and not runner.STOP.is_set()
        svc.action = "deploy"
        code, body = svc.cancel("")                                       # {} = what would stop
        assert code == 200 and body["running"] == "deploy" and not runner.STOP.is_set()
        assert svc.cancel("stop")[0] == 202 and runner.STOP.is_set()
        assert any("STOP asked" in x for x in svc.lines)
        assert svc.cancel("stop")[1].get("said") == "already stopping"
    finally:
        gate.set()


def test_an_agent_not_installed_is_installed_by_its_platform_step_alone(monkeypatch):
    """Operator 2026-12-05: the SMO agent's switch said "not installed" and could do nothing. Turning it on installs it."""
    from deploy_agent import api
    svc = api.Service.__new__(api.Service)
    asked = []

    class Platform:
        def apply_step(self, name):
            asked.append(name)
            return {"ok": True, "changed": True, "why": ""}
    svc._platform = lambda: Platform()
    assert svc.agent_install("tossi-nms")[0] == 400                   # only agents, never anything else
    code, body = svc.agent_install("tossi-smo-deploy.service")
    assert code == 202 and body["step"] == "smo-agent"
    for _ in range(50):
        if svc.installs["tossi-smo-deploy"]["state"] != "running":
            break
        time.sleep(0.02)
    assert asked == ["smo-agent"] and svc.agent_install()[1]["installs"]["tossi-smo-deploy"]["state"] == "done"
    svc._platform = lambda: None
    assert svc.agent_install("tossi-ric-deploy")[0] == 409            # a platform not installed by ./tossi install


def test_an_agent_the_operator_turned_off_counts_as_installed():
    """Operator 2026-12-05: "I turn off my deploy agent, after 1-2 min it came up itself": the install check of each
    agent asked "is it running?", so the background part of the install (or a deploy) installed and started it again.
    Installed = its files and its unit; only Agent Control itself must run (the switches go through it)."""
    from deploy_agent import blueprint
    bp = blueprint.load(None, kind="platform")
    checks = {s["name"]: s.get("check") or "" for s in bp["steps"]}
    for step in ("ran-agent", "smo-agent", "smo-ops-agent", "ric-agent", "o1-agent"):
        assert "is-active" not in checks[step] and "/etc/systemd/system/" in checks[step], step
    assert "is-active -q tossi-agent-control" in checks["agent-control"]


def test_a_run_started_as_host_is_shown_to_the_page_that_asks_by_the_servers_listed_name():
    """Live 2026-12-03 .62 (Q271): the run began as "host" before the master listed the server; the page asked by
    "192-168-4-62", got no lines and "a deploy runs on another server", and turned Deploy off."""
    from deploy_agent import api
    svc = api.Service.__new__(api.Service)
    svc.lines, svc.last, svc.action = ["deploying TossiCore on this host"], {}, "deploy"
    svc.last_target, svc.last_host = "host", True
    gate = threading.Event()
    svc.running = threading.Thread(target=gate.wait, daemon=True)
    svc.running.start()
    try:
        svc._target = lambda name: {"name": "192-168-4-62", "host": True} if name else {"name": "host", "host": True}
        p = svc.progress("192-168-4-62")
        assert p["running"] and p["busy_on"] == "192-168-4-62" and p["lines"] == ["deploying TossiCore on this host"]
        svc._target = lambda name: {"name": "edge-7", "host": False}
        q = svc.progress("edge-7")                                       # another server: not its run
        assert not q["running"] and q["busy_on"] == "host" and q["lines"] == []
    finally:
        gate.set()


def test_the_cores_panel_lists_our_ims_beside_the_core_when_it_is_on():
    """Q270 (live 2026-12-03 .62): the panel showed only tossi-core; the IMS (tossi-ims) never appeared."""
    import json as _json
    pod = lambda name, image: {"metadata": {"name": name}, "spec": {"containers": [{"image": image}]},  # noqa: E731
                               "status": {"phase": "Running", "containerStatuses": [{"ready": True, "restartCount": 0}]}}
    pods = {"tossi-core": [pod("amf-6d9f8b7c5d-x2k4p", "r/amf:1.0.0")],
            "tossi-ims": [pod("pcscf-7f8d9c6b5a-q1w2e", "r/kamailio-ims:1.0.0"), pod("ims-mysql-0", "r/mysql:8")]}

    def run(cmd, timeout=600):
        ns = cmd.split(" -n ")[1].split()[0]
        return 0, _json.dumps({"items": pods.get(ns, [])})
    bp = bp_with()
    bp.setdefault("ims", {})["enabled"] = True
    d, _ = deployer(bp, Server())
    d.run = run
    w = d.workloads()
    got = {(x["nf"], x.get("group", "")) for x in w["nfs"]}
    assert got == {("amf", ""), ("pcscf", "ims"), ("ims-mysql", "ims")}, got
    bp["ims"]["enabled"] = False
    d2, _ = deployer(bp, Server())
    d2.run = run
    assert {x["nf"] for x in d2.workloads()["nfs"]} == {"amf"}              # no IMS asked: only the core


def test_this_installs_own_cluster_never_blocks_its_next_run_and_another_program_on_its_ports_does():
    """Live 2026-12-05 five: the cluster came up, Calico did not, and ./tossi install again refused ports 6443 and 10250
    as "another cluster" - its own. Ours = our control plane and our kubeadm config; anything else on them stops it."""
    from deploy_agent import preflight

    def run_with(own):
        def run(cmd, timeout=600):
            if "tossi-kubeadm.yaml" in cmd:
                return 0, "own\n" if own else ""
            if cmd.startswith("ss -Hltn"):
                return 0, "1\n"                                 # both ports in use
            return 0, "0\n" if cmd.startswith("swapon") else "loaded\n" if "lsmod" in cmd else "1\n"
        return run
    ports = lambda checks: {c["name"]: c for c in checks if c["name"].startswith("kubeadm: port")}  # noqa: E731
    mine = ports(preflight.kubeadm(run_with(True)))
    assert all(c["ok"] for c in mine.values()) and mine["kubeadm: port 6443"]["found"] == "in use by this install's cluster"
    other = ports(preflight.kubeadm(run_with(False)))
    assert not any(c["ok"] for c in other.values()) and "another cluster" in other["kubeadm: port 10250"]["why"]


def test_the_nms_installs_and_redeploys_the_platform_parts_it_governs():
    """Operator 2026-12-07: the agents are part of the NMS; when they are down the NMS redeploys them. Only the parts it
    governs, never the NMS itself; a redeploy runs the step even when its check passes."""
    from deploy_agent import api, engine
    svc = api.Service.__new__(api.Service)
    asked = []

    class Platform:
        def plan(self):
            return [{"step": "nms", "status": "done"}, {"step": "agents", "status": "will-run"}]

        def apply_step(self, name, force=False):
            asked.append((name, force))
            if name == "monitoring":
                raise engine.Busy()
            return {"ok": True, "changed": True, "why": ""}
    svc._platform = lambda: Platform()

    def settle(step):
        for _ in range(100):
            if svc.platform_jobs[step]["state"] != "running":
                return svc.platform_jobs[step]
            time.sleep(0.02)
    assert svc.platform_view()[1]["steps"] == [{"step": "agents", "status": "will-run"}]   # the NMS step is not offered
    assert svc.platform_step("nms", "redeploy")[0] == 400                                  # never the NMS itself
    assert svc.platform_step("agents", "delete")[0] == 400
    assert svc.platform_step("agents", "redeploy")[0] == 202
    assert settle("agents")["state"] == "done" and asked == [("agents", True)]
    assert svc.platform_step("agents", "install")[0] == 202
    assert settle("agents")["state"] == "done" and asked[-1] == ("agents", False)
    svc.platform_step("monitoring", "install")
    assert "another install" in settle("monitoring")["why"]                                # a deploy holds the lock
    svc._platform = lambda: None
    assert svc.platform_step("agents", "install")[0] == 409
    assert svc.platform_view()[1]["installed"] is False


def test_every_job_of_the_deploy_agent_in_one_short_answer():
    """Operator 2026-12-08: the NMS top bar shows every running deploy job. GET /api/deploy/jobs answers from memory only:
    the core's run, the network plan, platform parts, agent installs, MCX and a RAN link, each with its state and times."""
    from deploy_agent import api
    svc = api.Service.__new__(api.Service)
    svc.running, svc.last, svc.lines, svc.started_at, svc.last_target, svc.action = None, {}, [], 0.0, None, "deploy"
    svc._linker = None

    class Plan:
        job = None
    svc._plan = Plan()
    api.Service.mcx_job = {"state": "none"}
    assert svc.jobs_view()["jobs"] == []                                   # nothing ran: nothing said

    class Alive:
        def is_alive(self):
            return True
    svc.running, svc.started_at, svc.last_target, svc.lines = Alive(), 100.0, "seven", ["10:00:00 TossiCore …"]
    Plan.job = {"id": "p1", "state": "running", "started": 90.0, "ended": None,
                "steps": [{"title": "TossiCore", "state": "ok"}, {"title": "Near-RT RIC", "state": "running"}]}
    svc.platform_jobs = {"agents": {"state": "done", "action": "redeploy", "why": "", "at": 50.0}}
    svc.installs = {"tossi-smo-deploy": {"state": "running", "why": "", "step": "smo-agent", "at": 80.0}}
    api.Service.mcx_job = {"state": "failed", "want": "on", "at": 70.0, "why": "no image"}

    class Linker:
        job = {"id": "prepare:host:seven:rfsim", "state": "running", "lines": [], "started": 60.0}
    svc._linker = Linker()
    by = {j["kind"]: j for j in svc.jobs_view()["jobs"]}
    assert by["core"] == {"id": "core:100.0", "kind": "core", "action": "deploy", "name": "TossiCore", "server": "seven",
                          "state": "running", "started": 100.0, "ended": None, "why": "", "lines": ["10:00:00 TossiCore …"]}
    assert by["plan"]["state"] == "running" and by["plan"]["step"] == "Near-RT RIC"
    assert by["platform"] | {} == {"id": "platform:agents", "kind": "platform", "action": "redeploy", "name": "agents",
                                   "server": "host", "state": "ok", "started": None, "ended": 50.0, "why": ""}
    assert by["install"]["state"] == "running" and by["install"]["started"] == 80.0 and by["install"]["ended"] is None
    assert by["mcx"]["action"] == "start" and by["mcx"]["state"] == "failed" and by["mcx"]["why"] == "no image"
    assert by["link"]["action"] == "prepare" and by["link"]["name"] == "rfsim" and by["link"]["server"] == "seven"
    # the core run ended: its outcome and end time, no lines; a plan the agent's restart cut short is failed
    svc.running, svc.last = None, {"ok": False, "why": "helm failed", "action": "destroy", "ended_at": 200.0}
    Plan.job = {**Plan.job, "state": "interrupted"}
    by = {j["kind"]: j for j in svc.jobs_view()["jobs"]}
    assert (by["core"]["state"], by["core"]["action"], by["core"]["ended"], by["core"]["lines"]) == ("failed", "destroy", 200.0, [])
    assert by["plan"]["state"] == "failed"
    api.Service.mcx_job = {"state": "none"}
