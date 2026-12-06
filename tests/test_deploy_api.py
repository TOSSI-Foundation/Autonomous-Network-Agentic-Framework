# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The deploy agent's HTTP API for the TOSSI NMS: the real server on a free local port, the fake host behind it."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest  # noqa: E402

from deploy_agent import api, blueprint  # noqa: E402
from test_deploy_agent import KEY, OPC, FakeNms, Server, bp_with  # noqa: E402

TOKEN = "nms-deploy-token"


@pytest.fixture
def svc(monkeypatch):
    import copy
    srv, base = Server(), bp_with()
    monkeypatch.setattr(blueprint, "load", lambda site=None, kind="core": copy.deepcopy(base))
    s = api.Service(run=srv, state_dir=tempfile.mkdtemp(), nms_factory=lambda b: FakeNms(), report=lambda *a: None)
    http = api.serve(s, "127.0.0.1:0", TOKEN)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    s.url, s.srv = f"http://127.0.0.1:{http.server_address[1]}", srv
    yield s
    http.shutdown()


def call(s, method, path, body=None, token=TOKEN):
    req = urllib.request.Request(s.url + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def test_every_call_needs_the_token(svc):
    assert call(svc, "GET", "/api/deploy/questions", token="")[0] == 401
    assert call(svc, "GET", "/api/deploy/questions", token="wrong")[0] == 401
    assert call(svc, "POST", "/api/deploy/apply", {}, token="")[0] == 401


def test_no_token_configured_refuses_everything(monkeypatch):
    s = api.Service(run=Server(), state_dir=tempfile.mkdtemp())
    http = api.serve(s, "127.0.0.1:0", "")
    threading.Thread(target=http.serve_forever, daemon=True).start()
    s.url = f"http://127.0.0.1:{http.server_address[1]}"
    try:
        assert call(s, "GET", "/api/deploy/questions", token="anything")[0] == 401
    finally:
        http.shutdown()


def test_the_questions_carry_defaults_and_presets_without_keys(svc):
    code, q = call(svc, "GET", "/api/deploy/questions")
    assert code == 200 and {x["id"] for x in q["schema"]} >= {"plmn", "subscribers", "upf_mode", "ran", "tac", "dnn"}
    blob = json.dumps(q)
    assert all(p.get("imsi") for p in q["presets"]) and "key" not in {k for p in q["presets"] for k in p}
    for p in blueprint.presets().values():
        assert str(p["key"]) not in blob and str(p["opc"]) not in blob


def test_check_says_what_is_wrong_and_what_the_host_can_do(svc):
    code, r = call(svc, "POST", "/api/deploy/check", {"answers": {"plmn": "12", "upf_mode": "dpdk"}})
    assert code == 200 and not r["ok"] and any("Network code" in p for p in r["problems"])
    assert set(r["upf_modes"]) == {"af_packet", "af_xdp", "dpdk", "cndp"} and r["upf"]["verdict"] == "incompatible"
    code, r = call(svc, "POST", "/api/deploy/check", {"answers": {}})
    assert r["ok"] and r["upf"]["verdict"] == "ready" and r["subscribers"]["count"] == 0 and r["plan"]


def test_apply_runs_once_reports_progress_and_never_echoes_a_key(svc):
    spec = {"blocks": [{"first_imsi": "001010000000001", "count": 3, "key": KEY, "opc": OPC}]}
    code, r = call(svc, "POST", "/api/deploy/apply", {"answers": {"subscribers": spec}, "prepare": True})
    assert code == 202 and r["subscribers"] == 3
    for _ in range(100):
        code, st = call(svc, "GET", "/api/deploy/status")
        if not st["running"]:
            break
        time.sleep(0.05)
    assert st["last"]["ok"] and st["deployed"] and st["record"]["subscribers"] == 3
    assert KEY not in json.dumps(st) and OPC not in json.dumps(st)


def test_a_second_deploy_while_one_runs_is_refused(svc):
    gate = threading.Event()
    orig = svc.srv.__call__

    def slow(cmd, timeout=600):
        if cmd.startswith("apply kubernetes"):
            gate.wait(5)
        return orig(cmd, timeout)
    svc.run = slow
    assert call(svc, "POST", "/api/deploy/apply", {"answers": {}, "prepare": True})[0] == 202
    assert call(svc, "POST", "/api/deploy/apply", {"answers": {}, "prepare": True})[0] == 409
    gate.set()


def test_bad_answers_never_start_a_deploy(svc):
    code, r = call(svc, "POST", "/api/deploy/apply", {"answers": {"plmn": "x"}})
    assert code == 400 and r["problems"] and not any(c.startswith("apply") for c in svc.srv.cmds)


def test_destroy_lists_first_and_acts_only_on_the_word(svc):
    code, r = call(svc, "POST", "/api/deploy/destroy", {})
    assert code == 200 and r.get("dry") and r["would_remove"]
    assert call(svc, "POST", "/api/deploy/destroy", {"confirm": "yes"})[1].get("dry")


def test_destroy_runs_in_the_background_and_its_end_is_told(svc):
    """Live 2026-11-13: a destroy ran 3-4 minutes inside one request: no progress, nothing said at the end. It runs like
    a deploy now: 202 at once, its lines in the status, and how and when it ended."""
    assert call(svc, "POST", "/api/deploy/apply", {"answers": {}, "prepare": True})[0] == 202
    _wait(svc)
    code, r = call(svc, "POST", "/api/deploy/destroy", {"confirm": "destroy"})
    assert code == 202 and r["started"]
    _wait(svc)
    st = call(svc, "GET", "/api/deploy/status")[1]
    assert st["action"] == "destroy" and st["last"]["action"] == "destroy" and st["last"]["ok"] is True
    assert st["last"]["ended_at"] > 0 and st["lines"][0].split(" ", 1)[1].startswith("destroying TossiCore")
    assert st["lines"][-1].endswith("done: TossiCore removed")
    # every step it removes is said (live 2026-11-14: only "destroying" and "done"), and the core is no longer deployed
    said = "\n".join(st["lines"])
    assert "TossiCore network functions: removed" in said and "PLMN, slice, device group and subscribers in the NMS: " \
        "removed" in said, said
    assert st["deployed"] is False
    assert call(svc, "GET", "/api/deploy/targets")[1]["targets"][0]["deployed"] is False


def test_targets_list_the_host_and_connected_servers_and_an_unknown_one_is_refused(svc, monkeypatch):
    """The NMS Deploy page: where TossiCore can go and what is there now. A server the agents do not reach is refused
    in plain words (400), never a trace."""
    from deploy_agent import targets
    five = {"name": "five", "address": "192.0.2.15", "user": "five", "port": 22, "host": False, "connected": True,
            "reachable": True}
    monkeypatch.setattr(targets, "listing", lambda opener=None: [dict(targets.HOST), five])
    st, body = call(svc, "GET", "/api/deploy/targets")
    assert st == 200 and [t["name"] for t in body["targets"]] == ["host", "five"]
    assert body["targets"][1] == {**{k: five[k] for k in ("name", "address", "user", "host", "connected", "reachable")},
                                  "deployed": False, "record": None, "answers": None}
    st, body = call(svc, "POST", "/api/deploy/check", {"answers": {}, "target": "nine"})
    assert st == 400 and "add it on the NMS Servers page" in body["why"]
    st, body = call(svc, "GET", "/api/deploy/status?target=host")
    assert st == 200 and body["target"] == "host"


def test_a_step_the_last_run_finished_shows_done_though_the_deploy_stopped_later(svc):
    # a required step after the core fails (the NEF is an optional extra since 2026-11-14: it never stops a deploy)
    svc.srv.fail = {"nms"}
    assert call(svc, "POST", "/api/deploy/apply", {"answers": {}, "prepare": True})[0] == 202
    for _ in range(100):
        if not call(svc, "GET", "/api/deploy/status")[1]["running"]:
            break
        time.sleep(0.05)
    svc.srv.installed.discard("core")          # the core's own check counts only a deploy that went through
    st = call(svc, "GET", "/api/deploy/status")[1]
    stopped = st["last"]["stopped_at"]
    assert not st["last"]["ok"] and stopped in ("nms-address", "nms")
    plan = {p["step"]: p["status"] for p in st["plan"]}
    assert plan["core"] == "done" and plan[stopped] == "will-run"


def test_a_skipped_task_is_taken_back_off_the_progress_lines():
    s = api.Service(run=Server(), state_dir=tempfile.mkdtemp())
    s._say("  TossiCore network functions …")
    s._progress("core", "deploy tossi 5gc")
    s._progress("core", "fail when helm is unavailable")
    s._progress("core", "")
    s._progress("core", "")                    # nothing more to take back: the step's own lines stay
    assert [x.split(" ", 1)[1] for x in s.lines] == ["  TossiCore network functions …", "      deploy tossi 5gc"]


def test_a_servers_page_shows_only_its_own_progress_and_the_live_network_functions(svc, monkeypatch):
    pods = {"items": [
        {"metadata": {"name": "amf-666559b9f9-wlz9b"}, "spec": {"containers": [{"image": "docker.io/tossi/amf:3.3.2-ims",
                                                                                 "env": [{"name": "X", "value": "secret"}]}]},
         "status": {"phase": "Running", "startTime": "2026-10-28T02:01:10Z",
                    "containerStatuses": [{"ready": True, "restartCount": 0, "state": {"running": {}}}]}},
        {"metadata": {"name": "upf-0"}, "spec": {"containers": [{"image": "upf:rel-2.1"}, {"image": "pfcp:rel-2.1"}]},
         "status": {"phase": "Running", "containerStatuses": [
             {"ready": True, "restartCount": 1, "state": {"running": {}}},
             {"ready": False, "restartCount": 2, "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}}]}
    orig = svc.srv.__call__

    def kube(cmd, timeout=600, on_line=None):
        return (0, json.dumps(pods)) if "get pods -o json" in cmd else orig(cmd, timeout)
    monkeypatch.setattr(type(svc.srv), "__call__", lambda self, cmd, timeout=600, on_line=None: kube(cmd, timeout))
    code, w = call(svc, "GET", "/api/deploy/workloads")
    assert code == 200 and w["ok"] and [x["nf"] for x in w["nfs"]] == ["amf", "upf"]
    amf, upf = w["nfs"]
    assert amf["ready"] == 1 and amf["version"] == "3.3.2-ims" and amf["image"] == "amf" and "secret" not in json.dumps(w)
    assert upf["ready"] == 1 and upf["containers"] == 2 and upf["restarts"] == 3 and upf["reason"] == "CrashLoopBackOff"
    # a run on another server is not shown on this server's page; this server's own run is
    svc.lines[:], svc.last = ["05:05:05 deploying TossiCore on five"], {"ok": False, "why": "five: no route"}
    svc.last_target = "five"
    here = call(svc, "GET", "/api/deploy/status")[1]
    assert here["lines"] == [] and here["last"] == {} and not here["running"]
    svc.last_target = "host"
    assert call(svc, "GET", "/api/deploy/status")[1]["last"]["why"] == "five: no route"


def test_after_a_deploy_that_went_through_the_checks_say_what_is_to_do_again(svc):
    assert call(svc, "POST", "/api/deploy/apply", {"answers": {}, "prepare": True})[0] == 202
    for _ in range(100):
        if not call(svc, "GET", "/api/deploy/status")[1]["running"]:
            break
        time.sleep(0.05)
    svc.srv.installed.discard("core")          # the release changed since: the core's check fails again
    st = call(svc, "GET", "/api/deploy/status")[1]
    assert st["last"]["ok"] and {p["step"]: p["status"] for p in st["plan"]}["core"] == "will-run"


def test_this_host_is_found_by_its_own_name_while_the_master_does_not_list_it(monkeypatch):
    """Right after the agents restart the master's list can lack this host's own entry: the deploy agent still knows
    itself by its addresses (dashes, as the master names servers) — never "not a server TossiANAF reaches"."""
    import io
    import json as _json
    from deploy_agent import targets as tg
    monkeypatch.setattr(tg, "own_names", lambda: {"10-20-30-40", "box"})
    opener = lambda req, timeout=None: io.BytesIO(_json.dumps({"targets": [  # noqa: E731
        {"name": "10-20-30-41", "address": "10.20.30.41", "connected": True}]}).encode())
    t = tg.find("10-20-30-40", opener)
    assert t["host"] is True and t["name"] == "10-20-30-40"
    try:
        tg.find("10-20-30-99", opener)
        raise AssertionError("an unknown server must be refused")
    except ValueError as e:
        assert "not a server TossiANAF reaches" in str(e)


def test_targets_carry_the_deployed_cores_answers_for_the_nms_form(svc, monkeypatch):
    """The NMS starts its form for a deployed server from the answers it was made from (never a key), so a deploy from
    the page keeps every data network and its QoS unless changed there."""
    kept = {"plmn": "00101", "upf_mode": "dpdk", "dnns": [{"dnn": "internet"}, {"dnn": "ims"}]}
    with open(os.path.join(svc.dir, "state.json"), "w") as fh:
        json.dump({"fingerprint": "x", "record": {"plmn": "001/01"}, "answers": {"at": 1, "values": kept}}, fh)
    st, body = call(svc, "GET", "/api/deploy/targets")
    host = [t for t in body["targets"] if t["host"]][0]
    assert st == 200 and host["deployed"] and host["answers"] == kept


def test_a_running_data_network_the_form_leaves_out_is_kept_as_it_runs(svc):
    """The Deploy page of an older NMS fills one network only: the deploy keeps ims as it runs (its pool and QoS from
    the deployed answers) instead of cutting it off; named in remove_dnns it goes; with its settings unknown, refused."""
    ims = {"dnn": "ims", "ue_pool": "172.251.0.0/16", "five_qi": 5, "arp": 1, "ambr_ul_mbps": 500, "ambr_dl_mbps": 500}
    state = {"fingerprint": "x", "record": {"plmn": "001/01", "dnns": [{"dnn": "internet"}, {"dnn": "ims"}]},
             "answers": {"at": 1, "values": {"dnns": [{"dnn": "internet", "ue_pool": "172.250.0.0/16"}, ims]}}}
    with open(os.path.join(svc.dir, "state.json"), "w") as fh:
        json.dump(state, fh)
    answers = {"dnn": "internet", "dnns": [{"dnn": "internet", "ue_pool": "172.250.0.0/16"}]}
    st, body = call(svc, "POST", "/api/deploy/check", {"answers": answers, "target": "host"})
    assert st == 200 and body["kept_dnns"] == ["ims"] and not any("would remove" in p for p in body["problems"])
    st, body = call(svc, "POST", "/api/deploy/check", {"answers": {**answers, "remove_dnns": ["ims"]}, "target": "host"})
    assert st == 200 and body["kept_dnns"] == []
    del state["answers"]                                   # its running settings unknown: refused, never a guess
    with open(os.path.join(svc.dir, "state.json"), "w") as fh:
        json.dump(state, fh)
    svc._read_back.clear()
    st, body = call(svc, "POST", "/api/deploy/apply", {"answers": answers, "target": "host"})
    assert st == 400 and any("ims" in p for p in body["problems"]) and not (svc.running and svc.running.is_alive())


class FakePlatform:
    """The platform the deploy agent installed: its plan says what the release changes; apply records the call."""
    def __init__(self, due, ok=True, calls=None):
        self.due, self.ok, self.calls, self.confirm = due, ok, calls if calls is not None else [], None
    def plan(self):
        return [{"step": s, "title": s, "status": "will-run" if s in self.due else "done"} for s in ("nms", "agents")]
    def apply(self, subs):
        self.calls.append("platform")
        return {"ok": self.ok, "stopped_at": None if self.ok else "nms", "why": "" if self.ok else "image not found"}


def _wait(svc):
    for _ in range(200):
        if not (svc.running and svc.running.is_alive()):
            return
        time.sleep(0.05)


def test_a_tossicore_deploy_never_installs_the_platform(svc, monkeypatch):
    """Operator 2026-11-28: "why will my deploy agents be brought up by my core? if I do not deploy my core then what?"
    The NMS, the agents and every domain's deploy agent come from ./tossi install only: a TossiCore deploy deploys
    TossiCore, and the platform is not spoken of on the core's page (operator 2026-12-05: the "newer platform parts"
    note was irrelevant there)."""
    from deploy_agent import engine
    calls, said = [], []
    monkeypatch.setattr(engine.Deployer, "apply", lambda self, subs: calls.append("core") or {"ok": True, "changed": True, "steps": []})
    monkeypatch.setattr(api.Service, "_platform", lambda self: FakePlatform(["nms"], calls=calls))
    st, body = call(svc, "POST", "/api/deploy/check", {"answers": {}, "target": "host"})
    assert body["platform"] == []
    monkeypatch.setattr(svc, "_say", lambda m: said.append(m))
    st, body = call(svc, "POST", "/api/deploy/apply", {"answers": {}, "prepare": True, "target": "host"})
    assert st == 202
    _wait(svc)
    assert calls == ["core"] and svc.last["ok"]
    assert not any("platform" in m for m in said)
    # a platform that would fail to update changes nothing either: TossiCore deploys
    calls.clear()
    monkeypatch.setattr(api.Service, "_platform", lambda self: FakePlatform(["nms"], ok=False, calls=calls))
    call(svc, "POST", "/api/deploy/apply", {"answers": {}, "prepare": True, "target": "host"})
    _wait(svc)
    assert calls == ["core"] and svc.last["ok"]


def test_a_platform_this_agent_did_not_install_is_never_touched(tmp_path):
    from deploy_agent import engine
    assert engine.platform_deployer(None, str(tmp_path), None) is None and engine.platform_due(None) == []


def test_tossiran_stacks_running_on_a_server_are_watched_and_unwatched_when_gone(svc, monkeypatch):
    """Operator 2026-11-14: the CU/DU agents never started for the gNB on three — the RAN deploy agent deployed it and
    nobody told the master. Only TossiRAN's own stacks are reported, and only what was reported is withdrawn."""
    calls, seen = [], {"rans": [{"server": "three", "stack": "split72-gnb"},
                                {"server": "five", "stack": None, "foreign": True}]}
    lk = svc.linker()
    monkeypatch.setattr(lk, "rans", lambda bp, errors: list(seen["rans"]))
    tell = lambda server, stack, on, this_host=False: calls.append((server, stack, on)) or ""     # noqa: E731
    r = svc.sync_ran_watch(say=lambda m: None, deployed=tell)
    assert r["changed"] == {"three": "watched"} and calls == [("three", "tossiran", True)]   # five's gNB is foreign
    calls.clear()
    assert svc.sync_ran_watch(say=lambda m: None, deployed=tell)["changed"] == {} and not calls   # told once
    seen["rans"] = []
    assert svc.sync_ran_watch(say=lambda m: None, deployed=tell)["changed"] == {"three": "not watched"}
    assert calls == [("three", "tossiran", False)]


def test_kubernetes_only_on_a_server_makes_it_a_tossiran_server_at_once(svc, monkeypatch):
    # the RAN Server card's "Install Kubernetes" (operator 2026-11-17: "like our core agent")
    refreshed = []
    monkeypatch.setattr(api, "ran_servers", lambda say=print: refreshed.append(True))
    code, r = call(svc, "POST", "/api/deploy/kubernetes", {"target": "host", "prepare": True})
    assert code == 202 and r["started"] and r["target"] == "host"
    _wait(svc)
    code, st = call(svc, "GET", "/api/deploy/status?target=host")
    assert st["last"]["ok"] and st["action"] == "kubernetes" and not st["deployed"]
    assert "kubernetes" in svc.srv.installed and "core" not in svc.srv.installed and refreshed == [True]
    assert any("Kubernetes runs on this host" in x for x in st["lines"])
    code, body = call(svc, "POST", "/api/deploy/kubernetes", {"target": "nine"})
    assert code == 400 and "add it on the NMS Servers page" in body["why"]


def test_the_light_status_says_progress_and_the_end_without_reading_the_server(svc, monkeypatch):
    # live 2026-11-18: the full status checked every step on the server over SSH, the RAN page gave up waiting and the
    # Kubernetes install's failure was never shown
    monkeypatch.setattr(api, "ran_servers", lambda say=print: None)
    code, _ = call(svc, "POST", "/api/deploy/kubernetes", {"target": "host", "prepare": True})
    assert code == 202
    _wait(svc)
    before = len(svc.srv.cmds)
    code, st = call(svc, "GET", "/api/deploy/status?target=host&light=1")
    assert code == 200 and len(svc.srv.cmds) == before                    # nothing ran on the server
    assert st["action"] == "kubernetes" and st["last"]["ok"] and not st["running"] and "plan" not in st
    assert any("Kubernetes runs on this host" in x for x in st["lines"])


def test_the_mcx_add_on_of_a_deploy_turns_mcx_on(svc, monkeypatch):
    """The TossiCore page's MCX add-on (Q241): this deploy's yes wins over "not running yet" (live 2026-12-03 three)."""
    from deploy_agent import questions
    monkeypatch.setattr(questions, "apply_answers", lambda bp, a: bp)
    assert svc._bp({"mcx": "yes"})["mcx"]["enabled"] is True
    assert svc._bp({"mcx": "no"})["mcx"]["enabled"] is False      # not running, no choice made on the MCX page
    assert svc._bp(None)["mcx"]["enabled"] is False



def test_status_runs_no_step_checks_while_a_deploy_runs(svc, monkeypatch):
    """Live 2026-12-05 seven: every 2 s the page asked for the status, each answer ran every step's check beside the
    running deploy, took over 30 s, and the NMS said the deploy agent did not answer."""
    from deploy_agent import engine
    import threading
    planned = []
    real = engine.Deployer.plan
    monkeypatch.setattr(engine.Deployer, "plan", lambda self: planned.append(1) or real(self))
    call(svc, "GET", "/api/deploy/status?target=host")
    assert planned                                              # idle: the plan is computed
    planned.clear()
    gate = threading.Event()
    svc.running = threading.Thread(target=gate.wait, daemon=True)
    svc.running.start()
    svc.last_target, svc.last_host = "host", True
    try:
        st, body = call(svc, "GET", "/api/deploy/status?target=host")
        assert st == 200 and body["running"] and not planned  # running: no checks, the last plan is shown
    finally:
        gate.set()
        svc.running.join()



def test_the_last_run_survives_a_restart(svc, monkeypatch, tmp_path):
    """Live 2026-12-05 seven: the deploy agent updated itself right after a deploy and its page went empty."""
    svc.lines[:] = ["14:41:48 stopped: core failed"]
    svc.last, svc.last_target, svc.last_host = {"ok": False, "why": "core failed"}, "host", True
    svc._keep_last()
    again = api.Service(run=svc.run, state_dir=svc.dir)
    assert again.lines == ["14:41:48 stopped: core failed"] and again.last["why"] == "core failed"
    assert again.last_target == "host" and again.last_host



def test_the_light_status_says_when_the_running_job_started(svc):
    """The NMS's top bar shows a running TossiCore deploy with its time (operator 2026-12-05), from the light status."""
    import threading
    gate = threading.Event()
    svc.running = threading.Thread(target=gate.wait, daemon=True)
    svc.running.start()
    svc.started_at, svc.last_target, svc.last_host = 1000.0, "host", True
    try:
        st, body = call(svc, "GET", "/api/deploy/status?target=host&light=1")
        assert st == 200 and body["running"] and body["busy_on"] == "host" and body["started_at"] == 1000.0
    finally:
        gate.set()
        svc.running.join()
    st, body = call(svc, "GET", "/api/deploy/status?target=host&light=1")
    assert body["started_at"] is None


def test_a_retry_runs_the_last_deploy_again_only_after_it_failed(svc, monkeypatch):
    """The NMS copilot's safe fix: the same answers again, only after that server's deploy failed and nothing runs."""
    from deploy_agent import targets
    host = targets.HOST["name"]
    assert call(svc, "POST", "/api/deploy/retry", {})[0] == 409          # nothing ran: nothing to retry
    calls = []
    monkeypatch.setattr(svc, "apply", lambda a, p, t=None: (calls.append((a, p, t)) or (202, {"ok": True})))
    svc.last, svc.last_target = {"ok": True, "action": "deploy"}, host
    svc._last_apply = {"target": host, "answers": {"plmn": "00101"}, "prepare": True}
    assert svc.retry()[0] == 409 and not calls                          # it went through: no retry
    svc.last = {"ok": False, "action": "destroy"}
    assert svc.retry()[0] == 409 and not calls                          # a destroy is not retried
    svc.last = {"ok": False, "action": "deploy", "why": "a step failed"}
    svc._last_apply = None
    code, out = svc.retry()
    assert code == 409 and "restarted" in out["why"] and not calls       # answers forgotten: never a blind deploy
    svc._last_apply = {"target": host, "answers": {"plmn": "00101"}, "prepare": True}
    assert svc.retry() == (202, {"ok": True})
    assert calls == [({"plmn": "00101"}, True, host)]


def test_the_last_answers_are_never_written_to_disk(svc):
    svc._last_apply = {"target": "host", "answers": {"subscribers": {"key": KEY}}, "prepare": True}
    svc._keep_last()
    for root, _, files in os.walk(svc.dir):
        for f in files:
            with open(os.path.join(root, f), errors="replace") as fh:
                assert KEY not in fh.read()
