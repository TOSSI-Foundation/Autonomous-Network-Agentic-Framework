# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The NMS copilot (master_agent/copilot.py): reads run at once, a retry of a FAILED deploy runs by itself for an admin
(once per conversation), every other fix waits for the operator, and the NMS's own actions are never run here."""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import pytest  # noqa: E402

from master_agent import copilot, domain_agents as da  # noqa: E402


class Agents:
    """A core and a RAN deploy agent behind domain_agents.resolve: what each skill answers, and every call made."""

    def __init__(self, core_status=None, ran_running=None):
        self.calls: list[tuple[str, dict]] = []
        self.answers = {
            "core-deploy-agent.status": core_status or {"running": False, "last": {"ok": False, "action": "deploy",
                                                                                  "why": "the images step failed"},
                                                        "lines": ["10:00:01 images …", "10:02:11 stopped: pull failed"]},
            "core-deploy-agent.retry": {"ok": True, "started": True},
            "core-deploy-agent.cancel": {"ok": True},
            "ran-deploy-agent.running": ran_running or [{"name": "rfsim", "state": "failed"}, {"name": "n78", "state": "deployed"}],
            "ran-deploy-agent.deploy": {"ok": True},
            "ran-deploy-agent.stop": {"ok": True},
        }

    def resolve(self, sid):
        if sid not in self.answers:
            return None

        def run(params):
            self.calls.append((sid, dict(params)))
            return {"ok": True, "result": self.answers[sid]}
        return run


@pytest.fixture
def agents(monkeypatch):
    da._seen.clear()
    da._tokens.clear()
    copilot._TURNS.clear()
    copilot._SESSIONS.clear()
    monkeypatch.setattr(copilot, "AUTO_ON", True)
    for name, domain, skills in (
            ("core-deploy-agent", "core", [("status", "GET", "/status"), ("retry", "POST", "/retry"), ("cancel", "POST", "/cancel")]),
            ("ran-deploy-agent", "ran", [("running", "GET", "/running"), ("deploy", "POST", "/stacks/{stack}/deploy"),
                                         ("stop", "POST", "/stacks/{stack}/stop")])):
        da.announce({"name": name, "domain": domain, "role": "worker", "url": "http://192.0.2.1:8095", "server": "192.0.2.1",
                     "skills": [{"id": i, "name": i, "call": {"method": m, "path": p}} for i, m, p in skills]})
    a = Agents()
    monkeypatch.setattr(da, "resolve", a.resolve)
    return a


def model(*replies):
    """A model that answers each round with the next reply (a dict, or raw text), and records each prompt."""
    seen = []
    it = iter(replies)

    def ask(prompt, history):
        seen.append(prompt)
        r = next(it)
        return r if isinstance(r, str) else json.dumps(r)
    ask.seen = seen
    return ask


def turn(body, ask):
    out = copilot.start({"message": "the deploy failed, fix it", "session": "s-0000001", "page": {"path": "/deploy",
                         "title": "Deploy", "text": "TossiCore: stopped: pull failed"},
                         "user": {"name": "ana", "admin": True}, "auto": True, **body}, ask=ask, background=False)
    assert out["ok"]
    return copilot.view(out["turn"])


def test_a_failed_core_deploy_is_read_then_retried_by_itself_for_an_admin(agents):
    ask = model({"read": [{"tool": "core-deploy-agent.status", "args": {}}], "done": False},
                {"say": "The images step failed; I retried the deploy.",
                 "fix": [{"tool": "core-deploy-agent.retry", "args": {}, "why": "a pull can fail once"}]},
                {"say": "The deploy runs again from the images step.", "done": True})
    v = turn({}, ask)
    assert v["state"] == "done" and v["answer"] == "The deploy runs again from the images step."
    assert [s["kind"] for s in v["steps"]] == ["read", "auto"] and all(s["state"] == "ok" for s in v["steps"])
    assert ("core-deploy-agent.retry", {}) in agents.calls and not v["proposals"]
    assert "PAGE Deploy (/deploy)" in ask.seen[0] and "stopped: pull failed" in ask.seen[0]   # the page it sees
    assert "pull failed" in ask.seen[1]                                                     # what it read


def test_a_viewer_or_auto_off_gets_a_proposal_never_a_run(agents):
    fix = {"fix": [{"tool": "core-deploy-agent.retry", "args": {}, "why": "retry"}], "done": True, "say": "Retry it?"}
    for body in ({"user": {"name": "vi", "admin": False}}, {"auto": False}):
        agents.calls.clear()
        v = turn(body, model(fix))
        assert not any(c[0].endswith(".retry") for c in agents.calls)
        (p,) = v["proposals"]
        assert p["tool"] == "core-deploy-agent.retry" and p["runner"] == "agents" and p["note"]


def test_a_retry_runs_once_per_conversation_and_only_when_the_status_says_failed(agents):
    fix = {"fix": [{"tool": "core-deploy-agent.retry", "args": {}, "why": "retry"}], "done": True, "say": "ok"}
    v1 = turn({}, model(fix, {"say": "retried", "done": True}))
    assert [s["kind"] for s in v1["steps"]] == ["auto"]
    v2 = turn({}, model(fix))                                    # the same conversation: never a retry loop
    assert v2["proposals"] and "already retried" in v2["proposals"][0]["note"]
    copilot._SESSIONS.clear()
    agents.answers["core-deploy-agent.status"] = {"running": False, "last": {"ok": True, "action": "deploy"}}
    v3 = turn({}, model(fix))                                    # it went through: nothing to retry by itself
    assert v3["proposals"] and "does not show a failed deploy" in v3["proposals"][0]["note"]


def test_a_failed_ran_stack_is_redeployed_but_a_running_one_and_a_stop_wait_for_the_operator(agents):
    v = turn({}, model({"fix": [{"tool": "ran-deploy-agent.deploy", "args": {"stack": "rfsim"}, "why": "it failed"},
                                {"tool": "ran-deploy-agent.deploy", "args": {"stack": "n78"}, "why": "redeploy"},
                                {"tool": "ran-deploy-agent.stop", "args": {"stack": "n78"}, "why": "stop it"}],
                        "say": "rfsim redeployed"}, {"say": "done", "done": True}))
    assert ("ran-deploy-agent.deploy", {"stack": "rfsim"}) in agents.calls
    assert not any(c == ("ran-deploy-agent.deploy", {"stack": "n78"}) for c in agents.calls)
    assert [p["args"]["stack"] for p in v["proposals"]] == ["n78", "n78"]


def test_a_confirmed_proposal_runs_once_and_the_nms_runs_its_own(agents):
    v = turn({"nms_actions": [{"name": "slice_bitrate", "about": "set a slice's bitrate"}]},
             model({"fix": [{"tool": "core-deploy-agent.cancel", "args": {"confirm": "stop"}, "why": "stuck"},
                            {"tool": "nms.slice_bitrate", "args": {"slice": "s1", "mbps": 50}, "why": "asked"}],
                    "say": "two changes", "done": True}))
    cancel, nms = v["proposals"]
    assert nms["runner"] == "nms" and cancel["runner"] == "agents"
    assert copilot.apply({"session": "s-0000001", "proposal": nms["id"]})["ok"] is False      # never run here
    assert copilot.apply({"session": "s-0000001", "proposal": cancel["id"], "_by": "ana"})["ok"] is True
    assert ("core-deploy-agent.cancel", {"confirm": "stop"}) in agents.calls
    assert copilot.apply({"session": "s-0000001", "proposal": cancel["id"]})["ok"] is False   # ran already


def test_a_made_up_tool_is_never_run_and_a_bad_reply_is_said_plainly(agents):
    v = turn({}, model({"read": [{"tool": "core-deploy-agent.destroy", "args": {}}],
                        "fix": [{"tool": "rm-everything", "args": {}}]}, {"say": "I cannot do that.", "done": True}))
    assert agents.calls == [] and not v["proposals"] and v["answer"] == "I cannot do that."
    v2 = turn({}, model("no json here", "still none"))
    assert v2["state"] == "done" and "did not give an answer" in v2["answer"]


def test_the_site_switch_turns_every_automatic_fix_off(agents, monkeypatch):
    monkeypatch.setattr(copilot, "AUTO_ON", False)
    v = turn({}, model({"fix": [{"tool": "core-deploy-agent.retry", "args": {}}], "say": "retry?", "done": True}))
    assert not agents.calls and "off on this site" in v["proposals"][0]["note"]


def test_parse_takes_the_json_after_a_reasoning_models_thinking():
    assert copilot.parse('<think>{"no": 1}</think> here: {"say": "hi", "done": true}') == {"say": "hi", "done": True}
    assert copilot.parse("nothing") is None
