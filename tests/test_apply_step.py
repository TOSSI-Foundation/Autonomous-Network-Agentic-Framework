# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""One step alone (the SenF after its settings are saved on the NMS, 2026-11-28): only that step runs, it is recorded,
a step in place is left, nothing else is touched."""
import contextlib

from deploy_agent import engine


def deployer(done=False, fail=""):
    d = object.__new__(engine.Deployer)
    ran, said, saved = [], [], {}
    d.bp = {"steps": [{"name": "upf", "title": "The UPF"}, {"name": "senf", "title": "The SenF"}]}
    d.fp, d.say, d.clock = "fp1", said.append, lambda: 100.0
    d._wanted = lambda s: True
    d._lock = contextlib.nullcontext
    d._done = lambda s, tag: done
    d._apply_step = lambda s, tag, title: ran.append(s["name"]) or fail
    d.state = lambda: {"steps": {"upf": {"at": 1}}}
    d._save = lambda st: saved.update(st)
    return d, ran, said, saved


def test_only_the_named_step_runs_and_is_recorded():
    d, ran, said, saved = deployer()
    assert d.apply_step("senf") == {"ok": True, "changed": True, "why": ""}
    assert ran == ["senf"] and saved["steps"]["senf"]["fingerprint"] == "fp1" and "upf" in saved["steps"]
    assert said[-1] == "  The SenF: done"


def test_in_place_failed_and_unknown():
    d, ran, _, saved = deployer(done=True)
    assert d.apply_step("senf")["changed"] is False and not ran and not saved
    d, ran, _, saved = deployer(fail="senf failed:\nthe image could not be pulled")
    r = d.apply_step("senf")
    assert not r["ok"] and r["why"] == "the image could not be pulled" and not saved
    assert not deployer()[0].apply_step("mcx")["ok"]
