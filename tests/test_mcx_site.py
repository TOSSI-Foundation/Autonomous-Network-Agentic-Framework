# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""TossiCore MCX on the operator's word (2026-11-28): off unless turned on (or already running), its access, its users
made with the server's own tool, a password given once and never in a process list."""
import contextlib

import pytest

from deploy_agent import api, engine, mcx_site, runner


def test_on_only_when_chosen_or_already_running(tmp_path):
    d = str(tmp_path)
    assert mcx_site.enabled(d, running=False) is False and mcx_site.enabled(d, running=True) is True
    mcx_site.save(d, False)
    assert mcx_site.enabled(d, running=True) is False
    mcx_site.save(d, True)
    assert mcx_site.enabled(d, running=False) is True


def test_ids_access_names_and_passwords():
    assert mcx_site.mcptt_id("001010100007488", "001", "01") == "sip:001010100007488@ims.mnc001.mcc001.3gppnetwork.org"
    with pytest.raises(ValueError):
        mcx_site.mcptt_id("12ab", "001", "01")
    a = mcx_site.access("192.0.2.10", "001", "01")
    assert a["sign_in"] == "https://192.0.2.10:8443/idms" and a["sip_tls"] == "192.0.2.10:5071"
    assert mcx_site.check_user("Alice") == "alice"
    for bad in ("1abc", "a", "a b", "x" * 40):
        with pytest.raises(ValueError):
            mcx_site.check_user(bad)
    pw = mcx_site.new_password()
    assert len(pw) == 14 and pw.isalnum() and pw != mcx_site.new_password()
    assert mcx_site.parse_list("mcx88   sip:001@ims\nmcx89  sip:002@ims\n2 accounts in /x") == [
        {"username": "mcx88", "mcpttId": "sip:001@ims"}, {"username": "mcx89", "mcpttId": "sip:002@ims"}]


class FakeLocal(runner.Local):
    def __init__(self):
        self.cmds, self.fed = [], []

    def __call__(self, cmd, timeout=600, on_line=None):
        self.cmds.append(cmd)
        if cmd.startswith("cat "):
            self.fed.append(open(cmd.split()[1].strip("'")).read())
        return 0, ""


def svc_with(run, tmp_path):
    s = object.__new__(api.Service)
    s.dir = str(tmp_path)
    s._mcx_core = lambda name: ({"name": "host"}, {}, run, "tossi-core", "kubectl -n tossi-core", "001", "01")
    return s


def test_a_new_user_gets_a_password_once_and_never_on_a_command_line(tmp_path):
    run = FakeLocal()
    code, out = api.Service.mcx_users(svc_with(run, tmp_path), {"action": "add", "username": "Alice", "imsi": "001010100007490"})
    assert code == 200 and out["ok"] and out["username"] == "alice" and len(out["password"]) == 14
    assert out["password"] not in run.cmds[0]                       # not in the command (a process list)
    assert run.fed == [out["password"] + "\n"]                      # fed on stdin from a private file
    assert "mcx-users -file /var/lib/tossi-mcx/users.yaml add alice sip:001010100007490@ims.mnc001.mcc001.3gppnetwork.org" in run.cmds[0]
    assert not [f for f in tmp_path.iterdir() if f.name.startswith("mcx-")]   # the file is gone
    code, out = api.Service.mcx_users(svc_with(FakeLocal(), tmp_path), {"action": "remove", "username": "alice"})
    assert out["ok"] and "password" not in out
    code, out = api.Service.mcx_users(svc_with(FakeLocal(), tmp_path), {"action": "add", "username": "bob", "imsi": "x"})
    assert code == 400


def test_remove_step_runs_only_its_undo():
    d = object.__new__(engine.Deployer)
    ran, saved = [], {}
    d.bp = {"steps": [{"name": "upf", "undo": "u1"}, {"name": "mcx", "title": "MCX", "undo": "tossi make tossi-mcx-uninstall", "run_on": "host"}]}
    d.say = lambda m: None
    d._lock = contextlib.nullcontext
    d._sh = lambda tpl, log, timeout=600, on=None, task=None: ran.append(tpl) or (0, "")
    d.state = lambda: {"steps": {"mcx": {}, "upf": {}}}
    d._save = lambda st: saved.update(st)
    assert d.remove_step("mcx")["ok"] and ran == ["tossi make tossi-mcx-uninstall"] and "mcx" not in saved["steps"] and "upf" in saved["steps"]
