# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The deploy agent connects a server the NMS keeps, with no TOSSI Agent (operator 2026-12-06)."""
import io
import json
import subprocess

from deploy_agent import server_connect, targets


class Run:
    """Records every command; answers like ssh would."""
    def __init__(self, install_out="@@KEY-INSTALLED\n", test_rc=0):
        self.calls, self.install_out, self.test_rc = [], install_out, test_rc

    def __call__(self, argv, input=None, **kw):
        self.calls.append((argv, input))
        cmd = argv[-1]
        if argv[0] == "hostname":
            out, rc = "192.168.1.111 10.8.0.2 100.74.189.47 127.0.0.1\n", 0
        elif "ssh-keygen" in cmd:
            out, rc = "ssh-ed25519 AAAAC3Nza tossi-anaf\n", 0
        elif "@@KEY-INSTALLED" in cmd:
            out, rc = self.install_out, 0 if "@@KEY-INSTALLED" in self.install_out else 255
        else:
            out, rc = "", self.test_rc
        return subprocess.CompletedProcess(argv, rc, out, "")


SRV = {"name": "192-168-1-114", "address": "192.168.1.114", "user": "four", "port": 22}


def test_a_server_is_connected_and_the_password_never_reaches_a_command_line():
    run = Run()
    assert server_connect.connect(SRV, "ubuntu", run) == (True, "")
    assert all("ubuntu" not in " ".join(argv) for argv, _ in run.calls)
    assert any(inp == "ubuntu\n" for _, inp in run.calls)
    line = next(argv[-1] for argv, _ in run.calls if "@@KEY-INSTALLED" in argv[-1])
    assert 'from="192.168.1.111,10.8.0.2,100.74.189.47"' in line and "127.0.0.1" not in line


def test_what_went_wrong_is_said_plainly():
    run = Run(install_out="four@192.168.1.114: Permission denied (publickey,password).\n")
    assert server_connect.connect(SRV, "wrong", run) == (False, "wrong password, or user four does not exist on 192.168.1.114")
    run = Run(install_out="four@192.168.1.114: Permission denied (publickey).\n")
    assert "keys only" in server_connect.connect(SRV, "x", run)[1]
    run = Run(install_out="ssh: connect to host 192.168.1.114 port 22: Connection timed out\n")
    assert server_connect.connect(SRV, "x", run)[1] == "192.168.1.114 cannot be reached from this server"
    assert server_connect.connect({**SRV, "user": "Bad User"}, "x", Run())[1] == "SSH user: a Linux user name"
    assert "password is needed" in server_connect.connect(SRV, "", Run())[1]
    run = Run(test_rc=255)
    assert server_connect.connect(SRV, "ok", run)[1].startswith("the key was put there but logging in with it failed")


class Opener:
    """The NMS's and the master's answers by URL; None = it does not answer."""
    def __init__(self, nms, master):
        self.nms, self.master = nms, master

    def __call__(self, req, timeout=5):
        body = self.nms if "/api/internal/servers" in req.full_url else self.master
        if body is None:
            raise OSError("refused")
        return io.BytesIO(json.dumps(body).encode())


def test_the_servers_come_from_the_nms_and_the_agents_only_add_one_not_taken_over_yet(monkeypatch):
    monkeypatch.setattr(targets, "own_names", lambda: {"192-168-1-111"})
    nms = {"servers": [{"name": "192-168-1-114", "address": "192.168.1.114", "user": "four", "port": 22, "connected": True},
                       {"name": "192-168-1-111", "address": "192.168.1.111", "user": "one", "connected": True}]}
    master = {"targets": [{"name": "host", "host": True, "connected": True},
                          {"name": "192-168-1-114", "address": "192.168.1.114", "user": "old", "connected": True},
                          {"name": "192-168-1-113", "address": "192.168.1.113", "user": "three", "connected": True}]}
    got = targets.listing(Opener(nms, master))
    assert [t["name"] for t in got] == ["host", "192-168-1-114", "192-168-1-113"]
    assert got[1]["user"] == "four"                              # the NMS's record wins
    got = targets.listing(Opener(nms, None))                     # the agents are not running
    assert [t["name"] for t in got] == ["host", "192-168-1-114"] and got[0]["host"]
    assert [t["name"] for t in targets.listing(Opener(None, master))] == ["host", "192-168-1-114", "192-168-1-113"]
    assert [t["name"] for t in targets.listing(Opener(None, None))] == ["host"]


def test_a_server_keyed_by_hand_is_connected_once_the_agents_reach_it(monkeypatch):
    # the NMS marks connected only a server whose key it installed itself (the password way)
    monkeypatch.setattr(targets, "own_names", lambda: {"192-168-1-114"})
    nms = {"servers": [{"name": "192-168-1-115", "address": "192.168.1.115", "user": "five", "connected": False},
                       {"name": "192-168-1-116", "address": "192.168.1.116", "user": "six", "connected": False}]}
    master = {"targets": [{"name": "host", "host": True, "connected": True},
                          {"name": "192-168-1-115", "address": "192.168.1.115", "connected": True, "reachable": True},
                          {"name": "192-168-1-116", "address": "192.168.1.116", "connected": False, "reachable": False}]}
    got = {t["name"]: t for t in targets.listing(Opener(nms, master))}
    assert got["192-168-1-115"]["connected"] and got["192-168-1-115"]["reachable"]
    assert not got["192-168-1-116"]["connected"]                 # its key is not in yet: still not reached
    assert targets.find("192-168-1-115", Opener(nms, master))["user"] == "five"
    got = {t["name"]: t for t in targets.listing(Opener(nms, None))}   # the agents are not running: the NMS's word only
    assert not got["192-168-1-115"]["connected"]

