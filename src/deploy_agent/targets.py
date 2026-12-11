# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
targets.py — where a deploy can go: this host, or a server the agents already reach over SSH (added once on the NMS
Servers page). The list comes from the master; the deploy agent reaches a server with the agents' own SSH key, so a
server is connected once, for the agents and the deploy agent alike.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request

from deploy_agent import runner

MASTER_URL = os.getenv("TOSSIANAF_MASTER_URL", "http://127.0.0.1:30890").rstrip("/")
# the agents' SSH key: in the new state folder, or the one from before the rename on a server not migrated yet (live 2026-11-26:
# a new agent that looked only in the new folder was refused by every server)
SSH_DIR = os.getenv("TOSSIANAF_SSH_DIR") or os.path.join(
    "/var/lib/tossi-an" if not os.path.isdir("/var/lib/tossi-anaf/ssh") and os.path.isdir("/var/lib/tossi-an/ssh") else "/var/lib/tossi-anaf", "ssh")
HOST = {"name": "host", "address": "", "user": "", "port": 22, "host": True, "connected": True, "reachable": True}
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


# the NMS keeps the servers (operator 2026-12-06: "you are using the agents as the backend"): its list, read with this
# deploy agent's own token
NMS_URL = os.getenv("TOSSI_NMS_URL", "http://127.0.0.1:5000").rstrip("/")


def _from_nms(opener) -> list[dict] | None:
    """The servers the NMS keeps, as targets; None when the NMS does not answer (or is one from before it kept them)."""
    req = urllib.request.Request(f"{NMS_URL}/api/internal/servers",
                                 headers={"Authorization": f"Bearer {os.getenv('TOSSI_DEPLOY_TOKEN', '')}"})
    try:
        with opener(req, timeout=5) as r:
            got = json.loads(r.read()).get("servers")
    except (OSError, ValueError):
        return None
    if not isinstance(got, list):
        return None
    return [{"name": s["name"], "address": s.get("address") or "", "user": s.get("user") or "",
             "port": int(s.get("port") or 22), "host": False, "connected": bool(s.get("connected")), "reachable": None}
            for s in got if isinstance(s, dict) and _NAME.fullmatch(str(s.get("name") or ""))]


def _from_master(opener) -> list[dict]:
    req = urllib.request.Request(f"{MASTER_URL}/api/v1/agents/servers/targets",
                                 headers={"Authorization": f"Bearer {os.getenv('AGENT_TOKEN', '')}"})
    try:
        with opener(req, timeout=5) as r:
            got = json.loads(r.read()).get("targets") or []
    except (OSError, ValueError):
        return []
    return [t for t in got if isinstance(t, dict) and _NAME.fullmatch(str(t.get("name") or ""))]


def nms_answers(opener=urllib.request.urlopen) -> bool:
    """Whether the NMS answered with its servers: only then is a server missing from listing() really gone."""
    return _from_nms(opener) is not None


def listing(opener=urllib.request.urlopen) -> list[dict]:
    """This host first, then the servers the NMS keeps; the agents' own list only adds a server the NMS has not taken
    over yet (its one-time import waits for the agents). Neither answering: this host only."""
    nms = _from_nms(opener)
    master = _from_master(opener)
    host = next((t for t in master if t.get("host")), None) or dict(HOST)
    mine = own_names() if nms else set()
    # a server whose key the operator installed by hand is never marked connected by the NMS (it sets that only when it
    # installs the key with the password): the agents reaching it is that proof, as for the master's own first contact
    # (live 12-11: 192.168.1.115 "Up" on the Servers page, "Not reached yet" on the RAN Deploy page)
    seen = {t.get("name"): t for t in master if not t.get("host")}
    for t in nms or []:
        m = seen.get(t["name"]) or {}
        t["reachable"] = m.get("reachable", t.get("reachable"))
        if not t["connected"] and (m.get("connected") or m.get("reachable")):
            t["connected"] = True
    out = [host] + [t for t in nms or [] if t["name"] not in mine]
    seen = {t.get("name") for t in out}
    out += [t for t in master if not t.get("host") and t.get("name") not in seen]
    return out


def own_names() -> set[str]:
    """This host as the master names a server: each of its IPv4 addresses with dashes (10.1.2.3 -> 10-1-2-3), and
    its hostname."""
    import socket
    import subprocess
    try:
        addrs = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split()
    except (OSError, subprocess.SubprocessError):
        addrs = []
    return {a.replace(".", "-") for a in addrs if a.count(".") == 3} | {socket.gethostname().split(".")[0].lower()}


def find(name: str | None, opener=urllib.request.urlopen) -> dict:
    """The target called `name` (None / "" / "host": this host). Raises ValueError for one the agents do not reach."""
    ts = listing(opener)
    if not name or name == "host":
        return next(t for t in ts if t.get("host"))
    t = next((t for t in ts if t.get("name") == name), None)
    if t is None and name in own_names():
        # this host by its own name, before the master lists it again (live 2026-10-29: for a minute after every
        # agents restart the Deploy page answered "192-168-1-111 is not a server TossiANAF reaches" — about itself)
        return {**next(x for x in ts if x.get("host")), "name": name}
    if t is None:
        raise ValueError(f"{name} is not a server TossiANAF reaches: add it on the NMS Servers page first")
    if t.get("host"):
        return t
    if not t.get("connected"):
        raise ValueError(f"{name} is added but TossiANAF has not reached it yet (its SSH key install, or the server is down)")
    return t


def run_for(t: dict):
    """How the deploy's commands reach the target: here, or over SSH with the agents' key."""
    if t.get("host"):
        return runner.Local()
    return runner.Ssh(f"{t.get('user') or 'root'}@{t['address']}", key=os.path.join(SSH_DIR, "id_ed25519"),
                      port=int(t.get("port") or 22), known_hosts=os.path.join(SSH_DIR, "known_hosts"))
