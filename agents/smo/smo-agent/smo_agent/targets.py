# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Where the SMO can go: this server, or a server the TOSSI agents already reach over SSH (added once on the NMS Servers page).

The list comes from the TossiANAF master, the same one the core's deploy agent reads, and a server is reached with the agents' own SSH
key: a server is connected once, for every agent. Without a master (a first install, a lab) the list is this server plus the
servers in `servers.json` in the agent's state folder (an admin writes it: {"servers": [{"name", "address", "user", "port"}]}).

A target is {name, address, user, port, host, connected, reachable, role?}; `host` is this server; `role` ("ran") says it runs the RAN.
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

from .runner import RemoteRunner, Runner

HOST = {"name": "host", "address": "", "user": "", "port": 22, "host": True, "connected": True, "reachable": True}
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
ROLE = re.compile(r"[a-z]{1,20}")
ADDR = re.compile(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,252}")


def own_address() -> str:
    """This server's address as others reach it (the NMS names servers by address, never "this server"): the address
    this agent listens on, else the source address of this server's default route (a UDP connect sends nothing)."""
    import ipaddress
    host = os.environ.get("TOSSI_SMO_AGENT_ADDR", "").rpartition(":")[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
        if not (ip.is_loopback or ip.is_unspecified):
            return host
    except ValueError:
        pass
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
            sk.connect(("192.0.2.1", 9))
            return sk.getsockname()[0]
    except OSError:
        return ""


def own_names() -> set[str]:
    """This server as the master names one: each IPv4 address with dashes (10.1.2.3 -> 10-1-2-3), and its hostname."""
    try:
        addrs = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split()
    except (OSError, subprocess.SubprocessError):
        addrs = []
    return {a.replace(".", "-") for a in addrs if a.count(".") == 3} | {socket.gethostname().split(".")[0].lower()}


# How long the master's server list is used before it is asked again. A page is never kept waiting for the master: after the
# first answer, a list older than this is still answered from memory while a fresh one is fetched in the background
# (live 12-10: the master slow during a network outage, every UNMS/SMO page request waited 5 s per call and timed out)
FRESH_S = 30


class Targets:
    def __init__(self, cfg, opener=urllib.request.urlopen, clock=time.monotonic):
        self.cfg, self.opener, self.clock = cfg, opener, clock
        self._lock = threading.Lock()
        self._got: list[dict] | None = None      # the master's last good answer
        self._at: float | None = None            # when the master was last asked (answered or not)
        self._refresh: threading.Thread | None = None

    def _from_master(self) -> list[dict] | None:
        """The master's list: from memory when it is fresh; when old, from memory while it is refreshed in the background;
        asked and waited for only the first time. None: no master, or it never answered (servers.json is used then)."""
        if not self.cfg.master_url:
            return None
        with self._lock:
            if self._at is not None:
                if self.clock() - self._at >= FRESH_S and not (self._refresh and self._refresh.is_alive()):
                    self._refresh = threading.Thread(target=self._ask_and_keep, daemon=True)
                    self._refresh.start()
                return self._got
            self._at = self.clock()
        return self._ask_and_keep()

    def _ask_and_keep(self) -> list[dict] | None:
        got = self._ask_master()
        with self._lock:
            if got is not None:
                self._got = got
            self._at = self.clock()
            return self._got

    def _ask_master(self) -> list[dict] | None:
        req = urllib.request.Request(f"{self.cfg.master_url}/api/v1/agents/servers/targets",
                                     headers={"Authorization": f"Bearer {self.cfg.master_token}"})
        try:
            with self.opener(req, timeout=5) as r:
                return [t for t in json.loads(r.read()).get("targets") or [] if isinstance(t, dict)]
        except (OSError, ValueError):
            return None

    def _from_file(self) -> list[dict]:
        p = Path(self.cfg.state_dir) / "servers.json"
        try:
            got = json.loads(p.read_text()).get("servers") or []
        except (OSError, ValueError, AttributeError):
            return []
        return [{"connected": True, "reachable": True, "host": False, **t} for t in got if isinstance(t, dict)]

    def listing(self) -> list[dict]:
        """This server first, then every server that can be reached. A name or address that could be an option or a shell word is dropped."""
        got = self._from_master()
        if got is None:
            got = self._from_file()
        out = [{**HOST, "address": own_address()}]
        seen = {"host"}
        for t in got:
            name = str(t.get("name") or "")
            if t.get("host") or name in seen or not NAME.fullmatch(name):
                continue
            if not ADDR.fullmatch(str(t.get("address") or "")) or not USER.fullmatch(str(t.get("user") or "root")):
                continue
            seen.add(name)
            role = str(t.get("role") or "")          # what the master or servers.json says the server is for ("ran": the SMO never goes there)
            out.append({"name": name, "address": str(t["address"]), "user": str(t.get("user") or "root"), "port": int(t.get("port") or 22),
                        **({"role": role} if ROLE.fullmatch(role) else {}),
                        "host": False, "connected": bool(t.get("connected", True)), "reachable": bool(t.get("reachable", True)),
                        **({"control_path": t["control_path"]} if t.get("control_path") else {})})
        return out

    def find(self, name: str | None) -> dict:
        """The target called `name` ("" or "host": this server). A server the agents do not reach is an error that says how to add it."""
        ts = self.listing()
        if not name or name == "host":
            return ts[0]
        t = next((t for t in ts if t["name"] == name), None)
        if t is None and name in own_names():
            return {**ts[0], "name": name}              # this server by its own name, as the Servers page may list it
        if t is None:
            raise ValueError(f"{name} is not a server the agents reach: add it on the NMS Servers page first")
        if not t["connected"]:
            raise ValueError(f"{name} is added but not reached yet (its SSH key is not installed, or the server is down)")
        return t

    def runner(self, t: dict, env: dict | None = None) -> Runner:
        """How a command reaches the target: here, or over SSH with the agents' key."""
        if t.get("host"):
            return Runner(env)
        ssh_dir = self.cfg.ssh_dir
        spec = {"target": f"{t.get('user') or 'root'}@{t['address']}", "port": int(t.get("port") or 22),
                "key": os.path.join(ssh_dir, "id_ed25519"), "known_hosts": os.path.join(ssh_dir, "known_hosts")}
        if t.get("control_path"):
            spec = {"target": spec["target"], "port": spec["port"], "control_path": t["control_path"]}
        return RemoteRunner(spec, env)
