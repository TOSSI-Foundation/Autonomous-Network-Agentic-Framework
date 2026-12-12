# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
servers_sync.py — the master follows the NMS's list of servers (operator 2026-12-06: "you are using the agents as the
backend"). The NMS keeps the servers (it is their system of record); every INTERVAL_S the master brings its registry in
line: a server added there is reached and watched, one changed there is changed here, one removed there is no longer
watched. A server is removed here only once the NMS has imported the servers the agents had ("imported"), so a first
start never empties the registry. No NMS (an older one, or not answering): nothing changes here.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request

from TossiANAF_core import config, servers
from master_agent import servers_api

# where the NMS answers: TOSSI_NMS_URL, else the NMS of a standard install in this cluster (the install sets the variable;
# agents installed before it did had none, so a server removed in the NMS stayed watched for ever — live 12-11, one).
# No NMS there: fetch() returns None and nothing changes here
NMS_URL = (os.getenv("TOSSI_NMS_URL") or
           f"http://nms.{os.getenv('TOSSI_NMS_NAMESPACE', 'tossi-nms')}.svc.cluster.local:5000").rstrip("/")
INTERVAL_S = int(os.getenv("TOSSIANAF_SERVERS_SYNC_S", "30"))


def fetch(opener=urllib.request.urlopen) -> dict | None:
    """The NMS's servers {servers: [...], imported: bool}; None when it does not answer or keeps none."""
    if not NMS_URL:
        return None
    req = urllib.request.Request(f"{NMS_URL}/api/internal/servers",
                                 headers={"Authorization": f"Bearer {config.OPERATOR_TOKEN}"})
    try:
        with opener(req, timeout=10) as r:
            d = json.loads(r.read())
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and isinstance(d.get("servers"), list) else None


def apply(nms: dict) -> dict[str, list[str]]:
    """The registry in line with the NMS's list: {added, updated, removed}."""
    done: dict[str, list[str]] = {"added": [], "updated": [], "removed": []}
    with servers_api._LOCK:
        reg = servers_api._reg()
        want = {}
        for s in nms.get("servers") or []:
            if not isinstance(s, dict):
                continue
            name = str(s.get("name") or "")
            rec = {"address": str(s.get("address") or ""), "user": str(s.get("user") or ""),
                   "port": int(s.get("port") or 22), "site": str(s.get("site") or "")[:60]}
            if servers.validate({**rec, "name": name}):
                continue                                   # not a record the agents can use: left out
            want[name] = (rec, s)
        for name, (rec, s) in want.items():
            cur = reg.get(name)
            if cur is not None and servers_api._is_self(cur):
                continue                                   # the TossiANAF host itself: never reached over SSH
            new = {**(cur or {"added_at": time.time(), "added_by": "nms"}), **rec}
            if s.get("watch_stacks") is not None:
                new["watch_stacks"] = sorted(set(s["watch_stacks"]))
            if s.get("connected") and not new.get("connected_at"):
                new["connected_at"] = time.time()          # its key was put there through the NMS (the deploy agent)
            if cur != new:
                reg[name] = new
                done["added" if cur is None else "updated"].append(name)
                if cur is None:
                    servers_api._SEEN["rediscover"].add(name)
        if nms.get("imported"):
            for name in [n for n in reg if n not in want and not servers_api._is_self(reg[n])]:
                del reg[name]
                for k in ("install", "installing", "discovery", "watch"):
                    servers_api._SEEN[k].pop(name, None)
                done["removed"].append(name)
    return done


def run() -> None:
    """Every INTERVAL_S, for as long as the master runs."""
    while True:
        got = fetch()
        if got is not None:
            try:
                apply(got)
            except Exception:  # noqa: BLE001 — the next round tries again; the registry stays as it was
                pass
        time.sleep(INTERVAL_S)
