# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
master.py — the TossiANAF master learns where a Near-RT RIC of this agent's is, the way the core's deploy agent tells it about a
core (TossiANAF deploy_agent/report.py):

  announce(server, on)   POST /api/v1/agents/servers/deployed {server, stack "ric", deployed}: the master then watches
                         that server (its Infra agent; the RIC is watched read-only) or stops watching it. "host" is the TossiANAF host.
  context(...)           POST /api/v1/agents/activity: what was deployed, where and how it ended — the context the agents
                         diagnose with ("the RIC was installed on edge-1 40 min ago, m-release, healthy").

Said again by the watch loop every ANNOUNCE_S, so a master that was down or restarted during a deploy still learns it.
Best effort: a master that does not answer never stops or fails a deploy (the reason is returned, to be logged).
"""
from __future__ import annotations

import contextlib
import json
import threading
import urllib.request

STACK = "ric"
AGENT = "ric-deploy-agent"
ANNOUNCE_S = 300
# what a reinstall or a stop changes: the lease names these, so it clashes with any TossiANAF repair in the RIC
# (the lease counts each namespace as an object)
NAMESPACES = ("ricplt", "ricinfra", "ricxapp")
LEASE_RENEW_S = 300                     # the master lets a lease lapse after 15 min without word from its holder


class NotGranted(Exception):
    """The master refused the change lock: a repair is in flight on the RIC, or a cause upstream comes first."""


def _post(cfg, path: str, body: dict, opener) -> str:
    if not cfg.master_url:
        return "no TossiANAF master is set (TOSSI_RIC_MASTER_URL)"
    req = urllib.request.Request(f"{cfg.master_url}{path}", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {cfg.master_token}"})
    try:
        with opener(req, timeout=5) as r:
            out = json.loads(r.read() or b"{}")
    except Exception as e:  # noqa: BLE001 - the master being down never stops the RIC
        return f"the TossiANAF master did not answer ({type(e).__name__})"
    return "" if out.get("ok", True) else str(out.get("error") or "refused")


def announce(cfg, server: str, on: bool, opener=urllib.request.urlopen) -> str:
    """The RIC is on (or gone from) `server` ("host"/"" = the TossiANAF host). -> "" when the master took it, else why not."""
    here = server in ("", "host")
    return _post(cfg, "/api/v1/agents/servers/deployed",
                 {"server": "" if here else server, "stack": STACK, "deployed": bool(on), "self": here}, opener)


def context(cfg, server: str, kind: str, detail: str, extra: dict, opener=urllib.request.urlopen) -> str:
    """One line in the master's activity feed: kind 'ric-deployed' / 'ric-removed'."""
    return _post(cfg, "/api/v1/agents/activity",
                 {"kind": kind, "agent": AGENT, "detail": detail, "server": server or "host", **extra}, opener)


def _call(cfg, path: str, body: dict, opener) -> dict | None:
    req = urllib.request.Request(f"{cfg.master_url}{path}", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {cfg.master_token}"})
    try:
        with opener(req, timeout=5) as r:
            return json.loads(r.read() or b"{}")
    except Exception:  # noqa: BLE001 - "did not answer", never a guess
        return None


@contextlib.contextmanager
def held(cfg, server: str, action: str, namespaces=NAMESPACES, log=lambda s: None, opener=urllib.request.urlopen,
         renew_s: int = LEASE_RENEW_S):
    """The platform's change lock (the TossiANAF master's lease) on a RIC of this agent's while the block changes it (a
    reinstall, a stop): renewed while it runs, given back after (changed: the namespaces settle before anyone repairs
    them). A refusal raises NotGranted. A master that does not answer does not stop the operator's own action: no TossiANAF
    agent changes anything while the master is down. Without a master set, nothing is asked."""
    out = {"changed": True}
    if not cfg.master_url:
        yield out
        return
    holder, root = f"{STACK}-{server or 'host'}", f"{STACK}:{server or 'host'}"
    # the operator's own action (it is only taken around a Stop / Reinstall the operator clicked): the master runs it now
    # instead of holding it for the slot kept for live UE/gNB faults (live 2026-11-27: "Stop" refused while another repair
    # ran); a repair on the SAME namespaces still comes first
    ask = {"op": "acquire", "holder": holder, "root": root, "addresses": list(namespaces), "fault": action, "operator": True}
    got = _call(cfg, "/api/v1/agents/lease", ask, opener)
    if got is None:
        log("(the TossiANAF master did not answer: this goes on without the platform's change lock; no TossiANAF agent "
            "changes anything while the master is down)")
        yield out
        return
    if not got.get("granted"):
        raise NotGranted(str(got.get("reason") or "the platform's change lock was not given"))
    stop = threading.Event()

    def renew() -> None:
        while not stop.wait(renew_s):
            _call(cfg, "/api/v1/agents/lease", ask, opener)    # the same holder again: a renewal

    threading.Thread(target=renew, name="ric-lease", daemon=True).start()
    try:
        yield out
    finally:
        stop.set()
        _call(cfg, "/api/v1/agents/lease", {"op": "release", "holder": holder, "root": root, "changed": bool(out["changed"])},
              opener)


SKILLS = [('deploy', 'Deploy the Near-RT RIC', 'Install the O-RAN SC Near-RT RIC on a server'), ('stop', 'Remove the RIC', 'Uninstall what this agent installed'), ('xapps', 'Install or remove an xApp', 'Put an xApp on this Near-RT RIC (integrate it) or take it off, with its A1 policy types. Values: xapp (its name, e.g. handover-xapp), op (install or remove), target (the RIC\'s server)'), ('e2-nodes', 'E2 nodes at the RIC', 'The gNBs this Near-RT RIC sees over E2, CONNECTED or not (checks a RAN-RIC integration)'), ('status', 'Status', "The RIC's parts and their state")]
# how the master (the MDO) calls each skill when a plan step asks for it: method, path under this agent's API
CALLS = {"deploy": ("POST", "/deploy"), "stop": ("POST", "/stop"), "xapps": ("POST", "/xapps/{xapp}/{op}"),
         "e2-nodes": ("GET", "/e2/nodes"), "status": ("GET", "/status")}
INTRODUCE_S = 60                                       # within the master's 3-minute live window


def introduce(cfg, opener=urllib.request.urlopen) -> str:
    """This agent in the registry through the master (the MDO): its address, domain and skills. -> "" or why not."""
    import os
    addr = os.environ.get("TOSSI_RIC_AGENT_ADDR", "")
    host, _, port = addr.rpartition(":")
    if not host or host in ("127.0.0.1", "localhost", "0.0.0.0"):
        return "listening on the loopback only: nobody else could call it"
    return _post(cfg, "/api/v1/agents/domain-agents",
                 {"name": AGENT, "domain": "ric", "role": "worker", "url": f"http://{addr}/api/ric", "server": host,
                  "token": os.environ.get("TOSSI_RIC_DEPLOY_TOKEN", ""),
                  "skills": [{"id": i, "name": n, "description": d, **({"call": {"method": CALLS[i][0], "path": CALLS[i][1]}} if i in CALLS else {}),
                              **({"params": PARAMS[i]()} if i in PARAMS else {})}
                             for i, n, d in SKILLS]}, opener)


def _xapp_params() -> dict:
    from ric_agent import xapps
    return {"xapp": {"description": "the xApp, from the catalog", "values": [x["name"] for x in xapps.CATALOG]},
            "op": {"description": "install it, or remove it (with confirm: remove)", "values": ["install", "remove"]}}


# what the planner must fill in for a skill, and what exists now (master: shown on the skill's card)
PARAMS = {"xapps": _xapp_params,
          "stop": lambda: {"confirm": {"description": "stop: remove the RIC; without it only what would be removed is shown",
                                       "values": ["stop"]}}}
