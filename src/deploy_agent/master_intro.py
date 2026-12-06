# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""This TossiCore deploy agent in the agents' registry, through the master (the MDO), like the RAN, SMO and RIC deploy
agents: its address, domain and skills, about once a minute. An intent ("connect my RAN to my core") then becomes a plan
step "core-deploy-agent.<skill>", which the master runs here with this agent's token, and only with the operator's
approval for a change (Q200, operator 2026-11-30).

The master's address is the one the agent already reports its actions to (ACTION_REPORT_URL), its token AGENT_TOKEN.
Best effort: a master that is down never stops a deploy."""
from __future__ import annotations

import json
import os
import threading
import urllib.request

NAME = "core-deploy-agent"
INTRODUCE_S = 60                                       # within the master's 3-minute live window
SKILLS = [
    ("ran-link", "Integrate a RAN with a TossiCore",
     "Connect (integrate) a RAN stack to a TossiCore: the gNB takes the core's AMF, network code (PLMN), tracking area and "
     "slice, the N3 routes are set both ways (gNB to UPF, UPF back to the gNB) and kept at boot. Values: core (the core's "
     "server), server (the RAN's server), stack (the RAN stack)"),
    ("links", "RAN-core links", "Which RAN stacks use which TossiCore, and whether each link (AMF, N3 routes) is in place"),
    ("status", "TossiCore status", "Whether TossiCore is deployed on a server, its user plane mode and its last deploy"),
    ("plan-status", "Whole-network deploy", "The running or last whole-network deploy (core, RAN, RIC, E2, xApps, SMO, A1): "
     "its steps and what each said"),
    ("workloads", "TOSSI Core network functions", "The core's network functions on a server now: ready or not, restarts, "
     "since when, version. Values: target (the server's name)"),
    ("retry", "Retry the failed TOSSI Core deploy", "The last TOSSI Core deploy again with the same settings, only after it "
     "failed on that server; it goes on from where it stopped. Values: target (the server's name)"),
    ("cancel", "Stop the running TOSSI Core deploy", "Stops the deploy that runs now; what is done stays. Values: confirm "
     "(stop)"),
]
CALLS = {"ran-link": ("POST", "/links/prepare"), "links": ("GET", "/links"), "status": ("GET", "/status"),
         "plan-status": ("GET", "/plan"), "workloads": ("GET", "/workloads"), "retry": ("POST", "/retry"),
         "cancel": ("POST", "/cancel")}


def _master() -> str:
    url = os.getenv("ACTION_REPORT_URL", "")
    i = url.find("/api/")
    return url[:i] if i > 0 else ""


def body() -> dict | None:
    """What the master is told; None when it could not call this agent back (a loopback address, no token)."""
    addr, token = os.getenv("TOSSI_DEPLOY_ADDR", ""), os.getenv("TOSSI_DEPLOY_TOKEN", "")
    host = addr.rpartition(":")[0]
    if not host or host in ("127.0.0.1", "localhost", "0.0.0.0") or not token:
        return None
    return {"name": NAME, "domain": "core", "role": "worker", "url": f"http://{addr}/api/deploy", "server": host,
            "token": token,
            "skills": [{"id": i, "name": n, "description": d,
                        **({"call": {"method": CALLS[i][0], "path": CALLS[i][1]}} if i in CALLS else {})}
                       for i, n, d in SKILLS]}


def introduce(opener=urllib.request.urlopen) -> str:
    """-> "" when the master took it, else why not."""
    base, b = _master(), body()
    if not base:
        return "no master is set (ACTION_REPORT_URL)"
    if b is None:
        return "listening on the loopback only, or no token: the master could not call it"
    tok = os.getenv("AGENT_TOKEN", "")
    req = urllib.request.Request(f"{base}/api/v1/agents/domain-agents", json.dumps(b).encode(),
                                 {"Content-Type": "application/json", **({"Authorization": f"Bearer {tok}"} if tok else {})})
    try:
        with opener(req, timeout=5) as r:
            out = json.loads(r.read() or b"{}")
    except Exception as e:  # noqa: BLE001 - the master being down never stops a deploy
        return f"the master did not answer ({type(e).__name__})"
    return "" if out.get("ok", True) else str(out.get("error") or "refused")


def keep(stop: threading.Event | None = None) -> None:
    """Introduce this agent every INTRODUCE_S (a thread); one line when that changes from working to not or back."""
    stop, last = stop or threading.Event(), None
    while True:
        why = introduce()
        if why != last:
            print(f"agents' registry: {why or 'introduced as ' + NAME}", flush=True)
            last = why
        if stop.wait(INTRODUCE_S):
            return
