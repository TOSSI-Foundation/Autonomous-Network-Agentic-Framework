# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The xApp deploy agent's HTTP API, under /api/xapp/ (python -m ric_agent xapps; service tossi-xapp-deploy; the NMS
reaches it through its proxy with this agent's token). Any xApp, from its descriptor, on a Near-RT RIC this server's RIC
deploy agent installed (operator 2026-11-29: "a deploy agent for xApps too").

  GET  /api/xapp/status                 this agent, and the RIC it works on (phase, release)
  GET  /api/xapp/targets                the servers with a RIC; POST {name} selects
  GET  /api/xapp/xapps                  the catalog and the onboarded xApps: installed or not, release, pods ready, A1 types
  POST /api/xapp/onboard                {descriptor, schema?, a1_types?}: checked and kept (nothing installed yet)
  POST /api/xapp/xapps/<name>/install   -> Job: chart built from the descriptor, helm install into ricxapp, A1 policy
                                        types created when missing (never a policy), registration with the App Manager checked
  POST /api/xapp/xapps/<name>/remove    {confirm: "remove"} -> Job (helm uninstall); without confirm: what would go
  POST /api/xapp/xapps/<name>/forget    {confirm: "forget"}: drop an onboarded descriptor (not installed)
  GET|POST /api/xapp/xapps/<name>/config   the xApp's controls (a Helm upgrade)
  GET  /api/xapp/jobs[/<id>?offset=],  POST /api/xapp/jobs/<id>/cancel
Every call needs the bearer token (TOSSI_XAPP_DEPLOY_TOKEN). Writes are for admins: the NMS proxy lets only them through.
"""
from __future__ import annotations

import os
import re
from http.server import ThreadingHTTPServer

from .api import handler
from .config import Config
from .engine import Busy, Deployer


def route(d: Deployer, method: str, path: str, q: dict, body: dict) -> tuple[int, object]:
    try:
        with d.use((q.get("target") or [None])[0] or body.get("target")):
            return _route(d, method, path, q, body)
    except ValueError as e:
        return 400, {"detail": str(e)}


def _route(d: Deployer, method: str, path: str, q: dict, body: dict) -> tuple[int, object]:
    m = re.fullmatch(r"/api/xapp(/.*)?", path)
    if not m:
        return 404, {"detail": "not found"}
    p = m.group(1) or "/"
    user = str(body.get("user") or "admin")[:40]
    try:
        if method == "GET" and p == "/status":
            st = d.state()
            return 200, {"ok": True, "agent": "xapp-deploy", "target": d.target(), "ric": {
                "phase": st.get("phase", "idle"), "installed": bool(st.get("installed")), "release": st.get("release", "")}}
        if method == "GET" and p == "/targets":
            return 200, d.targets()
        if method == "POST" and p == "/targets":
            d.select(str(body.get("name") or ""))
            return 200, {"selected": d.target()}
        if method == "GET" and p == "/xapps":
            return 200, d.xapps()
        if method == "POST" and p == "/onboard":
            return 200, d.xapp_onboard(body.get("descriptor"), body.get("schema"), body.get("a1_types"), user,
                                       form=body.get("form"), pull=body.get("pull"))
        mm = re.fullmatch(r"/xapps/([a-z0-9-]+)/(install|remove|forget)", p)
        if mm and method == "POST":
            name, what = mm.groups()
            if what == "install":
                return 200, d.xapp_install(name, user).view()
            if what == "remove":
                if body.get("confirm") != "remove":
                    return 200, {"ok": True, "would_remove": [f"the xApp {name} (its Helm release in ricxapp); A1 policy types stay"]}
                return 200, d.xapp_remove(name, user).view()
            if body.get("confirm") != "forget":
                return 200, {"ok": True, "would_remove": [f"the descriptor of {name} kept by this agent"]}
            return 200, d.xapp_forget(name, user)
        mm = re.fullmatch(r"/xapps/([a-z0-9-]+)/config", p)
        if mm and method == "GET":
            return 200, d.xapp_config(mm.group(1))
        if mm and method == "POST":
            return 200, d.xapp_config_set(mm.group(1), body.get("controls"), user).view()
        if method == "GET" and p == "/jobs":
            return 200, [j.view() for j in d.jobs]
        mm = re.fullmatch(r"/jobs/([\w-]+)", p)
        if mm and method == "GET":
            j = next((x for x in d.jobs if x.id == mm.group(1)), None)
            return (200, j.view(int(q.get("offset", ["0"])[0]))) if j else (404, {"detail": "no such job"})
        mm = re.fullmatch(r"/jobs/([\w-]+)/cancel", p)
        if mm and method == "POST":
            j = d.cancel(mm.group(1))
            return (200, j.view()) if j else (404, {"detail": "no running job with that id"})
    except Busy as e:
        return 409, {"detail": str(e)}
    except ValueError as e:
        return 400, {"detail": str(e)}
    return 404, {"detail": f"cannot {method} {p}"}


def main_xapps() -> None:
    """The xApp deploy agent: its own service and port; it reads the RIC agent's state (which RICs are up) and never
    runs the RIC agent's watcher (one writer of the RIC's state)."""
    token = os.environ.get("TOSSI_XAPP_DEPLOY_TOKEN", "")
    if not token:
        raise SystemExit("set TOSSI_XAPP_DEPLOY_TOKEN: the agent does not answer without its token")
    host, _, port = os.environ.get("TOSSI_XAPP_AGENT_ADDR", "127.0.0.1:8104").rpartition(":")
    d = Deployer(Config.from_env())
    print(f"TOSSI xApp deploy agent on http://{host}:{port}/api/xapp  images from {d.cfg.xapp_registry}", flush=True)
    ThreadingHTTPServer((host or "127.0.0.1", int(port)), handler(d, token, route)).serve_forever()
