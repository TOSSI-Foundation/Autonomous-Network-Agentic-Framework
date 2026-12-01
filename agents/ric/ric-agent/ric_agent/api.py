# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The Near-RT RIC deploy agent's HTTP API, under /api/ric/ (the NMS reaches it through its proxy, with this agent's token).

  GET  /api/ric/flavours          the release offered (m-release), what it installs and what the cluster needs
  GET  /api/ric/targets           the servers the RIC can go on (this one, and those the TOSSI agents reach), and the selected one;
                                  POST {name} selects
  GET  /api/ric/servers[?fresh=1] a READ-ONLY look at every server before one is chosen: kind (empty | cluster | shared | has-ric |
                                  has-parts | no-sudo | unreachable | ours), fits, recommended, blocks, what it would share
  POST /api/ric/check             {install_kubernetes?} every requirement of the server, found against needed (changes nothing)
  POST /api/ric/deploy            {install_kubernetes?} -> Job: the whole deploy, healed by itself during the first deploy;
                                  install_kubernetes lets it install Kubernetes on a server that has none
  POST /api/ric/reinstall         {confirm: "reinstall"} -> Job: clean-up, then a deploy
  POST /api/ric/accept            keep a RIC that is up with problems as it is (it is watched, no more is said)
  POST /api/ric/stop              {} -> what would be removed;  {confirm: "stop"} -> Job
  GET  /api/ric/status            phase (idle | deploying | healthy | partial | degraded | failing), attempt, reason, the pods,
                                  the failed pods with what they mean, the components, the ports, the registration
  GET  /api/ric/registration      what the SMO deploy agent reads to put this RIC into the PMS configuration:
                                  {"rics": [{name, target, phase, available, release, sha, cluster_uid, cluster_server,
                                             a1: {in_cluster_url, external_url, adapter_class}, ports}]}: one per server with a
                                  RIC of this agent's; {"rics": []} when none is deployed
  GET  /api/ric/jobs[/<id>?offset=],  POST /api/ric/jobs/<id>/cancel
Every call is about ONE server: `target` in the query or the body, else the selected one (an unknown server is a 400 that says how
to add it). Every call needs the bearer token (TOSSI_RIC_DEPLOY_TOKEN); the agent does not start without one.
Writes (check excepted) are for admins: the NMS proxy lets only them through.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from .config import Config
from .engine import Busy, Deployer

MAX_BODY = 1 << 20


def route(d: Deployer, method: str, path: str, q: dict, body: dict) -> tuple[int, object]:
    """Every call is about one server: `target` (in the query, or in the body), else the selected one."""
    try:
        with d.use((q.get("target") or [None])[0] or body.get("target")):
            return _route(d, method, path, q, body)
    except ValueError as e:
        return 400, {"detail": str(e)}


def _route(d: Deployer, method: str, path: str, q: dict, body: dict) -> tuple[int, object]:
    m = re.fullmatch(r"/api/ric(/.*)?", path)
    if not m:
        return 404, {"detail": "not found"}
    p = m.group(1) or "/"
    user = str(body.get("user") or "admin")[:40]
    try:
        if method == "GET" and p == "/flavours":
            return 200, d.flavours()
        if method == "GET" and p == "/targets":
            return 200, d.targets()
        if method == "GET" and p == "/servers":
            return 200, d.survey_all(fresh=(q.get("fresh") or [""])[0] == "1")
        if method == "POST" and p == "/targets":
            d.select(str(body.get("name") or ""))
            return 200, {"selected": d.target()}
        if method == "POST" and p == "/check":
            return 200, d.check(bool(body.get("install_kubernetes", True)))
        if method == "GET" and p == "/status":
            return 200, d.status()
        if method == "GET" and p == "/registration":
            return 200, d.registration()
        if method == "GET" and p == "/e2/nodes":
            return 200, d.e2_nodes()
        if method == "GET" and p == "/xapps":
            return 200, d.xapps()
        mm = re.fullmatch(r"/xapps/([\w-]+)/(install|remove)", p)
        if mm and method == "POST":
            if mm.group(2) == "remove" and body.get("confirm") != "remove":
                return 200, {"ok": True, "would_remove": [f"the xApp {mm.group(1)} (its Helm release in ricxapp); A1 policy types stay"]}
            fn = d.xapp_install if mm.group(2) == "install" else d.xapp_remove
            return 200, fn(mm.group(1), user).view()
        if method == "GET" and p == "/a1/policies":
            return 200, d.a1_policies()
        mm = re.fullmatch(r"/a1/policies/(\d+)/([\w.-]+)(/delete)?", p)
        if mm and method == "POST":
            if mm.group(3):
                if body.get("confirm") != "delete":
                    return 200, {"ok": True, "would_remove": [f"A1 policy {mm.group(2)} of type {mm.group(1)}"]}
                return 200, d.a1_delete(mm.group(1), mm.group(2), user)
            return 200, d.a1_put(mm.group(1), mm.group(2), body.get("value"), user)
        mm = re.fullmatch(r"/xapps/([\w-]+)/config", p)
        if mm and method == "GET":
            return 200, d.xapp_config(mm.group(1))
        if mm and method == "POST":
            return 200, d.xapp_config_set(mm.group(1), body.get("controls"), user).view()
        if method == "POST" and p == "/deploy":
            return 200, d.deploy(user, install_k8s=bool(body.get("install_kubernetes", True))).view()
        if method == "POST" and p == "/reinstall":
            if body.get("confirm") != "reinstall":
                return 200, {"ok": True, "would_remove": d.would_remove(),
                             "warning": "A reinstall removes the RIC first: everything in it (xApps, A1 policies, data) is wiped."}
            return 200, d.deploy(user, reinstall=True).view()
        if method == "POST" and p == "/accept":
            return 200, d.accept(user)
        if method == "POST" and p == "/stop":
            if body.get("confirm") != "stop":
                return 200, {"ok": True, "would_remove": d.would_remove()}
            return 200, d.stop(user).view()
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


def handler(d: Deployer, token: str, router=None):
    class H(BaseHTTPRequestHandler):
        def _go(self, method: str) -> None:
            if not token or not hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {token}"):
                return self._send(401, {"detail": "bad or missing token"})
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self._send(413, {"detail": "the body is too big"})
            try:
                body = json.loads(self.rfile.read(n)) if n else {}
            except ValueError:
                return self._send(400, {"detail": "the body is not JSON"})
            u = urlparse(self.path)
            try:
                code, out = (router or route)(d, method, u.path, parse_qs(u.query), body if isinstance(body, dict) else {})
            except Exception as e:  # noqa: BLE001 - an error is an answer, never a dropped connection or a trace
                code, out = 500, {"detail": f"the RIC agent hit an error ({type(e).__name__})"}
            self._send(code, out)

        def _send(self, code: int, out: object) -> None:
            data = json.dumps(out, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            self._go("GET")

        def do_POST(self):  # noqa: N802
            self._go("POST")

        def log_message(self, *a):  # noqa: D401 - request lines are not logged (bodies could name users)
            pass
    return H


def main() -> None:
    token = os.environ.get("TOSSI_RIC_DEPLOY_TOKEN", "")
    if not token:
        raise SystemExit("set TOSSI_RIC_DEPLOY_TOKEN: the agent does not answer without its token")
    host, _, port = os.environ.get("TOSSI_RIC_AGENT_ADDR", "127.0.0.1:8102").rpartition(":")
    cfg = Config.from_env()
    d = Deployer(cfg)
    threading.Thread(target=d.watch_forever, daemon=True, name="ric-watch").start()
    print(f"TOSSI Near-RT RIC deploy agent on http://{host}:{port}/api/ric  ric-dep {cfg.ref}@{cfg.sha[:8]}  state {cfg.state_dir}", flush=True)
    ThreadingHTTPServer((host or "127.0.0.1", int(port)), handler(d, token)).serve_forever()


def main_ops() -> None:
    """The RIC ops agent: the repairs of every RIC the deploy agent deployed (A1 policy types, RMR routes), no API."""
    cfg = Config.from_env()
    d = Deployer(cfg)
    print(f"TOSSI Near-RT RIC ops agent: repairs every RIC in {cfg.state_dir} every {cfg.monitor_s} s", flush=True)
    d.ops_forever()


if __name__ == "__main__":
    main()
