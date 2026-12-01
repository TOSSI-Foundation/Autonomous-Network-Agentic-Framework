# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The O1 integration agent's HTTP API, under /api/o1/ (the NMS reaches it through its proxy, with this agent's token).

  GET    /api/o1/config                     the images, the example consumer address, what a RAN needs (to fill the "add a RAN" form)
  GET    /api/o1/rans                       every RAN, with its phase
  POST   /api/o1/rans                       {name, kubeconfig, node_ip, ws_host, ws_port?, pm_target?, netconf_node_port?} add one
  PUT    /api/o1/rans/<name>                {node_ip?, ws_host?, ws_port?, pm_target?} change its settings
  DELETE /api/o1/rans/<name>                forget a RAN that is stopped
  GET    /api/o1/rans/<name>/status         phase (idle | deploying | healthy | degraded | failing), the checks along the data path,
                                            the first broken link with its cause and fix, the timeline
  POST   /api/o1/rans/<name>/check          what a deploy needs, found against needed (changes nothing)
  POST   /api/o1/rans/<name>/deploy         -> Job: apply the pod, register in SDNC, verify; healed by itself the first time
  POST   /api/o1/rans/<name>/verify         look now, every check, deep (a change written through SDNC must reach the gNB, and is put back)
  POST   /api/o1/rans/<name>/pm             {target} the PM consumer (empty: none); applied at once if the RAN is up
  POST   /api/o1/rans/<name>/stop           {} -> what would be removed;  {confirm: "stop"} -> Job
  GET    /api/o1/rans/<name>/bundle         the support bundle: state, checks, logs, SDNC's node; secrets stripped
  GET    /api/o1/jobs[/<id>?offset=],  POST /api/o1/jobs/<id>/cancel
Every call needs the bearer token (TOSSI_O1_TOKEN); with none set the agent does not start. The NMS proxy lets any signed-in user
read and ask for a check (it changes nothing); everything else is for admins: adding or changing a RAN (the body carries the RAN
cluster's kubeconfig), deploy, stop, the PM consumer, the support bundle (pod logs) and the verify, whose deep look writes a slice
policy value to the live gNB and puts it back.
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
from .engine import Busy, Integrator

MAX_BODY = 1 << 20
NAME = r"([a-z][a-z0-9-]{1,30})"


def route(d: Integrator, method: str, path: str, q: dict, body: dict) -> tuple[int, object]:
    m = re.fullmatch(r"/api/o1(/.*)?", path)
    if not m:
        return 404, {"detail": "not found"}
    p = m.group(1) or "/"
    user = str(body.get("user") or "admin")[:40]
    try:
        if method == "GET" and p == "/config":
            return 200, {"images": {"adapter": d.cfg.adapter_image, "netconf": d.cfg.netconf_image}, "namespace": d.cfg.namespace,
                         "pm_example": "http://192.168.1.50:8080/pm",
                         "pm_help": "The address an rApp (or any consumer) listens on for the RAN's performance data: it must be reachable from the "
                                    "RAN's cluster. The adapter POSTs one JSON envelope per second to it. Leave it empty to set none: PM is then off.",
                         "needs": ["the RAN's gNB with remote_control enabled (port 8001), reachable from this server and from the RAN's cluster",
                                   "a kubeconfig for the RAN's cluster, made by the onboarding script (tools/onboard-ran.sh)",
                                   "the node's IP: the address SDNC reaches the RAN by"]}
        if method == "GET" and p == "/rans":
            return 200, d.rans()
        if method == "POST" and p == "/rans":
            return 201, d.add_ran(body, user)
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
        mm = re.fullmatch(rf"/rans/{NAME}(?:/(\w+))?", p)
        if mm:
            name, act = mm.group(1), mm.group(2)
            if method == "PUT" and not act:
                return 200, d.update_ran(name, body, user)
            if method == "DELETE" and not act:
                d.remove_ran(name, user)
                return 200, {"removed": name}
            if method == "GET" and act == "status":
                return 200, d.status(name)
            if method == "GET" and act == "bundle":
                return 200, d.bundle(name)
            if method == "POST" and act == "check":
                return 200, d.check(name)
            if method == "POST" and act == "verify":
                return 200, d.verify(name, deep=body.get("deep", True) is not False)
            if method == "POST" and act == "deploy":
                return 200, d.deploy(name, user).view()
            if method == "POST" and act == "pm":
                return 200, d.set_pm_target(name, str(body.get("target") or ""), user)
            if method == "POST" and act == "stop":
                if body.get("confirm") != "stop":
                    return 200, {"ok": True, "would_remove": ["the node in SDNC", "the O1 pod (NETCONF server and adapter) and its NodePort on the RAN's cluster"],
                                 "note": "The RAN itself is not touched: the gNB keeps running."}
                return 200, d.stop(name, user).view()
    except Busy as e:
        return 409, {"detail": str(e)}
    except ValueError as e:
        return 400, {"detail": str(e)}
    return 404, {"detail": f"cannot {method} {p}"}


def handler(d: Integrator, token: str):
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
                code, out = route(d, method, u.path, parse_qs(u.query), body if isinstance(body, dict) else {})
            except Exception as e:  # noqa: BLE001 - an error is an answer, never a dropped connection or a trace
                code, out = 500, {"detail": f"the O1 agent hit an error ({type(e).__name__})"}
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

        def do_PUT(self):  # noqa: N802
            self._go("PUT")

        def do_DELETE(self):  # noqa: N802
            self._go("DELETE")

        def log_message(self, *a):  # noqa: D401 - request lines are not logged (bodies could carry a kubeconfig)
            pass
    return H


def main() -> None:
    token = os.environ.get("TOSSI_O1_TOKEN", "")
    if not token:
        raise SystemExit("set TOSSI_O1_TOKEN: the agent does not answer without its token")
    host, _, port = os.environ.get("TOSSI_O1_ADDR", "127.0.0.1:8098").rpartition(":")
    cfg = Config.from_env()
    d = Integrator(cfg)
    threading.Thread(target=d.watch_forever, daemon=True, name="o1-watch").start()
    print(f"TOSSI O1 integration agent on http://{host}:{port}/api/o1  state {cfg.state_dir}", flush=True)
    ThreadingHTTPServer((host or "127.0.0.1", int(port)), handler(d, token)).serve_forever()


if __name__ == "__main__":
    main()
