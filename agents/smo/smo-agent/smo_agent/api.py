# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SMO deploy agent's HTTP API, under /api/smo/ (the NMS reaches it through its proxy, with this agent's token).

  GET  /api/smo/flavours          the flavour offered (the full SMO) and what the cluster needs
  GET  /api/smo/components        every switch the operator may choose, with its default
  GET  /api/smo/targets           the servers the SMO can go on (this one, and those the TOSSI agents reach over SSH), and the selected one;
                                  POST {name} selects
  GET  /api/smo/servers[?fresh=1] a read-only look at every server: what kind it is (empty, a cluster of its own, a shared cluster, one that has
                                  an SMO already ...), whether the SMO fits, and why not
  Every call is about one server: `target` in the query or the body, else the selected one
  POST /api/smo/check             {components?, install_kubernetes?} -> every prerequisite, found against needed (changes nothing)
  POST /api/smo/deploy            {components?, install_kubernetes?} -> Job: the whole deploy, healed by itself during the first
                                  deploy; install_kubernetes lets it install Kubernetes on a server that has none
  POST /api/smo/reinstall         {confirm: "reinstall"} -> Job: clean-up (data is wiped), then a deploy
  POST /api/smo/accept            keep an SMO that is up with problems as it is (it is watched, no more is said)
  POST /api/smo/stop              {} -> what would be removed;  {confirm: "stop"} -> Job
  GET  /api/smo/status            phase (idle | deploying | healthy | partial | degraded | failing), attempt, reason, the pods,
                                  the failed pods with what they mean, the components, the links to open
  GET  /api/smo/pms               the PMS configuration the agent made (the RICs it put in it) and the RICs as the PMS reports them
  POST /api/smo/aif/sync          {target: validate-agents | provision-reprovision} -> {rc, output}, run here in AIF's folder (UNMS's `make` stand-in
                                  calls it; TOSSI_SMO_AIF_SYNC_TOKEN, or one the agent keeps, is accepted on this route only)
  POST /api/smo/pms/sync          {} -> Job: give the PMS its configuration (and the RICs the RIC agent reports) now
  GET  /api/smo/jobs[/<id>?offset=],  POST /api/smo/jobs/<id>/cancel
Every call needs the bearer token (TOSSI_SMO_DEPLOY_TOKEN); with none set the agent listens on loopback only.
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
from . import aif, unms_issues, unms_ops
from .engine import Busy, Deployer

MAX_BODY = 1 << 20


def route(d: Deployer, method: str, path: str, q: dict, body: dict) -> tuple[int, object]:
    """Every call is about one server: `target` (in the query, or in the body), else the selected one."""
    try:
        named = None if path == aif.SYNC_PATH else (q.get("target") or [None])[0] or body.get("target")
        with d.use(named):
            return _route(d, method, path, q, body)
    except ValueError as e:
        return 400, {"detail": str(e)}


def flag(v) -> bool | None:
    """true/false as JSON, 1/0, or the words true/false/on/off; None for anything else (never a guess)."""
    if isinstance(v, bool):
        return v
    if isinstance(v, int) and v in (0, 1):
        return bool(v)
    if isinstance(v, str):
        return {"true": True, "false": False, "1": True, "0": False, "on": True, "off": False}.get(v.strip().lower())
    return None


def _route(d: Deployer, method: str, path: str, q: dict, body: dict) -> tuple[int, object]:
    m = re.fullmatch(r"/api/smo(/.*)?", path)
    if not m:
        return 404, {"detail": "not found"}
    p = m.group(1) or "/"
    user = str(body.get("user") or "admin")[:40]
    try:
        if p == "/unms" or p.startswith(("/unms/", "/aif/")):
            return _unms_route(d, method, p, q, body, user)
        if method == "GET" and p == "/flavours":
            return 200, d.flavours()
        if method == "GET" and p == "/components":
            return 200, d.components()
        if method == "GET" and p == "/targets":
            return 200, d.targets()
        if method == "GET" and p == "/servers":
            return 200, d.survey_all(fresh=(q.get("fresh") or [""])[0] == "1")
        if method == "POST" and p == "/targets":
            d.select(str(body.get("name") or ""))
            return 200, {"selected": d.target()}
        if method == "POST" and p == "/check":
            return 200, d.check(body.get("components"), bool(body.get("install_kubernetes", True)))
        if method == "GET" and p == "/a1":
            return 200, d.a1_view()
        if method == "POST" and p == "/a1":
            # strict: a plan step may send the text "false", which bool() would read as true (control instead of release)
            on = flag(body.get("on"))
            if on is None:
                return 400, {"detail": "on: true (this SMO controls the RIC) or false (release it)"}
            return 200, d.a1_set(str(body.get("ric") or ""), on, user).view()
        if method == "GET" and p == "/status":
            return 200, d.status()
        if method == "POST" and p == "/deploy":
            # Kubernetes: the agent decides (a cluster found is used; a clean server without one gets it; any other case is refused)
            return 200, d.deploy(body.get("components"), user, install_k8s=bool(body.get("install_kubernetes", True)),
                                 unms=body.get("unms") if isinstance(body.get("unms"), dict) else None).view()
        if method == "POST" and p == "/reinstall":
            if body.get("confirm") != "reinstall":
                return 200, {"ok": True, "would_remove": d.would_remove(),
                             "warning": "A reinstall removes the SMO first: everything in it (policies, rApps, data) is wiped."}
            return 200, d.deploy(body.get("components") or (d.state().get("selection")), user, reinstall=True).view()
        if method == "POST" and p == "/accept":
            return 200, d.accept(user)
        if method == "POST" and p == "/stop":
            if body.get("confirm") != "stop":
                return 200, {"ok": True, "would_remove": d.would_remove()}
            return 200, d.stop(user).view()
        if method == "GET" and p == "/pms":
            return 200, d.pms_status()
        if method == "POST" and p == "/pms/sync":
            return 200, d.pms_sync(user).view()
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


def _text(body: dict, key: str, limit: int = 200) -> str:
    v = body.get(key, "")
    if not isinstance(v, str) or len(v) > limit:
        raise ValueError(f"{key} must be text of at most {limit} characters")
    return v


def _flag(body: dict, key: str, default: bool) -> bool:
    v = body.get(key, default)
    if not isinstance(v, bool):
        raise ValueError(f"{key} must be true or false")
    return v


def _password(body: dict, key: str, required: bool) -> str:
    v = _text(body, key, 200)
    if (v or required) and len(v) < 8:
        raise ValueError("a password needs at least 8 characters")
    return v


def _owner(body: dict) -> str:
    v = _text(body, "owner", 254).strip()
    if v and not unms_ops.OWNER.fullmatch(v):
        raise ValueError("the owner must be a name of letters, digits and . _ % + @ - (or empty for the default)")
    return v


def _tail(q: dict) -> int:
    try:
        n = int((q.get("tail") or ["300"])[0])
    except ValueError:
        n = 300
    return max(20, min(2000, n))


def _unms_route(d: Deployer, method: str, p: str, q: dict, body: dict, user: str) -> tuple[int, object]:
    if method == "GET":
        if p == "/unms":
            return 200, d.unms_status()
        if p == "/unms/issues":
            return 200, d.unms_issues()
        if p == "/unms/logs":
            return 200, d.unms_logs(str((q.get("src") or [""])[0])[:120], _tail(q))
        return 404, {"detail": f"cannot {method} {p}"}
    if method != "POST":
        return 404, {"detail": f"cannot {method} {p}"}
    if p == "/unms/deploy":
        return 200, d.unms_deploy(user, _password(body, "password", False), _flag(body, "aif", True), _owner(body), _text(body, "smo", 120),
                                  _flag(body, "replace_aif", False)).view()
    if p == "/unms/redeploy":
        return 200, d.unms_redeploy(user, _password(body, "password", True), _flag(body, "aif", True), _owner(body)).view()
    if p == "/unms/password":
        return 200, d.unms_password(user, _text(body, "old"), _password(body, "new", True)).view()
    if p == "/unms/restart":
        return 200, d.unms_restart(user).view()
    if p == "/aif/sync":
        return 200, d.aif_sync(_text(body, "target", 40))
    if p == "/unms/fix":
        fid = _text(body, "id", 40)
        if fid not in unms_issues.IDS:
            raise ValueError("unknown issue")
        return 200, d.unms_fix(user, fid).view()
    return _destroy_route(d, p, body, user)


def _destroy_route(d: Deployer, p: str, body: dict, user: str) -> tuple[int, object]:
    if p == "/aif/restart":
        return 200, d.aif_restart(user).view()
    if p == "/aif/delegations":
        return 200, d.aif_delegations(user, body.get("days")).view()
    gone = body.get("confirm") == "destroy"
    if p == "/unms/destroy":
        aif_too = _flag(body, "aif", True)
        if not gone:
            return 200, {"ok": True, "would_remove": ["UNMS: its release and namespace tossi-unms (its data folder on the node is kept)"]
                         + (["AIF: its containers and volumes, and its Fabric network"] if aif_too else [])}
        return 200, d.unms_destroy(user, aif_too).view()
    if p == "/aif/destroy":
        if not gone:
            return 200, {"ok": True, "would_remove": ["AIF: its containers and volumes, and its Fabric network (its folder is kept)"]}
        return 200, d.aif_destroy(user).view()
    return 404, {"detail": f"cannot POST {p}"}


def handler(d: Deployer, token: str, sync_token: str = ""):
    class H(BaseHTTPRequestHandler):
        def _ok(self, method: str) -> bool:
            have = self.headers.get("Authorization", "")
            if token and hmac.compare_digest(have, f"Bearer {token}"):
                return True
            return bool(sync_token and method == "POST" and urlparse(self.path).path == aif.SYNC_PATH
                        and hmac.compare_digest(have, f"Bearer {sync_token}"))

        def _go(self, method: str) -> None:
            if not self._ok(method):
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
                code, out = 500, {"detail": f"the SMO agent hit an error ({type(e).__name__})"}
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
    token = os.environ.get("TOSSI_SMO_DEPLOY_TOKEN", "")
    if not token:
        raise SystemExit("set TOSSI_SMO_DEPLOY_TOKEN: the agent does not answer without its token")
    host, _, port = os.environ.get("TOSSI_SMO_AGENT_ADDR", "127.0.0.1:8097").rpartition(":")
    cfg = Config.from_env()
    d = Deployer(cfg)
    d.ensure_shim()
    threading.Thread(target=d.watch_forever, daemon=True, name="smo-watch").start()
    print(f"TOSSI SMO deploy agent on http://{host}:{port}/api/smo  it/dep {cfg.ref}@{cfg.sha[:8]}  state {cfg.state_dir}", flush=True)
    ThreadingHTTPServer((host or "127.0.0.1", int(port)), handler(d, token, aif.sync_token(cfg.state_dir))).serve_forever()


if __name__ == "__main__":
    main()
