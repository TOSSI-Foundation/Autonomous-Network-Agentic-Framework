# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SMO ops agent's HTTP API, under /api/smo-ops/ (the NMS reaches it through its proxy, with this agent's token).

  GET  /api/smo-ops/status                 gate (may the agent act, and why not), autonomy, model, last scan, counts
  GET  /api/smo-ops/notifications          what the dashboard shows: notices (a known fix + countdown), questions, info
  GET  /api/smo-ops/incidents[?all=1]      open (and held) incidents; all=1 adds the closed ones
  GET  /api/smo-ops/incidents/<id>         one incident with its log and the model's investigation
  GET  /api/smo-ops/activity               the audit log, newest first
  GET  /api/smo-ops/learned                the fixes learned (approved by an operator, then verified)
  GET  /api/smo-ops/governance             autonomy L0..L3 (default L1), kill switch
  GET  /api/smo-ops/llm                    the model connection (the key is never returned)
  POST /api/smo-ops/incidents/<id>/approve        apply the proposal now
  POST /api/smo-ops/incidents/<id>/hold           leave it as it is
  POST /api/smo-ops/incidents/<id>/reopen         take a held incident up again
  POST /api/smo-ops/incidents/<id>/revert         undo the agent's change when it can be undone (an emptyDir limit)
  POST /api/smo-ops/incidents/<id>/answer         {choice: apply|skip|ask, note?}
  POST /api/smo-ops/governance                    {autonomy?, frozen?}
  POST /api/smo-ops/llm                           {provider, base_url, model, api_key?}   POST /api/smo-ops/llm/test   /llm/clear
  POST /api/smo-ops/scan                          look now
Every call needs the bearer token (TOSSI_OPS_TOKEN). Writes are for admins: the NMS proxy lets only them through.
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
from .engine import Ops
from .llm import LLMError

MAX_BODY = 1 << 16


def route(o: Ops, method: str, path: str, q: dict, body: dict) -> tuple[int, object]:
    m = re.fullmatch(r"/api/smo-ops(/.*)?", path)
    if not m:
        return 404, {"detail": "not found"}
    p = m.group(1) or "/"
    user = "".join(ch for ch in str(body.get("user") or "admin") if ch.isalnum() or ch in "._@-")[:40] or "admin"
    try:
        if method == "GET":
            if p == "/status":
                return 200, o.status()
            if p == "/notifications":
                return 200, o.notifications()
            if p == "/incidents":
                return 200, o.incidents_view(q.get("all", ["0"])[0] == "1")
            mm = re.fullmatch(r"/incidents/(\w+)", p)
            if mm:
                return 200, o.view(o._get(mm.group(1)), full=True)
            if p == "/activity":
                return 200, o.store.audit_tail(200)
            if p == "/learned":
                return 200, o.learned
            if p == "/governance":
                return 200, o.gov.get()
            if p == "/llm":
                return 200, o.model.view()
        if method == "POST":
            mm = re.fullmatch(r"/incidents/(\w+)/(approve|hold|reopen|answer|revert)", p)
            if mm:
                iid, op = mm.groups()
                if op == "answer":
                    return 200, o.answer(iid, str(body.get("choice", "")), user, str(body.get("note", "")))
                return 200, getattr(o, op)(iid, user)
            if p == "/governance":
                return 200, o.gov.set(user, body.get("autonomy"), body.get("frozen"))
            if p == "/llm":
                out = o.model.save(body)
                o.store.audit(user, "model connection saved", provider=out.get("provider"), model=out.get("model"))
                return 200, out
            if p == "/llm/test":
                return 200, o.model.test()
            if p == "/llm/clear":
                o.model.clear()
                o.store.audit(user, "model connection cleared")
                return 200, o.model.view()
            if p == "/scan":
                o.wake.set()
                return 200, {"ok": True}
    except KeyError as e:
        return 404, {"detail": str(e).strip("'\"")}
    except ValueError as e:
        return 400, {"detail": str(e)}
    except LLMError as e:
        return 502, {"detail": str(e)}
    return 404, {"detail": f"cannot {method} {p}"}


def handler(o: Ops, token: str):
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
                code, out = route(o, method, u.path, parse_qs(u.query), body if isinstance(body, dict) else {})
            except Exception as e:  # noqa: BLE001 - an error is an answer, never a dropped connection or a trace
                code, out = 500, {"detail": f"the ops agent hit an error ({type(e).__name__})"}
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

        def log_message(self, *a):  # noqa: D401
            pass
    return H


def main() -> None:
    token = os.environ.get("TOSSI_OPS_TOKEN", "")
    if not token:
        raise SystemExit("set TOSSI_OPS_TOKEN: the agent does not answer without its token")
    host, _, port = os.environ.get("TOSSI_OPS_ADDR", "127.0.0.1:8101").rpartition(":")
    cfg = Config.from_env()
    o = Ops(cfg)
    threading.Thread(target=o.forever, daemon=True, name="ops-loop").start()
    g = o.gov.get()
    print(f"TOSSI SMO ops agent on http://{host}:{port}/api/smo-ops  autonomy {g['autonomy']}  namespaces {','.join(cfg.namespaces)}  state {cfg.state_dir}", flush=True)
    ThreadingHTTPServer((host or "127.0.0.1", int(port)), handler(o, token)).serve_forever()


if __name__ == "__main__":
    main()
