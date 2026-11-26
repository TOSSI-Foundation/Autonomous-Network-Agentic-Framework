# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The NMS TossiKB page's API (master_agent/kb_api.py), offline, against a stand-in TossiKB with the real API's key check:
  * test: no address / not an address / not a TossiKB / a refused key / a working one — each said plainly
  * save: only what works is kept; the key is never in an answer; the same setting again restarts nothing
  * only the agents that read the Secret restart, and never while a repair runs
Run:  python3 -m pytest tests/test_kb_api.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_STATE_DIR"] = _DIR

from TossiANAF_core import knowledge  # noqa: E402
from master_agent import incidents, kb_api, status_api  # noqa: E402

KEY = "site-key-1"


class _KB(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/openapi.json":
            body, code = {"paths": {"/context_pack": {}, "/search": {}, "/interop": {}}}, 200
        elif self.path.startswith("/search"):
            code = 200 if self.headers.get("Authorization") == f"Bearer {KEY}" else 401
            body = {} if code == 200 else {"error": "missing or invalid bearer token"}
        else:
            body, code = {}, 404
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *_):
        return


class _Other(_KB):
    def do_GET(self):  # noqa: N802 — something else answers at that address
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"paths": {"/health": {}}}')


class _Web(_KB):
    def do_GET(self):  # noqa: N802 — a web page that has no /openapi.json (live: the NMS answers 404)
        self.send_response(404)
        self.end_headers()


def _serve(h):
    s = HTTPServer(("127.0.0.1", 0), h)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return f"127.0.0.1:{s.server_port}"


KB, OTHER, WEB = _serve(_KB), _serve(_Other), _serve(_Web)


def _agents_use(mode="off", url="", token=""):
    knowledge.MODE, knowledge.URL, knowledge.TOKEN = mode, url, token


def test_each_failure_is_said_plainly():
    _agents_use()
    assert kb_api.probe("", KEY)["why"] == "no address"
    assert "not an address" in kb_api.probe("evil;rm -rf /", KEY)["why"]
    assert "no answer" in kb_api.probe("127.0.0.1:1", KEY)["why"]
    assert "not a TossiKB" in kb_api.probe(OTHER, KEY)["why"]
    assert "not a TossiKB" in kb_api.probe(WEB, KEY)["why"]
    assert kb_api.probe(KB, "wrong")["why"] == "TossiKB refused the key"
    ok = kb_api.probe(KB, KEY)
    assert ok["ok"] and ok["url"] == f"http://{KB}" and ok["functions"] == 3


def test_only_what_works_is_kept_and_the_key_is_never_answered(monkeypatch):
    _agents_use()
    applied, restarted = [], []
    monkeypatch.setattr(kb_api, "_kubectl", lambda args, stdin=None: (applied.append(json.loads(stdin)), (0, ""))[1])
    monkeypatch.setattr(kb_api, "_restart_readers", lambda: restarted.append(1))
    r = kb_api.save({"mode": "online", "url": KB, "key": "wrong"}, "admin")
    assert not r["ok"] and "refused the key" in r["error"] and applied == []
    assert not kb_api.save({"mode": "hosted", "url": KB, "key": KEY}, "admin")["ok"]          # not a mode (the old name)
    r = kb_api.save({"mode": "local", "url": KB + "/", "key": KEY}, "admin")
    assert r["ok"] and KEY not in json.dumps(r)
    data = applied[-1]["stringData"]
    assert data == {"TOSSIANAF_KB_MODE": "local", "TOSSIANAF_KB_URL": f"http://{KB}", "TOSSIANAF_KB_TOKEN": KEY}
    assert applied[-1]["metadata"]["name"] == "tossi-anaf-kb"
    _agents_use("local", f"http://{KB}", KEY)                      # the agents restarted onto it
    assert KEY not in json.dumps(kb_api.current()) and kb_api.current()["keySet"] is True
    n = len(applied)
    r = kb_api.save({"mode": "local", "url": KB, "key": ""}, "admin")           # no key typed: the one they have
    assert r["ok"] and r["note"].startswith("nothing changed") and len(applied) == n
    r = kb_api.save({"mode": "off", "url": "", "key": ""}, "admin")             # off keeps address and key
    assert r["ok"] and applied[-1]["stringData"] == {**data, "TOSSIANAF_KB_MODE": "off"}


def test_only_the_readers_restart_and_never_during_a_repair(monkeypatch):
    deploys = {"items": [
        {"metadata": {"name": "master-agent"}, "spec": {"template": {"spec": {"containers": [
            {"envFrom": [{"configMapRef": {"name": "tossi-anaf-config"}}, {"secretRef": {"name": "tossi-anaf-kb", "optional": True}}]}]}}}},
        {"metadata": {"name": "du-agent-a"}, "spec": {"template": {"spec": {"containers": [
            {"envFrom": [{"secretRef": {"name": "tossi-anaf-kb", "optional": True}}]}]}}}},
        {"metadata": {"name": "tossi-anaf-orchestration"}, "spec": {"template": {"spec": {"containers": [
            {"envFrom": [{"secretRef": {"name": "tossi-anaf-models", "optional": True}}]}]}}}},
        {"metadata": {"name": "tei-embed"}, "spec": {"template": {"spec": {"containers": [{}]}}}}]}
    calls = []

    def kubectl(args, stdin=None):
        calls.append(args)
        return (0, json.dumps(deploys)) if args[:2] == ["get", "deploy"] else (0, "")
    monkeypatch.setattr(kb_api, "_kubectl", kubectl)
    waited = []
    with incidents._LOCK:
        incidents._STATE["incidents"]["inc-1"] = {"status": "repairing"}

    def sleep(s):
        waited.append(s)
        if len(waited) == 3:                                   # the repair ends while the restart waits
            with incidents._LOCK:
                incidents._STATE["incidents"]["inc-1"]["status"] = "resolved"
    monkeypatch.setattr(kb_api.time, "sleep", sleep)
    kb_api._restart_readers()
    restarts = [a[-1] for a in calls if a[:2] == ["rollout", "restart"]]
    assert restarts == ["deploy/du-agent-a", "deploy/master-agent"]          # the readers only, this master last
    assert waited.count(10) == 2                                                # it waited for the repair
    with incidents._LOCK:
        incidents._STATE["incidents"].pop("inc-1", None)


def test_saving_needs_the_operator_token():
    assert "/api/v1/agents/kb" in status_api._OPERATOR_ROUTES
