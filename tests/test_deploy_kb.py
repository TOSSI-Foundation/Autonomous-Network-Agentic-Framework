# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
TossiKB at install (deploy_agent/kb.py), offline, against a stand-in TossiKB with the real API's key check:
  * no terminal and no --kb: nothing asked, nothing kept; asked once, never again; set on the NMS: not asked
  * a working answer is kept exactly (root only, written whole); a wrong address or key keeps TossiKB off
  * an answer on the command line replaces the NMS's choice only when it works; a typo never stops the command
  * before the platform is removed, the NMS's choice is kept for the next install
Run:  python3 -m pytest tests/test_deploy_kb.py
"""
from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from deploy_agent import cli, kb  # noqa: E402

KEY = 'k-ok$1"x'


class _KB(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/openapi.json":
            body, code = b'{"paths": {"/context_pack": {}, "/search": {}}}', 200
        elif self.path.startswith("/search"):
            code, body = (200 if self.headers.get("Authorization") == f"Bearer {KEY}" else 401), b"{}"
        else:
            code, body = 404, b"{}"
        self.send_response(code)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        return


_SRV = HTTPServer(("127.0.0.1", 0), _KB)
threading.Thread(target=_SRV.serve_forever, daemon=True).start()
KB = f"127.0.0.1:{_SRV.server_port}"


def _fresh(monkeypatch):
    d = tempfile.mkdtemp()
    monkeypatch.setattr(kb, "ANSWER", os.path.join(d, "tossi", "kb.json"))
    return d


def _run(mode="", url="", key="", *, tty=True, typed=(), secret=False):
    """kb.choose with a person who types `typed` in order; -> (answer, what was asked, what was said)."""
    typed, asked, said = list(typed), [], []

    def ask(p):
        asked.append(p)
        return typed.pop(0) if typed else ""
    out = kb.choose(mode, url, key, tty=tty, ask=ask, ask_secret=ask, have_secret=lambda: secret, say=said.append)
    return out, asked, said


def test_nothing_is_asked_without_a_terminal_or_twice_or_over_the_nms(monkeypatch):
    _fresh(monkeypatch)
    assert _run(tty=False)[:2] == (None, [])
    assert _run(secret=True)[:2] == (None, [])                      # set on the NMS already
    os.makedirs(os.path.dirname(kb.ANSWER))
    open(kb.ANSWER, "w").write("{}")
    assert _run(typed=["local"])[:2] == (None, [])                  # asked before


def test_a_working_answer_is_kept_exactly(monkeypatch):
    _fresh(monkeypatch)
    out, asked, said = _run(typed=["local", KB + "/", KEY])
    assert out == {"mode": "local", "url": f"http://{KB}", "key": KEY, "replaces": False} and len(asked) == 3
    assert said[-1] == f"  OK   TossiKB (local) at http://{KB}"
    kb.keep(out)
    assert json.load(open(kb.ANSWER))["key"] == KEY
    assert stat.S_IMODE(os.stat(kb.ANSWER).st_mode) == 0o600
    assert [f for f in os.listdir(os.path.dirname(kb.ANSWER)) if f.startswith(".kb-")] == []     # no temp left
    assert _run(typed=["off"])[0] is None                           # kept: not asked again


def test_off_and_a_wrong_key_keep_tossikb_off(monkeypatch):
    _fresh(monkeypatch)
    assert _run(typed=["off"])[0] == {"mode": "off", "url": "", "key": "", "replaces": False}
    assert _run(typed=[""])[0]["mode"] == "off"                     # Enter: the default
    out, _, said = _run(typed=["online", KB, "bad"])
    assert out == {"mode": "off", "url": f"http://{KB}", "key": "", "replaces": False}
    assert "refused the key" in said[-1] and "stays off" in said[-1]
    out, _, said = _run(typed=["local", "127.0.0.1:1", "x"])
    assert out["mode"] == "off" and "no TossiKB answers" in said[-1]


def test_a_command_line_answer_replaces_only_when_it_works(monkeypatch):
    _fresh(monkeypatch)
    out, asked, _ = _run("online", f"http://{KB}/", KEY, tty=False)
    assert out == {"mode": "online", "url": f"http://{KB}", "key": KEY, "replaces": True} and asked == []
    for bad in (("hostd", "", ""), ("local", "127.0.0.1:1", "x"), ("local", "evil;rm -rf /", "x"),
                ("local", KB, "wrong"), ("local", "", "")):
        out, _, said = _run(*bad, tty=False)
        assert out is None and "Nothing changed" in said[-1], bad
    assert _run("off", tty=False)[0] == {"mode": "off", "url": "", "key": "", "replaces": True}


def test_settled_stops_a_later_install_replacing_the_nms(monkeypatch):
    _fresh(monkeypatch)
    kb.keep({"mode": "online", "url": "http://x:1", "key": KEY, "replaces": True})
    kb.settled()
    assert json.load(open(kb.ANSWER)) == {"mode": "online", "url": "http://x:1", "key": KEY, "replaces": False}


def test_the_nms_choice_is_kept_before_the_platform_goes(monkeypatch):
    _fresh(monkeypatch)
    data = {k: base64.b64encode(v.encode()).decode() for k, v in
            {"TOSSIANAF_KB_MODE": "local", "TOSSIANAF_KB_URL": "http://x:1", "TOSSIANAF_KB_TOKEN": KEY}.items()}
    monkeypatch.setattr(kb, "_kubectl", lambda kube, *a: subprocess.CompletedProcess(a, 0, json.dumps({"data": data}), ""))
    assert kb.keep_from_cluster(["kubectl"]) is True
    assert json.load(open(kb.ANSWER)) == {"mode": "local", "url": "http://x:1", "key": KEY, "replaces": False}
    monkeypatch.setattr(kb, "_kubectl", lambda kube, *a: subprocess.CompletedProcess(a, 1, "", "NotFound"))
    assert kb.keep_from_cluster(["kubectl"]) is False


def test_a_typo_never_stops_the_command(monkeypatch):
    _fresh(monkeypatch)
    said = []
    args = type("A", (), {"kb": "hostd", "kb_url": ""})()
    cli._kb_choice(args, {"kube": "kubectl"}, said.append)            # no SystemExit, no exception
    assert "Nothing changed" in said[-1] and not os.path.exists(kb.ANSWER)
    monkeypatch.setattr(kb, "choose", lambda *a, **k: 1 / 0)
    cli._kb_choice(args, {"kube": "kubectl"}, said.append)            # even a bug of ours: a warning only
    assert said[-1].startswith("  WARN TossiKB: not set (ZeroDivisionError)")


def test_a_web_page_is_not_taken_for_a_tossikb():
    class Web(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 — answers 404, like the NMS
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_):
            return
    s = HTTPServer(("127.0.0.1", 0), Web)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    assert "not a TossiKB" in kb.probe(f"http://127.0.0.1:{s.server_port}", KEY)
