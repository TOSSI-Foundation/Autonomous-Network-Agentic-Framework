# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The AI model page's model for the RAN team's agents (master_agent/llm_proxy): the master puts in the chosen model
and its key, takes a slot of its model-call pool, and passes the answer back."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))
from master_agent import llm_proxy  # noqa: E402
from TossiANAF_core import config  # noqa: E402

SEEN: list = []


class _Model(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        SEEN.append({"path": self.path, "model": body.get("model"), "auth": self.headers.get("Authorization")})
        out = json.dumps({"choices": [{"message": {"role": "assistant", "content": "ok"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


class _Slot:
    def __init__(self, ok=True, why=""):
        self.ok, self.why, self.released = ok, why, False

    def release(self):
        self.released = True


def test_the_chosen_model_answers_with_its_own_key_and_a_pool_slot(monkeypatch):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Model)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    slot = _Slot()
    monkeypatch.setattr(config, "LLM_BASE_URL", f"http://127.0.0.1:{srv.server_address[1]}/v1")
    monkeypatch.setattr(config, "LLM_MODEL", "chosen-model")
    monkeypatch.setattr(config, "LLM_KEY", "the-key")
    monkeypatch.setattr(config, "_model_slot", lambda url, wait: slot)
    try:
        code, out = llm_proxy.chat({"model": "whatever-they-name", "messages": [{"role": "user", "content": "hi"}],
                                    "stream": True})
        assert code == 200 and out["choices"][0]["message"]["content"] == "ok"
        assert SEEN[-1] == {"path": "/v1/chat/completions", "model": "chosen-model", "auth": "Bearer the-key"}
        assert slot.released                                                   # the slot goes back
        assert llm_proxy.models()["data"][0]["id"] == "chosen-model"
    finally:
        srv.shutdown()


def test_no_model_chosen_busy_or_bad_input_is_said_never_hung(monkeypatch):
    monkeypatch.setattr(config, "LLM_BASE_URL", "")
    assert llm_proxy.chat({"messages": [{"role": "user", "content": "x"}]})[0] == 503
    assert llm_proxy.models()["data"] == []
    monkeypatch.setattr(config, "LLM_BASE_URL", "http://127.0.0.1:9/v1")
    assert llm_proxy.chat({})[0] == 400
    monkeypatch.setattr(config, "_model_slot", lambda url, wait: _Slot(False, "all calls in use"))
    code, out = llm_proxy.chat({"messages": [{"role": "user", "content": "x"}]})
    assert code == 429 and "all calls in use" in out["error"]["message"]
    slot = _Slot()
    monkeypatch.setattr(config, "_model_slot", lambda url, wait: slot)
    code, out = llm_proxy.chat({"messages": [{"role": "user", "content": "x"}]})   # nothing listens on port 9
    assert code == 502 and slot.released


def test_the_nms_chat_takes_the_operator_lane_and_the_field_stays_here(monkeypatch):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Model)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    lanes: list = []

    def slot(url, wait):
        lanes.append(config._OPERATOR_LANE.get())
        return _Slot()

    monkeypatch.setattr(config, "LLM_BASE_URL", f"http://127.0.0.1:{srv.server_address[1]}/v1")
    monkeypatch.setattr(config, "_model_slot", slot)
    try:
        llm_proxy.chat({"messages": [{"role": "user", "content": "where is my core?"}], "tossi_lane": "operator"})
        llm_proxy.chat({"messages": [{"role": "user", "content": "a RAN agent's call"}]})
        assert lanes == [True, False]                       # the NMS chat in the operator lane, other callers not
        assert config._OPERATOR_LANE.get() is False          # the lane ends with the call
    finally:
        srv.shutdown()
