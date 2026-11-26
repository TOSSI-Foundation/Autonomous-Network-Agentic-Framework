# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The AI model page's Test connection and Save, through the agents' master: real HTTP to a model server."""
import http.server
import json
import os
import sys
import threading

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest  # noqa: E402

from master_agent import models_api  # noqa: E402


@pytest.fixture
def server():
    class Models(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path != "/v1/models":
                self.send_response(404)
                self.end_headers()
                return
            if self.server.key and self.headers.get("Authorization") != f"Bearer {self.server.key}":
                self.send_response(401)
                self.end_headers()
                return
            b = json.dumps({"data": [{"id": "qwen3-coder-next"}, {"id": "other"},
                                     {"id": "/Users/someone/models/TelecomGPT-R1-MLX-4bit"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), Models)
    srv.key = ""
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()


def test_test_connection_lists_what_the_server_has_and_takes_the_first_when_none_is_named(server):
    base = f"127.0.0.1:{server.server_address[1]}"
    r = models_api.probe({"url": base})
    assert r["ok"] and r["url"] == f"http://{base}/v1"
    assert r["models"] == ["qwen3-coder-next", "other", "TelecomGPT-R1-MLX-4bit"]       # short names, never a path
    assert r["model"] == "qwen3-coder-next"
    assert not models_api.probe({"url": base, "model": "qwen2.5-32b"})["ok"]
    dead = models_api.probe({"url": "http://127.0.0.1:9/v1"})
    assert not dead["ok"] and "no answer" in dead["why"]
    server.key = "sk-1"
    assert models_api.probe({"url": base})["why"] == "the server refused the key"
    assert models_api.probe({"url": base, "key": "sk-1"})["ok"]


def test_save_keeps_what_answers_in_the_agents_secret_and_never_what_does_not(server, monkeypatch):
    applied, restarted = [], []
    monkeypatch.setattr(models_api, "_kubectl", lambda args, stdin=None: applied.append(json.loads(stdin)) or (0, ""))
    monkeypatch.setattr(models_api.threading, "Thread", lambda target, daemon: type(
        "T", (), {"start": lambda self: restarted.append(target)})())
    base = f"http://127.0.0.1:{server.server_address[1]}/v1"
    r = models_api.save({"main": {"url": base}, "rca": {"url": base, "model": "other"}}, "admin")
    assert r["ok"] and restarted
    data = applied[0]["stringData"]
    assert data["A2AT_LLM_BASE_URL"] == base and data["A2AT_LLM_MODEL"] == "qwen3-coder-next"
    assert data["DIAG_LLM_MODEL"] == "other" and data["A2AT_LLM_API_KEY"] == models_api.LOCAL_KEY
    assert applied[0]["metadata"]["name"] == "tossi-anaf-models"
    applied.clear()
    r = models_api.save({"main": {"url": "http://127.0.0.1:9/v1"}}, "admin")
    assert not r["ok"] and "main model" in r["error"] and applied == []
    r = models_api.save({"main": {"url": base}}, "admin")               # no root-cause model: the main one does it
    assert r["ok"] and applied[0]["stringData"]["DIAG_LLM_BASE_URL"] == ""


def test_a_tailscale_or_lan_server_is_local_a_provider_is_online():
    assert models_api.kind("http://100.95.194.6:8084/v1") == "local"
    assert models_api.kind("192.168.1.20:8000") == "local"
    assert models_api.kind("https://api.openai.com/v1") == "online"


def test_an_online_key_already_kept_is_used_when_none_is_typed_again(server, monkeypatch):
    base = f"http://127.0.0.1:{server.server_address[1]}/v1"
    server.key = "sk-kept"
    monkeypatch.setattr(models_api.config, "LLM_BASE_URL", base)
    monkeypatch.setattr(models_api.config, "LLM_KEY", "sk-kept")
    assert models_api.test({"main": {"url": base}})["ok"]                     # the kept key, not retyped
    assert not models_api.test({"main": {"url": base.replace("127.0.0.1", "localhost")}})["ok"]  # another server: no key


def test_a_model_published_by_its_file_path_is_named_and_kept_by_its_short_name(server):
    base = f"127.0.0.1:{server.server_address[1]}"
    r = models_api.probe({"url": base, "model": "TelecomGPT-R1-MLX-4bit"})
    assert r["ok"] and r["model"] == "TelecomGPT-R1-MLX-4bit" and "someone" not in json.dumps(r)
    served = ["qwen3-coder-next", "/Users/someone/models/TelecomGPT-R1-MLX-4bit"]
    assert models_api.config.match_model("TelecomGPT-R1-MLX-4bit", served) == served[1]       # what is sent
    assert models_api.config.match_model("qwen3-coder-next", served) == "qwen3-coder-next"
    assert models_api.config.match_model("qwen2.5-32b", served) is None


def test_a_saved_model_reaches_the_orchestration_center_without_saving_again(server, monkeypatch):
    """Live 2026-10-28: 'PSOP generation failed: LLM capability chat is not configured' — the AI model page kept the
    agents' model only. The master adds the planner's keys to what is kept and restarts it once."""
    import base64
    base = f"http://127.0.0.1:{server.server_address[1]}/v1"
    kept = {"A2AT_LLM_BASE_URL": base, "A2AT_LLM_MODEL": "qwen3-coder-next", "A2AT_LLM_API_KEY": "not-needed"}
    ran = []

    def k(args, stdin=None):
        ran.append(args)
        if args[:2] == ["get", "secret"]:
            return 0, json.dumps({"data": {a: base64.b64encode(b.encode()).decode() for a, b in kept.items()}})
        if args[0] == "patch":
            kept.update(json.loads(args[-1])["stringData"])
        return 0, ""
    monkeypatch.setattr(models_api, "_kubectl", k)
    models_api.ensure_planner()
    assert kept["LLM_CHAT_URL"] == base + "/chat/completions" and kept["LLM_CHAT_MODEL"] == "qwen3-coder-next"
    assert ["rollout", "restart", "deploy/tossi-anaf-orchestration"] in ran
    ran.clear()
    models_api.ensure_planner()                                    # already there: nothing patched, no restart
    assert not any(a[0] in ("patch", "rollout") for a in ran)
