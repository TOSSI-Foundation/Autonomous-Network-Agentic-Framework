# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

import io
import json
import urllib.error

from smo_ops_agent import kb


class Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class Kube:
    def __init__(self):
        self.calls = []

    def run(self, args, timeout=60):
        self.calls.append(args)
        return "10.43.23.102"


def test_off_without_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(kb, "ANSWER", str(tmp_path / "none.json"))
    for k in ("TOSSIANAF_KB_MODE", "TOSSIANAF_KB_URL", "TOSSIANAF_KB_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    assert kb.settings()["mode"] == "off" and "off" in kb.context("why")


def test_install_answer_service_url_and_scrub(tmp_path, monkeypatch):
    f = tmp_path / "kb.json"
    f.write_text(json.dumps({"mode": "local", "url": "http://kb-api.tossi-kb:16080", "key": "k1"}))
    monkeypatch.setattr(kb, "ANSWER", str(f))
    for k in ("TOSSIANAF_KB_MODE", "TOSSIANAF_KB_URL", "TOSSIANAF_KB_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    seen = {}

    def opener(req, timeout):
        seen["url"], seen["auth"] = req.full_url, req.headers.get("Authorization")
        return Resp(json.dumps({"context": "A1 policy: [spec:o-ran/a1ap]"}).encode())
    out = kb.context("SIM 001010100007487 key 465B5CE8B199B49FAA5F0A2EE238A6BC fails", kube=Kube(), opener=opener)
    assert out.startswith("A1 policy") and seen["auth"] == "Bearer k1"
    assert seen["url"].startswith("http://10.43.23.102:16080/context_pack?")
    assert "001010100007487" not in seen["url"] and "465B5CE8" not in seen["url"]


def test_refused_key(monkeypatch):
    monkeypatch.setenv("TOSSIANAF_KB_MODE", "online")
    monkeypatch.setenv("TOSSIANAF_KB_URL", "https://kb.example.org")
    monkeypatch.setenv("TOSSIANAF_KB_TOKEN", "bad")

    def opener(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 401, "no", {}, None)
    assert "refused the key" in kb.context("x", opener=opener)
