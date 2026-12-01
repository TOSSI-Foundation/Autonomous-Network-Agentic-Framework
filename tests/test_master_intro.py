# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Q200: the TossiCore deploy agent introduces itself to the master with its skills (RAN-core integration by intent)."""
import io
import json

from deploy_agent import master_intro as mi


def _env(monkeypatch, addr="192.168.1.111:8095", token="t0k", report="http://127.0.0.1:30890/api/v1/agents/activity"):
    monkeypatch.setenv("TOSSI_DEPLOY_ADDR", addr)
    monkeypatch.setenv("TOSSI_DEPLOY_TOKEN", token)
    monkeypatch.setenv("ACTION_REPORT_URL", report)
    monkeypatch.setenv("AGENT_TOKEN", "agent-tok")


def test_it_introduces_itself_with_the_ran_link_skill(monkeypatch):
    _env(monkeypatch)
    sent = []

    def opener(req, timeout=0):
        sent.append(req)
        return io.BytesIO(b'{"ok": true}')
    assert mi.introduce(opener) == ""
    req = sent[0]
    assert req.full_url == "http://127.0.0.1:30890/api/v1/agents/domain-agents"
    assert req.headers["Authorization"] == "Bearer agent-tok"
    b = json.loads(req.data)
    assert b["name"] == "core-deploy-agent" and b["domain"] == "core" and b["url"] == "http://192.168.1.111:8095/api/deploy"
    link = next(s for s in b["skills"] if s["id"] == "ran-link")
    assert link["call"] == {"method": "POST", "path": "/links/prepare"} and "Integrate" in link["name"]


def test_a_loopback_agent_or_no_token_is_not_introduced(monkeypatch):
    _env(monkeypatch, addr="127.0.0.1:8095")
    assert "loopback" in mi.introduce(lambda *a, **k: None)
    _env(monkeypatch, token="")
    assert "loopback" in mi.introduce(lambda *a, **k: None)


def test_no_master_no_call(monkeypatch):
    _env(monkeypatch, report="")
    assert "no master" in mi.introduce(lambda *a, **k: None)


def test_a_master_that_is_down_never_raises(monkeypatch):
    _env(monkeypatch)

    def opener(req, timeout=0):
        raise OSError("down")
    assert "did not answer" in mi.introduce(opener)


def test_every_skill_with_a_call_is_a_known_endpoint():
    for sid, (method, path) in mi.CALLS.items():
        assert any(s[0] == sid for s in mi.SKILLS)
        assert method in ("GET", "POST") and path.startswith("/")
