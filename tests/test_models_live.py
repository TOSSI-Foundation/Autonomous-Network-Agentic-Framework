# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The models view says whether each model answers now, not only what is set (live 2026-11-28)."""
from master_agent import models_api


def test_a_down_server_is_not_live(monkeypatch):
    models_api._LIVE.clear()
    monkeypatch.setattr(models_api, "probe", lambda link, timeout=8: {"ok": False, "why": "no answer from http://x: refused"})
    v = models_api._live("rca", {"url": "http://x/v1", "model": "m"})
    assert v["ok"] is False and "refused" in v["why"]


def test_answers_are_cached(monkeypatch):
    models_api._LIVE.clear()
    calls = []
    monkeypatch.setattr(models_api, "probe", lambda link, timeout=8: calls.append(1) or {"ok": True, "ms": 12})
    for _ in range(3):
        assert models_api._live("main", {"url": "http://y/v1", "model": "m"})["ok"]
    assert len(calls) == 1
