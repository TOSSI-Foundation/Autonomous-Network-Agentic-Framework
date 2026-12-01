# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A fault is handed to an executor that is not the agent itself (live 2026-11-27: a frozen cu-agent was its own executor)."""
from TossiANAF_core import config, remediation


def test_never_itself_and_infra_first(monkeypatch):
    monkeypatch.setattr(config, "EXECUTORS", {"cu-agent", "du-agent", "infra-agent-192-168-1-11"})
    monkeypatch.setenv("INFRA_AGENT_NAME", "infra-agent-192-168-1-11")
    assert remediation._executor_for("cu-agent") == "infra-agent-192-168-1-11"


def test_no_infra_name_picks_another(monkeypatch):
    monkeypatch.setattr(config, "EXECUTORS", {"cu-agent", "du-agent"})
    monkeypatch.delenv("INFRA_AGENT_NAME", raising=False)
    assert remediation._executor_for("cu-agent") == "du-agent"


def test_alone_has_no_executor(monkeypatch):
    monkeypatch.setattr(config, "EXECUTORS", {"infra-agent"})
    assert remediation._executor_for("infra-agent") == ""
