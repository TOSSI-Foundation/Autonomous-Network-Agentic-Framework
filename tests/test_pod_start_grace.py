# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A NEW pod whose first container start hit kubelet's "failed to sync configmap/secret cache" timeout is starting, not
failing (every agent roll 2026-10-17/18 raised a false platform failure for ~1 min); the same message on an older pod,
or an image pull error at any age, is still reported.  Run:  python3 -m pytest tests/test_pod_start_grace.py
"""
from __future__ import annotations

import datetime as dt
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import node_tools, tools  # noqa: E402


def _ts(seconds_ago: int) -> str:
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_a_young_pods_cache_sync_timeout_is_starting_not_failing(monkeypatch):
    lines = "\n".join([
        f"master-agent-new^{_ts(20)}|agent~false~tossi-anaf-agents:1.34~CreateContainerConfigError~"
        f"failed to sync configmap cache: timed out waiting for the condition~0",
        f"cu-agent-old^{_ts(900)}|agent~false~tossi-anaf-agents:1.34~CreateContainerConfigError~"
        f"failed to sync secret cache: timed out waiting for the condition~0",
        f"du-agent-new^{_ts(10)}|agent~false~tossi-anaf-agents:9.99~ErrImagePull~not found~0",
        f"infra-agent^{_ts(30)}|agent~true~tossi-anaf-agents:1.34~~~0"])
    monkeypatch.setattr(node_tools, "TOSSIANAF_NS", ["tossi-anaf"])
    monkeypatch.setattr(tools, "_kubectl", lambda args, **kw: lines)
    bad = node_tools.image_failing_pods()
    assert sorted(b["pod"] for b in bad) == ["cu-agent-old", "du-agent-new"]
