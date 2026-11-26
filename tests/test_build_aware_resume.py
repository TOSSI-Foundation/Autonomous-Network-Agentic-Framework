# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What an older TossiANAF build tried is not evidence about this one. Live 2026-10-29: fix-upf-gateway-neighbor shipped
with a bug and failed ("the gateways are not on this server"); the corrected build was installed, but the resumed
session remembered the failure, concluded the gateways were external switches and asked the operator — the UPF stayed
without routes."""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import config, remediation  # noqa: E402

OLD = {"action": {"tool": "fix-upf-gateway-neighbor", "args": {}}, "ok": False,
       "detail": "next hop(s) ['192.168.250.1'] are not on this server", "build": "1.0-20261029-1040"}
NOW = {"action": {"tool": "pod_routes", "args": {"pod": "upf-0"}}, "ok": True, "detail": "default via 192.168.250.1",
       "build": "1.0-20261029-1100"}


def test_an_older_builds_steps_are_shown_but_not_taken_as_evidence(monkeypatch):
    monkeypatch.setattr(config, "BUILD", "1.0-20261029-1100")
    obs = remediation._prior_from({"kind": "heal", "session": 2, "trail": [OLD, NOW]})["observations"][0]
    assert "pod_routes" in obs["already_tried"] and "fix-upf-gateway-neighbor" not in obs["already_tried"]
    assert "fix-upf-gateway-neighbor" in obs["tried_by_an_older_build"]
    assert "NOT evidence" in obs["older_build_note"] and "allowed" in obs["older_build_note"]


def test_steps_of_this_build_resume_as_before(monkeypatch):
    monkeypatch.setattr(config, "BUILD", "1.0-20261029-1040")
    obs = remediation._prior_from({"kind": "heal", "session": 2, "trail": [OLD]})["observations"][0]
    assert "fix-upf-gateway-neighbor" in obs["already_tried"] and "tried_by_an_older_build" not in obs


def test_a_repair_tried_before_an_update_is_not_futile_after_it(monkeypatch):
    monkeypatch.setattr(remediation, "_REPEATS", {})
    monkeypatch.setattr(remediation, "_changed_since", lambda *a: "")
    fault, act = "fact:upf-gateway-neighbors", "fix-upf-gateway-neighbor"
    for _ in range(remediation.FUTILE_REPEATS):
        remediation.note_change(act, {}, fault)
    monkeypatch.setattr(config, "BUILD", "1.0-20261029-1040")
    monkeypatch.setattr(config, "_BUILD_SINCE", {"t": time.time() - 3600})      # the same build, running for an hour
    assert remediation.futile(act, {}, fault).startswith("FUTILE")
    monkeypatch.setattr(config, "BUILD", "1.0-20261029-1100")
    monkeypatch.setattr(config, "_BUILD_SINCE", {"t": time.time() + 1})        # updated after those tries
    assert remediation.futile(act, {}, fault) == ""
