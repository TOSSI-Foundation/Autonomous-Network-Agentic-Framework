# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The stack's pods after a restart are the pods that RUN it. Live 2026-10-31 (server three rebooted): the cell was back on
air in 8.5 min, but five CU pods evicted for DiskPressure days earlier (an old ReplicaSet, phase Failed) were counted as
'not running', so the recovery could never be reported done. A controller's pod that ended is a record — its controller
runs the replacement; a bare pod that failed has no replacement and still counts."""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def _pod(name, phase, ready, owner=True, reason=None):
    return {"metadata": {"name": name, **({"ownerReferences": [{"kind": "ReplicaSet"}]} if owner else {})},
            "status": {"phase": phase, **({"reason": reason} if reason else {}),
                       "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
                       "containerStatuses": []}}


def test_an_evicted_controller_pod_is_a_record_and_a_bare_failed_pod_still_counts(monkeypatch):
    from infra_agent import domain
    from TossiANAF_core.change.adapters import helm
    pods = [_pod("ocudu-cu-659dffc859-7lm62", "Failed", False, reason="Evicted"),
            _pod("ocudu-cu-745bfbf8cf-5wmrl", "Running", True),
            _pod("debug-shell", "Failed", False, owner=False)]
    monkeypatch.setenv("TOSSIANAF_NAMESPACES", "ocudu")
    monkeypatch.setattr(helm.Host, "kubectl", lambda self, args, timeout=30: (0, json.dumps({"items": pods})))
    names = {p["name"]: p for p in domain._stack_pods()}
    assert "ocudu-cu-659dffc859-7lm62" not in names                       # evicted days ago: its replacement runs
    assert names["ocudu-cu-745bfbf8cf-5wmrl"]["ready"] is True
    assert names["debug-shell"]["ready"] is False                         # nothing will replace it: still counted
