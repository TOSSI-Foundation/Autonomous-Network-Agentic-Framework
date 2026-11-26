# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A DU whose radio is off on purpose is not a fault (live 2026-10-21: the soft UE scaled to 0 left kpi:cells_on_air=0
failing and the DU agent 'saw a problem' that was the operator's intent), and a metric is never a live object an intent
can name (live 2026-10-21: "change our DU to split 7.2" became "switch du_cpu_percent to preset ofh-liteon").
"""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))

from du_agent import domain as du  # noqa: E402
from master_agent import understand as u  # noqa: E402
from TossiANAF_core import ocudu  # noqa: E402


class D:
    def __init__(self, name):
        self.name = name

    def snap(self):
        return {"state": {"last_msg": 1.0}, "cells": {}}


def _setup(monkeypatch, ue_replicas: int):
    monkeypatch.setattr(du, "instances", lambda: [D("ocudu-du")])
    monkeypatch.setattr(du, "_all_cells", lambda: {})
    monkeypatch.setattr(du, "_CYCLE", {"ocudu-du": {"name": "ocudu-du", "peers": ["ocudu-ue"],
                                                    "snap": {"cells": {}, "state": {"last_msg": 1.0}}}})
    monkeypatch.setattr(ocudu, "deploy_state", lambda name: {"admin_down": ue_replicas == 0, "ready": ue_replicas})


def test_no_cell_is_expected_while_the_radio_is_off_on_purpose(monkeypatch):
    _setup(monkeypatch, 0)
    k = du.cells_on_air()
    assert k.healthy is None and "stopped on purpose" in k.detail          # no verdict: not a fact, not a fault


def test_no_cell_with_the_radio_running_is_a_fault(monkeypatch):
    _setup(monkeypatch, 1)
    k = du.cells_on_air()
    assert k.healthy is False and k.value == 0.0


def test_a_metric_is_never_a_live_object():
    objs = u.objects_of({"du": [{"id": "kpi:du_cpu_percent", "status": "ok"},
                                {"id": "du-split:ocudu-du", "status": "ok", "du": "ocudu-du"}]})
    assert "du_cpu_percent" not in objs and "ocudu-du" in objs
