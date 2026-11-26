# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Operator 2026-10-17: act at once on a MEASURED config drift that breaks a RAN function, instead of the gate's 120 s hold
(live: a DU's PLMN drift waited 84 s of a 109 s fix — the soft UE could not even try on a cell that was off air).
Run:  python3 -m pytest tests/test_config_drift_gate.py
"""
from __future__ import annotations

import os
import sys
import time
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")

from TossiANAF_core import actgate  # noqa: E402

NOW = time.time()


def _facts(failing=("du-f1c:ocudu-du-2",), measured=True):
    return [{"id": "config-change:ocudu-du-2", "status": "fail", "cause_measured": measured, "failing": list(failing),
             "evidence": "cell_cfg.plmn: 00101 -> 00102"},
            {"id": "du-f1c:ocudu-du-2", "status": "fail", "first_failed_at": NOW - 20},     # broken 20 s, not 120 s
            {"id": "gnb-n2", "status": "ok"}]


def _diag():
    return types.SimpleNamespace(fault_id="fact:config-change:ocudu-du-2", evidence=[], rca_struct={})


def test_a_measured_drift_that_breaks_a_ran_function_is_repaired_at_once(monkeypatch):
    monkeypatch.setattr(actgate, "_all_facts", lambda: [])
    assert actgate.check(_diag(), _facts()) == ""


def test_the_hold_stays_for_a_drift_that_breaks_nothing_named_or_is_not_measured(monkeypatch):
    monkeypatch.setattr(actgate, "_all_facts", lambda: [])
    assert "not acted on" in actgate.check(_diag(), _facts(failing=()))
    assert "not acted on" in actgate.check(_diag(), _facts(measured=False))
