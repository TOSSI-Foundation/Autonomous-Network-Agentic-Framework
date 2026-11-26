# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Addition #5 B — replay every recorded incident: the facts the master had while a real problem was failing must still
lead causality to the same roots, and the root must still explain the same failures. A change that reads a real outage
differently fails here, not in the next outage. A case whose recorded reading was WRONG is corrected by hand: edit its
"expected" and say why in "expected_why".

Add cases from a running TossiANAF (every closed incident is kept on the master's state volume, in cases/):
    kubectl -n <tossianaf namespace> cp <master pod>:<state dir>/cases tests/replay_cases
Run:  python3 -m pytest tests/test_replay_cases.py
"""
from __future__ import annotations

import glob
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from master_agent import cases  # noqa: E402

FILES = sorted(glob.glob(os.path.join(os.path.dirname(__file__), "replay_cases", "*.json")))


@pytest.mark.parametrize("path", FILES, ids=[os.path.basename(p) for p in FILES])
def test_a_recorded_incident_is_still_read_the_same(path):
    c = json.load(open(path))
    now = cases._expected(c["facts"], c["snapshot_at"], c["root"])
    want = c["expected"]
    why = f"{c['id']} ({c['root']}, {c.get('took_s')} s): {c.get('expected_why') or 'as recorded live'}"
    assert now["root_is_root"] == want["root_is_root"], why
    assert sorted(now["roots"]) == sorted(want["roots"]), why
    assert now["explains"] == want["explains"] and now["explained_by"] == want["explained_by"], why
