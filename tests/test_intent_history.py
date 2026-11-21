# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A question about the past is answered from the master's record. Live 2026-10-31: 'what went wrong in the last hour,
and what did you fix?' read only today's facts, missed the five NAT outages the agents had fixed 15 minutes before and
called yesterday's event 'the last hour'. Every reading now carries the record (understand.history): each incident of
the last day with every occurrence and what fixed it, the agents' changes, and NOW."""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["AGENT_MEMORY_PATH"] = os.path.join(tempfile.mkdtemp(), "skillhub.db")

from master_agent import incidents, journal, understand  # noqa: E402

NOW = 1793425200.0          # 2026-10-31 05:40:00Z


def _record():
    occ = [(NOW - 960, NOW - 900), (NOW - 820, NOW - 757), (NOW - 645, NOW - 579), (NOW - 496, NOW - 460)]
    incidents._STATE.update(incidents={"host-ue-pool-nat": {
        "id": "INC-1503", "root": "host-ue-pool-nat", "agent": "infra-agent", "status": "resolved",
        "opened": NOW - 151, "closed": NOW - 129, "past": [{"opened": o, "closed": c} for o, c in occ], "events": []},
        "old-thing": {"id": "INC-1400", "root": "old-thing", "status": "resolved", "opened": NOW - 3 * 86400,
                      "closed": NOW - 3 * 86400 + 60, "past": []}}, seq=1503)
    incidents._LOADED["done"] = True
    journal._STATE.update(changes=[{"id": f"C02{39 + i}", "ts": c + 2, "by": "infra-agent", "action": "fix-ue-pool-nat",
                                    "target": "", "fault": "fact:host-ue-pool-nat"} for i, (_, c) in enumerate(occ)],
                          seq=242)
    journal._LOADED["done"] = True


def test_the_record_names_every_occurrence_and_what_fixed_it_and_now(monkeypatch):
    _record()
    monkeypatch.setattr(journal.time, "time", lambda: NOW)
    out = understand.history(NOW)["out"]
    assert out.startswith("NOW 2026-10-31 05:40:00Z")
    head = out.splitlines()[0]                                       # counted per window, not by the model
    assert "last 1 h: INC-1503 x5 (host-ue-pool-nat, fixed by ['fix-ue-pool-nat'])" in head
    assert "last 24 h: INC-1503 x5" in head
    line = next(l for l in out.splitlines() if l.startswith("- INC-1503"))
    assert "5 occurrence(s)" in line and "fixed by ['fix-ue-pool-nat'] (4 change(s))" in line
    assert "2026-10-31 05:37:29Z (2 min ago) -> 2026-10-31 05:37:51Z (lasted 22 s)" in line
    assert "2026-10-31 05:24:00Z (16 min ago)" in line                    # the age is stated: never computed by the model
    assert "INC-1400" not in out                                         # three days ago: outside the window
    assert "C0242" in out and "fix-ue-pool-nat" in out


def test_every_reading_carries_the_record_and_a_quiet_day_says_so(monkeypatch):
    _record()
    monkeypatch.setattr(understand.time, "time", lambda: NOW)   # "the last hour" is the record's hour, on any day
    monkeypatch.setattr(journal.time, "time", lambda: NOW)
    monkeypatch.setattr(understand, "site_map", lambda: None)
    monkeypatch.setattr(understand, "status_board", lambda by: {"tool": "status", "args": {}, "out": "ok"})
    monkeypatch.setattr(understand, "cards", lambda: {})
    steps = understand.seed_for("what went wrong in the last hour?", {})
    assert any(s["tool"] == "history" and "INC-1503" in s["out"] for s in steps)
    incidents._STATE.update(incidents={}); journal._STATE.update(changes=[])
    quiet = understand.history(NOW)["out"]
    assert "last 1 h: none | last 2 h: none | last 6 h: none | last 24 h: none" in quiet
    assert "INCIDENTS of the last 24 h (the master's record, newest first):\nnone" in quiet
