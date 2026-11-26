# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The NMS Learned fixes page's list (memory.list_learned): one row per fix that worked at least once — its general form
when there is one — with how often it was used and worked, when it last worked and the diagnosis it was learned on.
(Live 2026-11-01: the page showed 0 while the agents held 12 verified fixes: the NMS had a placeholder.)
Run:  python3 -m pytest tests/test_learned_list.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")

from TossiANAF_core import memory  # noqa: E402

STEP = json.dumps([{"action": "fix-n3-route", "args": {}}])


def _row(ts, fault, worked, ctx=""):
    con = memory._learned_db()
    con.execute("INSERT INTO learned(ts, fault, steps, worked, proof, context) VALUES(?,?,?,?,?,?)",
                (ts, fault, STEP, worked, "learned+verified", ctx))
    con.commit()
    con.close()


def test_one_row_per_fix_with_its_record():
    old_style = str({"problem": str({"root": "n3-route:192.168.252.3@three"}),
                     "diagnosis": str({"status": "proven", "cause": "this server routes the UPF's N3 the wrong way"}),
                     "server": "192-168-1-113"})                    # older rows: Python dicts as text
    for ts, w in ((100, 1), (200, 1), (300, 0)):
        _row(ts, "infra-agent|fact:n3-route:192.168.252.3@three", w, old_style)
        _row(ts, "infra-agent|fact:n3-route:*", w, old_style)
    _row(400, "infra-agent|fact:host-ue-pool-nat", 1, json.dumps({"diagnosis": {"cause": "MASQUERADE missing"}}))
    _row(500, "infra-agent|fact:host-ue-pool-nat", memory.HARM)
    _row(600, "infra-agent|fact:pods-not-unhealthy", 0)            # never worked: not a learned fix
    rows = memory.list_learned()
    assert [r["fault"] for r in rows] == ["host-ue-pool-nat", "n3-route:*"]          # newest success first
    nat, route = rows
    assert nat["uses"] == 2 and nat["worked"] == 1 and nat["harmful"] == 1 and nat["success"] == 50
    assert nat["cause"] == "MASQUERADE missing" and nat["agent"] == "infra-agent"
    assert route["uses"] == 3 and route["worked"] == 2 and route["success"] == 67 and route["last_ok"] == 200
    assert route["fix"] == ["fix-n3-route"] and route["server"] == "192-168-1-113"
    assert route["cause"].startswith("this server routes") and route["root"].startswith("n3-route:")
