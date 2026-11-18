# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The portal's problem view (operator 2026-10-17: "I can't see what the problem is, what my agent is doing, how it is fixing,
whether it is fixed — just the same logs"): every agent report that names its problem becomes a step of that problem —
detected -> diagnosed (how) -> fixed (which action, chosen how) -> verified -> learned — with the time each took.
Run:  python3 -m pytest tests/test_problems_view.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

from master_agent import incidents  # noqa: E402


def _reset():
    incidents._STATE.update(incidents={}, leases={}, settle={}, lease=None, last_change=0.0, seq=0)
    incidents._LOADED["done"] = True


def test_a_route_the_sentinel_fixed_reads_as_one_clear_problem():
    _reset()
    root, ev = "host-upf-route-n3", "host routes UPF n3 192.168.252.3 via 192.168.1.1 dev eno1 — connected route missing"
    rep = lambda kind, **k: incidents.attach({"kind": kind, "agent": "infra-agent", "root": root,   # noqa: E731
                                              "fault_id": f"fact:{root}", **k})
    rep("detected", method="causal-measured", lane="sentinel", evidence=f"{root} FAILED [high]: {ev}")
    rep("execute", action="fix-upf-subnet-route", source="llm", ok=True,
        detail="fix-upf-subnet-route -> ok=True: ip route replace 192.168.252.0/24 dev access")
    rep("auto-heal", resolved=True, detail="resolved after fix-upf-subnet-route")
    incidents.update({}, {root: {"id": root, "status": "ok", "owner": "infra"}}, {})             # the judge: cleared
    rep("learned", detail="fix-upf-subnet-route stored")
    rep("research", detail="noise")
    [p] = incidents.problems({root: {"id": root, "status": "ok"}})
    assert p["status"] == "fixed" and p["owner"] in ("", "infra") and ev in p["problem"]
    st = p["steps"]
    assert st["detected"]["lane"] == "sentinel" and st["diagnosed"]["how"] == "measured directly"
    assert st["fixed"]["action"] == "fix-upf-subnet-route" and st["fixed"]["how"] == "LLM"
    assert st["verified"] and st["learned"] and p["time_to_fix_s"] is not None and p["attempts"] == 1


def test_open_problems_say_where_they_are_and_what_needs_you():
    _reset()
    incidents.attach({"kind": "detected", "agent": "du-agent", "root": "du-ue:ocudu-ue", "method": "causal",
                      "evidence": "du-ue:ocudu-ue FAILED: no PDU session"})
    assert incidents.problems()[0]["status"] == "diagnosing"
    incidents.attach({"kind": "execute", "agent": "infra-agent", "root": "du-ue:ocudu-ue", "action": "restart-radio",
                      "source": "learned", "ok": True})
    p = incidents.problems()[0]
    assert p["status"] == "fixing" and p["steps"]["fixed"]["how"] == "learned fix"
    incidents.attach({"kind": "escalate", "agent": "du-agent", "root": "du-ue:ocudu-ue",
                      "detail": "needs you — restart the radio by hand"})
    p = incidents.problems()[0]
    assert p["status"] == "needs-you" and "by hand" in p["needs"]
    incidents.attach({"kind": "learned", "agent": "x", "root": "never-seen"})          # no problem of its own: dropped
    assert all(x["root"] != "never-seen" for x in incidents.problems())


def test_a_fixed_problem_keeps_what_failed_not_the_healthy_reading():
    """Live 2026-10-17: a sentinel replay reported its fix before any detection reached the master, and the fixed NAT
    problem was titled with the fact's CURRENT evidence — "MASQUERADE ... present"."""
    _reset()
    root = "host-ue-pool-nat"
    incidents.attach({"kind": "execute", "agent": "infra-agent", "root": root, "action": "fix-ue-pool-nat",
                      "source": "learned", "ok": True,
                      "evidence": f"{root} FAILED [high]: MASQUERADE for 192.168.100.0/24 MISSING (internet egress dev eno1)"})
    healthy = {root: {"id": root, "status": "ok", "evidence": "MASQUERADE for 192.168.100.0/24 present"}}
    [p] = incidents.problems(healthy)
    assert "MISSING" in p["title"] and "present" not in p["problem"]
    _reset()
    incidents.attach({"kind": "execute", "agent": "infra-agent", "root": root, "action": "fix-ue-pool-nat", "ok": True})
    [p] = incidents.problems(healthy)                     # nothing failing was recorded: never the healthy reading
    assert "present" not in p["title"] and incidents._root_words(root) in p["title"]       # in words, not the id


def test_the_same_problem_back_is_the_same_incident_counted():
    """Operator 2026-10-29: "if same problem coming why not give them same tag?" — the same root failing again within a
    day reopens its incident (same number, occurrence 2) with this occurrence's own steps; after a day, a new one."""
    from master_agent import incidents
    incidents._STATE.update(incidents={}, leases={}, settle={}, lease=None, last_change=0.0, seq=0)
    incidents._LOADED["done"] = True
    a = incidents._incident("nf-ready:udr", "cp", "tossicore-cp-agent")
    incidents._event(a, "fixed", "tossicore-cp-agent", "rollout-restart udr")
    a["status"], a["closed"] = "resolved", incidents.time.time()
    b = incidents._incident("nf-ready:udr", "cp", "tossicore-cp-agent")
    assert b["id"] == a["id"] and b["status"] == "open" and len(b["past"]) == 1
    assert [e["kind"] for e in b["events"]] == ["reopened"]                     # the old fix is not this one's
    [p] = incidents.problems({}, by_agent={})
    assert p["occurrences"] == 2 and p["steps"]["fixed"] is None and p["timeline"][0]["title"] == "Back again"
    b["status"], b["closed"] = "resolved", incidents.time.time() - incidents.REOPEN_S - 60
    c = incidents._incident("nf-ready:udr", "cp", "tossicore-cp-agent")
    assert c["id"] != a["id"] and not c["past"]
