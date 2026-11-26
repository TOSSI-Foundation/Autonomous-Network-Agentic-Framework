# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The fast path (operator 2026-10-15: "tossi-anaf is very slow ... diagnoses unnecessary things ... rarely acts"), offline:
  1. a MEASURED cause is decided at once: typed CHANGE actions only (no read / lookup exploration), few steps
  2. a measured cause no typed action removes asks the operator ONCE, with the change to make ("needs you")
  3. no model time for a side issue (breaks no live service / core function) or a sibling of a measured cause
  4. measurements for the two faults the agents guessed at: the N4 relay's wrong recovery state (n4-relay), and a
     UE using a session the core released (du-ue session_released)
Run:  python3 -m pytest tests/test_fast_path.py
"""
from __future__ import annotations

import os
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

import TossiANAF_core  # noqa: E402

_EVENTS: list = []
_stub = SimpleNamespace(call=lambda agent, skill, params, timeout_s=0: _EVENTS.append((agent, skill, params)) or {"ok": True})
sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = _stub

from TossiANAF_core import causality, config, investigate, remediation  # noqa: E402
from TossiANAF_core.model import Diagnosis  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402

config.report_action = lambda *a, **k: None


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


def _names(tools):
    return [(t.get("function") or t).get("name") for t in tools]


def test_a_measured_cause_gets_typed_changes_only():
    prims = {**remediation.PRIMITIVES, "restart-upf-container": lambda *a: None}
    full = _names(remediation._react_tools(prims))
    fast = _names(remediation._react_tools(prims, change_only=True))
    assert {"kubectl", "sbi", "lookup"} <= set(full)
    assert not {"kubectl", "sbi", "lookup", "bessctl", "node", "host"} & set(fast)
    assert "restart-upf-container" in fast and "reregister-ue" in fast and fast[-1] == "conclude"


def test_a_measured_cause_no_action_removes_asks_the_operator_once():
    _EVENTS.clear()
    calls = []
    real = config.report_action
    config.report_action = lambda kind, agent, text, extra=None: calls.append((kind, text, extra or {}))
    try:
        dom = SimpleNamespace(name="infra-agent", extra_primitives={})
        out = remediation._ReactOutcome(exhausted=True, reason="set upf2's pfcp-agent image to the primary's",
                                        operator_action="set the pfcp-agent image of aether-upf2/upf-0 to rel-2.2.0")
        ctx = Diagnosis("fact:n4-accept:aether-upf2/upf-0", "x", 0.9, ["x"], [])
        r, bg = remediation._after_session(ctx, dom, "heal", False, True, "k1", "REMEDIATE", None, 0, out)
        assert r.reason.startswith("needs the operator") and not bg
        assert calls and calls[-1][0] == "escalate" and calls[-1][2].get("needs_operator")
        assert any(e[1] == "incident-event" and e[2]["kind"] == "needs-operator" for e in _EVENTS)
        calls.clear()
        remediation._after_session(ctx, dom, "heal", False, True, "k1", "REMEDIATE", None, 0, out)
        assert not calls                                    # once (renewed hourly), not every session
    finally:
        config.report_action = real


def test_the_master_shows_needs_you_with_the_change():
    from master_agent import incidents
    incidents._STATE["incidents"] = {}
    incidents._save = lambda: None
    incidents._load = lambda: None
    r = incidents.event({"root": "n4-accept:aether-upf2/upf-0", "kind": "needs-operator", "from": "infra-agent",
                         "detail": "set the pfcp-agent image to rel-2.2.0"})
    inc = next(iter(incidents._STATE["incidents"].values()))
    assert r["status"] == "needs you" and "rel-2.2.0" in inc["operator_action"]


def test_no_model_time_for_a_side_issue_or_a_sibling_of_a_measured_cause():
    gnb = fact("gnb-n2", True, "ran", "1 gNB")
    side = fact("upf-pipeline-config:aether-upf2/upf-0", False, "upf", "drift on an idle UPF", upf="aether-upf2/upf-0")
    assert "side issue" in investigate._not_worth_the_model([gnb, side], side["id"], {})
    sess = fact("bess-session:192.168.100.45", False, "upf", "deleted", cause_measured=True, flushed_at=1.0,
                upf="upf-0")
    drops = fact("bess-drops", False, "upf", "dropped", orphan_ues=["192.168.100.45"], upf="upf-0")
    ul = fact("bess-uplink:192.168.100.45", False, "upf", "dropped", upf="upf-0")
    facts = [gnb, sess, drops, ul]
    why = investigate._not_worth_the_model(facts, "bess-drops", {})
    assert "measured" in why or "side issue" in why
    assert investigate._not_worth_the_model(facts, "bess-session:192.168.100.45", {}) == "" or \
        "side issue" not in investigate._not_worth_the_model(facts, "bess-session:192.168.100.45", {})


def test_the_n4_relay_holding_a_wrong_recovery_state_is_measured():
    from infra_agent import domain as infra
    n4 = fact("n4-association-stable", False, "cp", "re-associating", targets=["10.43.226.52"], recovery_changed=3)
    prim = fact("n4-accept", True, "upf", "accepted at 13:34:33", upf="upf-0", node="10.43.226.52",
                addresses=["10.42.0.126", "10.43.226.52"])
    out = infra._n4_relay([n4, prim])
    assert out and out[0]["id"] == "n4-relay" and out[0].get("cause_measured") and out[0]["relay"] == "upf-adapter"
    assert causality._explains(out[0], n4)
    # the UPF really restarted: the changed timestamp is right, nothing to blame on the relay
    import time as _t
    assert not infra._n4_relay([n4, prim, fact("restart:pfcp-agent", False, "upf", "restarted just now",
                                                 finished_at=_t.time() - 20)])
    # ... but the loop going on long after that restart is the relay again (live 2026-10-15 14:24)
    assert infra._n4_relay([n4, prim, fact("restart:pfcp-agent", False, "upf", "restarted 5 min ago",
                                           finished_at=_t.time() - 300)])
    # not changed often enough / another UPF
    assert not infra._n4_relay([{**n4, "recovery_changed": 1}, prim])
    assert not infra._n4_relay([{**n4, "targets": ["10.43.92.141"]}, prim])


def test_a_ue_using_a_session_the_core_released_is_measured():
    from du_agent import domain as du
    real = du._core_sessions
    try:
        du._core_sessions = lambda: ["192.168.100.2"]
        a = du._released_attrs("PDU Session Establishment successful. IP: 192.168.100.45")
        assert a == {"ue_ip": "192.168.100.45", "cause_measured": True, "session_released": True}
        assert "released" in du._released_note(a)
        du._core_sessions = lambda: ["192.168.100.45"]
        assert du._released_attrs("IP: 192.168.100.45") == {"ue_ip": "192.168.100.45"}
        du._core_sessions = lambda: None                     # the core's view unknown: no claim
        assert du._released_attrs("IP: 192.168.100.45") == {"ue_ip": "192.168.100.45"}
    finally:
        du._core_sessions = real


def test_the_smf_session_view_comes_from_its_own_store():
    from tossicore_cp_agent import domain as cp, live as cplive
    real = cplive._pools
    cplive._pools = lambda: {"internet": ["192.168.100.0/24"]}
    try:
        stale = fact("smf-sessions", None, "cp", "SMF log shows 1 active session(s) but the SMF reports 2")
        s = SimpleNamespace(probes={"smf_store": [
            {"supi": "imsi-001010000000002", "pdu": 1, "dnn": "internet", "ip": "192.168.100.2", "state": 2},
            {"supi": "imsi-001010000000001", "pdu": 1, "dnn": "internet", "ip": "0.0.0.0", "state": 0},
            {"supi": "imsi-001010000000001", "pdu": 1, "dnn": "internet", "ip": "192.168.100.4", "state": 0}]})
        out = cp._store_sessions(s, [stale])
        f = next(x for x in out if x["id"] == "smf-sessions")
        assert f["status"] == "ok" and f["ue_ips"] == ["192.168.100.2"] and f["list"][0]["imsi"] == "001010000000002"
        assert cp._store_sessions(SimpleNamespace(probes={}), [stale]) == [stale]     # store unreadable: unchanged
    finally:
        cplive._pools = real


def test_a_repair_acts_on_the_instance_the_fault_names():
    """Live 2026-10-15: upf2's fault -> restart-upf-container {container: pfcp-agent} (no upf) -> the PRIMARY restarted."""
    root = fact("n4-accept:aether-upf2/upf-0", False, "upf", "refuses", upf="aether-upf2/upf-0")
    args, note = remediation._bind_instance("restart-upf-container", {"container": "pfcp-agent"}, root)
    assert args == {"container": "pfcp-agent", "upf": "aether-upf2/upf-0"} and not note
    args, note = remediation._bind_instance("restart-upf-container", {"container": "pfcp-agent", "upf": "aether-5gc/upf-0"},
                                            root)
    assert note.startswith("REFUSED")
    same, note = remediation._bind_instance("restart-upf-container", {"container": "pfcp-agent", "upf": "aether-upf2/upf-0"},
                                            root)
    assert not note
    # a fault about no instance, or an action that takes none: unchanged
    a = {"deploy": "upf-adapter"}
    assert remediation._bind_instance("rollout-restart", a, root) == (a, "")
    assert remediation._bind_instance("restart-upf-container", {"container": "bessd"}, fact("x", False, "upf", "e")) == (
        {"container": "bessd"}, "")
