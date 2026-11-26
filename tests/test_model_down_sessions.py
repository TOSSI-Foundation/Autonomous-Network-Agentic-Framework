# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A session in which the model server could not be reached is not an attempt at the fault (live 2026-11-02: the Mac's
model servers were down after a power cut; three's clock was 56 years behind; every repair session ended in 0.5 s with
"no parseable decision", 10 of them in 40 minutes, and the fault was held "awaiting operator" for hours):
  * the ReAct steps return model_down when every decision failed because the model was unreachable and nothing ran
  * the session driver neither counts, saves nor holds such a session, and the heal is not an escalation
Run:  python3 -m pytest tests/test_model_down_sessions.py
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
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"

from TossiANAF_core import memory, remediation  # noqa: E402
from TossiANAF_core.model import Diagnosis  # noqa: E402


class _Domain:
    name = "infra-agent-192-168-1-113"
    extra_primitives: dict = {}


def _diag() -> Diagnosis:
    return Diagnosis(fault_id="fact:known-good:timing:phc2sys-enp175s0f1", root_cause="phc2sys not locked",
                     confidence=0.95, evidence=["known-good:timing:phc2sys-enp175s0f1 FAILED [high] 56 years off"])


def test_no_decision_because_the_model_is_unreachable_is_model_down_not_exhausted(monkeypatch):
    def unreachable(ctx, domain, observations, similar, deep=False):
        remediation._MODEL_DOWN.set("LLMUnavailable: LLM http://100.95.194.6:8084/v1 unreachable (Connection refused)")
        return {}

    monkeypatch.setattr(remediation, "_react_decide", unreachable)
    tok = remediation._MODEL_DOWN.set("")
    try:
        out = remediation._react_steps(_diag(), _Domain(), False, None, False, True, "REMEDIATE", None, [],
                                       [], [], True, False, [], {}, time.time(), True)
    finally:
        remediation._MODEL_DOWN.reset(tok)
    assert out.model_down and not out.resolved and not out.exhausted
    assert "waiting for the model" in out.reason and "not counted" in out.reason
    assert out.operator_action == ""                                   # nothing goes to the operator


def test_an_unparseable_answer_from_a_reachable_model_still_ends_the_session(monkeypatch):
    monkeypatch.setattr(remediation, "_react_decide", lambda ctx, domain, observations, similar, deep=False: {})
    monkeypatch.setattr(remediation, "_react_conclude", lambda ctx, observations: "")
    monkeypatch.setattr(remediation.semantic, "remember_incident", lambda *a, **k: None)
    tok = remediation._MODEL_DOWN.set("")
    try:
        out = remediation._react_steps(_diag(), _Domain(), False, None, False, True, "REMEDIATE", None, [],
                                       [], [], True, False, [], {}, time.time(), True)
    finally:
        remediation._MODEL_DOWN.reset(tok)
    assert not out.model_down and out.exhausted                        # a real (failed) session, counted as before


def test_a_model_down_session_is_not_counted_saved_held_or_escalated(monkeypatch):
    remediation._EXHAUSTED.clear()
    remediation._NEEDS_OP.clear()
    saved = []
    monkeypatch.setattr(memory, "save_research", lambda *a, **k: saved.append((a, k)))
    monkeypatch.setattr(remediation, "_react_loop", lambda *a, **k: remediation._ReactOutcome(
        model_down=True, reason="waiting for the model (LLMUnavailable) — not counted as a session"))
    d = _diag()
    out = remediation._research(d, _Domain(), "heal", False, False, True)
    assert out.model_down and not saved                                 # the research stays at its session count
    assert remediation.exhausted_hold(d) == ""                          # no hold for the operator
    res = remediation._autonomous_heal(d, _Domain(), False)
    assert res.escalate is False and "waiting for the model" in res.reason
    remediation._EXHAUSTED.clear()


def test_a_hold_for_the_operator_made_by_another_agent_version_is_looked_at_again():
    """Live 2026-11-03: a 'needs you' made by the version that misread the phc2sys fact held it 6 h after the fixed
    version shipped (the new words came after the 600 characters the hold compares)."""
    from TossiANAF_core import config
    remediation._NEEDS_OP.clear()
    d = _diag()
    remediation._hold(d, None, "phc2sys misconfiguration")
    assert "held for the operator" in remediation.exhausted_hold(d)      # same version, same evidence: held
    remediation._NEEDS_OP[remediation._hold_key(d)] = {**remediation._NEEDS_OP[remediation._hold_key(d)],
                                                       "build": "1.0-older"}
    assert remediation.exhausted_hold(d) == ""                           # another version: looked at again
    remediation._NEEDS_OP[remediation._hold_key(d)] = {"t": time.time(), "sig": remediation._problem_sig(d.evidence),
                                                       "what": "a hold from before builds were kept"}
    assert remediation.exhausted_hold(d) == ""                           # no build recorded: looked at again
    assert config.BUILD is not None
    remediation._NEEDS_OP.clear()
