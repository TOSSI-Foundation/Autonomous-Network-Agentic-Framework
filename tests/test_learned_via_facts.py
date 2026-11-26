# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A fix learned under a FACT's name is found when the same broken fact comes back under a SIGNATURE's name. Live
2026-10-31, chaos test (the UE pool's NAT deleted twice): round 1 came in as fact:host-ue-pool-nat, was fixed in 32.7 s
(the model chose fix-ue-pool-nat) and learned it; round 2 came in as the signature host-ue-pool-nat-missing, looked
under that name only and asked the model again (42.9 s). The facts a signature is built on name themselves in its
evidence ('<fact> FAILED [...]'); the fix is taken only for the same object (the same pool)."""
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

FIX = [{"action": "fix-ue-pool-nat", "args": {}}]


def _ev(pool):
    return (f"host-ue-pool-nat FAILED [high, host iptables -t nat -S, scope POSTROUTING -s {pool}]: MASQUERADE for {pool} "
            "MISSING (internet egress dev enp179s0f1)")


def _learn(fact, pool, monkeypatch, worked=True):
    monkeypatch.setattr(memory, "_deployment", lambda: "eupf:af_xdp")
    memory.save_learned_runbook(fact, FIX, worked=worked,
                                context={"problem": {"fault": fact, "root": fact[5:], "evidence": [_ev(pool)]}})


def test_a_signature_finds_the_fix_learned_for_the_fact_it_is_built_on(monkeypatch):
    fact = f"fact:host-ue-pool-nat-{time.time_ns()}"
    _learn(fact, "172.250.0.0/16", monkeypatch)
    d = Diagnosis("host-ue-pool-nat-missing", "no NAT", 0.95, [_ev("172.250.0.0/16").replace("host-ue-pool-nat", fact[5:], 1)])
    key, lrb = remediation._learned_via_facts(d)
    assert key == fact and lrb["steps"] == FIX and lrb["trusted"]


def test_another_object_or_an_untrusted_fix_is_not_taken(monkeypatch):
    fact = f"fact:host-ue-pool-nat-{time.time_ns()}"
    _learn(fact, "172.250.0.0/16", monkeypatch)
    other = Diagnosis("host-ue-pool-nat-missing", "no NAT", 0.95, [_ev("172.251.0.0/16").replace("host-ue-pool-nat", fact[5:], 1)])
    assert remediation._learned_via_facts(other) is None                      # the ims pool is another object
    shaky = f"fact:host-ue-pool-nat-{time.time_ns()}"
    _learn(shaky, "172.250.0.0/16", monkeypatch)
    _learn(shaky, "172.250.0.0/16", monkeypatch, worked=False)               # score 0: not trusted
    d = Diagnosis("host-ue-pool-nat-missing", "no NAT", 0.95, [_ev("172.250.0.0/16").replace("host-ue-pool-nat", shaky[5:], 1)])
    assert remediation._learned_via_facts(d) is None


def test_a_fact_fault_keeps_its_own_lookup_and_text_that_is_not_a_failed_fact_is_ignored():
    assert remediation._learned_via_facts(Diagnosis("fact:host-ue-pool-nat", "x", 0.9, [_ev("172.250.0.0/16")])) is None
    assert remediation._learned_via_facts(Diagnosis("sig", "x", 0.9, ["the route looks odd", "", None])) is None
