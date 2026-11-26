# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Learned fixes are not replayed on faith (operator 2026-10-17: "learned fixes are applied directly — how are we sure that is
the problem? if that info is stale after a month, and the fix does not fix it, or even corrupts something?").
  * a learned fix last verified more than LEARNED_MAX_AGE_D days ago is re-decided by the model (with it as a hint)
  * a replayed fix that breaks something healthy is rolled back, removed from memory for good, and escalated
Run:  python3 -m pytest tests/test_learned_fix_safety.py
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

from TossiANAF_core import config, memory, remediation  # noqa: E402
from TossiANAF_core.model import ActionResult, Diagnosis, Domain, Runbook, Signals, Step  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


def test_a_fix_last_verified_long_ago_is_re_decided_not_replayed():
    d = Diagnosis("fact:host-ue-pool-route", "x", 0.95, ["host-ue-pool-route FAILED [high, ip route]: x"])
    fresh = {"steps": [{"action": "fix-ue-pool-route", "args": {}}], "last_ok": time.time() - 3 * 86400}
    old = {**fresh, "last_ok": time.time() - (remediation.LEARNED_MAX_AGE_D + 5) * 86400}
    assert remediation._stale_learned(d, fresh) == ""
    why = remediation._stale_learned(d, old)
    assert "days ago" in why and "LLM re-decides" in why
    fid = "fact:test-age-" + str(int(time.time() * 1000))
    memory.save_learned_runbook(fid, [{"action": "rollout-restart", "args": {"deploy": "smf"}}], worked=True)
    assert abs(memory.get_learned_runbook(fid)["last_ok"] - time.time()) < 5          # when it last worked, verified


def test_a_replayed_fix_that_breaks_something_healthy_is_rolled_back_and_forgotten():
    ran, harmed, rolled = [], [], []
    dom = Domain(name="infra-agent", org="t", description="t", kpis=[],
                 extra_primitives={"fix-ue-pool-route": lambda a, z, d: ran.append(a) or ActionResult(True, "re-added", d)})
    d = Diagnosis("fact:host-ue-pool-route", "x", 0.95, ["host-ue-pool-route FAILED [high, ip route]: x"])
    rb = Runbook("fact:host-ue-pool-route", "learned-fix", "learned", "learned+verified",
                 [Step("fix-ue-pool-route", {}, "", "")], absolute=False)
    saved = (remediation.perceive, remediation._fact_cleared, remediation._harm, remediation._rollback,
             memory.harm_learned, remediation.memory.get_learned_runbook, config.report_action)
    s = Signals()
    s.facts = [fact("host-ue-pool-route", False, "infra", "route -> none"), fact("gnb-n2", True, "ran", "up")]
    remediation.perceive = lambda domain, deep=True: s
    remediation._fact_cleared = lambda fid, timeout_s=None, domain=None: True                  # its own fault cleared
    remediation._harm = lambda fid, domain, steps: "after the repair these were broken (ok before): ['hop:nat-out']"
    remediation._rollback = lambda diag, domain, entries, harm: rolled.append(harm) or {"summary": "nothing to roll back"}
    memory.harm_learned = lambda fid, steps, why, ctx=None: harmed.append((fid, why))
    remediation.memory.get_learned_runbook = lambda fid, **k: {"steps": [{"action": "fix-ue-pool-route", "args": {}}],
                                                               "proof": "learned+verified", "score": 2, "last_ok": time.time()}
    config.report_action = lambda *a, **k: None
    domain_rb = dict(dom.runbooks)
    try:
        res = remediation._remediate(d, dom, dry_run=False, runbook_only=False)
    finally:
        (remediation.perceive, remediation._fact_cleared, remediation._harm, remediation._rollback,
         memory.harm_learned, remediation.memory.get_learned_runbook, config.report_action) = saved
        dom.runbooks = domain_rb
    assert ran == [{}]                                                     # the learned fix did run
    assert not res.resolved and res.escalate and "harmed the stack" in res.reason
    assert rolled and harmed and harmed[0][0] == "fact:host-ue-pool-route"   # rolled back, removed from memory for good
