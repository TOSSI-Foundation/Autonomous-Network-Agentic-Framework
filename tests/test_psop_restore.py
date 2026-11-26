# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A finished repair run is never repeated; a run that declined without changing anything is asked again (live
2026-11-14: an old executor's refusal replayed after both master restarts and blocked the route repair)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import psop_driver  # noqa: E402


def test_a_resolved_or_acting_run_is_restored_and_a_declined_one_asked_again():
    done = {"completed": True, "outputs": {"resolved": True, "reason": "route set"}}
    acted = {"completed": True, "outputs": {"resolved": False, "reason": "applied set-upf-route; not verified yet",
                                            "actions": ["set-upf-route"]}}
    declined = {"completed": True, "outputs": {"resolved": False, "reason": "not acting: the service is delivered (...)"}}
    assert psop_driver.restorable(done) and psop_driver.restorable(acted)
    assert not psop_driver.restorable(declined)
    assert not psop_driver.restorable(None) and not psop_driver.restorable({"completed": False})
    assert not psop_driver.restorable({"completed": True, "error": "executor-restarted"})


def test_only_an_executor_that_changed_something_marks_a_failed_fix():
    from TossiANAF_core import remediation
    assert not remediation.handoff_acted(None)                                              # no answer
    assert not remediation.handoff_acted({"resolved": False, "reason": "not acting: the service is delivered"})
    assert not remediation.handoff_acted({"resolved": False, "steps": [{"ok": False, "detail": "refused: x"}]})
    assert remediation.handoff_acted({"resolved": False, "steps": [{"ok": True, "detail": "set-upf-route ok"}]})
    assert remediation.handoff_acted({"resolved": False, "steps": [{"ok": False, "detail": "route applied, routectl pending"}]})
