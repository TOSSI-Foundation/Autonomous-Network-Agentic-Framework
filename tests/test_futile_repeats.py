# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A fix that does not hold is not repeated, and the core's refusal of a UE's session is the cause of its soft UE's missing
session (live 2026-10-16, after an approved pfcp-agent restart): the pfcp-agent held no association with the upf-adapter,
the SMF logged "PFCP Session Establishment rejected with cause [72]" for 11 attempts — read by no agent — and the DU
agent restarted the radio 14 times in 65 min. The operator's rule (restart the upf-adapter) fired only when the SMF's
wording changed, 80 min in; a radio restart 3 min after it was then credited with the UE's recovery.
  * the SMF's PFCP rejection is a failed PDU session, its TS 29.244 cause named — and the operator's rule fires on it
  * the core's refusal explains the soft UE that reached the cell but got no session (matched by IMSI)
  * the same change for the same fault runs at most twice in 30 min, by any path
  * a fix is neither credited nor blamed while another fault's repair changed the stack in the same window
Run:  python3 -m pytest tests/test_futile_repeats.py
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

from TossiANAF_core import actgate, causality, config, remediation  # noqa: E402
from TossiANAF_core.model import ActionResult, Diagnosis, Signals  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402

IMSI = "001010000000001"


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


def _smf_reject(at: float) -> str:
    ts = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(at)) + ".841Z"
    return (f"{ts}\tERROR\tadapter/adapter.go:321\tPFCP Session Establishment rejected with cause [72]\t"
            f'{{"component": "SMF", "category": "PFCP", "uuid": "urn:uuid:0f5332c1", "id": "imsi-{IMSI}", "pduid": 1}}')


def test_the_smf_s_pfcp_rejection_is_a_failed_session_and_the_operator_rule_fires_on_it():
    from TossiANAF_core import gnb_state
    from TossiANAF_core.livelog import Source
    from tossicore_cp_agent import domain as cp
    from tossicore_cp_agent import live
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    live.tools.configmap_data = lambda name: None
    live._CONFIGURED.update(t=0.0, imsis=None)
    live._device_group_imsis = lambda: None
    gnb_state.truth_connected, gnb_state.connected_gnbs = (lambda: True), (lambda: [])
    now = time.time()
    live._smf(live.SOURCES["smf"], now, _smf_reject(now))
    pdu = {x["id"]: x for x in live.facts()}[f"pdu:{IMSI}"]
    assert pdu["status"] == "fail"
    assert "rejected with cause [72]" in pdu["cause"] and "No established PFCP Association" in pdu["cause"]

    s = Signals()
    s.facts = [fact("gnb-n2", True, "ran", "gNB connected"), pdu]
    sig = next(f for f in cp.DOMAIN.ontology if f.id == "smf-upf-not-associated")
    assert sig.detector(s).score >= 0.9                                       # the CP agent names it
    from infra_agent import domain as infra
    real = infra._adapter_started
    infra._adapter_started = lambda: now - 3600                               # the adapter predates the UPF restart
    try:
        assert infra._upf_not_associated(s).score == 0.95                     # the executor's operator rule fires
    finally:
        infra._adapter_started = real


def test_the_core_s_refusal_is_the_cause_of_the_soft_ue_without_a_session():
    du_ue = fact("du-ue:ocudu-ue", False, "du", "no PDU session 300s after the soft UE started (last step: RRC Connected)",
                 no_session=True, rrc_connected=True, imsi=IMSI, du="ocudu-du", ue="ocudu-ue")
    pdu = fact(f"pdu:{IMSI}", False, "cp", "PDU session establishment FAILED: PFCP Session Establishment rejected "
               "with cause [72]", cause="rejected with cause [72]")
    assert causality._explains(pdu, du_ue)
    assert not causality._explains(fact("pdu:001010000000002", False, "cp", "failed"), du_ue)        # another UE
    assert not causality._explains(pdu, {**du_ue, "rrc_connected": False})    # never reached the cell: the radio's
    assert not causality._explains({**pdu, "status": "ok"}, du_ue)
    roots = [r["fact"]["id"] for r in causality.analyze([dict(pdu), dict(du_ue)])["roots"]]
    assert roots == [f"pdu:{IMSI}"]                                           # the DU agent's repair is not a root


def test_a_soft_ue_without_a_session_says_who_it_is_and_how_far_it_got():
    from du_agent import domain as du
    ev = [("2026-10-16T07:02:40Z", "Attaching UE"), ("2026-10-16T07:02:44Z", "Random Access Complete"),
          ("2026-10-16T07:02:45Z", "RRC Connected")]
    c = {"name": "ocudu-du", "ues": [{"name": "ocudu-ue", "pod": "ocudu-ue-1", "age": 300, "probe": None, "imsi": IMSI,
                                      "events": ev, "stuck": 0, "desync": 0, "desync_line": "", "log_from": ev[0][0]}]}
    f = du._ue_facts(c)[0]
    assert f["status"] == "fail" and f["imsi"] == IMSI and f["no_session"] and f["rrc_connected"]


def test_the_same_change_for_the_same_fault_runs_at_most_twice_in_the_window():
    said = []
    real = config.report_action
    config.report_action = lambda *a, **k: said.append(a)
    remediation._REPEATS.clear(); remediation._FUTILE_SAID.clear()
    try:
        radio, fault = {"du": "ocudu-du", "reason": "soft UE has no session"}, "fact:du-ue:ocudu-ue"
        assert remediation.futile("restart-radio", radio, fault) == ""
        remediation.note_change("restart-radio", radio, fault)
        assert remediation.futile("restart-radio", radio, fault) == ""
        remediation.note_change("restart-radio", {**radio, "reason": "worded differently"}, fault)   # the same change
        why = remediation.futile("restart-radio", radio, fault, "du-agent")
        assert why.startswith("FUTILE") and "2 times" in why and "lies elsewhere" in why
        assert said and said[0][0] == "futile" and said[0][1] == "du-agent"   # reported, once
        remediation.futile("restart-radio", radio, fault, "du-agent")
        assert len(said) == 1
        assert remediation.futile("restart-radio", {"du": "ocudu-du-2"}, "fact:du-ue:ocudu-ue-2") == ""  # another fault
        assert remediation.futile("rollout-restart", {"deploy": "upf-adapter"}, fault) == ""               # another change
        for k in list(remediation._REPEATS):                                 # the window passes
            remediation._REPEATS[k] = remediation._REPEATS[k] - remediation.FUTILE_WINDOW_S
        assert remediation.futile("restart-radio", radio, fault) == ""
    finally:
        config.report_action = real
        remediation._REPEATS.clear(); remediation._FUTILE_SAID.clear()


def test_the_model_s_third_try_of_a_change_that_did_not_hold_is_refused():
    from infra_agent import domain as infra
    ran = []
    prims = {"rollout-restart": lambda a, z, d: ran.append(a) or ActionResult(True, "restarted")}
    d = Diagnosis("fact:pdu:001010000000001", "x", 0.9, ["e"])
    frozen, config.ACTIONS_FROZEN = config.ACTIONS_FROZEN, False
    real = config.report_action
    config.report_action = lambda *a, **k: None
    remediation._REPEATS.clear(); remediation._TARGET_LAST.clear()
    try:
        for _ in range(2):
            ok, _out = remediation._apply_action({"tool": "rollout-restart", "args": {"deploy": "smf"}}, d, infra.DOMAIN,
                                                 prims, dry_run=False)
            assert ok
            remediation._TARGET_LAST.clear()                                  # (the 10-min target cooldown aside)
        ok, out = remediation._apply_action({"tool": "rollout-restart", "args": {"deploy": "smf"}}, d, infra.DOMAIN,
                                            prims, dry_run=False)
        assert not ok and "FUTILE" in out and "OTHER agents" in out and len(ran) == 2
        ok, _out = remediation._apply_action({"tool": "rollout-restart", "args": {"deploy": "smf"}}, d, infra.DOMAIN,
                                             prims, dry_run=False, operator_authorized=True)
        assert ok and len(ran) == 3                                           # the operator's own request still runs
    finally:
        config.ACTIONS_FROZEN = frozen
        config.report_action = real
        remediation._REPEATS.clear(); remediation._TARGET_LAST.clear()


def test_a_fix_is_neither_credited_nor_blamed_while_another_repair_changed_the_stack():
    now = time.time()
    actgate._load()
    saved = list(actgate.LEDGER)
    actgate.LEDGER[:] = [{"t": now - 140, "agent": "du-agent", "action": "restart-radio", "target": "",
                          "fault": "fact:du-ue:ocudu-ue-2"}]
    adapter = {"t": now - 340, "agent": "infra-agent", "action": "rollout-restart", "target": "deploy/upf-adapter",
               "fault": "smf-upf-not-associated"}
    actgate._peer.update(t=now, acts=[adapter])
    try:
        blur = remediation.confounded("fact:du-ue:ocudu-ue-2")
        assert "infra-agent made rollout-restart deploy/upf-adapter" in blur and "smf-upf-not-associated" in blur
        actgate._peer.update(t=now, acts=[{**adapter, "t": now - 900}])          # long before our change: ours alone
        assert remediation.confounded("fact:du-ue:ocudu-ue-2") == ""
        assert remediation.confounded("fact:never-acted-on") == ""

        actgate._peer.update(t=now, acts=[adapter])
        from TossiANAF_core import memory
        stored, real = [], (memory.save_learned_runbook, remediation._harm, remediation.fix_context)
        memory.save_learned_runbook = lambda *a, **k: stored.append(a) or True
        remediation._harm = lambda *a, **k: ""
        remediation.fix_context = lambda *a, **k: {}
        try:
            trail = [{"action": {"tool": "restart-radio", "args": {"du": "ocudu-du-2"}}, "ok": True, "detail": "restarted"}]
            from du_agent import domain as du
            assert remediation._learn_fix(Diagnosis("fact:du-ue:ocudu-ue-2", "x", 0.9, ["e"]), du.DOMAIN, trail) == ""
            assert stored == []                                                  # not learned as the fix
        finally:
            memory.save_learned_runbook, remediation._harm, remediation.fix_context = real
    finally:
        actgate.LEDGER[:] = saved
        actgate._peer.update(t=0.0, acts=[])


def test_a_fix_that_did_not_hold_may_run_again_once_the_stack_changed_under_it():
    """Live 2026-10-17: two radio restarts failed while N4 was broken; the adapter restart fixed N4 at 02:08, and the third
    radio restart — the one that would work — was refused as futile."""
    real = config.report_action
    config.report_action = lambda *a, **k: None
    remediation._REPEATS.clear(); remediation._FUTILE_SAID.clear()
    actgate._load()
    saved = list(actgate.LEDGER)
    radio, fault = {"du": "ocudu-du"}, "fact:du-ue:ocudu-ue"
    try:
        actgate.LEDGER[:] = []
        remediation.note_change("restart-radio", radio, fault)
        remediation.note_change("restart-radio", radio, fault)
        assert remediation.futile("restart-radio", radio, fault).startswith("FUTILE")       # nothing changed since
        actgate.LEDGER.append({"t": time.time() + 1, "agent": "infra-agent", "action": "rollout-restart",
                               "target": "deploy/upf-adapter", "fault": "smf-upf-not-associated"})
        assert remediation.futile("restart-radio", radio, fault) == ""                       # N4 fixed since: try again
    finally:
        actgate.LEDGER[:] = saved
        config.report_action = real
        remediation._REPEATS.clear(); remediation._FUTILE_SAID.clear()


def test_the_same_action_under_another_fault_label_does_not_reopen_it(monkeypatch):
    """2026-10-20: restart-radio ran 5x in 30 min on three's DU — 2x for fact:du-radio, 1x for
    soft-ue-session-released, then 2x more for fact:du-radio: the guard read its own third restart (another label) as
    'the stack changed since the last try'. The same action is not a change under itself, and is capped per agent."""
    remediation._REPEATS.clear()
    remediation._FUTILE_SAID.clear()
    acts = []
    monkeypatch.setattr(actgate, "own_actions", lambda: acts)
    monkeypatch.setattr(actgate, "_published_actions", lambda: [])
    now = time.time()
    for i, (fault, args) in enumerate((("fact:du-radio:ocudu-du", {"du": "ocudu-du"}),
                                       ("fact:du-radio:ocudu-du", {"du": "ocudu-du"}),
                                       ("soft-ue-session-released", {"released": True}))):
        remediation.note_change("restart-radio", args, fault)
        acts.append({"t": now + i, "agent": "du-agent", "action": "restart-radio", "fault": fault})
    assert remediation.futile("restart-radio", {"du": "ocudu-du"}, "fact:du-radio:ocudu-du")       # not reopened
    remediation._REPEATS.clear()
    for i in range(3):                                   # three labels, one action: the per-agent cap
        remediation.note_change("restart-radio", {"du": "ocudu-du"}, f"fault-{i}")
    assert remediation.futile("restart-radio", {"du": "ocudu-du"}, "fault-9")
    assert not remediation.futile("restart-nf", {"nf": "cu"}, "fault-9")                            # other actions free
    remediation._REPEATS.clear()


def test_an_exhausted_fault_is_held_for_the_operator_under_any_label(monkeypatch):
    """2026-10-20: after '10 autonomous sessions exhausted — awaiting operator' the DU agent kept repairing (5 radio
    restarts, 5 failed re-registrations) and a changed timestamp restarted the count. Exhausted = no autonomous repair
    of that root, by rule, memory or LLM, until the operator continues it, it clears, or the hold ends."""
    remediation._EXHAUSTED.clear()
    a = Diagnosis(fault_id="soft-ue-session-released", root_cause="x", confidence=0.95,
                  evidence=["du-ue:ocudu-ue FAILED [high, soft UE log] released at 06:14:20Z"])
    b = Diagnosis(fault_id="fact:du-ue:ocudu-ue", root_cause="x", confidence=0.95, evidence=["released at 06:44:36Z"])
    assert remediation.exhausted_hold(a) == "" and remediation.exhausted_hold(b) == ""
    remediation._EXHAUSTED["du-ue:ocudu-ue"] = time.time()
    assert "held for the operator" in remediation.exhausted_hold(a)      # the operator rule's label
    assert "held for the operator" in remediation.exhausted_hold(b)      # the fact's own label
    out = remediation._research(b, type("D", (), {"name": "du-agent"})(), "heal", False, False, True)
    assert "held for the operator" in out.reason and not out.trail       # nothing ran
    remediation._EXHAUSTED["du-ue:ocudu-ue"] = time.time() - remediation.EXHAUSTED_HOLD_S - 1
    assert remediation.exhausted_hold(a) == ""                           # the hold ends
    remediation._EXHAUSTED.clear()


def test_a_fault_only_the_operator_can_fix_is_held_while_it_looks_the_same():
    """2026-10-20: a NIC with no carrier got a new LLM session and a 'needs the operator' card every 4 min for hours."""
    remediation._NEEDS_OP.clear()
    d = Diagnosis(fault_id="fact:server-nic:192-168-1-113/enp175s0f0", root_cause="x", confidence=0.95,
                  evidence=["server-nic:192-168-1-113/enp175s0f0 FAILED [high] NO CARRIER at 12:00"])
    remediation._NEEDS_OP["server-nic:192-168-1-113/enp175s0f0"] = {      # as _hold makes it, this agent's build
        "t": time.time(), "sig": remediation._problem_sig(d.evidence), "build": config.BUILD, "what": "reconnect the cable"}
    assert "held for the operator" in remediation.exhausted_hold(d)
    d2 = Diagnosis(fault_id=d.fault_id, root_cause="x", confidence=0.95,
                   evidence=["server-nic:192-168-1-113/enp175s0f0 FAILED [high] NO CARRIER at 13:41"])   # numbers only
    assert "held for the operator" in remediation.exhausted_hold(d2)
    d3 = Diagnosis(fault_id=d.fault_id, root_cause="x", confidence=0.95,
                   evidence=["server-nic:192-168-1-113/enp175s0f0 FAILED [high] link up, address missing"])
    assert remediation.exhausted_hold(d3) == ""          # what is observed changed: looked at again
    remediation._NEEDS_OP.clear()


def test_an_operator_hold_survives_a_restart_and_ends_when_the_agent_can_do_more(monkeypatch):
    """2026-10-22: holds were dict records in a store that keeps only numbers — every restart dropped them; and a hold
    'no typed action removes it' (ptp4l 56 years behind) would outlive the version that added the missing action."""
    from TossiANAF_core import config as _cfg
    from TossiANAF_core.state import PersistentRecords
    # "after a restart" = a new store on the SAME file: the folder the agent's store was opened in (at import)
    monkeypatch.setattr(_cfg, "MEMORY_PATH", os.path.join(os.path.dirname(remediation._NEEDS_OP._path), "skillhub.db"))
    remediation._NEEDS_OP.clear()
    old = type("D", (), {"name": "infra-agent", "extra_primitives": {}})()
    new = type("D", (), {"name": "infra-agent", "extra_primitives": {"restart-host-service": lambda *a: None}})()
    d = Diagnosis(fault_id="fact:known-good:timing:ptp4l-x", root_cause="x", confidence=0.95,
                  evidence=["ptp4l on x is NOT locked (offset 56 years)"])
    remediation._hold(d, old, "restart ptp4l")
    assert PersistentRecords("needs-operator").get("known-good:timing:ptp4l-x", {}).get("what") == "restart ptp4l"
    assert "held for the operator" in remediation.exhausted_hold(d, old)     # same view, same actions: held
    assert remediation.exhausted_hold(d, new) == ""                          # a new action: looked at again
    assert "known-good:timing:ptp4l-x" not in remediation._NEEDS_OP
    remediation._NEEDS_OP["known-good:timing:ptp4l-x"] = {"t": time.time(), "sig": remediation._problem_sig(d.evidence),
                                                          "what": "restart ptp4l"}    # a hold from before 'acts'
    assert remediation.exhausted_hold(d, new) == ""
    remediation._NEEDS_OP.clear()


def test_a_hold_ends_when_its_fault_cleared_and_came_back():
    """A hold is for ONE occurrence: the same fault failing again later (its onset after the hold) is looked at again —
    the needs-operator hold and the exhausted-sessions hold alike."""
    from TossiANAF_core import perception
    remediation._NEEDS_OP.clear()
    remediation._EXHAUSTED.clear()
    dom = type("D", (), {"name": "infra-agent", "extra_primitives": {}})()
    d = Diagnosis(fault_id="fact:known-good:timing:ptp4l-y", root_cause="x", confidence=0.95, evidence=["NOT locked"])
    perception._FIRST_FAIL["known-good:timing:ptp4l-y"] = time.time() - 60          # failing since before the ask
    remediation._hold(d, dom, "restart ptp4l")
    assert "held for the operator" in remediation.exhausted_hold(d, dom)
    perception._FIRST_FAIL["known-good:timing:ptp4l-y"] = time.time() + 1           # cleared, failing again
    assert remediation.exhausted_hold(d, dom) == ""
    remediation._EXHAUSTED["known-good:timing:ptp4l-y"] = time.time() - 5
    assert remediation.exhausted_hold(d, dom) == ""                                  # a new occurrence: sessions again
    perception._FIRST_FAIL.pop("known-good:timing:ptp4l-y", None)
    remediation._NEEDS_OP.clear()
    remediation._EXHAUSTED.clear()


def test_a_conclusion_that_asks_for_a_service_restart_names_the_action_that_does_it():
    """Live 2026-10-22: 'Restarting the `tossi-anaf-ptp4l-enp175s0f1.service` unit will force ptp4l to re-lock ... no
    typed action can' — with restart-host-service offered. The conclusion names it: the model is sent back to it."""
    prims = {"restart-host-service": None, "restore-known-good": None, "host": None}
    c = "Restarting the `tossi-anaf-ptp4l-enp175s0f1.service` unit will force ptp4l to re-lock. No typed action can do it."
    assert remediation._named_actions(c, prims) == ["restart-host-service"]
    assert remediation._named_actions("then restart the tossi-anaf-phc2sys-enp175s0f1.service unit", prims) == \
        ["restart-host-service"]
    assert remediation._named_actions("a cable is unplugged; the operator must reconnect it", prims) == []


def test_a_conclusion_that_says_a_service_is_inactive_names_the_action_that_starts_it():
    """Live 2026-10-23: 'its service tossi-anaf-ptp4l-enp175s0f1.service is enabled but inactive. No typed action in my
    scope can start a systemd service' — with restart-host-service offered."""
    prims = {"restart-host-service": None, "restore-known-good": None}
    c = ("ptp4l is not running — its service tossi-anaf-ptp4l-enp175s0f1.service is enabled but inactive. No typed action "
         "in my scope can start a systemd service on the host")
    assert remediation._named_actions(c, prims) == ["restart-host-service"]
    assert remediation._named_actions("then start tossi-anaf-phc2sys-enp175s0f1.service", prims) == ["restart-host-service"]


def test_a_hold_is_looked_at_again_when_a_tool_is_re_described(monkeypatch):
    from TossiANAF_core import toolbox
    remediation._NEEDS_OP.clear()
    dom = type("D", (), {"name": "infra-agent", "extra_primitives": {"restart-host-service": lambda *a: None}})()
    d = Diagnosis(fault_id="fact:ptp-lock:ptp4l-z", root_cause="x", confidence=0.95, evidence=["not running"])
    remediation._hold(d, dom, "start the service")
    assert "held for the operator" in remediation.exhausted_hold(d, dom)
    monkeypatch.setitem(toolbox.CATALOG, "restart-host-service",
                        {**toolbox.CATALOG["restart-host-service"], "desc": "start (if stopped) or restart ..."})
    assert remediation.exhausted_hold(d, dom) == ""
    remediation._NEEDS_OP.clear()
