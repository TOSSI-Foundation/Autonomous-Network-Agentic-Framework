# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A phone that is being served is never knocked off for someone else's fault or a stale record.

Live 2026-10-25: the SMF still held sessions from a crash two days earlier — phones that were off, or had re-attached
since with a new session. They were judged failures; the repairs (re-register, pfcp-agent / bessd / SMF restarts) knocked
the one served phone off the network four times in 35 min.
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest  # noqa: E402

from TossiANAF_core import actgate, remediation, service_truth as st  # noqa: E402
from TossiANAF_core.model import fact  # noqa: E402
from tossicore_upf_agent import bess  # noqa: E402

PHONE, OLD, NEW = "001010100007489", "192.168.64.3", "192.168.64.9"
OTHER = "001010100007488"


def ue(imsi, kind):
    """The CP agent's ue:<imsi> fact, in each state its code produces."""
    if kind == "registered":
        return fact(f"ue:{imsi}", True, "cp", "registered since 2026-10-25T14:58:46Z", source="AMF log", scope="s")
    if kind == "idle-unreachable":
        return fact(f"ue:{imsi}", True, "cp", "registered since 2026-10-25T14:58:46Z", source="AMF log", scope="s",
                    na="no gNB connected — registered (CM-IDLE) but unreachable")
    if kind == "not-attached":
        return fact(f"ue:{imsi}", None, "cp", "last event: deregistered at 13:12", source="AMF log", scope="s",
                    na="UE not currently attached")
    if kind == "not-registered":
        return fact(f"ue:{imsi}", False, "cp", "the phone is NOT registered: the core's Registration Accept never "
                    "reached it", source="AMF log", scope="s")
    if kind == "rejected":
        return fact(f"ue:{imsi}", False, "cp", "registration REJECTED at 12:00 — cause 7", source="AMF log", scope="s")
    if kind == "unknown-sim":
        return fact(f"ue:{imsi}", None, "cp", "registration rejected", source="AMF log", scope="s",
                    na=f"imsi-{imsi} is a SIM the operator never provisioned — rejecting it is correct")
    raise ValueError(kind)


@pytest.mark.parametrize("kind,want", [("registered", "attached"), ("idle-unreachable", "attached"),
                                       ("not-attached", "detached"), ("not-registered", "detached"),
                                       ("rejected", "detached"), ("unknown-sim", "detached")])
def test_every_state_the_cp_agent_reports_reads_as_attached_or_detached(kind, want):
    assert st.attach_state(ue(PHONE, kind)) == want


def test_no_fact_is_unknown_not_detached():
    """The AMF log does not reach back far enough for every phone: absence is not detachment."""
    assert st.attach_state(None) == "unknown"


def sess(imsi, ip, pdu=1, since="2026-10-23T00:50:00Z"):
    return {"imsi": imsi, "pdu": pdu, "ip": ip, "since": since}


def test_a_newer_session_with_the_same_pdu_id_makes_the_old_record_stale_and_only_that_one():
    s = st.annotate_sessions([sess(PHONE, OLD), sess(PHONE, NEW, since="2026-10-25T14:58:47Z")],
                             {f"ue:{PHONE}": ue(PHONE, "registered")})
    old, new = s
    assert old["superseded_by"] == NEW and "superseded_by" not in new
    assert "newer session" in st.stale_reason(old) and st.stale_reason(new) == ""


def test_sessions_with_different_pdu_ids_are_separate_sessions():
    """internet (PDU 1) and ims (PDU 2) of one phone: neither replaces the other."""
    s = st.annotate_sessions([sess(PHONE, OLD, pdu=1), sess(PHONE, NEW, pdu=2, since="2026-10-25T14:58:47Z")],
                             {f"ue:{PHONE}": ue(PHONE, "registered")})
    assert all(st.stale_reason(x) == "" for x in s)


def test_a_detached_phone_s_session_is_stale_an_attached_or_unknown_one_is_not():
    by = {f"ue:{PHONE}": ue(PHONE, "not-attached"), f"ue:{OTHER}": ue(OTHER, "registered")}
    s = st.annotate_sessions([sess(PHONE, OLD), sess(OTHER, NEW), sess("001010100000001", "192.168.64.1")], by)
    assert "not attached" in st.stale_reason(s[0])
    assert st.stale_reason(s[1]) == "" and st.stale_reason(s[2]) == ""      # attached / unknown: judged as before


def _per(ue_ip, sessions, *, prog=None, flushed=None, bessd_started=""):
    return [f for f in bess._per_ue([ue_ip], prog or {}, {}, {}, "none", [], [], "192.168.152.3", "access", "core", 12,
                                    bessd_started, [ue_ip], {"core": 0, "access": 0}, {"core": False, "access": False},
                                    flushed or {}, sessions)
            if f["id"] == f"bess-session:{ue_ip}"][0]


def test_an_smf_only_session_of_a_detached_phone_is_not_a_fault():
    s = st.annotate_sessions([sess(PHONE, OLD)], {f"ue:{PHONE}": ue(PHONE, "not-attached")})
    f = _per(OLD, s)
    assert f["status"] == "n/a" and f.get("stale") and "not attached" in f["evidence"]


def test_an_smf_only_session_of_an_attached_phone_is_still_a_real_fault():
    """The phone is on the network and its only session has no rules in BESS: it has no data — repair it."""
    s = st.annotate_sessions([sess(PHONE, OLD)], {f"ue:{PHONE}": ue(PHONE, "registered")})
    f = _per(OLD, s)
    assert f["status"] == "fail" and f.get("smf_only")


def test_a_session_deleted_on_a_pfcp_drop_but_replaced_since_is_not_a_fault():
    s = st.annotate_sessions([sess(PHONE, OLD), sess(PHONE, NEW, since="2026-10-25T14:58:47Z")],
                             {f"ue:{PHONE}": ue(PHONE, "registered")})
    fl = {OLD: {"flushed_at": time.time() - 3600, "peer": "10.42.0.53", "why": "read timeout", "ts": "x", "teid": 3}}
    f = _per(OLD, s, flushed=fl)
    assert f["status"] == "n/a" and "newer session" in f["evidence"]


def test_with_the_phone_s_state_unknown_a_lost_session_stays_a_fault():
    f = _per(OLD, st.annotate_sessions([sess(PHONE, OLD)], {}))
    assert f["status"] == "fail"


# --- the gate: an action that drops every session never runs over a served phone ----------------------------------- #
def served_world(*, other_failing=True, phone_failing=False):
    facts = [ue(PHONE, "registered"),
             {"id": "smf-sessions", "status": "ok", "list": [sess(PHONE, NEW), sess(OTHER, "192.168.64.7")]},
             fact(f"bess-session:{NEW}", not phone_failing, "upf", "x", source="s", scope="s",
                  **({"supi": f"imsi-{PHONE}", "smf_only": True} if phone_failing else {}))]
    if other_failing:            # another phone's lost session (attached), the fault the repair is for
        facts += [ue(OTHER, "registered"),
                  fact("bess-session:192.168.64.7", False, "upf", "x", source="s", scope="s", supi=f"imsi-{OTHER}",
                       smf_only=True)]
    return facts


@pytest.fixture
def facts_now(monkeypatch):
    def use(facts):
        monkeypatch.setattr(actgate, "_all_facts", lambda: facts)
    return use


@pytest.mark.parametrize("tool,args", [("restart-upf-container", {"container": "pfcp-agent"}),
                                       ("restart-upf-container", {"container": "bessd"}),
                                       ("rollout-restart", {"deploy": "smf"}), ("rollout-restart", {"deploy": "amf"})])
def test_a_session_dropping_repair_waits_while_a_phone_it_is_not_for_is_served(facts_now, tool, args):
    facts_now(served_world())
    why = actgate.session_collateral(tool, args)
    assert why and f"imsi-{PHONE}" in why


def test_it_runs_when_nobody_is_served(facts_now):
    facts_now([ue(OTHER, "registered"), fact("bess-session:192.168.64.7", False, "upf", "x", source="s", scope="s",
                                             supi=f"imsi-{OTHER}", smf_only=True)])
    assert actgate.session_collateral("restart-upf-container", {"container": "pfcp-agent"}) == ""


def test_it_runs_when_every_served_phone_is_already_broken(facts_now):
    """An outage that already covers every served phone cannot be made worse by its repair."""
    facts_now(served_world(other_failing=False, phone_failing=True))
    assert actgate.session_collateral("rollout-restart", {"deploy": "smf"}) == ""


def test_it_waits_when_nobody_can_tell_who_is_served(facts_now):
    facts_now(None)
    assert "cannot be read" in actgate.session_collateral("rollout-restart", {"deploy": "smf"})


def test_an_action_that_drops_no_session_is_never_held(facts_now):
    facts_now(served_world())
    assert actgate.session_collateral("restart-upf-container", {"container": "routectl"}) == ""


# --- re-registering: never the phone that is being served -------------------------------------------------------- #
def test_reregister_refuses_the_served_phone_and_never_touches_the_amf(facts_now, monkeypatch):
    facts_now(served_world())
    remediation._REREG_AT.clear()
    calls = []
    monkeypatch.setattr(remediation, "_amf_ue", lambda s: calls.append(s) or {"CmState": "CONNECTED", "PduSessions": []})
    r = remediation._reregister_one(f"imsi-{PHONE}", dry=False)
    assert not r.ok and "being served right now" in r.detail and calls == []


def test_reregister_still_repairs_a_phone_whose_own_service_fails(facts_now, monkeypatch):
    facts_now(served_world(other_failing=False, phone_failing=True))
    remediation._REREG_AT.clear()
    monkeypatch.setattr(remediation, "_amf_ue", lambda s: {"CmState": "CONNECTED", "PduSessions": [{"SmContextRef": "a"}]})
    r = remediation._reregister_one(f"imsi-{PHONE}", dry=True)
    assert r.ok and "[dry-run] would make the AMF deregister" in r.detail


def test_reregister_repairs_a_phone_that_is_not_served(facts_now, monkeypatch):
    facts_now(served_world())
    remediation._REREG_AT.clear()
    monkeypatch.setattr(remediation, "_amf_ue", lambda s: {"CmState": "IDLE", "PduSessions": [{"SmContextRef": "b"}]})
    assert remediation._reregister_one(f"imsi-{OTHER}", dry=True).ok


def test_reregister_refuses_when_nobody_can_tell_who_is_served(facts_now):
    facts_now(None)
    remediation._REREG_AT.clear()
    r = remediation._reregister_one(f"imsi-{PHONE}", dry=True)
    assert not r.ok and "cannot be read" in r.detail


def test_a_working_session_counts_as_served_unless_its_phone_is_known_detached():
    """Erring toward 'served': the AMF log may not reach back to a phone's registration (unknown), and a working session
    whose phone cannot be named still has someone on it."""
    unknown = [{"id": "smf-sessions", "status": "ok", "list": [sess(PHONE, NEW)]},
               fact(f"bess-session:{NEW}", True, "upf", "x", source="s", scope="s")]
    assert st.served_imsis(unknown) == {PHONE}
    assert st.served_imsis([fact("bess-session:10.0.0.9", True, "upf", "x", source="s", scope="s")]) == {"ip:10.0.0.9"}
    assert st.served_imsis(unknown + [ue(PHONE, "not-attached")]) == set()


def test_an_unnamed_served_session_holds_a_repair_meant_for_another_phone(facts_now):
    facts_now([fact("bess-session:10.0.0.9", True, "upf", "x", source="s", scope="s"), ue(OTHER, "registered"),
               fact(f"ue-service:{OTHER}", False, "cp", "no internet", source="s", scope="s")])
    assert "ip:10.0.0.9" in actgate.session_collateral("rollout-restart", {"deploy": "smf"})


def test_an_address_given_to_another_phone_later_makes_the_older_record_stale():
    """Live 2026-10-25: 192.168.64.1 listed for two phones. One address is held by one session at a time."""
    s = st.annotate_sessions([sess("001010100000001", "192.168.64.1", since="2026-10-25T15:20:00Z"),
                              sess(PHONE, "192.168.64.1", pdu=2, since="2026-10-25T15:24:36Z")],
                             {f"ue:{PHONE}": ue(PHONE, "registered")})
    assert f"imsi-{PHONE}" in st.stale_reason(s[0]) and st.stale_reason(s[1]) == ""
    same_time = st.annotate_sessions([sess("001010100000001", "192.168.64.1", since="2026-10-25T15:24:36Z"),
                                      sess(PHONE, "192.168.64.1", pdu=2, since="2026-10-25T15:24:36Z")], {})
    assert all(st.stale_reason(x) == "" for x in same_time)   # which one is newer cannot be told: both judged


def test_the_amf_is_asked_about_phones_the_smf_holds_but_its_log_does_not_show(monkeypatch):
    from tossicore_cp_agent import live
    live._AMF_ASKED.clear()
    asked = []
    answers = {PHONE: "attached", OTHER: "detached", "001010100000001": "unknown"}
    monkeypatch.setattr(live, "_amf_context", lambda i: asked.append(i) or answers[i])
    out = live._amf_asked([PHONE, OTHER, "001010100000001", "garbage"], {"ue:001010100000009"}, "")
    by = {f["id"]: f for f in out}
    assert st.attach_state(by[f"ue:{PHONE}"]) == "attached" and st.attach_state(by[f"ue:{OTHER}"]) == "detached"
    assert "ue:001010100000001" not in by                     # no answer: no fact — unknown stays unknown
    assert sorted(asked) == sorted(answers)                   # never the malformed id
    live._amf_asked([PHONE, OTHER], set(), "")                # cached: not asked again within the TTL
    assert len(asked) == 3
    assert live._amf_asked([PHONE], {f"ue:{PHONE}"}, "") == []    # the AMF log already speaks for it: not asked


def test_at_most_a_few_amf_questions_a_cycle(monkeypatch):
    from tossicore_cp_agent import live
    live._AMF_ASKED.clear()
    asked = []
    monkeypatch.setattr(live, "_amf_context", lambda i: asked.append(i) or "detached")
    many = [f"0010101000000{n:02d}" for n in range(10)]
    live._amf_asked(many, set(), "")
    assert len(asked) == live.AMF_ASK_MAX
    live._amf_asked(many, set(), "")                         # the next cycle asks the next ones
    assert len(asked) == 2 * live.AMF_ASK_MAX and len(set(asked)) == len(asked)


def test_an_explicit_attach_answer_wins_over_text():
    assert st.attach_state({"id": "ue:x", "status": "n/a", "evidence": "registered since x", "attach": "detached"}) \
        == "detached"


def test_the_smf_store_s_phones_are_asked_about_and_starts_match_phone_and_address(monkeypatch):
    """Live 2026-10-25: the list comes from the SMF's store; a phone only in the store was never asked about, and two
    phones on one address got the same start (matched by address alone)."""
    from TossiANAF_core.model import Signals
    from tossicore_cp_agent import domain, live
    live._AMF_ASKED.clear()
    monkeypatch.setattr(live, "_amf_context", lambda i: "detached" if i == OTHER else "attached")
    store = [{"supi": f"imsi-{OTHER}", "pdu": 2, "ip": "192.168.64.7", "state": 2, "dnn": "internet"},
             {"supi": "imsi-001010100000001", "pdu": 1, "ip": "192.168.64.1", "state": 2, "dnn": "internet"},
             {"supi": f"imsi-{PHONE}", "pdu": 2, "ip": "192.168.64.1", "state": 2, "dnn": "internet"}]
    log = fact("smf-sessions", True, "cp", "x", source="s", scope="s",
               list=[{"imsi": PHONE, "pdu": 2, "ip": "192.168.64.1", "since": "2026-10-25T15:24:36Z"}])
    s = Signals(probes={"smf_store": store})
    out = domain._store_sessions(s, [log, ue(PHONE, "registered")])
    lst = next(f for f in out if f["id"] == "smf-sessions")["list"]
    since = {(x["imsi"], x["ip"]): x["since"] for x in lst}
    assert since[(PHONE, "192.168.64.1")] == "2026-10-25T15:24:36Z" and since[("001010100000001", "192.168.64.1")] is None
    assert st.attach_state(next(f for f in out if f["id"] == f"ue:{OTHER}")) == "detached"
    by = {f["id"]: f for f in out}
    ann = {(x["imsi"], x["ip"]): st.stale_reason(x) for x in st.annotate_sessions(lst, by)}
    assert "not attached" in ann[(OTHER, "192.168.64.7")]                       # the phone that is off
    assert f"imsi-{PHONE}" in ann[("001010100000001", "192.168.64.1")]          # its address now belongs to PHONE
    assert ann[(PHONE, "192.168.64.1")] == ""                                    # the live one is judged


def test_a_reply_reaching_the_server_is_not_service_when_the_upf_drops_the_downlink():
    """Live 2026-11-14: hop:downlink-return (the internet's reply back on the SERVER) vouched 'data both ways' while the
    UPF dropped every downlink packet to a gNB on another server; the served-phone gate held back the repair."""
    from TossiANAF_core import service_truth
    f = lambda i, st: {"id": i, "status": st}                                    # noqa: E731
    base = [f("ue:001010100007488", "ok"), f("pdu:001010100007488", "ok"), f("hop:uplink-on-wire", "ok"),
            f("hop:downlink-return", "ok")]
    served, why = service_truth.serving(base + [f("hop:upf-downlink-forward", "fail"), f("upf-route-to-gnb", "fail")])
    assert not served and "upf-downlink-forward" in why
    assert not service_truth.serving(base)[0]                                     # a reply at the server alone is not it
    assert service_truth.serving(base + [f("hop:downlink-to-gnb", "ok")])[0]      # it reaches the gNB: served
