# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Every incident's references (operator 2026-10-17: "the skills path should be in every request: which spec, which code it
came from; it helps the LLM diagnose, and when it proves correct the console says this came from this spec").
refs.py builds them without the model; the LLM cites them; a verified fix confirms them; the master shows them.
Run:  python3 -m pytest tests/test_references.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

from TossiANAF_core import refs, knowledge  # noqa: E402
from master_agent import incidents  # noqa: E402


def _domain(name, scope):
    return types.SimpleNamespace(name=name, rag_scope={"domain": scope} if scope else {})


def _diag(rid, evidence, fid=None):
    return types.SimpleNamespace(fault_id=fid or f"fact:{rid}", rca_struct={},
                                 evidence=[f"{rid} FAILED [high]: {evidence}"])


def _fresh():
    refs._CACHE.clear(); refs._EXPLAINED.clear(); refs._LOGS.clear(); refs._CITED.clear(); refs._REPLAYED.clear()


def test_every_incident_names_the_check_that_measured_it():
    _fresh()
    f = {"id": "host-ue-pool-route", "status": "fail", "source": "kernel ip route",
         "evidence": "Route 192.168.100.0/24 -> none (expected via UPF N6 192.168.250.3)"}
    rf = refs.compute(_diag(f["id"], f["evidence"]), _domain("infra-agent", ""), [f])
    assert rf[0]["id"] == "R1" and rf[0]["kind"] == "check" and rf[0]["trust"] == "measured"
    assert "kernel ip route" in rf[0]["source"] and "192.168.100.0/24" in rf[0]["quote"]


def test_a_pfcp_cause_is_cited_from_ts_29244():
    _fresh()
    f = {"id": "pdu:imsi-1", "status": "fail", "evidence": "PFCP Session Establishment rejected with cause [72]"}
    rf = refs.compute(_diag(f["id"], f["evidence"]), _domain("tossicore-cp-agent", "core"), [f])
    spec = [r for r in rf if r["kind"] == "spec"]
    assert spec and "TS 29.244" in spec[0]["title"] and "No established PFCP Association" in spec[0]["title"]


def test_the_core_uses_the_knowledge_base_with_the_same_rules(monkeypatch):
    """TossiKB holds the core since 2026-10-30: a core incident gets the code that printed its failing line (only when
    the code's format fits the line) and the spec clauses that name its protocol terms — nothing loose."""
    _fresh()
    monkeypatch.setattr(knowledge, "enabled", lambda: True)
    monkeypatch.setattr(knowledge, "search", lambda *a, **k: [
        {"score": 0.6, "kind": "spec_clause", "urn": "spec:3gpp/29.244/19.2.0/6.2.6",
         "text": "3GPP 29.244 v19.2.0 > 6.2.6 PFCP Association Setup Procedure\nThe CP function initiates the N4 association..."},
        {"score": 0.6, "kind": "spec_clause", "urn": "spec:3gpp/38.214/19.5.0/5.1", "text": "PDSCH resource allocation\nslots"}])
    good = {"format": "PFCP Association Setup Request to %v failed: %v", "function": "SetupPfcpAssociation",
            "code_location": "tossicore/smf:pfcp/handler/handler.go:211"}
    loose = {"format": "%v failed: %v", "function": "handleRequest", "code_location": "tossicore/amf:ngap/handler.go:90"}
    monkeypatch.setattr(knowledge, "explain_log",
                        lambda line, *a: {"matches": [loose, good]} if "Association" in line else {"matches": [loose]})
    refs.remember_logs("tossicore-cp-agent", {"smf": "2026-11-01T02:00:00Z ERROR PFCP Association Setup Request to 192.168.252.3 failed: timeout\n"
                                                     "2026-11-01T02:00:01Z ERROR config reload failed: missing file"})
    f = {"id": "smf-pfcp", "status": "fail", "evidence": "no PFCP association from the SMF to the UPF (N4)"}
    rf = refs.compute(_diag(f["id"], f["evidence"]), _domain("tossicore-cp-agent", "core"), [f])
    code = [r for r in rf if r["kind"] == "code"]
    assert len(code) == 1 and code[0]["source"] == "tossicore/smf:pfcp/handler/handler.go:211"
    kb = [r for r in rf if r["kind"] == "kb"]
    assert [r["source"] for r in kb] == ["spec:3gpp/29.244/19.2.0/6.2.6"] and kb[0]["trust"] == "related"


def test_the_domains_setting_still_turns_the_core_off(monkeypatch):
    _fresh()
    calls = []
    monkeypatch.setattr(refs, "KB_DOMAINS", {"ran"})
    monkeypatch.setattr(knowledge, "enabled", lambda: True)
    monkeypatch.setattr(knowledge, "search", lambda *a, **k: calls.append(a) or [])
    monkeypatch.setattr(knowledge, "explain_log", lambda *a, **k: calls.append(a) or {})
    f = {"id": "smf-pfcp", "status": "fail", "evidence": "no PFCP association"}
    refs.compute(_diag(f["id"], f["evidence"]), _domain("tossicore-cp-agent", "core"), [f])
    assert calls == []


def test_ran_code_reference_kept_only_when_the_code_format_fits_the_line(monkeypatch):
    """Live 2026-10-17: the KB matched 'NG Setup procedure failed. Cause: ...' to an F1 UE-context statement through
    the generic format '{} failed. Cause: {}' — such loose matches must not become a code reference."""
    _fresh()
    monkeypatch.setattr(knowledge, "enabled", lambda: True)
    monkeypatch.setattr(knowledge, "search", lambda *a, **k: [
        {"score": 0.5, "kind": "spec_clause", "urn": "spec:3gpp/38.401/19.3.0/8.5",
         "text": "3GPP 38.401 v19.3.0 > 8.5 F1 Startup and cells activation\nThe gNB-DU initiates F1 Setup..."},
        {"score": 0.2, "kind": "spec_table", "urn": "spec:3gpp/38.214/x", "text": "unrelated"}])
    good = {"format": "F1 Setup failed. Cause: {}", "function": "operator()", "captures": {"failure_cause": "x"},
            "code_location": "ocudu/ocudu:lib/du/du_high/du_manager/procedures/du_setup_procedure.cpp:166"}
    loose = {"format": "{} failed. Cause: {}", "function": "ue_context_setup_procedure::handle_procedure_result",
             "code_location": "ocudu/ocudu:lib/f1ap/cu_cp/procedures/ue_context_setup_procedure.cpp:206"}
    monkeypatch.setattr(knowledge, "explain_log", lambda line, *a: {"matches": [loose, good]} if "F1 Setup" in line
                        else {"matches": [loose]})
    refs.remember_logs("du-agent", {"ocudu-du": "2026-10-17T10:00:00.1 [F1AP-DU ] [W] F1 Setup failed. Cause: protocol-semantic-error\n"
                                                "2026-10-17T10:00:00.2 [NGAP    ] [E] NG Setup procedure failed. Cause: misc-unspecified"})
    f = {"id": "du-f1c", "status": "fail", "du": "ocudu-du", "evidence": "F1-C to the CU is down (F1 Setup failed)"}
    rf = refs.compute(_diag(f["id"], f["evidence"]), _domain("du-agent", "ran"), [f])
    code = [r for r in rf if r["kind"] == "code"]
    assert len(code) == 1 and code[0]["source"].endswith("du_setup_procedure.cpp:166")
    kb = [r for r in rf if r["kind"] == "kb"]
    assert len(kb) == 1 and kb[0]["source"] == "spec:3gpp/38.401/19.3.0/8.5" and kb[0]["trust"] == "related"


def test_citations_confirmations_and_the_prompt_block():
    _fresh()
    f = {"id": "pdu:imsi-1", "status": "fail", "evidence": "PFCP Session Establishment rejected with cause [72]"}
    d = _diag(f["id"], f["evidence"])
    rf = refs.compute(d, _domain("tossicore-cp-agent", "core"), [f])
    blk = refs.block(rf)
    assert "(R1)" in blk and "(R2)" in blk and "[" not in blk            # brackets are fact ids in a prompt
    assert refs.cited("the association is gone (R2); see R9 and R2", rf) == ["R2"]
    refs.note_cited(d.fault_id, ["R2"])
    out = refs.outcome("tossicore-cp-agent", d)
    assert [r["id"] for r in out] == ["R1", "R2"] and out[1]["kind"] == "spec"
    assert refs.outcome("tossicore-cp-agent", d)[0]["id"] == "R1"             # the citation is consumed once


def test_the_master_shows_references_cited_and_confirmed():
    incidents._STATE.update(incidents={}, leases={}, settle={}, lease=None, last_change=0.0, seq=0)
    incidents._LOADED["done"] = True
    root = "pdu:imsi-1"
    rf = [{"id": "R1", "kind": "check", "title": "check pdu:imsi-1", "source": "smf log"},
          {"id": "R2", "kind": "spec", "title": "TS 29.244 Table 8.2.1-1, PFCP cause 72", "source": "3GPP TS 29.244"}]
    rep = lambda kind, **k: incidents.attach({"kind": kind, "agent": "tossicore-cp-agent", "root": root, **k})  # noqa: E731
    rep("detected", evidence=f"{root} FAILED [high]: PFCP rejected with cause [72]", method="causal")
    rep("references", references=rf)
    rep("execute", action="reassociate-upf", source="llm", ok=True, refs_cited=["R2"], why="re-associate (R2)")
    rep("auto-heal", resolved=True, confirmed_refs=rf)
    [p] = incidents.problems({root: {"id": root, "status": "fail"}})
    by = {r["id"]: r for r in p["references"]}
    assert by["R2"]["cited"] and by["R2"]["confirmed"] and by["R1"]["confirmed"] and not by["R1"]["cited"]
    kinds = [t["kind"] for t in p["timeline"]]
    assert "references" in kinds
    ex = next(t for t in p["timeline"] if t["kind"] == "execute")
    ok = next(t for t in p["timeline"] if t["kind"] == "auto-heal")
    assert ex["based_on"] == ["R2"] and len(ok["confirmed"]) == 2


def test_an_ocudu_fatal_banner_line_is_traced_to_its_code(monkeypatch):
    """OCUDU's report_error prints 'OCUDU ERROR: F1 Setup failed. Cause: ...' to stderr and exits: the banner is not part
    of the message (else the code's format covers too little of the line), and an error line of the failing NF is
    about the incident even when the incident's own name (nf-ready:ocudu-du-2) shares no protocol word with it."""
    _fresh()
    monkeypatch.setattr(knowledge, "enabled", lambda: True)
    monkeypatch.setattr(knowledge, "search", lambda *a, **k: [])
    good = {"format": "F1 Setup failed. Cause: {}", "function": "operator()",
            "code_location": "ocudu/ocudu:lib/du/du_high/du_manager/procedures/du_setup_procedure.cpp:166"}
    monkeypatch.setattr(knowledge, "explain_log", lambda line, *a: {"matches": [good]})
    refs.remember_logs("du-agent", {"ocudu-du-2": "OCUDU ERROR: F1 Setup failed. Cause: plmn-not-served-by-the-gNB-CU\n"})
    f = {"id": "nf-ready:ocudu-du-2", "status": "fail", "evidence": "ocudu-du-2 is not ready (restarting)"}
    rf = refs.compute(_diag(f["id"], f["evidence"]), _domain("du-agent", "ran"), [f])
    code = [r for r in rf if r["kind"] == "code"]
    assert code and code[0]["source"].endswith("du_setup_procedure.cpp:166") and "plmn-not-served" in code[0]["quote"]


_CFG = {"id": "config-change:ocudu-du-2", "status": "fail",
        "evidence": "ocudu-du-2's config changed since it last ran healthy: cell_cfg.plmn: 00101 -> 00102. ocudu-du-2 runs "
                    "it and fails: ['du-f1c:ocudu-du-2']"}
_F1 = {"format": "F1 Setup procedure failed, triggering SCTP association shutdown. Cause: {}", "function":
       "du_setup_procedure::handle_f1_setup_response",
       "code_location": "ocudu/ocudu:lib/du/du_high/du_manager/procedures/du_setup_procedure.cpp:305"}
_EPOLL = {"format": "fd={}: Failed to register file descriptor. Cause: epoll_ctl failed with \"{}\"",
          "function": "io_broker_epoll::handle_fd_registration",
          "code_location": "ocudu/ocudu:lib/support/network/io_broker_epoll.cpp:293"}
_LOG = ("2026-10-17T09:54:39.1 [IO-EPOLL] [E] fd=0: Failed to register file descriptor. Cause: epoll_ctl failed with "
        "\"Operation not permitted\"\n"
        "2026-10-17T09:54:40.3 [DU-MNG  ] [E] F1 Setup procedure failed, triggering SCTP association shutdown. Cause: "
        "CU-CP responded with \"F1 Setup Failure\" with F1AP cause \"plmn-not-served-by-the-gNB-CU\".\n")


def _kb(monkeypatch, search=None):
    monkeypatch.setattr(knowledge, "enabled", lambda: True)
    monkeypatch.setattr(knowledge, "explain_log", lambda line, *a: {"matches": [_F1 if "F1 Setup" in line else _EPOLL]})
    monkeypatch.setattr(knowledge, "search", search or (lambda *a, **k: []))


def test_live_a_startup_error_line_unrelated_to_the_incident_is_not_a_reference(monkeypatch):
    """Live 2026-10-17 (du-plmn-drift): 'fd=0: Failed to register file descriptor' became R2 and was 'confirmed'."""
    _fresh(); refs._IDS.clear()
    _kb(monkeypatch)
    refs.remember_logs("du-agent", {"ocudu-du-2": _LOG})
    rf = refs.compute(_diag(_CFG["id"], _CFG["evidence"]), _domain("du-agent", "ran"), [_CFG])
    code = [r for r in rf if r["kind"] == "code"]
    assert [c["source"].rsplit("/", 1)[-1] for c in code] == ["du_setup_procedure.cpp:305"]


def test_live_spec_clauses_must_name_the_incident_terms(monkeypatch):
    """Live 2026-10-17: a PLMN / F1 Setup fault got an IAB guard-symbol table (38.321) and a PSCell clause (38.331)."""
    _fresh(); refs._IDS.clear()
    asked = []
    hits = [{"score": 0.62, "kind": "spec_table", "urn": "spec:3gpp/38.321/19.4.0#table:5.18.19-2",
             "text": "3GPP 38.321 v19.4.0 > Table 5.18.19-2 Switching scenarios and relevant guard symbols\nIAB-MT to IAB-DU"},
            {"score": 0.58, "kind": "spec_clause", "urn": "spec:3gpp/38.331/19.4.0/5.7.10.7",
             "text": "3GPP 38.331 v19.4.0 > 5.7.10.7 Actions for the successful PSCell change\nset the choCandidate"},
            {"score": 0.55, "kind": "spec_clause", "urn": "spec:3gpp/38.401/19.3.0/8.5",
             "text": "3GPP 38.401 v19.3.0 > 8.5 F1 Startup and cells activation\nThe gNB-DU initiates F1 Setup ... PLMN"}]
    _kb(monkeypatch, lambda q, *a, **k: asked.append(q) or hits)
    refs.remember_logs("du-agent", {"ocudu-du-2": _LOG})
    rf = refs.compute(_diag(_CFG["id"], _CFG["evidence"]), _domain("du-agent", "ran"), [_CFG])
    assert [r["source"] for r in rf if r["kind"] == "kb"] == ["spec:3gpp/38.401/19.3.0/8.5"]
    assert "plmn-not-served-by-the-gNB-CU" in asked[0]           # asked with what the code printed


def test_reference_ids_stay_the_same_for_the_life_of_an_incident(monkeypatch):
    """Live 2026-10-17: the LLM cited R2 for the F1 Setup line; a later computation renumbered and R2 was another line."""
    _fresh(); refs._IDS.clear()
    _kb(monkeypatch)
    monkeypatch.setattr(refs, "TTL_S", 0)                         # recompute every time
    d, dom = _diag(_CFG["id"], _CFG["evidence"]), _domain("du-agent", "ran")
    refs.remember_logs("du-agent", {"ocudu-du-2": _LOG})
    first = {r["id"]: r["source"] for r in refs.compute(d, dom, [_CFG])}
    refs.remember_logs("du-agent", {"ocudu-du-2": "2026-10-17T09:56:00.0 [DU-MNG  ] [I] restarting\n"})
    again = {r["id"]: r["source"] for r in refs.compute(d, dom, [_CFG])}
    assert again == first                                          # nothing renumbered; the code line is kept


def test_the_master_shows_one_detected_and_only_changed_reference_sets():
    incidents._STATE.update(incidents={}, leases={}, settle={}, lease=None, last_change=0.0, seq=0)
    incidents._LOADED["done"] = True
    root = "config-change:ocudu-du-2"
    rf = [{"id": "R1", "kind": "check", "title": "du-agent check", "source": "configmap"}]
    rep = lambda kind, **k: incidents.attach({"kind": kind, "agent": "du-agent", "root": root, **k})  # noqa: E731
    for _ in range(4):                                             # re-dispatched every cycle while it is open
        rep("detected", evidence=f"{root} FAILED [high]: plmn 00101 -> 00102")
        rep("references", references=rf)
    rep("references", references=rf + [{"id": "R2", "kind": "code", "title": "x printed this line", "source": "a.cpp:1"}])
    [p] = incidents.problems({root: {"id": root, "status": "fail"}})
    kinds = [t["kind"] for t in p["timeline"]]
    assert kinds.count("detected") == 1 and kinds.count("references") == 2


def test_a_remembered_code_reference_that_is_not_about_the_fault_is_dropped(monkeypatch):
    """The first PLMN-drift fix (before 1.29) was stored with the unrelated epoll line as a confirmed reference."""
    _fresh(); refs._IDS.clear()
    _kb(monkeypatch)
    refs.remember_logs("du-agent", {})
    stored = [{"kind": "code", "title": "io_broker_epoll::handle_fd_registration printed this line",
               "source": "ocudu/ocudu:lib/support/network/io_broker_epoll.cpp:293",
               "quote": "fd=0: Failed to register file descriptor. Cause: epoll_ctl failed"},
              {"kind": "code", "title": "du_setup_procedure::handle_f1_setup_response printed this line",
               "source": "ocudu/ocudu:lib/du/du_high/du_manager/procedures/du_setup_procedure.cpp:305",
               "quote": "F1 Setup procedure failed ... plmn-not-served-by-the-gNB-CU"}]
    monkeypatch.setattr(refs, "_experience_ref", lambda fid, agent: (
        {"kind": "experience", "title": "Fixed before by patch-config", "source": f"learned fix of {fid}",
         "quote": "verified 1 of 1", "trust": "past"}, stored))
    rf = refs.compute(_diag(_CFG["id"], _CFG["evidence"]), _domain("du-agent", "ran"), [_CFG])
    srcs = [r["source"] for r in rf if r["kind"] == "code"]
    assert srcs == ["ocudu/ocudu:lib/du/du_high/du_manager/procedures/du_setup_procedure.cpp:305"]




def test_a_ran_check_gets_the_knowledge_bases_briefing_when_it_fits(monkeypatch):
    """Live 2026-10-21: 19 RAN incidents, 0 knowledge-base references. The KB's cited briefing ("[<urn>] <text>" lines)
    is used — only the lines that fit the incident (it also offered 38.211 sequence tables for OFH lateness)."""
    from TossiANAF_core import refs, knowledge
    md = "\n".join([
        "# Context for: F1 setup failure", "Every line cites its source.", "", "## Specification and quirk text",
        "[spec:3gpp/38.473/18.0.0/8.2.3] 3GPP 38.473 F1 Setup procedure: the gNB-CU answers F1 SETUP FAILURE when the "
        "PLMN served by the gNB-DU is not served by the gNB-CU",
        "[spec:3gpp/38.211/19.5.0#table:5.2.3.2-4] 3GPP 38.211 Table 5.2.3.2-4 Definition of bi for M=24"])
    monkeypatch.setattr(knowledge, "context", lambda q, budget=0: md)
    f = {"scope": "F1-C of DU ocudu-du", "evidence": "F1 Setup failed: plmn not served by the gNB-CU"}
    out = refs._kb_brief_refs("du-f1c:ocudu-du", f)
    assert [r["source"] for r in out] == ["spec:3gpp/38.473/18.0.0/8.2.3"]                 # the 38.211 table is dropped
    assert out[0]["kind"] == "kb" and "F1 Setup" in out[0]["title"]
    monkeypatch.setattr(knowledge, "context", lambda q, budget=0: (_ for _ in ()).throw(TimeoutError("kb down")))
    assert refs._kb_brief_refs("du-f1c:ocudu-du", f) == []                               # the KB down costs nothing
