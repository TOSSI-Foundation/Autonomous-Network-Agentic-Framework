# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Live 2026-10-18, "can you switch my du to 8 split with n310 config ." took ~9 minutes and three rounds of questions
before anything was planned, then vanished from the portal (operator: "its taking too long", "in intent section
nothing showing"):

  * the investigation ran one look-up per model round (13 rounds, ~125 s) — independent look-ups now run at once;
  * it probed a port it guessed (4941), found it closed and asked "use the N310 or stay with ZeroMQ?" twice — a guessed
    port is not probed, and "proceed or stay?" is a risk shown to the operator, never a question;
  * the model asked "which DU?" in free text next to the "which one did you mean" choice — one question, once;
  * "which N310 file?" came last, as free text naming three files — it is one click among the files found;
  * the answer "use first one" bound the server named "one" as a second target — answers bind only offered objects;
  * after the last answer the record said "ready" while it was still being planned; the portal took that as done.
Run:  python3 -m pytest tests/test_intent_rounds.py
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")

from master_agent import status_api as sa  # noqa: E402
from master_agent import understand as u  # noqa: E402
from TossiANAF_core.change import explore  # noqa: E402

FACTS = {"du-split:ocudu-du": {"id": "du-split:ocudu-du", "evidence": "split 8 over ZeroMQ (simulated RF)",
                               "du": "ocudu-du"},
         "du-cell:ocudu-du": {"id": "du-cell:ocudu-du", "evidence": "cell 1"},
         "du-f1c:ocudu-du": {"id": "du-f1c:ocudu-du", "evidence": "F1 up"},
         "du-split:ocudu-du-2": {"id": "du-split:ocudu-du-2", "evidence": "split 8 over ZeroMQ (simulated RF)",
                                 "du": "ocudu-du-2"},
         "du-cell:ocudu-du-2": {"id": "du-cell:ocudu-du-2", "evidence": "cell 2"},
         "du-f1c:ocudu-du-2": {"id": "du-f1c:ocudu-du-2", "evidence": "F1 up"},
         "server:one": {"id": "server:one", "evidence": "server one"}}
OBJECTS = {"ocudu-du": {"du-agent"}, "ocudu-du-2": {"du-agent"}, "one": {"infra-agent"}}
INTENT = "can you switch my du to 8 split with n310 config ."


def test_independent_look_ups_run_at_once():
    started, lock = [], threading.Lock()

    def slow(cmd):
        with lock:
            started.append(time.time())
        time.sleep(0.5)
        return "UP" if cmd.startswith("ping") else "x"
    t = explore.Tools(run=slow, kubectl=lambda a: "", facts=lambda: [], kb=lambda q: "")
    calls = [{"tool": "reach", "args": {"address": f"10.0.0.{i}"}} for i in range(1, 5)]
    asks = iter([{"calls": calls}, {"finish": {"summary": "done"}}])
    t0 = time.time()
    r = explore.investigate("x", ask=lambda p: __import__("json").dumps(next(asks)), tools=t)
    assert len(r["steps"]) == 4 and time.time() - t0 < 1.6             # 4 x 0.5 s in parallel, not 2 s
    assert r["stopped"] == "finished" and r["seconds"] is not None


def test_a_guessed_port_is_not_probed_and_a_port_that_was_read_is():
    t = explore.Tools(run=lambda c: "OPEN" if c.startswith("timeout 2") else "UP", kubectl=lambda a: "",
                      facts=lambda: [], kb=lambda q: "")
    t.seen = "device_args: addr=192.168.20.2 ... bind_port: 49601"
    guessed = t.call("reach", {"address": "192.168.20.2", "port": 4941})
    assert "was not probed" in guessed and "192.168.20.2 answers" in guessed
    assert "49601 answers (TCP)" in t.call("reach", {"address": "192.168.20.2", "port": 49601})
    assert "no such tool" not in t.call("host_network()", {})                # a tool written as a call still runs


def test_proceed_or_stay_is_a_risk_and_which_du_is_asked_once():
    raw = {"kind": "change", "reading": "Switch a DU to the N310", "targets": ["ocudu-du"],
           "changes": [{"target": "ocudu-du", "what": "radio", "from": "ZeroMQ", "to": "N310",
                        "words": "n310 config"}],
           "unknowns": [{"what": "which DU to switch",
                         "question": "You have two DUs (ocudu-du and ocudu-du-2). Which one should be switched?"},
                        {"what": "N310 hardware availability",
                         "question": "The N310 answers ping but not port 4941. Do you want to use this N310 hardware, "
                                     "or stay with simulated RF (ZeroMQ)?"},
                        {"what": "N310 connectivity", "question": "Should we proceed with the N310 switch, or fix "
                                                                  "the hardware connectivity first?"}]}
    r, _ = u.check(raw, INTENT, FACTS, OBJECTS)
    assert [q["what"] for q in r["unknowns"]] == ["the object meant"]          # one question, with the choices
    assert r["unknowns"][0]["options"] == ["ocudu-du", "ocudu-du-2", "all of them"]
    assert len(r["risks"]) == 2 and "stay with simulated RF" in r["risks"][0]  # shown, never asked


def test_which_file_is_one_click_among_the_files_found():
    steps = [{"tool": "find_files", "args": {"name_contains": "n310"},
              "out": "2026-10-17 /home/three/ocudu/configs/gnb_n310_sdcore.yml\n"
                     "2026-10-13 /home/three/ocudu/configs/gnb_rf_n310_fdd_n3_20mhz.yml\n"
                     "2026-10-05 /home/three/ran-charms/three-n310-split8.yaml"}]
    reading = {"changes": [], "unknowns": [{"what": "which N310 configuration file to use", "question":
               "The investigation found gnb_n310_sdcore.yml (n78), gnb_rf_n310_fdd_n3_20mhz.yml (n3) and "
               "three-n310-split8.yaml. Which one should be used?"}]}
    u.file_choices(reading, steps)
    q = reading["unknowns"][0]
    assert q["files"] and q["options"] == ["/home/three/ocudu/configs/gnb_n310_sdcore.yml",
                                           "/home/three/ocudu/configs/gnb_rf_n310_fdd_n3_20mhz.yml",
                                           "/home/three/ran-charms/three-n310-split8.yaml"]
    # a change worked out from two files TossiANAF read gets the same choice
    read2 = [{"tool": "read_file", "args": {"path": "/a/x.yml"}, "out": "x"},
             {"tool": "read_file", "args": {"path": "/a/y.yml"}, "out": "y"}]
    reading = {"changes": [{"target": "ocudu-du", "evidence": ["E1", "E2"]}], "unknowns": []}
    u.file_choices(reading, read2)
    assert reading["unknowns"][0]["options"] == ["/a/x.yml", "/a/y.yml"]


def test_the_same_question_in_other_words_is_never_asked_again():
    assert u.similar("N310 hardware availability", "N310 hardware connectivity status")
    assert not u.similar("which DU to switch to N310 split-8", "which N310 configuration file to use for the switch")


def test_an_answer_binds_only_objects_that_were_offered(monkeypatch):
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: {"du-agent": list(FACTS.values())})
    reading = {"reading": "Switch ocudu-du-2 to the N310", "targets": ["ocudu-du-2"],
               "changes": [{"target": "ocudu-du-2", "what": "radio"}], "keep": []}
    u._bind_targets(reading, [["the object meant", "ocudu-du-2"], ["the file", "use first one"]],
                    {"ocudu-du", "ocudu-du-2"})
    assert reading["targets"] == ["ocudu-du-2"]                               # not the server "one"


def test_which_objects_the_change_engine_can_change_is_said_before_choosing():
    reading = {"unknowns": [{"what": "the object meant", "question": "Which one did you mean: ocudu-du, ocudu-du-2, "
                                                                     "or all of them?",
                             "options": ["ocudu-du", "ocudu-du-2", "all of them"]}]}
    u.held_note(reading, {"ocudu-du": "HelmRelease-ocudu-split/ocudu", "ocudu-du-2": None})
    q = reading["unknowns"][0]["question"]
    assert "TossiANAF can change ocudu-du itself" in q and "no adapter holds ocudu-du-2" in q


def test_the_investigation_is_shown_live_and_planning_is_never_ready(monkeypatch):
    rid = "IR-0123456789"
    with u._LOCK:
        u._READINGS[rid] = {"id": rid, "intent": INTENT, "status": "understanding", "created": time.time(),
                            "reading": {"kind": "change", "changes": [], "unknowns": []}, "answers": {"0": "x"},
                            "context": {}}
    assert u.step(rid, {"tool": "find_files", "args": {"name_contains": "n310"}, "out": "a.yml", "at": 1})
    assert u.get(rid)["live"][0]["tool"] == "find_files"
    seen = {}
    monkeypatch.setattr(u, "after_answers", lambda r, who: u.mark(r, status="ready") or "ready")
    monkeypatch.setattr(sa, "_plan_on_executor",
                        lambda rec, text, who: seen.setdefault("status", u.get(rid)["status"]) and
                        {"handled": True, "plan_id": "CP-1", "executor": "infra-agent"})
    monkeypatch.setattr(sa, "record_activity", lambda *a, **k: None)
    sa._after_confirm(u.get(rid), "operator")
    for _ in range(100):
        if u.get(rid)["status"] == "planned":
            break
        time.sleep(0.02)
    assert seen["status"] == "planning" and u.get(rid)["status"] == "planned"
    with u._LOCK:
        u._READINGS[rid]["status"] = "confirm"
    assert not u.step(rid, {"tool": "x"})                                   # only while it is being worked on


def test_a_charm_config_that_names_an_ocudu_configuration_is_followed_there(monkeypatch, tmp_path):
    """Live 2026-10-18: three-n310-split8.yaml is a Juju charm config; its header says its values follow
    /home/three/ocudu/configs/gnb_n310_sdcore.yml — that file is the profile, and the operator is told so."""
    from master_agent import profiles
    monkeypatch.setattr(profiles, "_path", lambda: str(tmp_path / "p.json"))
    monkeypatch.setattr(profiles, "_STATE", {"profiles": {}})
    monkeypatch.setattr(profiles, "_LOADED", {"done": True})
    charm = ("# Values follow the proven monolithic gNB config three:/home/three/ocudu/configs/gnb_n310_sdcore.yml\n"
             "ocudu-l1:\n  device-args: type=n3xx,addr=192.0.2.2\n")
    real = "ru_sdr:\n  device_driver: uhd\n  device_args: type=n3xx,addr=192.0.2.2\ncell_cfg:\n  band: 78\n"
    asked = []

    def read_ref(path, words):
        asked.append(path)
        return {"ok": True, "files": [{"name": "gnb_n310_sdcore.yml"}], "texts": {"gnb_n310_sdcore.yml": real}}
    name, note = u._profile_from("three-n310-split8.yaml", charm, "nitin", "/home/three/ran-charms", read_ref)
    assert name == "gnb-n310-sdcore" and "it says its values follow /home/three/ocudu/configs/gnb_n310_sdcore.yml" \
        in note and asked == ["/home/three/ocudu/configs"]
    assert profiles.get(name)["source"] == "file:/home/three/ocudu/configs/gnb_n310_sdcore.yml"


def test_a_reply_cut_off_before_its_last_brace_still_counts():
    """Live 2026-10-18: a valid step missing only its final '}' ended the investigation after 21 s."""
    t = explore.Tools(run=lambda c: "UP", kubectl=lambda a: "", facts=lambda: [], kb=lambda q: "")
    replies = iter(['{"thought": "x", "calls": [{"tool": "reach", "args": {"address": "10.0.0.1"}}]',
                    '{"finish": {"summary": "done"}}'])
    r = explore.investigate("x", ask=lambda p: next(replies), tools=t)
    assert r["stopped"] == "finished" and r["steps"][0]["tool"] == "reach"


def test_the_masters_plan_request_gets_the_plan_even_when_it_asks_something(monkeypatch):
    """Live 2026-10-18: a plan waiting for "accept the disruption?" went back as Negotiation-T, reached the master as
    "Step execution failed" with no outputs, and the change was handed to the Orchestration Center."""
    from TossiANAF_core import skills
    from TossiANAF_core.change import service
    monkeypatch.setattr(service, "is_executor", lambda n: True)
    monkeypatch.setattr(service, "start", lambda n: None)
    monkeypatch.setattr(service, "plan_change", lambda p: {"plan_id": "CP-1", "state": "clarify", "handled": True,
                                                           "questions": [{"id": "accept-disruption", "text": "?"}]})
    agent = __import__("types").SimpleNamespace(name="infra-agent")
    r = skills._change_call("plan", {"reading": {}, "negotiate": False}, agent)
    assert r.ok and r.needs_negotiation is None and r.outputs["plan_id"] == "CP-1"
    r = skills._change_call("plan", {"reading": {}}, agent)                  # a workflow step still negotiates
    assert r.needs_negotiation is not None


def test_no_answer_from_the_executor_never_hands_a_change_to_the_orchestration_center(monkeypatch):
    rid = "IR-00000000aa"
    with u._LOCK:
        u._READINGS[rid] = {"id": rid, "intent": INTENT, "status": "confirm", "created": time.time(),
                            "reading": {"kind": "change", "changes": [], "unknowns": []}, "context": {}}
    monkeypatch.setattr(sa, "_plan_on_executor", lambda rec, text, who: None)
    monkeypatch.setattr(sa, "_orchestrate", lambda *a, **k: (_ for _ in ()).throw(AssertionError("handed to OC")))
    sa._after_confirm(u.get(rid), "operator")
    for _ in range(100):
        if u.get(rid)["status"] == "failed":
            break
        time.sleep(0.02)
    assert u.get(rid)["status"] == "failed" and "did not answer" in u.get(rid)["error"]


def test_the_one_file_the_confirmed_reading_cites_is_the_profile(monkeypatch, tmp_path):
    from master_agent import profiles
    monkeypatch.setattr(profiles, "_path", lambda: str(tmp_path / "p.json"))
    monkeypatch.setattr(profiles, "_STATE", {"profiles": {}})
    monkeypatch.setattr(profiles, "_LOADED", {"done": True})
    path = "/home/three/ocudu/configs/gnb_n310_sdcore.yml"
    text = "ru_sdr:\n  device_driver: uhd\n  device_args: type=n3xx,addr=192.0.2.2\n"
    rec = {"answers": {"0": "ocudu-du-2"}, "answered_pairs": [["the object meant", "ocudu-du-2"]],
           "inv_files": {path: text},
           "investigation": {"full": [{"tool": "facts", "args": {}, "out": ""},
                                      {"tool": "read_file", "args": {"path": path}, "out": text}]},
           "reading": {"changes": [{"target": "ocudu-du-2", "to": "N310", "evidence": ["E2"]}]}}
    name, note = u.cited_profile(rec, "nitin")
    assert name == "gnb-n310-sdcore" and path in note
    rec["answers"]["1"] = "profile:other"                                     # the operator chose: never overridden
    assert u.cited_profile(rec, "nitin") == ("", "")


def test_the_masters_own_plan_request_gets_a_refused_plan_with_its_reason(monkeypatch):
    from TossiANAF_core import skills
    from TossiANAF_core.change import service
    monkeypatch.setattr(service, "is_executor", lambda n: True)
    monkeypatch.setattr(service, "start", lambda n: None)
    monkeypatch.setattr(service, "plan_change", lambda p: {"plan_id": "CP-2", "state": "refused", "handled": True,
                                                           "answer": "Not possible as asked: the chart refuses ..."})
    agent = __import__("types").SimpleNamespace(name="infra-agent")
    r = skills._change_call("plan", {"reading": {}, "negotiate": False}, agent)
    assert r.ok and "Not possible as asked" in r.outputs["answer"]          # an answer the master shows, not silence


def test_all_of_them_makes_every_offered_object_a_target(monkeypatch):
    rid = "IR-00000000bb"
    unknowns = [{"what": "the object meant", "question": "Which one?", "options": ["ocudu-du", "ocudu-du-2",
                                                                                "all of them"]}]
    with u._LOCK:
        u._READINGS[rid] = {"id": rid, "intent": INTENT, "status": "planning", "created": time.time(),
                            "reading": {"kind": "change", "targets": [], "changes": [], "unknowns": unknowns},
                            "answers": {"0": "all of them"}, "context": {}}
    monkeypatch.setattr(u, "read", lambda *a, **k: {"kind": "change", "reading": "x", "targets": ["ocudu-du"],
                                                    "changes": [{"target": "ocudu-du", "what": "radio", "to": "N310"}],
                                                    "keep": [], "unknowns": [], "assumptions": []})
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: {})
    assert u.after_answers(rid, "nitin") == "ready"
    r = u.get(rid)["reading"]
    assert r["targets"] == ["ocudu-du", "ocudu-du-2"] and [c["target"] for c in r["changes"]] == ["ocudu-du",
                                                                                                  "ocudu-du-2"]


def test_a_repair_waits_while_a_change_holds_the_workload(monkeypatch):
    """Live 2026-10-18: du-agent restarted ocudu-du-2 while a change was verifying it; the rollback then refused."""
    from master_agent import incidents
    monkeypatch.setattr(incidents, "_save", lambda: None)
    monkeypatch.setattr(incidents, "_load", lambda: None)
    monkeypatch.setattr(incidents, "_event", lambda *a, **k: None)
    monkeypatch.setattr(incidents, "MAX_REPAIRS", 6)
    monkeypatch.setattr(incidents, "_STATE", {"incidents": {}, "leases": {}, "settle": {}, "lease": None,
                                              "last_change": 0.0, "seq": 0})
    got = incidents.lease({"op": "acquire", "holder": "infra-agent", "root": "change:TX-1", "fault": "change:TX-1",
                           "addresses": ["ocudu-du-2", "ocudu-ue-2"]}, {})
    assert got.get("granted"), got
    r = incidents.lease({"op": "acquire", "holder": "du-agent", "root": "config-change:ocudu-du-2",
                         "fault": "fact:config-change:ocudu-du-2", "addresses": ["nf-ready:ocudu-du-2"]}, {})
    assert not r.get("granted") and "ocudu-du-2" in r.get("reason", "")
    other = incidents.lease({"op": "acquire", "holder": "du-agent", "root": "config-change:ocudu-du",
                             "fault": "fact:config-change:ocudu-du", "addresses": ["nf-ready:ocudu-du"]}, {})
    assert other.get("granted"), other                                     # another DU is not held


def test_a_result_that_keeps_failing_ends_the_wait_after_a_minute_not_five():
    """Operator 2026-10-18: "do you really think any client will wait that much"."""
    from TossiANAF_core.change import verify
    from TossiANAF_core.change.model import Expectation
    t = [0.0]
    v = verify.Verifier(lambda: {"nf-ready:du": {"id": "nf-ready:du", "status": "fail"}}, None, clock=lambda: t[0],
                        sleep=lambda s: t.__setitem__(0, t[0] + s))
    out = v.until([Expectation("nf-ready:du", "ok", within_s=150, hold_s=30)], set(), 300)
    assert not out.ok and t[0] <= verify.FAIL_FAST_S + 15 and "failing for" in out.failed[0]["why"]


def test_a_preset_request_is_read_without_the_slow_investigation(monkeypatch):
    from TossiANAF_core import psop_driver
    calls = []
    monkeypatch.setattr(psop_driver, "call", lambda exe, skill, params, timeout_s=60: calls.append(skill) or (
        {"presets": [{"chart": "ocudu-split", "name": "n310-sdr", "description": "split 8 over the N310"}]}
        if skill == "list-presets" else None))
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: {"du-agent": list(FACTS.values())})
    monkeypatch.setattr(u, "cards", lambda: {})
    monkeypatch.setattr(u, "_investigate", lambda *a, **k: (_ for _ in ()).throw(AssertionError("investigated")))
    seen = []
    monkeypatch.setattr(u, "_ask", lambda text: seen.append(text) or json.dumps(
        {"kind": "change", "reading": "Switch ocudu-du-2 to the N310 preset", "targets": ["ocudu-du-2"],
         "changes": [{"target": "ocudu-du-2", "what": "radio", "from": "ZeroMQ", "to": "preset:n310-sdr",
                      "words": "n310", "evidence": ["E3"]}], "unknowns": []}))
    out = u.start("switch ocudu-du-2 to n310", "nitin", {}, on_ready=lambda rec, text: {"ok": True})
    for _ in range(200):
        if u.get(out["reading_id"])["status"] != "understanding":
            break
        time.sleep(0.02)
    rec = u.get(out["reading_id"])
    assert rec["status"] == "confirm" and rec["reading"]["changes"][0]["to"] == "preset:n310-sdr"
    assert calls == ["list-presets"] and "preset:n310-sdr" in seen[0]                 # one model call, no investigation


def test_a_preset_named_in_the_words_is_the_change_even_when_the_model_hedges(monkeypatch):
    """Live 2026-10-18 (1.47): "make its configuration according to n310 sdr" — the model asked "which DU?" and "what is
    the current split?" with no change; the words name preset n310-sdr, so it is asked once more to state it."""
    steps = [{"tool": "facts", "args": {}, "out": "[du-split:ocudu-du] split 8 over ZeroMQ"},
             {"tool": "presets", "args": {}, "out": "preset:n310-sdr (ocudu-split) — split 8 over the N310\\n"
                                                     "preset:zmq (ocudu-split) — ZeroMQ"}]
    assert u.named_presets("switch our running du to 8 split according to n310 sdr", steps) == ["n310-sdr"]
    hedge = {"kind": "question", "reading": "x", "targets": [], "changes": [],
             "unknowns": [{"what": "which DU", "question": "Which DU instance is meant?"}]}
    fixed = {"kind": "change", "reading": "Switch ocudu-du to the N310 preset", "targets": ["ocudu-du"],
             "changes": [{"target": "ocudu-du", "what": "radio", "from": "ZeroMQ", "to": "preset:n310-sdr",
                          "words": "n310 sdr", "evidence": ["E2"]}], "unknowns": []}
    asks = iter([json.dumps(hedge), json.dumps(fixed)])
    seen = []
    r = u.read("switch our running du to 8 split according to n310 sdr", {"du-agent": list(FACTS.values())},
               ask=lambda t: seen.append(t) or next(asks), evidence={"steps": steps})
    assert len(seen) == 2 and "name preset:n310-sdr" in seen[1]
    assert r["changes"][0]["to"] == "preset:n310-sdr"
    assert [q["options"] for q in r["unknowns"] if q.get("options")] == [["ocudu-du", "ocudu-du-2", "all of them"]]


def test_when_the_model_keeps_hedging_the_words_still_make_the_preset_change(monkeypatch):
    """Live 2026-10-18 (1.48): even "switch ocudu-du-2 back to zmq" came back as "which DU?" after the repair round."""
    steps = [{"tool": "facts", "args": {}, "out": "[du-split:ocudu-du-2] split 8 over ZeroMQ"},
             {"tool": "presets", "args": {},
              "out": "preset:n310-sdr (ocudu-split) — N310\\npreset:zmq (ocudu-split) — ZMQ"}]
    hedge = json.dumps({"kind": "question", "reading": "x", "targets": [], "changes": [],
                        "unknowns": [{"what": "which DU", "question": "Which DU is meant?"}]})
    facts = {"du-agent": list(FACTS.values())}
    r = u.read("switch ocudu-du-2 back to zmq", facts, ask=lambda t: hedge, evidence={"steps": steps})
    assert [(c["target"], c["to"], c["source"]) for c in r["changes"]] == [("ocudu-du-2", "preset:zmq", "words")]
    assert not [q for q in r["unknowns"] if q.get("options")]               # named: nothing to ask
    r = u.read("switch our running du to 8 split according to n310 sdr", facts, ask=lambda t: hedge,
               evidence={"steps": steps})
    assert r["changes"][0]["to"] == "preset:n310-sdr"
    assert [q["options"] for q in r["unknowns"] if q.get("options")] == [["ocudu-du", "ocudu-du-2", "all of them"]]


def test_a_question_runs_at_once_and_a_change_request_never_does():
    assert u.is_question("how are my DUs doing?", {"kind": "question", "changes": []})
    assert not u.is_question("can you switch my du to 8 split with n310 config .", {"kind": "question", "changes": []})
    assert not u.is_question("what is it", {"kind": "change", "changes": []})


def test_a_preset_the_words_name_wins_over_field_edits_the_model_writes():
    """Live 2026-10-18: "switch ocudu-du-2 back to zmq" (from the N310) was read as 9 field edits, one of them wiring
    DU-2 to DU-1's soft UE; the words name preset zmq, so the change is the preset."""
    steps = [{"tool": "facts", "args": {}, "out": "[du-split:ocudu-du-2] split 8 (USRP via UHD)"},
             {"tool": "presets", "args": {},
              "out": "preset:n310-sdr (ocudu-split) — N310\npreset:zmq (ocudu-split) — ZeroMQ"}]
    fields = json.dumps({"kind": "change", "reading": "x", "targets": ["ocudu-du-2"], "changes": [
        {"target": "ocudu-du-2", "what": "ru_sdr.rx_port", "from": "", "to": "tcp://ocudu-ue-zmq.ocudu.svc:2001",
         "words": "switch ocudu-du-2 back to zmq", "evidence": ["E1"]}], "unknowns": []})
    r = u.read("switch ocudu-du-2 back to zmq", {"du-agent": list(FACTS.values())}, ask=lambda t: fields,
               evidence={"steps": steps})
    assert [(c["target"], c["to"]) for c in r["changes"]] == [("ocudu-du-2", "preset:zmq")]
