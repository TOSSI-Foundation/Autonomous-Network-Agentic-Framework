# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The understanding gate (operator 2026-10-17): "can you change my du into 8 split with n310 config. right now its in zmq
probably." was planned blind as "deploy 8 DU instances". Every intent is now read against the live facts first and the
reading is checked by code: new values quote the operator's words, a number is a count only when the words state a
count, targets are live objects, what is already so is a keep. A change waits for the operator's confirmation and is
planned from the confirmed restatement. Run:  python3 -m pytest tests/test_understand.py
"""
from __future__ import annotations

import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")

from master_agent import status_api as sa  # noqa: E402
from master_agent import understand as u  # noqa: E402

u._investigate = lambda intent, hints="", rid="": None     # unit tests: no executor to investigate with (see the test below)

INTENT = "can you change my du into 8 split with n310 config. right now its in zmq probably."
SPLIT = ("n/a — informational: what the DU is configured to be. split 8 over ZeroMQ (simulated RF); RU zmq "
         "{'tx_port': 'tcp://*:2000'}; cells [{'pci': 1, 'band': 3, 'bw_mhz': 20}]; radio peers ['ocudu-ue']")
FACTS = {
    "du-agent": [
        {"id": "du-split:ocudu-du", "status": "n/a", "owner": "du", "scope": "DU ocudu-du declared config",
         "evidence": SPLIT, "du": "ocudu-du"},
        {"id": "du-split:ocudu-du-2", "status": "n/a", "owner": "du", "scope": "DU ocudu-du-2 declared config",
         "evidence": SPLIT.replace("pci': 1", "pci': 2").replace("ocudu-ue", "ocudu-ue-2"), "du": "ocudu-du-2"},
        {"id": "du-cell:ocudu-du", "status": "ok", "owner": "du", "scope": "cell", "evidence": "cell 1 on air",
         "du": "ocudu-du"},
    ],
    "tossicore-upf-agent": [{"id": "nf-ready:upf", "status": "ok", "owner": "upf", "scope": "upf",
                          "evidence": "1/1 UPF pod Ready"}],
}

BLIND = {"kind": "change", "reading": "Scale the DU to 8 instances with an N310 split",
         "targets": ["ocudu-du"],
         "changes": [{"target": "ocudu-du", "what": "number of DU instances", "from": "1", "from_fact": "",
                      "to": "8 instances", "words": "8 split"},
                     {"target": "ocudu-du", "what": "radio", "from": "ZeroMQ", "from_fact": "du-split:ocudu-du",
                      "to": "N310", "words": "n310 config"}]}
GROUNDED = {"kind": "change",
            "reading": "Switch the radio of ocudu-du and ocudu-du-2 from ZeroMQ (simulated RF) to an N310 USRP; the "
                       "functional split stays 8.",
            "targets": ["ocudu-du", "ocudu-du-2"],
            "changes": [{"target": "ocudu-du", "what": "radio device", "from": "ZeroMQ (simulated RF)",
                         "from_fact": "du-split:ocudu-du", "to": "N310 (USRP)", "words": "n310 config"},
                        {"target": "ocudu-du-2", "what": "radio device", "from": "ZeroMQ (simulated RF)",
                         "from_fact": "du-split:ocudu-du-2", "to": "N310 (USRP)", "words": "n310 config"}],
            "keep": [{"target": "ocudu-du", "what": "functional split", "value": "8", "fact": "du-split:ocudu-du"}],
            "unknowns": [{"what": "N310 address", "question": "What is the N310's IP address?"}]}


def model(*answers):
    seen = []

    def ask(prompt):
        seen.append(prompt)
        a = answers[min(len(seen), len(answers)) - 1]
        return a if isinstance(a, str) else "<think>reasoning…</think>\n```json\n" + json.dumps(a) + "\n```"
    ask.seen = seen
    return ask


def test_the_blind_reading_of_8_split_is_caught_and_repaired():
    ask = model(BLIND, GROUNDED)
    r = u.read(INTENT, FACTS, ask=ask)
    assert len(ask.seen) == 2                                      # one repair round
    assert "is a count nobody stated" in ask.seen[1]                # the checker's finding went back to the model
    assert all("instances" not in c["to"] for c in r["changes"])
    assert {c["target"] for c in r["changes"]} == {"ocudu-du", "ocudu-du-2"}
    assert r["keep"][0]["what"] == "functional split" and r["unknowns"][0]["what"] == "N310 address"
    assert r["owners"][0] == "du-agent" and "du-split:ocudu-du" in r["facts"]
    assert all(c["from_verified"] for c in r["changes"])           # ZeroMQ (simulated RF) is what the fact says


def test_an_invented_count_is_dropped_and_the_checkers_doubt_is_never_the_operators_question():
    r = u.read(INTENT, FACTS, ask=model(BLIND, BLIND))             # the model insists
    assert [c["what"] for c in r["changes"]] == ["radio"] and r["kind"] == "change"
    assert any("count nobody stated" in f for f in r["findings"])  # recorded for TossiANAF ...
    assert not any("What did you mean" in str(x.get("question")) for x in r["unknowns"])   # ... never asked of you


def test_counts_need_count_words_and_values_need_the_operators_words():
    by_id = {f["id"]: f for fs in FACTS.values() for f in fs}
    objs = u.objects_of(FACTS)
    ok, errs = u.check({"changes": [{"target": "ocudu-du", "what": "DU count", "to": "3", "words": "3 more DUs"}]},
                       "add 3 more DUs like ocudu-du", by_id, objs)
    assert not errs and ok["changes"][0]["to"] == "3" and ok["changes"][0]["source"] == "words"
    _, errs = u.check({"changes": [{"target": "ocudu-du", "what": "DU count", "to": "8 instances", "words": "8 split"}]},
                      INTENT, by_id, objs)
    assert "count nobody stated" in errs[0]                        # the 2026-10-17 failure stays impossible
    ok, errs = u.check({"changes": [{"target": "ocudu-du", "what": "bandwidth", "to": "40 MHz", "words": "wider"}]},
                       "make ocudu-du wider", by_id, objs)
    assert not errs and ok["changes"][0]["source"] == "derived"    # said as such, worked out and checked later
    steps = [{"tool": "read_file", "args": {}, "out": "ru_sdr:\n  device_args: type=n3xx,addr=192.168.20.2"}]
    ok, _ = u.check({"changes": [{"target": "ocudu-du", "what": "radio", "to": "type=n3xx addr=192.168.20.2",
                                  "words": "", "evidence": ["E1"]}]}, "switch my du to n310", by_id, objs, steps)
    assert ok["changes"][0]["source"] == "found" and ok["changes"][0]["evidence"] == ["E1"]
    _, errs = u.check({"targets": ["ocudu-du-9"], "changes": []}, "restart ocudu-du-9", by_id, objs)
    assert "not a live object" in errs[0]
    ok, _ = u.check({"changes": [{"target": "ocudu-du", "what": "split", "from": "8", "to": "8", "words": "8 split",
                                  "from_fact": "du-split:ocudu-du"}]}, INTENT, by_id, objs)
    assert not ok["changes"] and ok["keep"][0]["value"] == "8"     # already so: a keep


def test_relevance_finds_the_owner_from_the_live_facts():
    facts, owners = u.relevant(INTENT, FACTS)
    assert owners == ["du-agent"] and facts[0][1]["id"].startswith("du-split:")
    _, owners = u.relevant("is the upf ready", FACTS)
    assert owners == ["tossicore-upf-agent"]


def _wait(rid, want, timeout_s=30.0):
    """The reading's record once its status is one of `want` — returned at once when it is; a busy machine gets up to
    timeout_s (ship runs 2026-10-29..11-01 failed here at a fixed 4 s while the code was right)."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        rec = u.get(rid)
        if rec["status"] in want:
            return rec
        time.sleep(0.02)
    return u.get(rid)


def test_a_change_waits_for_confirmation_and_is_planned_from_the_restatement(monkeypatch):
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    monkeypatch.setattr(u, "_ask", model(GROUNDED))
    monkeypatch.setattr(u, "cards", lambda: {"du-agent": "OCUDU DUs, any split: split 8 over ZeroMQ or a USRP"})
    sent = []
    monkeypatch.setattr(sa, "_orchestrate", lambda text, who, ctx, name=None, reading=None:
                        sent.append((text, who, ctx)) or {"ok": True, "execution_id": "e1", "status": "running"})
    r = sa._create_intent({"intent": INTENT, "_by": "nitin"})
    assert r["status"] == "understanding" and not sent
    rec = _wait(r["reading_id"], {"confirm", "failed"})
    assert rec["status"] == "confirm" and not sent                 # nothing planned before the operator says yes
    no = sa._create_intent({"reading_id": rec["id"], "_by": "nitin"})
    assert not no["ok"] and "N310's IP address" in no["error"] and not sent
    monkeypatch.setattr(sa, "_plan_on_executor", lambda r, text, who: {"handled": False, "why": "no adapter"})
    yes = sa._create_intent({"reading_id": rec["id"], "answers": {"0": "192.168.20.2"}, "_by": "nitin"})
    assert yes["ok"] and yes["status"] == "planning"               # a change goes to the Change Engine first
    _wait(rec["id"], {"running", "failed"})                        # ... and, held by no adapter, to the OC
    text, who, ctx = sent[0]
    assert "ocudu-du: radio device: ZeroMQ (simulated RF) -> N310 (USRP)" in text
    assert "functional split 8" in text and "N310 address: 192.168.20.2" in text
    assert "do not add, scale, create or delete" in text and ctx["operator_words"] == INTENT
    assert u.get(rec["id"])["status"] == "running"
    again = sa._create_intent({"reading_id": rec["id"], "answers": {"0": "x"}})
    assert not again["ok"]                                         # one confirmation runs one plan


def test_a_question_runs_at_once_with_the_reading(monkeypatch):
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    monkeypatch.setattr(u, "_ask", model({"kind": "question", "reading": "Is the UPF ready?", "targets": ["upf"]}))
    monkeypatch.setattr(u, "cards", lambda: {})
    sent = []
    monkeypatch.setattr(sa, "_orchestrate", lambda text, who, ctx, name=None, reading=None:
                        sent.append(text) or {"ok": True, "execution_id": "e2"})
    r = sa._create_intent({"intent": "is the upf ready?"})
    rec = _wait(r["reading_id"], {"running", "failed"})
    assert rec["status"] == "running" and rec["execution_id"] == "e2" and sent[0].startswith("Is the UPF ready?")


def test_a_question_about_a_server_without_presets_never_waits_for_an_investigation(monkeypatch):
    """Live 2026-10-20: "show me the pdu session qos" is about five, which has no presets — the fast path was skipped
    and the question waited 10 minutes for a full investigation before anything ran."""
    from TossiANAF_core import psop_driver
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    monkeypatch.setattr(u, "_ask", model({"kind": "question", "reading": "Show the PDU sessions' QoS.",
                                          "targets": ["upf"]}))
    monkeypatch.setattr(u, "cards", lambda: {})
    monkeypatch.setattr(u, "executors", lambda agents=None: ["infra-agent-five"])
    monkeypatch.setattr(psop_driver, "call", lambda exe, skill, params, timeout_s=0: {"presets": []})
    looked = []
    monkeypatch.setattr(u, "_investigate", lambda *a, **k: looked.append(a) or None)
    sent = []
    monkeypatch.setattr(sa, "_orchestrate", lambda text, who, ctx, name=None, reading=None:
                        sent.append(text) or {"ok": True, "execution_id": "e3"})
    r = sa._create_intent({"intent": "show me the pdu session qos"})
    rec = _wait(r["reading_id"], {"running", "failed"})
    assert rec["status"] == "running" and sent and not looked
    assert rec["investigation"]["stopped"] == "quick: facts"


def test_a_question_that_mentions_a_word_of_a_preset_stays_a_question(monkeypatch):
    """Live 2026-10-21: "my du is in 7.2 split or 8 split with which sdr configured?" matched 'sdr' of preset n310-sdr
    and was turned into "Switch du_cpu_percent to the operator's preset n310-sdr-20mhz"."""
    from TossiANAF_core import psop_driver
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    monkeypatch.setattr(u, "_ask", model({"kind": "question", "reading": "Which split and radio does the DU run?",
                                          "targets": ["upf"]}))
    monkeypatch.setattr(u, "cards", lambda: {})
    monkeypatch.setattr(u, "executors", lambda agents=None: ["infra-agent-three"])
    presets = [{"name": "n310-sdr", "chart": "ocudu-split", "description": "split 8 over the USRP N310"},
               {"name": "n310-sdr-20mhz", "chart": "ocudu-split", "description": "split 8, 20 MHz"},
               {"name": "ofh-liteon", "chart": "ocudu-split", "description": "split 7.2 to the LiteON"}]
    monkeypatch.setattr(psop_driver, "call", lambda exe, skill, params, timeout_s=0: {"presets": presets})
    monkeypatch.setattr(u, "_investigate", lambda *a, **k: None)
    sent = []
    monkeypatch.setattr(sa, "_orchestrate", lambda text, who, ctx, name=None, reading=None:
                        sent.append(text) or {"ok": True, "execution_id": "e4"})
    r = sa._create_intent({"intent": "my du is in 7.2 split or 8 split with which sdr configured?"})
    rec = _wait(r["reading_id"], {"running", "failed", "confirm"})
    assert rec["status"] == "running" and rec["reading"]["kind"] == "question" and not rec["reading"]["changes"]
    assert sent and "preset" not in sent[0]


def test_a_model_that_cannot_answer_fails_the_reading_and_runs_nothing(monkeypatch):
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    monkeypatch.setattr(u, "_ask", model("I think you want more DUs."))
    monkeypatch.setattr(u, "cards", lambda: {})
    sent = []
    monkeypatch.setattr(sa, "_orchestrate", lambda *a, **k: sent.append(a) or {"ok": True})
    r = sa._create_intent({"intent": INTENT})
    rec = _wait(r["reading_id"], {"failed", "confirm"})
    assert rec["status"] == "failed" and "not JSON" in rec["error"] and not sent


def test_a_stale_reading_is_not_confirmed(monkeypatch):
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    monkeypatch.setattr(u, "_ask", model(GROUNDED))
    monkeypatch.setattr(u, "cards", lambda: {})
    r = sa._create_intent({"intent": INTENT})
    rec = _wait(r["reading_id"], {"confirm"})
    u._READINGS[rec["id"]]["updated"] -= u.KEEP_S + 1
    out, why = u.confirm(rec["id"], {"0": "1.2.3.4"}, "nitin")
    assert out is None and "older than the live state" in why


def test_my_du_with_two_dus_is_a_question_but_the_cu_is_not_a_sibling():
    def nf(name, fams):
        return [{"id": f"{f}:{name}", "status": "ok", "scope": name, "evidence": f"{f} of {name}"} for f in fams]
    facts = {"du-agent": nf("ocudu-du", ["du-split", "du-cell", "du-f1c", "nf-ready", "config-change"])
             + nf("ocudu-du-2", ["du-split", "du-cell", "du-f1c", "nf-ready", "config-change"]),
             "cu-agent": nf("ocudu-cu", ["cu-f1c", "cu-n2", "cu-gtpu", "nf-ready", "config-change"])}
    by_id = {f["id"]: f for fs in facts.values() for f in fs}
    objs = u.objects_of(facts)
    ch = {"target": "ocudu-du", "what": "radio", "from": "", "to": "the lab radio", "words": "the lab radio"}
    r, _ = u.check({"changes": [ch]}, "switch my du to the lab radio", by_id, objs)
    assert r["unknowns"][0]["question"] == "Which one did you mean: ocudu-du, ocudu-du-2, or all of them?"
    r, _ = u.check({"changes": [ch]}, "switch both DUs to the lab radio", by_id, objs)
    assert not r["unknowns"]                                       # "both" says which
    r, _ = u.check({"changes": [ch]}, "switch ocudu-du to the lab radio", by_id, objs)
    assert not r["unknowns"]                                       # named: no question
    cu = {"target": "ocudu-cu", "what": "tac", "to": "7", "words": "tac 7"}
    r, _ = u.check({"changes": [cu]}, "set the cu tac 7", by_id, objs)
    assert not r["unknowns"]                                       # the only CU: nothing to ask


def test_equipment_values_come_from_profiles_or_the_operator():
    p = u.prompt("make du 7.2 split with liteon config", [], {}, [], profiles=[])
    assert "ONLY from a profile, a configuration file the investigation found, or the operator" in p
    assert "- (none yet)" in p
    p = u.prompt("x", [], {}, [], profiles=[{"name": "liteon-lab", "summary": "ofh: given by nitin"}])
    assert "- liteon-lab: ofh: given by nitin" in p


# ---- the operator's answers (live 2026-10-18: "ocudu-du" + "take reference from /home/three/ocudu/configs/") ---------
N310 = """ru_sdr:
  device_driver: uhd
  device_args: type=n3xx,addr=192.0.2.2,mgmt_addr=192.0.2.3
  clock: external
  srate: 23.04
cell_cfg:
  band: 3
  dl_arfcn: 368500
  plmn: "31501"
  tac: 7
"""
FILES = {"files": [{"name": "gnb_n310_tossicore.yml", "size": 900, "mtime": 3.0, "backup": False, "hits": ["n310"]},
                   {"name": "gnb_n310_aether_ims.yml", "size": 900, "mtime": 9.0, "backup": False, "hits": ["n310"]},
                   {"name": "gnb_n310_aether_ims.yml.bak.4rx", "size": 900, "mtime": 1.0, "backup": True,
                    "hits": ["n310"]}],
         "texts": {"gnb_n310_tossicore.yml": N310, "gnb_n310_aether_ims.yml": N310,
                   "gnb_n310_aether_ims.yml.bak.4rx": N310}, "ok": True}
ASKED = {"kind": "question", "reading": "Switch one DU to split 8 with an N310 config; which DU and which config?",
         "targets": [], "changes": [],
         "unknowns": [{"what": "which DU", "question": "Which DU: ocudu-du or ocudu-du-2?"},
                      {"what": "n310 config", "question": "What does 'n310 config' refer to?"}]}
CONCRETE = {"kind": "change", "reading": "Switch the radio of ocudu-du from ZeroMQ to the N310 in profile "
                                         "gnb-n310-tossicore; the split stays 8.",
            "targets": ["ocudu-du"],
            "changes": [{"target": "ocudu-du", "what": "radio", "from": "ZeroMQ (simulated RF)",
                         "from_fact": "du-split:ocudu-du", "to": "profile gnb-n310-tossicore",
                         "words": "profile:gnb-n310-tossicore"}],
            "keep": [{"target": "ocudu-du", "what": "functional split", "value": "8", "fact": "du-split:ocudu-du"}]}


def test_a_folder_answer_becomes_a_choice_then_a_profile_then_a_concrete_change(monkeypatch, tmp_path):
    from master_agent import profiles
    monkeypatch.setattr(profiles, "_path", lambda: str(tmp_path / "profiles.json"))
    monkeypatch.setattr(profiles, "_STATE", {"profiles": {}})
    monkeypatch.setattr(profiles, "_LOADED", {"done": True})
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    monkeypatch.setattr(u, "cards", lambda: {})
    asks = model(ASKED, ASKED, CONCRETE)       # facts first, then the investigated reading, then the answered one
    monkeypatch.setattr(u, "_ask", asks)
    seen = []
    monkeypatch.setattr(u, "_read_reference", lambda path, words: seen.append((path, words)) or FILES)
    planned = []
    monkeypatch.setattr(sa, "_plan_on_executor", lambda r, text, who: planned.append((r, text)) or
                        {"handled": True, "plan_id": "CP-1", "executor": "infra-agent", "state": "clarify"})
    r = sa._create_intent({"intent": "can you switch my du to 8 split with n310 config .", "_by": "nitin"})
    rec = _wait(r["reading_id"], {"confirm"})
    assert rec["reading"]["kind"] == "question" and len(rec["reading"]["unknowns"]) == 2
    out = sa._create_intent({"reading_id": rec["id"], "_by": "nitin", "answers": {
        "0": "ocudu-du", "1": "configuration file, take reference from /home/three/ocudu/configs/ there you will "
                             "find multiple n310 configs"}})
    assert out["status"] == "planning"
    rec = _wait(rec["id"], {"confirm", "failed"})
    assert seen[0][0] == "/home/three/ocudu/configs" and "n310" in seen[0][1]
    q = rec["reading"]["unknowns"][0]
    assert q["options"] == ["gnb_n310_aether_ims.yml", "gnb_n310_tossicore.yml"]     # newest first, no backup
    assert not planned                                                         # nothing planned while it asks
    bad = sa._create_intent({"reading_id": rec["id"], "_by": "nitin", "answers": {"0": "other.yml"}})
    assert not bad["ok"] and "choose one of the listed files" in bad["error"]
    sa._create_intent({"reading_id": rec["id"], "_by": "nitin", "answers": {"0": "gnb_n310_tossicore.yml"}})
    rec = _wait(rec["id"], {"planned", "failed"})
    assert rec["status"] == "planned", rec.get("error")
    assert profiles.get("gnb-n310-tossicore")["source"] == "file:/home/three/ocudu/configs/gnb_n310_tossicore.yml"
    assert "ocudu-du" in asks.seen[-1] and "profile:gnb-n310-tossicore" in asks.seen[-1]   # read again WITH answers
    reading, text = planned[0]
    assert reading["reading"]["kind"] == "change" and reading["answers"]["0"] == "profile:gnb-n310-tossicore"
    assert "ocudu-du: radio: ZeroMQ (simulated RF) -> profile gnb-n310-tossicore" in text


def test_a_single_matching_file_is_taken_without_asking(monkeypatch, tmp_path):
    from master_agent import profiles
    monkeypatch.setattr(profiles, "_path", lambda: str(tmp_path / "p.json"))
    monkeypatch.setattr(profiles, "_STATE", {"profiles": {}})
    monkeypatch.setattr(profiles, "_LOADED", {"done": True})
    one = {**FILES, "files": FILES["files"][:1]}
    rid = "IR-one"
    u._READINGS[rid] = {"id": rid, "intent": "switch ocudu-du to n310", "by": "x", "context": {}, "status": "planning",
                        "created": time.time(), "updated": time.time(), "answers": {"0": "see /home/three/cfg"},
                        "reading": {**ASKED, "unknowns": ASKED["unknowns"][1:]}}
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    monkeypatch.setattr(u, "cards", lambda: {})
    st = u.after_answers(rid, "x", read_ref=lambda p, w: one, ask=model(CONCRETE))
    assert st == "ready" and u.get(rid)["answers"]["0"] == "profile:gnb-n310-tossicore"
    assert "saved as profile gnb-n310-tossicore" in u.get(rid)["notes"][0]


def test_reading_a_folder_is_bounded_and_matches_the_operators_words():
    from TossiANAF_core.change import reference
    assert "outside the folders" in reference.allowed("/etc/shadow")
    assert "not a plain absolute path" in reference.allowed("/home/../etc")
    listing = "gnb_n310_tossicore.yml\t900\t3\nb210_gnb.yml\t800\t2\nCMakeLists.txt\t300\t1\nbig.yml\t999999\t1\n"
    files = {"/home/x/gnb_n310_tossicore.yml": N310, "/home/x/b210_gnb.yml": "ru_sdr: {device_args: type=b200}"}

    def run(cmd):
        if cmd.startswith("find "):
            return listing
        return files[cmd.split(" ", 1)[1].strip("'")]
    out = reference.read("/home/x", reference.words_of("switch my du to n310"), run=run)
    assert [f["name"] for f in out["files"]] == ["gnb_n310_tossicore.yml"] and "n310" in out["files"][0]["hits"]
    assert reference.path_in("take reference from /home/three/ocudu/configs/ there") == "/home/three/ocudu/configs/"
    assert reference.words_of("switch my du to n310", "take reference from /home/three/ocudu/configs/") == {"n310"}


def test_your_answers_bind_and_a_chosen_profile_is_never_asked_for_again(monkeypatch, tmp_path):
    """Live 2026-10-18 (second round): the operator answered ocudu-du and picked gnb_n310_tossicore.yml; the re-read aimed
    at ocudu-du-2 (the question it was fed had listed both) and asked for 'the specific values from the file'."""
    from master_agent import profiles
    monkeypatch.setattr(profiles, "_path", lambda: str(tmp_path / "p.json"))
    monkeypatch.setattr(profiles, "_STATE", {"profiles": {}})
    monkeypatch.setattr(profiles, "_LOADED", {"done": True})
    two = {"du-agent": FACTS["du-agent"] + [
        {"id": f"{x}:ocudu-du-2", "status": "ok", "scope": "ocudu-du-2", "evidence": x} for x in ("du-cell", "du-f1c")]
        + [{"id": f"du-f1c:ocudu-du", "status": "ok", "scope": "ocudu-du", "evidence": "f1"}]}
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: two)
    monkeypatch.setattr(u, "cards", lambda: {})
    wrong = {"kind": "change", "reading": "Apply profile gnb-n310-tossicore to DU ocudu-du-2.",
             "targets": ["ocudu-du-2"],
             "changes": [{"target": "ocudu-du-2", "what": "configuration profile", "from": "split 8 over ZeroMQ",
                          "from_fact": "du-split:ocudu-du-2", "to": "gnb-n310-tossicore profile",
                          "words": "profile:gnb-n310-tossicore"}],
             "unknowns": [{"what": "specific configuration values",
                           "question": "What are the specific configuration values (sdr radio settings, cell_cfg "
                                       "parameters) from gnb_n310_tossicore.yml that should be applied?"}]}
    asks = model(wrong)
    rid = "IR-bind"
    u._READINGS[rid] = {"id": rid, "intent": "can you switch my du to 8 split with n310 config .", "by": "x",
                        "context": {}, "status": "planning", "created": time.time(), "updated": time.time(),
                        "answered_pairs": [["the object meant", "ocudu-du"]], "answered_whats": ["the object meant"],
                        "ref_texts": {"gnb_n310_tossicore.yml": N310}, "answers": {"0": "gnb_n310_tossicore.yml"},
                        "reading": {"kind": "question", "reading": "x", "targets": [], "changes": [], "unknowns": [
                            {"what": "reference file in /home/three/ocudu/configs",
                             "ref_path": "/home/three/ocudu/configs", "options": ["gnb_n310_tossicore.yml"],
                             "question": "Which one?"}]}}
    st = u.after_answers(rid, "x", ask=asks)
    rec = u.get(rid)
    assert st == "ready", rec["reading"]["unknowns"]                         # the profile answers the values
    assert rec["reading"]["targets"] == ["ocudu-du"]                          # your answer binds
    assert [c["target"] for c in rec["reading"]["changes"]] == ["ocudu-du"]
    assert "ocudu-du-2" not in rec["reading"]["reading"]
    p = asks.seen[-1]
    assert "the object meant: ocudu-du" in p and "Which one did you mean" not in p   # subject: answer, no alternatives
    assert "device_args: type=n3xx,addr=192.0.2.2" in p                      # the model SEES the profile's values


def test_live_2026_10_18_a_composite_value_is_kept_honestly_and_which_du_is_asked():
    """The reading packed every parameter into one value and aimed at ocudu-du-2; the checker rejected it and asked the
    operator its own errors ("[...digits] is not in ... What did you mean?") — and the 'which DU' choice never came."""
    two = {"du-agent": FACTS["du-agent"] + [
        {"id": f"{x}:ocudu-du-2", "status": "ok", "scope": "ocudu-du-2", "evidence": x} for x in ("du-cell", "du-f1c")]
        + [{"id": "du-f1c:ocudu-du", "status": "ok", "scope": "ocudu-du", "evidence": "f1"}]}
    by_id = {f["id"]: f for fs in two.values() for f in fs}
    objs = u.objects_of(two)
    r = {"kind": "change", "targets": ["ocudu-du-2"],
         "reading": "Switch DU ocudu-du-2 from split 8 over ZeroMQ to split 8 over N310 using the N310 profile.",
         "changes": [{"target": "ocudu-du-2", "what": "radio interface configuration", "from": "split 8 over ZeroMQ",
                      "to": "split 8 over N310 USRP with device-args: type=n3xx, addr=192.168.20.2, "
                            "mgmt_addr=192.168.1.73, sample-rate=61.44, tx-gain=45, rx-gain=70",
                      "words": "switch my du to 8 split with n310 config", "evidence": ["E3", "E9"]}]}
    out, errs = u.check(r, "switch my du to 8 split with n310 config", by_id, objs, steps=[])
    assert [c["target"] for c in out["changes"]] == ["ocudu-du-2"] and out["changes"][0]["source"] == "derived"
    assert not errs
    which = [q for q in out["unknowns"] if q.get("options")]
    assert which and which[0]["options"] == ["ocudu-du", "ocudu-du-2", "all of them"]
    assert not any("What did you mean" in str(q.get("question")) for q in out["unknowns"])


def test_pending_readings_are_listed_for_any_browser():
    """2026-10-20: an intent sent to the API waited for a confirmation the Ask TossiANAF tab could not show."""
    from master_agent import understand
    understand._READINGS.clear()
    understand._READINGS.update({
        "IR-a": {"id": "IR-a", "intent": "old", "status": "done", "created": 1.0, "by": "op"},
        "IR-b": {"id": "IR-b", "intent": "switch my DU", "status": "confirm", "created": 3.0, "by": "op"},
        "IR-c": {"id": "IR-c", "intent": "first", "status": "understanding", "created": 2.0, "by": "op"}})
    assert [r["id"] for r in understand.pending()] == ["IR-b", "IR-c"]
    understand._READINGS.clear()


def test_the_investigation_is_told_the_namespaces_and_releases_it_works_in(monkeypatch):
    """2026-10-20: asked about the core on five, the model guessed namespace 'tossicore' / release 'tossicore-core' (five's are
    aether-5gc / tossi-core) and every look-up came back empty. The prompt carries the measured names."""
    import json as _json
    from TossiANAF_core.change import explore
    from TossiANAF_core.change.adapters import helm
    monkeypatch.setenv("TOSSIANAF_NAMESPACES", "aether-5gc")
    monkeypatch.setattr(helm.Host, "helm", lambda self, args, timeout=30: (0, _json.dumps([{"name": "tossi-core", "chart": "core-chart-4.1.3"}])))
    explore._WHERE.update(at=0.0, text="")
    p = explore.prompt("how many subscribers does the core have?", "", [])
    assert "aether-5gc" in p and "tossi-core (namespace aether-5gc, chart core-chart-4.1.3)" in p and "never guess" in p
    explore._WHERE.update(at=0.0, text="")


def test_a_preset_change_no_change_engine_holds_is_never_handed_to_the_orchestration_center(monkeypatch):
    """Live 2026-10-21: "switch cpu-governor:ocudu-du to preset ofh-liteon" was not planned by an executor and went to
    the Orchestration Center, whose 'Execute' step started improvising on a CPU governor."""
    rid = "IR-preset-oc"
    u._READINGS[rid] = {"id": rid, "intent": "change our DU to split 7.2 with the LiteON", "by": "nitin", "context": {},
                        "status": "confirm", "created": time.time(), "updated": time.time(), "answers": {},
                        "reading": {"kind": "change", "reading": "x", "targets": ["cpu-governor:ocudu-du"],
                                    "changes": [{"target": "cpu-governor:ocudu-du", "what": "configuration", "from": "",
                                                 "to": "preset:ofh-liteon"}], "unknowns": []}}
    monkeypatch.setattr(u, "cited_profile", lambda rec, who, read_ref=None: ("", ""))
    monkeypatch.setattr(sa, "_plan_on_executor", lambda r, text, who: {"handled": False,
                                                                       "why": "no adapter holds cpu-governor:ocudu-du"})
    sent = []
    monkeypatch.setattr(sa, "_orchestrate", lambda *a, **k: sent.append(a) or {"ok": True})
    sa._after_confirm(u._READINGS[rid], "nitin")
    rec = _wait(rid, {"failed"})
    assert rec["status"] == "failed" and "preset:ofh-liteon is applied only by the Change Engine" in rec["error"]
    assert not sent


def test_the_object_of_a_fact_is_its_last_part_and_a_workload_wins():
    """Live 2026-10-21: 'our DU' became cpu-governor:ocudu-du (from host:cpu-governor:ocudu-du), sorted before ocudu-du."""
    by = {"du": [{"id": "host:cpu-governor:ocudu-du", "status": "n/a", "du": "ocudu-du"},
                 {"id": "du-split:ocudu-du", "status": "ok", "du": "ocudu-du"},
                 {"id": "du-metrics", "status": "ok"}]}
    objs = u.objects_of(by)
    assert "cpu-governor:ocudu-du" not in objs and "ocudu-du" in objs
    facts = [("du", f) for f in by["du"]]
    r = u._preset_reading("ofh-liteon", "change our DU to split 7.2 with the LiteON", {**objs, "du-split": {"du"}},
                          facts, [])
    assert r["changes"][0]["target"] == "ocudu-du"


def test_a_question_the_facts_answer_is_answered_at_once_without_a_plan(monkeypatch):
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    monkeypatch.setattr(u, "_ask", model({"kind": "question", "reading": "Is the UPF ready?", "targets": ["upf"],
                                          "answer": "Yes — the UPF is ready [nf-ready:upf]."}))
    monkeypatch.setattr(u, "cards", lambda: {})
    sent = []
    monkeypatch.setattr(sa, "_orchestrate", lambda *a, **k: sent.append(a) or {"ok": True, "execution_id": "e9"})
    r = sa._create_intent({"intent": "is the upf ready?"})
    rec = _wait(r["reading_id"], {"running", "failed"})
    assert rec["execution_id"].startswith("local-") and not sent                  # no plan, no agent round-trips
    run = sa._intent_run(rec["execution_id"])
    assert run["status"] == "success" and "UPF is ready" in run["answer"]


def test_a_question_the_facts_do_not_answer_is_looked_up_read_only_then_answered(monkeypatch):
    """Live 2026-10-21: "what is my qos of pdu session" ran a 4-step plan for 6 min and answered "the QoS telemetry is
    not exposed" — the QoS is in the core's own configuration, which TossiANAF can read."""
    monkeypatch.setattr(u, "_facts_by_agent", lambda now: FACTS)
    replies = iter([{"kind": "question", "reading": "The QoS of the UE's PDU session.", "targets": ["upf"],
                     "answer": "", "lookup": "the device group's ue-dnn-qos in the core's subscriber config"},
                    {"kind": "question", "reading": "The QoS of the UE's PDU session.", "targets": ["upf"],
                     "answer": "5QI 9, ARP 6, AMBR 1000 Mbps (E1)."}])
    monkeypatch.setattr(u, "_ask", lambda prompt: json.dumps(next(replies)))
    monkeypatch.setattr(u, "cards", lambda: {})
    hints = []
    monkeypatch.setattr(u, "_investigate", lambda intent, hints_="", rid="", **k: hints.append(k.get("hints") or hints_)
                        or {"steps": [{"tool": "kubectl_get", "args": {"kind": "configmaps", "name": "simapp"},
                                       "out": "ue-dnn-qos: qci 9, arp 6, dnn-mbr 1000"}], "findings": [],
                            "decisions": [], "summary": "", "files": {}, "held": {}})
    sent = []
    monkeypatch.setattr(sa, "_orchestrate", lambda *a, **k: sent.append(a) or {"ok": True, "execution_id": "e9"})
    r = sa._create_intent({"intent": "what is my qos of pdu session"})
    rec = _wait(r["reading_id"], {"running", "failed"})
    run = sa._intent_run(rec["execution_id"])
    assert not sent and "5QI 9" in run["answer"] and "ue-dnn-qos" in hints[0]
    assert "kubectl_get" in run["steps"][-1]["answer"]


def test_a_configuration_question_is_answered_from_a_config_search_in_one_reading(monkeypatch):
    """Live 2026-10-21: "what is my qos of pdu session" explored for 300-500 s and never opened the subscriber config."""
    from TossiANAF_core import psop_driver
    assert u.config_terms("what is my qos of pdu session")[:3] == ["5qi", "ambr", "arp"]
    assert u.config_terms("is my phone connected?") == []
    monkeypatch.setattr(u, "executors", lambda agents=None: ["infra-agent-five"])
    monkeypatch.setattr(psop_driver, "call", lambda e, skill, p, timeout_s=0: {"hits": [
        "aether-5gc/simapp/simapp.yaml:88\nue-dnn-qos:\n  dnn-mbr-downlink: 1000\n  traffic-class:\n    qci: 9\n    arp: 6"]})
    found = u.config_search("what is my qos of pdu session")
    assert found and found[0]["tool"] == "config_search@five" and "qci: 9" in found[0]["out"]


def test_the_config_search_skill_greps_configmaps_and_masks_credentials(monkeypatch):
    from TossiANAF_core import skills
    from TossiANAF_core.change.adapters import helm
    cms = {"items": [{"metadata": {"namespace": "aether-5gc", "name": "simapp"}, "data": {"simapp.yaml": "\n".join([
        "device-groups:", "  ue-dnn-qos:", "    dnn-mbr-uplink: 1000", "    traffic-class:", "      qci: 9",
        "      arp: 6", "  key: 465B5CE8B199B49FAA5F0A2EE238A6BC", "  opc: E8ED289DEBA952E4283B54E88E6183CA"])}},
        {"metadata": {"namespace": "kube-system", "name": "x"}, "data": {"a": "qci: 1"}}]}
    monkeypatch.setattr(helm.Host, "kubectl", lambda self, args, **k: (0, json.dumps(cms)))
    r = skills.ConfigSearch().run({"terms": ["qci", "arp"]}, {}, None)
    txt = "\n".join(r.outputs["hits"])
    assert "simapp" in txt and "qci: 9" in txt and "kube-system" not in txt
    assert "465B5CE8B199B49FAA5F0A2EE238A6BC" not in txt and "E8ED289DEBA952E4283B54E88E6183CA" not in txt


def test_connecting_or_pointing_something_is_a_change():
    """Live 2026-10-28: "Connect the CU ... point the CU at the AMF" was read as a question and looked up for minutes."""
    from master_agent import understand
    assert understand._CHANGE_VERB.search("Connect the CU on server three to TossiCore: point the CU at the AMF")
    assert not understand._CHANGE_VERB.search("Is my network healthy?")


def test_a_fact_the_operator_was_asked_for_is_looked_up_instead():
    """Live 2026-10-28: the operator was asked for the CU's live names and its current AMF setting."""
    from master_agent import understand
    r = {"lookup": "", "unknowns": [
        {"what": "live names", "question": "What are the exact live names of the CU on server three?"},
        {"what": "current AMF endpoint", "question": "What is the current AMF endpoint configuration of the CU?"},
        {"what": "target band", "question": "Which band should the cell use, 3 or 78?"}]}
    got = understand.lookups(r)
    assert "live names" in got and "current AMF endpoint" in got and "band" not in got
    assert understand.lookups({"lookup": "", "unknowns": []}) == ""


def test_a_question_about_what_the_network_does_is_a_fact_and_a_choice_is_asked():
    from master_agent import understand
    assert understand._is_fact_ask({"question": "What PLMN, TAC, and slices does the AMF in TossiCore serve?"})
    assert not understand._is_fact_ask({"question": "Which band should the cell use?"})
    assert not understand._is_fact_ask({"question": "Use band 3 or 78?"})


def test_a_value_the_network_measured_wins_over_the_models_guess():
    """Live 2026-10-28: "point the CU at the AMF" was read as cu_cp.amf.addrs -> 192.168.1.113 (the CU's own server);
    the CU fact measured the core's AMF at 192.168.1.111."""
    from master_agent import understand
    facts = {"cu-amf-target:ocudu-cu": {"id": "cu-amf-target:ocudu-cu", "status": "unknown", "evidence": "the CU ...",
                                        "suggest": {"target": "ocudu-cu", "what": "cu_cp.amf.addrs",
                                                    "to": "192.168.1.111", "why": "the core's AMF"}}}
    raw = {"kind": "change", "reading": "point the CU at the AMF", "targets": ["ocudu-cu"],
           "changes": [{"target": "ocudu-cu", "what": "cu_cp.amf.addrs", "from": "192.168.1.115",
                        "to": "192.168.1.113", "words": "point the CU at the AMF"}]}
    reading, errs = understand.check(raw, "point the CU at the AMF", facts, {"ocudu-cu": {"cu-agent"}}, [])
    assert reading["changes"][0]["to"] == "192.168.1.111" and reading["changes"][0]["source"] == "found"
    raw["changes"][0]["words"], raw["changes"][0]["to"] = "point the CU at 10.0.0.9", "10.0.0.9"
    reading, errs = understand.check(raw, "point the CU at 10.0.0.9", facts, {"ocudu-cu": {"cu-agent"}}, [])
    assert reading["changes"][0]["to"] == "10.0.0.9"                 # the operator's own value always wins
