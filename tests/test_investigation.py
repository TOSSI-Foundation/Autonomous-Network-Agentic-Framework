# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Investigation scorecard (offline): diagnosis stage 3 must PROVE a cause from evidence it gathered itself, never
count a quote that is not in the evidence, never run anything but a validated read-only check, and always finish.
The replayed world is today's real bessd crash (2026-09-25 06:55): the crash log's backtrace, the UPF config and
the pfcp-agent log as they were on server three.
Run:  python3 tests/test_investigation.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_NOISE_GATE"] = "off"   # the investigation machinery under test (the gate: test_fast_path)
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"          # local gate tests (the master has tests/test_master.py)
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"          # no gateway in unit tests (production fails closed)
os.environ["AGENT_MEMORY_PATH"] = os.path.join(tempfile.mkdtemp(), "skillhub.db")

from TossiANAF_core import checks, config, investigate, memory, model, tools  # noqa: E402
# the switch these modules read once, at import: set on the module (conftest undoes it after this file)
from TossiANAF_core import investigate as _sw_investigate  # noqa: E402
_sw_investigate.NOISE_GATE = False

CRASH_T = time.time() - 300
BACKTRACE = ("2026-09-25T06:55:02.868631058Z F0925 06:55:02.868511 69865 debug.cc:407] A critical error has occured. "
             "Aborting...\n2026-09-25T06:55:02.868650316Z Signal: 11 (Segmentation fault), si_code: 128 (SI_KERNEL: "
             "sent by the kernel)\n2026-09-25T06:55:02.868666538Z Backtrace (recent calls first) ---\n"
             "2026-09-25T06:55:02.868669419Z (0): bessd(_ZN11FlowMeasure16CommandReadStatsERKN4bess2pb25FlowMeasure"
             "CommandReadArgE+0xe48) [0x5555c9dc5838]\n2026-09-25T06:55:02.868674152Z (2): bessd(_ZNK13ModuleBuilder10"
             "RunCommandEP6Module+0xd9) [0x5555c9cbd089]")
PFCP_LOG = ("2026-09-25T06:55:03.309149832Z 2026-09-25T06:55:03.309Z\tERROR\tpfcpiface/bess.go:861\tpdrLookup method "
            "failed with resp: <nil>, err: rpc error: code = Unavailable desc = error reading from server: EOF\n") + "\n".join(f"2026-09-25T{t}.309185862Z 2026-09-25T{t}.309Z\tERROR\tpfcpiface/bess.go:449\tpreQosFlowMeasure "
                     f"read failed: rpc error: code = Unavailable desc = error reading from server: EOF"
                     for t in ("04:56:18", "04:58:48", "05:09:33", "06:55:03"))
PODS = [{"metadata": {"name": "upf-0"}, "spec": {"containers": [{"name": "bessd"}, {"name": "pfcp-agent"}]},
         "status": {"containerStatuses": [
             {"name": "bessd", "restartCount": 4, "state": {"running": {"startedAt": "2026-09-25T06:55:04Z"}},
              "lastState": {"terminated": {"reason": "Error", "exitCode": 1, "finishedAt": "2026-09-25T06:55:03Z"}}},
             {"name": "pfcp-agent", "restartCount": 0, "state": {"running": {"startedAt": "2026-09-25T03:28:31Z"}}}]}}]
RAN: list[list[str]] = []


def _kubectl(args, timeout=30):
    RAN.append(args)
    if args[:2] == ["logs", "upf-0"] and "--previous" in args and "bessd" in args:
        return BACKTRACE
    if args[:2] == ["logs", "upf-0"] and "pfcp-agent" in args:
        return PFCP_LOG
    if args[:3] == ["get", "configmap", "upf"]:
        return json.dumps({"data": {"upf.jsonc": '{"mode": "af_packet", "measure_flow": true, "measure_upf": true, '
                                                 '"workers": 1}'}})
    return "[tool-error] not in the replay"


def world():
    RAN.clear()
    tools._kubectl = _kubectl
    checks._pods = lambda: PODS
    config.llm_enabled = lambda: True
    stored = []
    investigate.semantic.remember_incident = lambda *a: stored.append(a)
    return stored


def F(fid, ok, ev, **kw):
    return model.fact(fid, ok, "upf", ev, source="test", scope="s", **kw)


FACTS = [F("restart:bessd", True, "bessd in upf-0 restarted 4x; last exit Error code 1 at 2026-09-25T06:55:03Z; crash: "
           "['Signal: 11 (Segmentation fault)']; pfcp-agent operations just before the crash: ['session-release -0.3s', "
           "'session-add -8.1s']", finished_at=CRASH_T),
         F("routectl-connected", False, "routectl lost bessd ('BESS daemon not connected' at 06:55:13)"),
         F("bess-core-routes", False, "BESS coreRoutes is EMPTY — nothing added since bessd started at 06:55:04"),
         F("restart:pfcp-agent", True, "pfcp-agent in upf-0 has never restarted (running since 2026-09-25T03:28:31Z)"),
         model.fact("subscriber:001010100007489", False, "cp", "UDR has no auth keys for imsi-001010100007489",
                    source="udr log", scope="s")]


def ROOT():
    return {"fact": dict(FACTS[0], event=True), "explains": ["routectl-connected", "bess-core-routes"]}


class Dom:
    name = "tossicore-upf-agent"


def _stage_of_prompt(p: str) -> str:
    return ("review" if "STRICT, adversarial reviewer" in p else "falsifier" if "You are the FALSIFIER" in p
            else "adjudicate" if "You ADJUDICATE" in p else "prover")


def _stage_of_reply(r) -> str | None:
    if isinstance(r, dict):
        return ("review" if "verdicts" in r else "falsifier" if ("claims" in r or "refutations" in r)
                else "adjudicate" if "valid" in r else "prover")
    return next((st for st in ("review", "falsifier", "adjudicate") if st[:8] in str(r)), None)   # "review down"


def _of(prompts: list[str], stage: str) -> list[str]:
    return [p for p in prompts if _stage_of_prompt(p) == stage]


def _script(replies):
    """Each scripted reply goes to the stage that asks for it (review and falsifier run at the same time, so the
    ORDER of their calls is not fixed): the next unused reply for that stage, a stage-less string for any."""
    queue, prompts, lock = list(replies), [], threading.Lock()

    def chat(*a, **k):
        stage = _stage_of_prompt(a[3])
        with lock:
            prompts.append(a[3])
            i = next((n for n, r in enumerate(queue) if _stage_of_reply(r) in (stage, None)), None)
            if i is None:
                raise StopIteration
            r = queue.pop(i)
        return json.dumps(r)
    config.chat = chat
    return prompts


def _run(replies, root=None):
    prompts = _script(replies)
    root = root or ROOT()
    st = {"key": investigate.occurrence(Dom.name, root["fact"]), "status": "running", "started": time.time()}
    investigate._run(st, Dom(), [dict(f) for f in FACTS], root, "fact:restart:bessd", {"hypotheses": []})
    return st, prompts


def c(i, q):
    return {"id": i, "quote": q}


H_FM = "the pfcp-agent's FlowMeasure stats read (measure_flow) crashes bessd"
H_OOM = "bessd was OOM-killed"
H_PDR = "a PDR rule delete during session release crashed bessd"


# --------------------------------------------------------------------------- the whole loop, today's crash
def test_i1_the_crash_is_proven_from_evidence_the_agent_gathered_itself():
    stored = world()
    st, prompts = _run([
        {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "Segmentation fault")]},
                        {"id": "H2", "cause": H_OOM, "supported_by": []},
                        {"id": "H3", "cause": H_PDR, "supported_by": [c("restart:bessd", "session-release -0.3s")]}],
         "best": "H3", "check": {"tool": "previous_log", "args": {"pod": "upf-0", "container": "bessd"},
                                 "expect": "the backtrace names the crashing function"}, "conclusion": "open"},
        {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [
                            c("check:1", "(0): bessd(_ZN11FlowMeasure16CommandReadStats"),
                            c("check:1", "OOMKilled at 06:55")]},                       # invented: must not count
                        {"id": "H2", "cause": H_OOM},
                        {"id": "H3", "cause": H_PDR, "contradicted_by": [c("check:1", "_ZN11FlowMeasure16CommandReadStats")]}],
         "best": "H1", "check": {"tool": "container_status", "args": {"pod": "upf-0", "container": "bessd"},
                                 "expect": "reason OOMKilled supports H2, Error refutes it"}, "conclusion": "..."},
        {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("check:1", "FlowMeasure16CommandReadStats"),
                                                                     c("restart:bessd", "Segmentation fault")]},
                        {"id": "H2", "cause": H_OOM, "contradicted_by": [c("check:2", '"reason": "Error"')]}],
         "best": "H1", "check": None,
         "conclusion": "bessd crashed inside FlowMeasure::CommandReadStats [check:1] ..."},
        {"verdicts": [{"n": i, "valid": True, "why": "ok"} for i in range(1, 8)]},         # the proof review (the
        # round-2 citation of check:1 is kept in round 3: the ledger persists between rounds)
        FALSIFIER_OK])                                                                     # nothing breaks it
    assert st["status"] == "proven" and st["best"] == "H1" and st["cause"] == H_FM, (st["status"], st["reason"])
    assert [d["tool"] for d in st["checks"]] == ["pods", "previous_log", "container_status"]
    assert {r["id"] for r in st["ruled_out"]} == {"H2", "H3"}          # H3 carried forward though round 3 dropped it
    assert any("does not appear" in r for r in st["rejected_citations"])  # the invented quote was thrown away
    assert all("OOMKilled" not in p for p in st["proof"])
    assert memory.past_diagnoses(Dom.name, "restart:bessd")[0]["status"] == "proven"
    assert stored and stored[0][5] is False and "DIAGNOSIS PROVEN" in stored[0][4]   # Milvus: a diagnosis, not a fix
    assert "_ZN11FlowMeasure16CommandReadStats" in prompts[1]              # round 2 saw the check output
    assert st["reviewed"] and any(_stage_of_prompt(p) == "review" for p in prompts)


def test_i2_the_next_occurrence_starts_from_the_proven_diagnosis():
    world()
    root = ROOT()
    root["fact"]["finished_at"] = CRASH_T + 2700                         # a later crash = a new occurrence
    _, prompts = _run([{"hypotheses": [{"id": "H1", "cause": H_FM}], "best": "H1", "check": None, "conclusion": ""}],
                      root)
    head = "EARLIER OCCURRENCES OF THIS ROOT THAT WERE PROVEN"
    assert head in prompts[0] and "FlowMeasure" in prompts[0].split(head)[1][:1900]


# --------------------------------------------------------------------------- what counts as proof
def test_i3_a_quote_that_is_not_in_the_evidence_never_counts():
    ev = {"restart:bessd": {"kind": "fact", "role": "chain", "text": "Signal: 11 (Segmentation fault)", "label": ""}}
    hyps, rej = investigate.verify({"hypotheses": [{"id": "H1", "cause": "x", "supported_by": [
        c("restart:bessd", "OOMKilled by the kernel"), c("restart:nope", "Signal: 11"), c("restart:bessd", "Signal")]}]}, ev)
    assert hyps[0]["support"] == [] and len(rej) == 3                   # invented, unknown id, too short
    assert investigate.status(hyps)[0] == "undetermined"


def test_i4_an_independent_failure_cannot_support_the_cause():
    ev = {"subscriber:9": {"kind": "fact", "role": "other", "text": "UDR has no auth keys for imsi-9", "label": ""}}
    hyps, rej = investigate.verify({"hypotheses": [{"id": "H1", "cause": "x",
                                                    "supported_by": [c("subscriber:9", "no auth keys for imsi")]}]}, ev)
    assert not hyps[0]["support"] and "INDEPENDENT" in rej[0]


def test_i5_proven_needs_a_check_two_pieces_and_every_alternative_refuted():
    q = lambda i: {"id": i, "quote": "abcdefghij"}  # noqa: E731
    one = {"id": "H1", "cause": "a", "support": [q("check:1"), q("restart:bessd")], "against": []}
    alt_open = {"id": "H2", "cause": "b", "support": [], "against": []}
    alt_refuted = {"id": "H2", "cause": "b", "support": [], "against": [q("check:2")]}
    assert investigate.status([one, alt_refuted])[0] == "proven"
    assert investigate.status([one, alt_open])[0] == "probable"          # H2 never ruled out
    assert investigate.status([one])[0] == "probable"                    # no alternative considered
    thin = dict(one, support=[q("restart:bessd"), q("routectl-connected")])
    assert investigate.status([thin, alt_refuted])[0] == "probable"      # no executed check behind it
    assert investigate.status([dict(one, against=[q("check:3")]), alt_refuted])[0] == "undetermined"


# --------------------------------------------------------------------------- it always finishes
def test_i6_no_further_check_finishes_as_probable_with_the_reason():
    world()
    stop = {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "Segmentation fault")]},
                           {"id": "H2", "cause": H_OOM}], "best": "H1", "check": None, "conclusion": "x"}
    st, prompts = _run([stop] * (investigate.MAX_PUSHBACKS + 1))      # it insists after every push-back
    assert len(prompts) == investigate.MAX_PUSHBACKS + 1
    assert st["status"] == "probable" and st["phase"] == "finished" and "no further check" in st["reason"]
    assert "H2" in [o["id"] for o in st["open"]]


def test_i6b_stopping_short_of_proof_is_sent_back_with_the_gap():
    world()
    stop = {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "Segmentation fault")]},
                           {"id": "H2", "cause": H_OOM}], "best": "H1", "check": None, "conclusion": "x"}
    go = dict(stop, check={"tool": "container_status", "args": {"pod": "upf-0", "container": "bessd"}})
    st, prompts = _run([stop, go, dict(stop, hypotheses=[stop["hypotheses"][0], {
        "id": "H2", "cause": H_OOM, "contradicted_by": [c("check:2", '"reason": "Error"')]}])] + [stop] * 4)
    assert "NOT proven" in prompts[1] and "H2 is still OPEN" in prompts[1]
    assert [d["tool"] for d in st["checks"]] == ["pods", "container_status"]     # the push-back got a check run


def test_i7_round_limit_ends_it():
    world()
    replies = [{"hypotheses": [{"id": "H1", "cause": H_FM}, {"id": "H2", "cause": H_OOM},    # a new idea each round:
                               {"id": f"H{i + 3}", "cause": f"cause number {i}"}], "best": "H1",   # not stalled
                "check": {"tool": "log_search", "args": {"pod": "upf-0", "container": "pfcp-agent", "pattern": f"x{i}"}},
                "conclusion": ""} for i in range(investigate.MAX_ROUNDS + 2)]
    st, prompts = _run(replies)
    assert st["phase"] == "finished" and f"after {investigate.MAX_ROUNDS} rounds" in st["reason"]
    assert len(prompts) == investigate.MAX_ROUNDS


def test_i8_a_repeated_or_unknown_check_is_sent_back_once_then_dropped():
    world()
    bad = {"hypotheses": [{"id": "H1", "cause": H_FM}, {"id": "H2", "cause": H_OOM}], "best": "H1",
           "check": {"tool": "kubectl_delete", "args": {"pod": "upf-0"}}, "conclusion": ""}
    st, prompts = _run([bad, bad])
    assert len(prompts) == 2 and "not one of the available checks" in prompts[1]
    assert st["phase"] == "finished" and "unusable" in st["reason"]
    assert not any(a[:1] == ["delete"] for a in RAN)


def test_i9_llm_down_finishes_undetermined():
    world()
    config.chat = lambda *a, **k: (_ for _ in ()).throw(TimeoutError("down"))
    st = {"key": "k", "status": "running", "started": time.time()}
    investigate._run(st, Dom(), [dict(f) for f in FACTS], ROOT(), "fact:restart:bessd", {})
    assert st["status"] == "undetermined" and st["phase"] == "finished" and "LLM unavailable" in st["reason"]


# --------------------------------------------------------------------------- the checks are read-only and typed
def test_c1_checks_refuse_anything_unsafe():
    world()
    run = checks.run
    assert run("tossicore-upf-agent", "exec", {"cmd": "rm -rf /"})[1].startswith("[refused]")
    assert run("tossicore-upf-agent", "previous_log", {"pod": "upf-0; rm -rf /", "container": "bessd"})[1].startswith("[refused]")
    assert run("tossicore-upf-agent", "previous_log", {"pod": "upf-9", "container": "bessd"})[1].startswith("[refused]")
    assert run("tossicore-upf-agent", "log_search", {"pod": "upf-0", "container": "bessd", "pattern": "(["})[1].startswith("[refused]")
    assert run("tossicore-upf-agent", "previous_log", {"pod": "upf-0", "container": "bessd", "cmd": "x"})[1].startswith("[refused]")
    assert run("tossicore-cp-agent", "bess_modules", {})[1].startswith("[refused]")        # not the CP's datapath
    assert run("tossicore-upf-agent", "mongo_find", {"db": "a", "collection": "b"})[1].startswith("[refused]")
    assert run("tossicore-cp-agent", "mongo_find", {"db": "aether", "collection": "x",
                                                 "filter": {"$where": "sleep(1)"}})[1].startswith("[refused]")
    assert "get_runtime_config" not in json.dumps(list(checks.CHECKS))
    assert all(a[0] in ("logs", "get") for a in RAN)                    # only reads reached kubectl


def test_c2_checks_return_quotable_text_with_secrets_masked():
    world()
    ok, out = checks.run("tossicore-upf-agent", "configmap", {"name": "upf", "grep": "measure"})
    assert ok and "upf.jsonc:measure_flow = true" in out
    assert checks._mask({"permanentKey": {"permanentKeyValue": "5122"}, "opc": {"opcValue": "98"}, "sqn": "16f"}) == \
        {"permanentKey": "***", "opc": "***", "sqn": "16f"}
    ok, out = checks.run("tossicore-upf-agent", "log_search", {"pod": "upf-0", "container": "pfcp-agent",
                                                            "pattern": "preQosFlowMeasure read failed"})
    assert ok and out.startswith("4 matching line(s)") and "06:55=1" in out


class _Coll:
    def __init__(self, docs):
        self.docs = docs

    def find(self, flt, limit=0, sort=None):
        return [d for d in self.docs if all(d.get(k) == v for k, v in flt.items())][:limit or None]

    def count_documents(self, flt, limit=0):
        return len(self.find(flt))

    def find_one(self, flt):
        return (self.find(flt) or [None])[0]


class _Db(dict):
    def list_collection_names(self):
        return list(self)


class _Mongo(dict):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def list_database_names(self):
        return list(self)


def _fake_mongo():
    auth = {"ueId": "imsi-001010100007488", "authenticationMethod": "5G_AKA",
            "permanentKey": {"permanentKeyValue": "5122250214c33e723a5dd523fc145fc0"}}
    checks._mongo = lambda *_a: _Mongo(authentication=_Db({"subscriptionData.authenticationData.authenticationSubscription":
                                                       _Coll([auth])}))


def test_c4_an_empty_result_counts_only_if_the_query_could_have_matched():
    world()
    _fake_mongo()
    coll = "subscriptionData.authenticationData.authenticationSubscription"
    ok, out = checks.run("tossicore-cp-agent", "mongo_find", {"db": "udr", "collection": "subscriberData", "filter": {}})
    assert not ok and "no database 'udr'" in out                         # was "0 documents" live: false proof
    ok, out = checks.run("tossicore-cp-agent", "mongo_find", {"db": "authentication", "collection": coll,
                                                           "filter": {"imsi": "001010100007489"}})
    assert not ok and "do not exist" in out and "ueId" in out             # wrong field: 0 would prove nothing
    ok, out = checks.run("tossicore-cp-agent", "mongo_find", {"db": "authentication", "collection": coll,
                                                           "filter": {"ueId": "imsi-001010100007489"}})
    assert ok and out.startswith("0 matching document(s)")               # a real absence
    ok, out = checks.run("tossicore-cp-agent", "mongo_find", {"db": "authentication", "collection": coll,
                                                           "filter": {"ueId": "imsi-001010100007488"}})
    assert ok and out.startswith("1 matching") and "5122250214" not in out   # the control; key masked


def test_c5_backtrace_symbols_are_quotable_by_name():
    world()
    ok, out = checks.run("tossicore-upf-agent", "previous_log", {"pod": "upf-0", "container": "bessd"})
    assert ok and "[FlowMeasure::CommandReadStats]" in out


def test_i10_the_verifier_tells_the_llm_what_is_missing():
    world()
    st, prompts = _run([
        {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "Segmentation fault")]},
                        {"id": "H2", "cause": H_OOM}], "best": "H1",
         "check": {"tool": "previous_log", "args": {"pod": "upf-0", "container": "bessd"}}, "conclusion": ""},
        {"hypotheses": [{"id": "H1", "cause": H_FM}], "best": "H1", "check": None, "conclusion": ""}])
    assert "VERIFIER ON THE LEDGER SO FAR: PROBABLE" in prompts[1] and "needs >= 2 incl. an executed check" in prompts[1]
    assert "HOW TO INVESTIGATE" in prompts[0] and "BACKTRACE" in prompts[0]


def test_i11_indistinguishable_variants_are_merged_not_left_open():
    q = lambda i: {"id": i, "quote": "abcdefghij"}  # noqa: E731
    best = {"id": "H1", "cause": "a", "support": [q("check:1"), q("check:2")], "against": []}
    variant = {"id": "H3", "cause": "a, stale pointer", "support": [], "against": [], "merged_into": "H1"}
    refuted = {"id": "H2", "cause": "oom", "support": [], "against": [q("check:3")]}
    assert investigate.status([best, variant, refuted])[0] == "proven"
    assert investigate.status([best, variant])[0] == "probable"          # merging is not refuting: one must be refuted
    hyps, rej = investigate.verify({"hypotheses": [{"id": "H1", "cause": "a"},
                                                   {"id": "H3", "cause": "b", "merged_into": "H9"}]}, {})
    assert "merged_into" not in hyps[1] and "not another hypothesis" in rej[0]


def test_i12_facts_show_their_scope_so_a_5min_window_cannot_refute_an_old_crash():
    ev = investigate._evidence("tossicore-upf-agent", [model.fact("log:pfcp-agent", True, "upf", "no error lines",
                                                               source="pfcp-agent log", scope="pfcp-agent log, last 5 min")],
                               ROOT())
    assert "SCOPE: pfcp-agent log, last 5 min" in ev["log:pfcp-agent"]["label"]


def test_i13_a_5min_log_fact_cannot_speak_for_an_hour_old_crash():
    now = time.time()
    ev = {"log:pfcp-agent": {"kind": "fact", "role": "context", "text": "no error lines", "label": "",
                             "seen": now, "window_s": 300}}
    hyps, rej = investigate.verify({"hypotheses": [{"id": "H2", "cause": "stats poll", "contradicted_by": [
        c("log:pfcp-agent", "no error lines")]}]}, ev, root_t=now - 3600)
    assert not hyps[0]["against"] and "only covers the last 5 min" in rej[0]
    hyps, _ = investigate.verify({"hypotheses": [{"id": "H2", "cause": "x", "contradicted_by": [
        c("log:pfcp-agent", "no error lines")]}]}, ev, root_t=now - 60)
    assert hyps[0]["against"]                                             # inside the window it may


FALSIFIER_OK = {"claims": [], "support": [], "refutations": [{"r": i, "valid": True} for i in range(1, 5)]}
R1 = {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "Segmentation fault"),
                                                                  c("check:0", "upf-0/bessd state=running restarts=4")]},
                     {"id": "H2", "cause": H_OOM, "contradicted_by": [c("restart:pfcp-agent", "has never restarted")]}],
      "best": "H1", "check": None, "conclusion": "x"}


def test_i14_the_review_throws_out_a_bogus_refutation_and_the_investigation_goes_on():
    world()
    r3 = dict(R1, hypotheses=[R1["hypotheses"][0], {"id": "H2", "cause": H_OOM, "contradicted_by": [
        c("check:1", '"reason": "Error"')]}])
    st, prompts = _run([
        R1, {"verdicts": [{"n": 1, "valid": True}, {"n": 2, "valid": True},
                          {"n": 3, "valid": False, "why": "pfcp-agent's restarts say nothing about bessd memory"}]},
        dict(R1, check={"tool": "container_status", "args": {"pod": "upf-0", "container": "bessd"}}),
        r3, {"verdicts": [{"n": i, "valid": True} for i in range(1, 4)]}, FALSIFIER_OK, FALSIFIER_OK])  # one also
    # runs alongside the round-1 review that breaks the first proof (they run in parallel)
    assert st["status"] == "proven" and st["reviewed"]
    assert any("contradiction rejected" in r for r in st["rejected_citations"])
    prover = [p for p in prompts if _stage_of_prompt(p) == "prover"]      # (the falsifier's prompt interleaves)
    assert "H2 is still OPEN" in prover[1]                                # the gap the review opened was sent back
    assert any("rejected by the proof review" in r for r in st["rejected_citations"])  # repeating it does not work
    assert [d["tool"] for d in st["checks"]] == ["pods", "container_status"]


def test_i15_an_unreviewed_proof_is_not_proven():
    world()
    st, _ = _run([R1, "reviewer down"])
    assert st["status"] == "probable" and not st.get("reviewed")


def test_c6_pod_timeline_shows_who_called_into_the_crash():
    world()
    ok, out = checks.run("tossicore-upf-agent", "pod_timeline", {"pod": "upf-0", "around": "2026-09-25T06:55:03Z",
                                                              "before_s": 5, "after_s": 2})
    assert ok, out
    crash = out.index("[bessd (previous instance)]")
    caller = out.index("[pfcp-agent] 2026-09-25T06:55:03.309Z")
    assert crash < caller and "preQosFlowMeasure read failed" in out and "FlowMeasure::CommandReadStats" in out


def test_i16_rereading_the_same_place_wider_is_not_a_new_check():
    done = [{"tool": "log_window", "args": {"pod": "upf-0", "container": "routectl", "around": "t", "before_s": 5,
                                            "grep": "stats"}}]
    wider = {"check": {"tool": "log_window", "args": {"pod": "upf-0", "container": "routectl", "around": "t",
                                                      "before_s": 20, "grep": "stats"}}}
    chk, err = investigate._check_of(wider, "tossicore-upf-agent", done)
    assert chk is None and ("repeats one already run" in err or "near-repeat" in err)
    other = {"check": {"tool": "log_window", "args": {"pod": "upf-0", "container": "pfcp-agent", "around": "t"}}}
    assert investigate._check_of(other, "tossicore-upf-agent", done)[0]


def test_i17_the_latest_result_is_read_first_and_must_be_quoted():
    world()
    ask = {"hypotheses": [{"id": "H1", "cause": H_FM}, {"id": "H2", "cause": H_OOM}], "best": "H1",
           "check": {"tool": "pod_timeline", "args": {"pod": "upf-0", "around": "2026-09-25T06:55:03Z"}}, "conclusion": ""}
    no_finding = dict(ask, check=None)
    st, prompts = _run([ask, no_finding, no_finding, no_finding])
    p1 = prompts[1]
    tail = p1[p1.index("=== LATEST CHECK RESULT"):]
    assert "preQosFlowMeasure read failed" in tail                       # the latest result, shown again to read first
    assert p1.index("=== LATEST CHECK RESULT") < p1.index("RULES:")      # classic: the rules sit right before the answer
    assert "finding: no verbatim quote from the latest check check:1" in prompts[2]


def test_c7_a_match_at_the_end_of_a_big_log_is_found():
    world()
    filler = "".join(f"2026-09-25T03:{i // 60 % 60:02d}:{i % 60:02d}.000000000Z INFO heartbeat {i:06d} " + "x" * 60 + "\n"
                     for i in range(2000))                                 # ~180 KB, like the live pfcp-agent log
    tools._kubectl = lambda args, timeout=30: filler + PFCP_LOG
    ok, out = checks.run("tossicore-upf-agent", "log_search", {"pod": "upf-0", "container": "pfcp-agent",
                                                            "pattern": "preQosFlowMeasure"})
    assert ok and out.startswith("4 matching line(s)"), out[:120]      # was "0 matching" live: false evidence


def test_i18_a_hypothesis_id_keeps_its_meaning():
    prev = [{"id": "H3", "cause": "pfcp-agent invoked FlowMeasure::CommandReadStats via preQosFlowMeasure",
             "support": [], "against": []}]
    hyps, rej = investigate.verify({"hypotheses": [{"id": "H3", "cause": "an external telemetry collector sent invalid "
                                                                        "arguments over gRPC"}]}, {}, prev)
    assert hyps[0]["cause"].startswith("pfcp-agent invoked") and "keeps its meaning" in rej[0]
    hyps, rej = investigate.verify({"hypotheses": [{"id": "H3", "cause": "pfcp-agent invoked FlowMeasure::CommandReadStats "
                                                                        "via preQosFlowMeasure during session churn"}]}, {}, prev)
    assert "during session churn" in hyps[0]["cause"] and not rej          # a refinement is fine


def test_i19_an_event_fact_shows_when_the_event_happened():
    ev = investigate._evidence("tossicore-upf-agent", [dict(f) for f in FACTS], ROOT())
    assert "EVENT AT " + time.strftime("%H:%M:%S", time.gmtime(CRASH_T)) in ev["restart:bessd"]["label"]


def test_p1_crash_playbook_collects_the_decisive_evidence_before_the_llm():
    from TossiANAF_core import playbooks
    world()
    pods = json.loads(json.dumps(PODS))
    pods[0]["spec"]["volumes"] = [{"name": "cfg", "configMap": {"name": "upf"}}]
    checks._pods = lambda: pods
    tools.bessctl = lambda cmd, *a: ("  preQosFlowMeasure::FlowMeasure()\n  postULQosFlowMeasure::FlowMeasure()\n"
                                     "  accessRoutes::IPLookup()\n")
    ran = []
    def do(tool, args, why):
        ok, out = checks.run("tossicore-upf-agent", tool, args)
        ran.append((tool, args, ok, out))
        return ok, out
    root = {"fact": dict(FACTS[0], scope="upf-0/bessd", finished_at=1790319303.0), "explains": []}   # 06:55:03Z
    hyps = playbooks.crash("tossicore-upf-agent", root, FACTS, do)
    tools_run = [r[0] for r in ran]
    causes = [h["cause"] for h in hyps]
    assert "pfcp-agent's preQosFlowMeasure read request" in causes[0] and "FlowMeasure object" in causes[0]
    assert "other in-flight requests" in causes[1] and "OOM" in causes[2] and "no request" in causes[3]
    assert tools_run == ["previous_log", "container_status", "pod_timeline", "bess_modules", "log_search", "configmap"]
    out = {r[0]: r[3] for r in ran}
    assert "[FlowMeasure::CommandReadStats]" in out["previous_log"]
    assert "preQosFlowMeasure read failed" in out["pod_timeline"]
    assert ran[4][1]["container"] == "pfcp-agent" and "preQosFlowMeasure" in ran[4][1]["pattern"]
    assert out["log_search"].startswith("4 matching") and "measure_flow = true" in out["configmap"]


def test_p2_missing_record_playbook_runs_the_record_the_control_formats_deletes_and_provisioning():
    from TossiANAF_core import playbooks
    world()
    coll = "subscriptionData.authenticationData.authenticationSubscription"
    auth = {"ueId": "imsi-001010100007488", "permanentKey": {"permanentKeyValue": "5122"}}
    checks._mongo = lambda *_a: _Mongo(authentication=_Db({coll: _Coll([auth])}),
                                   local=_Db({"oplog.rs": _Coll([{"op": "i", "ns": f"authentication.{coll}"}])}))
    _Coll.find = lambda self, flt, limit=0, sort=None: [d for d in self.docs if all(
        (isinstance(v, dict) and "$regex" in v and __import__("re").search(v["$regex"], str(d.get(k, ""))))
        or d.get(k) == v for k, v in flt.items())][:limit or None]
    pods = PODS + [{"metadata": {"name": "webui-7f9"}, "spec": {"containers": [{"name": "webui"}]}, "status": {}}]
    checks._pods = lambda: pods
    tools._kubectl = lambda args, timeout=30: ("2026-09-25T03:00:00.000000000Z Received Post Subscriber Data "
                                               "imsi-001010100007488\n") if "webui-7f9" in args else "[tool-error]"
    ran = []
    def do(tool, args, why):
        ok, out = checks.run("tossicore-cp-agent", tool, args)
        ran.append((tool, args, ok, out))
        return ok, out
    facts = FACTS + [model.fact("ue:001010100007488", True, "cp", "registered since 06:54:55", source="amf log", scope="s")]
    root = {"fact": dict(facts[4]), "explains": []}
    hyps = playbooks.missing_record("tossicore-cp-agent", root, facts, do)
    assert len(hyps) == 5 and "holds no authenticationSubscription record" in hyps[0]["cause"]
    byq = {json.dumps(r[1].get("filter"), sort_keys=True) + r[1].get("pattern", ""): r for r in ran}
    assert byq['{"ueId": "imsi-001010100007489"}'][3].startswith("0 matching")          # the record: absent
    assert byq['{"ueId": "imsi-001010100007488"}'][3].startswith("1 matching")          # the control: present
    assert byq['{"ueId": {"$regex": "0007489"}}'][3].startswith("0 matching")           # no other format
    assert any(r[1].get("collection") == "oplog.rs" and r[3].startswith("0 matching") for r in ran)   # never deleted
    assert byq["null001010100007489"][3].startswith("0 matching")                       # never provisioned
    assert byq["null001010100007488"][3].startswith("1 matching")                       # control provisioned


AMF_PANIC = """2026-09-25T09:45:08.536Z\tINFO\tngap/dispatcher.go:161\tgnbid match\t{"supi": "SUPI:imsi-001010100007488"}
2026-09-25T09:45:19.659Z\tERROR\tgmm/handler.go:998\tRelease SmContext Error[Post "https://10.42.0.64:29502/nsmf-pdusession/v1/sm-contexts/urn:uuid:42aa/release": context deadline exceeded]\t{"component": "AMF"}
panic: runtime error: invalid memory address or nil pointer dereference
[signal SIGSEGV: segmentation violation code=0x1 addr=0x80 pc=0x134a981]

goroutine 913262 gp=0xc000d36700 m=19 mp=0xc00061e808 [running]:
panic({0x1624140?, 0x26d9d20?})
\t/usr/local/go/src/runtime/panic.go:802 +0x168 fp=0xc00063c200 sp=0xc00063c150 pc=0x481128
runtime.panicmem(...)
\t/usr/local/go/src/runtime/panic.go:262
runtime.sigpanic()
\t/usr/local/go/src/runtime/signal_unix.go:925 +0x359 fp=0xc00063c260 sp=0xc00063c200 pc=0x483ab9
github.com/TOSSI-Foundation/tossi-amf/gmm.HandleMobilityAndPeriodicRegistrationUpdating({0x1b36a58, 0xc0015932f0}, 0xc0008ca608, {0x186baaa, 0xb})
\t/go/src/amf/gmm/handler.go:1009 +0x461 fp=0xc00063c700 sp=0xc00063c260 pc=0x134a981
github.com/TOSSI-Foundation/tossi-amf/gmm.ContextSetup({0x1b36a58, 0xc0015932f0}, 0x186d654?, {0x186bda1?, 0xa?}, 0xc000f65bc0)
\t/go/src/amf/gmm/sm.go:417 +0x399 fp=0xc00063c9e0 sp=0xc00063c700 pc=0x135e6f9
""" + "goroutine 1 [select]:\n" * 3200                                  # the dump that pushed it out of a 3000-line tail


def test_a1_amf_panic_is_named_even_behind_a_long_goroutine_dump():
    from TossiANAF_core import restarts
    assert restarts.go_frame(AMF_PANIC) == "github.com/TOSSI-Foundation/tossi-amf/gmm.HandleMobilityAndPeriodicRegistrationUpdating (handler.go:1009)"
    world()
    pods = [{"metadata": {"name": "amf-586"}, "spec": {"containers": [{"name": "amf"}]}, "status": {"containerStatuses": [
        {"name": "amf", "restartCount": 1, "state": {"running": {"startedAt": "2026-09-25T09:45:20Z"}},
         "lastState": {"terminated": {"reason": "Error", "exitCode": 134, "finishedAt": "2026-09-25T09:45:19Z"}}}]}}]
    restarts._crash_cache.clear()
    tools._kubectl = lambda args, timeout=30: AMF_PANIC if "--previous" in args else ""
    f = restarts.container_facts(pods, "cp")[0]
    assert "nil pointer dereference" in f["evidence"] and "handler.go:1009" in f["evidence"]


def test_a2_amf_crash_playbook_names_the_panic_and_what_preceded_it():
    from TossiANAF_core import playbooks
    world()
    pods = [{"metadata": {"name": "amf-586"}, "spec": {"containers": [{"name": "amf"}]}, "status": {"containerStatuses": [
        {"name": "amf", "restartCount": 1, "state": {"running": {"startedAt": "2026-09-25T09:45:20Z"}}}]}}]
    checks._pods = lambda: pods
    tools._kubectl = lambda args, timeout=30: AMF_PANIC if "--previous" in args else ""
    ran = []
    def do(tool, args, why):
        ok, out = checks.run("tossicore-cp-agent", tool, args)
        ran.append((tool, ok, out))
        return ok, out
    root = {"fact": {"id": "restart:amf/amf", "scope": "amf-586/amf", "finished_at": 1790329519.0}, "explains": []}
    hyps = [h["cause"] for h in playbooks.crash("tossicore-cp-agent", root, [], do)]
    assert ran[0][1] and "panic: runtime error" in ran[0][2] and "Release SmContext Error" in ran[0][2]
    assert "HandleMobilityAndPeriodicRegistrationUpdating" in hyps[0] and "Release SmContext Error" in hyps[0]
    assert "no failure logged" in hyps[1] and "OOM" in hyps[2]


def test_a3_a_gnb_whose_ng_setup_was_rejected_is_not_in_service_and_the_amf_restart_is_its_root():
    from TossiANAF_core import causality, gnb_state
    from TossiANAF_core.livelog import Source
    from tossicore_cp_agent import live
    for k in list(live.SOURCES):
        live.SOURCES[k] = Source(k, lambda: None, live.SOURCES[k].container, live.SOURCES[k].handler, sbi=False)
    amf = live.SOURCES["amf"]
    t0 = time.time() - 60
    for dt_, ln in ((0, '2026-09-25T09:45:22.884Z\tWARN\tngap/handler.go:633\tNG-Setup failure: Cannot find Served TAI in AMF\t{"ran_addr": "192.168.1.113:48790"}'),
                    (0, '2026-09-25T09:45:22.884Z\tINFO\tmessage/send.go:116\tsend NG-Setup failure\t{"ran_addr": "192.168.1.113:48790"}')):
        amf.handler(amf, t0 + dt_, ln)
    gnb_state.truth_connected = lambda: True
    gnb_state.connected_gnbs = lambda: [{"ran": "192.168.1.113:48790", "addr": "192.168.1.113:48790"}]
    f = {x["id"]: x for x in live.facts()}["ng-setup:192.168.1.113"]
    assert f["status"] == "fail" and "Cannot find Served TAI" in f["evidence"] and f["since"] == t0
    ev = model.fact("restart:amf/amf", True, "cp", "exit 134", source="k8s", scope="amf/amf", finished_at=t0 - 3)
    a = causality.analyze([ev, f, model.fact("gnb-n2", True, "ran", "SCTP up", source="k", scope="s")])
    assert a["roots"][0]["fact"]["id"] == "restart:amf/amf" and "ng-setup:192.168.1.113" in a["roots"][0]["explains"]
    amf.handler(amf, t0 + 30, '2026-09-25T09:46:00.000Z\tINFO\tmessage/send.go:104\tsend NG-Setup response\t{"ran_addr": "192.168.1.113:48790"}')
    assert {x["id"]: x for x in live.facts()}["ng-setup:192.168.1.113"]["status"] == "ok"   # after a retry: in service


def test_i20_near_repeats_and_failing_tools_are_refused():
    done = [{"n": 1, "tool": "log_window", "args": {"pod": "upf-0", "container": "routectl", "around": "t",
                                                    "grep": "FlowMeasure|CommandReadStats|read_stats|stats"}, "ok": True},
            {"n": 2, "tool": "prom", "args": {"expr": "a"}, "ok": False}, {"n": 3, "tool": "prom", "args": {"expr": "b"}, "ok": False},
            {"n": 4, "tool": "prom", "args": {"expr": "c"}, "ok": False}]
    near = {"check": {"tool": "log_window", "args": {"pod": "upf-0", "container": "routectl", "around": "t",
                                                     "grep": "FlowMeasure|CommandReadStats|read_stats|stats|bessctl"}}}
    assert "near-repeat" in investigate._check_of(near, "tossicore-upf-agent", done)[1]
    assert "withdrawn" in investigate._check_of({"check": {"tool": "prom", "args": {"expr": "d"}}}, "tossicore-upf-agent", done)[1]


def test_a4_every_crash_gets_one_postmortem_even_after_the_damage_is_over():
    started = []
    real_start = investigate.start
    investigate.start = lambda d, f, r, fid, seed: started.append(r["fact"]["id"]) or \
        investigate._runs.setdefault(investigate.occurrence(d.name, r["fact"]),
                                     {"key": investigate.occurrence(d.name, r["fact"]), "root": r["fact"]["id"],
                                      "status": "running", "phase": "collecting", "started": time.time()})
    try:
        class CP:
            name = "tossicore-cp-agent"
        old = model.fact("restart:amf/amf", True, "cp", "exit 134; panic", source="k8s", scope="amf-586/amf",
                         finished_at=time.time() - 1800)                     # 30 min ago: no longer a root of anything
        upf = model.fact("restart:bessd", True, "upf", "SIGSEGV", source="k8s", scope="upf-0/bessd",
                         finished_at=time.time() - 600)                      # another agent's crash
        pm = investigate.postmortems(CP(), [old, upf])
        assert started == ["restart:amf/amf"] and pm and pm[0]["root"] == "restart:amf/amf"
        investigate._runs[investigate.occurrence("tossicore-cp-agent", old)]["phase"] = "finished"
        investigate.postmortems(CP(), [old, upf])
        assert started == ["restart:amf/amf"]                                  # once per crash, not every cycle
    finally:
        investigate.start = real_start


def test_t1_unknown_errors_go_to_the_llm_known_and_benign_ones_do_not():
    from TossiANAF_core import triage
    world()
    now = time.time()
    a = lambda tpl, lvl="ERROR": {"kind": "new", "template": tpl, "level": lvl, "first": now - 60, "last": now - 10,  # noqa: E731
                                  "count": 3, "recent": 3, "baseline": 0, "example": tpl, "from": now - 60, "to": now - 10}
    log = model.fact("log:smf", False, "cp", "x", source="smf log", scope="s", pod="smf-657", container="smf",
                     anomalies=[a("send N1N2Transfer failed dial tcp <IP>"), a("cache miss for nftype UDM"),
                                a("slow NRF answer", "WARN")])
    investigate.semantic.recall_similar = lambda *x, **k: []
    benign_fp = triage.fingerprint("smf", "cache miss for nftype UDM")
    memory.remember_benign(benign_fp, "proven: a normal NRF cache refill")
    started = []
    real = investigate.start
    seeds = []
    investigate.start = lambda d, f, r, fid, seed: (started.append(r["fact"]["id"]), seeds.append(seed)) and \
        {"key": "k", "phase": "running"}
    triage._seen.clear(); triage._started.clear()
    try:
        class CP:
            name = "tossicore-cp-agent"
        view = {v["pattern"]: v["triage"] for v in triage.run(CP(), [log])}
        assert view["cache miss for nftype UDM"] == "benign"
        assert view["send N1N2Transfer failed dial tcp <IP>"] == "unknown" and len(started) == 1
        assert view["slow NRF answer"] == "unknown" and len(started) == 1   # a WARN is seen, the ERROR goes first
        triage.run(CP(), [log])                                             # the next free cycle: the WARN's turn,
        assert len(started) == 2 and seeds[1].get("idle") and not seeds[0].get("idle")   # at the idle class
        triage.run(CP(), [log])
        assert len(started) == 2                                            # each pattern once, not every cycle
    finally:
        investigate.start = real


def test_t3_only_important_new_anomalies_reach_the_llm_and_only_one_waits():
    """Live 2026-09-30: a phone toggling in and out made ~20 WARN/ERROR patterns, each queued for its own LLM
    investigation — while the fault that kept the UE off the internet was never looked at."""
    from TossiANAF_core import triage
    import TossiANAF_core.causality as ca
    world()
    now = time.time()
    a = lambda tpl, lvl="ERROR": {"kind": "new", "template": tpl, "level": lvl, "first": now - 60, "last": now - 10,  # noqa: E731
                                  "count": 3, "recent": 3, "baseline": 0, "example": tpl, "from": now - 60, "to": now - 10}
    smf = model.fact("log:smf", False, "cp", "x", source="smf log", scope="s", pod="smf-1", container="smf",
                     anomalies=[a("pfcp session modify error"), a("pfcp heartbeat lost")])
    amf = model.fact("log:amf", False, "cp", "x", source="amf log", scope="s", pod="amf-1", container="amf",
                     anomalies=[a("state mismatch at ContextSetup")])
    quiet = model.fact("log:udm", None, "cp", "n/a", source="udm log", scope="s", pod="udm-1", container="udm",
                       anomalies=[a("never tied to a failing service")])
    investigate.semantic.recall_similar = lambda *x, **k: []
    started, answers = [], iter([{"phase": "waiting", "reason": "busy"}] * 9)
    real = (investigate.start, ca.analyze)
    investigate.start = lambda d, f, r, fid, seed: started.append((r["fact"]["id"], seed)) or next(answers)
    ca.analyze = lambda facts: {"explained": {"log:amf": ["amf-stale-ue-context"]}, "roots": [], "failed": []}
    triage._seen.clear(); triage._started.clear()
    try:
        class CP:
            name = "tossicore-cp-agent"
        view = {v.get("pattern"): v["triage"] for v in triage.run(CP(), [smf, amf, quiet])}
        assert view["state mismatch at ContextSetup"] == "effect of amf-stale-ue-context"     # evidence of its root
        assert "never tied to a failing service" not in view                                # not important
        assert len(started) == 1 and started[0][1].get("triage")                            # ONE waits, marked background
        waiting = [p for p, t in view.items() if str(t).startswith("waiting")]
        assert len(waiting) == 1
    finally:
        investigate.start, ca.analyze = real


def test_t2_a_pattern_the_llm_proves_benign_is_remembered():
    world()
    root = {"fact": model.fact("log-anomaly:abc123abc123", False, "cp", "NEW WARN pattern: 'cache miss'",
                               source="amf log", scope="s", since=time.time() - 60), "explains": []}
    answer = {"hypotheses": [{"id": "H1", "cause": "benign: normal", "supported_by": [
                  c("check:0", "upf-0/pfcp-agent state=running restarts=0"), c("log-anomaly:abc123abc123", "NEW WARN pattern")]},
                             {"id": "H2", "cause": "a real fault", "contradicted_by": [c("log-anomaly:abc123abc123", "NEW WARN pattern")]}],
              "best": "H1", "check": None, "conclusion": "a normal cache refill"}
    review = {"verdicts": [{"n": n, "valid": True, "why": "ok"} for n in (1, 2, 3)]}
    import TossiANAF_core.playbooks as pb
    real = pb.for_root
    pb.for_root = lambda r: (lambda *a: [{"id": "H1", "cause": "benign: normal", "benign": True}])
    try:
        st = {"key": "k-benign-probable", "status": "running", "started": time.time()}
        _script([answer] * 8)                                 # no reviewer answer -> unreviewed -> probable
        investigate._run(st, type("D", (), {"name": "tossicore-cp-agent"})(), [], root, root["fact"]["id"], {})
        assert st["status"] != "proven" and not memory.is_known_benign("abc123abc123")   # a guess never silences
        st = {"key": "k-benign", "status": "running", "started": time.time()}
        _script([answer, review, FALSIFIER_OK] * 4)           # the reviewer accepts every citation, nothing breaks it
        investigate._run(st, type("D", (), {"name": "tossicore-cp-agent"})(), [], root, root["fact"]["id"], {})
    finally:
        pb.for_root = real
    assert st["status"] == "proven" and st.get("benign") and memory.is_known_benign("abc123abc123")


def test_c3_crash_fact_names_the_crashing_function():
    from TossiANAF_core import restarts
    m = restarts._FRAME0.search(BACKTRACE)
    assert restarts._demangle(m.group(1)) == "FlowMeasure::CommandReadStats"


def test_a_retry_is_taken_up_by_the_rca_model_with_the_primarys_notebook():
    """The ladder (operator 2026-09-29): Qwen first; what it could not prove goes to TelecomGPT, which starts from
    Qwen's notebook (what was tried and why it failed) — not from zero, and not in parallel."""
    from TossiANAF_core import config as cfg
    saved = (investigate._safe_run, cfg.DIAG_LLM_BASE_URL, investigate.SECOND_OPINION, cfg.llm_enabled)
    ran = []

    def fake(st, domain, facts, root, fid, seed):
        ran.append((investigate._MODEL.get(), st["attempt"]))
        st.update(phase="finished", status="probable", cause=f"cause from {investigate._MODEL.get()}",
                  finished=time.time())
    investigate._safe_run, cfg.DIAG_LLM_BASE_URL, investigate.SECOND_OPINION = fake, "http://r1", True
    cfg.llm_enabled = lambda: True
    try:
        root = {"fact": model.fact("upf-route-to-gnb", False, "upf", "no route", source="s", scope="y",
                                   first_failed_at=time.time() - 600), "explains": []}
        key = investigate.occurrence(Dom.name, root["fact"])
        memory.save_notebook(Dom.name, "upf-route-to-gnb", {"occurrence": key, "attempts": 1, "models": ["primary"],
                             "tried": [{"cause": "routectl not programming", "why": "contradicted", "attempt": 1,
                                        "model": "primary", "status": "not proven"}]})
        investigate._runs[key] = {"key": key, "phase": "finished", "status": "probable", "cause": "x",
                                  "started": time.time() - 900, "finished": time.time() - 800, "attempt": 1}
        st = investigate.start(Dom(), [], root, "fact:upf-route-to-gnb", {})
        for _ in range(50):
            if st.get("phase") == "finished":
                break
            time.sleep(0.05)
        assert ran == [("second", 2)] and st["model"] == "second"               # TelecomGPT, alone, attempt 2
    finally:
        investigate._safe_run, cfg.DIAG_LLM_BASE_URL, investigate.SECOND_OPINION, cfg.llm_enabled = saved


def test_the_previous_attempt_is_in_the_prompt():
    root = {"fact": {"id": "root"}, "explains": []}
    ev = {"root": {"role": "chain", "kind": "fact", "text": "the root", "label": "r"}}
    p = investigate._prompt("tossicore-upf-agent", root, ev, [], {"prior_attempt": {"cause": "old cause",
                            "fix_failed": "did not clear"}}, [], [], "")
    assert "PREVIOUS ATTEMPT" in p and "old cause" in p and "did not clear" in p


# --------------------------------------------------------------------------- falsification (2026-09-27)
REVIEW_OK = {"verdicts": [{"n": i, "valid": True} for i in range(1, 4)]}


def test_f1_a_claim_shown_false_by_uncited_evidence_breaks_the_proof_and_stays_broken():
    world()
    broke = {"claims": [{"claim": "bessd crashed reading FlowMeasure stats", "verdict": "contradicted",
                         "id": "restart:bessd", "quote": "session-release -0.3s", "why": "the call in flight was a delete"}],
             "support": [], "refutations": [{"r": 1, "valid": True}]}
    confirm = {"verdicts": [{"n": 1, "valid": True, "why": "a delete was in flight, not a stats read"}]}
    st, prompts = _run([R1, REVIEW_OK, broke, confirm, R1])  # round 2: the prover re-claims H1 without the refutation
    assert st["status"] != "proven", st["reason"]
    assert st["falsification"]["contradicted"] and st["falsification"]["model"] == "primary"
    assert any("falsifier: H1 contradicted" in r for r in st["rejected_citations"])
    assert "falsifier: H1 contradicted" in _of(prompts, "prover")[1]   # the prover was told what broke its proof
    h1 = next(h for h in st["hypotheses"] if h["id"] == "H1")
    assert any(c.get("by") == "falsifier" for c in h1["against"])   # ...and it stays broken in the next round


def test_f2_an_invented_counter_quote_does_not_break_a_proof():
    world()
    fake = {"claims": [{"claim": "x", "verdict": "contradicted", "id": "restart:bessd",
                        "quote": "bessd was OOM-killed at 06:55", "why": "made up"}], "support": [],
            "refutations": [{"r": 1, "valid": True}]}
    st, _ = _run([R1, REVIEW_OK, fake])
    assert st["status"] == "proven" and st["falsification"]["discarded"], st["reason"]


def test_f3_a_proof_nobody_could_try_to_break_is_not_a_proof():
    world()
    st, prompts = _run([R1, REVIEW_OK, "falsifier down"])
    assert st["status"] == "probable" and not st["falsification"]["ran"] and not st.get("reviewed")
    assert "falsification-tested" in _of(prompts, "prover")[1]  # the next round is told why it is not proven


def test_f4_shared_support_is_reported_but_every_alternative_refuted_still_proves():
    world()
    circular = {"claims": [], "refutations": [{"r": 1, "valid": True}],
                "support": [{"id": "restart:bessd", "also_expected_under": ["H2"]},
                            {"id": "check:0", "also_expected_under": ["H2"]}]}
    st, _ = _run([R1, REVIEW_OK, circular])
    assert st["falsification"]["discriminating"] is False            # recorded for the audit...
    assert st["status"] == "proven"                                   # ...not a gate: every alternative is refuted


def test_f5_an_invalid_refutation_reopens_the_alternative_and_cannot_be_reused():
    world()
    reopen = {"claims": [], "support": [],
              "refutations": [{"r": 1, "valid": False, "why": "pfcp-agent's restarts say nothing about bessd memory"}]}
    ruling = {"valid": False, "why": "pfcp-agent's restarts say nothing about bessd memory"}
    st, prompts = _run([R1, REVIEW_OK, reopen, ruling, R1])    # round 2 re-cites the same refutation
    assert st["status"] != "proven"
    assert any("falsifier: refutation of H2" in r for r in st["rejected_citations"])
    assert any("rejected by the proof review" in r and "falsifier" in r for r in st["rejected_citations"])


BROKE = {"claims": [{"claim": "bessd crashed reading FlowMeasure stats", "verdict": "contradicted",
                     "id": "restart:bessd", "quote": "session-release -0.3s", "why": "a delete was in flight"}],
         "support": [], "refutations": [{"r": 1, "valid": True}]}


def test_f10_a_disputed_refutation_that_the_adjudicator_upholds_keeps_the_proof():
    world()
    reopen = {"claims": [], "support": [], "refutations": [{"r": 1, "valid": False, "why": "unrelated"}]}
    st, _ = _run([R1, REVIEW_OK, reopen, {"valid": True, "why": "OOM would have restarted it"}])
    assert st["status"] == "proven", st["reason"]
    assert st["falsification"]["adjudicated"] == [{"hypothesis": "H2", "id": "restart:pfcp-agent", "stands": True}]


def test_f7_a_falsifier_contradiction_the_review_rejects_does_not_break_the_proof():
    world()
    reject = {"verdicts": [{"n": 1, "valid": False, "why": "the session-release timing does not show the stats read false"}]}
    st, _ = _run([R1, REVIEW_OK, BROKE, reject])
    assert st["status"] == "proven", st["reason"]                     # two passes must agree before a proof breaks
    assert any("not confirmed" in r for r in st["rejected_citations"])


def test_f8_an_unconfirmable_falsifier_contradiction_blocks_the_proof_but_is_not_kept():
    world()
    st, prompts = _run([R1, REVIEW_OK, BROKE, "review down"])
    assert st["status"] == "probable" and st["falsification"]["confirmed_by_review"] is False
    assert "no review could confirm" in _of(prompts, "prover")[1]
    h1 = next(h for h in st["hypotheses"] if h["id"] == "H1")
    assert not any(c.get("by") == "falsifier" for c in h1["against"])      # not made permanent on one opinion


def test_f9_a_strong_candidate_killed_by_a_bogus_contradiction_gets_it_reviewed():
    world()
    kill = {"hypotheses": [{"id": "H1", "cause": H_FM,
                            "supported_by": [c("restart:bessd", "Segmentation fault"),
                                             c("check:0", "upf-0/bessd state=running restarts=4")],
                            "contradicted_by": [c("restart:pfcp-agent", "has never restarted")]},   # misread
                           {"id": "H2", "cause": H_OOM, "contradicted_by": [c("routectl-connected", "routectl lost bessd")]}],
            "best": "H1", "check": None, "conclusion": "x"}
    bogus = {"verdicts": [{"n": 1, "valid": False, "why": "pfcp-agent never restarting says nothing about bessd"}]}
    st, _ = _run([kill, bogus, REVIEW_OK, FALSIFIER_OK])
    assert st["status"] == "proven" and st["best"] == "H1", st["reason"]
    assert any("contradiction rejected" in r for r in st["rejected_citations"])


def test_d1_old_restart_history_is_not_context_for_an_unrelated_fault():
    now = time.time()
    root = {"fact": model.fact("ue-ip-pool", False, "cp", "3 UE addresses outside the pool", source="s", scope="s",
                               first_failed_at=now - 60), "explains": []}
    old = F("restart:bessd", True, "bessd restarted 13x; last exit at 2026-09-26T05:07:53Z", finished_at=now - 3 * 86400)
    recent = F("restart:routectl", True, "routectl restarted 1x", finished_at=now - 600)
    never = F("restart:web", True, "web in upf-0 has never restarted")
    ev = investigate._evidence("tossicore-cp-agent", [old, recent, never], root)
    assert "restart:bessd" not in ev and "restart:routectl" in ev and "restart:web" in ev
    crash = {"fact": dict(recent, event=True), "explains": []}            # investigating a crash: keep the siblings
    assert "restart:bessd" in investigate._evidence("tossicore-upf-agent", [old, recent, never], crash)


def test_d2_asking_for_a_check_already_run_does_not_end_the_investigation():
    world()
    thin = {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "Segmentation fault")]},
                           {"id": "H2", "cause": H_OOM}], "best": "H1", "conclusion": "x",
            "check": {"tool": "container_status", "args": {"pod": "upf-0", "container": "bessd"}, "expect": "reason"}}
    st, prompts = _run([thin, thin, R1, REVIEW_OK, FALSIFIER_OK])     # round 2 asks for the same check again
    assert st["status"] == "proven", st["reason"]
    assert "REPEATS one already run" in _of(prompts, "prover")[2] and st["round"] == 3
    assert [d["tool"] for d in st["checks"]] == ["pods", "container_status"]     # it was not run twice


def test_d3_an_investigation_whose_ledger_stops_changing_ends_instead_of_spinning():
    world()
    stuck = {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "Segmentation fault")]},
                            {"id": "H2", "cause": H_OOM}], "best": "H1", "conclusion": "x"}
    rounds = [dict(stuck, check={"tool": "log_search", "args": {"pod": "upf-0", "container": x, "pattern": "p"}})
              for x in ("bessd", "routectl", "pfcp-agent", "web", "arping")]
    st, prompts = _run(rounds)
    assert st["round"] == 3 and "did not change in 3 rounds" in st["reason"], (st["round"], st["reason"])


def test_g1_config_evidence_carries_the_components_own_documentation():
    fixture = os.path.join(os.path.dirname(__file__), "fixtures", "upf-sample.jsonc")
    docs = checks._doc_map(open(fixture).read())               # a documented UPF configuration
    assert docs["gtppsc"] == "Enable PDU Session Container extension"
    assert docs["hwcksum"].startswith("Enable hardware offload of checksum")   # not the block above it
    assert "ifname" not in docs                                                  # "uncomment below" is no doc
    real = tools._kubectl
    try:
        checks._DOCS_CACHE["upf.jsonc"] = docs
        tools._kubectl = lambda a, **k: json.dumps({"data": {"upf.jsonc": '{"gtppsc": false, "mode": "af_packet"}'}})
        out = checks.configmap({"name": "upf", "grep": "gtppsc"})
        assert out == "upf.jsonc:gtppsc = false   // Enable PDU Session Container extension", out
    finally:
        tools._kubectl = real
        checks._DOCS_CACHE.pop("upf.jsonc", None)


def test_g2_a_seeded_hypothesis_keeps_its_wording_and_prediction():
    world()
    seeded = "no rule for these packets' TEID is installed (predicts: the listed rules do not include that TEID)"
    real = investigate.playbooks.for_root
    investigate.playbooks.for_root = lambda root: (lambda agent, root, facts, run: [{"id": "H1", "cause": seeded}])
    try:
        reworded = {"hypotheses": [{"id": "H1", "cause": "no rule matching these packets is installed"},
                                   {"id": "H2", "cause": H_OOM}], "best": "H1", "check": None, "conclusion": "x"}
        st, prompts = _run([reworded] * 3)
    finally:
        investigate.playbooks.for_root = real
    assert next(h for h in st["hypotheses"] if h["id"] == "H1")["cause"] == seeded
    assert "predicts: the listed rules" in prompts[-1]


def test_h1_consecutive_rounds_share_their_prefix_so_the_server_cache_reuses_it():
    import os as _os
    saved = investigate.PROMPT_LAYOUT
    investigate.PROMPT_LAYOUT = "cached"                               # an opt-in layout (AGENT_PROMPT_LAYOUT)
    try:
        _h1_body(_os)
    finally:
        investigate.PROMPT_LAYOUT = saved


def _h1_body(_os):
    root = ROOT()
    ev = investigate._evidence(Dom.name, [dict(f) for f in FACTS], root)
    ev["check:0"] = {"kind": "check", "role": "check", "text": "upf-0/bessd state=running restarts=4 " * 40, "label": "pods"}
    r1 = investigate._prompt(Dom.name, root, ev, [{"id": "H1", "cause": H_FM, "support": [], "against": []}],
                             {}, [], [{"tool": "pods", "args": {}}], "", "", "check:0")
    ev["check:1"] = {"kind": "check", "role": "check", "text": "a new check output " * 60, "label": "previous_log"}
    r2 = investigate._prompt(Dom.name, root, ev, [{"id": "H1", "cause": H_FM, "support": [c("check:0", "state=running")],
                                                   "against": []}, {"id": "H2", "cause": H_OOM, "support": [], "against": []}],
                             {}, [], [{"tool": "pods", "args": {}}, {"tool": "previous_log", "args": {}}], "",
                             "PROBABLE — H2 is still OPEN", "check:1")
    shared = len(_os.path.commonprefix([r1, r2]))
    tail1 = len(r1) - r1.index("=== EVIDENCE: CHECK RESULTS")
    assert shared >= len(r1) - tail1, (shared, len(r1))       # everything up to the check results is identical
    assert shared / len(r1) > 0.6, shared / len(r1)


def test_l1_the_ledger_persists_the_model_sends_only_what_is_new_or_retracts():
    investigate.LEDGER_DELTA = True                                # an opt-in (AGENT_LEDGER_DELTA)
    ev = investigate._evidence(Dom.name, [dict(f) for f in FACTS], ROOT())
    r1 = {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "Segmentation fault")]}]}
    hyps, _ = investigate.verify(r1, ev)
    r2 = {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "session-release -0.3s")]}]}
    hyps, _ = investigate.verify(r2, ev, hyps)                        # only the NEW citation was sent
    assert {x["quote"] for x in hyps[0]["support"]} == {"Segmentation fault", "session-release -0.3s"}
    r3 = {"hypotheses": [{"id": "H1", "cause": H_FM, "retract": [c("restart:bessd", "Segmentation fault")]}]}
    hyps, _ = investigate.verify(r3, ev, hyps)
    investigate.LEDGER_DELTA = False
    assert [x["quote"] for x in hyps[0]["support"]] == ["session-release -0.3s"]
    hyps, _ = investigate.verify(r2, ev, investigate.verify(r1, ev)[0])      # default: the round's own citations
    assert [x["quote"] for x in hyps[0]["support"]] == ["session-release -0.3s"]


def test_l2_one_round_can_run_several_separating_checks():
    world()
    multi = {"hypotheses": [{"id": "H1", "cause": H_FM, "supported_by": [c("restart:bessd", "Segmentation fault")]},
                            {"id": "H2", "cause": H_OOM}], "best": "H1", "conclusion": "x",
             "checks": [{"tool": "container_status", "args": {"pod": "upf-0", "container": "bessd"}},
                        {"tool": "previous_log", "args": {"pod": "upf-0", "container": "bessd"}},
                        {"tool": "container_status", "args": {"pod": "upf-0", "container": "bessd"}}]}   # a duplicate
    saved = investigate.MAX_CHECKS_PER_ROUND
    investigate.MAX_CHECKS_PER_ROUND = 3                              # an opt-in (AGENT_MAX_CHECKS_PER_ROUND)
    try:
        st, prompts = _run([multi, R1, REVIEW_OK, FALSIFIER_OK])
    finally:
        investigate.MAX_CHECKS_PER_ROUND = saved
    assert [d["tool"] for d in st["checks"]] == ["pods", "container_status", "previous_log"]   # 2 in round 1
    assert st["status"] == "proven" and st["round"] == 2


def test_d4_an_investigation_ends_when_its_time_budget_is_spent():
    world()
    saved = investigate.TIME_BUDGET_S
    investigate.TIME_BUDGET_S = 0                                      # already spent after round 1: round 2 still runs
    try:
        go = {"hypotheses": [{"id": "H1", "cause": H_FM}, {"id": "H2", "cause": H_OOM}], "best": "H1", "conclusion": "",
              "check": {"tool": "container_status", "args": {"pod": "upf-0", "container": "bessd"}}}
        st, prompts = _run([go] * 5)
    finally:
        investigate.TIME_BUDGET_S = saved
    assert st["round"] == investigate.MIN_ROUNDS and "time budget is spent" in st["reason"] and st["phase"] == "finished"


def test_f6_the_falsifier_is_the_second_model_and_falls_back_to_the_primary():
    world()
    calls = []
    for second_ok, want in ((True, ["primary", "primary", "second"]), (False, ["primary", "primary", "second", "primary"])):
        calls.clear()
        replies = iter([R1, REVIEW_OK] + ([FALSIFIER_OK] if second_ok else ["garbage", FALSIFIER_OK]))
        config.chat = lambda *a, **k: calls.append("second" if a[0] == "http://second/v1" else "primary") or \
            json.dumps(next(replies))
        saved = (config.DIAG_LLM_BASE_URL, investigate.FALSIFIER)
        config.DIAG_LLM_BASE_URL, investigate.FALSIFIER = "http://second/v1", "second"
        try:
            root = ROOT()
            st = {"key": investigate.occurrence(Dom.name, root["fact"]) + str(second_ok), "status": "running",
                  "started": time.time()}
            investigate._run(st, Dom(), [dict(f) for f in FACTS], root, "fact:restart:bessd", {"hypotheses": []})
        finally:
            config.DIAG_LLM_BASE_URL, investigate.FALSIFIER = saved
        assert calls == want, (second_ok, calls)
        assert st["status"] == "proven" and st["falsification"]["model"] == ("second" if second_ok else "primary")


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as e:  # noqa: BLE001
                fails += 1
                print(f"FAIL {name}: {type(e).__name__}: {e}")
    print(f"\n{'ALL PASS' if not fails else f'{fails} FAILED'}")
    sys.exit(1 if fails else 0)


def test_an_attempt_no_model_answered_is_not_counted_and_never_makes_a_fault_stuck(monkeypatch):
    """2026-10-19: both model servers were down; two attempts with no model answer marked the fault STUCK ("no
    progress in 2 attempts ... 0 checks run") and it was never taken up again when the models came back."""
    closed = []
    monkeypatch.setattr(investigate, "_notebook_close", lambda *a, **k: closed.append(a))
    root = {"fact": {"id": "nf-ready:x"}}
    try:
        investigate._finish({"llm_down": True}, "tossicore-cp-agent", "f", root, {}, [], "undetermined", None,
                            "LLM unavailable: refused", "", [], [], time.time())
    except Exception:  # noqa: BLE001 — only the notebook decision matters here
        pass
    assert closed == []                                            # not counted
    try:
        investigate._finish({}, "tossicore-cp-agent", "f", root, {}, [], "undetermined", None, "", "", [], [], time.time())
    except Exception:  # noqa: BLE001
        pass
    assert len(closed) == 1                                        # a real attempt still is


def test_an_nf_not_deployed_on_the_site_is_not_a_readiness_fault(monkeypatch):
    """Five runs TossiCore without the upf-adapter: no workload of that name exists, so its missing pods are no fault."""
    monkeypatch.setattr(tools, "_kubectl", lambda args, timeout=30: "deployment.apps/amf\nstatefulset.apps/upf\n")
    tools._WORKLOADS.update(at=0.0, names=None)
    assert tools.deployed("upf-adapter") is False and tools.deployed("amf") is True and tools.deployed("upf") is True
    monkeypatch.setattr(tools, "_kubectl", lambda args, timeout=30: "\n[stderr] connection refused")
    tools._WORKLOADS.update(at=0.0, names=None)
    assert tools.deployed("upf-adapter") is None                    # unreadable: not "not deployed"


def test_an_unreadable_cluster_makes_an_nf_unknown_never_not_running(monkeypatch):
    """Live 2026-11-13: TossiCore was destroyed and the agents' access went with its namespace (Unauthorized): every NF
    became "not running" and 13 Critical incidents opened. Not read = unknown; not deployed = nothing to be Ready."""
    from TossiANAF_core import perception
    monkeypatch.setattr(tools, "ready", lambda nf: False)
    tools._READY_DETAIL.pop("amf", None)
    monkeypatch.setattr(tools, "deployed", lambda nf: None)                 # the cluster refused the read
    assert perception.nf_readiness("amf") is None
    monkeypatch.setattr(tools, "deployed", lambda nf: False)                # no AMF workload here at all
    assert perception.nf_readiness("amf") is perception.ABSENT
    monkeypatch.setattr(tools, "deployed", lambda nf: True)                 # deployed, its pod not Ready: a fault
    assert perception.nf_readiness("amf") is False
    tools._READY_DETAIL["amf"] = (0, 1)
    monkeypatch.setattr(tools, "deployed", lambda nf: None)                 # pods read and not Ready: still a fault
    assert perception.nf_readiness("amf") is False
    tools._READY_DETAIL.pop("amf", None)


def test_the_nf_count_never_counts_an_unread_nf_as_down():
    from tossicore_cp_agent import domain
    f = domain.core_nfs_fact({"amf": None, "smf": None}, {}, (0, 0), None)
    assert f["ok"] is None and "could be read" in f["evidence"]
    f = domain.core_nfs_fact({"amf": True, "smf": None}, {}, (0, 0), ["amf", "smf"])
    assert f["ok"] is True and "NOT Ready" not in f["evidence"]
