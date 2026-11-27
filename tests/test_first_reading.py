# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
First-reading scorecard (offline), 2026-09-29. Live, the NRF logged 'Notify fail: Post "https://10.42.0.73:29518/
namf-callback/v1/nf-status-notify"'. Asked plainly, both models named it at once (the NRF notifying an AMF that
subscribed and is gone; its subscription still stored). Inside the investigation they read the address as the SMF's,
proposed four variants of one idea, and never queried the collection that held the answer. An investigation with no
playbook now reads the root ALONE first, proposes causes of DIFFERENT kinds, and runs each one's check before round 1.
Run:  python3 tests/test_first_reading.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_NOISE_GATE"] = "off"   # the investigation machinery under test (the gate: test_fast_path)
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"
os.environ["AGENT_SEMANTIC_MEMORY"] = "off"

import TossiANAF_core  # noqa: E402

sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=lambda *a, **k: None)
from TossiANAF_core import checks, config, investigate, memory, model  # noqa: E402
# the switch these modules read once, at import: set on the module (conftest undoes it after this file)
from TossiANAF_core import investigate as _sw_investigate  # noqa: E402
from TossiANAF_core import semantic as _sw_semantic  # noqa: E402
_sw_investigate.NOISE_GATE = False
_sw_semantic.ENABLED = False

AGENT = "tossicore-cp-agent"
NRF_LINE = ('nrf called 10.42.0.73:29518 9x in 10 min — no pod or service has that address. nrf log: "2026-09-29T01:41:'
            '24.765Z INFO producer/nf_management.go:589 Notify fail: Post "https://10.42.0.73:29518/namf-callback/v1/'
            'nf-status-notify": dial tcp 10.42.0.73:29518: connect: connection timed out"')
SMF_NOISE = "smf heartbeat to upf2.upf2.svc.cluster.local failed: lookup upf2 on 10.43.0.10:53: no such host"
PODS = [{"metadata": {"name": n}, "spec": {"containers": [{"name": c}]},
         "status": {"containerStatuses": [{"name": c, "restartCount": 0, "state": {"running": {}}}]}}
        for n, c in (("amf-55566dc759-7kwvc", "amf"), ("nrf-7d9f8c-x2k1p", "nrf"), ("smf-cf5fb657b-v754h", "smf"))]
WHERE = ("'10.42.0.73' appears in:\naether.Subscriptions: 52 of 60 record(s); field nfStatusNotificationUri: "
         "'https://10.42.0.73:29518/namf-callback/v1/nf-status-notify'\nnot in: aether.NfProfile, aether.policyData")
NRF_LOG = "2026-09-29T01:41:24Z loaded 60 subscriptions from the database for this notification"
NRF_CM = "nrfcfg.yaml.configuration.sbi.bindingIPv4 = 0.0.0.0\nnrfcfg.yaml.configuration.MongoDBUrl = mongodb://mongo"
TRIED_SMF = ("The SMF pod's NF profile in the NRF's MongoDB still points to IP 10.42.0.73:29518, but the live SMF pod "
             "is now at a different IP")

H_SUB = "subscription records in the NRF's database still hold the callback URI of an AMF instance that is gone"
H_CACHE = "the NRF process keeps the old AMF callback in memory from before the AMF restarted"
H_CONF = "the NRF configuration points status notifications at a fixed AMF address"
H_NET = "the AMF pod's IP changed and the old IP no longer routes"

READING = {
    "literally": "the NRF POSTs nf-status-notify to an AMF's namf-callback endpoint at 10.42.0.73:29518: it is "
                 "notifying an AMF that SUBSCRIBED to NF status changes",
    "depends_on": "the callback URI stored with that AMF's subscription in the NRF's MongoDB",
    "hypotheses": [
        {"cause": H_SUB, "kind": "stored-record", "predicts": "records holding 10.42.0.73 in a subscriptions collection",
         "check": {"tool": "mongo_where", "args": {"value": "10.42.0.73"}}},
        {"cause": H_CACHE, "kind": "cached-state", "predicts": "the NRF does not reload subscriptions per notification",
         "check": {"tool": "log_search", "args": {"pod": "nrf-7d9f8c-x2k1p", "container": "nrf",
                                                  "pattern": "subscriptions"}}},
        {"cause": H_CONF, "kind": "configuration", "predicts": "10.42.0.73 in the NRF's ConfigMap",
         "check": {"tool": "configmap", "args": {"name": "nrf"}}},
        {"cause": H_NET, "kind": "network-addressing", "predicts": "the AMF runs at another address",
         "check": {"tool": "pods", "args": {}}},                  # the inventory already ran: not run twice
        {"cause": TRIED_SMF, "kind": "stored-record", "predicts": "an SMF profile with the old IP",
         "check": {"tool": "mongo_find", "args": {"db": "aether", "collection": "NfProfile", "filter": "{}"}}},
    ]}


def c(i, q):
    return {"id": i, "quote": q}


PROOF = {"finding": None,
         "hypotheses": [
             {"id": "H1", "cause": H_SUB, "kind": "stored-record",
              "supported_by": [c("check:2", "aether.Subscriptions: 52 of 60 record(s)"),
                               c("sbi-dead-peer", "namf-callback/v1/nf-status-notify")]},
             {"id": "H2", "cause": H_CACHE, "contradicted_by": [c("check:3", "loaded 60 subscriptions from the database")]},
             {"id": "H3", "cause": H_CONF, "contradicted_by": [c("check:4", "bindingIPv4 = 0.0.0.0")]},
             {"id": "H4", "cause": H_NET, "merged_into": "H1",
              "merge_why": "the old IP is dead either way; only the stored record says why it is still called"}],
         "best": "H1", "check": None,
         "conclusion": "the NRF still holds 52 subscriptions [check:2] whose callback is a gone AMF [sbi-dead-peer]"}
REVIEW_OK = {"verdicts": [{"n": i, "valid": True} for i in range(1, 8)]}
FALSIFIER_OK = {"claims": [], "support": [], "refutations": [{"r": i, "valid": True} for i in range(1, 6)]}


def _stage(p: str) -> str:
    return ("reading" if "READ THIS ONE OBSERVATION LITERALLY" in p else "review" if "STRICT, adversarial reviewer" in p
            else "falsifier" if "You are the FALSIFIER" in p else "adjudicate" if "You ADJUDICATE" in p else "prover")


def _script(by_stage: dict[str, list]):
    prompts, lock = [], threading.Lock()

    def chat(*a, **k):
        stage = _stage(a[3])
        with lock:
            prompts.append((stage, a[3]))
            q = by_stage.get(stage) or []
            if not q:
                raise StopIteration
            r = q.pop(0) if len(q) > 1 else q[0]            # the last reply repeats
        return r if isinstance(r, str) else json.dumps(r)
    config.chat = chat
    return prompts


def world():
    checks._pods = lambda: PODS
    config.llm_enabled = lambda: True
    investigate.semantic.remember_incident = lambda *a: None
    replay = {"mongo_where": lambda a: WHERE, "log_search": lambda a: NRF_LOG, "configmap": lambda a: NRF_CM,
              "mongo_find": lambda a: "1 matching document(s) in aether.NfProfile",
              "mongo_collections": lambda a: "aether: ['NfProfile', 'Subscriptions', 'policyData.ues.amData']"}
    for name, fn in replay.items():
        spec = checks.CHECKS[name]
        checks.CHECKS[name] = (fn, spec[1], spec[2], spec[3])


def ROOT():
    f = model.fact("sbi-dead-peer", False, "cp", NRF_LINE, source="nrf log", scope="10 min",
                   first_failed_at=time.time() - 900)
    return {"fact": f, "explains": ["sbi:nrf"]}


FACTS = [model.fact("sbi:nrf", False, "cp", "amf/smf NRF registration returns 500", source="t", scope="s"),
         model.fact("nrf-stale-profiles", True, "cp", "all 11 NRF registrations point at a live pod or service",
                    source="t", scope="s"),
         model.fact("log:smf", False, "cp", SMF_NOISE, source="smf log", scope="5 min")]


def _run(by_stage, root=None, book=None):
    prompts = _script(by_stage)
    root = root or ROOT()
    memory.drop_notebook(AGENT, root["fact"]["id"])
    if book:
        memory.save_notebook(AGENT, root["fact"]["id"], book)
    st = {"key": investigate.occurrence(AGENT, root["fact"]), "status": "running", "started": time.time(), "attempt": 1}
    investigate._run(st, SimpleNamespace(name=AGENT), [dict(f) for f in FACTS], root, "fact:sbi-dead-peer",
                     {"hypotheses": []})
    return st, prompts


# ---- 1. the root is read ALONE first; every kind is proposed and CHECKED before round 1 ---------------------------
def test_the_root_is_read_alone_then_every_kind_is_checked_before_the_first_round():
    world()
    book = {"occurrence": "x", "tried": [{"cause": TRIED_SMF, "why": "contradicted by [nrf-stale-profiles] 'all 11 NRF "
                                          "registrations point at a live pod or service'", "attempt": 1,
                                          "model": "primary", "status": "not proven"}]}
    st, prompts = _run({"reading": [READING], "prover": [PROOF], "review": [REVIEW_OK], "falsifier": [FALSIFIER_OK]},
                       book=book)
    stage0, reading_prompt = prompts[0]
    assert stage0 == "reading"
    assert "namf-callback/v1/nf-status-notify" in reading_prompt       # the root, verbatim
    assert "upf2" not in reading_prompt and "registration returns 500" not in reading_prompt   # nothing else
    assert "amf-55566dc759-7kwvc" in reading_prompt                    # real names for the checks' args
    assert "'Subscriptions'" in reading_prompt                         # ...and the real collections
    assert TRIED_SMF[:60] not in reading_prompt       # not anchored on refuted ideas (live: they pulled Qwen back
    #                                                   to "the SMF"); refuted causes are filtered after, by code
    assert "target_owner" in reading_prompt and "EARLIER procedure" in reading_prompt
    kinds = [h["kind"] for h in st["first_reading"]["hypotheses"]]
    assert kinds == ["stored-record", "cached-state", "configuration", "network-addressing"], kinds   # refuted: skipped
    assert [d["tool"] for d in st["checks"]] == ["pods", "mongo_collections", "mongo_where", "log_search",
                                                 "configmap"]                                   # pods not twice
    prover = [p for s, p in prompts if s == "prover"]
    assert "aether.Subscriptions: 52 of 60" in prover[0]               # round 1 already has every check's result
    assert "FIRST READING OF THE ROOT" in prover[0] and "SUBSCRIBED" in prover[0]
    assert "DIFFERENT kinds" in prover[0] and "Keep 2-5" not in prover[0]
    assert "checks already ran" in prover[0]
    assert st["status"] == "proven" and st["cause"] == H_SUB, (st["status"], st.get("reason"))
    assert {r["id"] for r in st["ruled_out"]} == {"H2", "H3"}
    tried = memory.load_notebook(AGENT, "sbi-dead-peer")["tried"]
    assert {t.get("kind") for t in tried} >= {"cached-state", "configuration"}      # the notebook knows the kinds


# ---- 2. no usable reading: the investigation goes on as before ----------------------------------------------------
def test_an_unusable_first_reading_does_not_stop_the_investigation():
    world()
    st, prompts = _run({"reading": ["not json at all"], "prover": [PROOF], "review": [REVIEW_OK],
                        "falsifier": [FALSIFIER_OK]})
    assert "first_reading" not in st
    prover = [p for s, p in prompts if s == "prover"]
    assert prover and "Keep 2-5" in prover[0] and "FIRST READING" not in prover[0]
    assert st["phase"] == "finished"


# ---- 3. a fault a playbook knows keeps its benchmarked path ---------------------------------------------------------
def test_a_playbook_fault_gets_no_first_reading():
    world()
    root = {"fact": model.fact("log-anomaly:abc123abc123", False, "cp", "amf: something odd", source="t", scope="s"),
            "explains": []}
    st, prompts = _run({"reading": [READING], "prover": [{"hypotheses": [], "check": None}]}, root=root)
    assert not any(s == "reading" for s, _ in prompts)


# ---- 4. what a hypothesis IS survives a terser restatement --------------------------------------------------------
def test_kind_and_prediction_survive_a_restatement():
    ev = {"root": {"role": "chain", "kind": "fact", "text": "the root observation", "label": "r", "seen": time.time()}}
    prev = [{"id": "H1", "cause": H_SUB, "kind": "stored-record", "predicts": "52 records", "support": [], "against": []}]
    hyps, _ = investigate.verify({"hypotheses": [{"id": "H1", "cause": H_SUB}]}, ev, prev)
    assert hyps[0]["kind"] == "stored-record" and hyps[0]["predicts"] == "52 records"


# ---- 5. a fault stuck under the OLD method is taken up again by the new one --------------------------------------
def test_a_fault_stuck_under_an_older_method_is_taken_up_again():
    saved = (investigate._safe_run, config.llm_enabled)
    ran = []

    def fake(st, domain, facts, root, fid, seed):
        ran.append((investigate._MODEL.get(), st["attempt"]))
        st.update(phase="finished", status="probable", finished=time.time())
    investigate._safe_run = fake
    config.llm_enabled = lambda: True
    try:
        root = ROOT()
        key = investigate.occurrence(AGENT, root["fact"])
        memory.save_notebook(AGENT, "sbi-dead-peer", {
            "occurrence": key, "attempts": 2, "models": ["primary", "second"], "no_progress": 2, "stuck": True,
            "stuck_at": time.time(), "ev_sig": investigate._ev_sig(root), "stuck_summary": "no progress",
            "tried": [{"cause": TRIED_SMF, "why": "contradicted", "attempt": 1, "status": "not proven"}]})
        investigate._runs.pop(key, None)
        st = investigate.start(SimpleNamespace(name=AGENT), [], root, "fact:sbi-dead-peer", {})
        for _ in range(50):
            if st.get("phase") == "finished":
                break
            time.sleep(0.05)
        assert ran == [("primary", 3)], ran                                 # taken up again, the ladder from Qwen
        book = memory.load_notebook(AGENT, "sbi-dead-peer")
        assert not book.get("stuck") and book["models"] == [] and book["method"] == investigate.METHOD_VERSION
        assert book["tried"]                                                # what it refuted stays known
        # the same method stuck again: stays stuck (no model time)
        book.update(stuck=True, stuck_at=time.time(), ev_sig=investigate._ev_sig(root))
        memory.save_notebook(AGENT, "sbi-dead-peer", book)
        investigate._runs.pop(key, None)
        ran.clear()
        st = investigate.start(SimpleNamespace(name=AGENT), [], root, "fact:sbi-dead-peer", {})
        assert st.get("stuck") and ran == []
    finally:
        investigate._safe_run, config.llm_enabled = saved



# ---- 6. what a small model breaks in its JSON is repaired, never invented ----------------------------------------
def test_broken_json_from_a_small_model_is_repaired_not_lost():
    """Live 2026-09-29: TelecomGPT 4-bit broke ~1 answer in 8 and the adjudicator wrote unquoted text; the whole
    answer was thrown away ("LLM unavailable") — an attempt on the NRF fault ended with nothing after 200 s."""
    j = config.json_object
    o = j('{"literally":"x","hypotheses":[{"cause":"a","check":{"tool":"t","args":{}}}},'        # a stray '}'
          '{"cause":"b","check":{"tool":"u","args":{}}}]}')
    assert [h["cause"] for h in o["hypotheses"]] == ["a", "b"]
    o = j('{"finding":{"id":"log:amf","quote":"register AMF failed\t{\\"component": "AMF", \\"category": '
          '\\"NrfRegistration\\"}"},"hypotheses":[{"id":"H1","cause":"c"}]}')                    # a log line's quote
    assert '"component": "AMF"' in o["finding"]["quote"] and o["hypotheses"][0]["cause"] == "c"
    o = j('{"hypotheses":[{"id":"H1","cause":"c"}],"check":{"tool":"pods","args":{}}},'          # a second object
          '{"tool":"mongo_where","args":{"value":"x"}}')
    assert o["check"]["tool"] == "pods"
    o = j('{"valid": false, "why": The observation only shows a pod named \'amf\' does not exist}')  # unquoted text
    assert o["valid"] is False and o["why"].startswith("The observation")
    o = j('{"hypotheses":[{"id":"H1","cause":"c","supported_by":[{"id":"x","quote":"ab')         # cut off
    assert o["hypotheses"][0]["cause"] == "c"
    assert j('{"a": 1} and then prose with {braces}') == {"a": 1}
    for bad in ("no json here", '<think>{"a": 1}</think> sorry, I cannot', "[1, 2]"):
        try:
            j(bad)
            raise AssertionError(f"accepted {bad!r}")                                            # never invented
        except ValueError:
            pass



# ---- 7. the code links the dead target to where it is stored; the rounds judge it --------------------------------
def test_the_dead_target_is_linked_to_the_store_that_holds_it_exactly():
    """Live 2026-09-29: both models found 'aether.Subscriptions ... nfStatusNotificationUri: https://10.42.0.73:29518/
    namf-callback/...' and still blamed the SMF's session records (which hold only the bare IP)."""
    world()
    exact = "10.42.0.73:29518/namf-callback/v1/nf-status-notify"

    def where(a):
        if a["value"] == exact:
            return (f"'{exact}' appears in:\naether.Subscriptions: 28 of 78 record(s); field nfStatusNotificationUri: "
                    f"'https://{exact}'\nnot in: aether.NfProfile, sdcore_smf.smf.data.smContext")
        return WHERE
    spec = checks.CHECKS["mongo_where"]
    checks.CHECKS["mongo_where"] = (where, spec[1], spec[2], spec[3])
    root = ROOT()
    root["fact"].update(peers=["10.42.0.73"], callers=["nrf"])
    assert investigate._dead_targets(root)[:3] == [exact, "10.42.0.73:29518", "10.42.0.73"]
    reworded = {"hypotheses": [{"id": "H1", "cause": "the NRF's NF profile of the AMF is stale",      # rewording: kept out
                                "supported_by": [c("check:2", "aether.Subscriptions: 28 of 78 record(s)"),
                                                 c("sbi-dead-peer", "namf-callback/v1/nf-status-notify")]}],
                "best": "H1", "check": None, "conclusion": "stale subscriptions"}
    st, prompts = _run({"reading": [READING], "prover": [reworded], "review": [REVIEW_OK], "falsifier": [FALSIFIER_OK]},
                       root=root)
    assert st["checks"][2]["tool"] == "mongo_where" and st["checks"][2]["args"] == {"value": exact}   # exact form first
    h1 = next(h for h in st["hypotheses"] if h["id"] == "H1")
    assert h1["cause"].startswith("nrf takes the dead target from stored records: aether.Subscriptions (field "
                                  "nfStatusNotificationUri) — 28 record(s)")                          # wording locked
    assert st["first_reading"]["linked"][0]["id"] == "H1"
    prover = [p for s_, p in prompts if s_ == "prover"]
    assert "shows where the dead target is stored" in prover[0]
    assert not any("smf.data.smContext (field" in h["cause"] for h in st["hypotheses"])   # only the exact holder



def test_what_the_code_matched_stays_as_support_every_round():
    """Live 2026-09-29: the linked cause led five rounds on one quote; the model never cited the root's own callback URL
    and a restatement of the symptom took the lead. The code's two verified matches are pinned support."""
    world()
    exact = "10.42.0.73:29518/namf-callback/v1/nf-status-notify"

    def where(a):
        return (f"'{a['value']}' appears in:\naether.Subscriptions: 28 of 78 record(s); field nfStatusNotificationUri: "
                f"'https://{exact}'\nnot in: aether.NfProfile")
    spec = checks.CHECKS["mongo_where"]
    checks.CHECKS["mongo_where"] = (where, spec[1], spec[2], spec[3])
    root = ROOT()
    root["fact"].update(peers=["10.42.0.73"], callers=["nrf"])
    bare = {"hypotheses": [{"id": "H1", "cause": "x"}, {"id": "H2", "cause": "the AMF service lost its endpoints"}],
            "best": "H2", "check": None, "conclusion": "?"}                  # the model cites nothing at all
    st, _ = _run({"reading": ["not json"], "prover": [bare]}, root=root)
    h1 = next(h for h in st["hypotheses"] if h["id"] == "H1")
    assert {c["id"] for c in h1["support"]} == {"check:2", "sbi-dead-peer"}   # the code's matches, kept
    assert st["best"] == "H1"                                                  # the stronger support leads

def test_no_dead_target_no_link():
    root = ROOT()
    assert investigate._dead_targets(root) == []                                   # no `peers`: nothing is dead
    assert investigate._link_dead_target("tossicore-upf-agent", {**root, "fact": {**root["fact"], "peers": ["10.0.0.9"]}},
                                         lambda *a: (True, "")) == []              # no store search for that agent


if __name__ == "__main__":
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as e:  # noqa: BLE001
                failed += 1
                import traceback
                traceback.print_exc()
                print(f"FAIL {name}: {type(e).__name__}: {e}")
    print("\nALL PASS" if not failed else f"\n{failed} FAILED")
    sys.exit(1 if failed else 0)
