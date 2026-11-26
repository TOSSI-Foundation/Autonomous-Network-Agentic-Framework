# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Live 2026-10-17 08:17-08:31: bessd aborted itself (gRPC/abseil deadlock check) and BESS lost both UEs' sessions. The infra
agent's operator rule re-registered both UEs (lease: one UE); the UPF agent's hand-off for the other UE got its own lease
and re-registered both again 38 s later. The second purge reached the AMF while it was tearing UE 2 down after its failed
de-registration -> a nil-pointer panic in the AMF's purge handler. Then the 30-min 'amf-panics' window kept an incident
"Investigating" with nothing shown while the core agent spent LLM rounds on a wrong hypothesis.
Fixed: the lease claims every UE of the event; a UE is never re-registered twice within minutes; a past event that began
with TossiANAF's own change gets no model time and says so; every investigation result is a step on the console; the
incident names the agent that owns it.
Run:  python3 -m pytest tests/test_double_reregister.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")

from TossiANAF_core import actgate, remediation  # noqa: E402
from TossiANAF_core.model import Step  # noqa: E402
from master_agent import incidents, journal  # noqa: E402

LOST = [{"id": "bess-session:192.168.100.13", "status": "fail", "cause_measured": True, "flushed_at": 1.0,
         "supi": "imsi-001010000000002", "ue_ip": "192.168.100.13"},
        {"id": "bess-session:192.168.100.14", "status": "fail", "cause_measured": True, "flushed_at": 1.0,
         "supi": "imsi-001010000000001", "ue_ip": "192.168.100.14"}]


def test_an_all_lost_reregistration_claims_every_ue_of_the_event(monkeypatch):
    monkeypatch.setattr(actgate, "_all_facts", lambda: LOST)
    rb = types.SimpleNamespace(steps=[Step("reregister-ue", {"all_lost": True}, "", "")])
    d = types.SimpleNamespace(fault_id="ue-sessions-lost", evidence=["bess-session:192.168.100.13 FAILED [high]: lost"])
    a = set(remediation._addresses(d, types.SimpleNamespace(name="infra-agent"), rb))
    assert {"ue:imsi-001010000000001", "ue:imsi-001010000000002", "ue:192.168.100.14",
            "bess-session:192.168.100.14"} <= a          # the other UE's repair now clashes with this lease


def test_a_ue_is_not_reregistered_twice_within_minutes(monkeypatch):
    from TossiANAF_core import actgate
    monkeypatch.setattr(actgate, "_all_facts", lambda: [])                 # readable; no phone is being served
    remediation._REREG_AT.clear()
    purges = []
    monkeypatch.setattr(remediation, "_amf_ue", lambda supi: {"CmState": "CONNECTED", "PduSessions": [{"SmContextRef": "a"}]})
    monkeypatch.setattr(remediation, "_sbi_prim", lambda a, authz, dry: purges.append(a["path"]) or
                        remediation.ActionResult(True, "200"))
    monkeypatch.setattr(remediation, "REREGISTER_WAIT_S", 0)
    monkeypatch.setattr(remediation.time, "sleep", lambda s: None)
    first = remediation._reregister_one("imsi-001010000000002", False)
    second = remediation._reregister_one("imsi-001010000000002", False)
    assert first.ok and len(purges) == 1                 # the second never reached the AMF
    assert second.ok and second.noop and "not again" in second.detail


def _fresh():
    incidents._STATE.update(incidents={}, leases={}, settle={}, lease=None, last_change=0.0, seq=0)
    incidents._LOADED["done"] = True
    journal._STATE.update(changes=[], seq=0)
    journal._LOADED["done"] = True


def test_a_panic_that_began_with_our_own_change_gets_no_model_time_and_says_so():
    _fresh()
    now = time.time()
    c = journal.record({"by": "infra-agent", "action": "reregister-ue", "target": "", "touches": ["amf", "smf"],
                        "detail": "2 UE(s) re-registered together", "ts": now - 30})
    pan = {"id": "amf-panics", "status": "fail", "owner": "cp", "window_s": 1800, "since": now - 37,
           "evidence": "1 recovered panic(s) in the AMF in 30 min; latest in context.(*EventChannel).UpdateSbiHandler"}
    merged = {"amf-panics": pan}
    assert incidents.own_change_of("amf-panics", merged)["id"] == c["id"]
    incidents._incident("amf-panics", "cp", "infra-agent")
    incidents.note_own_change("amf-panics", incidents.own_change_of("amf-panics", merged))
    [p] = incidents.problems(merged)
    assert p["status"] == "own-change" and p["caused_by_change"]["id"] == c["id"]
    assert p["agent"] == "tossicore-cp-agent"                # the owner's agent, not whoever reported it first
    row = next(t for t in p["timeline"] if t["kind"] == "own-change")
    assert "reregister-ue" in row["text"] and "No LLM time" in row["text"]
    # a fault that is not a past event (no window) is never put down to a change by time alone
    assert incidents.own_change_of("x", {"x": {"id": "x", "status": "fail", "since": now - 37}}) is None


def test_every_investigation_result_is_a_step_on_the_console():
    _fresh()
    root = "amf-panics"
    merged = {root: {"id": root, "status": "fail", "owner": "cp"}}
    diag = lambda st, cause: {"tossicore-cp-agent": {"roots": [{"fact": root, "owner": "cp"}],  # noqa: E731
                                                  "explanation": {"investigation": {"key": f"tossicore-cp-agent|{root}|1",
                                                                                    "status": st, "cause": cause,
                                                                                    "model_name": "qwen3-coder-next"}}}}
    incidents.update(diag("running", ""), merged, {})
    incidents.update(diag("probable", "H1 a subscription record references a nil event channel"), merged, {})
    incidents.update(diag("probable", "H1 a subscription record references a nil event channel"), merged, {})
    incidents.update(diag("undetermined", "H3 the purge raced the de-registration"), merged, {})
    [p] = incidents.problems(merged)
    steps = [t for t in p["timeline"] if t["kind"] == "diagnosing"]
    assert len(steps) == 2                                 # 'running' (no cause) is not a step; repeats are not either
    assert steps[0]["text"].startswith("Probable cause") and "qwen3-coder-next" in steps[0]["text"]
    assert steps[1]["text"].startswith("Not determined yet")
