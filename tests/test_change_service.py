# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Change Engine in the executor (design §10.4, §11.2, §11.3): the v2 skills (plan-change / execute / change-status /
cancel-change) over the demo adapter, approvals bound to the fingerprint through the operator token, a Negotiation-T
proposal the workflow engine can read, observers that forward instead of writing, and the legacy path untouched.
Run:  python3 -m pytest tests/test_change_service.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_TMP = tempfile.mkdtemp(prefix="tossi-anaf-change-")
os.environ.update({"TOSSIANAF_TOOLGATEWAY_DEV": "1", "AGENT_NAME": "infra-agent", "TOSSIANAF_EXECUTORS": "infra-agent",
                   "TOSSIANAF_CHANGE_FAKE": "on", "TOSSIANAF_CHANGE_DB": os.path.join(_TMP, "change.db"),
                   "TOSSIANAF_MASTER_LEASE": "off", "TOSSIANAF_OPERATOR_TOKEN": "op-secret",
                   "AGENT_MEMORY_PATH": os.path.join(_TMP, "skillhub.db")})

import pytest  # noqa: E402

from TossiANAF_core import config, skills  # noqa: E402
from TossiANAF_core.change import service  # noqa: E402
from TossiANAF_core.change.model import local_target  # noqa: E402

INFRA = types.SimpleNamespace(name="infra-agent")
CP = types.SimpleNamespace(name="tossicore-cp-agent")
GROUP = {"target": local_target("fake"), "adapter": "fake", "kind": "Group", "name": "demo", "scope": ""}


@pytest.fixture(autouse=True)
def fast_engine(monkeypatch):
    """The service's own engine, on a fake clock, with readable facts and no network."""
    eng = service.engine()
    t = [time.time()]
    clock = lambda: t[0]                                          # noqa: E731

    def sleep(s):
        t[0] += max(s, 0.001)
    for obj in (eng, eng.verifier):
        monkeypatch.setattr(obj, "clock", clock)
        monkeypatch.setattr(obj, "sleep", sleep)
    monkeypatch.setattr(eng, "facts", lambda: {"core:amf": {"id": "core:amf", "status": "ok"}})
    monkeypatch.setattr(eng, "notify", lambda skill, payload: None)
    from TossiANAF_core.change.lease import LocalLeases  # actgate's settle runs on the real clock
    monkeypatch.setattr(eng, "leases", LocalLeases(clock=clock))
    yield eng


def plan(patch, **kw):
    r = skills.REGISTRY["plan-change"].run({"changes": [{"ref": GROUP, "op": "update", "patch": patch}], **kw},
                                           {}, INFRA)
    return r


def test_plan_execute_status_over_the_skills():
    r = plan([{"op": "replace", "path": "/members", "value": 3}], intent="three members")
    assert r.ok and r.outputs["state"] == "ok", r.outputs
    pid = r.outputs["plan_id"]
    assert r.outputs["changes"][0]["what"].startswith("update Group demo")
    ex = skills.REGISTRY["execute"].run({"plan_id": pid, "wait": True}, {}, INFRA)
    assert ex.ok and ex.outputs["resolved"] and ex.outputs["state"] == "committed", ex.outputs
    st = skills.REGISTRY["change-status"].run({"txn_id": ex.outputs["txn_id"]}, {}, INFRA)
    assert st.ok and any(e["kind"] == "applied" for e in st.outputs["events"])
    assert service._STATE["fake"].data[f"{local_target('fake')}|fake:Group::demo"][0]["members"] == 3


def test_execute_runs_in_the_background_and_is_followed_by_id():
    pid = plan([{"op": "replace", "path": "/members", "value": 4}]).outputs["plan_id"]
    ex = skills.REGISTRY["execute"].run({"plan_id": pid}, {}, INFRA)
    assert ex.ok and ex.outputs["running"] and ex.outputs["txn_id"]
    for _ in range(200):
        st = skills.REGISTRY["change-status"].run({"txn_id": ex.outputs["txn_id"]}, {}, INFRA).outputs
        if st["finished"]:
            break
        time.sleep(0.02)
    assert st["state"] == "committed", st


def test_an_approval_needs_the_operator_token_and_the_same_fingerprint():
    service._STATE["fake"].secrets["s/k"] = "RAW"
    r = plan([{"op": "add", "path": "/key", "value": {"secretRef": "s/k"}}])
    pid, fp = r.outputs["plan_id"], r.outputs["fingerprint"]
    assert r.outputs["approval"]
    ex = skills.REGISTRY["execute"].run({"plan_id": pid, "wait": True}, {}, INFRA)
    assert not ex.ok and ex.outputs["state"] == "awaiting-approval"
    neg = ex.needs_negotiation
    assert neg and neg["negotiationContext"]["performative"] == "PROPOSE" and neg["plan_id"] == pid
    txn = ex.outputs["txn_id"]
    no_token = skills.REGISTRY["execute"].run({"txn_id": txn, "approve": True, "fingerprint": fp}, {}, INFRA)
    assert not no_token.ok and "operator's token" in no_token.message
    with config.approval("op-secret"):
        wrong = skills.REGISTRY["execute"].run({"txn_id": txn, "approve": True, "fingerprint": "x" * 64}, {}, INFRA)
        assert not wrong.ok and "different plan" in wrong.message
        ok = skills.REGISTRY["execute"].run({"txn_id": txn, "approve": True, "fingerprint": fp, "wait": True},
                                            {}, INFRA)
    assert ok.ok and ok.outputs["state"] == "committed" and ok.outputs["approved_by"] == "operator", ok.outputs


def test_refused_and_rolled_back_changes_fail_the_task():
    r = plan([{"op": "replace", "path": "/members", "value": -5}])
    assert not r.ok and r.outputs["state"] == "refused" and "minimum" in r.message


def test_cancel_a_waiting_change():
    service._STATE["fake"].secrets["s/k"] = "RAW"
    pid = plan([{"op": "add", "path": "/key", "value": {"secretRef": "s/k"}}]).outputs["plan_id"]
    txn = skills.REGISTRY["execute"].run({"plan_id": pid, "wait": True}, {}, INFRA).outputs["txn_id"]
    c = skills.REGISTRY["cancel-change"].run({"txn_id": txn}, {}, INFRA)
    assert c.outputs["state"] == "cancelled"


def test_malformed_changes_are_an_error_not_a_crash():
    r = skills.REGISTRY["plan-change"].run({"changes": [{"ref": {"target": "bad"}, "op": "update"}]}, {}, INFRA)
    assert not r.ok and "not well formed" in r.message


def test_an_observer_never_writes_and_names_the_executor():
    r = skills.REGISTRY["execute"].run({"plan_id": "CP-x"}, {}, CP)
    assert not r.ok and "infra-agent" in r.message


def test_the_legacy_free_form_path_is_unchanged():
    assert not skills.change_v2({"request": "add a second UPF"})
    assert skills.change_v2({"plan_id": "CP-1"}) and skills.change_v2({"changes": []})


def test_a_confirmed_reading_reaches_the_change_engine_not_the_legacy_planner(monkeypatch):
    """Live 2026-10-18: the master's {intent, reading, answers} went to the legacy dry-run planner (10 min of ReAct),
    timed out as "no executor answered" and fell to the Orchestration Center."""
    from TossiANAF_core import remediation
    monkeypatch.setattr(remediation, "plan_change", lambda *a, **k: pytest.fail("legacy planner called"))
    params = {"intent": "switch ocudu-du-2 to the N310", "reading": {"kind": "change", "targets": ["ocudu-du-2"],
                                                                     "changes": []}, "answers": {}, "by": "operator"}
    assert skills.change_v2(params)
    r = skills.REGISTRY["plan-change"].run(params, {}, INFRA)
    assert r.outputs.get("handled") is False and "ocudu-du-2" in r.outputs.get("why", ""), r.outputs


def test_negotiation_proposal_is_where_the_workflow_engine_reads_it():
    from TossiANAF_core import a2at_gates, server
    from workflow_engine.client.a2at_messages import A2atMessages
    neg = a2at_gates.input_required("change CP-1", {"approval": "approve plan CP-1"})
    md = server.negotiation_metadata(neg)
    ctx = A2atMessages.context_from_metadata(md)
    assert ctx.performative.value == "PROPOSE" and ctx.round == 1
    assert any(k.startswith("https://") and "Negotiation-T" in k for k in md)
    assert "need" not in md and "state" not in md                  # data stays in the data part


# ---- the master's change records and the operator's decisions (design §11.5) ----------------------------------------
def _loop(monkeypatch, eng):
    """Executor -> master records (Notification-T) and master -> executor decisions (A2A-T), in one process."""
    from master_agent import a2a_skills, change_records
    from TossiANAF_core import psop_driver
    monkeypatch.setattr(eng, "notify", lambda skill, payload: a2a_skills.HANDLERS[skill](payload))
    seen = []

    async def call_skill(agent, skill, params, on_event=None):
        seen.append((agent, skill, params, config.current_approval()))
        r = skills.REGISTRY[skill].run(params, {}, INFRA)
        return {"steps": [{"outputs": [r.outputs]}], **({"error": r.message} if not r.ok and not r.outputs else {})}
    monkeypatch.setattr(psop_driver, "call_skill", call_skill)
    return change_records, seen


def test_master_records_follow_the_executor_and_never_go_backwards(monkeypatch, fast_engine):
    records, _ = _loop(monkeypatch, fast_engine)
    pid = plan([{"op": "replace", "path": "/members", "value": 6}], intent="six").outputs["plan_id"]
    row = next(r for r in records.snapshot()["changes"] if r["id"] == pid)
    assert row["state"] == "planned" and row["executor"] == "infra-agent" and row["intent"] == "six"
    tid = skills.REGISTRY["execute"].run({"plan_id": pid, "wait": True}, {}, INFRA).outputs["txn_id"]
    rec = records.get(tid)
    assert rec["id"] == pid and rec["state"] == "committed" and rec["transactions"][-1]["id"] == tid
    stale = {**rec["txn"], "state": "applying", "updated_at": 1.0}
    assert not records.record({"kind": "txn", "txn": stale})["recorded"]
    assert records.get(pid)["state"] == "committed"


def test_the_operator_approves_through_the_master(monkeypatch, fast_engine):
    records, seen = _loop(monkeypatch, fast_engine)
    service._STATE["fake"].secrets["s/k"] = "RAW"
    r = plan([{"op": "add", "path": "/key", "value": {"secretRef": "s/k"}}])
    pid, fp = r.outputs["plan_id"], r.outputs["fingerprint"]
    skills.REGISTRY["execute"].run({"plan_id": pid, "wait": True}, {}, INFRA)
    row = records.get(pid)
    assert row["state"] == "awaiting-approval" and row["needs"] == "approve"
    assert not records.act(pid, "approve", {"_by": "nitin", "fingerprint": fp})["ok"]   # no operator token
    with config.approval(config.OPERATOR_TOKEN):                    # what the master's operator route sets
        res = records.act(pid, "approve", {"_by": "nitin", "fingerprint": fp})
    assert res["ok"], res
    assert seen[-1][0] == "infra-agent" and seen[-1][3] == "op-secret" and seen[-1][2]["by"] == "nitin"
    for _ in range(200):
        if records.get(pid)["state"] == "committed":
            break
        time.sleep(0.02)
    rec = records.get(pid)
    assert rec["state"] == "committed" and rec["txn"]["approved_by"] == "nitin"
    assert records.act(pid, "fly", {})["error"].startswith("unknown operation")
    assert records.act("CP-none", "approve", {})["error"] == "no change CP-none"


def test_accept_and_run_runs_the_plan_the_answer_made_and_retires_the_old_one(monkeypatch, fast_engine):
    """Live 2026-10-18: each "Accept and continue" made a new plan while the panel kept the old one asking — ten clicks,
    ten plans, nothing ran, and the plan previews used up the gateway's blast-radius budget."""
    from TossiANAF_core.change.model import Expectation, Precondition
    records, seen = _loop(monkeypatch, fast_engine)
    key = f"{local_target('fake')}|fake:Group::demo"
    service._STATE["fake"].preconditions[key] = [Precondition(
        "host:cpu-manager:du", Expectation("host:cpu-manager:du", "ok", within_s=0), met=False,
        detail="kubelet cpuManagerPolicy=none", advisory=True)]
    r = plan([{"op": "replace", "path": "/members", "value": 5}])
    pid = r.outputs["plan_id"]
    assert records.get(pid)["needs"] == "answer"
    with config.approval(config.OPERATOR_TOKEN):
        res = records.act(pid, "answer", {"_by": "nitin", "answers": {"accept-risks": "accept"}, "run": True})
    assert res["ok"], res
    new = res["plan_id"]
    assert new != pid and records.get(pid)["state"] == "replaced" and records.get(pid)["needs"] == ""
    assert [s[1] for s in seen[-2:]] == ["plan-change", "execute"]          # accepted AND started, one click
    for _ in range(200):
        if records.get(new)["state"] == "committed":
            break
        time.sleep(0.02)
    assert records.get(new)["state"] == "committed"
    again = records.act(pid, "answer", {"answers": {"accept-risks": "accept"}, "run": True})
    assert not again["ok"] and again["plan_id"] == new                       # a second click goes nowhere new


def test_a_plan_preview_is_never_charged_to_the_blast_radius(monkeypatch):
    """Through the gateway's real HTTP handler: ten previews charge nothing; one real stage charges one."""
    import json as _json
    import threading
    import urllib.request
    from http.server import ThreadingHTTPServer

    from TossiANAF_core import toolgateway_service as gw
    monkeypatch.setattr(gw, "decide", lambda r: ("allow", "ok"))
    monkeypatch.setattr(gw, "_tok_ok", lambda *a: True)
    monkeypatch.setattr(gw, "_audit", lambda *a: None)
    gw._changes.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), gw.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/v1/decide"

    def post(dry):
        body = {"principal": "infra-agent", "tool": "change-stage", "resource": "x", "context": {},
                "attributes": {"destructive": True, "dry_run": dry, "tier": "namespace"}}
        req = urllib.request.Request(url, _json.dumps(body).encode(), {"Content-Type": "application/json"})
        return _json.loads(urllib.request.urlopen(req, timeout=5).read())
    try:
        for _ in range(10):
            assert post(True)["decision"] == "allow"
        assert gw._blast_count("infra-agent") == 0
        post(False)
        assert gw._blast_count("infra-agent") == 1
    finally:
        srv.shutdown()
