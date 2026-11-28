# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Operator-intent scorecard (offline): an intent — any question or change — is planned, validated and RUN by the
Orchestration Center (not a side path); every plan step answers ITS OWN instruction (never an agent's standing
fault); a change that reaches an observe-only agent goes to the executor; the master's internal skills are safe
when a plan calls them; the UPF scale operator finds the UPF inside the core's umbrella release and reads
"scale to N" as a total.
Run:  python3 tests/test_intents.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["AGENT_MEMORY_PATH"] = os.path.join(tempfile.mkdtemp(), "skillhub.db")
os.environ["TOSSIANAF_OPERATOR_TOKEN"] = "op-tok"
os.environ["TOSSIANAF_AGENT_TOKEN"] = "agent-tok"
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"

from TossiANAF_core import config, remediation, scaleops, skills  # noqa: E402
from master_agent import a2a_skills, incidents, status_api as sa  # noqa: E402

PSOP = {"name": "UPF scale", "steps": [
    {"name": "step1", "subtasks": [{"agent": "tossicore-upf-agent", "skill": "Perceive Core",
                                    "description": "check the UPF before scaling"}]},
    {"name": "step2", "subtasks": [{"agent": "infra-agent", "skill": "Execute",
                                    "description": "scale the UPF to 2"}]}]}


class _Orch(BaseHTTPRequestHandler):
    """A stand-in Orchestration Center: execute (202 + plan) and the execution record as the run goes."""
    seen: dict = {}
    record: dict = {}
    reject = False

    def _send(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        _Orch.seen = {"path": self.path, "auth": self.headers.get("Authorization"), "body": json.loads(self.rfile.read(n))}
        if _Orch.reject:
            return self._send(422, {"detail": {"message": "Workflow topology validation failed",
                                               "errors": ["step2[0]: agent 'x' is not registered"], "psop": PSOP}})
        return self._send(202, {"data": {"execution_id": "e1e1e1e1-0000", "psop": PSOP,
                                         "validation": {"final_verdict": "approve", "warnings": []}}})

    def do_GET(self):  # noqa: N802
        if self.path.endswith("/e1e1e1e1-0000") and _Orch.record:
            return self._send(200, {"data": _Orch.record})
        return self._send(404, {"detail": "not found"})

    def log_message(self, *a):
        pass


def _orch_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Orch)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    sa.ORCH_URL = f"http://127.0.0.1:{srv.server_address[1]}"
    return srv


def test_an_intent_is_planned_validated_and_run_by_the_orchestration_center():
    srv = _orch_server()
    real_chat = config.chat
    config.chat = lambda *a, **k: "The UPF was scaled to 2; the new UPF is associated with the SMF."
    try:
        _Orch.reject, _Orch.record = False, {}
        r = sa._orchestrate("scale my upf to 2", "alice", {})          # after the understanding gate (test_understand)
        assert r["ok"] and r["execution_id"] == "e1e1e1e1-0000" and r["steps"] == 2
        assert _Orch.seen["path"] == "/api/v1/orchestrate/execute"             # RUN, not only planned
        assert _Orch.seen["auth"] == "Bearer op-tok" and _Orch.seen["body"]["wait"] is False
        assert [p["agent"] for p in r["plan"]] == ["tossicore-upf-agent", "infra-agent"]
        _Orch.record = {"status": "running", "execution_history": [
            {"step": "step1", "subtask_index": 0, "status": "success",
             "outputs": [{"type": "perception"}, {"answer": "one UPF, datapath healthy"}]}]}
        run = sa._intent_run("e1e1e1e1-0000")
        assert [s["status"] for s in run["steps"]] == ["success", "running"]
        assert run["steps"][0]["answer"] == "one UPF, datapath healthy" and "answer" not in run
        _Orch.record = {"status": "success", "execution_history": _Orch.record["execution_history"] + [
            {"step": "step2", "subtask_index": 0, "status": "success",
             "outputs": [{"resolved": True, "message": "scaled out upf2 — PFCP association VERIFIED"}]}]}
        run = sa._intent_run("e1e1e1e1-0000")
        assert run["status"] == "success" and run["steps"][1]["answer"].startswith("done: scaled out upf2")
        assert run["answer"].startswith("The UPF was scaled to 2")
        assert sa._intent_list()[0]["status"] == "success"
    finally:
        config.chat = real_chat
        srv.shutdown()


def test_a_plan_that_fails_validation_runs_nothing_and_says_why():
    srv = _orch_server()
    try:
        _Orch.reject = True
        r = sa._orchestrate("scale my upf to 2", "operator", {})
        assert not r["ok"] and "nothing was executed" in r["error"] and "not registered" in r["errors"][0]
    finally:
        _Orch.reject = False
        srv.shutdown()


def test_every_plan_step_answers_its_own_instruction_not_the_standing_fault():
    asked = []
    real = (skills.perceive, skills.diagnosis.investigate)
    skills.perceive = lambda d, deep=True: SimpleNamespace(evidence=lambda: {}, service_active=False)
    skills.diagnosis.investigate = lambda q, s, d: asked.append(q) or {"answer": "1 UPF running (upf-0)"}
    try:
        params = {"intent": "scale my upf to 2", "instruction": "Check how many UPF instances run now",
                  "upstream": [{"agent": "master-agent", "skill": "service-status", "status": "success",
                                "outputs": [{"answer": "not working — ran-n2: gnb-n2"}]}]}
        r = skills.PerceiveCore().run(params, {}, SimpleNamespace(name="tossicore-upf-agent"))
        assert r.message == "1 UPF running (upf-0)" and r.outputs["answer"] == "1 UPF running (upf-0)"
        assert "Check how many UPF" in asked[0] and "scale my upf to 2" in asked[0] and "ran-n2" in asked[0]
        # outside a plan (the agent's own loop) nothing changes: no LLM answer is made
        asked.clear()
        r = skills.PerceiveCore().run({}, {}, SimpleNamespace(name="tossicore-upf-agent"))
        assert not asked and "answer" not in r.outputs
    finally:
        skills.perceive, skills.diagnosis.investigate = real


def test_a_change_step_keeps_the_intent_as_the_goal():
    got = []
    real = remediation.execute_request
    remediation.execute_request = lambda req, d, dry_run=False: got.append(req) or {"resolved": True}
    try:
        skills.Execute().run({"intent": "scale my upf to 2", "request": "scale my upf to 2",
                              "instruction": "Scale UPF deployment using Kubernetes rollout primitives"},
                             {}, SimpleNamespace(name="infra-agent"))
        assert got[0].startswith("scale my upf to 2") and "This plan step: Scale UPF deployment" in got[0]
    finally:
        remediation.execute_request = real


def test_a_question_about_a_change_is_answered_with_the_whole_procedure_and_nothing_changes():
    """Operator 2026-09-30: "can we add another slice?" must be answered with the complete process (yes, if we do this,
    this and this — or not yet, because this is missing), never run and never 'not achieved'."""
    card = {sk["id"]: sk for sk in skills.card_skills()}
    assert "plan-change" in card and "changes-network" not in card["plan-change"]["tags"]
    assert "changes-network" in card["execute"]["tags"] and "changes-network" in card["remediate"]["tags"]
    seen = {}
    real = (remediation._execute_request, config.chat, config.EXECUTORS)

    def dry(request, domain, dry_run):
        seen["dry_run"], seen["request"] = dry_run, request
        return {"already_met": False, "message": "gap: one UPF, one slice", "results": [
            {"action": {"tool": "kubectl", "args": {"args": ["get", "nodes"]}}, "ok": True, "detail": "node1 Ready"},
            {"action": {"tool": "scale-nf", "args": {"nf": "upf", "target": 2}}, "ok": True,
             "detail": "[dry-run] scale-out of one UPF (upf2) would, in order: 1) ... NOT part of this action ..."}]}
    remediation._execute_request = dry
    config.chat = lambda *a, **k: seen.setdefault("prompt", a[3]) and "Yes, once the gNB advertises SD 112202: 1. ..."
    config.EXECUTORS = {"infra-agent"}
    try:
        out = remediation.plan_change("can we add another slice?", SimpleNamespace(name="infra-agent"))
        assert seen["dry_run"] is True and "DRY RUN" in seen["request"] and "can we add another slice?" in seen["request"]
        assert out["dry_run"] and out["answer"].startswith("Yes") and out["resolved"] is None
        assert [s["action"] for s in out["steps"]] == ["kubectl", "scale-nf"]
        assert "NOT part of this action" in seen["prompt"] and "complete process" in seen["prompt"]
        # an observe-only agent asks the executor, which holds the typed actions
        import TossiANAF_core
        calls = []
        stub = SimpleNamespace(call=lambda agent, skill, params, timeout_s=0: calls.append((agent, skill)) or {"answer": "ok"})
        keep = (sys.modules.get("TossiANAF_core.psop_driver"), getattr(TossiANAF_core, "psop_driver", None))
        sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = stub
        try:
            got = remediation.plan_change("can we add another slice?", SimpleNamespace(name="tossicore-cp-agent"))
            assert calls == [("infra-agent", "plan-change")] and got["planned_by"] == "infra-agent"
        finally:
            if keep[0] is None:
                sys.modules.pop("TossiANAF_core.psop_driver", None)
            else:
                sys.modules["TossiANAF_core.psop_driver"] = keep[0]
            if keep[1] is None:
                delattr(TossiANAF_core, "psop_driver")
            else:
                TossiANAF_core.psop_driver = keep[1]
    finally:
        remediation._execute_request, config.chat, config.EXECUTORS = real


def test_a_dry_run_never_asks_the_gateway_posts_a_card_or_reports_an_execution():
    """Planning must not spend the gateway's blast-radius budget, write its audit, raise a card or say 'executed'."""
    from TossiANAF_core import toolgateway
    from TossiANAF_core.model import ActionResult, Diagnosis
    posted, ran = [], []
    real = (toolgateway.check, config.report_action)
    toolgateway.check = lambda **k: (_ for _ in ()).throw(AssertionError("the gateway was asked during a dry run"))
    config.report_action = lambda *a, **k: posted.append(a)
    prims = {"reset-smf-ip-allocator": lambda a, authz, dry: ran.append(dry) or
             ActionResult(True, "[dry-run] smfCount 4 -> 1, then one SMF restart", dry)}
    try:
        ok, out = remediation._apply_action({"tool": "reset-smf-ip-allocator", "args": {}},
                                            Diagnosis("operator-intent", "x", 0.9, [], [], "intent", {}, "", None),
                                            SimpleNamespace(name="infra-agent", extra_primitives={}), prims, True)
        assert ok and ran == [True] and "[dry-run]" in out and "needs the operator's approval" in out
        assert posted == []
    finally:
        toolgateway.check, config.report_action = real


def test_every_skill_card_passes_the_registry_content_filter():
    """Live 2026-09-30: the registry refused the whole card (HTTP 422, 'prohibited content') because a new skill's
    description said 'must' — and the planner never saw the skill. Checked against the registry's own blacklist."""
    import importlib.util
    path = os.path.join(os.path.dirname(__file__), *[".."] * 4, "tossi-anaf-registry", "agent_registry", "model",
                        "blacklist_config.py")
    if not os.path.exists(path):
        return                                       # the registry sources are not next to this checkout
    spec = importlib.util.spec_from_file_location("registry_blacklist", path)
    bl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bl)
    words = [w for name in ("PROMPT_INJECTION_BLACKLIST_ALL", "DANGEROUS_SKILL_BLACKLIST_ALL", "MASTER_BLACKLIST_ALL")
             for w in getattr(bl, name, []) if isinstance(w, str)]
    texts = [(sk["id"], sk["name"] + " " + sk["description"]) for ex in (True, False) for sk in skills.card_skills(ex)]
    texts += [(k, k.replace("-", " ").title() + " " + (fn.__doc__ or k).strip()[:600]) for k, fn in a2a_skills.HANDLERS.items()]
    hits = [(sid, w) for sid, t in texts for w in words if w.lower() in t.lower()]
    assert not hits, hits


def test_the_scale_out_dry_run_is_the_whole_procedure_with_what_it_leaves_to_others():
    plan = scaleops._plan_next(2, {16})
    txt = scaleops.dry_run_steps(plan, {16})
    for want in ("upf2", "aether-upf2", "192.168.252.4/24", "192.168.250.4/24", "192.168.102.0/24", "SD 112202",
                 "core 17", "verify the SMF's PFCP association", "rolled back", "gNB must advertise",
                 "device group dg-upf2", "route 192.168.102.0/24 back via the new UPF's N6 192.168.250.4"):
        assert want in txt, want


def test_a_change_sent_to_an_observe_only_agent_goes_to_the_executor():
    calls = []
    import TossiANAF_core
    real = (config.ACTIONS_FROZEN, sys.modules.get("TossiANAF_core.psop_driver"), getattr(TossiANAF_core, "psop_driver", None))
    psop_driver = SimpleNamespace(call=lambda agent, skill, params, timeout_s=60: calls.append((agent, skill, params))
                                  or {"resolved": True, "message": "scaled out upf2"})
    sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = psop_driver   # no a2a SDK offline
    config.ACTIONS_FROZEN = True
    try:
        out = remediation.execute_request("scale my upf to 2", SimpleNamespace(name="tossicore-upf-agent"))
        assert calls[0][:2] == ("infra-agent", "execute") and calls[0][2]["request"] == "scale my upf to 2"
        assert out["resolved"] and out["executed_by"] == "infra-agent" and out["handed_off_by"] == "tossicore-upf-agent"
        psop_driver.call = lambda *a, **k: None                                     # the executor is down
        out = remediation.execute_request("scale my upf to 2", SimpleNamespace(name="tossicore-upf-agent"))
        assert not out["resolved"] and "did not answer" in out["message"]
    finally:
        config.ACTIONS_FROZEN = real[0]
        for k, v in (("TossiANAF_core.psop_driver", real[1]),):
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v
        if real[2] is None:
            delattr(TossiANAF_core, "psop_driver")
        else:
            TossiANAF_core.psop_driver = real[2]


def test_cards_put_every_change_on_the_executor():
    obs = {s["id"]: s["description"] for s in skills.card_skills(executor=False)}
    ex = {s["id"]: s["description"] for s in skills.card_skills(executor=True)}
    assert "infra-agent" in obs["execute"] and "never changes" in obs["execute"]
    assert "scale" in ex["execute"] and "second UPF" in ex["execute"]


def test_the_master_internal_skills_are_safe_when_a_plan_calls_them():
    incidents._STATE.update(incidents={}, lease=None, last_change=0.0, seq=0)
    incidents._LOADED["done"] = True
    r = a2a_skills.repair_lease({"intent": "scale my upf to 2", "instruction": "Request repair lease"})
    assert r["granted"] is False and incidents.snapshot()["lease"] is None      # never a lease for nobody
    assert "no change is in progress" in r["answer"]
    r = a2a_skills.incident_event({"intent": "scale my upf to 2", "instruction": "Report the scaling outcome"})
    assert r["recorded"] and "Report the scaling outcome" in r["answer"]
    sa.set_verdict({"services": {"ran-n2": {"health": "fail", "first_failure": {
        "id": "gnb-n2", "agent": "operator (RAN side)", "evidence": "no gNB holds an N2 SCTP association"}}}})
    r = a2a_skills.service_status({})
    assert "ran-n2: gnb-n2" in r["answer"] and r["services"]["ran-n2"]["health"] == "fail"


def _sts(*ups):
    return json.dumps({"items": [{"metadata": {"name": "upf", "namespace": ns,
                                               "annotations": {"meta.helm.sh/release-name": rel}}} for ns, rel in ups]})


def test_the_scale_operator_finds_the_upf_in_the_umbrella_release_and_reads_a_total():
    ups = [("aether-5gc", "tossi-core")]
    real = (scaleops._sh, scaleops.scale_out_upf, scaleops.revert_last_upf)
    added, removed = [], []
    scaleops._sh = lambda cmd: _sts(*ups) if "get statefulset" in cmd else ""
    scaleops.scale_out_upf = lambda dry=False: (added.append(1), ups.append(("aether-upf2", "upf2")),
                                                scaleops.ActionResult(True, "scaled out upf2", dry))[-1]
    scaleops.revert_last_upf = lambda dry=False: (removed.append(1), ups.pop(),
                                                  scaleops.ActionResult(True, "removed upf2", dry))[-1]
    from TossiANAF_core import taskt
    real_av = taskt.available
    taskt.available = lambda: False                         # typed args path (no A2A-T SDK in this test)
    try:
        assert scaleops._existing_upf_releases() == [{"name": "tossi-core", "namespace": "aether-5gc"}]
        assert "get values tossi-core" in scaleops._base_values_cmd({"name": "tossi-core", "namespace": "aether-5gc"})
        assert "tossi-user-plane" in scaleops._base_values_cmd({"name": "tossi-core", "namespace": "aether-5gc"})
        r = scaleops.scale_nf({"nf": "upf", "target": 2}, True, False)
        assert r.ok and added == [1] and len(ups) == 2                              # "to 2" = ONE more
        r = scaleops.scale_nf({"nf": "upf", "target": 2}, True, False)
        assert r.ok and "nothing to do" in r.detail and added == [1]                # already there
        r = scaleops.scale_nf({"nf": "upf", "target": 1}, True, False)
        assert r.ok and removed == [1] and len(ups) == 1
        r = scaleops.scale_nf({"nf": "upf"}, True, False)
        assert not r.ok and "never guessed" in r.detail                             # no direction, no change
    finally:
        scaleops._sh, scaleops.scale_out_upf, scaleops.revert_last_upf = real[:3]
        taskt.available = real_av


def test_an_intent_never_resumes_another_intents_research_or_runs_on_in_the_background():
    from TossiANAF_core import memory
    memory.save_research("infra-agent:operator-intent", "infra-agent", "operator-intent", "old intent", "execute",
                         [{"action": {"tool": "kubectl"}, "ok": True, "detail": "upf-1 PodInitializing"}], [], session=11)
    seen: dict = {}
    real = (remediation._react_loop, remediation._spawn_bg_research, remediation._offer_human_continue)

    def loop(ctx, domain, dry, prior, *a, **k):
        seen.setdefault("prior", []).append(prior)
        return remediation._ReactOutcome(resolved=False, reason="scale-nf refused: no target", trail=[])
    remediation._react_loop = loop
    remediation._spawn_bg_research = lambda *a, **k: seen.setdefault("background", True)
    remediation._offer_human_continue = lambda *a, **k: seen.setdefault("offer", True)
    try:
        dom = SimpleNamespace(name="infra-agent")
        a = remediation._autonomous_execute("scale my upf to 2", dom)
        b = remediation._autonomous_execute("scale my upf to 2", dom)          # sent again: still a fresh start
        assert seen["prior"] == [None, None]                                     # no 22-Sep history replayed
        assert "background" not in seen and "offer" not in seen
        assert not a["resolved"] and "exhausted" not in a["message"] and "no target" in b["message"]
    finally:
        remediation._react_loop, remediation._spawn_bg_research, remediation._offer_human_continue = real


def test_the_model_must_state_the_total_when_it_scales():
    fns = {f["function"]["name"]: f["function"] for f in remediation._react_tools({"scale-nf": object()})}
    sc = fns["scale-nf"]["parameters"]
    assert "target" in sc["required"] and sc["properties"]["target"]["type"] == "integer"
    assert "TOTAL" in sc["properties"]["target"]["description"]


def test_a_models_kubectl_command_is_judged_by_what_it_does(monkeypatch):
    """Operator 2026-10-28: the models propose the commands and the agents run them — a dangerous one waits for the
    operator, a scoped one runs after Kubernetes accepted it in a dry run, with the object kept for the undo."""
    from TossiANAF_core import cmdrisk, tools
    monkeypatch.setattr(cmdrisk, "_RECORD", {})
    ran = []
    monkeypatch.setattr(tools, "_kubectl", lambda args, timeout=30, stdin=None: ran.append(args) or (
        "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: upf}\nspec: {replicas: 1}\n" if args[0] == "get" else "ok"))
    prims = {**remediation.PRIMITIVES}
    diag = SimpleNamespace(fault_id="operator-intent", confidence=0.9, evidence=["x"], rca_struct={})
    reports = []
    monkeypatch.setattr(remediation.config, "report_action", lambda *a, **k: reports.append(a))
    # dangerous: waits for the operator, nothing runs
    ok, out = remediation._run_action({"tool": "kubectl", "args": {"args": ["delete", "pod", "upf-0"]}},
                                      diag, SimpleNamespace(name="infra-agent"), prims, False)
    assert not ok and "[tool-gateway: propose]" in out and "dangerous" in out and not any(a[0] == "delete" for a in ran)
    assert reports and reports[-1][0] == "approval-request"
    # rejected in the dry run: nothing runs
    monkeypatch.setattr(tools, "_kubectl", lambda args, timeout=30, stdin=None: "[stderr] invalid")
    ok, out = remediation._run_action({"tool": "kubectl", "args": {"args": ["scale", "statefulset/upf", "--replicas=2"]}},
                                      diag, SimpleNamespace(name="infra-agent"), prims, False)
    assert not ok and "rejected it in a dry run" in out
    # the operator's confirmed intent, dry run accepted: a scoped change goes on to the gateway with its undo kept
    monkeypatch.setattr(tools, "_kubectl", lambda args, timeout=30, stdin=None: ran.append(args) or (
        "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: upf, resourceVersion: '7'}\nspec: {replicas: 1}\n"
        if args[0] == "get" else "ok"))
    with remediation.config.operator_lane(True):
        verdict = cmdrisk.decide("kubectl", {"args": ["scale", "statefulset/upf", "--replicas=2"]}, proven=True, dry_ok=True)
    assert verdict[0] == "run"
    u = cmdrisk.snapshot_undo("kubectl", {"args": ["scale", "statefulset/upf", "--replicas=2"]},
                              lambda argv: (0, tools._kubectl(argv)))
    assert u["action"] == "restore-object" and "replicas: 1" in u["args"]["yaml"]


def test_a_step_answer_falls_back_to_the_primary_model_when_the_reasoner_is_down():
    from TossiANAF_core import diagnosis
    real = (config.chat, config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL, config.LLM_BASE_URL, config.LLM_MODEL)
    config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL = "http://r1:8081/v1", "r1"
    config.LLM_BASE_URL, config.LLM_MODEL = "http://qwen:8084/v1", "qwen"

    def chat(base, model, key, prompt, timeout=90, **k):
        if model == "r1":
            raise OSError("connection refused")
        return '{"answer": "one UPF runs (upf-0)", "cited": []}'
    config.chat = chat
    try:
        s = SimpleNamespace(evidence=lambda: {}, indicators=lambda: {}, service_active=False)
        ans = diagnosis.investigate("how many UPFs run?", s, SimpleNamespace(name="tossicore-upf-agent"))
        assert ans["answer"] == "one UPF runs (upf-0)" and ans["model"] == "qwen"
    finally:
        config.chat, config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL, config.LLM_BASE_URL, config.LLM_MODEL = real


def test_a_step_that_ran_but_changed_nothing_says_not_done_and_answers_are_plain_text():
    assert sa._step_outcome({"outputs": [{"resolved": False, "message": "10 sessions exhausted"}]}) == "not done"
    assert sa._step_outcome({"outputs": [{"resolved": True, "message": "scaled", "results": []}]}) == "done"
    assert sa._step_outcome({"outputs": [{"answer": "one UPF"}]}) == ""
    assert sa._plain('{"message": "The UPF was not scaled."}') == "The UPF was not scaled."
    assert sa._plain("plain words") == "plain words"


def test_a_reasoning_model_gets_room_to_finish_and_only_its_answer_is_used():
    sent = []

    class _LLM(BaseHTTPRequestHandler):
        reply: dict = {}

        def do_POST(self):  # noqa: N802
            sent.append(json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0))))
            raw = json.dumps(_LLM.reply).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _LLM)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
    try:
        def ask(content, finish="stop", reasoning=None):
            _LLM.reply = {"choices": [{"finish_reason": finish, "message": {"content": content, "reasoning": reasoning}}]}
            return config.chat(url, "r1-4bit", "", "which NF stores auth keys?", system="")
        assert ask('{"nf": "UDM"}', reasoning="The UDM stores ...") == '{"nf": "UDM"}'
        assert sent[-1]["max_tokens"] >= 4096                                      # room to think, then answer
        assert ask('<think>UDM holds the keys</think>\n{"nf": "UDM"}') == '{"nf": "UDM"}'
        assert ask("Thinking\nThe user is asking about 5G ...", finish="length") == ""   # cut off: no answer
    finally:
        srv.shutdown()


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted((k, v) for k, v in dict(globals()).items() if k.startswith("test_")):
        try:
            fn()
            print(f"PASS {name}")
        except Exception as e:  # noqa: BLE001
            fails += 1
            import traceback
            traceback.print_exc()
            print(f"FAIL {name}: {type(e).__name__}: {e}")
    print("ALL PASS" if not fails else f"{fails} FAILED")
    sys.exit(1 if fails else 0)


def test_a_confirmed_intent_runs_its_plan_and_the_intent_follows_it_to_done(monkeypatch):
    """Operator 2026-10-28: 'i gave intent means i want it, one time is more than enough' — the confirmation answers
    the plan's restart question, approves it, and the intent shows each step."""
    from master_agent import change_records, understand
    plans = {"CP-1": {"plan": {"id": "CP-1", "questions": [{"id": "accept-disruption", "text": "drop 90 s?"}]}},
             "CP-2": {"plan": {"id": "CP-2", "questions": [], "fingerprint": "f2"}, "txn": {}}}
    states = iter(["applying", "verifying", "committed"])
    acted, marks = [], []

    def get(cid):
        if cid == "CP-2" and any(a[1] == "approve" for a in acted):
            return {**plans["CP-2"], "txn": {"id": "T-1", "state": next(states, "committed")}}
        return plans.get(cid)

    def act(cid, op, body):
        acted.append((cid, op, body))
        return {"ok": True, "plan_id": "CP-2"} if op == "answer" else {"ok": True}
    monkeypatch.setattr(change_records, "get", get)
    monkeypatch.setattr(change_records, "act", act)
    monkeypatch.setattr(understand, "mark", lambda rid, **f: marks.append(f))
    monkeypatch.setattr(sa.time, "sleep", lambda s: None)
    sa._run_confirmed("IR-1", {"plan_id": "CP-1"}, "nitin")
    assert acted[0] == ("CP-1", "answer", {"_by": "nitin", "answers": {"accept-disruption": "accept"}})
    assert acted[1][:2] == ("CP-2", "approve") and acted[1][2]["fingerprint"] == "f2"
    assert [m.get("change_state") for m in marks if m.get("change_state")] == ["applying", "verifying", "committed"]
    assert marks[-1]["status"] == "done"
    # a real choice left in the plan: asked, nothing approved
    acted.clear(); marks.clear()
    plans["CP-3"] = {"plan": {"id": "CP-3", "questions": [{"id": "radio", "text": "Which radio file?"}]}}
    sa._run_confirmed("IR-2", {"plan_id": "CP-3"}, "nitin")
    assert not acted and marks[-1]["phase"] == "a choice is left" and "Which radio file?" in marks[-1]["plan_answer"]
