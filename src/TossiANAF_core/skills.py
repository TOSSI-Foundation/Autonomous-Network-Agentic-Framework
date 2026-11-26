# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
skills.py — the composable stage skills (domain-agnostic). The Orchestration Center's PSOP
sequences these; each is invoked with the agent's Domain injected.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from TossiANAF_core import diagnosis, handoff, remediation
from TossiANAF_core.model import Diagnosis, Domain, SkillResult
from TossiANAF_core.perception import perceive
from TossiANAF_core.names import NS


class Skill(ABC):
    id: str = ""
    description: str = ""
    tags: list[str] = []

    @abstractmethod
    def run(self, params: dict[str, Any], ctx: dict[str, Any], domain: Domain) -> SkillResult: ...

    def card_skill(self, executor: bool = True) -> dict:
        return {"id": self.id, "name": self.id.replace("-", " ").title(),
                "description": self.description, "tags": self.tags}


def _outputs_text(outputs) -> str:
    """The human answer inside a peer's step outputs (the engine hands them over as a list of artifacts)."""
    stack = list(outputs) if isinstance(outputs, (list, tuple)) else [outputs]
    for it in stack:
        if isinstance(it, dict):
            for k in ("answer", "message", "detail", "reason"):
                if isinstance(it.get(k), str) and it[k].strip():
                    return it[k].strip()
        elif isinstance(it, str) and it.strip():
            return it.strip()
    return ""


def plan_step_question(params: dict) -> str:
    """The question an operator-plan step asks this agent: the Orchestration Center sends every step its own
    instruction, the operator's intent and what the earlier steps found. '' when the call is not a plan step
    (an agent's own loop or a peer's hand-off), so those keep their behaviour."""
    ins = str(params.get("instruction") or "").strip()
    if not ins:
        return ""
    intent = str(params.get("intent") or "").strip()
    q = ins if not intent or intent.lower() in ins.lower() else f"{ins}\n(The operator's intent: {intent})"
    rows = []
    for u in params.get("upstream") or []:
        if isinstance(u, dict):
            txt = _outputs_text(u.get("outputs")) or u.get("error") or ""
            rows.append(f"- {u.get('agent')}/{u.get('skill')} [{u.get('status')}]: {str(txt)[:300]}")
    if rows:
        q += "\nWhat the earlier steps of this plan found:\n" + "\n".join(rows)[:1800]
    return q


def _answer_step(q: str, s, domain) -> dict:
    """Answer one plan step's question from this agent's live evidence (never its standing fault)."""
    ans = diagnosis.investigate(q, s, domain)
    return {"answer": ans.get("answer", ""), "cited": ans.get("cited", []),
            "confidence": ans.get("confidence", 0.0), "next_step": ans.get("next_step", "")}


class PerceiveCore(Skill):
    id = "perceive-core"
    description = ("Return a fresh, normalised evidence block for the domain — KPIs (value + health "
                  "verdict), focused NF logs, K8s events, NGAP gNB connectivity and datapath probes "
                  "— without diagnosing. In an operator plan it answers the step's check from that evidence.")
    tags = ["5gc", "observability", "telemetry"]

    def run(self, params, ctx, domain) -> SkillResult:
        s = perceive(domain, deep=bool(params.get("deep", True)))
        out = {"signals": s.evidence(), "service_active": s.service_active}
        q = plan_step_question(params)
        if q:
            out.update(_answer_step(q, s, domain))
        return SkillResult(ok=True, outputs=out,
                           message=(out.get("answer") or f"perceived {domain.name}: service_active={s.service_active}")[:600],
                           events=[{"type": "perception", "service_active": s.service_active}])


class Investigate(Skill):
    id = "investigate"
    description = ("Answer a free-form operator question about this NF, grounded in live telemetry "
                  "(KPIs, domain probes, logs) via the reasoning LLM. Intent can be ANY question — "
                  "not limited to the fault ontology. Returns a cited answer + next step.")
    tags = ["5gc", "assurance", "llm", "q&a"]

    def run(self, params, ctx, domain) -> SkillResult:
        q = (plan_step_question(params) or params.get("question") or params.get("intent")
             or ctx.get("question") or ctx.get("intent") or "").strip()
        s = perceive(domain, deep=True)
        ans = diagnosis.investigate(q, s, domain)      # LLM answer grounded in the evidence block
        d = diagnosis.diagnose(s, domain)              # also run the ontology (known-fault hint)
        out = {"question": q, "answer": ans.get("answer", ""), "cited": ans.get("cited", []),
               "confidence": ans.get("confidence", 0.0), "next_step": ans.get("next_step", ""),
               "agent": domain.name, "service_active": s.service_active,
               "fault_id": d.fault_id, "root_cause": d.root_cause, "method": d.method,
               "alarm": d.alarm, "indicators": s.indicators()}
        msg = ans.get("answer") or (f"{d.fault_id or 'no-fault'}: {d.root_cause}" if not ans else "")
        return SkillResult(ok=True, outputs=out, message=(msg or f"investigated: {q[:60]}")[:400],
                           events=[{"type": "investigate", "question": q, "fault_id": d.fault_id}])


class DiagnoseCore(Skill):
    id = "diagnose-core"
    description = ("Perceive the domain (KPIs+logs+events+probes) and root-cause the active "
                  "fault. Returns fault_id, confidence and evidence. Does not decide the fix. In an operator "
                  "plan it answers the step's question; the domain's active fault is reported alongside.")
    tags = ["5gc", "diagnosis", "assurance"]

    def run(self, params, ctx, domain) -> SkillResult:
        s = perceive(domain, deep=True)
        d = diagnosis.diagnose(s, domain)
        out = {"fault_id": d.fault_id, "root_cause": d.root_cause, "confidence": d.confidence,
               "alarm": d.alarm, "rca": d.rca, "rca_struct": d.rca_struct, "evidence": d.evidence,
               "alternatives": d.alternatives, "method": d.method, "signals": s.evidence()}
        q = plan_step_question(params)
        if q:
            out.update(_answer_step(q, s, domain))
        # A diagnosis that finds no fault is still a SUCCESSFUL diagnosis (healthy) — ok=True;
        # the fault_id field (None) carries the finding, so no-fault reads as COMPLETED not FAILED.
        return SkillResult(ok=True, outputs=out,
                           message=(out.get("answer")
                                    or f"{d.fault_id or 'no-fault'}: {d.root_cause} ({d.confidence:.2f})")[:600],
                           events=[{"type": "diagnosis", "fault_id": d.fault_id, "confidence": d.confidence}])


def _delegated_fault(params: dict) -> Diagnosis | None:
    """Recognise an A2A-T fault handoff (built by remediation._delegate_to_agent) in the task params and
    turn it into the Diagnosis to work: fault id, the delegator's RCA + REQUESTED ACTION + evidence."""
    import re
    text = ""
    for k in ("intent", "user_intent", "request", "goal"):
        v = params.get(k)
        if isinstance(v, str) and v.strip():
            text = v
            break
    if "delegated by" not in text.lower():           # engine may nest it (Task-T slots) — scan all
        import json
        blob = json.dumps(params, default=str)
        if "delegated by" in blob.lower():
            text = json.loads(json.dumps(blob))      # plain string of the whole payload
            text = text.replace("\\n", "\n")
    if not text or "delegated by" not in text.lower():
        return None
    m = re.search(r"fault=([\w.:-]+)", text)
    by = re.search(r"delegated by ([\w.-]+)", text, re.I)
    ev = [ln.strip() for ln in text.splitlines() if ln.strip()][:10]
    return Diagnosis(m.group(1).rstrip(".") if m else "delegated-fault", text[:2000], 0.7, ev, [],
                     "a2a-t-delegated",
                     {"eventType": "communicationsAlarm", "probableCause": "delegated",
                      "perceivedSeverity": "major", "usecase": "A2A-T inter-agent fault handoff",
                      "causeRef": f"delegated by {by.group(1) if by else 'peer'}",
                      "attribution": "core", "delegated": True})


class Remediate(Skill):
    id = "remediate"
    description = ("Apply the proven remediation runbook for the diagnosed fault (guardian-gated "
                  "+ verified). Escalates to the NOC with full context when no proven fix exists.")
    tags = ["5gc", "self-healing", "changes-network"]

    def run(self, params, ctx, domain) -> SkillResult:
        delegated = _delegated_fault(params)
        handed = params.get("diagnosis") if isinstance(params.get("diagnosis"), dict) else None
        if handed:
            # A2A-T hand-off from the agent that PROVED the cause: act on THAT diagnosis (the action gate still
            # re-checks it against our own live facts; the proven investigation drives the one typed action)
            perceive(domain, deep=True)
            diag = Diagnosis(handed.get("fault_id"), handed.get("root_cause", ""), float(handed.get("confidence") or 0.9),
                             list(handed.get("evidence") or []), list(handed.get("alternatives") or []), "causal",
                             {"eventType": "communicationsAlarm", "probableCause": "", "perceivedSeverity": "major",
                              "usecase": "A2A-T hand-off", "causeRef": f"proven by {params.get('from', 'peer')}",
                              "attribution": "core"}, "",
                             {"investigation": {**(handed.get("investigation") or {}),
                                                "from_agent": params.get("from", "peer")},
                              "handed_facts": params.get("facts") or []})
        elif ctx.get("fault_id") is not None:
            diag = Diagnosis(ctx["fault_id"], ctx.get("root_cause", ""),
                             float(ctx.get("confidence", 0.0)), ctx.get("evidence", []))
        elif delegated:
            # A PEER handed us a fault it diagnosed but can't fix in its scope (A2A-T handoff). Work THAT
            # fault — previously it was discarded and we re-diagnosed our OWN domain, found nothing, and
            # returned, so every handoff silently dead-ended. The ReAct loop still re-verifies it from
            # OUR live state with OUR tools before acting (no blind trust), and the gateway still gates.
            perceive(domain, deep=True)          # refresh our own view (gNB truth, probes) first
            diag = delegated
        else:
            diag = diagnosis.diagnose(perceive(domain, deep=True), domain)

        from TossiANAF_core import config
        with config.correlation(params.get("corr") or config.current_corr()):   # the caller's incident id
            r = remediation.remediate(diag, domain, dry_run=bool(params.get("dry_run", False)))

        if r.needs_negotiation is not None:
            return SkillResult(ok=False, needs_negotiation=r.needs_negotiation,
                               outputs={"steps": r.steps_run}, events=r.events,
                               message="Negotiation-T: feasibility confirmation required")
        if r.escalate:
            # A correct "no proven fix -> escalate" decision is a SUCCESSFUL task (ok=True); the
            # 'resolved: false' + handoff in outputs carry the healing outcome. (Returning ok=False
            # would make an AllSuccess PSOP step read a valid escalation as a workflow failure.)
            pkt = handoff.build(agent=domain.name, reason=r.reason,
                                intent=params.get("intent", "heal domain"), diagnosis=diag,
                                evidence=ctx.get("signals") or {"evidence": diag.evidence},
                                attempted=r.steps_run,
                                recommended=[s.proof for s in domain.runbooks.values()][:2] or None)
            return SkillResult(ok=True, outputs={"resolved": False, "escalated": True,
                                                 "handoff": pkt.to_json(), "steps": r.steps_run},
                               message=pkt.summary(),
                               events=r.events + [{"type": "expert_handoff", "reason": r.reason}])
        return SkillResult(ok=True, events=r.events,
                           outputs={"resolved": r.resolved, "proof": r.proof, "steps": r.steps_run, "reason": r.reason},
                           message=f"remediate: {r.reason} (proof: {r.proof or 'n/a'})")


class Execute(Skill):
    id = "execute"
    description = ("Carry out an operator-requested CHANGE to the 5G core: scale an NF out or in (e.g. add a "
                  "second UPF), restart an NF or container, change UPF config or routes, node-level fixes. It "
                  "first checks whether the intent is already met, then runs typed, gateway-checked actions, "
                  "verifies the result and rolls back on harm. Takes the system-wide repair lease itself.")
    observer_description = ("This agent never changes the network: a change sent here is handed to the "
                            "executor agent (infra-agent) over A2A-T and its result returned. Plan every change "
                            "on the executor's execute skill directly.")
    tags = ["5gc", "actuation", "self-healing", "llm", "changes-network"]   # a plan that only answers never uses it

    def card_skill(self, executor: bool = True) -> dict:
        return {**super().card_skill(), "description": self.description if executor else self.observer_description}

    def run(self, params, ctx, domain) -> SkillResult:
        if change_v2(params):                         # a typed change plan: the Change Engine (design §11.2)
            return _change_call("execute", params, domain)
        dry = bool(params.get("dry_run", False))
        # OPERATOR-APPROVED EXACT action (portal Approve button): run it directly, no LLM re-planning.
        action = params.get("action") or ctx.get("action")
        if action:
            out = remediation.run_approved_action(action, params.get("args") or ctx.get("args") or {},
                                                  domain, dry_run=dry,
                                                  fault_id=(params.get("fault_id") or ctx.get("fault_id") or ""),
                                                  request=(params.get("request") or params.get("intent")
                                                           or ctx.get("request") or ""))
            return SkillResult(ok=True, outputs=out,
                               message=f"approved '{action}' -> resolved={out.get('resolved')}",
                               events=[{"type": "execute", "action": action, "resolved": out.get("resolved")}])
        # else: free-form operator request -> LLM plans the guarded primitives.
        req = (params.get("request") or params.get("question") or params.get("intent")
               or ctx.get("request") or ctx.get("intent") or "").strip()
        ins = str(params.get("instruction") or "").strip()
        if ins and ins.lower() not in req.lower():      # an operator-plan step: the INTENT is the goal; the planner's
            req = f"{req}\n(This plan step: {ins})"     # wording of the step is context, never a replacement for it
        out = remediation.execute_request(req, domain, dry_run=dry)
        # done only when the change was made (live 2026-10-28: "NOT done — no repair slot" was shown as success)
        return SkillResult(ok=bool(out.get("resolved")) or dry, outputs=out,
                           message=f"execute '{req[:50]}' -> resolved={out.get('resolved')}",
                           events=[{"type": "execute", "request": req, "resolved": out.get("resolved")}])


class PlanChange(Skill):
    id = "plan-change"
    description = ("Work out, WITHOUT changing anything, how an operator-requested change would be done on this core "
                   "— for questions such as 'can we …?' or 'what would it take to …?'. A dry run of the executor's own "
                   "typed actions against the live state gives: whether it can be done now, the exact steps in order "
                   "with their real values, what is already in place, what is missing or needed first, how the "
                   "result would be verified, and the impact on the running service.")
    tags = ["5gc", "planning", "llm", "read-only"]

    def run(self, params, ctx, domain) -> SkillResult:
        if change_v2(params):                         # typed changes -> a validated, assessed plan (never writes)
            return _change_call("plan", params, domain)
        req = (params.get("request") or params.get("question") or params.get("intent")
               or ctx.get("request") or ctx.get("intent") or "").strip()
        ins = str(params.get("instruction") or "").strip()
        if ins and ins.lower() not in req.lower():
            req = f"{req}\n(This plan step: {ins})"
        out = remediation.plan_change(req, domain)
        return SkillResult(ok=bool(out.get("feasible", True)), outputs=out, message=str(out.get("answer") or "")[:600],
                           events=[{"type": "plan-change", "request": req[:200], "dry_run": True}])


def change_v2(params: dict) -> bool:
    from TossiANAF_core.change import service
    return service.handles(params)


def _change_call(op: str, params: dict, domain) -> SkillResult:
    """A Change Engine call on this agent: run it when this agent executes changes, else say which agent does (an
    observer never writes; the Orchestration Center plans change steps on the executor's card)."""
    from TossiANAF_core import config
    from TossiANAF_core.change import service
    from TossiANAF_core.change.model import ChangeError, TxnState
    if not service.is_executor(domain.name):
        exe = ", ".join(sorted(config.EXECUTORS)) or "the executor agent"
        return SkillResult(ok=False, outputs={"error": f"{domain.name} does not execute changes; send it to {exe}"},
                           message=f"{domain.name} does not execute changes; send it to {exe}")
    service.start(domain.name)
    try:
        out = {"plan": service.plan_change, "execute": service.execute, "status": service.status,
               "cancel": service.cancel}[op](params)
    except ChangeError as e:
        return SkillResult(ok=False, outputs={"error": str(e), **e.as_json()}, message=f"{op}: {e}"[:600],
                           events=[{"type": f"change-{op}", "error": e.reason}])
    state = str(out.get("state") or "")
    neg = None
    # the master asks for its own Changes tab (negotiate: false): a plan with a question IS its answer. Live
    # 2026-10-18: as Negotiation-T the outcome reached the master as "Step execution failed" with no outputs, the
    # master took it for no answer and sent the change to the Orchestration Center
    if params.get("negotiate") is not False and \
            state in ("clarify", TxnState.CLARIFYING.value, TxnState.AWAITING_APPROVAL.value):
        from TossiANAF_core import a2at_gates  # Negotiation-T: the plan waits for an answer or an approval
        need = {q.get("id", "question"): q.get("text", "") for q in out.get("questions") or []} or \
            {"approval": f"approve plan {out.get('plan_id')} (fingerprint {str(out.get('fingerprint', ''))[:12]})"}
        neg = {**a2at_gates.input_required(f"change {out.get('plan_id') or out.get('txn_id')}", need), **out}
    ok = state not in ("refused", TxnState.REFUSED.value, TxnState.ROLLED_BACK.value, TxnState.FAILED.value,
                       TxnState.CANCELLED.value) and neg is None
    if params.get("negotiate") is False and op == "plan" and out.get("plan_id"):
        ok = True               # the master's own request: a refused plan, with its reason, IS the answer it shows
    return SkillResult(ok=ok, outputs=out, needs_negotiation=neg, message=str(out.get("answer") or state)[:600],
                       events=[{"type": f"change-{op}", "state": state, "plan_id": out.get("plan_id"),
                                "txn_id": out.get("txn_id")}])


class ReadReference(Skill):
    id = "read-reference"
    description = ("Read-only. The operator's reference configurations in a folder the operator named on the host: "
                   "params {path, words}; returns the configuration files whose name or content mention the operator's "
                   "words (best first: not a backup, then newest) with their text. Only the executor with host access "
                   "reads them; folders outside TOSSIANAF_REFERENCE_ROOTS are refused.")
    tags = ["changes", "read-only"]

    def run(self, params, ctx, domain) -> SkillResult:
        from TossiANAF_core.change import reference, service
        if not service.is_executor(domain.name):
            return SkillResult(ok=False, outputs={"error": f"{domain.name} has no host access"},
                               message=f"{domain.name} has no host access")
        from TossiANAF_core import selfrepair
        said = selfrepair.request_text(params, ctx)
        path = str(params.get("path") or "") or reference.path_in(said)          # the path its instruction names
        words = {str(w).lower() for w in params.get("words") or []} or reference.words_of(said)
        out = reference.read(path, words)
        out["texts"] = {k: v for k, v in list(out.get("texts", {}).items())[:12]}
        return SkillResult(ok=bool(out.get("ok")), outputs=out,
                           message=out.get("error") or f"{len(out.get('files') or [])} matching file(s)")


class InvestigateIntent(Skill):
    id = "investigate-intent"
    description = ("Read-only. Before an operator intent is planned, look at everything it needs, like an engineer at "
                   "a terminal: live facts, configuration files on the host, Kubernetes objects, Helm values, host "
                   "networks, whether an address answers, running processes, the RAN knowledge base. params "
                   "{intent, hints}; returns the evidence (every tool output), cited findings and the real choices "
                   "left for the operator. Nothing it can do changes anything.")
    tags = ["changes", "read-only", "llm"]

    def run(self, params, ctx, domain) -> SkillResult:
        from TossiANAF_core.change import explore, service
        if not service.is_executor(domain.name):
            return SkillResult(ok=False, outputs={"error": f"{domain.name} has no host access"},
                               message=f"{domain.name} has no host access")
        seed = [x for x in params.get("seed") or [] if isinstance(x, dict) and x.get("tool") and "out" in x][:5]
        try:                                # the site's validated configurations come first: switching is choosing one
            from TossiANAF_core.change.adapters import helm
            pre = [f"preset:{p['name']} ({chart}) — {p['description']}" for chart, ps in helm.site_presets().items()
                   for p in ps]
        except Exception:  # noqa: BLE001
            pre = []
        if pre:
            seed.append({"tool": "presets", "args": {}, "out": "the operator's validated configurations:\n" +
                         "\n".join(pre)})
        num = lambda k: float(params[k]) if isinstance(params.get(k), (int, float)) and params[k] > 0 else None  # noqa: E731
        out = explore.investigate(str(params.get("intent") or ""), str(params.get("hints") or ""),
                                  seed=seed, on_step=_reading_progress(str(params.get("reading_id") or "")),
                                  budget_s=num("budget_s"), max_steps=int(num("max_steps") or 0) or None)
        out["files"] = {k: v for k, v in list(out.get("files", {}).items())[:12]}
        out["held"] = _held(params.get("objects") or [], domain)
        return SkillResult(ok=True, outputs=out, message=out.get("summary") or out.get("stopped", ""))


def _reading_progress(rid: str):
    """Each investigation step, as it lands, to the master's reading record (the operator watches it live)."""
    import re as _re
    if not _re.fullmatch(r"IR-[0-9a-f]{6,32}", rid):
        return None
    import json as _json
    import os
    import threading as _th
    import urllib.request as _ur

    from TossiANAF_core import config
    url = os.getenv("STATUS_API_URL", f"http://master-agent.{NS}:8090").rstrip("/") + \
        f"/api/v1/agents/intent-reading/{rid}/step"

    def send(step: dict) -> None:
        body = _json.dumps({"tool": step.get("tool"), "args": step.get("args"), "out": str(step.get("out"))[:400],
                            "at": step.get("at")}, default=str).encode()

        def post():
            try:
                _ur.urlopen(_ur.Request(url, body, config.auth_headers(), method="POST"), timeout=3).read()
            except Exception:  # noqa: BLE001 — progress is best effort
                pass
        _th.Thread(target=post, daemon=True).start()
    return send


def _held(objects: list, domain) -> dict:
    """For each live object the intent may be about: the resource an adapter here holds its configuration in, or
    None — so the operator learns before choosing that an object cannot be changed by the Change Engine yet."""
    from TossiANAF_core.change import planner, service
    names = [str(o) for o in objects if isinstance(o, str)][:8]
    if not names:
        return {}
    try:
        eng = service.engine()
        refs = planner.resources_for({"targets": names}, eng.registry, service.stacks())
    except Exception:  # noqa: BLE001
        return {}
    return {o: (f"{refs[o].kind}/{refs[o].name}" if o in refs else None) for o in names}


class ListPresets(Skill):
    id = "list-presets"
    description = ("Read-only. The site's validated configurations (presets) per chart: [{chart, name, description}]. "
                   "Switching an object between them is a change the Change Engine applies exactly.")
    tags = ["changes", "read-only"]

    def run(self, params, ctx, domain) -> SkillResult:
        from TossiANAF_core.change.adapters import helm
        try:
            rows = [{"chart": c, "name": p["name"], "description": p["description"]}
                    for c, ps in helm.site_presets().items() for p in ps]
        except Exception as e:  # noqa: BLE001
            return SkillResult(ok=False, outputs={"error": str(e)[:200]}, message=str(e)[:200])
        return SkillResult(ok=True, outputs={"presets": rows}, message=f"{len(rows)} preset(s)")


_CFG_SKIP_NS = ("kube-system", "kube-public", "kube-node-lease", "cattle-system", "chaos-mesh", NS)


class ConfigSearch(Skill):
    id = "config-search"
    description = ("Read-only. Search the ConfigMaps of this server's cluster for terms (a question's vocabulary): the "
                   "matching lines with a few lines of context, credentials masked. params {terms: [..]}")
    tags = ["read-only", "q&a"]

    def run(self, params, ctx, domain) -> SkillResult:
        import json as _j
        import re as _re

        from TossiANAF_core.change import explore
        from TossiANAF_core.change.adapters import helm
        terms = [str(t).lower().strip() for t in params.get("terms") or [] if str(t).strip()][:24]
        if not terms:
            return SkillResult(ok=True, outputs={"hits": []}, message="no terms")
        rc, out = helm.Host().kubectl(["get", "configmaps", "-A", "-o", "json"], timeout=40)
        if rc != 0:
            return SkillResult(ok=False, outputs={"error": out[-200:]}, message=out[-200:])
        rx = _re.compile("|".join(_re.escape(t) for t in terms), _re.I)
        hits, size = [], 0
        for cm in (_j.loads(out or "{}").get("items") or []):
            md = cm.get("metadata") or {}
            if md.get("namespace") in _CFG_SKIP_NS or str(md.get("name", "")).startswith("kube-root-ca"):
                continue
            for key, text in (cm.get("data") or {}).items():
                lines = str(text).splitlines()
                # matches close together are ONE block (live 2026-10-21: 12 overlapping snippets of one QoS block, the
                # first cut just before 'qci: 9' — the model answered "no 5QI configured")
                blocks: list[list[int]] = []
                for i, ln in enumerate(lines):
                    if rx.search(ln):
                        lo, hi = max(0, i - 4), min(len(lines), i + 7)
                        if blocks and lo <= blocks[-1][1]:
                            blocks[-1][1] = max(blocks[-1][1], hi)
                        else:
                            blocks.append([lo, hi])
                for lo, hi in blocks:
                    if size >= 6000:
                        break
                    h = explore.redact(f"{md.get('namespace')}/{md.get('name')}/{key}:{lo + 1}-{hi}\n"
                                       + "\n".join(lines[lo:hi]))
                    if not any(h.split(chr(10), 1)[1] in x for x in hits):
                        hits.append(h)
                        size += len(h)
        return SkillResult(ok=True, outputs={"hits": hits[:30]}, message=f"{len(hits)} match(es) for {terms[:6]}")


_STACK_HOST = r'''
echo "##kernel $(uname -r)"
for n in /sys/class/net/*; do d=$(basename $n); [ -d $n/bridge ] && continue; case $d in lo|veth*|cali*|flannel*|cni*|docker*|tunl*|vxlan*|kube*|cilium*|lxc*|br-*|virbr*|tap*|wg*|tailscale*) continue;; esac
  a=$(ip -o -4 addr show dev $d scope global 2>/dev/null | awk '{print $4}' | tr "\n" ","); [ -n "$a" ] || continue
  echo "##nic $d $(cat $n/operstate) $(cat $n/mtu) $a"; done
for p in $(pgrep -x ptp4l) $(pgrep -x phc2sys); do echo "##ptp $(tr '\0' ' ' < /proc/$p/cmdline)"; c=$(readlink /proc/$p/cwd); echo "##ptpcwd $c"
  f=$(tr '\0' '\n' < /proc/$p/cmdline | grep -A1 -x -- -f | tail -1); [ -n "$f" ] && (cd "$c" && head -c 6000 "$f" 2>/dev/null | sed "s/^/##ptpcfg /"); done
for p in $(pgrep -x ptp4l); do s=$(journalctl -q _PID=$p -o cat 2>/dev/null | grep -E " to [A-Z_]+ on " | tail -1); [ -n "$s" ] && echo "##ptpstate $s"; done
'''


def stack_state() -> dict:
    """What this server runs, for the master's known-good record: Helm releases (revision, values digest — credentials
    never leave Helm), SR-IOV VFs (MAC, VLAN, driver), PTP, host NIC addresses. Read-only."""
    import hashlib
    import json
    import shlex as _sh

    from TossiANAF_core import fronthaul, node_tools
    from TossiANAF_core.change.adapters import helm as _helm
    from TossiANAF_core.change.adapters import host as _host
    run = lambda c: node_tools.node_exec(c, timeout=60)        # noqa: E731
    out: dict = {"releases": [], "vfs": [], "ptp": [], "nics": [], "kernel": ""}
    h = _helm.Host()
    rc, lst = h.helm(["list", "-A", "-o", "json"], timeout=30)
    try:
        rels = json.loads(lst) if rc == 0 else []
    except ValueError:
        rels = []
    for r in rels[:20]:
        rc2, vals = h.helm(["get", "values", r["name"], "-n", r["namespace"], "-o", "json"], timeout=30)
        try:
            v = _helm._no_nulls(json.loads(vals or "{}") or {}) if rc2 == 0 else {}
        except ValueError:
            v = {}
        masked = _helm.mask(v, _helm._secret_paths(v)) if v else {}
        out["releases"].append({"name": r["name"], "namespace": r["namespace"], "chart": r.get("chart"),
                                "revision": str(r.get("revision")), "status": r.get("status"),
                                "app_version": r.get("app_version"),
                                "values_digest": hashlib.sha256(json.dumps(masked, sort_keys=True).encode())
                                .hexdigest()[:16], "values": masked})
    try:
        pfs, _ = fronthaul.ports(run)
    except Exception:  # noqa: BLE001
        pfs = []
    ha = _host.HostAdapter("local/host")
    for pf in pfs:
        if not pf.get("numvfs"):
            continue
        pr = ha.probe(pf["if"]) or {}
        out["vfs"].append({"pf": pf["if"], "pci": pf["pci"], "boot_unit": bool(pr.get("unit")),
                           "vfs": [{k: v.get(k) for k in ("pci", "mac", "vlan", "spoofchk", "trust", "driver")}
                                   for v in pr.get("vfs") or []]})
    raw = run(f"bash -c {_sh.quote(_STACK_HOST)}") or ""
    for ln in raw.splitlines():
        if ln.startswith("##kernel "):
            out["kernel"] = ln[9:].strip()
        elif ln.startswith("##nic "):
            p = ln.split()
            if len(p) >= 5:
                out["nics"].append({"if": p[1], "state": p[2], "mtu": p[3], "addrs": [a for a in p[4].split(",") if a]})
        elif ln.startswith("##ptp "):
            out["ptp"].append({"cmd": ln[6:].strip()[:200]})
        elif ln.startswith("##ptpcwd "):
            if out["ptp"]:
                out["ptp"][-1]["cwd"] = ln[9:].strip()
        elif ln.startswith("##ptpcfg "):
            if out["ptp"]:
                out["ptp"][-1].setdefault("config", "")
                out["ptp"][-1]["config"] += ln[9:] + "\n"
        elif ln.startswith("##ptpstate "):
            out["ptp_port"] = ln[11:].strip()[:160]
    return out


class StackState(Skill):
    id = "stack-state"
    description = ("Read-only. What this server runs, for the known-good record: Helm releases (revision, values "
                   "digest, credentials masked), SR-IOV VFs (MAC, VLAN, driver), PTP, host NIC addresses.")
    tags = ["read-only"]

    def run(self, params, ctx, domain) -> SkillResult:
        try:
            st = stack_state()
        except Exception as e:  # noqa: BLE001
            return SkillResult(ok=False, outputs={"error": str(e)[:200]}, message=str(e)[:200])
        return SkillResult(ok=True, outputs={"state": st},
                           message=f"{len(st['releases'])} release(s), {len(st['vfs'])} PF(s) with VFs")


class PersistKnownGood(Skill):
    id = "persist-known-good"
    description = ("Host write (files only): make what this server's stack depends on come back at boot, from the "
                   "dependency records taken while it served — the VFs' boot unit from the live VFs (when they are as "
                   "recorded), the PTP daemons as they were run, Kubernetes ordered after the clock only when a record "
                   "has one, and what a restart lost once. Nothing running is restarted or re-applied.")
    tags = ["host"]

    def run(self, params, ctx, domain) -> SkillResult:
        import shlex as _sh

        from TossiANAF_core import node_tools, stackdeps, target
        from TossiANAF_core.change.adapters import host as _host
        run = lambda c: node_tools.node_exec(f"bash -c {_sh.quote(c)}", timeout=60)        # noqa: E731
        try:
            from infra_agent import domain as _infra
            rows = _infra._deps_survey().get("rows") or []
            done = stackdeps.persist(target.here(), rows, run, lambda pf: _host.persist_only(pf, run))
        except Exception as e:  # noqa: BLE001
            return SkillResult(ok=False, outputs={"error": str(e)[:200]}, message=str(e)[:200])
        return SkillResult(ok=True, outputs={"done": done}, message="; ".join(done)[:600])


class ChangeStatus(Skill):
    id = "change-status"
    description = ("Read-only. The state of an operator change planned or run by the Change Engine: params "
                   "{txn_id} (the transaction: state, stage, what was written, verified or put back, its events) or "
                   "{plan_id} (the plan: changes, stages, impact, policy, questions, and its transactions).")
    tags = ["5gc", "changes", "read-only"]

    def run(self, params, ctx, domain) -> SkillResult:
        return _change_call("status", params, domain)


class CancelChange(Skill):
    id = "cancel-change"
    description = ("Cancel an operator change by {txn_id}: a waiting one is dropped; a running one stops at its next "
                   "stage boundary and what it wrote is put back and verified.")
    tags = ["5gc", "changes", "changes-network"]

    def run(self, params, ctx, domain) -> SkillResult:
        return _change_call("cancel", params, domain)


class VerifyCore(Skill):
    id = "verify-core"
    description = ("Independently re-check the target KPI recovered after a remediation. In an operator plan it "
                   "verifies what the step asks (e.g. that a change took effect) from fresh evidence.")
    tags = ["5gc", "verify", "assurance"]

    def run(self, params, ctx, domain) -> SkillResult:
        target = params.get("kpi") or ctx.get("target_kpi") or (
            domain.kpis[0].__name__ if domain.kpis else "")
        snap = {fn.__name__: fn() for fn in domain.kpis}
        bad = [k.name for k in snap.values() if k.healthy is False]
        k = snap.get(target)
        resolved = bool(k and k.healthy is True) and target not in bad
        out = {"resolved": resolved, "unhealthy_kpis": bad, "kpis": {n: kk.value for n, kk in snap.items()}}
        q = plan_step_question(params)
        if q:                    # a plan's verify step checks what IT asks, not this domain's first KPI
            out.update(_answer_step(q, perceive(domain, deep=True), domain))
        # ok=True = the verification RAN; 'resolved' in outputs carries whether the KPI recovered
        # (so a still-unhealthy KPI doesn't fail the PSOP step — the driver reads 'resolved').
        return SkillResult(ok=True, events=[{"type": "verify", "resolved": resolved}], outputs=out,
                           message=(out.get("answer")
                                    or f"verify: {'RESOLVED' if resolved else 'UNRESOLVED'} (unhealthy={bad})")[:600])


REGISTRY = {s.id: s for s in
            (PerceiveCore(), Investigate(), DiagnoseCore(), Remediate(), Execute(), PlanChange(), ChangeStatus(),
             CancelChange(), ReadReference(), InvestigateIntent(), ListPresets(), VerifyCore(), StackState(), PersistKnownGood(),
             ConfigSearch())}


def card_skills(executor: bool = True) -> list[dict]:
    """The skills on this agent's card. An observe-only agent's card says it hands changes to the executor, so
    the Orchestration Center's planner puts every change step on the agent that may make it."""
    return [s.card_skill(executor) for s in REGISTRY.values()]
