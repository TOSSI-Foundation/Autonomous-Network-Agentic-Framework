# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
watcher.py — the continuous CLOSED-LOOP controller ("someone always watching the core").

Every INTERVAL_S it runs the full loop over the cp + upf domains:

  perceive (KPIs + logs + events + probes)  ->  diagnose (X.733, LLM-disambiguated)
     -> DECIDE, under the tool-gateway policy:
          * healthy                              -> keep watching (no action)
          * KNOWN fault + proven/learned fix
            + guardian allows + not risky        -> remediate + verify + learn   (auto-heal)
          * known fault but risky / not governed -> NOTIFY HUMAN (expert handoff)
          * NEW / low-confidence fault           -> NOTIFY HUMAN (expert handoff)

Governance is the shared guardian INSIDE remediation.remediate: autonomy level, min-confidence,
per-action cooldown, destructive-action gating (Negotiation-T feasibility + Authorization-T
scope), and the rule that only OPERATOR-PROVEN or LEARNED+VERIFIED fixes ever run — an unknown
fault is never guessed, it is escalated. So "doesn't affect session/state/performance" is
enforced by the guardian + the fact that un-vetted actions can't execute.

Dedup + cooldown per fault prevent breach storms from re-firing.

ASSURANCE_MODE:
  auto (default) — drive the loop locally; if an Orchestration Center is reachable, fire the
                   healing intent to it instead (it recalls the healing PSOP across agents).
  trigger        — detection only: always fire the intent to the Orchestration Center.
  closed-loop    — always drive the loop locally (no orchestrator needed).
"""
from __future__ import annotations

import asyncio
import json
import os
import time
import urllib.request

from master_agent import status_api
from TossiANAF_core import config, diagnosis, handoff, psop_driver, remediation
from TossiANAF_core.perception import perceive
from tossicore_cp_agent.domain import DOMAIN as CP
from tossicore_upf_agent.domain import DOMAIN as UPF
from TossiANAF_core.names import CORE, NS

ORCH_URL = os.getenv("ORCH_URL", f"http://tossi-anaf-orchestration.{NS}:5001")
NOTIFY_URL = os.getenv("MASTER_NOTIFY_URL") or os.getenv("ASSURANCE_NOTIFY_URL", "")        # optional NOC webhook for handoffs
MODE = os.getenv("MASTER_MODE") or os.getenv("ASSURANCE_MODE", "judge").lower()       # judge | auto | trigger | closed-loop
DRIVE = os.getenv("MASTER_DRIVE") or os.getenv("ASSURANCE_DRIVE", "a2at").lower()      # a2at (over-the-wire) | inprocess (fallback)
INTERVAL_S = int(os.getenv("MASTER_INTERVAL_S") or os.getenv("ASSURANCE_INTERVAL_S", "30"))
FIRE_COOLDOWN_S = int(os.getenv("MASTER_FIRE_COOLDOWN_S") or os.getenv("ASSURANCE_FIRE_COOLDOWN_S", "300"))
DOMAINS = [CP, UPF]

_last_act: dict[str, float] = {}


# --- outward signals -------------------------------------------------------- #
def _post(url: str, payload: dict, timeout: int = 20, headers: dict | None = None) -> bool:
    try:
        req = urllib.request.Request(url, json.dumps(payload).encode(),
                                     {"Content-Type": "application/json", **(headers or {})})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return 200 <= r.status < 300
    except Exception:  # noqa: BLE001
        return False


def _orch_reachable() -> bool:
    """The Orchestration Center answers (it has no health route; its execution list is a cheap read)."""
    try:
        with urllib.request.urlopen(ORCH_URL + "/api/v1/executions", timeout=5) as r:
            return 200 <= r.status < 300
    except Exception:  # noqa: BLE001
        return MODE == "trigger"


def fire_intent(domain, diag) -> bool:
    """Intent capture: hand the healing intent to the Orchestration Center (runs the PSOP)."""
    intent = f"heal {diag.fault_id} on {domain.name}"
    body = {"intent": intent, "user_intent": intent, "wait": False,        # 202 + execution id; the run goes on
            "context": {"agent": domain.name, "fault_id": diag.fault_id, "alarm": diag.alarm}}
    # executing makes agents ACT: the Orchestration Center requires the operator token (sent only there)
    op = {"Authorization": f"Bearer {config.OPERATOR_TOKEN}"} if config.OPERATOR_TOKEN else {}
    for path in ("/api/v1/orchestrate/execute", "/api/v1/orchestrate/intent"):
        if _post(ORCH_URL + path, body, headers=op):
            print(f"[master] fired intent -> {path}: {intent}")
            status_api.record_activity("intent-fired", domain.name, intent,
                                       {"fault_id": diag.fault_id})
            return True
    print(f"[master] Orchestration Center unreachable; intent not fired: {intent}")
    return False


def notify_human(domain, diag, reason: str, attempted=None) -> None:
    """Expert handoff (Notification-T): a human is told, with full diagnosis + X.733 alarm.
    Also recorded (priority-ranked by severity) for the TossiANAF portal's Expert-Handoff section."""
    # carry the RCA's SPECIFIC recommendation into the handoff (not a generic "manual triage")
    st = getattr(diag, "rca_struct", None) or {}
    recommended = None
    if st.get("next_step"):
        recommended = [st["next_step"]]
        cause = st.get("root_cause")
        if cause:
            recommended.append(f"Root cause (RCA): {cause}")
    pkt = handoff.build(agent=domain.name, reason=reason, intent=f"heal {diag.fault_id}",
                        diagnosis=diag,
                        evidence={"evidence": diag.evidence, "alarm": diag.alarm, "rca": diag.rca},
                        attempted=attempted or [], recommended=recommended)
    config.log("ESCALATE", f"expert handoff ({domain.name}): {pkt.summary()}")
    status_api.record_handoff(pkt, severity=diag.alarm.get("perceivedSeverity", "indeterminate"),
                              attribution=diag.alarm.get("attribution", "core"), rca=diag.rca,
                              rca_struct=diag.rca_struct)
    if NOTIFY_URL:
        _post(NOTIFY_URL, json.loads(pkt.to_json()))


# --- one governed cycle over one domain ------------------------------------- #
SETTLE_CYCLES = int(os.getenv("AGENT_FAULT_SETTLE_CYCLES", "2"))   # debounce transient blips
_seen: dict[str, tuple] = {}                                       # agent -> (fault_id, consecutive count)


def step(domain) -> None:
    s = perceive(domain, deep=True)
    status_api.record_kpis(domain.name, s.kpis, s.service_active)   # feed the Observability views
    diag = diagnosis.diagnose(s, domain)
    # auto-resolve any OPEN handoffs for this agent whose fault is no longer active (self-healed) —
    # so the portal's Expert-Handoff list reflects what needs a human NOW, not stale escalations.
    status_api.resolve_handoffs(domain.name, diag.fault_id)
    status_api.resolve_approvals(domain.name, diag.fault_id)   # drop stale approvals once fault clears
    if diag.fault_id is None:
        _seen.pop(domain.name, None)
        return                                    # healthy — keep watching, take no action

    # SETTLE / debounce: a NON-critical fault must persist a couple of cycles before we act — a lot
    # of transient conditions (pods restarting during a node/kubelet restart -> brief CrashLoopBackOff)
    # clear on their own within a cycle. Critical faults are NOT debounced (act immediately).
    pid, pn = _seen.get(domain.name, (None, 0))
    n = pn + 1 if diag.fault_id == pid else 1
    _seen[domain.name] = (diag.fault_id, n)
    if diag.alarm.get("perceivedSeverity") != "critical" and n < SETTLE_CYCLES and diag.method != "latent-idle":
        status_api.record_activity("monitor", domain.name,
                                   f"{diag.fault_id}: observed ({n}/{SETTLE_CYCLES}) — settling before acting",
                                   {"fault_id": diag.fault_id})
        return

    # LATENT: a service-dependent fault matched but the core is IDLE (no gNB / no live sessions).
    # diagnosis already logged the [MONITOR] line; we record it for the UI but do NOT escalate or
    # heal — there is nothing being served to protect. This is the "why fix PFCP when nothing is
    # even connected?" gate.
    if diag.method == "latent-idle":
        status_api.record_activity("monitor", domain.name,
                                   f"{diag.fault_id}: {diag.root_cause}",
                                   {"fault_id": diag.fault_id, "confidence": diag.confidence,
                                    "severity": diag.alarm.get("perceivedSeverity", "?")})
        return

    key = f"{domain.name}:{diag.fault_id}"
    if time.time() - _last_act.get(key, 0) < FIRE_COOLDOWN_S:
        return                                    # already acting on this — dedup
    _last_act[key] = time.time()
    sev = diag.alarm.get("perceivedSeverity", "?")
    attribution = diag.alarm.get("attribution", "core")
    config.log("DETECTED", f"{key} sev={sev} conf={diag.confidence:.2f} "
                          f"cause={diag.alarm.get('probableCause', '?')} "
                          f"attribution={attribution} method={diag.method}")
    status_api.record_activity("detected", domain.name,
                               f"{diag.fault_id} — {diag.root_cause}",
                               {"fault_id": diag.fault_id, "severity": sev,
                                "confidence": diag.confidence, "attribution": attribution})
    if diag.rca:   # deep-RCA narrative from the reasoning model (TelecomGPT-R1) — visible live
        config.log("LLM:TELECOMGPT", f"RCA for {key}:\n{diag.rca}")

    # EXTERNAL attribution (e.g. gNB NG-Setup rejected = RAN-side PLMN/TAC/AMF-address mismatch):
    # this is NOT a core fault, so the agent never tries to "fix" the core — it notifies the
    # operator with the attribution + RCA, and the handoff is flagged external in the UI.
    if attribution == "external":
        config.log("ESCALATE", f"{key}: EXTERNAL/RAN-side — not a core fix; notifying operator")
        notify_human(domain, diag, f"external (RAN-side) issue — not fixable in the core: "
                                   f"{diag.root_cause}")
        return

    # MODE=trigger, or orchestrator up in auto mode -> let the spine run the healing PSOP.
    if MODE == "trigger" or (MODE == "auto" and _orch_reachable()):
        fire_intent(domain, diag)
        return

    if DRIVE == "a2at":
        # ECOSYSTEM PATH: drive the leaf agent's heal PSOP (diagnose->remediate->verify) over
        # A2A-T via the TossiANAF workflow engine — NO in-process shortcut. Guardian gating still
        # happens inside the leaf agent's remediate skill.
        config.log("REMEDIATE", f"{key}: driving heal PSOP (diagnose->remediate->verify) over A2A-T")
        outcome = asyncio.run(psop_driver.heal_via_a2at(diag.fault_id, domain.name))
        resolved, text = psop_driver.summarize(outcome)
        if resolved:
            config.log("AUTO-HEAL", f"{key}: {text}")
            status_api.record_activity("auto-heal", domain.name, f"{diag.fault_id}: {text}",
                                       {"fault_id": diag.fault_id, "resolved": True})
        else:
            notify_human(domain, diag, text, outcome.get("steps"))
        return

    # explicit in-process fallback (ASSURANCE_DRIVE=inprocess): guardian-gated remediate().
    res = remediation.remediate(diag, domain)
    if res.resolved:
        config.log("AUTO-HEAL", f"{key}: {res.reason} (proof: {res.proof})")
        status_api.record_activity("auto-heal", domain.name, f"{diag.fault_id}: {res.reason}",
                                   {"fault_id": diag.fault_id, "resolved": True})
    elif res.needs_negotiation is not None:
        notify_human(domain, diag, "feasibility negotiation required before a risky action",
                     res.steps_run)
    else:                                          # no governed fix / unknown -> human
        notify_human(domain, diag, res.reason, res.steps_run)


REGISTRY_URL = (f"http://{os.getenv('REGISTRY_CENTER_HOST', f'tossi-anaf-registry.{NS}')}"
                f":{os.getenv('REGISTRY_CENTER_PORT', '5000')}")


def _self_card() -> dict:
    """Agent card for the master agent so it appears in the Registry Center alongside the
    CP/UPF agents. It is the SERVICE-layer closed-loop controller (it drives the network-layer
    CP/UPF agents over A2A-T); its interface is the status API the portal reads."""
    url = os.getenv("AGENT_ADVERTISE_URL", f"http://master-agent.{NS}:8090")
    skill = lambda i, n, d, t: {"id": i, "name": n, "description": d, "tags": t}  # noqa: E731
    return {
        "name": os.getenv("AGENT_NAME", "master-agent"),
        "description": ("MASTER agent for TossiCore: coordinates the CP, UPF and infra agents. Collects the typed "
                        "facts every agent publishes after each perceive cycle, flags agents that went silent, "
                        "gives a per-service verdict (RAN/N2, registration, PDU session/N4, UE internet, "
                        "platform), keeps the incident registry and grants the ONE repair lease of the whole "
                        "system (upstream cause first, global settle). It never changes the network itself."),
        "version": "1.0.0",
        "provider": {"organization": CORE},
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
        "capabilities": {"streaming": False, "pushNotifications": True},
        "supportedInterfaces": [{"protocolBinding": "HTTP+JSON", "protocolVersion": "1.0.0", "url": url}],
        "skills": [
            skill("perceive", "Perceive", "Normalise live KPIs, NF logs, K8s events, NGAP gNB "
                  "connectivity and datapath probes into a consistent evidence block.",
                  ["observability", "telemetry", "mape-k"]),
            skill("diagnose", "Diagnose", "Recognise faults from evidence against an X.733/TS28.545 "
                  "ontology; LLM-disambiguate + evidence-grounded RCA on ambiguous/novel cases.",
                  ["rca", "x.733", "ts28.545"]),
            skill("decide", "Decide (guardian)", "Impact/context-aware, gateway-gated decision: "
                  "auto-heal proven faults, MONITOR latent ones on an idle core, escalate the rest.",
                  ["policy", "guardian", "autonomy"]),
            skill("remediate", "Remediate", "Drive the CP/UPF agents' heal PSOPs over A2A-T "
                  "(diagnose->remediate->verify) using only operator-proven or learned+verified fixes.",
                  ["remediation", "a2a-t", "closed-loop"]),
            skill("verify", "Verify", "Confirm the target KPI returned healthy before declaring the "
                  "fault resolved.", ["verification", "kpi"]),
            skill("learn", "Learn", "Persist verified evidence->outcome incidents into semantic "
                  "memory (RAG) to sharpen future recall.", ["learning", "rag", "memory"]),
            skill("notify", "Expert handoff", "Notification-T handoff to the operator: priority-ranked "
                  "X.733 alarm, RCA and attribution (core vs RAN-side).", ["notification-t", "escalation"]),
        ],
    }


def register_self() -> None:
    """Self-register with the Registry Center so all three agents are discoverable (idempotent —
    a 409 'already registered' on restart is fine). Carries the registry write token; built here
    rather than via _post so the token goes to the registry only, never to ORCH_URL / NOTIFY_URL."""
    from common.registry_client import registry_auth_headers
    try:
        req = urllib.request.Request(REGISTRY_URL + "/rest/v1/registry-center/agent-cards",
                                     json.dumps({"agentCards": [_self_card()]}).encode(),
                                     {"Content-Type": "application/json", **registry_auth_headers()})
        with urllib.request.urlopen(req, timeout=10) as r:
            ok = 200 <= r.status < 300
        if ok:
            print(f"[master] registered with tossi-anaf-registry at {REGISTRY_URL}")
        else:
            print("[master] registry registration non-2xx (already registered?) — continuing")
    except urllib.error.HTTPError as e:
        print(f"[master] registry registration non-2xx ({e.code}; 409 = already registered, "
              f"401 = registry token missing/wrong) — continuing")
    except Exception as e:  # noqa: BLE001
        print(f"[master] registry registration skipped: {e}")


def judge_loop() -> None:
    """JUDGE mode: no perceiving, no healing. Every INTERVAL_S merge every agent's published facts into an
    end-to-end verdict per service (first failure in dependency order + owning agent) for the portal."""
    from master_agent import judge
    last = ""
    print(f"[master] JUDGE mode: end-to-end verdict over agents' facts every {INTERVAL_S}s (no actions)")
    while True:
        try:
            from master_agent import supervisor
            fleet = supervisor.expected()          # §16: the instances the fleet runs (none: the site's configured set)
            v = judge.judge(status_api.facts_store(), expected=(fleet | {"infra-agent"}) if fleet else None,
                            infra=supervisor.infra_for(CORE))
            status_api.set_verdict(v)
            try:                                  # service-level truth + the known-good stack record (read-only)
                from master_agent import known_good
                known_good.observe(known_good.fresh_facts(status_api.facts_store(), time.time()))
            except Exception as e:  # noqa: BLE001
                print(f"[master] known-good error: {e}", flush=True)
            try:                                  # the master's incident registry follows every judge cycle
                from master_agent import a2a_skills, incidents
                incidents.update(status_api.diagnoses_store(), a2a_skills._merged(time.time()), v)
            except Exception as e:  # noqa: BLE001
                print(f"[master] incident update error: {e}", flush=True)
            line = judge.render(v)
            if line != last:                     # log on change only
                print(f"[JUDGE] {line}", flush=True)
                last = line
        except Exception as e:  # noqa: BLE001
            print(f"[master] judge error: {e}", flush=True)
        time.sleep(INTERVAL_S)


def serve_a2at() -> None:
    """The master agent's A2A-T endpoint: peers ask it about the state it keeps (Task-T), and report what
    they observed (Notification-T). Registered in the Registry Center with its skills."""
    from master_agent import a2a_skills, domain_agents
    from TossiANAF_core import server
    # a number only: Kubernetes injects <SERVICE>_PORT=tcp://ip:port for every Service, and a Service named master-a2a
    # sets exactly MASTER_A2A_PORT (live 2026-10-15: the A2A-T endpoint failed to start on that value)
    port = domain_agents.a2a_port()
    server.serve_skills(os.getenv("AGENT_NAME", "master-agent"), CORE,
                        "MASTER agent of the site (the TossiCore core and the OCUDU RAN agents): keeps every agent's "
                        "facts and the cross-domain view, runs the incident registry and grants the one repair lease; "
                        "answers peers over A2A-T (is a UE's PDU "
                        "session active, which gNB, may I repair now).", a2a_skills.HANDLERS, port,
                        domain_agents.a2a_url(), resolve=domain_agents.resolve)


def loop() -> None:
    status_api.start()   # expose gNB connectivity + expert handoffs + activity to the TossiANAF portal
    import threading as _th
    from master_agent import models_api as _models
    _th.Thread(target=_models.ensure_planner, daemon=True, name="planner-model").start()
    from master_agent import servers_sync    # the servers the NMS keeps: the registry follows them (2026-12-06)
    _th.Thread(target=servers_sync.run, daemon=True, name="servers-sync").start()
    from master_agent import supervisor
    supervisor.start()   # §16: the stacks the operator watches -> agent instances bound to them
    from master_agent import ran_layers
    ran_layers.start()   # the TOSSI RAN layer agents as agents of this TossiANAF (when they are connected)
    from master_agent import smo_bridge
    smo_bridge.start()   # the TOSSI SMO ops agent as an agent of this TossiANAF (when it is connected)
    from master_agent import domain_agents
    domain_agents.start()   # the agents on servers, in the registry through this master (MDO)
    if MODE == "judge":
        import threading
        t = threading.Thread(target=judge_loop, daemon=True, name="judge")
        t.start()
        try:
            serve_a2at()                 # blocks: A2A-T server in the main thread
        except Exception as e:  # noqa: BLE001 — the judge keeps running without the A2A-T endpoint
            print(f"[master] A2A-T endpoint failed: {type(e).__name__}: {e}", flush=True)
        t.join()
        return
    register_self()      # appear in the Registry Center alongside the CP/UPF agents
    print(f"[master] closed-loop MODE={MODE} watching "
          f"{sum(len(d.ontology) for d in DOMAINS)} fault types across "
          f"{[d.name for d in DOMAINS]} every {INTERVAL_S}s")
    while True:
        for d in DOMAINS:
            try:
                step(d)
            except Exception as e:  # noqa: BLE001 — one bad cycle must not kill the watcher
                print(f"[master] cycle error on {d.name}: {e}")
        time.sleep(INTERVAL_S)
