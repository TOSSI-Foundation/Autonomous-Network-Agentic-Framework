<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# tossi-anaf-agents — the Tossi ANAF autonomous agents: master, infra, TossiCore core (cp, upf) and RAN (cu, du)

Product-grade telecom domain agents that make an **TossiCore 5G core** self-operating under
Tossi ANAF. Built on the `a2a-t-sdk` — Task-T intents in, Notification-T progress
out, Negotiation-T + Authorization-T guardrails, discoverable via the Registry Center and
composable by the Orchestration Center's PSOP workflows.

## Design principles
- **Detection ≠ remediation.** The ontology only *recognises* faults from live evidence.
  Fixes are **data** (`runbooks.py`), not code assumptions.
- **Only proven fixes.** A runbook is added only when it is an operator's trusted procedure
  or a candidate the agent applied and **verified** worked. Unverified fixes are never saved,
  and the agent **never auto-guesses** — it escalates to the NOC with full context.
- **Bounded actions, autonomous decisions.** Actuation is a small set of vetted primitives;
  the autonomy is in perceive → diagnose → decide → gate → verify → learn.
- **Composable.** Each stage is a skill (`diagnose-core`, `remediate`, `verify-core`) the
  Orchestration Center sequences into a ladder — reusable across workflows and agents.

## Layout
```
src/
  common/                 # reused a2a-t-sdk sample libs (registry_client, mock_llm, a2a_adapter, ...)
  tossicore_cp_agent/
    tools.py              # sensory+motor over the live cluster (k8s client / prom / mongo), audited
    kpi.py signals.py     # perception (KPI library + full evidence snapshot)
    ontology.py           # fault DETECTION only (recognition, no fix binding)
    diagnosis.py          # root-cause engine (ontology + LLM disambiguation)
    runbooks.py           # PROVEN remediation procedures (operator ops + verified learning)
    remediation.py        # engine: apply proven runbook, gated + verified, else escalate
    guardian.py           # Negotiation-T feasibility + Authorization-T policy
    a2at_gates.py         # emits the guardian decisions via the SDK's Negotiation-T/Authorization-T
    memory.py handoff.py  # verified learning (skill-hub) + expert-handoff packet
    skills/               # diagnose-core / remediate / verify-core (PSOP-composable)
    constants_data.py     # Agent Card (4 extensions) + Task-T slot schema
    server_flow.py server_main.py   # A2A-T server + self-registration
workflows/                # PSOP workflows (restore_ue_registration ladder)
```

## Run (dev)
```bash
cd a2a-t-sample/tossi-anaf-agents
cp ../env.example .env          # leave A2AT_LLM_API_KEY blank for offline mock; set base_url for vLLM
PYTHONPATH=src python -m tossicore_cp_agent.server_main
```
It registers into the Registry Center and serves the A2A-T endpoint. Drive it via the
Orchestration Center using `workflows/restore_ue_registration.psop.json`, or standalone by
sending a Task-T `remediate` intent.

## Config (env)
- `A2AT_LLM_BASE_URL` / `A2AT_LLM_MODEL` / `A2AT_LLM_API_KEY` — point at on-prem vLLM (blank key = offline mock)
- `TOSSICORE_NS` (default `aether-5gc`), `PROM_URL`, `REGISTRY_CENTER_HOST/PORT`
- `AGENT_ORG` / `AGENT_NAME` / `AGENT_ADVERTISE_URL`
- Guardian: `AGENT_AUTONOMY` (L2/L3/L4), `AGENT_MIN_CONFIDENCE`, `AGENT_ALLOWED_SKILLS`,
  `AGENT_HUMAN_APPROVAL_SKILLS`, `AGENT_ACTION_COOLDOWN_S`

## Status
- `tossicore_cp_agent`: control-plane operator — detection for F1/F2/F5/F6/E2; **one proven
  runbook so far (F1, operator-proven)**. Others escalate until an operator runbook is added
  or one is learned + verified.
- `tossicore_upf_agent`: user-plane (BESS/datapath) — to follow, seeded from verified `af_packet`
  proofs.

## License
Apache-2.0 (`LICENSE`), © 2026 TOSSI Foundation, for the files the TOSSI Foundation wrote (they carry its
copyright line). A few files come from other projects and keep their own notices; they are listed in
[NOTICE](NOTICE). The A2A-T SDK and its workflow engine (`workflow-exec-engine`) are installed as libraries,
like every other dependency.