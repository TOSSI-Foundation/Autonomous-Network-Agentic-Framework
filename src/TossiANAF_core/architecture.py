# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""architecture.py — the agentic system's structure and names, in one place (operator decision 2026-11-19).

FINAL STRUCTURE (operator 2026-11-19): ONE Multi-Domain Orchestrator (MDO) on top, ONE Multi-Agent Orchestrator (MAO)
per domain under it (Core MAO and Cloud MAO run inside the master's process; the RAN MAO is the RAN team's RAN
supervisor), the specialist agents under each MAO, and ONE set of shared services under everyone (a fault can cross
domains — the UPF's route to a gNB is Core and RAN — so the lock, the model pool, the registry, the gateway and the
audit are never per domain). The MDO decides WHAT; a domain's MAO decides WHO inside its domain; nothing changes
without the one lock and the Action Gateway. The names below come from the standards so others can reuse them:

  * Multi-Domain Orchestrator (MDO): the NETWORK job — what must hold end to end across domains. Its parts: the
    Intent Management Function (TM Forum IG1253 / TMF921, 3GPP TS 28.312), the Cross-Domain Agent (NGMN: root cause
    across domains, incidents, the decision), the Service Orchestrator (core-RAN stitching) and the Network Inventory.
  * Multi-Agent Orchestrator (MAO): the AGENT-TEAM job — who does each piece, and how safely. Its parts: the Agent
    Registry, the Action Coordinator (one agent acts on an object or a problem at a time), the AI Gateway (model
    time), the Agent Manager (which agent runs where), the Action Gateway (the only door to change the network) and
    the Audit Trail.
  * Agent tiers (NGMN, 2026): the Cross-Domain Agent -> Domain Agents (Core, RAN, Cloud, SMO) -> Specialist Agents.

Nothing here changes behaviour: it maps every named component to the modules and endpoints that already do its job,
so pages, reports and diagrams say one name for one thing, and the later code rename has a map to follow."""

MDO, MAO, SHARED, PLATFORM = "mdo", "mao", "shared", "platform"
LAYER_NAME = {MDO: "Multi-Domain Orchestrator", MAO: "Multi-Agent Orchestrator", SHARED: "Shared services",
              PLATFORM: "Platform"}
MAO_OF = {"core": "Core MAO", "ran": "RAN MAO", "cloud": "Cloud MAO", "smo": "SMO MAO"}
# what each orchestrator handles, in one line (the NMS shows it under each name)
LAYER_HANDLES = {MDO: "every domain: Core, RAN, Cloud and SMO, end to end; it decides what must be done",
                 MAO: "the agents of one domain: who does it there", SHARED: "every agent and every MAO"}

# component id -> what it is called, where it sits, what it does, the standard its name comes from, and today's code
COMPONENTS: dict[str, dict] = {
    "intent-management-function": {
        "name": "Intent Management Function", "short": "IMF", "in": MDO,
        "job": "turns an operator's goal into planned steps, checks it can be met, and reports how it stands",
        "standard": "TM Forum IG1253 / TMF921; 3GPP TS 28.312",
        "today": ["master_agent/understand.py", "tossi-anaf-orchestration"],
        "endpoints": ["POST /api/v1/agents/intent", "GET /api/v1/agents/intents", "GET /api/v1/agents/intent-readings",
                      "/tmf-api/intentManagement/v5/intent"]},
    "cross-domain-agent": {
        "name": "Cross-Domain Agent", "in": MDO,
        "job": "joins every agent's facts, finds the one root cause across domains, opens incidents, decides the repair",
        "standard": "NGMN Agentic AI for Autonomous Networks (2026); ETSI ZSM E2E service management",
        "today": ["master_agent/watcher.py", "master_agent/judge.py", "master_agent/incidents.py",
                  "TossiANAF_core/causality.py"],
        "endpoints": ["GET /api/v1/agents/judge", "GET /api/v1/agents/incidents", "GET /api/v1/agents/problems",
                      "GET /api/v1/agents/diagnosis"]},
    "service-orchestrator": {
        "name": "Service Orchestrator", "short": "SO", "in": MDO,
        "job": "stitches one end-to-end service across domains: a gNB matched to its core (PLMN, TAC, slice, N3 route)",
        "standard": "ONAP SO; ETSI NFV; MEF LSO",
        "today": ["deploy_agent/ranlink.py"],
        "endpoints": ["/api/deploy/links"]},
    "network-inventory": {
        "name": "Network Inventory", "in": MDO,
        "job": "what runs where: NF instances, servers, deployments and the stack combinations that delivered service",
        "standard": "TM Forum TMF639 Resource Inventory",
        "today": ["master_agent/inventory.py", "master_agent/servers_api.py", "master_agent/known_good.py"],
        "endpoints": ["GET /api/v1/agents/inventory", "GET /api/v1/agents/servers", "GET /api/v1/agents/known-good"]},
    "agent-registry": {
        "name": "Agent Registry", "in": SHARED,
        "job": "every agent's card (name, skills, address); agents find each other by name",
        "standard": "3GPP TR 23.801-01 agent registration and discovery; TM Forum IG1253D; LFN A2A-T",
        "today": ["tossi-anaf-registry", "TossiANAF_core/registry_keep.py"],
        "endpoints": []},
    "action-coordinator": {
        "name": "Action Coordinator", "in": SHARED,
        "job": "lets only one agent act on an object, or on a problem, at a time, and frees it if that agent stops",
        "standard": "3GPP SON coordination function (TS 32.522); A2A-T Negotiation-T",
        "today": ["master_agent/incidents.py (leases)", "master_agent/ran_handoff.py"],
        "endpoints": ["POST /api/v1/agents/lease"]},
    "ai-gateway": {
        "name": "AI Gateway", "in": SHARED,
        "job": "the agents' governed door to the AI models: model time shared out, the outage first",
        "standard": "industry AI gateway",
        "today": ["master_agent/llm_budget.py", "master_agent/llm_proxy.py", "master_agent/models_api.py"],
        "endpoints": ["POST /api/v1/agents/model-slot", "GET /api/v1/agents/models", "/api/v1/agents/llm/v1/*"]},
    "agent-manager": {
        "name": "Agent Manager", "in": SHARED,
        "job": "decides which agents run and where: binds each agent to the server and stack it watches, starts, "
               "stops and updates them",
        "standard": "3GPP SA5 Rel-20 management of AI agents; NGMN agent lifecycle management",
        "today": ["master_agent/supervisor.py", "TossiANAF_core/fleet.py", "TossiANAF_core/handover.py"],
        "endpoints": ["GET /api/v1/agents/fleet"]},
    "action-gateway": {
        "name": "Action Gateway", "in": SHARED,
        "job": "the only door to change the network: typed tools, confidence and token checked, every call audited",
        "standard": "policy enforcement point (NIST SP 800-207); industry agent gateway",
        "today": ["toolgateway", "TossiANAF_core/toolgateway_service.py", "TossiANAF_core/toolgateway.py",
                  "TossiANAF_core/toolbox.py"],
        "endpoints": []},
    "audit-trail": {
        "name": "Audit Trail", "in": SHARED,
        "job": "every step and every change, who made it, why, and what happened",
        "standard": "NGMN agentic audit",
        "today": ["master_agent/journal.py", "master_agent/change_records.py", "audit.jsonl"],
        "endpoints": ["GET /api/v1/agents/changes", "GET /api/v1/agents/change-records", "GET /api/v1/agents/activity"]},
    "experience-store": {
        "name": "Experience Store", "in": SHARED,
        "job": "fixes that worked, scored +1 / -1, and every closed incident kept as a replayable case",
        "standard": "ETSI ENI (experiential networked intelligence)",
        "today": ["TossiANAF_core/memory.py", "TossiANAF_core/vecstore.py", "master_agent/cases.py"],
        "endpoints": ["GET /api/v1/agents/learned", "GET /api/v1/agents/cases"]},
    "knowledge-base": {
        "name": "Knowledge Base", "in": SHARED, "brand": "TOSSI KB",
        "job": "3GPP, O-RAN and FAPI specifications and the code that implements them, cited in every diagnosis",
        "standard": "ETSI ENI Knowledge Management",
        "today": ["TossiANAF_core/knowledge.py", "master_agent/kb_api.py"],
        "endpoints": ["GET /api/v1/agents/kb"]},
    "telemetry-and-analytics": {
        "name": "Telemetry & Analytics", "in": SHARED,
        "job": "metrics, logs and NWDAF analytics the agents read",
        "standard": "ONAP DCAE; 3GPP MDA (TS 28.104)",
        "today": ["TossiANAF_core/metrics.py", "TossiANAF_core/livelog.py", "TossiANAF_core/nwdaf.py"],
        "endpoints": ["/metrics", "GET /api/v1/agents/kpis"]},
    "deployment-agent": {
        "name": "Deployment Agent", "in": PLATFORM,
        "job": "installs TOSSI Core (Core Deployment Agent) and TOSSI RAN stacks (RAN Deployment Agent)",
        "standard": "—",
        "today": ["deploy_agent/", "TOSSI-DEPLOY/ran/tossi-ran-helm/agent/ran_agent.py"],
        "endpoints": ["/api/deploy/*"]},
    "tossi-installer": {
        "name": "TOSSI Installer", "in": PLATFORM,
        "job": "./tossi install: Kubernetes, the TOSSI NMS, the agents and the RAN services in one command",
        "standard": "—", "today": ["TOSSI-DEPLOY/tossi"], "endpoints": []},
}

ORCHESTRATOR, DOMAIN, SPECIALIST, DEPLOYMENT, OTHER = "orchestrator", "domain", "specialist", "deployment", "other"
CORE, RAN, CLOUD, SMO, E2E = "core", "ran", "cloud", "smo", "e2e"
DOMAINS = (CORE, RAN, CLOUD, SMO)
DOMAIN_TITLE = {CORE: "Core", RAN: "RAN", CLOUD: "Cloud", SMO: "SMO"}
# who plays each domain's MAO today: the RAN team's RAN supervisor for the RAN (when it runs); for the Core and the Cloud a
# thin role inside the master's process (no pod of its own yet). With no RAN supervisor running, the RAN MAO is that role
# too.
MAO_TODAY = {CORE: "inside the MDO", RAN: "ran-supervisor-agent", CLOUD: "inside the MDO", SMO: "inside the MDO"}

_SPECIALIST = (("tossicore-cp-agent", CORE, "CP Agent"), ("tossicore-upf-agent", CORE, "UP Agent"),
               ("cu-agent", RAN, "CU Agent"), ("du-agent", RAN, "DU Agent"), ("ru-agent", RAN, "RU Agent"),
               ("smo-ops-agent", SMO, "SMO Ops Agent"))


def tier_of(agent: str) -> dict:
    """Which tier and domain an agent belongs to, and its role's name: {"tier", "domain", "role"}. Fleet instances
    carry a suffix ("infra-agent-192-168-1-113", "tossicore-cp-agent@five"); the RAN team's layer agents are
    "ran-<layer>-agent", their supervisor (the RAN MAO) "ran-supervisor-agent"."""
    a = str(agent or "").strip().lower()
    if a in ("master", "master-agent"):
        return {"tier": "mdo", "domain": E2E, "role": "MDO"}
    if a.startswith("infra-agent"):
        return {"tier": SPECIALIST, "domain": CLOUD, "role": "Infra Agent"}
    if a in ("deploy-agent", "ran-deploy-agent", "deployment-agent") or a.startswith(("deploy-agent", "ran-deploy-agent")):
        return {"tier": DEPLOYMENT, "domain": PLATFORM,
                "role": "RAN Deployment Agent" if a.startswith("ran-") else "Core Deployment Agent"}
    # one RAN stack's agent (2026-12-07), any instance ("ran-layers-agent-192-168-1-113"): not one of the layer agents
    if a == "ran-layers-agent" or a.startswith(("ran-layers-agent-", "ran-layers-agent@")):
        return {"tier": SPECIALIST, "domain": RAN, "role": "RAN layers agent"}
    if a.startswith("ran-") and a.endswith("-agent"):
        layer = a[len("ran-"):-len("-agent")]
        if layer in ("supervisor", "all"):
            return {"tier": "mao", "domain": RAN, "role": "RAN MAO"}
        return {"tier": SPECIALIST, "domain": RAN, "role": f"{layer.upper() if len(layer) <= 4 else layer.title()} Agent"}
    for prefix, dom, role in _SPECIALIST:
        if a == prefix or a.startswith((prefix + "-", prefix + "@")):
            return {"tier": SPECIALIST, "domain": dom, "role": role}
    return {"tier": OTHER, "domain": OTHER, "role": agent}


def domains(agents, failing_by_agent: dict[str, int] | None = None, facts_by_agent: dict[str, int] | None = None,
            open_incidents: list[dict] | None = None, reporting: set[str] | None = None,
            leases: list[dict] | None = None) -> dict:
    """The domain layer as it stands: per domain, its MAO (who plays it today), its agents, how many of them report,
    how many of their facts fail, the open incidents whose owner is in it and the locks its agents hold now. An incident
    whose owner sits in no domain (the MDO's own cross-domain roots) counts under "e2e"."""
    failing_by_agent, facts_by_agent = failing_by_agent or {}, facts_by_agent or {}
    agents = sorted(set(agents or ()))
    sup = "ran-supervisor-agent" in agents
    out = {d: {"title": DOMAIN_TITLE[d], "mao": MAO_OF[d],
               "played_by": "ran-supervisor-agent" if d == RAN and sup else "inside the MDO",
               "agents": [], "reporting": 0, "facts": 0, "failing": 0, "incidents": [], "held": []} for d in DOMAINS}
    for a in agents:
        t = tier_of(a)
        if t["domain"] not in out or t["tier"] == "mao":
            continue
        d = out[t["domain"]]
        d["agents"].append({"agent": a, "role": t["role"]})
        d["reporting"] += int(reporting is None or a in reporting)
        d["facts"] += int(facts_by_agent.get(a) or 0)
        d["failing"] += int(failing_by_agent.get(a) or 0)
    e2e = []
    for inc in open_incidents or []:
        dom = tier_of(inc.get("agent") or "")["domain"]
        row = {k: inc.get(k) for k in ("id", "root", "agent", "status", "opened", "title")}
        (out[dom]["incidents"] if dom in out else e2e).append(row)
    for le in leases or []:
        dom = tier_of(le.get("holder") or "")["domain"]
        if dom in out:
            out[dom]["held"].append({k: le.get(k) for k in ("holder", "root", "fault", "since")})
    return {**out, E2E: {"title": "End to end", "incidents": e2e}}


def components(layer: str | None = None) -> dict:
    """The named components, all or one layer's (mdo, mao, shared, platform)."""
    return {k: v for k, v in COMPONENTS.items() if layer is None or v["in"] == layer}
