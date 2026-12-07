<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<p align="center">
  <img src="docs/images/tossi_logo.webp" width="96" alt="TOSSI logo">
</p>

<h1 align="center">TOSSI ANAF</h1>

<p align="center">
  The agents of TOSSI ANAF (Autonomous Network Agentic Framework): they deploy, watch and repair TOSSI Core, the RAN, and the O-RAN SMO and Near-RT RIC.
</p>

<p align="center">
  <a href="https://github.com/TOSSI-Foundation/tossi-anaf-orchestration"><b>Orchestration</b></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/TOSSI-Foundation/tossi-anaf-registry">Registry</a>
  &nbsp;·&nbsp;
  <a href="https://tossi.org/docs/">Documentation</a>
  &nbsp;·&nbsp;
  <a href="#build-from-source">Build from source</a>
</p>

## Overview

TOSSI ANAF is the agent framework of TOSSI. This repository holds its agents. Each agent covers one domain (the
TOSSI Core control plane, the UPF, the Kubernetes node, the OCUDU CU and DU, the SMO, the RIC) and runs as an A2A-T
server: it takes Task-T intents, reports progress as Notification-T, and checks each action with Negotiation-T and
Authorization-T before it runs. The agents are built on the A2A-T SDK (`a2a-t-sdk`) and the A2A SDK (`a2a-sdk`).

The agents register their skills in [TOSSI ANAF Registry](https://github.com/TOSSI-Foundation/tossi-anaf-registry).
[TOSSI ANAF Orchestration](https://github.com/TOSSI-Foundation/tossi-anaf-orchestration) turns an operator intent into
a workflow of agent skills (a PSOP) and runs it. On the TOSSI platform, the agents are installed together with the
NMS by `./tossi install` (TOSSI-DEPLOY).

Design rules:

- **Detection is not remediation.** The fault ontology only recognises faults from live evidence. Fixes are data
  (runbooks), not code.
- **Only proven fixes.** A fix runs only when it is an operator's procedure, or a candidate that the agent applied and
  verified. An unknown fault is never guessed: it is escalated to the operator with the evidence.
- **Bounded actions.** Every action passes the guardian (autonomy level, minimum confidence, allowed skills,
  cooldown) and the tool gateway, the single policy decision point for agent actions.
- **Composable skills.** Each stage (for example `diagnose-core`, `remediate`, `verify-core`) is a skill that a
  workflow can call.

## Agents

| Agent | Module | Description |
|---|---|---|
| Master | `src/master_agent` | Closed-loop controller over the core domains: perceive, diagnose (X.733 classification), decide, then repair or hand off to a person. Serves the status and intent API for the dashboard (port 8090). |
| TOSSI Core control plane | `src/tossicore_cp_agent` | KPIs from Prometheus, logs, the MongoDB state and a fault ontology for registration, PFCP, discovery, crash loops, authentication and certificates. |
| TOSSI Core user plane | `src/tossicore_upf_agent` | The BESS UPF: KPIs, a `bessctl` datapath probe, and BESS, GTP-U and PFCP faults. |
| Infrastructure | `src/infra_agent` | The node layer below the core agents: verifies delegated node faults, investigates with `crictl`, kubelet and `journalctl`, repairs one pod at a time and proposes node-wide actions for approval. |
| OCUDU CU and DU | `src/cu_agent`, `src/du_agent` | Perceive the CU and DU from their remote-control JSON metrics, endpoints, logs and pods, and repair their own faults in the `ocudu` namespace. The DU agent also checks the host against the split (hugepages, CPU pinning, radio NIC, PTP). |
| Deploy | `src/deploy_agent` | The `tossi-core` command: idempotent deploy and destroy of TOSSI Core on this host or on a server reached over SSH. Uses no model. |
| SMO deploy | `agents/smo/smo-agent` | Deploys the O-RAN SC SMO (`it/dep`, `smo-install`) and watches it. Uses no model. |
| SMO ops | `agents/smo/smo-ops-agent` | Watches the SMO namespaces and repairs what breaks, within the operator's autonomy level. Uses a model. |
| O1 integration | `agents/smo/o1-agent` | Connects a RAN to the SMO over O1 (NETCONF server and O1 adapter) and checks each hop. Uses no model. |
| Near-RT RIC deploy | `agents/ric/ric-agent` | Deploys the O-RAN SC Near-RT RIC (`ric-plt/ric-dep`, M release) and tells the SMO agent how to reach it. Uses no model. |

The agents in `src/` share one runtime, `src/TossiANAF_core`: the A2A-T server, perception, diagnosis, remediation,
the guardian, the tool gateway and verified learning. Each agent in `agents/` has its own README.

## How it works

1. The master agent runs the loop every interval: perceive (KPIs, logs, events, probes), diagnose, decide.
2. A known fault with a proven or learned fix, allowed by the guardian, is repaired and verified.
3. A risky fault, a new fault or a low-confidence diagnosis is handed to a person with the evidence.
4. When the orchestration is reachable, the master can send the repair intent to it instead. The orchestration
   recalls the matching workflow, such as `workflows/restore_ue_registration.psop.json` or
   `workflows/restore_upf_datapath.psop.json`, and calls the agents' skills over A2A-T.

`ASSURANCE_MODE` selects `auto` (the default), `trigger` (detection only, always send the intent) or `closed-loop`
(always run the loop locally).

## Getting started

### On Kubernetes

The manifests in `deploy/` run the agents in the `tossi-anaf` namespace from one image, `tossi-anaf-agents`. The
environment variable `AGENT_MODULE` selects the agent.

| Manifest | Contents |
|---|---|
| `deploy/k8s.yaml` | Namespace, service account and role in the core namespace, configuration, storage, and the control plane and user plane agents |
| `deploy/k8s-master.yaml` | The master agent |
| `deploy/k8s-infra.yaml` | The infrastructure agent |
| `deploy/k8s-ocudu-agents.yaml` | The CU and DU agents |
| `deploy/k8s-toolgateway.yaml` | The tool gateway |
| `deploy/k8s-upf-observer.yaml` | Read access for the UPF agent to a scaled-out UPF namespace |

`deploy/ocudu/` holds a Helm chart that runs the OCUDU CU and DU as two pods, watched by the CU and DU agents; see
[`deploy/ocudu/README.md`](deploy/ocudu/README.md).

### Run one agent for development

```bash
cp env.example .env       # leave A2AT_LLM_API_KEY blank to use the offline mock model
PYTHONPATH=src python -m tossicore_cp_agent
```

The agent registers in the registry and serves its A2A-T endpoint. The other agents start the same way
(`python -m master_agent`, `infra_agent`, `tossicore_upf_agent`, `cu_agent`, `du_agent`).

### Configuration

The main settings, from `env.example`:

| Variable | Description |
|---|---|
| `A2AT_LLM_PROVIDER`, `A2AT_LLM_MODEL`, `A2AT_LLM_BASE_URL`, `A2AT_LLM_API_KEY` | The model endpoint used by the A2A-T SDK, for example an on-site vLLM server |
| `TOSSICORE_NS`, `PROM_URL`, `KUBECONFIG` | The core namespace, Prometheus, and the cluster (in-cluster service account when unset) |
| `REGISTRY_CENTER_HOST`, `REGISTRY_CENTER_PORT` | The registry |
| `AGENT_ORG`, `AGENT_NAME`, `AGENT_HOST`, `AGENT_PORT`, `AGENT_ADVERTISE_URL` | The agent's identity and address |
| `AGENT_AUTONOMY`, `AGENT_MIN_CONFIDENCE`, `AGENT_ALLOWED_SKILLS`, `AGENT_HUMAN_APPROVAL_SKILLS`, `AGENT_ACTION_COOLDOWN_S` | The guardian |
| `AGENT_LEARN_MODE`, `AGENT_CANDIDATE_MAX_STEPS` | Verified learning, `off` by default |

### Deploy agent

The deploy agent's command is `tossi-core` (`PYTHONPATH=src python -m deploy_agent` from a checkout):

```bash
sudo tossi-core                      # deploy TOSSI Core with the defaults
tossi-core plan                      # what a deploy would do (changes nothing)
tossi-core status                    # what is deployed
sudo tossi-core destroy              # remove TOSSI Core
tossi-core targets                   # this host and the servers the agents reach
```

`--target <server>` runs a command on another server. `--json` gives output for the NMS.

## Build from source

The agents need Python 3.12 (the image base). Build the agents' image from the repository root:

```bash
docker build -f deploy/Dockerfile -t tossi-anaf-agents:0.1 .
```

The image installs the A2A SDK, the A2A-T SDK, `workflow-exec-engine` and the agents' dependencies, adds `kubectl`,
and adds the TOSSI ANAF Task-T scenarios to the A2A-T SDK (`deploy/inject_taskt.py`).

`deploy/bundle.sh <release folder>` writes the TOSSI ANAF part of a release bundle: the deploy agent package and the
agents' image, and the registry and orchestration images when their sources are given.

Run the tests, each file in its own process:

```bash
tests/run_all.sh
```

## Project layout

```text
src/
  TossiANAF_core/       shared runtime of the agents
  common/               registry client, A2A adapter, mock model, logging
  master_agent/         master agent
  tossicore_cp_agent/   TOSSI Core control plane agent
  tossicore_upf_agent/  TOSSI Core user plane agent
  infra_agent/          infrastructure agent
  cu_agent/ du_agent/   OCUDU CU and DU agents
  deploy_agent/         the tossi-core deploy agent
agents/
  smo/                  SMO deploy, SMO ops and O1 integration agents
  ric/                  Near-RT RIC deploy agent
deploy/                 image, Kubernetes manifests, release bundle, OCUDU chart and images
workflows/              PSOP workflows
tests/                  tests, fixtures and benchmarks
```

## License

Licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)). Files written by the TOSSI Foundation carry
its copyright line. Some files come from other projects and keep their own notices; they are listed in
[NOTICE](NOTICE). The OCUDU Dockerfile is under BSD-3-Clause-Open-MPI (see
[LICENSES/BSD-3-Clause-Open-MPI.txt](LICENSES/BSD-3-Clause-Open-MPI.txt)). Container images built from
`deploy/ocudu/images/` contain third-party software under its own licence, including srsRAN_4G (AGPL-3.0) in the
srsue image.

## References

| Project | Use in this repository | Licence |
|---|---|---|
| [A2A-T SDK](https://github.com/project-openan/a2a-t-sdk-python) (`a2a-t-sdk`, OpenAN) | A2A-T server, Task-T, Notification-T, Negotiation-T and Authorization-T | Apache-2.0 |
| [A2A Python SDK](https://github.com/a2aproject/a2a-python) (`a2a-sdk`) | A2A server and types under the A2A-T SDK | Apache-2.0 |
| `workflow-exec-engine` (OpenAN) | Workflow engine installed in the agents' image | Apache-2.0 |
| [TOSSI ANAF Registry](https://github.com/TOSSI-Foundation/tossi-anaf-registry) | Agent registration and discovery | Apache-2.0 |
| [TOSSI ANAF Orchestration](https://github.com/TOSSI-Foundation/tossi-anaf-orchestration) | Intents and PSOP workflows across the agents | Apache-2.0 |
| [TOSSI Core](https://github.com/TOSSI-Foundation/TOSSI-CORE) | The 5G core the core agents deploy and watch | Apache-2.0 |
| [Kubernetes Python client](https://github.com/kubernetes-client/python) | Access to the cluster | Apache-2.0 |
| [O-RAN SC ric-dep](https://github.com/o-ran-sc/ric-plt-ric-dep) | Near-RT RIC installed by the RIC agent; xApp chart templates, a patch and a test recipe | Apache-2.0 |
| [O-RAN SC it/dep](https://github.com/o-ran-sc/it-dep) | SMO installed by the SMO agent; patches and test fixtures | Apache-2.0 |
| [OCUDU-RAN](https://github.com/TOSSI-Foundation/OCUDU-RAN) | CU and DU watched by the OCUDU agents; `deploy/ocudu/images/ocudu/Dockerfile` is derived from it | BSD-3-Clause-Open-MPI |
| [srsRAN_4G](https://github.com/srsran/srsRAN_4G) | srsUE in the optional `srsue` test image | AGPL-3.0 |
| ITU-T X.733 | Alarm classification of the detected faults | Specification |
| 3GPP TS 29.244 | PFCP, used in the UPF fault ontology | Specification |
