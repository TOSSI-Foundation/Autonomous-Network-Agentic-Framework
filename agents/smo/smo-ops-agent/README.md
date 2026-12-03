<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# TOSSI SMO ops agent

Watches the O-RAN SC SMO that the [SMO deploy agent](../smo-agent) installed, and fixes what breaks. **It uses an LLM** (the
deploy agent does not): the fixed rules answer what is known, the model investigates what is not, and a person decides
anything the agent does not already know how to fix. Only the namespaces `onap`, `nonrtric` and `smo` are ever looked at or touched.

## What it does with an issue

Every 30 s it reads the pods and opens one **incident** per (workload, cause). Causes are the kubelet's own words
(`perceive.py`): dead pods (phase Failed), image pull, crash loop, OOMKilled, config error, unschedulable, not ready,
stuck terminating, state unknown.

**An issue is found, the model debugs it, and if it finds the fix the autonomy level decides.**

1. The rules answer what they already know (`catalogue.py`, or a fix learned earlier).
2. Everything else the **model debugs**, the way the unified dashboard's fault-fix agent does: it reads events, `describe`, logs,
   the workload's spec and the node's disk, and calls the change it wants (`investigate.py`).
3. The model **found** the fix when its change is a typed action, backed by quotes that really are in what the cluster returned
   (checked word for word), made after the logs were read when the change needs them. Then:

| Autonomy | A fix that was found | No fix found |
|---|---|---|
| L0 | (no model) the issue is shown | shown |
| L1 | shown as a proposal; nothing is changed | the operator is asked |
| L2 | a notice; it runs when the operator approves | the operator is asked |
| L3 | a notice with a 10-minute countdown (*Apply now* / *Hold*); unanswered, the agent applies it | the operator is asked |

Never on a countdown, at any level: removing dead pods (always approved by a person) and any workload with a data volume.
After a change the model gets the result, checks the workload again, tries another fix if the first did not hold (at most 2
changes of a workload per hour) and concludes with what a person must still do (e.g. a chart value Helm would reset).

Live check on this SMO (L3, one scan, nothing changed): for the evicted `onap-policy-clamp-ac-pf-ppnt` pods the model read
the pod, its spec and logs, quoted `Usage of EmptyDir volume "logs" exceeds the limit "500Mi".` and `SizeLimit: 500Mi`, and asked to
raise the `logs` limit to 1Gi: a notice with a 10-minute countdown.

**Running is not answering** (`probes.py`): every Service of the three namespaces with pods behind it is called from the node
each scan, on its ClusterIP: an HTTP GET of the component's health path (checked against this SMO: 21 components plus the A1
simulators), a TCP connect on every other port. Any HTTP answer below 500 counts (an ONAP 401 too: it answered). A component is
`api-down` only when none of its ports answers 3 times in a row while its pods are ready (a debug port that nothing listens on is
not a fault). Live: 69 ports, 65 answer; the two TEIV adapters answer on none (they log `UnknownHostException:
focom-cluster-control-plane`), which the pod state could never show.

**Evidence before action** (`investigate.py` `REQUIRED`, the dashboard's mustCall): per cause, what the model must have read before it
may change anything or conclude, e.g. a crash loop needs events, logs and the spec; a dead component API needs an API call or a
TCP check, the Service's endpoints and the logs. The same call with the same arguments a third time is refused. The model reaches
the SMO with `smo_api_get` (GET only, on a Service's own port), `tcp_check`, `service_endpoints` and `probe_status`. With
`TOSSI_OPS_SMO_LOGINS=1` the GET to ACM, SDNC, Policy API and PAP is sent with the login from the chart's own Secret in `onap`
(the dashboard's platformAuth list); the login is never shown to the model. Off by default.

**A fix that was found** also means the model does not itself say a person must fix the cause (a restart for a configuration
fault would only churn). Every change tool reports what it led to (`VERDICT: n of m pods ready`, or NOT recovered), and a change
the model says worked counts as resolved only after it has stayed clear for `settle_s`. A raised emptyDir limit can be undone
(`POST .../incidents/<id>/revert`, the page's *Undo this change*), unless somebody changed the limit since.

**rApps** (`rapps.py`, a port of the dashboard's footprint): for each rApp the rApp Manager knows, what the rApp Manager, ACM
(the `clampacm` rows, read with a fixed SELECT in the policy-postgres pod), Helm and the SME (Kong, CAPIF) hold for it, and the
verdict: in-use, leftovers, orphaned or clean. Leftovers (a deploy that never finished, an ACM row stuck in DEPLOYING/UNDEPLOYING
with FAILED/TIMEOUT, SME registrations that make the next deploy fail with 502 "Unable to deploy SME") and stuck ACM rows that no
rApp owns become incidents (checked every ~2 min); the model debugs them with `rapp_list`, `rapp_footprint`, `acm_instances` and
`rapp_logs`, and clears them with `clear_rapp_leftovers` / `release_acm_instance`. Never the instance serving a running rApp, never
the platform's own SME registrations, never an UNDEPLOY for a row whose Helm release is gone (ACM would wedge). ACM changes need
the ACM login (`TOSSI_OPS_SMO_LOGINS=1`). This SMO has no ChartMuseum, so charts are not looked at.

The only changes it can make (`actions.py`): remove the dead pods of one workload, delete one live pod a controller recreates,
rollout-restart one Deployment or StatefulSet, raise (never lower, at most 4Gi) one emptyDir limit, clear an rApp's leftovers, remove a stuck ACM instance nobody owns. Guards, checked against the live cluster at the moment of the change: the logs were
read first; no pod that mounts a PersistentVolumeClaim without the operator's approval; at most 2 fixes of a workload per hour and
15 min apart; never a DaemonSet, a Job, a lone pod, helm uninstall, a PVC/PV/namespace/Secret/ConfigMap.

## Autonomy and the kill switch

Default **L1** (only watches, debugs and proposes; raise it on the NMS page). See the table above for L0-L3. The kill switch stops every change. Set on the NMS page or
`POST /api/smo-ops/governance`. Every step is in the audit log (`audit.jsonl`).

## Not in the deploy agent's way (`gate.py`)

The deploy agent heals a first deployment itself (clean-up and install again), and a person may be choosing *Keep* or *Reinstall*.
So the ops agent **acts only when** the deploy agent is idle and the SMO was fully up before (`healthy_once`) or was kept as it is
(`accepted`), and no deploy job ended in the last 5 minutes. While a deploy, reinstall or stop runs, or the first deployment is
unsettled, it opens no incident, says nothing and its countdowns do not run. It reads `/var/lib/tossi/smo-agent/state.json`; the
deploy agent holds an exclusive flock on `.../lock` for every job, and the ops agent holds the same lock for every change, so the
two never run at once (a deploy asked for at that moment is refused with "another deploy is running"). An SMO the deploy agent
did not install is only watched (`TOSSI_OPS_ADOPT=1` to act on it).

## The model

Its own connection, like the other TOSSI agents: `POST /api/smo-ops/llm {base_url, model, api_key}`
(the NMS page; the key is kept 0600 and never returned), else `TOSSI_OPS_LLM_URL` + `TOSSI_OPS_LLM_MODEL` (+ `TOSSI_OPS_LLM_KEY`) in the environment, else the NMS **AI model page** model (the Secret named by
`TOSSI_AI_MODELS=<context>/<namespace>/<secret>`). Any OpenAI-compatible server (vLLM, Ollama, llama.cpp, ...), as the Tossi ANAF agents and the NMS AI model page use.
A circuit breaker stops asking a model that does not answer; the rules keep working without one.

## Run

    sudo ./start.sh                     # systemd service; token in ~/.local/state/tossi-smo-ops/token
    python3 -m unittest discover -s tests -t .      # no cluster needed: a fake kubectl and a fake deploy-agent folder

Settings (environment): `TOSSI_OPS_ADDR` 127.0.0.1:8101, `TOSSI_OPS_TOKEN` (required), `TOSSI_OPS_VAR`, `TOSSI_SMO_VAR` (the
deploy agent's), `TOSSI_OPS_AUTONOMY` L1, `TOSSI_OPS_GRACE_S` 600, `TOSSI_OPS_SCAN_S` 30, `TOSSI_OPS_YOUNG_S` 300,
`TOSSI_OPS_SETTLE_S` 120, `TOSSI_OPS_COOLDOWN_S` 900, `TOSSI_OPS_MAX_ATTEMPTS` 2, `TOSSI_OPS_DEPLOY_QUIET_S` 300,
`TOSSI_OPS_KUBECONFIG`, `TOSSI_OPS_ADOPT`, `TOSSI_AI_MODELS`. API: see `smo_ops_agent/api.py`.
