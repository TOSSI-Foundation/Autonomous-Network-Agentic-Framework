<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# TOSSI Near-RT RIC deploy agent

Deploys the O-RAN SC **Near-RT RIC** (`ric-plt/ric-dep`, **m-release**, pinned to one commit; the N release of the Near-RT RIC does
not exist, N reuses M) on **this server or on any server the TOSSI agents reach**, and keeps it honest. No LLM: the steps, the checks
and the scripts are fixed, so the same input always does the same thing. It is the sibling of `smo-agent/` and follows its rules. It
also tells the SMO deploy agent how to reach each RIC (`GET /api/ric/registration`), so the SMO agent can put it into the Policy
Management Service's configuration.

## Which server

The RIC can go on **this server** or on **another server the TOSSI agents reach over SSH** (added once on the NMS Servers page), the
way the core's deploy agent and the SMO agent do it: the list comes from the Tossi ANAF master (`GET {master}/api/v1/agents/servers/targets`,
Bearer = the agents' token), and the agents' own key (`/var/lib/tossi-anaf/ssh/id_ed25519` and its `known_hosts`) reaches them.
**Nothing has to be on that server first**: not ric-dep, not Helm, not kubectl, not even Kubernetes. Without a master (a lab), the
servers are those in `servers.json` in the state folder: `{"servers": [{"name": "edge1", "address": "192.168.1.130", "user": "root",
"port": 22}]}`. A name, an address or a user that could be an ssh option or a shell word is dropped. A user other than root needs
passwordless sudo (`sudo -n bash`: it fails at once, it never waits for a password).

- **Every command runs on the chosen server, through one runner** (`runner.Runner` here, `runner.RemoteRunner` over SSH): kubectl,
  helm, the `git clone` of ric-dep, `git apply` of the patch, the recipe and the patch files (written with `cat`/`base64` through the
  same runner, `fs.CommandFs`), the chart repository and `bin/install`, the HTTP checks of the RIC, the clean-up. Over SSH the script
  goes on stdin into a private temp file that is removed when it ends and runs with stdin from `/dev/null` (a command that reads stdin
  cannot swallow the rest; nothing secret is ever in `ps`); a prelude sets `HOME=/root`, `PATH`, and finds the cluster's admin
  kubeconfig on that server (`/root/.kube/config`, `/etc/kubernetes/admin.conf`, RKE2, K3s). ssh's own failures (exit 255) are said
  in ssh's words; a timeout says on which server.
- The only files the agent keeps **on its own server** are its state: `state.json` per server (`targets/<name>/state.json`; this
  server keeps `state.json`), the jobs, the selected server, `servers.json`.
- **One job at a time**, whichever server it is for; a job stays about the server it was started for even if another one is selected
  meanwhile. A watcher looks at every server that has a RIC of this agent's.
- Every API call takes `target` (query or body), else the selected server (`POST /targets`). `GET /servers` is a **read-only look** at
  every server before one is chosen: `empty` (no Kubernetes: the deploy can install it if asked; recommended, a server of its own),
  `cluster` (nothing else on it: recommended), `shared` (it runs other things: allowed, checked, the page says what is shared),
  `has-ric` (a Near-RT RIC, or a RIC's cluster roles / webhook / ingress class, that this agent did not install: never taken over),
  `has-parts` (Kubernetes parts but no working cluster: the installer would purge them, so it never runs), `no-sudo`, `unreachable`,
  or `ours`.
- **Kubernetes** on a bare server is opt-in (`install_kubernetes`): it/dep's `tools/setup_k8s/scripts/setup_k8s.sh`, cloned to that
  server at a pinned commit, Kubernetes **1.32.8** (containerd, kubeadm, Calico). It turns swap off for good and edits `/etc/fstab`
  and sysctl; it runs only as root, only where none of kubeadm, kubelet, kubectl, containerd, crictl, docker, `/etc/kubernetes`,
  `/var/lib/kubelet`, `/var/lib/etcd`, `/etc/containerd` exists, and only after "Nothing for apt autoremove to remove" (the script
  runs `apt-get autoremove`). ric-dep's own `bin/install_k8s_and_helm.sh` (Kubernetes 1.28; it purges what it finds) is **never** run.
- **The SMO is a setting, never assumed**: `TOSSI_RIC_SMO_URL` (reported in the status; the PMS link is made by the SMO agent from the
  registration, which gives both the in-cluster and the external A1 address).

**A cluster that is already there** (all read-only; a failing check changes nothing): cluster-admin rights; no node under pressure;
DNS running; at least 20 free pod slots; the RIC's NodePorts (Kong 32180/32543, o1mediator 30830, e2term 32222) not held by another
service; `ricplt`, `ricinfra`, `ricxapp` absent or ours; no IngressClass `ric-kong`, cluster role (`r4-infrastructure-kong`,
`r4-infrastructure-prometheus-server`, `r4-infrastructure-prometheus-alertmanager`, `svcacct-ricplt-appmgr-ricxapp-access`,
`svcacct-ricplt-appmgr-ricxapp-getappconfig`), binding or webhook (`r4-infrastructure-kong-validations`) of someone else's; the
registry its images come from (Docker Hub only: `registry-1.docker.io`) and every one of the 18 images on our hub (the check that blocks until the
admin team has pushed them: see "Images from our Docker Hub"); CPU, memory, disk. The numbers come from a **live** M-release RIC (2026-11-20): 14 pods, 19 containers, about 0.7 GiB working set, no resource
requests at all, about 1.2 GB of images; so the defaults are 2 CPUs, 2 GB, 20 pod slots, 10 GB of disk. The Kong CRDs
(`*.configuration.konghq.com`) are **shared** with the SMO's Kong (the same chart): never a block, never changed or deleted. The report
(and the deploy's log) says what the RIC adds, what it shares and what it leaves alone. The SMO's fixed NodePorts (30091-30095, 30205,
30266, 30267, 30417, 30490, 30493, 31575, 32001, 32080, 32081) are refused as the RIC's own Kong ports.

**A RIC that this agent did not install** (for example one installed by hand): `has-ric`, never adopted, never cleaned up, never
stopped or reinstalled; a deploy over it stops at the check and changes nothing. Remove it yourself (or have it removed) first.

## Never on a RAN server

The SMO and the RIC may share a server. **The RAN never shares a server with the RIC, nor with the SMO.** Every check and every survey
looks for the RAN first, read-only, on the server itself (here or over SSH), and a RAN server is refused before anything is changed:
the check "No RAN on this server" blocks the deploy, and the survey calls the server `has-ran` (not recommended, never fits).
A server is a RAN server when **any** of these holds, and the answer names each reason:

| | Signal | How it is found |
|---|---|---|
| S1 | **declared** | the server's `role` is `ran` (in `servers.json` or from the Tossi ANAF master), or its name is in `TOSSI_RIC_RAN_SERVERS` (comma list) |
| S2 | the **RAN deploy agent** is installed | `systemctl cat tossi-ran-deploy.service` succeeds |
| S3 | **RAN software** is in the cluster | a Helm release of the chart `tossi-ran`, `tossi-ran-cu`, `tossi-ran-du`, `tossi-ran-ru-emulator`, `tossi-ran-rfsim-testbed`, `oai-nrue-rfsim`, `srsue-zmq`, `isac-node`, `leo-tracker` or `tossi-ptp` (the exact chart name, version removed: `tossi-ran-5g` is not one); or the namespace `tossi-o1`; or the Deployments `tossi-nms/ran-agents`, `tossi-nms/ran-live`, `tossi-anaf/cu-agent`, `tossi-anaf/du-agent` |
| S4 | a **gNB runs** on the host | `ps -eo comm \| grep -qx gnb` (the exact command name) |

What is **not** a signal, because the SMO + RIC server has it too: `tossi-o1-agent.service`, `netopeer2-server`, `tossi-deploy.service`,
the Tossi ANAF master, the NMS, the SMO's and the RIC's namespaces. A probe that cannot run (no `helm`, no `kubectl`, no systemd) is
no signal, never "RAN". S2 to S4 are one script, `RAN_PROBE` in `preflight.py`, that only reads.

- **There is no override**: no setting and no field of a request allows it. To use a server that the check calls RAN by mistake, fix
  its cause (the role, `TOSSI_RIC_RAN_SERVERS`, or what the probe found there).
- A RIC **this agent installed** stays where it is if a RAN signal appears later: the server stays `ours`, the check says it in a warning,
  and nothing is removed because of it.
- `TOSSI_RIC_RAN_SERVERS` is checked: an entry that is not a server name stops every deploy and says which (a guard that silently shrinks
  is worse than none).

## What one click does

1. **Check** every requirement of the chosen server (`preflight.py`). A blocker stops here and says what to change; what the agent
   installs itself (Helm 3, git, curl, python3; Kubernetes on a bare server when asked) is only noted.
2. **Prerequisites**: each of Helm 3 (from get.helm.sh), git, curl and python3 only when it is missing. A Helm that is there is never
   replaced; Helm 4 blocks.
3. **Kubernetes** (only when asked, on a bare server: see "Which server"), then **fetch** `ric-dep` at the pinned commit on the server
   (gerrit; GitHub as the fallback).
4. **Patch** the ingress templates of appmgr, e2mgr and a1mediator (`patches/ric-dep-m-release-ingress.patch`: `ingressClassName`
   from the recipe and `konghq.com/strip-path`). Without it the RIC's Kong answers 404 on every route (proven live). Idempotent.
5. **Recipe**: the m-release example recipe plus: release prefix `r4`, Kong NodePorts **32180/32543** (not the SMO's 32080/32081/32444),
   ingress class **`ric-kong`** (not the SMO's `kong`), Kong Manager inside the cluster (its random NodePort could take one of
   ONAP's 302xx ports), `extsvcplt` on the node's address.
6. **Install**, in ONE script on the server: it checks that `127.0.0.1:8879` is free there, packages `ric-common`, serves it with a
   throwaway `python3 -m http.server` on the server's loopback (what `bin/install` needs as the Helm repo `local`), runs
   `bin/install -f <recipe>` to its end whatever its exit code says, and its trap **always** stops the repository (an error, a cancel
   and a dropped SSH connection all end the script); a pid file is checked again after the job. Every Helm call uses the RIC's own
   Helm state on the server (`/var/lib/tossi/ric-agent/helm`): root's Helm config (which the SMO agent uses) is never touched. The stock `install_k8s_and_helm.sh` (it installs Kubernetes 1.28) and
   `install_common_templates_to_helm.sh` are never run.
7. **Judge the pods**: only after the install ended does the clock start (an error gets 10 min to clear: the rtmgr restarts until
   appmgr is up; a Job pod that failed but has a retry or a success is no fault).
8. **Verify** (beyond "the pods are up"): HTTP through Kong on the node: `/appmgr/ric/v1/health/ready`,
   `/a1mediator/A1-P/v2/healthcheck`, `/a1mediator/A1-P/v2/policytypes` (must be a JSON list) and `/e2mgr/v1/health`, all 200.
   Kong syncs its routes late, so this is repeated for 5 minutes. Pods up but a route 404 is **not** healthy, and is said as such.
9. **Heal** (the first deploy only): an attempt that fails writes its evidence (describe, logs) to the job log, cleans up and installs
   again, 2 attempts at most. A cause a reinstall cannot fix (an image that does not exist in the registry) gets no second attempt.
10. **Verdict**: `healthy`; `partial` = up with problems (at least 80% of the pods up: the operator chooses Keep or Reinstall);
    `failing`. After that the agent only **watches** (`healthy` / `degraded`, 3 bad looks in a row; the A1 mediator not answering
    counts): a later fault never wipes anything.

Phases: `idle | deploying | healthy | partial | degraded | failing`. A restart in the middle of a deploy shows `failing`.

## What the SMO agent reads: `GET /api/ric/registration`

```json
{"rics": [{"name": "nearrt-ric-m", "target": "host", "phase": "healthy", "available": true, "release": "m-release", "sha": "<pinned sha>",
           "cluster_uid": "<kube-system namespace uid>", "cluster_server": "<apiserver url>",
           "a1": {"in_cluster_url": "http://service-ricplt-a1mediator-http.ricplt:10000",
                  "external_url": "http://<node ip>:32180/a1mediator",
                  "adapter_class": "org.onap.ccsdk.oran.a1policymanagementservice.clients.A1MediatorAdapterI$Factory"},
           "ports": {"kong_http": 32180, "kong_tls": 32543, "o1_netconf": 30830, "e2term_sctp": 32222}}]}
```
One entry per server with a RIC of this agent's: `name` is `TOSSI_RIC_NAME` for this server and `<name>-<server>` for another one
(or `TOSSI_RIC_NAMES="edge1=ric-edge"`); `external_url` uses that server's node address; `target` says which server it is.
`{"rics": []}` when no RIC is deployed or it is failing. `available` is true when the phase is `healthy`, or `degraded`/`partial`
and the A1 mediator still answers. The consumer compares `cluster_uid` with its own cluster's: the same cluster gets the
`in_cluster_url`, another one the `external_url`. PMS needs the `adapter_class` (verified live: stock A1-P v2 detection reads
`policySchema`, the ric-plt mediator returns `create_schema`, and the sync fails with `JSONObject["policySchema"] not found`).

## Images from our Docker Hub

**Every image the RIC pulls comes from our Docker Hub, `docker.io/tossifoundation/<name>:<the same tag>`. This is the default and the only mode: there is
no "off" switch and no fallback.** The agent never pulls an image from the ONAP, O-RAN SC, quay.io, GHCR or any other registry. `TOSSI_RIC_IMAGE_HUB`
may name a different Docker Hub account; an **empty value means the default**, it never turns the hub off.

**Until the admin team has pushed the images, a deploy is blocked at the check.** The check "Images exist" asks Docker Hub for the manifest of each of the
18 images (three tries each); every one that is missing is named, with the instruction *"the admin team must push the images from
`/home/four/sushant/images-oci` first"* (`push-with-skopeo.sh` or `push-with-ctr.sh` there; the repositories must be public). The deploy stops there:
nothing is fetched, installed, patched or changed on the server, and the agent does **not** fall back to the original registries. With the hub as the
only registry, only `registry-1.docker.io` has to be reachable (the checks for the Nexus, GHCR and quay.io registries are gone).

**What this does not touch:** a RIC that is already installed keeps running, and the agent only *watches* it (it never pulls or reinstalls by itself). A
**first deploy or a Reinstall** pulls images again and needs them on the hub. Images already on a node are not pulled again, but do not count on that.

How it works: Docker Hub has no nested paths, so the name is the last part of the source's path (`ghcr.io/helm/tiller` -> `tiller`) and the tag is the
source's. The agent always sets the values the charts already read (`images.py`, 19 paths for 18 images; no chart is edited, so no patch was needed): the
`registry`/`name`/`tag` of each component, of `it-dep-init`/`it-dep-secret` and of tiller (`common.tillers.ricxapp.image.*`), and the `repository`/`tag` of
Kong, its ingress controller, Prometheus, Alertmanager and the two configmap-reload sidecars. A tag the recipe itself names wins over the built-in one.

**Proof, offline** (`tests/test_images.py`, `tests/render_images.py`): the pinned m-release charts are rendered with `helm template` for the 11 components
the agent installs. The unmodified upstream recipe renders exactly the 18 images the live RIC pulled; the agent's recipe renders 18 images, **every one a
hub image** that is a target in `image-map.json` with the source's tag, and every target is used. The golden files in `tests/golden/` come from such a
render; the test renders again and compares when helm and a clean ric-dep checkout at the pinned commit are on the machine (`TOSSI_RIC_TEST_DEP=<dir>`),
and is skipped, loudly, otherwise. In the fake world a fake Docker Hub holds the 18 images and nothing else, so a test that forgets one fails.

| Image (source) | New name | Set through |
|---|---|---|
| `o-ran-sc/ric-plt-a1:3.2.3`, `ric-plt-appmgr:0.5.10`, `ric-plt-dbaas:0.6.5`, `ric-plt-e2mgr:6.0.8`, `ric-plt-e2:6.0.8`, `ric-plt-rtmgr:0.9.7`, `ric-plt-submgr:0.10.4`, `ric-plt-vespamgr:0.7.5`, `ric-plt-o1:0.6.4`, `ric-plt-alarmmanager:0.5.17` (10) | `<hub>/<same name>:<same tag>` | `<component>.image` (appmgr: `.image.appmgr`) |
| `o-ran-sc/it-dep-init:0.0.1` | `<hub>/it-dep-init:0.0.1` | `appmgr.image.init` |
| `o-ran-sc/it-dep-secret:0.0.2`, `ghcr.io/helm/tiller:v2.16.12` | `<hub>/it-dep-secret`, `<hub>/tiller` | `common.tillers.ricxapp.image.*` |
| `kong:3.6`, `kong/kubernetes-ingress-controller:3.1` | `<hub>/kong`, `<hub>/kubernetes-ingress-controller` | `kong.image`, `kong.ingressController.image` |
| `prom/prometheus:v2.18.1`, `prom/alertmanager:v0.20.0`, `jimmidyson/configmap-reload:v0.3.0` | `<hub>/prometheus`, `<hub>/alertmanager`, `<hub>/configmap-reload` | `prometheus.server.image`, `.alertmanager.image`, `.configmapReload.{prometheus,alertmanager}.image` |

Not covered: the images of components the agent does **not** install (the appmgr's `chartmuseum` and `xapp-onboarder`, `jaegeradapter`, `influxdb`,
`rsm`, `redis-cluster` and the other optional charts) keep their upstream names in those charts, are not in the 71 pushed images, and are never installed by this agent; an `xApp` an operator deploys later
brings its own images. The pods still name an image pull secret for the upstream registry (made by the `docker-credential` subchart); for a public
repository the kubelet pulls without it and only warns. If the repositories are private the nodes need a pull secret for Docker Hub: not done here.
Not tested for real: a pull from Docker Hub by a node (nothing is pushed yet).

## Safety rules (built for public use, all tested)

- Only a RIC this agent installed (`installed` in its state) can be cleaned up, reinstalled or stopped. If `ricplt`, `ricinfra` or
  `ricxapp` already exists, the deploy refuses.
- Clean-up removes only: the Helm releases `r4-*`, `ricplt-recipe`, the namespaces `ricxapp ricinfra ricplt`, the PVs `pv-ricplt-*`
  (or claimed in those namespaces), the RIC's own IngressClass, and `/mnt/pv-ricplt-*` **only when this server is a node of the cluster**.
  It never runs `kubectl delete pv --all`, never touches `onap nonrtric smo strimzi-system mariadb-operator openebs` or the SMO's
  IngressClass `kong`, and refuses `kong` as the RIC's class.
- A NodePort already in use (the Kong ports, and the o1mediator `30830` and e2term `32222` that the charts fix) blocks with the fix.
- Kubernetes only on request, only on a server without any of its parts, never removed afterwards.
- One job at a time; admin only (through the NMS proxy); a bearer token is mandatory.
- Upgrading `r4-infrastructure` over an existing install fails on the immutable Job `tiller-secret-generator`; this agent always
  cleans up before it installs again and deletes that Job before each install. It never upgrades in place.

## Run

    sudo ./start.sh                     # as a systemd service (root, token made once); only starts the agent
    # or by hand: TOSSI_RIC_DEPLOY_TOKEN=<secret> python3 -m ric_agent      # http://127.0.0.1:8102/api/ric/...
    python3 -m unittest discover -s tests -t .      # no cluster needed: a fake kubectl, helm, sudo, curl and git

`tossi-ric-deploy.service.example` is the systemd unit. Settings (environment, all optional):

| Variable | Default |
|---|---|
| `TOSSI_RIC_AGENT_ADDR` | `127.0.0.1:8102` |
| `TOSSI_RIC_DEPLOY_TOKEN` | required |
| `TOSSI_RIC_VAR` | `/var/lib/tossi/ric-agent` |
| `TOSSI_RIC_DEP_DIR`, `TOSSI_RIC_REMOTE_DIR`, `TOSSI_RIC_ITDEP_DIR` | on the server: `/opt/tossi/ric-agent/ric-dep`, `/var/lib/tossi/ric-agent`, `/opt/tossi/ric-agent/it-dep` |
| `TOSSI_RIC_MASTER_URL`, `TOSSI_RIC_MASTER_TOKEN` | the Tossi ANAF master (the server list); empty: `servers.json` |
| `TOSSI_RIC_SSH_DIR` | `/var/lib/tossi-anaf/ssh` (the agents' key `id_ed25519` and `known_hosts`) |
| `TOSSI_RIC_SMO_URL` | empty (the SMO the RIC is linked to; reported, never assumed) |
| `TOSSI_RIC_NAMES` | per-server PMS names, `edge1=ric-edge,...` |
| `TOSSI_RIC_K8S_VERSION` | `1.32.8` (only for an opt-in install on a bare server) |
| `TOSSI_RIC_REPO`, `_REPO_FALLBACK`, `_REF`, `_SHA` | gerrit, GitHub, `m-release`, the pinned commit |
| `TOSSI_RIC_NAME` | `nearrt-ric-m` (the name PMS gets) |
| `TOSSI_RIC_KONG_HTTP`, `TOSSI_RIC_KONG_TLS` | `32180`, `32543` |
| `TOSSI_RIC_INGRESS_CLASS` | `ric-kong` (never `kong`) |
| `TOSSI_RIC_IMAGE_HUB` | `tossifoundation` (our Docker Hub; empty = this default, never off) |
| `TOSSI_RIC_EXTERNAL_IP` | this server's RIC: the first node's InternalIP (another server: always its node's) |
| `TOSSI_RIC_KUBECONFIG` | this server: the environment's; another server: found there |
| `TOSSI_RIC_CYCLES`, `_PARTIAL_PCT`, `_FAIL_GRACE_S`, `_CONVERGE_S`, `_VERIFY_S`, `_MONITOR_S` | `2`, `80`, `600`, `1800`, `300`, `60` |
| `TOSSI_RIC_NEED_CPU`, `_NEED_MEM_GB`, `_NEED_PODS`, `_NEED_DISK_GB` | `2`, `2`, `20`, `10` (measured on a live RIC) |

## How it differs from `smo-agent`

| | smo-agent | ric-agent |
|---|---|---|
| Installs | `it/dep` smo-install scripts, 80+ pods | `ric-dep` `bin/install`, 11 Helm releases, about 15 pods |
| Fetch | `it/dep` branch `n-release` (with submodules) | `ric-dep` branch `m-release` + the ingress patch |
| Choice | 17 component switches, flavour folders | none: one release; ports and class are settings |
| Helm | root's, plugins installed | its own isolated Helm state; a throwaway chart repository |
| "Healthy" | every pod up | every pod up **and** the HTTP checks through Kong |
| Kubernetes install | yes, on request | yes, on request (same installer, same rules) |
| Tells others | status only | `GET /api/ric/registration` for the SMO agent |

## Not tested

- **Our Docker Hub:** a real pull of the 18 images by a node from `docker.io/tossifoundation` (nothing is pushed yet, so a real deploy is blocked at the check today); a private repository (no pull secret is made); the images of the components the agent does not install.
- **Nothing of this agent has run against a real cluster or over real SSH yet**: the tests use a fake world (a fake `kubectl`,
  `helm`, `sudo`, `curl`, `git` and a fake `ssh` that runs the command here). What WAS proven live, by hand, on the SMO server
  (2026-11-20): the same recipe, patch, isolated Helm state and local chart repository give a healthy RIC that answers through its
  Kong on 32180, beside a healthy SMO (that install pulled the upstream images: a deploy from our hub has not been run, the images are not pushed yet).
- The real read-only runs (survey and check against this server and the RAN host) are still to be done.
- Gerrit failing and the GitHub fallback (the fake `git` does not clone).
- The Kubernetes install on a real bare server (the fake `setup_k8s.sh` only records its arguments).
- A non-root SSH user end to end (`sudo -n bash` is checked in the ssh command only: the fake `sudo` never runs anything).
- The chart repository stopping when a real SSH connection drops (the trap is tested with a cancel through the fake ssh).
- A multi-node cluster (the volume folders and `extsvcplt` use the first node's address).
- The registration's `external_url` from a different cluster, consumed by the SMO agent (the contract is tested on both sides).
- The NMS pages for the RIC (no frontend in this branch: `node_modules` is not installed in this worktree).
- **The RAN guard on real servers**: the probe's output format was tested against fakes only. Not yet seen on the real RAN host and on
  the SMO + RIC server: `helm list -A -o json` printing the `"chart"` field the probe greps (with or without spaces is handled), and
  `systemctl cat` / `ps -eo comm` behaving as on the fakes. The probe is one read-only script (`RAN_PROBE`) to run there first.
- A RAN signal that the probe does not know (a RAN stack someone deployed under a name that is not in the S3 list): declare the server
  (`role: ran` or `TOSSI_RIC_RAN_SERVERS`).
