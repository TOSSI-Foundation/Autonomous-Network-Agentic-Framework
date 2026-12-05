<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# TOSSI SMO deploy agent

Deploys the O-RAN SC SMO (`it/dep`, `smo-install`) on a Kubernetes cluster and keeps it honest. No LLM: the steps, the
prerequisites and the scripts are fixed, so the same input always does the same thing. The NMS's TOSSI SMO pages talk to
it through the NMS backend (`/api/smo/*`, `TOSSI_SMO_URL` + `TOSSI_SMO_TOKEN`).

## What one click does

1. **Check** the prerequisites of smo-install's README against the cluster (`preflight.py`). A blocker stops here and says
   what to change; what the install scripts set up themselves (Helm, its plugins, git, make, yq, jq) is only noted.
2. **Fetch** `it/dep`, branch `n-release`, pinned to one commit.
3. **Prerequisites**: `layer-0/0-setup-helm3.sh`.
4. **Install**: `layer-2/2-install-oran.sh <flavour>` (the **Full SMO** is smo-install's default flavour; a choice of
   components becomes a flavour folder of its own, `components.py`). The install runs **to its end** whatever the pods do and
   whatever its exit code says (its own `kubectl wait`s time out on a slow image pull).
5. **Judge**: only now does the clock start. The pods get 10 minutes to come out of any error state (a Job pod that failed
   but has a retry, or a success, is not a fault). Pods that are only starting get up to an hour.
6. **Heal** (the first deploy only): if pods are still in error after those 10 minutes, the failed pods' events and logs are
   written to the job log, the SMO is cleaned up (the uninstall scripts) and installed again, once. A failure no reinstall can
   fix (an image that does not exist in the registry) is not retried: the agent says so and goes straight to the verdict.
7. **Verdict**: all pods up is `healthy`. Most of them up (80%, `TOSSI_SMO_PARTIAL_PCT`) is **`partial`: up with problems**:
   the dashboard shows what is up (with links to open it) and what is not, in words, and the operator chooses *Keep it as it
   is* (`POST /api/smo/accept`) or *Reinstall* (a data-wiping clean-up, then a new deploy; asks first). Little of it up is
   `failing`, with the reason.
8. **Watch**: after that the agent only watches (`healthy` / `degraded`); a later fault never wipes the data, and a pod that
   comes up again clears the state by itself.

## Clean-up on a shared cluster

`uninstall-all.sh` ends with `kubectl delete pv --all` (every PersistentVolume of the cluster) and
`rm -rf /dockerdata-nfs/* /dockerdata/*`. On a cluster that runs other things (TossiCore, the NMS) the agent runs the same
five uninstall scripts and deletes only the SMO's own volumes (storage class `smo-storage`, the SMO's namespaces,
`nonrtric-pv*`); OpenEBS is removed only if the SMO installed it. `TOSSI_SMO_DEDICATED_CLUSTER=1` runs
`uninstall-all.sh` as it is.

## The Policy Management Service (PMS) configuration, and the Near-RT RICs

The PMS of the n-release chart (2.11.0) is broken for its configuration, and the agent repairs it on every install (`pms.py`):
`application.yml` says `app.filepath: /opt/app/policy-agent/data/application_configuration.json`, a file that does not exist, while
the chart copies its RIC list to `/var/policy-management-service/application_configuration.json` on the PMS volume. The PMS therefore
ran **with no RIC at all** and said nothing (a missing file looks unchanged to its refresh task).

The last step of a successful deploy, **Configure PMS**, and then the watch (at most once a minute, healthy or degraded SMO only):
1. keeps the chart's own RIC list (the data ConfigMap `policymanagementservice-data-configmap`, simulators included) as the base, in
   the agent's state and in the ConfigMap under a second key;
2. adds the Near-RT RICs the **RIC agent** reports as available (`GET <TOSSI_SMO_RIC_URL>/api/ric/registration`, bearer token):
   `{"name", "baseUrl", "managedElementIds": [], "customAdapterClass": "...A1MediatorAdapterI$Factory"}`, **no `controller`** (a RIC
   reached directly over A1 must have none; the standard A1-P v2 client cannot read the ric-plt A1 Mediator's `create_schema`, the
   adapter class can). `baseUrl` is the RIC's in-cluster A1 URL when its `cluster_uid` is the uid of the `kube-system` namespace of
   the cluster of **that server** (asked there), else its external URL. A RIC that is no longer reported, or not available, is removed again;
3. writes the result into the data ConfigMap and into the file on the PMS pod, points `application.yml` at that file, and restarts the
   PMS pod **once, and only when `application.yml` changed**. Later RIC changes are a rewrite of the file; the PMS re-reads it within a
   minute. The PMS volume (its policies) is never touched.

Rules: only an SMO this agent installed; only the entries the agent added (`pms_managed` in its state) are ever changed or removed, a
chart entry of the same name is never edited; a RIC agent that is down or a PMS that cannot be written to is said (state `pms`, the job
log) and never makes a healthy SMO failing; a second run changes nothing and restarts nothing. With `TOSSI_SMO_RIC_URL` unset only the
structural fix runs. A choice without the PMS component is left alone.

**Per server.** Everything above runs on the server the SMO is on, through its runner: the file goes into the PMS pod as base64 inside
the `kubectl exec` command (no file of the agent's server is read there), the PMS is asked with `curl` on that server, and the PMS state
(`pms_base`, `pms_entries`, `pms_managed`, `pms_applied`, `pms`) is in that server's own state. The watch looks at every server that has
an SMO of this agent's. `target` selects the server for `GET /pms` and `POST /pms/sync`.

`GET /api/smo/pms` shows what was made and the RICs as the PMS reports them (its REST API through its NodePort);
`POST /api/smo/pms/sync` (admin) is "sync now" as a job (the file is written again, never a restart).

## Run

    sudo ./start.sh                     # as a systemd service (root, token made once); only starts the agent
    # or by hand: TOSSI_SMO_DEPLOY_TOKEN=<secret> python3 -m smo_agent   # http://127.0.0.1:8097/api/smo/...
    python3 -m unittest discover -s tests -t .                       # no cluster needed: a fake kubectl, helm and sudo

`tossi-smo-deploy.service.example` is the systemd unit. Settings (environment, all optional):

| Variable | Default |
|---|---|
| `TOSSI_SMO_AGENT_ADDR` | `127.0.0.1:8097` |
| `TOSSI_SMO_DEPLOY_TOKEN` | required |
| `TOSSI_SMO_VAR` | `/var/lib/tossi/smo-agent` |
| `TOSSI_SMO_DEP_DIR` | `/opt/tossi/smo-agent/it-dep` |
| `TOSSI_SMO_REF`, `TOSSI_SMO_SHA` | `n-release`, the pinned commit |
| `TOSSI_SMO_CYCLES` | `2` |
| `TOSSI_SMO_FAIL_GRACE_S` | `600` (an error state is given this long to clear) |
| `TOSSI_SMO_CONVERGE_S` | `3600` (every pod up within this, per attempt) |
| `TOSSI_SMO_DEDICATED_CLUSTER` | unset |
| `TOSSI_SMO_IMAGE_HUB` | `tossifoundation` (the Docker Hub account every image comes from; empty = this default, it is never off) |
| `TOSSI_SMO_IS_RAN` | unset (`1`: the server the agent runs on is a RAN server, the SMO is never deployed on it) |
| `TOSSI_SMO_RAN_SERVERS` | unset (`name,name`: servers that are RAN servers, beside a server's `role`) |
| `TOSSI_SMO_RIC_URL`, `TOSSI_SMO_RIC_TOKEN` | unset (no RIC agent asked), e.g. `http://127.0.0.1:8102` and its token |
| `TOSSI_SMO_PMS_WAIT_S` | `300` (the PMS pod gets this long to be ready after its one restart) |

| `TOSSI_SMO_MASTER_URL`, `TOSSI_SMO_MASTER_TOKEN` | unset (the Tossi ANAF master that lists the servers; the installer sets both) |
| `TOSSI_SMO_SSH_DIR` | `/var/lib/tossi-anaf/ssh` (the agents' SSH key, `id_ed25519`, and `known_hosts`) |

## Which server

The SMO can go on **this server** or on **another server the TOSSI agents reach over SSH** (added once on the NMS Servers page), the
way the core's deploy agent does it: the list comes from the Tossi ANAF master, and the agents' own key reaches them. Nothing has to be
installed on that server first: the agent clones `it/dep` there, installs what is missing and, on a server with no Kubernetes, installs
it. Without a master (a lab), the servers are those in `servers.json` in the state folder:
`{"servers": [{"name": "edge1", "address": "192.168.1.130", "user": "root", "port": 22}]}`. A user other than root needs passwordless sudo.

- Every command runs **on the chosen server** (`kubectl`, `helm`, the `it/dep` scripts, writing the flavour), over SSH, as a script in a
  private file that is removed when it ends: a command that reads stdin cannot swallow the rest, and a password never shows in `ps`.
  The cluster's admin kubeconfig is found on the server itself (kubeadm, this agent's own install, RKE2, K3s).
- Each server has **its own state** (`targets/<name>/state.json`; this server keeps `state.json`), its own jobs and its own watcher. One
  job runs at a time, whichever server it is for.
- `GET /api/smo/servers` is a **read-only look** at each server before one is chosen: `empty` (no Kubernetes: recommended, a dedicated
  server), `cluster` (nothing else on it: recommended), `shared` (it runs other things: allowed, checked), `has-smo` (an SMO that is not
  this agent's: never taken over), `has-parts` (Kubernetes parts and no cluster: the install script would remove them, so it never
  runs), `no-sudo`, `unreachable`, or `ours`. Every call takes `target` (query or body), else the selected server (`POST /targets`).

**A cluster that already runs other things.** The deploy checks it first, and changes nothing if a check fails: cluster-admin rights,
no node under pressure, DNS running, at least 80 free pod slots (the SMO is about 70 pods), none of the SMO's 14 fixed NodePorts held
by another service, no Strimzi or MariaDB operator, CRD or storage class `smo-storage` of someone else's, the registries its images
come from, beside CPU, memory, disk and Kubernetes' version. The report says what the SMO would add and what it leaves alone.

## Never on a RAN server

The SMO may share a server with the Near-RT RIC. It **never** shares one with the RAN, and there is no override. Every check and every
deploy runs a read-only look first (`preflight.py`, the check **No RAN on this server**), before anything is changed, and a RAN server
blocks the deploy. The signals (each is said in the report; any one is enough):

1. the RAN deploy agent is installed on the server (`systemctl cat tossi-ran-deploy.service`);
2. RAN software is in the cluster: a Helm release of a RAN chart (`tossi-ran*`, `oai-nrue-rfsim`, `srsue-zmq`, `isac-node`,
   `leo-tracker`, `tossi-ptp`), the namespace `tossi-o1`, the Deployments `ran-agents`/`ran-live` in `tossi-nms`, or `cu-agent`/`du-agent`
   in `tossi-anaf`;
3. a gNB process runs on the server (`ps -eo comm | grep -qx gnb`, an exact name);
4. the operator declared it: `TOSSI_SMO_IS_RAN=1` (default off; it is about the server the agent runs on);
5. **a server's role is `ran`** (the Tossi ANAF master's target list, or `servers.json`: `{"name", "address", "user", "port", "role": "ran"}`;
   the field is kept only when it matches `^[a-z]{1,20}$`), or the server is named in `TOSSI_SMO_RAN_SERVERS="name,name"`. An entry of
   that setting that is not a server name is never dropped: it is said, and it blocks every deploy (a RAN declaration that silently
   disappears would let the SMO onto a RAN server).

Every signal is looked for **on the server the deploy is for**, through its runner. The server survey calls such a server **`has-ran`**:
it comes before empty / cluster / shared / has-smo, not before unreachable / no-sudo / has-parts, it never fits and is never
recommended, and the Deploy page shows it as not choosable. A server where this agent already installed the SMO stays `ours`.

What is **not** a signal, because the SMO's and the RIC's own server has it too: `tossi-o1-agent.service`, `netopeer2-server`, the
RIC's and the SMO's namespaces, the core's deploy agent and the Tossi ANAF master. A probe that cannot run (no `systemctl`, `helm`,
`ps`) is no signal. An SMO this agent installed itself gets a **warning** if a RAN signal appears later: it is never removed because of
it.

## Images from our Docker Hub

**On any server.** The Docker Hub lookup runs on the server the SMO goes on (its network does it), the patch of it/dep's scripts is written next to the it/dep clone there (`<it-dep>.hub.patch`) and applied there by `git`, and the flavour files are written there, all through the server's runner. A server whose Docker Hub lookup fails or that lacks an image is blocked before anything is changed on it.
**Every image of the SMO comes from our Docker Hub account (`tossifoundation`), always.** There is no off switch and no fallback to the
ONAP, O-RAN SC, quay.io, ghcr.io or Docker Hub of others: an image that is not on our account stops the deploy. `TOSSI_SMO_IMAGE_HUB` can
name another account; an **empty value means the default**, never "off". An image `nexus3.onap.org:10001/onap/sdnc-image:2.6.1` is
`tossifoundation/sdnc-image:2.6.1`: Docker Hub names are flat, so the last part of the path, and **the same tag**.

**Until the images are on the hub a deploy is blocked at the check, and nothing is changed on the server.** The check asks Docker Hub for the
manifest of every image of the choice (a 200 is there; a 404 or a 401, a tag or a repository that is not there yet or is private, is
missing; no answer is asked again three times) and names each one that is missing, with *"the admin team must push the images from
/home/four/sushant/images-oci first"* (their repositories must also be public). Only the images of the components you chose are asked for.

**The SMO that is running is untouched** by this: the agent only watches an installed SMO. A **reinstall, or a first deploy, needs the images on
the hub.** The 53 images the recommended choice pulls (and the one more below) are in `images-oci`, with a push script; the Full SMO needs 16 more
(MinIO, Keycloak, InfluxDB, the RANPM images ...) that are not there yet, and MinIO's no longer exist upstream.

What the agent does (in this order, all before the install runs):
1. **Check** every image of the choice is on the hub (above).
2. **Fetch** it/dep, then **patch its install scripts** (`patches/smo-install-hub.patch`, applied once through `git apply`: if it is there already
   `git apply --reverse --check` passes and it is left alone; the patch of another account is taken off first). The patch changes the `--set`
   flags of the operators' `helm` calls (OpenEBS and the MariaDB operator in `preconfigure-smo.sh`, Strimzi in `install-onap.sh`: they would
   pull from nexus, quay.io and ghcr.io) and adds `tossi-image-hub.sh`, a **Helm post-renderer** the three `helm` calls of the charts use.
3. **Write the flavour files** with the image values of the three charts (`hub_overrides.json`).

The charts build an image in four ways, and each has its own value (found from the real published charts, not guessed, by
`tools/hub_overrides.py`): ONAP `<global.repository>/<image: name:tag>`; O-RAN SC `<global.nexus*Repo>/<image.name>:<image.tag>`; a name that
carries its own registry (Keycloak); Bitnami `registry/repository:tag` (Kong's and TEIV's PostgreSQL). **Two images no value can reach** (the A1 simulator
chart resolves its repository inside a `range`, where it has no values; the MariaDB exporter's name is written in ONAP's common template): the
post-renderer renames those, and also anything else a chart builds that way. It rewrites `image:` lines from the ONAP, O-RAN SC, quay.io,
ghcr.io and Docker Hub registries to `docker.io/<account>/<name>:<same tag>`.

**Coverage of the 53 images the live SMO pulled** (the recommended choice): every one is covered; none is "not covered". The one more image
the install pulls is OpenEBS's pre-upgrade hook, `bitnamilegacy/kubectl:1.25.15` (a pod that is gone when the install ends, so the live pods
never showed it): it is required too, as `tossifoundation/kubectl:1.25.15`.

| Source image | New image | How it reaches the hub |
|---|---|---|
| `ghcr.io/mariadb-operator/mariadb-operator:26.10.2` | `tossifoundation/mariadb-operator:26.10.2` | preconfigure-smo.sh: `--set image.repository`, `webhook.image.repository`, `certController.image.repository` |
| `nexus3.o-ran-sc.org:10001/alpine:3.22.1` | `tossifoundation/alpine:3.22.1` | values (oran flavour): `global.nexusProxyRepo` |
| `nexus3.o-ran-sc.org:10001/bitnamilegacy/os-shell:11-debian-11-r45` | `tossifoundation/os-shell:11-debian-11-r45` | values (oran flavour): `kong.kong.postgresql.volumePermissions.image.repository` |
| `nexus3.o-ran-sc.org:10001/bitnamilegacy/os-shell:12-debian-12-r22` | `tossifoundation/os-shell:12-debian-12-r22` | values (oran flavour): `kong.kong.postgresql.volumePermissions.image.repository` |
| `nexus3.o-ran-sc.org:10001/bitnamilegacy/postgresql:13.11.0-debian-11-r20` | `tossifoundation/postgresql:13.11.0-debian-11-r20` | values (oran flavour): `kong.kong.postgresql.image.repository` |
| `nexus3.o-ran-sc.org:10001/bitnamilegacy/postgresql:16.3.0-debian-12-r14` | `tossifoundation/postgresql:16.3.0-debian-12-r14` | values (oran flavour): `kong.kong.postgresql.image.repository` |
| `nexus3.o-ran-sc.org:10001/busybox:1.28` | `tossifoundation/busybox:1.28` | values (oran flavour): `global.nexusProxyRepo` |
| `nexus3.o-ran-sc.org:10001/hightec/smo-topology-api-v2:2.0.2-SNAPSHOT-20210315T160448Z` | `tossifoundation/smo-topology-api-v2:2.0.2-SNAPSHOT-20210315T160448Z` | values (oran flavour): `topology.image.name` |
| `nexus3.o-ran-sc.org:10001/kong/kubernetes-ingress-controller:3.0` | `tossifoundation/kubernetes-ingress-controller:3.0` | values (oran flavour): `kong.kong.ingressController.image.repository` |
| `nexus3.o-ran-sc.org:10001/kong:3.4` | `tossifoundation/kong:3.4` | values (oran flavour): `kong.kong.image.repository` |
| `nexus3.o-ran-sc.org:10001/openebs/linux-utils:4.2.0` | `tossifoundation/linux-utils:4.2.0` | preconfigure-smo.sh: openebs `--set localpv-provisioner.helperPod.image.repository` |
| `nexus3.o-ran-sc.org:10001/openebs/provisioner-localpv:4.3.0` | `tossifoundation/provisioner-localpv:4.3.0` | preconfigure-smo.sh: openebs `--set localpv-provisioner.localpv.image.repository` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/a1-simulator:2.8.1` | `tossifoundation/a1-simulator:2.8.1` | post-renderer `tossi-image-hub.sh` (no value reaches it: the chart resolves its repository inside a `range`) |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/nonrtric-controlpanel:2.5.0` | `tossifoundation/nonrtric-controlpanel:2.5.0` | values (oran flavour): `controlpanel.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/nonrtric-gateway:1.2.0` | `tossifoundation/nonrtric-gateway:1.2.0` | values (oran flavour): `nonrtricgateway.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/nonrtric-plt-a1policymanagementservice:2.11.0` | `tossifoundation/nonrtric-plt-a1policymanagementservice:2.11.0` | values (oran flavour): `policymanagementservice.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/nonrtric-plt-dmaapadapter:1.4.0` | `tossifoundation/nonrtric-plt-dmaapadapter:1.4.0` | values (oran flavour): `dmaapadapterservice.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/nonrtric-plt-informationcoordinatorservice:1.6.1` | `tossifoundation/nonrtric-plt-informationcoordinatorservice:1.6.1` | values (oran flavour): `informationservice.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/nonrtric-plt-participant-impl-dme:0.4.1` | `tossifoundation/nonrtric-plt-participant-impl-dme:0.4.1` | values (oran flavour): `dmeparticipant.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/nonrtric-plt-rappmanager:0.4.1` | `tossifoundation/nonrtric-plt-rappmanager:0.4.1` | values (oran flavour): `rappmanager.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/nonrtric-plt-servicemanager:0.2.2` | `tossifoundation/nonrtric-plt-servicemanager:0.2.2` | values (oran flavour): `servicemanager.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/smo-focom-to-teiv-adapter:0.1.0` | `tossifoundation/smo-focom-to-teiv-adapter:0.1.0` | values (oran flavour): `topology-exposure-inventory.focom-to-teiv-adapter.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/smo-ncmp-to-teiv-adapter:0.0.2` | `tossifoundation/smo-ncmp-to-teiv-adapter:0.0.2` | values (oran flavour): `topology-exposure-inventory.ncmp-to-teiv-adapter.image.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/smo-teiv-exposure:0.3.0` | `tossifoundation/smo-teiv-exposure:0.3.0` | values (oran flavour): `topology-exposure-inventory.topology-exposure.image.teiv.name` |
| `nexus3.o-ran-sc.org:10002/o-ran-sc/smo-teiv-ingestion:0.3.0` | `tossifoundation/smo-teiv-ingestion:0.3.0` | values (oran flavour): `topology-exposure-inventory.topology-ingestion.image.teiv.name` |
| `nexus3.o-ran-sc.org:10004/o-ran-sc/nonrtric-plt-capifcore:1.4.0` | `tossifoundation/nonrtric-plt-capifcore:1.4.0` | values (oran flavour): `capifcore.image.name` |
| `nexus3.onap.org:10001/busybox:1.37.0` | `tossifoundation/busybox:1.37.0` | values (onap flavour): `global.busyboxImage` |
| `nexus3.onap.org:10001/crunchydata/crunchy-postgres:centos8-13.2-4.6.1` | `tossifoundation/crunchy-postgres:centos8-13.2-4.6.1` | values (onap flavour): `global.postgresImage` |
| `nexus3.onap.org:10001/dibi/envsubst:latest` | `tossifoundation/envsubst:latest` | values (onap flavour): `global.envsubstImage` |
| `nexus3.onap.org:10001/library/postgres:17.2` | `tossifoundation/postgres:17.2` | values (onap flavour): `policy.policy-api.postgresImage` |
| `nexus3.onap.org:10001/mariadb:11.1.2` | `tossifoundation/mariadb:11.1.2` | values (onap flavour): `mariadb-galera.mariadbOperator.image` |
| `nexus3.onap.org:10001/onap/cps-and-ncmp:3.5.4` | `tossifoundation/cps-and-ncmp:3.5.4` | values (onap flavour): `cps.cps-core.image` |
| `nexus3.onap.org:10001/onap/cps-temporal:1.2.1` | `tossifoundation/cps-temporal:1.2.1` | values (onap flavour): `cps.cps-temporal.image` |
| `nexus3.onap.org:10001/onap/ncmp-dmi-plugin:1.5.0` | `tossifoundation/ncmp-dmi-plugin:1.5.0` | values (onap flavour): `cps.ncmp-dmi-plugin.image` |
| `nexus3.onap.org:10001/onap/oom/readiness:6.2.0` | `tossifoundation/readiness:6.2.0` | values (onap flavour): `global.readinessImage` |
| `nexus3.onap.org:10001/onap/org.onap.dcaegen2.collectors.ves.vescollector:1.12.4` | `tossifoundation/org.onap.dcaegen2.collectors.ves.vescollector:1.12.4` | values (onap flavour): `dcaegen2-services.dcae-ves-collector.image` |
| `nexus3.onap.org:10001/onap/policy-apex-pdp:4.2.0` | `tossifoundation/policy-apex-pdp:4.2.0` | values (onap flavour): `policy.policy-apex-pdp.image` |
| `nexus3.onap.org:10001/onap/policy-api:4.2.0` | `tossifoundation/policy-api:4.2.0` | values (onap flavour): `policy.policy-api.image` |
| `nexus3.onap.org:10001/onap/policy-clamp-ac-a1pms-ppnt:8.2.0` | `tossifoundation/policy-clamp-ac-a1pms-ppnt:8.2.0` | values (onap flavour): `policy.policy-clamp-ac-a1pms-ppnt.image` |
| `nexus3.onap.org:10001/onap/policy-clamp-ac-http-ppnt:8.2.0` | `tossifoundation/policy-clamp-ac-http-ppnt:8.2.0` | values (onap flavour): `policy.policy-clamp-ac-http-ppnt.image` |
| `nexus3.onap.org:10001/onap/policy-clamp-ac-k8s-ppnt:8.2.0` | `tossifoundation/policy-clamp-ac-k8s-ppnt:8.2.0` | values (onap flavour): `policy.policy-clamp-ac-k8s-ppnt.image` |
| `nexus3.onap.org:10001/onap/policy-clamp-ac-kserve-ppnt:8.2.0` | `tossifoundation/policy-clamp-ac-kserve-ppnt:8.2.0` | values (onap flavour): `policy.policy-clamp-ac-kserve-ppnt.image` |
| `nexus3.onap.org:10001/onap/policy-clamp-ac-pf-ppnt:8.2.0` | `tossifoundation/policy-clamp-ac-pf-ppnt:8.2.0` | values (onap flavour): `policy.policy-clamp-ac-pf-ppnt.image` |
| `nexus3.onap.org:10001/onap/policy-clamp-runtime-acm:8.2.0` | `tossifoundation/policy-clamp-runtime-acm:8.2.0` | values (onap flavour): `policy.policy-clamp-runtime-acm.image` |
| `nexus3.onap.org:10001/onap/policy-db-migrator:4.2.0` | `tossifoundation/policy-db-migrator:4.2.0` | values (onap flavour): `policy.policy-api.dbmigrator.image` |
| `nexus3.onap.org:10001/onap/policy-pap:4.2.0` | `tossifoundation/policy-pap:4.2.0` | values (onap flavour): `policy.policy-pap.image` |
| `nexus3.onap.org:10001/onap/sdnc-ansible-server-image:2.6.1` | `tossifoundation/sdnc-ansible-server-image:2.6.1` | values (onap flavour): `sdnc.sdnc-ansible-server.image` |
| `nexus3.onap.org:10001/onap/sdnc-image:2.6.1` | `tossifoundation/sdnc-image:2.6.1` | values (onap flavour): `sdnc.image` |
| `nexus3.onap.org:10001/onap/sdnc-web-image:2.6.1` | `tossifoundation/sdnc-web-image:2.6.1` | values (onap flavour): `sdnc.sdnc-web.image` |
| `nexus3.onap.org:10001/prom/mysqld-exporter:v0.15.1` | `tossifoundation/mysqld-exporter:v0.15.1` | post-renderer `tossi-image-hub.sh` (no value reaches it: the name is written in the common MariaDB template) |
| `nexus3.onap.org:10001/timescale/timescaledb:2.16.1-pg14` | `tossifoundation/timescaledb:2.16.1-pg14` | values (onap flavour): `cps.cps-temporal.timescaledb.image` |
| `quay.io/strimzi/kafka:0.45.0-kafka-3.9.0` | `tossifoundation/kafka:0.45.0-kafka-3.9.0` | install-onap.sh: strimzi `--set defaultImageRegistry/defaultImageRepository` (the Kafka image the operator runs) |
| `quay.io/strimzi/operator:0.45.0` | `tossifoundation/operator:0.45.0` | install-onap.sh: strimzi `--set defaultImageRegistry/defaultImageRepository` |

Held by tests (`tests/test_hub.py`): the 53 live images are all required and covered; the written flavour has no source registry in it; the patch
applies to the upstream scripts with a real `git`, is applied once and comes off byte for byte; and, with the real charts rendered offline
(`helm template`, no cluster; skipped with the reason where helm or the network is missing), **every image the three charts render is
`docker.io/<account>/<name>:<tag>` with its source's tag, for the recommended choice and for the Full SMO**, and the three operators render from
the hub with the flags read out of the patched scripts. The ONAP values carry the tag the chart has today (`onap` 16.0.0, `nonrtric` 1.0.1,
`smo` 1.0.0, Strimzi 0.45.0, OpenEBS 4.3.0, MariaDB operator 26.10.2): a chart that moves makes the render test fail, and
`python3 tools/hub_overrides.py` writes `hub_overrides.json` again from the new charts. The ACL fix of the ACM participants now renders: the chart
writes the ACL's name into its YAML unquoted, so a bare `*` was a YAML alias and `helm template` of the ONAP chart failed; the name is `'"*"'`.

## Before you run it on a cluster

This agent is meant for anyone to try, so it is cautious by default.

**It will**
- read the cluster (`kubectl get`), run the install scripts of `it/dep` at the pinned commit, and watch the pods;
- install Helm 3.12.3, git, make, yq, jq and the Helm plugins when missing, through the scripts themselves (they use
  `sudo` and download from GitHub and get.helm.sh without checking a signature: that is how `it/dep` does it);
- install OpenEBS and the storage class `smo-storage`, the Strimzi and MariaDB operators, and the namespaces `onap`,
  `nonrtric`, `smo`, `strimzi-system` and `mariadb-operator`.

**It will never**
- adopt, clean up or remove an SMO it did not install: if any of those namespaces already exist, the deploy stops and says
  so. Only what this agent installed (`installed` in its state) can be reinstalled or stopped;
- run `uninstall-all.sh` unless you set `TOSSI_SMO_DEDICATED_CLUSTER=1` (it deletes every PersistentVolume and the
  namespaces `network` and `tests`); the default clean-up removes only what `2-install-oran.sh` made;
- touch `/dockerdata*` on a server that is not a node of the cluster;
- heal an SMO after its first success: a later fault is only shown (Degraded), and a Reinstall asks first.

**Kubernetes.** With no cluster, a deploy that is asked to (`install_kubernetes`) installs one with it/dep's own
`tools/setup_k8s/scripts/setup_k8s.sh` (Kubernetes 1.32.8, containerd, Calico; pod network 10.244.0.0/16). That changes the
server: swap is turned off for good, `/etc/fstab` and `sysctl` are edited, packages are installed. The script asks "remove
any existing cluster?" and, answered yes, purges kubeadm, kubelet, kubectl and containerd, so the agent answers it only on a
server that has none of them (nor `docker`, `/etc/kubernetes`, `/var/lib/etcd` ...), and only as root. The agent never removes
Kubernetes afterwards, only the SMO. A host firewall (ufw) that drops routed traffic stops the deploy with the command to fix
it: the agent never changes your firewall.

**It needs** a Kubernetes 1.30+ cluster (or the install above) with about 64 GB memory, 20 vCPU and 100 GB disk to spare, passwordless sudo for
the user it runs as, and Ubuntu on x86_64 (the scripts use `apt-get` and amd64 downloads; other systems are warned about, not
blocked). It reaches only: gerrit.o-ran-sc.org, nexus3.o-ran-sc.org (the Helm charts, no images), strimzi.io, github.com, get.helm.sh, openebs.github.io,
helm.mariadb.com, Docker Hub (registry-1.docker.io and auth.docker.io: every image) and the NMS that calls it. It sends nothing anywhere.

**Not yet proven:** the tests use a fake `kubectl`, `helm` and `sudo`. The agent has not been run against a real SMO
install, and `it/dep`'s `n-release` charts come from Nexus' release repository, whose newest charts are dated February
2026. Treat a first run as a test, on a cluster you can lose.
