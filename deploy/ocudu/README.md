<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# OCUDU CU/DU on Kubernetes, watched by the Tossi ANAF agents

`ocudu-split/` is a Helm chart that runs the OCUDU gNB (TOSSI-Foundation/OCUDU-RAN, `dev` a91a0f8e5) as two pods:
the **CU** (`ocu`: CU-CP and CU-UP) and the **DU** (`odu`). The DU runs any split, chosen by `du.ru.mode`:

| `du.ru.mode` | split | radio |
|---|---|---|
| `zmq` | 8 | simulated over ZeroMQ, with the optional soft UE (`ue.enabled`) |
| `sdr` | 8 | a real USRP (networked or USB) |
| `ofh` | 7.2 | an O-RAN RU over Open Fronthaul (DPDK) |

The chart makes no assumptions about a site. Interfaces, addresses, the AMF, PLMN/TAC/slices, the radio and the
CPU/hugepage sizing are all values. A site is one values file; `ocudu-split/examples/` has a starting point per
mode. A render fails with a message that names any missing value.

Every NF always runs with remote control on `0.0.0.0:8001`, JSON metrics for every layer the agents read, and logs
going to stdout. The `cu-agent` and `du-agent` (`../k8s-ocudu-agents.yaml`) get their KPIs, endpoints
and faults from these.

## Networks

- **F1 (CU ⇄ DU) and remote control** use the pod network. The DU finds the CU through a headless Service.
  F1-C is SCTP, so the CNI must carry SCTP between pods (Cilium: `enable-sctp: true`).
- **F1-U** uses UDP `f1uPort` (2153) on both ends, not 2152. On the pod network the CU's N3 socket already holds
  `podIP:2152`.
- **N2 (to the AMF) and N3 (to the UPF)** are set by `ranNetwork.type`:
  - `none`: the pod network. The AMF must be reachable from pods, and the UPF must be able to send GTP-U back to
    the CU pod IP.
  - `multus`: a second interface on the RAN network. Its address, parent interface and routes are values, and
    the chart creates the NetworkAttachmentDefinition (or uses `ranNetwork.multus.existing`). This mode works the
    same way whatever the UPF is or wherever it sits. `ranNetwork.n2: pod` keeps N3 on it but sends N2 over the
    pod network — the natural choice when the AMF runs in the same cluster.
  - Never route the node's own IP through the RAN network (e.g. an AMF published on the node IP). Calico and
    similar CNIs reach the pod from that IP; with the route the pod stops answering it (arp_filter), loses its pod
    network and F1 breaks. Use `ranNetwork.n2: pod` there.

## 1. Images

```bash
# OCUDU. images/ocudu/Dockerfile = OCUDU-RAN's own docker build plus ZeroMQ: the split-8 ZMQ radio and dev's Sionna
# channel need it, and OCUDU-RAN's build stage leaves it out, so its docker/Dockerfile fails on dev. MARCH is the CPU
# the image is compiled for: "native" when you build on the machine that will run it, otherwise the oldest CPU it
# must run on (e.g. x86-64-v3, skylake-avx512).
git clone -b dev https://github.com/TOSSI-Foundation/OCUDU-RAN.git && git -C OCUDU-RAN checkout a91a0f8e5
docker build -f deploy/ocudu/images/ocudu/Dockerfile --build-arg MARCH=<cpu> -t ocudu/ocudu:dev-a91a0f8e5 OCUDU-RAN

# soft UE (only for du.ru.mode=zmq tests)
docker build -t srsue:23.11 deploy/ocudu/images/srsue
```

Push both images to a registry the cluster pulls from, or load them into each node's runtime. For containerd:
`docker save <image> | sudo ctr -n k8s.io images import -`. RKE2 ships `ctr` under `/var/lib/rancher/rke2/bin`
and uses the socket `/run/k3s/containerd/containerd.sock`.

If the image is built for an instruction set such as AVX-512, set `TOSSIANAF_OCUDU_CPU_FLAGS` (e.g. `avx512f`) in
`ocudu-agent-config`. The DU agent then checks that each node it lands on can run it (`host:cpu-isa`).

## 2. Site values, then validate

```bash
cp deploy/ocudu/ocudu-split/examples/zmq-soft-ue.yaml my-site.yaml     # fill in the <...> fields
deploy/ocudu/validate.sh ocudu/ocudu:dev-a91a0f8e5 -f my-site.yaml
```

`validate.sh` renders the chart and runs OCUDU's own `--dryrun` on the exact CU and DU configs. OCUDU rejects
unknown keys and out-of-range values, so most bad site files fail here instead of in a crash-looping pod. The DU's
cell-level checks (e.g. which MCS tables a search space allows) run only when it starts: watch its first log lines.

## 3. Install

```bash
helm install ocudu deploy/ocudu/ocudu-split -n ocudu --create-namespace -f my-site.yaml
kubectl -n ocudu get pods -o wide
kubectl -n ocudu logs deploy/ocudu-cu | grep -iE 'NG Setup|F1 Setup|connected'
```

## 4. Connect the agents

```bash
kubectl apply -f deploy/k8s-ocudu-agents.yaml
```

The agents' ConfigMap `ocudu-agent-config` must match the chart's names. The chart defaults are: namespace
`ocudu`; Deployments, pod prefixes and app labels `ocudu-cu` / `ocudu-du`; ConfigMaps `ocudu-cu-config` /
`ocudu-du-config`. If you change any of these, update the matching `TOSSIANAF_OCUDU_*` keys and the namespace of the
Role in that file.

Both agents, the tool gateway and infra-agent must run the same `tossi-anaf-agents` build: 0.53 or later.

## ZeroMQ notes

- The DU and the soft UE exchange samples in lock-step. If one of them restarts alone, the other can stay wedged
  waiting for the old peer (DU log: `Waiting for reading samples. Completed N of …`). Restart them together:
  `kubectl -n ocudu rollout restart deploy/ocudu-du deploy/ocudu-ue`.
- After a restart the soft UE takes about 2–3 minutes to find the cell, attach and get its PDU session.
- Both ZMQ links use ClusterIP Services (`<du>-zmq`, `<ue>-zmq`). ZeroMQ resolves a name once, so a stable virtual
  IP is what lets either end come back on a new pod IP.

## Stopping the radio on purpose

Each Deployment's `replicas` value is what is meant to run. Scaling to 0 is a decision, not a fault: the agents
report `du-admin-state` / `cu-admin-state` and heal nothing.

You can do this by hand or by intent:

- **By hand:** `kubectl -n ocudu scale deploy/ocudu-du --replicas=0`.
- **By intent:** use the `set-admin-state` action. It runs only on an operator's request, never as a repair, and
  records who stopped the NF, why and since when as `<label domain>/admin-state*` annotations (agents.tossi.org/).

While the DU is down, its host checks are reported as pre-flight: what a start would meet.

A `helm upgrade` resets `replicas` to `du.replicas`, so keep the site file in step with the radio's intended state.

## Fault tests (ZeroMQ, no radio)

| inject | what the agents should report |
|---|---|
| `kubectl -n ocudu delete pod -l app=ocudu-du` | `nf-ready:ocudu-du` down, then back; `du-f1c` and `du-cell` follow it as effects, not separate roots |
| `kubectl -n ocudu delete pod -l app=ocudu-cu` | CU root; the DU's `du-f1c` is n/a while the CU is down; the DU reconnects, or the DU agent restarts it |
| `kubectl -n ocudu scale deploy/ocudu-du --replicas=0` | `du-admin-state` (n/a, on purpose); the CU's `cu-f1c` is n/a; no repair |
| set a wrong `amf.address`, then `helm upgrade` | `cu-n2` fails with the measured cause in the CU log; DU facts unaffected |
| scale the core's AMF to 0 | `cu-n2` n/a; the core agents heal the AMF |
| `du.pod.resources` asks for more hugepages than the node has | the DU Pending; root `host:hugepages:ocudu-du` (owner infra), not the DU |
