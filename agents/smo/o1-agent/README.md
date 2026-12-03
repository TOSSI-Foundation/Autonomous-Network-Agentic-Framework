<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# TOSSI O1 integration agent

Connects a RAN to the O-RAN SC SMO over O1, and keeps watching that it works. **Rule-based, no LLM**: the checks are fixed, and every
failure is explained from a catalogue of the failures this integration has actually had (`o1_agent/diagnose.py`).

It runs on the **SMO server** and serves **several RANs**. For each RAN it puts one pod on that RAN's Kubernetes cluster — the
NETCONF server ([OCUDU-Netconf](https://github.com/TOSSI-Foundation/OCUDU-Netconf)) and the O1 adapter
([OCUDU-O1-Adaptor](https://github.com/TOSSI-Foundation/OCUDU-O1-Adaptor)), both pulled from the registry as pinned images — mounts
the RAN in SDNC, and checks the data path. The RAN's gNB is not restarted or reconfigured, with one documented exception: the **deep
verify** writes a slice policy value (`RRMPolicyRatio`) through SDNC to the live gNB, waits for the gNB to acknowledge it, and puts the old
value back (`hops.py` `roundtrip`). If the agent or the connection stops in between, the gNB keeps the test value.

```
gNB --WebSocket :8001--> O1 adapter --NETCONF--> NETCONF server <--NETCONF-- SDNC (the SMO)
                          |   +--VES--> collector (faults, registration)
                          +--HTTP POST--> the PM consumer the admin named (an rApp's /pm)
```

## What it checks (`o1_agent/hops.py`)
`ran` (asked of the gNB itself: its WebSocket sends metrics) → `pod` → `adapter` → `mount` (SDNC) → `cm` (read, and a deep round trip:
a change written through SDNC reaches the gNB and is put back) → `fm` (VES) → `pm`. Each check says **found against expected**, with its
evidence, the cause, the fix and who fixes it (agent, RAN, admin, SMO). A check whose prerequisite is broken is *skipped*: you are told
the **first broken link**, not its fallout. `unknown` means the agent cannot see, never "failing".

## Deploy, heal, watch
One click: check → apply → wait for the pod → adapter connected → register in SDNC → set the PM job → verify (deep). A failure the
agent can heal (the pod, the mount, SDNC) is healed and tried again, **the first time only**, at most 2 attempts; a failure that is the
RAN's, the admin's or the SMO's to fix is reported at once. After the first success a RAN is only **watched** (healthy / degraded).

The adapter runs with `--no_restart`: it applies at run time what the gNB takes at run time (slice PRB shares, SSB power, the PM job,
handover), and **refuses** what needs a gNB restart (frequency, bandwidth, PCI, TAC, AMF address), because nothing here can restart the
gNB with a new config file. The refusals show on the RAN's page.

## Run it
The NMS reaches it through its proxy (`/api/o1`, `TOSSI_O1_URL` and `TOSSI_O1_TOKEN` on the NMS): the pages are the group **TOSSI O1** (Overview, Setup).
TOSSI-DEPLOY installs it with the platform (`deps/o1/o1-agent.yml`) as the same `tossi-o1-agent` unit `start.sh` makes.

```
cd o1-agent && sudo ./start.sh          # token in ~/.local/state/tossi-o1/token, settings in /etc/tossi/o1-agent.env
```
Onboard a RAN's cluster once (its administrator): `tools/onboard-ran.sh https://<api-server>:6443` prints a kubeconfig for an account
that can work in one namespace only. Add the RAN with that kubeconfig, the node's IP, and the gNB's WebSocket address.

## Tests
`python3 -m unittest tests.test_agent` (45 tests, a fake world with simulated time; no cluster needed). Every failure the agent explains
is a scenario there.
