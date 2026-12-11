# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
layers.py — the dependency order of facts, shared by the master's judge and by diagnosis: a failure in an
earlier layer explains failures in later ones (no gNB explains no sessions; no N4 explains no sessions,
which explains no user-plane traffic). Concurrent fact-grounded faults are handled upstream first.
"""
from __future__ import annotations

# dependency order: a failure in an earlier layer explains failures in later ones
LAYERS = (
    ("platform", ("node:", "pods-not-", "host:", "server:", "server-nic:", "site-link:",
                  "known-good:", "ptp-lock:", "kube-api:")),          # the host state the stack served with: under everything          # host: = the RAN NFs' host prerequisites (CPU, hugepages, PTP)
    ("ran", ("gnb-n2", "ng-setup", "gnb-n3")),
    ("nf", ("nf-ready:", "upf-datapath-pod", "bess-observable", "bess-pipeline", "upf-instance:", "upf-facts", "datapath-facts", "mongo-",
            "nrf-heartbeat:", "nrf-register:", "restart:", "rollouts:", "amf-panics", "amf-stale-ue-context", "bessd-crash-loop", "nrf-profile-expiry", "nrf-stale-profiles", "nrf-stale-subscriptions", "nrf-notify", "sbi-dead-peer")),
    # the RAN NFs (CU/DU agents): their transport (N2/F1/E1/N3 binds) before their radio and service outcomes
    ("ran-transport", ("cu-n2", "cu-f1c", "cu-e1", "du-f1c", "cu-binds", "du-binds", "cu-gtpu", "du-gtpu",
                       "cu-metrics", "du-metrics", "cu-fatal", "du-fatal")),
    ("ran-radio", ("du-radio", "du-ofh", "du-cell", "du-ue", "du-late-harqs", "du-harq", "cu-rrc-setup", "cu-pdu-setup",
                   "cu-resources", "du-resources",
                   # the RAN layers agent's per-layer facts (PHY, MAC, RLC, PDCP, RRC, slice, RU): radio quality
                   "rl-")),
    ("config", ("smf-upf-adapter-intent", "ue-ip-pool", "cu-core-match", "config-change:", "du-identity")),
    ("subscriber", ("subscriber:",)),
    ("n4", ("n4-relay", "n4-accept", "pfcp-association", "n4-association-stable", "pfcp-peer", "pfcp-session-rejects")),
    ("ue", ("ue:", "ue-dnns:", "ue-journey:", "ue-service:", "pdu:")),
    ("session", ("smf-sessions", "upf-has-smf-sessions")),
    ("host-datapath", ("host-upf-route-", "host-upf-vf-link-", "l2-adjacency-", "host-neighbor-", "host-ue-pool-", "host-ue-return:",
                       "host-ip-forward",
                       "upf-next-hops", "upf-route-to-gnb")),
    ("upf-bess", ("upf-pipeline-config", "routectl-connected", "bess-core-routes", "bess-session:", "bess-uplink:", "bess-downlink:",
                  "bess-view", "bess-drops")),
    ("user-plane", ("hop:",)),
    ("nf-logs", ("sbi:", "log:")),
    ("kpi", ("kpi:",)),
)


def layer(fid: str) -> int:
    return next((i for i, (_, pre) in enumerate(LAYERS) if fid.startswith(pre)), len(LAYERS))
