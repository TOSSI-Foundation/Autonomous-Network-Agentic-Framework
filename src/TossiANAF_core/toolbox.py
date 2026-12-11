# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
toolbox.py — the single declarative CATALOG of every tool an agent can call.

This is the one source of truth for WHAT tools exist and their CAPABILITY TIER. The tool
*implementations* stay where they are (the PRIMITIVES table in remediation.py + each agent's
domain.extra_primitives); this module only registers each tool's name, tier, destructiveness hint
and a one-line description — the ATTRIBUTES the tool-gateway evaluates when deciding whether THIS
agent may use THIS tool on THIS resource.

Tiers (the blast boundary of a tool, independent of the per-action destructive verb):
  * namespace        — acts only inside the agent's own RBAC namespace (kubectl/bessctl/patch…)
  * api              — a 3GPP SBI call to an NF (read or write over the service-based interface)
  * host-privileged  — escapes the pod to the node/host (nsenter, kubelet, sandbox) — INFRA ONLY

Keeping this catalog separate (metadata only, no impl imports) means it stays import-safe and is the
attribute source `toolgateway.check()` reads from — one readable table that documents the
shared-vs-privileged boundary instead of it being implicit in RBAC + code.
"""
from __future__ import annotations
from TossiANAF_core.names import TAG

# extra-risky kubectl verbs: gated harder by the gateway's autonomy-level rail (L3 proposes these).
_RISKY_VERBS = {"delete", "drain", "cordon", "scale", "replace", "evict", "taint", "patch", "apply"}


def is_risky_kubectl(verb: str) -> bool:
    return (verb or "").lower() in _RISKY_VERBS

# destructive: True (always) | False (never) | "verb" (depends on the kubectl/bessctl verb) |
#              "method" (depends on the SBI HTTP method). The dynamic value is computed per-action by
#              remediation._destructive(); this is the catalog default/hint for documentation + policy.
CATALOG: dict[str, dict] = {
    "kubectl":         {"tier": "namespace",       "destructive": "verb",
                        "desc": "any kubectl verb, scoped to the agent's namespace RBAC"},
    "restart-nf":      {"tier": "namespace",       "destructive": True,
                        "desc": "delete/recreate a network-function pod"},
    "rollout-restart": {"tier": "namespace",       "destructive": True,
                        "desc": "rollout restart a deployment"},
    "patch-config":    {"tier": "namespace",       "destructive": True,
                        "desc": "set ONE key of a YAML config file in a ConfigMap (old value kept as the undo)",
                        "schema": {"required": ["configmap", "key", "path", "value"], "optional": ["restart"]}},
    "bessctl":         {"tier": "namespace",       "destructive": "verb",
                        "desc": "BESS datapath CLI in the UPF pod (show=read, configure=write)"},
    "sbi":             {"tier": "api",             "destructive": "method",
                        "desc": "3GPP SBI call to an NF (GET=read, POST/PUT/PATCH/DELETE=write)"},
    "lookup":          {"tier": "api",             "destructive": False,
                        "desc": "READ-ONLY web search / doc fetch (untrusted hints, verify live)"},
    "knowledge":       {"tier": "api",             "destructive": False,
                        "desc": "READ-ONLY TossiKB: core and RAN specs, how each stack implements them, quirks, code, logs"},
    "host":            {"tier": "host-privileged", "destructive": "verb",
                        "desc": "shell on the host/node"},
    "node":            {"tier": "host-privileged", "destructive": "verb",
                        "desc": "INFRA: nsenter into the host (node exec)"},
    "restart-sandbox": {"tier": "host-privileged", "destructive": True,
                        "desc": "INFRA: force-recreate ONE wedged pod sandbox",
                        "schema": {"required": ["pod"], "optional": ["ns"]}},
    "restore-object":  {"tier": "namespace", "destructive": True,
                        "desc": "UNDO of a model's kubectl change: apply the object as it was before (kept automatically)",
                        "schema": {"required": ["yaml"], "optional": []}},
    "image-presence":  {"tier": "host-privileged", "destructive": False,
                        "desc": "INFRA READ: where an image is on this node — the cluster's runtime and the Docker store",
                        "schema": {"required": ["image"], "optional": []}},
    "import-image":    {"tier": "host-privileged", "destructive": True,
                        "desc": "INFRA: copy an image a failing TossiANAF pod wants from this node's Docker store into "
                                "the cluster's runtime (it is absent there and the registry cannot give it), pin it, "
                                "recreate the failing pods; verified in the runtime",
                        "schema": {"required": ["image"], "optional": []},
                        # how a conclusion names this without its name: 'import the image into containerd', 'the
                        # image exists in Docker but not in the cluster runtime'
                        "named_by": r"\b(?:import|load|copy)\w*\b[^.]{0,60}\bimage\b[^.]{0,60}\b(?:containerd|runtime|"
                                    r"cluster|k8s\.io)\b|\bimage\b[^.]{0,80}\bdocker\b[^.]{0,60}\b(?:not|absent|"
                                    r"missing)\b[^.]{0,40}\b(?:containerd|runtime|cluster)\b"},
    "restart-kubelet": {"tier": "host-privileged", "destructive": True, "needs_approval": True, "reach": "node",
                        "desc": "INFRA: NODE-WIDE kubelet restart (needs approval)"},
    "restart-host-service": {"tier": "host-privileged", "destructive": True,
                             "desc": "INFRA: start (if stopped) or restart ONE systemd service of this server that a "
                                     "failing check of yours names (a dependency's own daemon, e.g. the service a 'run by "
                                     "<unit>' or '<unit> is inactive' reading names) — never the cluster service or "
                                     "remote access; verified running after",
                             "schema": {"required": ["unit"], "optional": ["reason"]},
                             # how a conclusion names what this tool does without its name (live 2026-10-22: "restart
                             # the `tossi-anaf-ptp4l-enp175s0f1.service` unit" — then "no typed action can", to the operator)
                             "named_by": r"\b(?:re)?start\w*\s+(?:the\s+|that\s+)?[`'\"]?[\w@.-]+\.service\b"
                                         r"|[\w@.-]+\.service\b[^.]{0,60}\b(?:inactive|not running|stopped|dead)\b"},
    # ---- OCUDU (RAN) agents: their own namespace only
    "restart-amf-fresh": {"tier": "namespace",     "destructive": True,
                          "desc": "TossiCore: stop the AMF, purge its persisted UE contexts (backed up), start it behind its "
                                  "readiness gate — takes no values",
                          "schema": {"required": [], "optional": ["reason"]}},
    "reconnect-cu-n2": {"tier": "namespace",       "destructive": True,
                        "desc": "OCUDU: restart each CU that holds no N2 association while the AMF is up (operator "
                                "rule) — takes no values; its DUs re-run F1 Setup",
                        "schema": {"required": [], "optional": ["cu", "reason"]}},
    "set-admin-state": {"tier": "namespace",       "destructive": True,
                        "desc": "OCUDU: start / stop a CU or DU ON PURPOSE (operator request only; undo = the opposite)",
                        "schema": {"required": ["state"], "enum": {"state": ["up", "down"]},
                                   "optional": ["reason", "deploy", "du"]}},
    "restart-radio":   {"tier": "namespace",       "destructive": True,
                        "desc": "OCUDU: restart a DU together with its declared radio peer(s) (ZMQ soft UE / RU emulator)",
                        "schema": {"required": [], "optional": ["reason", "du", "released"]}},
    "scale-du":        {"tier": "namespace",       "destructive": True,
                        "desc": "OCUDU: N DUs serve (operator request only): scale-out clones a soft-UE DU after the operator "
                                "gives each new UE's subscriber; scale-in removes the DUs TossiANAF added",
                        "schema": {"required": ["count"], "optional": ["reason", "base"]}},
    "add-du":          {"tier": "namespace",       "destructive": True, "needs_approval": True, "credentials": True,
                        "desc": "OCUDU: the operator's answer to a scale-out question — provision the new soft UE's "
                                "subscriber (infra-agent), create the DU and its UE, verify",
                        "schema": {"required": ["imsi", "key", "opc"], "optional": ["du", "base", "count"]}},
    "ocudu-command":   {"tier": "namespace",       "destructive": True,
                        "desc": "OCUDU: one allowed remote-control command on the CU / DU (log level, radio gains)",
                        "schema": {"required": ["cmd"], "optional": ["args", "du"]}},
    # ---- the RAN layers agent's layer changes (ran_layers_agent/actions.py, 2026-12-07): each returns its undo and may
    #      state an expected_effect (measured; undone when it made things worse). Removing service or restarting the gNB
    #      needs approval; small reversible tuning does not.
    "rl-cell-bar": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: bar a cell (new UEs stop camping on it); undo unbar",
        "schema": {"required": ["plmn", "nci"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-cell-unbar": {"tier": "namespace", "destructive": True,
        "desc": "RAN layers: unbar a cell; undo bar",
        "schema": {"required": ["plmn", "nci"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-cell-lock": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: lock a cell (its UEs are released); undo unlock",
        "schema": {"required": ["plmn", "nci"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-cell-unlock": {"tier": "namespace", "destructive": True,
        "desc": "RAN layers: unlock a cell; undo lock",
        "schema": {"required": ["plmn", "nci"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-slice-ratio": {"tier": "namespace", "destructive": True,
        "desc": "RAN layers: a slice's PRB share (min / max / dedicated %); undo the previous share",
        "schema": {"required": ["plmn", "sst", "min_prb_ratio", "max_prb_ratio", "dedicated_ratio"], "optional": ["sd", "du", "cu", "expected_effect", "reason"]}},
    "rl-ssb-power": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: a cell's SSB block power (dBm, small steps); undo the previous power",
        "schema": {"required": ["plmn", "nci", "ssb_block_power_dbm"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-ru-gain": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: the RU's TX or RX gain (at most 6 dB per step); undo the previous gain",
        "schema": {"required": ["direction", "port", "gain_db"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-ue-sched": {"tier": "namespace", "destructive": True,
        "desc": "RAN layers: one UE's PRB floor / cap and HARQ retransmissions; undo the previous values",
        "schema": {"required": ["ue_index", "plmn", "sst"], "optional": ["sd", "min_prb_policy_ratio", "max_prb_policy_ratio", "max_harq_retx", "du", "cu", "expected_effect", "reason"]}},
    "rl-la-policy": {"tier": "namespace", "destructive": True,
        "desc": "RAN layers: the in-DU link adaptation policy of a cell, off or shadow; undo the previous policy",
        "schema": {"required": ["pci", "mode"], "optional": ["dl_mcs_min", "dl_mcs_max", "ul_mcs_min", "ul_mcs_max", "dl_mcs_backoff", "ul_mcs_backoff", "red_line_bler", "du", "cu", "expected_effect", "reason"]}},
    "rl-la-policy-active": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: the in-DU link adaptation policy of a cell, active; undo the previous policy",
        "schema": {"required": ["pci"], "optional": ["dl_mcs_min", "dl_mcs_max", "ul_mcs_min", "ul_mcs_max", "dl_mcs_backoff", "ul_mcs_backoff", "red_line_bler", "du", "cu", "expected_effect", "reason"]}},
    "rl-handover": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: hand a UE over to a target cell (cannot be undone)",
        "schema": {"required": ["serving_pci", "rnti", "target_pci", "plmn", "tac"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-mobility-config": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: a measurement report config (A3 offset, hysteresis, time to trigger); undo the previous config",
        "schema": {"required": ["report_cfg_id", "report_type"], "optional": ["report_interval_ms", "event_triggered_report_type", "meas_trigger_quantity", "meas_trigger_quantity_offset_db", "hysteresis_db", "time_to_trigger_ms", "du", "cu", "expected_effect", "reason"]}},
    "rl-gnb-config": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: one allowed gNB start-up setting in its ConfigMap, then the DU restarts; undo the old value",
        "schema": {"required": ["key", "value"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-dapp-state": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: activate or deactivate a dApp instance; undo the opposite",
        "schema": {"required": ["instance", "state"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-dapp-config": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: a dApp instance's config keys (only keys it already has); undo the previous values",
        "schema": {"required": ["instance", "set"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-release-ue": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: release a UE to RRC_IDLE, optionally redirected to an NR carrier (cannot be undone)",
        "schema": {"required": ["serving_pci", "rnti"], "optional": ["target_arfcn", "ssb_scs", "du", "cu", "expected_effect", "reason"]}},
    "rl-ru-time-offset": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers: an SDR radio's TX time offset of one sector (us; not on an Open Fronthaul radio); undo the previous offset",
        "schema": {"required": ["sector", "offset_us"], "optional": ["du", "cu", "expected_effect", "reason"]}},
    "rl-la-reset": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers, the operator's: every in-DU link adaptation policy of a DU off",
        "schema": {"required": [], "optional": ["du", "cu", "reason"]}},
    "rl-console": {"tier": "namespace", "destructive": True, "needs_approval": True,
        "desc": "RAN layers, the operator's: one OCUDU remote-control command on the CU, or on a DU with du (no undo)",
        "schema": {"required": ["cmd"], "optional": ["args", "du", "cu", "reason"]}},
    # ---- typed actions (the repairs an LLM may choose). needs_approval (operator 2026-09-26): node-wide
    #      actions and writes to protected data (Mongo records, NRF registrations) — everything else is L4.
    "restart-upf-container": {"tier": "host-privileged", "destructive": True,
                              "desc": "restart one container of ONE UPF via the node runtime; `upf` = the UPF instance "
                                      "('<namespace>/<pod>' as its facts name it), default the primary UPF",
                              "schema": {"required": ["container"], "optional": ["upf"],
                                         "enum": {"container": ["routectl", "bessd", "pfcp-agent"]}}},
    "reregister-ue": {"tier": "api", "destructive": True,
                      "desc": "make ONE UE register again from the network side (AMF OAM purge = network-initiated "
                              "deregistration, re-registration required): its PDU sessions are released in the SMF "
                              "and it comes back with new ones — for a UE whose session state the core lost on one "
                              "side (e.g. the SMF holds it, the UPF does not). A phone re-registers by itself; a soft UE "
                              "(srsUE) only logs the deregistration: the core side is cleared, and the UE itself must "
                              "then restart (its DU agent's own fault)",
                      # which UE: its supi (or imsi), or all_lost — never none (live 2026-10-20: the model chose it 5x
                      # without a supi and each run failed "need the UE's supi")
                      "schema": {"required": [], "optional": ["supi", "imsi", "all_lost", "same_event", "reason"],
                                 "one_of": ["supi", "imsi", "all_lost"]}},
    "set-upf-route": {"tier": "host-privileged", "destructive": True,
                      "desc": "point one destination of the UPF pod at its access/core interface",
                      "schema": {"required": ["dst", "dev"], "enum": {"dev": ["access", "core"]},
                                 "optional": ["via"]}},
    "mount-upf-config": {"tier": "host-privileged", "destructive": True,
                         "desc": "make the UPF pipeline build from its CONFIGURED upf.jsonc (ConfigMap subPath over the "
                                 "image file, once) and restart its upf-0 (StatefulSet backed up); upf = '<namespace>/"
                                 "<pod>' of a scaled-out UPF, else the primary",
                         "schema": {"required": [], "optional": ["upf"]}},
    "restore-upf-backup": {"tier": "host-privileged", "destructive": True, "rollback": True,
                           "desc": "put back a UPF route/ConfigMap change from its backup (the rollback)",
                           "schema": {"required": ["backup"]}},
    "set-upf-config": {"tier": "namespace", "destructive": True,
                       "desc": "set one allow-listed UPF flag in the upf ConfigMap (backed up)",
                       "schema": {"required": ["key", "value"], "enum": {"key": ["measure_flow", "measure_upf"]}}},
    "restart-amf-gated": {"tier": "namespace", "destructive": True,
                          "desc": "restart the AMF behind a readiness gate", "schema": {"required": []}},
    "restart-stale-callers": {"tier": "namespace", "destructive": True,
                              "desc": "restart the NFs still dialing a dead peer", "schema": {"required": []}},
    "scale-nf": {"tier": "namespace", "destructive": True,
                 "desc": "set how many UPFs run (target = the TOTAL wanted): adds each missing UPF in its own "
                         "namespace with its own IPs, UE pool and CPU core, wired to the SMF, N4 association "
                         "verified and rolled back if it fails — or removes the extra ones",
                 "schema": {"required": ["nf"], "optional": ["action", "count", "target", "task_prompt"],
                            "enum": {"action": ["out", "in"]}}},
    "delete-records": {"tier": "namespace", "destructive": True, "needs_approval": True, "reversible": True,
                       "desc": "DATA WRITE: remove database records a diagnosis PROVED stale (e.g. NRF subscriptions "
                               "whose callback address no pod or service has): db, collection, a filter matching "
                               "exactly them and how many you expect; backed up first, restore-data-backup undoes it",
                       "schema": {"required": ["db", "collection", "filter", "expect_count"], "optional": ["reason"]}},
    "provision-subscriber": {"tier": "namespace", "destructive": True, "needs_approval": True, "credentials": True,
                             "desc": "DATA WRITE: provision one SIM (IMSI + its K/OPc from the SIM card data) in the "
                                     "core's provisioning config (simapp -> webui -> UDR); config backed up",
                             "schema": {"required": ["imsi", "key", "opc"], "optional": ["sqn", "device_group"]}},
    "purge-amf-ue-context": {"tier": "namespace", "destructive": True, "needs_approval": True, "reversible": True,
                             "desc": "DATA WRITE: delete persisted AMF UE contexts in Mongo (backed up)",
                             "schema": {"required": [], "optional": ["gutis"]}},
    "deregister-stale-nf": {"tier": "namespace", "destructive": True, "needs_approval": True, "reversible": True,
                            "desc": "DATA WRITE: remove/re-point NRF registrations (backed up)",
                            "schema": {"required": []}},
    "restore-data-backup": {"tier": "namespace", "destructive": True, "needs_approval": True, "rollback": True,
                            "desc": "DATA WRITE: put back Mongo/NRF records from a data write's backup (the rollback)",
                            "schema": {"required": ["backup"]}},
    "reset-smf-ip-allocator": {"tier": "namespace", "destructive": True, "needs_approval": True, "reversible": True,
                               "desc": "DATA WRITE: reset the SMF instance counter in Mongo, restart the SMF once",
                               "schema": {"required": []}},
    "fix-upf-subnet-route": {"tier": "host-privileged", "destructive": True, "desc": "host UPF subnet routes (the HOST's table, not the UPF pod's)"},
    "fix-upf-l2-adjacency": {"tier": "host-privileged", "destructive": True, "desc": "UPF macvlans on the host NIC"},
    "fix-upf-neighbor": {"tier": "host-privileged", "destructive": True, "desc": "re-pin UPF N3/N6 neighbour MACs"},
    "fix-upf-gateway-neighbor": {"tier": "host-privileged", "destructive": True,
                                 "desc": "pin the UPF's next-hop (gateway) MACs inside the UPF pod, read from the "
                                         "interface of this server that holds each gateway"},
    "fix-upf-xdp-queues": {"tier": "host-privileged", "destructive": True,
                           "desc": "an AF_XDP / CNDP UPF: set its ports' RSS table to the NIC queues BESS reads, so no "
                                   "flow lands on a queue nobody reads"},
    "fix-n3-route": {"tier": "host-privileged", "destructive": True,
                     "desc": "route a gNB's / UPF's N3 address on another server via that server (a /32 route) in the HOST's own routing table (not the UPF pod's table BESS reads: set-upf-route)"},
    "restore-host-net": {"tier": "host-privileged", "destructive": True,
                         "desc": "former name of restore-known-good (kept for learned fixes that name it): puts back "
                                 "the recorded host dependencies — takes no values",
                         "schema": {"required": [], "optional": ["reason"]}},
    "restore-known-good": {"tier": "host-privileged", "destructive": True,
                           "desc": "put back exactly what this server's stack served with: the cluster service and "
                                   "every recorded host dependency of the workloads meant to run here (NICs, addresses, "
                                   "routes, forwarding, VFs, PCI drivers, hugepages, PTP daemons and their files), in "
                                   "boot order — from the records, takes no values",
                           "schema": {"required": [], "optional": ["reason"]}},
    "fix-ue-pool-route": {"tier": "host-privileged", "destructive": True, "desc": "UE-pool route via UPF N6"},
    "fix-ue-pool-nat": {"tier": "host-privileged", "destructive": True, "desc": "UE-pool MASQUERADE"},
    "fix-upf-vf-link": {"tier": "host-privileged", "destructive": True,
                        "desc": "keep the UPF's own SR-IOV VFs up (link-state enable) when their port has no carrier, so "
                                "the host and the UPF talk through the NIC's internal switch — the VFs found live by "
                                "the UPF's port MACs, takes no values"},
    "set-tcp-mss-clamp": {"tier": "host-privileged", "destructive": True, "needs_approval": True, "reversible": True,
                          "desc": "HOST: clamp TCP MSS for one configured UE pool, both directions (mangle FORWARD, "
                                  f"rules tagged {TAG}-mss) so GTP-U-encapsulated TCP fits the N3 MTU; mss <= N3 MTU - 84",
                          "schema": {"required": ["pool", "mss"]}},
    "ensure-ttl-index": {"tier": "namespace", "destructive": True, "needs_approval": True, "reversible": True,
                         "desc": "DATA: create the TTL index the NRF's registration expiry needs (NfProfile.expireAt), "
                                 "so registrations of NFs that stopped heart-beating are removed; target and safety "
                                 "checks come from the measured nrf-profile-expiry fact; expired records backed up",
                         "schema": {"required": []}},
    "drop-ttl-index": {"tier": "namespace", "destructive": True, "needs_approval": True, "rollback": True,
                       "desc": "DATA: the undo of ensure-ttl-index — drop that index and put the removed registrations back",
                       "schema": {"required": ["backup"]}},
    "remove-tcp-mss-clamp": {"tier": "host-privileged", "destructive": True, "rollback": True,
                             "desc": "HOST: remove exactly the TCP MSS clamp rules set-tcp-mss-clamp added (the rollback)",
                             "schema": {"required": ["pool", "mss"]}},
    "fix-ip-forward": {"tier": "host-privileged", "destructive": True, "desc": "enable IP forwarding"},
}


# what each change TOUCHES — declared with the action (like its tier), so the master can tell which later fault a
# change may have caused. "cp-config" = the core's provisioning push (simapp -> webui -> every CP NF re-provisions
# and re-registers); an argument that names a workload (nf / deploy / container / pod) is added by touches().
TOUCHES = {
    "scale-nf": ["upf", "smf", "simapp", "cp-config"], "finish-scale-in": ["smf", "webui", "cp-config"], "set-upf-route": ["upf"], "restart-upf-container": ["upf"], "mount-upf-config": ["upf"],
    "set-upf-config": ["upf"], "restore-upf-backup": ["upf"], "restart-amf-gated": ["amf"],
    "purge-amf-ue-context": ["amf"], "deregister-stale-nf": ["nrf"], "restart-stale-callers": [],
    "reset-smf-ip-allocator": ["smf"], "restore-data-backup": ["data"], "delete-records": ["data"],
    "provision-subscriber": ["udr", "udm", "ausf", "simapp", "cp-config"], "restart-sandbox": [], "import-image": [],
    "restart-kubelet": ["node"], "rollout-restart": [], "restart-nf": [],
    "scale-du": ["ran"], "add-du": ["ran"], "reregister-ue": ["amf", "smf"], "reconnect-cu-n2": ["ran"], "restart-amf-fresh": ["amf", "data"],
    "host": ["host"], "node": ["host"], "kubectl": [], "bessctl": ["upf"],
    "set-tcp-mss-clamp": ["host"], "remove-tcp-mss-clamp": ["host"],
    "ensure-ttl-index": ["nrf", "data"], "drop-ttl-index": ["nrf", "data"],
}
_NF_NAMES = ("amf", "smf", "nrf", "ausf", "udm", "udr", "pcf", "nssf", "webui", "simapp", "upf-adapter", "upf",
             "mongodb", "mongo")


def touches(tool: str, args: dict | None) -> list[str]:
    """The NFs / areas a change touched: the action's declared scope + the workload its arguments name."""
    out = list(TOUCHES.get(tool, ["host"] if tool.startswith("fix-") else []))
    if tool.startswith("fix-"):
        out.append("upf")
    a = args or {}
    for k in ("nf", "deploy", "container", "pod", "callers"):
        for v in (a.get(k) if isinstance(a.get(k), list) else [a.get(k)]):
            name = str(v or "").split("/")[-1].lower()
            nf = next((n for n in _NF_NAMES if name == n or name.startswith(n + "-")), None)
            if nf and nf not in out:
                out.append(nf)
    if tool == "delete-records" and str(a.get("collection") or "") in ("Subscriptions", "NfProfile"):
        out.append("nrf")
    if tool in ("restart-upf-container",) or str(a.get("container") or "") in ("bessd", "routectl", "pfcp-agent"):
        if "upf" not in out:
            out.append("upf")
    return sorted(set(out))


# actions only the OPERATOR runs (portal answer): they need data only the operator has (a SIM's K/OPc). The LLM is
# never offered them and is refused if it names one — it would have to invent the data.
OPERATOR_ONLY = {"provision-subscriber", "add-du", "rl-la-reset", "rl-console"}


def validate(tool: str, args) -> str:
    """'' if `args` fit the tool's declared schema, else what is wrong (checked BEFORE the tool runs — the model's
    request is validated, not trusted). Tools without a schema are validated by their own implementation."""
    sch = CATALOG.get(tool, {}).get("schema")
    if not sch:
        return ""
    if not isinstance(args, dict):
        return f"{tool} takes an object of arguments, got {type(args).__name__}"
    missing = [k for k in sch.get("required", []) if args.get(k) in (None, "")]
    if missing:
        return f"{tool} needs {missing}"
    one = sch.get("one_of") or []
    if one and not any(args.get(k) not in (None, "", False, "false", 0) for k in one):
        return f"{tool} needs one of {one} (which one it acts on)"
    allowed = set(sch.get("required", [])) | set(sch.get("optional", [])) | set(sch.get("enum", {}))
    extra = [k for k in args if k not in allowed]
    if allowed and extra:
        return f"{tool} does not take {extra} (it takes {sorted(allowed)})"
    for k, vals in sch.get("enum", {}).items():
        if k in args and args[k] not in vals:
            return f"{tool}: {k} must be one of {vals}, got {args[k]!r}"
    return ""


def tier(tool: str) -> str:
    """The capability tier of a tool (defaults to the safest, namespace)."""
    return CATALOG.get(tool, {}).get("tier", "namespace")


def entry(tool: str) -> dict:
    return CATALOG.get(tool, {"tier": "namespace", "destructive": "verb", "desc": "unregistered tool"})


def autonomous_when_proven(e: dict) -> bool:
    """ONE rule over what an action DECLARES about itself (never a verdict per action): it can be undone (it returns
    an undo — checked against its code by the tests), it reaches no further than one NF's data (not node-wide), and
    it writes no credentials. An action that declares none of this keeps asking — something new never runs
    unasked by accident."""
    return bool(e.get("reversible")) and e.get("reach") != "node" and not e.get("credentials")


def attrs(tool: str, destructive: bool, risky: bool, proven: bool = False, rolling_back: bool = False) -> dict:
    """The attribute bundle a policy layer / tool-gateway evaluates for one tool invocation.
    `destructive`/`risky` are the DYNAMIC per-action values (computed by the caller); `tier` comes from this static
    catalog, and so does `needs_approval` — except that when the cause is PROVEN, an action the rule
    `autonomous_when_proven` clears (undoable, one NF's data, no credentials) needs no human (the operator,
    2026-09-30: "if you have concrete proof, a clear diagnosis and are sure, no approval; if it is risky,
    obviously"). Node-wide or credential-writing or irreversible actions always ask."""
    e = entry(tool)
    ask = bool(e.get("needs_approval", False)) and not (proven and autonomous_when_proven(e)) \
        and not (rolling_back and e.get("rollback"))     # putting back the agent's OWN backed-up change never waits
    return {"tier": e.get("tier", "namespace"), "destructive": bool(destructive),
            "risky": bool(risky), "needs_approval": ask}
