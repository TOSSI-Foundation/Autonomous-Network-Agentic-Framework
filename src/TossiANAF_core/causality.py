# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
causality.py — the deterministic ROOT-CAUSE stage of diagnosis, over perception's facts.

Diagnosis used to see only faults that a hand-written signature matched, and picked the highest-scoring
SYMPTOM (a pdrLookup miss) instead of what caused it (bessd crashed and took the rules and routes with it).
Here every FAILED fact is a node; an edge "A explains B" exists when a failed A is a known cause of a failed
B (EXPLAINS, by fact type — generic, not per incident) and, where both name a UE, it is the same UE. ROOTS
are failed facts nothing else explains; everything a root explains (transitively) is its chain of effects.
Ties between independent roots are ordered by the dependency layers (TossiANAF_core.layers).
"""
from __future__ import annotations

import ipaddress
import re

from TossiANAF_core.layers import LAYERS, layer

# cause-prefix -> effect-prefixes it explains when both FAILED (knowledge by fact type, not by incident)
_UPF_DATA = ("bess-session:", "bess-uplink:", "bess-downlink:", "bess-access-routes", "bess-core-routes",
             "routectl-connected", "bess-pdr-rules", "hop:upf-uplink-forward", "hop:upf-downlink-forward",
             "upf-has-smf-sessions", "upf-route-to-gnb", "log:pfcp-agent", "log:bessd", "log:routectl")
_SESSION = ("pdu:", "ue-service:", "smf-sessions", "upf-has-smf-sessions", "bess-session:", "log:smf", "sbi:smf",
            "log:pfcp-agent")
_HOPS_ALL = ("hop:",)
# the UPF faults a scaled-out UPF reports under its own instance id (<kind>:<namespace>/<pod>)
_UPF_INSTANCE_FAULTS = ("upf-pipeline-config", "bess-pipeline", "routectl-connected", "bess-access-routes",
                        "bess-core-routes", "n4-accept", "bessd-crash-loop", "upf-datapath-pod", "bess-observable")
EXPLAINS: dict[str, tuple[str, ...]] = {
    # platform / RAN
    "node:": ("",),                                            # a sick node explains anything on it
    # a registered server out of reach / a NIC without carrier: its links to the other sites (same server, _explains)
    "server:": ("server-nic:", "site-link:"),
    "server-nic:": ("site-link:",),
    # the LAN path between two servers broken (a cable, a switch port): everything that crosses it — the CU's N2 and
    # N3 to the core, the gNB as the AMF sees it, the UE sessions (live 2026-10-21 three <-> five cut: TossiANAF must name
    # the link, never restart a CU or an AMF for it)
    "site-link:": ("cu-n2", "gnb-n2", "cu-gtpu", "du-gtpu", "ue:", "ue-journey:", "ue-service:", "pdu:", "hop:",
                   "bess-uplink:", "bess-downlink:", "bess-session:", "ng-setup"),
    "pods-not-": ("nf-ready:", "restart:", "log:", "sbi:"),
    # a server's time: the PTP daemons set its clock; a wrong clock stops what checks time (certificates, Kubernetes);
    # Kubernetes down hides and stops everything that runs on it (same server only, see _host_chain). Live 2026-10-22:
    # phc2sys left three's clock at 1970, rke2 refused to start, the DU/CU could not be read, the AMF on five saw no gNB
    "known-good:timing:": ("known-good:timing:", "ptp-lock:", "known-good:clock:", "du-ofh:", "kpi:ofh_"),
    "ptp-lock:": ("ptp-lock:", "known-good:timing:", "known-good:clock:", "du-ofh:", "kpi:ofh_"),
    "known-good:clock:": ("known-good:cluster:", "known-good:pod:", "kube-api:", "recovery:"),
    "known-good:cluster:": ("kube-api:", "known-good:pod:", "gnb-n2", "ng-setup", "ue:", "ue-journey:", "ue-service:",
                            "pdu:", "hop:", "bess-uplink:", "bess-downlink:"),
    "kube-api:": ("nf-ready:", "cu-", "du-", "host:", "host-fit:"),
    "gnb-n2": ("ue:", "ue-journey:", "ue-service:", "pdu:", "hop:", "bess-uplink:", "bess-downlink:", "ng-setup", "log:amf", "sbi:amf"),
    # NF availability
    "nf-ready:": ("sbi:", "log:", "ue:", "ue-journey:", "ue-service:", "pdu:", "nrf-heartbeat:", "subscriber:"),
    "restart:bessd": _UPF_DATA,
    "bessd-crash-loop": _UPF_DATA + ("restart:bessd", "log:bessd"),
    "restart:pfcp-agent": _SESSION + ("pfcp-peer", "pfcp-session-rejects", "n4-association-stable"),
    "restart:routectl": ("bess-access-routes", "bess-core-routes", "routectl-connected", "upf-route-to-gnb"),
    # a restarted AMF has no served TAIs until it polls its config: an NG Setup in that gap is rejected
    "restart:amf": ("ng-setup:", "ue:", "ue-journey:", "ue-service:", "pdu:", "log:amf", "sbi:amf", "log:smf"),
    "amf-stale-ue-context": ("pdu:", "ue:", "ue-journey:", "ue-service:", "sbi:amf", "log:amf", "log:smf", "amf-panics", "sbi-dead-peer", "sbi:smf"),
    "bess-drops": ("bess-uplink:", "bess-downlink:", "hop:upf-uplink-forward", "hop:upf-downlink-forward",
                   "hop:n6-to-host", "ue-journey:"),
    "ue-ip-pool": ("pdu:", "hop:", "bess-uplink:", "bess-downlink:", "bess-session:", "ue-journey:"),
    # the UE never asked for a DNN: that service is missing by the UE's own settings (same UE only, see _ue_of)
    "ue-dnns:": ("ue-service:", "bess-drops"),
    "nrf-stale-profiles": ("sbi-dead-peer", "pdu:", "ue:", "ue-journey:", "ue-service:", "sbi:", "log:"),
    # registrations never expire (no TTL index): the stale records ARE the expired ones (by id / address, see _explains)
    "nrf-profile-expiry": ("nrf-stale-profiles", "sbi-dead-peer", "pdu:", "ue:", "ue-journey:", "ue-service:"),
    # a datapath not built with its configured settings: its packets are mis-parsed / mis-handled
    "upf-pipeline-config": ("bess-drops", "bess-uplink:", "bess-downlink:", "hop:", "ue-service:", "ue-journey:",
                            "pdu:"),
    "sbi:nrf": ("nrf-stale-profiles",),                       # the NRF refusing an NF's re-registration
    # dead callbacks: every NF change makes the NRF call them; the calls time out and the NF's registration fails
    "nrf-stale-subscriptions": ("sbi-dead-peer", "sbi:nrf", "log:nrf", "kpi:nrf_", "pdu:", "ue:", "ue-journey:",
                                "ue-service:"),
    "sbi-dead-peer": ("pdu:", "ue:", "ue-journey:", "ue-service:", "sbi:", "log:"),
    # a live subscriber refusing the NRF's notifications: the NRF refuses the registration that triggered them
    "nrf-register:": ("sbi:", "log:", "ue:", "ue-journey:", "ue-service:", "pdu:", "kpi:registration", "kpi:pdu",
                      "nrf-heartbeat:", "subscriber:"),
    "nrf-notify": ("sbi:nrf", "log:nrf", "log:amf", "log:smf", "kpi:nrf_", "nrf-stale-profiles", "nrf-heartbeat:"),
    "amf-panics": ("pdu:", "ue:", "ue-journey:", "ue-service:", "sbi:amf", "log:amf", "log:smf", "sbi:smf", "smf-sessions"),
    "ng-setup:": ("ue:", "ue-journey:", "ue-service:", "pdu:", "hop:", "bess-uplink:", "bess-downlink:", "smf-sessions", "upf-has-smf-sessions"),
    "restart:": ("log:", "sbi:", "pdu:", "ue:"),
    "rollouts:upf-adapter": ("n4-association-stable", "pfcp-association", "pfcp-peer", "pfcp-session-rejects") + _SESSION,
    "rollouts:": ("log:", "sbi:"),
    "mongo-primary": ("subscriber:", "ue:", "ue-journey:", "ue-service:", "sbi:udr", "log:udr", "nrf-heartbeat:", "mongo-context"),
    "upf-datapath-pod": _UPF_DATA + ("bess-observable", "pfcp-peer", "hop:upf-ingress"),
    # an EMPTY BESS pipeline: no ports/routes/rules, and the pfcp-agent refuses N4 while its datapath is down
    "bess-pipeline": _UPF_DATA + _SESSION + ("pfcp-association", "n4-association-stable", "pfcp-peer",
                                             "pfcp-session-rejects", "hop:upf-ingress"),
    # config / subscribers
    "smf-upf-adapter-intent": ("n4-association-stable", "pfcp-peer", "pfcp-session-rejects") + _SESSION,
    "subscriber:": ("ue:", "ue-journey:", "ue-service:", "log:amf", "log:ausf", "log:udm", "sbi:udm", "sbi:ausf", "sbi:udr"),
    # N4 — the two ends of one link: which explains which is decided by the side perception measured (see _explains)
    "n4-association-stable": _SESSION + ("pfcp-session-rejects", "pfcp-association"),
    "pfcp-association": _SESSION + ("n4-association-stable", "pfcp-session-rejects"),
    # one UPF REFUSING the SMF's association (its own pfcp-agent's reason): the SMF re-associating with THAT UPF
    # (matched by address, see _explains) and that UPF's own N4 facts
    # ... and, like its two N4 siblings, every session the SMF cannot program into that UPF while it refuses (live
    # 2026-10-22: after a pfcp-agent restart the UPF refused every association; the UEs' lost sessions were repaired
    # first — a re-registration cannot help while N4 is down — and the N4 repair waited behind them as 'priority 2')
    "n4-accept": ("n4-association-stable", "pfcp-session-rejects", "pfcp-peer", "pfcp-association") + _SESSION,
    # the N4 relay holding a wrong recovery state for a UPF that did not restart: the SMF's endless re-association
    "n4-relay": ("n4-association-stable", "pfcp-association") + _SESSION,
    "pfcp-peer": _SESSION + ("pfcp-session-rejects",),
    "pfcp-session-rejects": _SESSION,
    # UPF internals
    "routectl-connected": ("bess-access-routes", "bess-core-routes", "upf-route-to-gnb", "bess-uplink:",
                           "bess-downlink:", "hop:upf-uplink-forward", "hop:upf-downlink-forward"),
    "bess-core-routes": ("bess-uplink:", "hop:upf-uplink-forward", "hop:n6-to-host"),
    "bess-access-routes": ("bess-downlink:", "hop:upf-downlink-forward", "upf-route-to-gnb"),
    # a lost session's packets ARE the drops (pdrLookupFail for its TEID): the drops are its symptom, never a rival root
    # (live 2026-10-16: bess-drops took the repair slot from two measured lost sessions; both UEs stayed down 30 min)
    "bess-session:": ("bess-uplink:", "bess-downlink:", "hop:upf-uplink-forward", "hop:upf-downlink-forward",
                      "bess-drops"),
    "upf-has-smf-sessions": ("bess-uplink:", "hop:upf-uplink-forward"),
    "bess-uplink:": ("hop:upf-uplink-forward",),
    "bess-downlink:": ("hop:upf-downlink-forward",),
    # host datapath
    "l2-adjacency-": ("hop:upf-ingress", "hop:l2-to-upf", "hop:n6-to-host", "hop:downlink-into-upf", "bess-uplink:",
                      "bess-downlink:"),
    "host-upf-route-": ("hop:l2-to-upf", "hop:upf-ingress", "hop:n6-to-host", "hop:downlink-into-upf"),
    "host-neighbor-": ("hop:l2-to-upf", "hop:upf-ingress", "hop:downlink-into-upf"),
    # without it the internet's replies DO come back to the host, then leave by the default route: N6 never sees them
    "host-ue-pool-route": ("hop:downlink-into-upf", "hop:downlink-return"),
    "host-ue-pool-nat": ("hop:nat-out", "hop:downlink-return"),
    "host-ip-forward": _HOPS_ALL,
    "upf-route-to-gnb": ("hop:downlink-to-gnb", "hop:upf-downlink-forward", "bess-downlink:"),
    # the trace itself: a hop explains the hops after it (they were not evaluated)
    "hop:": ("hop:",),
}


def _ue_of(fid: str) -> str | None:
    """The UE a fact is about, if any (ue:/pdu:/subscriber: carry an IMSI, bess-*: a UE IP)."""
    if not fid.startswith(("ue:", "ue-journey:", "ue-service:", "ue-dnns:", "pdu:", "subscriber:", "bess-session:",
                           "bess-uplink:", "bess-downlink:", "host-ue-return:")):
        return None
    return fid.split(":", 1)[1] or None


_UE_LEVEL = ("pdu:", "ue:", "ue-journey:", "ue-service:")
_NF_OBJECT_ROOTS = ("nrf-stale-profiles", "nrf-stale-subscriptions", "sbi-dead-peer", "nrf-profile-expiry")


def _objects(f: dict) -> set[str]:
    """The concrete things a fault is about: dead addresses, stale NF instance ids."""
    objs = {str(p) for p in f.get("peers") or []}
    for x in f.get("stale") or []:
        if isinstance(x, dict):
            objs |= {str(x.get("id") or "")} | {str(ip) for ip in x.get("ips") or []}
    return {o for o in objs if len(o) >= 7}


def _names_object(cause: dict, effect: dict) -> bool:
    """The effect's OWN evidence names one of the cause's objects (the failed call went to that dead address / that
    stale instance)."""
    objs = _objects(cause)
    text = " ".join(str(effect.get(k) or "") for k in ("evidence", "first_error", "steps", "cause"))
    return bool(objs) and any(o in text for o in objs)


_RAN_OWNERS = ("cu", "du")


# what a DU serves (its metrics reports, cells, UEs, traffic): every one of them stops when F1 or the radio stops
_DU_SERVICE = ("du-metrics", "kpi:cells_on_air", "kpi:ues_connected", "kpi:dl_throughput_mbps", "kpi:ul_throughput_mbps",
               "kpi:dl_harq_success", "kpi:ul_harq_success")
_DU_CELL = ("du-harq", "du-cell", "du-late-harqs", "du-ue")


def _cls(fid: str) -> str:
    """A RAN fact's type: its id without the instance (DU name / PCI) it is about; a KPI keeps its name."""
    return fid if fid.startswith("kpi:") else fid.split(":", 1)[0]


def _same_inst(cause: dict, effect: dict) -> bool:
    """Both facts are about the same DU and the same CU — or one is about no single instance (a site total)."""
    for k in ("du", "cu"):
        ci, ei = cause.get(k), effect.get(k)
        if ci and ei and ci != ei:
            return False
    return True


# across the RAN <-> core boundary (N2) and CU <-> DU (F1): what the core / a DU sees when a CU is down or refused
_CORE_N2 = ("gnb-n2", "ng-setup")                       # the core's view of the gNB (gnb-n2, ng-setup, ng-setup:<ip>)
_CU_DOWN = ("restart", "nf-ready", "cu-hung", "cu-fatal")  # a CU process not serving: crash, not Ready, hung, fatal
_DU_OF_CU = ("du-f1c", "du-cell", "du-ue", "du-metrics") + _DU_SERVICE[1:]
_CU_CONFIG = ("cu-core-match", "cu-config-readable", "cu-binds", "cu-config", "du-identity")   # config, not caused by the process


def _same_ran(cause: dict, effect: dict) -> bool:
    """Both name the same gNB (its RAN node name) — or one does not say (one CU per site, or the core cannot tell)."""
    a, b = cause.get("ran"), effect.get("ran")
    return not (a and b and str(a) != str(b))


def _cross_ran_core(cause: dict, effect: dict) -> bool | None:
    """N2 and F1 across agents, decided by the side perception MEASURED (like the N4 pair). None = no rule applies.
      * the CU's config does not match what the core serves (cu-core-match, drift on the RAN side): the AMF refuses its
        NG Setup and the CU exits — the CU's own symptoms, the core's lost gNB and its DUs' F1 all follow from it;
        drift on the CORE side: the core's refusal (ng-setup) explains the CU's N2 instead;
      * a CU down (crash, not Ready, hung): the core loses that gNB, its DUs lose F1;
      * the CU's N2 down while the AMF listens: the core's 'no gNB' is the CU's side; the AMF NOT listening on N2 (its
        kernel says so): the CU's N2 is the AMF's side."""
    c, e = cause["id"], effect["id"]
    cc, ec = _cls(c), _cls(e)
    co, eo = cause.get("owner"), effect.get("owner")
    if cc == "config-change":
        # an NF that ran healthy with its previous config and fails with the new one: the change explains that NF's
        # symptoms, what a CU's DUs see, the core's view of a CU, and a CU refusing a DU whose config changed
        if cause.get("status") != "fail":
            return False
        if eo == co:
            return _same_inst(cause, effect) and not e.startswith("host")
        if co == "cu" and eo == "du":
            return bool(cause.get("cu")) and effect.get("cu") == cause.get("cu") and ec in _DU_OF_CU
        if co == "du" and eo == "cu" and ec == "cu-f1c":
            return cause.get("du") in (effect.get("refused") or []) + (effect.get("dus") or [])
        if co == "cu" and eo not in _RAN_OWNERS:
            return e.startswith(_CORE_N2) and _same_ran(cause, effect)
        return False
    if cc == "cu-core-match":
        # whichever side drifted (the fact says which: the fix may be on either side), the mismatch is the one root
        if cause.get("status") != "fail" or cause.get("latent"):
            return False                       # latent: only the CU's NEXT start is refused — nothing follows yet
        if eo == "cu":
            return _same_inst(cause, effect) and ec not in _CU_CONFIG and not e.startswith("host")
        if eo == "du":
            return bool(cause.get("cu")) and effect.get("cu") == cause.get("cu") and ec in _DU_OF_CU
        return e.startswith(_CORE_N2) and _same_ran(cause, effect)
    if c.startswith("ng-setup") and co not in _RAN_OWNERS and eo == "cu":
        # the core REFUSED this gNB because the CORE's served config changed (the CU's did not)
        return ec in ("cu-core-match", "cu-n2") and effect.get("drifted") == "core" and _same_ran(cause, effect)
    if co == "cu" and cc in _CU_DOWN:
        if eo == "du":
            return bool(cause.get("cu")) and effect.get("cu") == cause.get("cu") and ec in _DU_OF_CU
        if eo not in _RAN_OWNERS and e.startswith(_CORE_N2):
            return cause.get("status") == "fail" and effect.get("amf_listening") is not False and _same_ran(cause, effect)
        if eo == "cu" and ec == "cu-core-match":
            return False                       # a crash does not change what the config says
        return None
    if cc == "cu-n2" and eo not in _RAN_OWNERS and e.startswith(_CORE_N2):
        return effect.get("amf_listening") is not False and _same_ran(cause, effect)
    if c == "gnb-n2" and ec == "cu-n2":
        return cause.get("amf_listening") is False
    return None


def _ran_explains(cause: dict, effect: dict) -> bool | None:
    """RAN (OCUDU) knowledge by fact type, scoped by the NF that owns each fact and, for an agent supervising several
    DUs, by the DU each fact is about (`du`). None = no RAN rule applies."""
    c, e = cause["id"], effect["id"]
    cc, ec = _cls(c), _cls(e)
    co, eo = cause.get("owner"), effect.get("owner")
    if ec == "config-change":
        return False                           # what changed in a config is caused by no runtime fault (a crash, a host)
    if ec in ("cu-core-match", "du-identity"):  # a contract mismatch / identity collision: only the change that made it
        return cc == "config-change" and cause.get("status") == "fail" and _same_inst(cause, effect)
    if cc == "du-identity" and cause.get("status") == "fail":
        # two DUs of one CU with the same gNB-DU ID: this DU's F1 refusal (and the CU's missing DU) follow from it
        if eo == co:                           # only the F1 Setup the CU actually refused (the rest follows from it)
            return ec == "du-f1c" and bool(effect.get("rejected_by_cu")) and _same_inst(cause, effect)
        if eo == "cu" and ec == "cu-f1c":
            return not cause.get("cu") or not effect.get("cu") or cause["cu"] == effect["cu"]
        return False
    if cc == "cu-n2" and cause.get("status") == "fail" and ec in ("cu-f1c", "du-f1c") and \
            re.search(r"plmn.?not.?served|PLMNs? (are )?not served", str(effect.get("evidence") or ""), re.I):
        # a CU that serves no PLMN (the AMF refused its NG Setup; OCUDU does not retry) refuses every DU's F1 Setup
        # "PLMN not served by the gNB-CU" — the CU's N2 is the root, not the DU (live 2026-10-21: the DU was restarted
        # 4 times for it)
        return not effect.get("cu") or not cause.get("cu") or effect["cu"] == cause["cu"]
    if c.startswith("site-link:") and eo in _RAN_OWNERS:
        # the LAN path between two servers cut: the RAN's links ACROSS it (the CU's N2 and N3 to the core) follow from
        # it — never the RAN's own internal faults (F1, radio). Live 2026-10-21 three <-> five: TossiANAF must name the
        # link, not restart the CU for it
        return cause.get("status") == "fail" and (ec in ("cu-n2", "cu-gtpu", "du-gtpu") or e == "kpi:amf_connected")
    if c.startswith("host:"):                  # a host prerequisite explains every symptom of the SAME NF on that host
        nf = cause.get("nf")
        if not nf or e.startswith("host"):
            return False
        inst = effect.get("du") or effect.get("cu")
        return inst == nf if inst else eo in (nf, cause.get("nf_owner"))
    x = _cross_ran_core(cause, effect)
    if x is not None:
        return x
    if co in _RAN_OWNERS and cc in ("restart", "du-hung", "cu-hung", "nf-ready"):
        # a crash, a process alive but making no progress, or an NF meant to run but not running explains that NF's own
        # symptoms (and only that DU's, where one agent supervises several)
        skip = ("host", "restart:") if cc == "restart" else ("host", "restart:", "nf-ready:")
        return eo == co and not e.startswith(skip) and _same_inst(cause, effect)
    if cc == "du-f1c" and ec == "cu-f1c":      # the DU is the F1 client: its loss explains the CU's missing DU ...
        if cause.get("cu") and effect.get("cu") and cause["cu"] != effect["cu"]:
            return False                       # a DU of another CU
        return not effect.get("cause_measured") and not cause.get("rejected_by_cu")
    if cc == "cu-f1c" and ec == "du-f1c":      # ... unless the CU REJECTS the DU's setup: then the CU is the cause
        if cause.get("collision"):             # a refusal for a DUPLICATE identity is the DU's config, not CU state
            return False
        return bool(cause.get("cause_measured")) or bool(effect.get("rejected_by_cu"))
    if cc == "du-f1c" and (ec in ("du-cell", "du-ue") or ec in _DU_SERVICE[1:]):    # no F1 Setup: no cell, UE, traffic
        return _same_inst(cause, effect)
    if cc in ("du-radio", "du-radio-rt") and (ec in _DU_SERVICE or ec in _DU_CELL):
        return _same_inst(cause, effect)       # a stalled radio stream: that DU's PHY runs no slot, nothing to report
    if cc == "du-cell" and ec == "du-ue" and cause.get("ok") is False:   # a cell not on air: its UEs cannot attach
        return _same_inst(cause, effect)
    if cc == "du-ofh" and ec in _DU_CELL:      # a cell's fronthaul explains that cell
        return c.split(":", 1)[1] == e.split(":", 1)[1]
    if cc == "cu-n2" and ec in ("cu-pdu-setup", "cu-rrc-setup"):
        return _same_inst(cause, effect)
    if ec == "cu-n2" and (c == "nf-ready:amf" or c.startswith("restart:amf")):   # the core's AMF down explains the CU's N2
        return True
    if ec == "du-ue" and c.startswith("pdu:") and effect.get("no_session") and effect.get("rrc_connected") \
            and effect.get("imsi"):
        # the soft UE reached the cell and asked, but has no PDU session: the core's own record that it REFUSED that
        # UE's session (its IMSI) is the cause, never the radio (live 2026-10-16: the SMF rejected 11 establishments
        # with PFCP cause 72 while the DU agent restarted the radio 14 times)
        return cause.get("status") == "fail" and c.split(":", 1)[1] == str(effect["imsi"]).removeprefix("imsi-")
    if ec == "du-ue" and co not in _RAN_OWNERS and effect.get("data_dead") and effect.get("ue_ip"):
        # a soft UE attached with its session whose DATA is dead: the core's own measurement of THAT UE's user plane (its
        # session missing in the UPF, its packets dropped there) is the cause — matched by the UE's address
        return (cause.get("status") == "fail" and c.startswith(("bess-session:", "bess-uplink:", "bess-downlink:"))
                and _ue_of(c) == str(effect["ue_ip"])
                # the SMF holds no session for that UE: it is using a released one — the UE's own fault, not the UPF's
                and cause.get("smf_active") is not False)
    if co in _RAN_OWNERS or eo in _RAN_OWNERS:
        return False                           # no other cross-links for RAN facts (never pulled into a core rule)
    return None


def _over_interface(nic: dict, effect: dict) -> bool:
    """A host interface of the recorded working state that broke explains what runs over it: a fact naming it as its
    device, or naming an address inside one of the subnets recorded on it (a route's next hop, a UPF address). The
    structure comes from the record and the kernel — no fault is named (live 2026-10-22: 'core' went down on five, and
    the missing UE-pool route through it was repaired first, with a route fix that cannot work on a down interface)."""
    dev = nic["id"].split(":", 2)[2]
    if dev in (effect.get("dev"), (effect.get("dep") or {}).get("dev")):
        return True
    nets = []
    for a in nic.get("addrs") or []:
        try:
            nets.append(ipaddress.ip_network(str(a), strict=False))
        except ValueError:
            continue
    txt = str(effect.get("evidence") or "")
    if re.search(rf"\bdev {re.escape(dev)}\b", txt):
        return True
    for ip in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", txt):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if any(a in n for n in nets):
            return True
    return False


_HOST_CHAIN = ("known-good:timing:", "ptp-lock:", "known-good:clock:", "known-good:cluster:", "kube-api:")


def _host_chain(cause: dict, effect: dict) -> bool | None:
    """One server's time -> clock -> Kubernetes chain (None: not such a pair). Never across servers; between two timing
    daemons only the source explains its follower (ptp4l keeps the hardware clock the phc2sys on the same interface
    copies, never the reverse) and a fact about one daemon explains the other fact about the same daemon (its lock
    and its known-good item); Kubernetes unreachable explains only the facts of the agent that could not read it."""
    c, e = cause["id"], effect["id"]
    if not c.startswith(_HOST_CHAIN):
        return None
    if cause.get("server") and effect.get("server") and cause["server"] != effect["server"]:
        return False
    tc = c.split(":")[-1] if c.startswith(("known-good:timing:", "ptp-lock:")) else ""
    te = e.split(":")[-1] if e.startswith(("known-good:timing:", "ptp-lock:")) else ""
    if tc and te:
        if tc == te:
            return c.startswith("known-good:timing:") and e.startswith("ptp-lock:")
        dc, _, ic = tc.partition("-")
        de, _, ie = te.partition("-")
        return dc == "ptp4l" and de == "phc2sys" and ic == ie
    if c.startswith("kube-api:") and cause.get("owner") != effect.get("owner"):
        return False
    # decided here, whole: the RAN rules after this refuse any non-RAN cause of a CU/DU agent's fact (live 2026-10-22:
    # three's down cluster never explained the CU/DU agents' "cannot read Kubernetes", shown as a second problem)
    rule = next(pre for pre in sorted(EXPLAINS, key=len, reverse=True) if c.startswith(pre))
    return any(e.startswith(p) for p in EXPLAINS[rule])


def _explains(cause: dict, effect: dict) -> bool:
    c, e = cause["id"], effect["id"]
    if c == e:
        return False
    if c in ("pods-not-unhealthy", "pods-not-wedged") and e.startswith("nf-ready:"):
        # a pod failing on its image / crashing (or wedged) explains its OWN workload not being ready, whichever agent
        # watches it (ahead of the RAN / host rules): the pod's name is that workload's — Deployment <w>-<hash>-<5>,
        # StatefulSet <w>-<n>, DaemonSet <w>-<5> (live 2026-10-28: the CU's image was gone from three's runtime; the
        # infra agent saw it, the CU agent saw 0/1 Ready, and the repair was refused as "no live service is failing")
        own = re.compile(re.escape(e.split(":", 1)[1]) + r"-(?:[a-z0-9]{6,10}-[a-z0-9]{5}|\d+|[a-z0-9]{5})")
        return any(own.fullmatch(str(p).split("/", 1)[-1]) for p in cause.get("pods") or [])
    hc = _host_chain(cause, effect)
    if hc is not None:
        return hc
    ran = _ran_explains(cause, effect)
    if ran is not None:
        return ran
    if c.startswith("known-good:nic:") and _over_interface(cause, effect):
        return True
    if c.startswith(("server:", "server-nic:")) and effect.get("server") and cause.get("server") \
            and effect["server"] != cause["server"] and effect.get("peer") != cause["server"]:
        return False                           # another server's NIC / link
    if cause.get("upf") and effect.get("upf") and cause["upf"] != effect["upf"]:
        return False                           # two different UPFs: one's fault never explains the other's symptoms
    if cause.get("upf") and ":" in c and not effect.get("upf") and c.split(":", 1)[0] in _UPF_INSTANCE_FAULTS \
            and e.startswith(("hop:", "ue-service:", "ue-journey:", "pdu:", "ue:", "du-ue:")):
        # a scaled-out UPF's own fault (its fact names the instance) and an effect naming no UPF (a hop, a UE): the UEs
        # are served by the primary unless a fact ties them to this one (live 2026-10-16: upf2's config drift was
        # blamed for the primary's hop:upf-ingress and so cleared to act)
        return False
    if effect.get("cause_measured") and (effect.get("flushed_at") or effect.get("smf_only")) \
            and (layer(c) >= layer(e) or cause.get("event") or c.startswith("restart:")):
        # a session its UPF measurably DELETED when its PFCP connection dropped has that cause, measured: a type rule
        # of its own layer or above (live 2026-10-15: the SMF re-associating with ANOTHER UPF) must not swallow it. A
        # failure in an EARLIER layer still comes first — nothing above it can be repaired while it fails (live
        # 2026-10-22: the UPF refused every N4 association; the sessions' re-registration was tried first). A PAST event
        # (a crash that is over) is never "repaired first": what it measurably deleted is a root of its own
        return False
    if c == "n4-association-stable" and cause.get("target_upfs") is not None and effect.get("upf") \
            and effect["upf"] not in cause["target_upfs"]:
        return False                           # the SMF re-associates with ANOTHER UPF: this one's facts are not its effects
    if c.startswith("ue-dnns:") and e == "bess-drops":
        # the drops are that UE's own traffic on the one DNN it asked for (live 2026-09-30: internet traffic on the IMS
        # tunnel) only when EVERY decoded uplink flow of the window came from that UE — any other UE's traffic in the
        # window leaves the drops a BESS question
        imsis = [str(x) for x in effect.get("wire_imsis") or []]
        return imsis == [c.split(":", 1)[1]]
    if c == "nrf-profile-expiry" and e in ("nrf-stale-profiles", "sbi-dead-peer"):
        # only the stale records / dead addresses that ARE expired registrations
        return bool(_objects(cause) & (_objects(effect) | {str(x) for x in effect.get("peers") or []}))
    if c.startswith(_NF_OBJECT_ROOTS) and e.startswith(_UE_LEVEL):
        # a stale NRF record / dead callback / dead peer explains a UE's failure only when that failure NAMES one of
        # its objects — by fact type alone (live 2026-09-30) a UE that never asked for 'internet' had its missing
        # session pinned on the NRF for hours, and the NRF faults took the slot kept for live UE faults
        return _names_object(cause, effect)
    rule = next((pre for pre in sorted(EXPLAINS, key=len, reverse=True) if c.startswith(pre)), None)
    if rule is None or not any(e.startswith(p) for p in EXPLAINS[rule]):
        return False
    if c.startswith("hop:") and e.startswith("hop:"):          # only DOWNSTREAM hops
        return (cause.get("order", 0) < effect.get("order", 0)) if "order" in cause else layer(c) <= layer(e)
    if c.startswith("n4-accept") and e == "n4-association-stable":
        # the SMF keeps re-associating with the UPF that refuses it — when the SMF's log names its targets, only the UPF
        # known by one of those addresses (with several UPFs, the others associate fine)
        tg = {str(x) for x in effect.get("targets") or []}
        known = {str(x) for x in cause.get("addresses") or []} | ({str(cause["node"])} if cause.get("node") else set())
        return not tg or bool(tg & known)
    if {c, e} == {"pfcp-association", "n4-association-stable"}:
        # the silent side is upstream: a UPF that receives nothing (side cp) is an effect of the SMF's association;
        # a UPF that receives but does not answer / accept (side upf) is the cause of the SMF re-associating
        upf = cause if c == "pfcp-association" else effect
        side = upf.get("side") or upf.get("owner")
        return side == "upf" if c == "pfcp-association" else side == "cp"
    if c == "sbi-dead-peer" and e.startswith(("sbi:", "log:")):
        # an NF calling a dead address explains the errors of the NFs that CALLED it, and errors elsewhere only when
        # they involve that call (the NRF, or the dead address): live 2026-09-29 the rule took every NF's log errors,
        # and the SMF's heartbeats to a removed UPF were investigated as part of the NRF's dead subscribers
        nf = e.split(":", 1)[1].split("/")[0].lower()
        callers = [str(x).lower() for x in cause.get("callers") or []]
        text = str(effect.get("evidence") or "").lower()
        if not (any(nf == x or nf.startswith(x + "-") for x in callers) or "nrf" in text
                or any(str(p) in text for p in cause.get("peers") or [])):
            return False
    if c in ("nrf-stale-profiles", "nrf-stale-subscriptions") and e == "sbi-dead-peer" and "peers" in cause:
        return bool({str(p) for p in cause.get("peers") or []} & {str(p) for p in effect.get("peers") or []})
    if c == "nrf-stale-profiles" and e == "sbi-dead-peer":
        # a stale registration explains a call to a dead address only when that address is one of ITS addresses (live
        # 2026-09-29: the SMF left at 10.42.0.164 was made the root of the NRF calling a gone AMF at 10.42.0.73)
        ips = {str(ip) for x in cause.get("stale") or [] if isinstance(x, dict) for ip in x.get("ips") or []}
        return bool(ips & {str(p) for p in effect.get("peers") or []})
    if c == "nrf-stale-profiles" and e.startswith("sbi:nrf"):
        return False                                           # the NRF's own errors are not caused by what it holds
    if c.startswith("sbi:nrf") and e == "nrf-stale-profiles":
        # the NRF answering 5xx to an NF's re-registration (PUT nf-instances/<id>) is why THAT instance stays at its old
        # address (live: the restarted SMF's PUTs got 500 and the NRF kept it at the dead IP)
        ids = [str(x.get("id")) for x in effect.get("stale") or [] if isinstance(x, dict) and x.get("id")]
        text = str(cause.get("evidence") or "")
        return any(i in text for i in ids)
    uc, ue = _ue_of(c), _ue_of(e)
    same_kind_ue = uc and ue and (uc.count(".") == ue.count("."))   # both IMSIs or both IPs
    if same_kind_ue and uc != ue:                               # per-UE facts explain only the same UE
        return False
    if c.startswith("subscriber:") and e.startswith("ue:") and uc != ue:
        return False
    return True


def _same_object(cause: dict, effect: dict) -> bool:
    """Linked by the OBJECT, not by a rule for the pair: a failure about one UE (its IP / IMSI in the fact id) is
    explained by an upstream failure whose own structured lists name exactly that UE (e.g. the addresses a fault
    lists as affected). Generic — any fact that names its objects in a list field links this way; nothing is written
    for a particular pair of faults."""
    obj = _ue_of(effect["id"])
    if not obj or cause["id"] == effect["id"] or _ue_of(cause["id"]) or layer(cause["id"]) > layer(effect["id"]):
        return False
    if effect.get("cause_measured") and (effect.get("flushed_at") or effect.get("smf_only")):
        return False                           # its own measured cause (see _explains): no list that names it explains it
    for k, v in cause.items():
        if k in ("id", "evidence", "status", "ok") or not isinstance(v, (list, tuple)):
            continue
        if any(str(x) == obj for x in v):
            return True
    return False


EVENT_WINDOW_S = 3600
EVENT_LINK_S = 300          # a failure that began within this long after an event is linked to it


def _events(facts: list[dict]) -> list[dict]:
    """Past events that may still be the cause of what fails NOW: a container crash/restart or a rollout.
    Their own fact may read ok again (the container is up) while their damage persists."""
    return [{**f, "event": True, "at": f.get("finished_at") or f.get("last_at")} for f in facts
            if f.get("status") != "fail" and f["id"].startswith(("restart:", "rollouts:"))
            and (f.get("finished_at") or f.get("last_at")) and not f.get("self_caused")]


def _event_explains(ev: dict, effect: dict, now: float) -> bool:
    """A past event explains a current failure only if the failure BEGAN in the event's wake (effect `since`
    within EVENT_LINK_S after it) — then it does for as long as the damage persists. A failure that cannot
    say when it began is linked only to an event in the last EVENT_WINDOW_S."""
    if not _explains(ev, effect):
        return False
    since = effect.get("since") or effect.get("first_failed_at")
    if since:
        return ev["at"] - 5 <= since <= ev["at"] + EVENT_LINK_S
    return now - ev["at"] <= EVENT_WINDOW_S


def analyze(facts: list[dict], now: float | None = None) -> dict:
    """-> {"roots": [ {fact, explains:[ids], layer} ... upstream first ], "explained": {effect: [causes]}}.
    Roots are failed facts nothing explains, plus recent EVENTS that explain at least one current failure."""
    import time as _t
    now = now or _t.time()
    failed = [f for f in facts if f.get("status") == "fail"]
    # which UPF(s) the SMF keeps re-associating with: the n4-accept facts whose addresses are its targets
    for f in failed:
        if f["id"] == "n4-association-stable" and f.get("targets"):
            tg = {str(x) for x in f["targets"]}
            f["target_upfs"] = sorted({x["upf"] for x in facts if x["id"].startswith("n4-accept") and x.get("upf")
                                       and tg & ({str(a) for a in x.get("addresses") or []} | {str(x.get("node"))})})
    events = [e for e in _events(facts) if any(_event_explains(e, f, now) for f in failed)]
    hops = [f for f in facts if f["id"].startswith("hop:")]
    for i, h in enumerate(hops):                                # the trace is ordered: keep that order
        h.setdefault("order", i)
    causes: dict[str, list[str]] = {f["id"]: [] for f in failed}
    for c in failed + events:
        for e in failed:
            if _event_explains(c, e, now) if c.get("event") else (_explains(c, e) or _same_object(c, e)):
                causes[e["id"]].append(c["id"])
    for e in failed:                  # a log anomaly tied to failing services only by TIME is an effect of those failures
        if not causes[e["id"]] and e.get("tied_to"):
            causes[e["id"]] = [t for t in e["tied_to"] if t in causes and t != e["id"]]

    def effects_of(root: str) -> list[str]:
        seen, stack = [], [root]
        while stack:
            cur = stack.pop()
            for e, cs in causes.items():
                if cur in cs and e not in seen and e != root:
                    seen.append(e)
                    stack.append(e)
        return seen

    roots = events + [f for f in failed if not causes[f["id"]]]
    # a cycle (A explains B explains A) leaves no root: take the most upstream member of the cycle
    if failed and not roots:
        roots = [min(failed, key=lambda f: (layer(f["id"]), f["id"]))]
    roots.sort(key=lambda f: (layer(f["id"]), -len(effects_of(f["id"])), f["id"]))
    # a past EVENT is only a root if it explains something a stronger root does not already explain (a 05:02
    # adapter rollout does not explain a session lost to a 05:09 bessd crash that already explains it)
    kept, covered = [], set()
    for r in roots:
        fx = set(effects_of(r["id"]))
        if r.get("event") and fx <= covered:
            continue
        kept.append(r)
        covered |= fx
    roots = kept
    return {"roots": [{"fact": r, "explains": effects_of(r["id"]),
                       "layer": LAYERS[layer(r["id"])][0] if layer(r["id"]) < len(LAYERS) else "other"} for r in roots],
            "explained": {e: cs for e, cs in causes.items() if cs},
            "failed": [f["id"] for f in failed]}


def predicted(cause: dict, facts: list[dict]) -> list[str]:
    """What a failing fact will break NEXT: the facts that still read ok but that it would explain if they failed (the
    same rules, applied ahead of time) — their owners are told before it happens, and spend nothing on it when it
    does. Facts that carry their reason only once they fail are judged as plain failures."""
    if cause.get("status") != "fail":
        return []
    out = []
    for f in facts:
        if f.get("status") != "ok" or f["id"] == cause["id"] or f["id"].startswith(("kpi:", "log:", "hop:")):
            continue
        try:
            if _explains(cause, {**f, "status": "fail", "ok": False}):
                out.append(f["id"])
        except Exception:  # noqa: BLE001 — a fact missing a field a rule reads is no prediction
            continue
    return out


def render(a: dict) -> str:
    if not a["roots"]:
        return "no failed facts"
    parts = []
    for r in a["roots"]:
        f = r["fact"]
        parts.append(f"ROOT {f['id']}{' (past event)' if f.get('event') else ''} (owner {f['owner']}, {r['layer']}) "
                     f"-> explains {len(r['explains'])}: "
                     f"{r['explains'][:6]}")
    return " || ".join(parts)
