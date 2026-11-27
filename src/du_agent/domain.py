# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
du_agent/domain.py — the OCUDU DU domain (data + perception; the engines are shared).

ONE agent supervises EVERY DU of the site (operator 2026-10-14): each DU Deployment carrying the DU component label
is one instance — its own pod, config, metrics feed, radio peer(s) and facts. Per-DU fact ids carry the instance
(`du-f1c:ocudu-du-2`) and a `du` attribute, so two DUs never collide in the master and causality only links a DU's
symptoms to that same DU. Cells are per PCI (unique per site) and carry the `du` they belong to. KPIs are site totals.

One `odu` binary runs every split; the RU section of each DU's config says which: ru_sdr (split 8: zmq / uhd),
ru_ofh (O-RAN split 7.2), split 6 (FAPI). What it perceives, per DU:
  KPIs      from the DU's Remote-Control JSON metrics: "cells" (scheduler, per cell and per UE), "du" (MAC),
            "du_low" (PHY), "ru" (split 7.2 OFH), "rlc_metrics", "app_resource_usage"; split-8 radio real-time
            errors from the log-metrics line "Late: N; Underflow: N; Overflow: N;".
  ENDPOINTS F1-C to the CU-CP (kernel SCTP), F1-U, E2, remote control; bind addresses vs what the pod holds.
  CELLS     every configured / reporting cell: on air, FAPI error indications, late HARQs, HARQ success, RACH.
  RADIO     split 7.2: fronthaul timing; split 8: late/underflow/overflow, a stalled sample stream, device errors.
  PROCESS   restarts, fatal lines, liveness by progress (a hung / stopped DU is Running and Ready to Kubernetes).
  HOST      everything its split needs from the node (hostspec) + a can-it-run verdict.

It heals its OWN faults (owner 'du') in its namespace; NO fault->fix rules: the LLM + skills diagnose, fixes are
learned only after they verify (and generalise over DU instances).
"""
from __future__ import annotations

import json
import os
import re
import time

from TossiANAF_core import deploymode, hostspec, kubeapi, ocudu, ranscale, restarts, tools
from TossiANAF_core.model import Domain, FaultSignature, Kpi, Match, Runbook, Signals, Step, fact
from TossiANAF_core.names import LABEL

# this instance's name: du-agent for the first RAN stack watched, du-agent-<server> for each further one (the fleet
# supervisor sets AGENT_NAME; operator 2026-11-27: every stack has its own agents)
NAME, OWNER = (os.getenv("AGENT_NAME") if str(os.getenv("AGENT_NAME") or "").startswith("du-agent") else "du-agent"), "du"
# the DU this agent watched before it supervised many: the fallback instance while no DU carries the component label
PRIMARY = os.getenv("TOSSIANAF_OCUDU_DU_DEPLOY", "ocudu-du")
INSTANCES = os.getenv("TOSSIANAF_OCUDU_DU_INSTANCES", "app.kubernetes.io/component=du")    # every DU Deployment
PEERS_ANNOTATION = LABEL + "radio-peers"
# the PRIMARY's radio peers when its Deployment does not declare them (the annotation does, per DU)
RADIO_PEERS = [x.strip() for x in os.getenv("TOSSIANAF_OCUDU_DU_RADIO_PEERS", "").split(",") if x.strip()]
CU_DEPLOY = os.getenv("TOSSIANAF_OCUDU_CU_DEPLOY", "ocudu-cu")     # the peer: an F1 loss while the CU is down is not ours
PRIMARY_CONFIGMAPS = [x.strip() for x in os.getenv("TOSSIANAF_OCUDU_DU_CONFIGMAPS", "ocudu-du-config").split(",") if x.strip()]
CONFIG_FILES = [x.strip() for x in os.getenv("TOSSIANAF_OCUDU_DU_CONFIG_FILES", "").split(",") if x.strip()]
RUNTIME = [x.strip() for x in os.getenv("TOSSIANAF_OCUDU_DU_RUNTIME_CONFIG", "/tmp/du.yml").split(",")]
HARQ_NOK_MAX = float(os.getenv("TOSSIANAF_OCUDU_HARQ_NOK_MAX", "0.10"))
BLER_MAX = float(os.getenv("TOSSIANAF_OCUDU_BLER_MAX", "0.10"))
OFH_LATE_MAX = float(os.getenv("TOSSIANAF_OCUDU_OFH_LATE_MAX", "0.001"))      # late+early share of UL packets
# graded (operator 2026-10-21): above OFH_LATE_MAX "some uplink packets late"; "fronthaul timing broken" only when it is
# heavy (above OFH_BROKEN) or symbols / PRACH occasions / downlink messages are missed — 0.18 % late read "broken"
OFH_BROKEN = float(os.getenv("TOSSIANAF_OCUDU_OFH_BROKEN", "0.05"))
CELL_GRACE_S = int(os.getenv("TOSSIANAF_OCUDU_CELL_GRACE_S", "120"))          # a just-started DU may not be on air yet
MSG3_NOK_MIN = int(os.getenv("TOSSIANAF_OCUDU_MSG3_NOK_MIN", "10"))           # failed Msg3s in the window before judging
MSG3_OK_SHARE_MIN = float(os.getenv("TOSSIANAF_OCUDU_MSG3_OK_SHARE_MIN", "0.25"))   # decoded share below this: failing
# what decides how loud a phone sends its Msg3, beside OCUDU's own defaults (OCUDU-RAN
# apps/units/flexible_o_du/o_du_high/du_high/du_high_config.h): (cell_cfg section, key, OCUDU default)
UL_POWER = (("prach", "preamble_rx_target_pw", -100), ("pusch", "msg3_delta_preamble", 6),
            ("pusch", "p0_nominal_with_grant", -76))
COMMANDS = {x.strip() for x in os.getenv("TOSSIANAF_OCUDU_DU_COMMANDS", "log,tx_gain,rx_gain").split(",") if x.strip()}
_FOCUS = (r"F1 ?Setup|F1AP|SCTP|assoc|Reached maximum|Cell|PRACH|RACH|Late:|Underflow|Overflow|UHD|uhd|OFH|ofh|eCPRI|"
          r"PTP|error|fatal|assert|panic|Exiting|Waiting for reading samples")


# --- the DU instances ---------------------------------------------------------------------------------- #
class DU:
    """One DU: its Deployment, pod, config, metrics feed and radio peers."""

    def __init__(self, name: str, configmaps: list[str] | None = None):
        self.name = name
        self.cfg = ocudu.NFConfig(configmaps or [f"{name}-config"], CONFIG_FILES, runtime_paths=RUNTIME)
        self.feed = ocudu.MetricsFeed(f"du:{name}", self.resolve)
        self.peers: list[str] = []
        self._pod = {"name": None, "ip": None, "at": 0.0}

    def pod(self) -> tuple[str | None, str | None]:
        if time.time() - self._pod["at"] > 15:
            name = ocudu.nf_pod([self.name])
            ip = tools._kubectl(["get", "pod", name, "-o", "jsonpath={.status.podIP}"]).strip() if name else None
            self._pod.update(name=name, ip=ip if ip and not ip.startswith("[") else None, at=time.time())
        return self._pod["name"], self._pod["ip"]

    def resolve(self):
        pod, ip = self.pod()
        # loopback: a forward through the cluster's API; another server's cluster: a forward over the target's API
        return ocudu.reach(self.cfg.get(pod)[0], ip, tools.NS, pod)

    def snap(self) -> dict:
        self.feed.start()
        return self.feed.snapshot()


_DUS: dict[str, DU] = {}
_SEEN = {"at": 0.0, "names": []}


def _configmaps_of(dj: dict) -> list[str]:
    vols = (((dj.get("spec") or {}).get("template") or {}).get("spec") or {}).get("volumes") or []
    return [v["configMap"]["name"] for v in vols if isinstance(v.get("configMap"), dict) and v["configMap"].get("name")]


def instances() -> list[DU]:
    """Every DU of the site, by its component label; the PRIMARY alone while none carries the label."""
    if time.time() - _SEEN["at"] > 15:
        try:
            items = json.loads(tools._kubectl(["get", "deploy", "-l", INSTANCES, "-o", "json"]) or "{}").get("items") or []
        except ValueError:
            items = []
        names = []
        for dj in sorted(items, key=lambda d: d["metadata"]["name"]):
            n = dj["metadata"]["name"]
            names.append(n)
            du = _DUS.get(n) or _DUS.setdefault(n, DU(n, _configmaps_of(dj) or None))
            ann = (dj.get("metadata") or {}).get("annotations") or {}
            du.peers = [x.strip() for x in (ann.get(PEERS_ANNOTATION) or "").split(",") if x.strip()] or (
                RADIO_PEERS if n == PRIMARY else [])
        # ...and every Deployment whose config runs a DU part, whatever its labels (live 2026-11-14: the TossiRAN gNB
        # chart sets no component label; the DU agent never saw the monolithic gNB it was meant to watch)
        for n, cms, _roles in ocudu.discover_ran(tools._kubectl, ocudu.DU_ROLES):
            if n not in names:
                names.append(n)
                _DUS.setdefault(n, DU(n, cms or None))
        if not names:                                   # no DU found: the one this agent was configured for
            names = [PRIMARY]
            _DUS.setdefault(PRIMARY, DU(PRIMARY, PRIMARY_CONFIGMAPS)).peers = RADIO_PEERS
        _SEEN.update(at=time.time(), names=sorted(names))
    return [_DUS[n] for n in _SEEN["names"]]


def instance(name: str | None) -> DU | None:
    """A DU by name; with no name, the only DU (None when there are several: the caller must say which)."""
    dus = instances()
    if not name:
        return dus[0] if len(dus) == 1 else None
    return next((d for d in dus if d.name == name), None) or _DUS.get(name)


# --- KPIs: site totals over every DU --------------------------------------------------------------------- #
def _all_cells() -> dict:
    out = {}
    for du in instances():
        out.update(du.snap()["cells"])
    return out


def _ues() -> list[dict]:
    return [u for c in _all_cells().values() for u in (c["data"].get("ue_list") or []) if isinstance(u, dict)]


def _radio_off_on_purpose(c: dict) -> bool:
    """Every radio peer of this DU is stopped on purpose (replicas 0): its cell is off by the operator's intent."""
    states = [ocudu.deploy_state(p) for p in c.get("peers") or []]
    return bool(states) and all(x and x.get("admin_down") for x in states)


def cells_on_air() -> Kpi:
    if not any(du.snap()["state"].get("last_msg") for du in instances()):
        return Kpi("cells_on_air", None, None, "no DU metrics")
    n = len(_all_cells())
    # a DU whose radio is off on purpose is not expected on air (live 2026-10-21: the soft UE scaled to 0 left the
    # cell facts n/a but this KPI failing, and the DU agent 'saw a problem' that was the operator's intent)
    off = [c["name"] for c in _CYCLE.values() if not c["snap"]["cells"] and _radio_off_on_purpose(c)]
    if n == 0 and off and len(off) == len(_CYCLE):
        return Kpi("cells_on_air", 0.0, None, f"no cell expected: the radio peers of {', '.join(off)} are stopped "
                                               f"on purpose (replicas 0)")
    return Kpi("cells_on_air", float(n), n >= 1, f"cells reporting scheduler metrics ({len(instances())} DU(s))")


def ues_connected() -> Kpi:
    if not _all_cells():
        return Kpi("ues_connected", None, None, "no cell on air")
    return Kpi("ues_connected", float(len(_ues())), True, "UEs in the DU schedulers")


def _brate(key: str) -> float | None:
    ues = _ues()
    return sum(float(u.get(key) or 0) for u in ues) / 1e6 if ues else None


def dl_throughput_mbps() -> Kpi:
    v = _brate("dl_brate")
    return Kpi("dl_throughput_mbps", v, None if v is None else True, "DL bitrate, all UEs, all DUs (Mbit/s)")


def ul_throughput_mbps() -> Kpi:
    v = _brate("ul_brate")
    return Kpi("ul_throughput_mbps", v, None if v is None else True, "UL bitrate, all UEs, all DUs (Mbit/s)")


def _harq(d: str) -> tuple[float | None, float, float]:
    ok = sum(float(u.get(f"{d}_nof_ok") or 0) for u in _ues())
    nok = sum(float(u.get(f"{d}_nof_nok") or 0) for u in _ues())
    return (ok / (ok + nok) if ok + nok else None), ok, nok


def dl_harq_success() -> Kpi:
    r, ok, nok = _harq("dl")
    return Kpi("dl_harq_success", r, None if r is None else (1 - r) <= HARQ_NOK_MAX,
               f"DL HARQ ACK {int(ok)}/{int(ok + nok)}" if r is not None else "no DL HARQ traffic")


def ul_harq_success() -> Kpi:
    r, ok, nok = _harq("ul")
    return Kpi("ul_harq_success", r, None if r is None else (1 - r) <= HARQ_NOK_MAX,
               f"UL CRC OK {int(ok)}/{int(ok + nok)}" if r is not None else "no UL traffic")


def late_harqs() -> Kpi:
    cells = _all_cells()
    if not cells:
        return Kpi("late_harqs", None, None, "no cell on air")
    v = sum((ocudu.num_sum(c["data"], "late_dl_harqs") or 0) + (ocudu.num_sum(c["data"], "late_ul_harqs") or 0)
            for c in cells.values())
    return Kpi("late_harqs", v, v == 0, "HARQs processed after their deadline (real-time misses)")


def ul_bler() -> Kpi:
    vals = [v for du in instances() if (v := ocudu.num_mean((du.snap()["roots"].get("du_low") or {}).get("data"),
                                                            "bler")) is not None]
    v = sum(vals) / len(vals) if vals else None
    return Kpi("ul_bler", v, None if v is None or not _ues() else v <= BLER_MAX, f"PHY UL BLER (<= {BLER_MAX:.0%})")


def ofh_ul_on_time() -> Kpi:
    tot = on = 0.0
    for du in instances():
        if ocudu.du_split(du.cfg.get(du.pod()[0])[0]).get("split") != "7.2":
            continue
        ru = (du.snap()["roots"].get("ru") or {}).get("data")
        tot += ocudu.num_sum(ru, "total") or 0
        on += ocudu.num_sum(ru, "on_time") or 0
    if not tot:
        return Kpi("ofh_ul_on_time", None, None, "no split-7.2 DU reporting fronthaul")
    v = on / tot
    return Kpi("ofh_ul_on_time", v, (1 - v) <= OFH_BROKEN, "OFH UL packets on time (late below the broken threshold = ok)")


def du_cpu_percent() -> Kpi:
    vals = [v for du in instances() if (v := ocudu.num_sum((du.snap()["roots"].get("app_resource_usage") or {})
                                                           .get("data"), "cpu_usage_percent")) is not None]
    v = sum(vals) if vals else None
    return Kpi("du_cpu_percent", v, None if v is None else True, "DU processes CPU usage (%, all DUs)")


KPIS = [cells_on_air, ues_connected, dl_throughput_mbps, ul_throughput_mbps, dl_harq_success, ul_harq_success,
        late_harqs, ul_bler, ofh_ul_on_time, du_cpu_percent]


# --- probes -------------------------------------------------------------------------------------------- #
_F1_GIVEUP = re.compile(r"Reached maximum number of F1 Setup connection retries.*", re.I)
_F1_FAIL = re.compile(r"F1 Setup procedure failed.*", re.I)
# the radio driver waiting for samples it never gets (OCUDU's ZMQ/SDR receive path): repeated = a stalled stream
_RADIO_STALL = re.compile(r"Waiting for reading samples\. Completed (\d+) of (\d+) samples")
STALL_WINDOW_S = int(os.getenv("TOSSIANAF_OCUDU_RADIO_STALL_WINDOW_S", "60"))
STALL_MIN = int(os.getenv("TOSSIANAF_OCUDU_RADIO_STALL_MIN", "20"))   # a stalled stream logs ~1/s; a hiccup only a few
_RADIO_ERR = re.compile(r"No (UHD )?[Dd]evices? found|UHD Error|uhd::[a-z_]*error|RuntimeError|EnvironmentError|"
                        r"LookupError|Failed to (open|create|initialise|initialize) (the )?(radio|device|USRP)", re.I)
_FATAL = re.compile(r"\bfatal\b|\bpanic\b|Assertion|assert(ion)? fail|segmentation fault|core dumped|Exiting", re.I)

# a soft UE that is a DU's radio peer (srsUE over ZeroMQ), as its own log shows it (kubelet timestamps)
_UE_EVENT = re.compile(r"(?m)^(\S+Z) .*?(Attaching UE|Random Access Complete|RRC Connected|Received RRC Release|"
                       r"PDU Session Establishment successful\. IP: [0-9.]+)")
_UE_STUCK = re.compile(r"(?m)^(\S+Z) .*Can.t deliver SDU")
# the UE lost its cell's timing: the cell restarted or was re-activated under it (after its CU lost and regained N2 the
# CU deactivates and re-activates its DUs' cells) — srsUE keeps decoding a MIB whose SFN no longer matches its own
_UE_DESYNC = re.compile(r"(?m)^(\S+Z) .*(PBCH-MIB: NR SFN \(\d+\) does not match current SFN|Lost synchronization|"
                        r"SYNC: detected out-of-sync|Radio-Link Failure|RLF)")
# the soft UE's DATA path, measured: a ping through its tunnel (a site knob — empty = not probed): a session that is up
# but carries nothing (an F1-U / N3 / UPF fault) shows only here
UE_PROBE_TARGET = os.getenv("TOSSIANAF_OCUDU_UE_PROBE_TARGET", "").strip()
UE_PROBE_IFACE = os.getenv("TOSSIANAF_OCUDU_UE_PROBE_IFACE", "tun_srsue").strip()
UE_ATTACH_GRACE_S = int(os.getenv("TOSSIANAF_OCUDU_UE_ATTACH_GRACE_S", "240"))   # a ZeroMQ soft UE attaches in < ~2.5 min
UE_STUCK_WINDOW_S = int(os.getenv("TOSSIANAF_OCUDU_UE_STUCK_WINDOW_S", "120"))
UE_STUCK_MIN = int(os.getenv("TOSSIANAF_OCUDU_UE_STUCK_MIN", "5"))             # srsUE logs each undeliverable SDU
_SOFT: dict[str, tuple[str, float]] = {}     # radio peer -> (its SIM's IMSI, '' = not a soft UE; when read)


def _ts(s: str) -> float | None:
    import calendar
    try:
        return calendar.timegm(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))
    except ValueError:
        return None


def _imsi_of(peer: str) -> str:
    """The IMSI of a radio peer's SIM ([usim] imsi in its config); '' when it has none (not a soft UE: e.g. an RU
    emulator)."""
    hit = _SOFT.get(peer)
    if hit and time.time() - hit[1] < 300:
        return hit[0]
    imsi = next((i for cm in ranscale.configmaps_of(ranscale.deployment(peer))
                 for v in (tools.configmap_data(cm) or {}).values() if (i := ranscale.ue_identity(str(v)).get("imsi"))), "")
    _SOFT[peer] = (str(imsi), time.time())
    return str(imsi)


def _is_soft_ue(peer: str) -> bool:
    return bool(_imsi_of(peer))


def _ue_view(peer: str) -> dict | None:
    if not _is_soft_ue(peer):
        return None
    pod = ocudu.nf_pod([peer])
    if not pod:
        return {"name": peer, "pod": None}
    from TossiANAF_core.restarts import _epoch
    started = _epoch(((ocudu.pod_json(pod).get("status") or {}).get("startTime")) or "")
    log = tools._kubectl(["logs", pod, "--timestamps", "--since=86400s", "--tail=60000"], timeout=30)
    now = time.time()
    stuck = [s for s in _UE_STUCK.findall(log) if (_ts(s) or 0) > now - UE_STUCK_WINDOW_S]
    desync = [m for m in _UE_DESYNC.finditer(log) if (_ts(m.group(1)) or 0) > now - UE_STUCK_WINDOW_S]
    first = re.match(r"(\S+Z) ", log)
    probe = None
    if UE_PROBE_TARGET:
        out = tools._pod_exec(pod, ["ping", "-c", "3", "-W", "2", "-I", UE_PROBE_IFACE, UE_PROBE_TARGET], pod=pod)
        m = re.search(r"(\d+) packets transmitted, (\d+) received", out or "")
        probe = {"sent": int(m.group(1)), "got": int(m.group(2))} if m else \
            ({"sent": 0, "got": 0, "no_iface": True} if "SO_BINDTODEVICE" in (out or "") or "No such device" in (out or "")
             else None)
    return {"name": peer, "pod": pod, "age": now - started if started else None, "probe": probe, "imsi": _imsi_of(peer),
            "events": [(m.group(1), m.group(2)) for m in _UE_EVENT.finditer(log)][-8:], "stuck": len(stuck),
            "desync": len(desync), "desync_line": desync[-1].group(0)[:200] if desync else "",
            "log_from": first.group(1) if first else None}


_CYCLE: dict = {}          # name -> this cycle's measurements of that DU
_CU: dict = {}


def _cu_of(cfg: dict) -> str:
    """The CU Deployment this DU's F1-C points at: the Service its f1ap address names (its selector's app label), else
    the configured CU. One CU per site stays the default; several CUs (edge DUs on different CUs) are told apart."""
    f1 = cfg.get("f1ap") or {}
    for k in ("addrs", "cu_cp_addr", "cu_cp_addrs"):
        v = f1.get(k)
        for a in (v if isinstance(v, list) else [v]):
            host = str(a or "").split(":")[0]
            if host and not host[0].isdigit():
                try:
                    svc = json.loads(tools._kubectl(["get", "svc", host.split(".")[0], "-o", "json"]) or "{}")
                except ValueError:
                    svc = {}
                app = ((svc.get("spec") or {}).get("selector") or {}).get("app")
                if app:
                    return app
    return CU_DEPLOY


def _measure(du: DU, cu_states: dict) -> dict:
    pod, ip = du.pod()
    cfg, used = du.cfg.get(pod)
    declared, declared_from = du.cfg.declared()
    mono = ocudu.is_monolithic(cfg)                       # CU and DU in one process: F1 is internal, the CU is itself
    cu = du.name if mono else _cu_of(cfg)
    if cu not in cu_states:
        cu_states[cu] = ocudu.deploy_state(cu)
    cu_state = cu_states[cu]
    dstate = ocudu.deploy_state(du.name)                 # what is MEANT to run (the operator's intent)
    pj = ocudu.pod_json(pod)
    if not pj:                                           # not running: judge the host from the Deployment's pod spec
        try:
            dj = json.loads(tools._kubectl(["get", "deploy", du.name, "-o", "json"]) or "{}")
            pj = {"spec": ((dj.get("spec") or {}).get("template") or {}).get("spec") or {}, "status": {}}
        except ValueError:
            pj = {}
    snap = du.snap()
    split = ocudu.du_split(cfg)
    container = ((pj.get("spec") or {}).get("containers") or [{}])[0] if pj else None
    reqs = hostspec.du_requirements(split, cfg, container)
    node = hostspec.target_node(pj, "TOSSIANAF_OCUDU_DU_NODE")
    pcis = next((r["pcis"] for r in reqs if r["id"] == "vfio"), [])
    reach = [f"{r['addr']}:{r['port']}" for r in reqs if r["id"] == "radio-reach"]
    eps = ocudu.endpoints_du(cfg)
    if f"{cu}@started" not in cu_states:
        cu_states[f"{cu}@started"] = ocudu.pod_started(ocudu.nf_pod([cu]))
    return dict(name=du.name, peers=du.peers, dstate=dstate, cu=cu, cu_state=cu_state, mono=mono,
                cu_started=cu_states[f"{cu}@started"], cfg=cfg, used=used, pod=pod, ip=ip,
                declared=declared, declared_from=declared_from,
                pj=pj, snap=snap, split=split, rc=ocudu.remote_control_target(cfg, ip), eps=eps,
                cells_cfg=ocudu.du_cells(cfg), addrs=ocudu.pod_addresses(pod, pj) if pod else set(),
                sctp=ocudu.sctp_assocs(pod), gtpu=ocudu.udp_binds(pod, ocudu.gtpu_ports(eps)), reqs=reqs,
                live=ocudu.liveness(pod), ues=[v for p in du.peers if (v := _ue_view(p))],
                # F1 setup outcomes since the pod started (logged once, at setup: the 10-min focus window loses them)
                f1log=tools.get_logs(pod, since_s=86400, grep=f"{_F1_GIVEUP.pattern}|{_F1_FAIL.pattern}",
                                     tail=20000) if pod else "",
                # this DU's own log (the shared log focus follows one pod), and its radio driver's stall line counted
                # over a fixed window (a log the metrics fill every second would push a once-a-second line out)
                log=tools.get_logs(pod, since_s=600, grep=_FOCUS, tail=400) if pod else "",
                stall=_RADIO_STALL.findall(tools.get_logs(pod, since_s=STALL_WINDOW_S, grep=_RADIO_STALL.pattern,
                                                          tail=20000)) if pod and split["split"] == "8" else [],
                node=node, nv=hostspec.node_view(node), pv=hostspec.pod_view(pod, None, pcis, reach) if pod else None)


def _probe() -> dict:
    cu_states: dict = {}
    _CYCLE.clear()
    for du in instances():
        _CYCLE[du.name] = _measure(du, cu_states)
    per = {}
    for n, c in _CYCLE.items():
        d = c["dstate"]
        per[n] = {"pod": c["pod"], "admin": "not deployed" if d and d.get("absent") else
                  "down (on purpose)" if d and d["admin_down"] else "up", "split": c["split"]["label"],
                  "cells_on_air": sorted(c["snap"]["cells"]), "radio_peers": c["peers"], "cu": c["cu"],
                  "metrics_feed": c["snap"]["state"].get("url") or c["rc"][2]}
    up = [c for c in _CYCLE.values() if c["dstate"] and not c["dstate"].get("absent") and not c["dstate"]["admin_down"]]
    live = [c for c in up if c["snap"]["state"].get("last_msg")]
    return {"du_instances": len(_CYCLE), "dus_up": len(up), "dus": per,
            "cells_on_air": sorted(p for c in _CYCLE.values() for p in c["snap"]["cells"]),
            "service_active": (any(c["snap"]["cells"] for c in live) if live else (False if not up else None))}


# --- facts (each per DU: id '<kind>:<du>', attribute du=<du>) ----------------------------------------------- #
def _f(kind: str, c: dict, ok, evidence: str, **kw) -> dict:
    return fact(f"{kind}:{c['name']}", ok, OWNER, evidence, du=c["name"], **kw)


def _pod_age(c: dict) -> float | None:
    from TossiANAF_core.restarts import _epoch
    t = _epoch(((c["pj"].get("status") or {}).get("startTime")) or "")
    return time.time() - t if t else None


def _metrics_fact(c: dict) -> dict:
    host, port, why = c["rc"]
    st = c["snap"]["state"]
    scope = f"DU {c['name']} remote control {host or '-'}:{port}"
    if not c["pod"] or not c["ip"]:                    # not running yet: nf-ready says why; no second fault here
        return _f("du-metrics", c, None, "the DU pod is not running yet", source="k8s", scope=scope)
    if why:
        return _f("du-metrics", c, False, f"the agent cannot read the DU's KPIs: {why} (config: {c['used']})",
                  source="DU config", scope=scope, cause_measured=True)
    age = time.time() - st["last_msg"] if st.get("last_msg") else None
    if st.get("connected") and age is not None and age <= ocudu.STALE_S:
        return _f("du-metrics", c, True, f"metrics feed live ({st['url']}): reports {sorted(c['snap']['roots'])}, "
                  f"last {age:.0f}s ago", source="OCUDU remote control", scope=scope)
    acked = st.get("acked") and time.time() - st["acked"] <= 3 * ocudu.STALE_S
    f1 = ocudu.assoc_state(next(e for e in c["eps"] if e["id"] == "f1c"), c["sctp"])
    if acked and f1["known"] and not f1["up"]:
        # OCUDU's DU answers on remote control from the start but reports only once it serves, i.e. after F1 setup
        return _f("du-metrics", c, None, f"remote control {st['url']} answers, but the DU sends no reports until its F1 "
                  "setup with the CU-CP completes", source="OCUDU remote control + DU kernel SCTP", scope=scope,
                  na="waiting for F1: the DU reports nothing before it serves (see du-f1c)")
    warming = ocudu.feed_warming(st)
    if warming:
        return _f("du-metrics", c, None, warming, source="OCUDU remote control", scope=scope)
    age_pod = _pod_age(c)
    if age_pod is not None and age_pod < CELL_GRACE_S:   # a NEW pod (a container restart keeps its start time)
        return _f("du-metrics", c, None, f"metrics feed {st.get('url') or scope}: {st.get('error')}",
                  source="OCUDU remote control", scope=scope,
                  na=f"the DU pod started {age_pod:.0f}s ago — OCUDU opens remote control once it serves")
    return _f("du-metrics", c, False, f"metrics feed {st.get('url') or scope} is down: {st.get('error')}",
              source="OCUDU remote control", scope=scope, confidence="medium")


def _f1c_fact(c: dict) -> dict:
    ep = next(e for e in c["eps"] if e["id"] == "f1c")
    where = f"F1-C DU {c['name']} {','.join(ep['local'] or ['*'])} -> CU-CP {','.join(ep['peer'] or ['?'])}:{ep['port']}"
    st = ocudu.assoc_state(ep, c["sctp"])
    f1log = c.get("f1log") or c["log"]
    giveup, failed = ocudu.last_line(f1log, _F1_GIVEUP), ocudu.last_line(f1log, _F1_FAIL)
    if st["known"] and st["up"]:
        return _f("du-f1c", c, True, f"the kernel holds an ESTABLISHED F1-C association to {st['peers']}",
                  source="DU kernel SCTP", scope=where, peers=st["peers"])
    cu = c.get("cu_state")
    # the CU (deployed here) is down: wait for it — a DU restart now changes nothing. No CU Deployment here = the DU
    # uses a CU elsewhere, so F1 is judged on its own.
    if cu and not cu.get("absent") and (cu["admin_down"] or cu["ready"] < 1):
        return _f("du-f1c", c, None, "no F1-C association" + (f"; DU log: \"{giveup}\"" if giveup else ""),
                  source="DU kernel SCTP + CU Deployment", scope=where,
                  na="the CU is stopped on purpose" if cu["admin_down"] else
                     f"the CU is not running ({cu['ready']}/{cu['desired']} Ready) — the CU agent heals it; this DU is "
                     f"checked again once the CU is back")
    if giveup:
        return _f("du-f1c", c, False, f"no F1-C association and the DU STOPPED RETRYING: \"{giveup}\" — it will not "
                  f"reconnect by itself even when the CU-CP is back", source="DU log + kernel SCTP", scope=where,
                  cause_measured=True)
    if failed:
        rej = re.search(r"CU-CP responded with \"?F1 Setup Failure\"?(?: with F1AP cause \"?([^\"]+))?", failed)
        cu_started, when = c.get("cu_started"), ocudu.log_ts(failed)
        if rej and cu_started and when and when < cu_started:
            # the refusal came from an EARLIER CU instance; this DU shut F1-C down then and has not tried since
            return _f("du-f1c", c, False, f"this DU's F1 Setup was REFUSED by the CU at "
                      f"{time.strftime('%H:%M:%S', time.gmtime(when))} (F1AP cause '{(rej.group(1) or '?').strip()}'), "
                      f"but the CU has restarted since ({time.strftime('%H:%M:%S', time.gmtime(cu_started))}) and this "
                      f"DU has not tried again — it shut its F1-C down after the refusal; only a new setup attempt "
                      f"(this DU restarted, with its radio peer) reconnects it", source="DU log + CU pod start",
                      scope=where, cause_measured=True, refused_by_earlier_cu=True)
        if rej:                                         # the CU refused it: the CU's state is the cause, not this DU
            return _f("du-f1c", c, False, f"the CU-CP REJECTED this DU's F1 Setup (F1AP cause "
                      f"'{(rej.group(1) or '?').strip()}'): \"{failed}\" — a restart of this DU meets the same refusal "
                      f"while the CU keeps that state", source="DU log", scope=where, cause_measured=True,
                      rejected_by_cu=True, f1ap_cause=(rej.group(1) or "").strip())
        return _f("du-f1c", c, False, f"F1 Setup failed: \"{failed}\"", source="DU log", scope=where, cause_measured=True)
    if st.get("dead"):
        d = st["dead"][0]
        return _f("du-f1c", c, False, f"the kernel still lists the F1-C association to {d['peers']} as ESTABLISHED, but "
                  f"its path is {d['paths']} — heartbeats go unanswered: F1-C is up in name only, no F1AP procedure (UE "
                  f"attach, cell or bearer setup) can pass", source="DU kernel SCTP (assocs + remaddr paths)",
                  scope=where, cause_measured=True, dead_paths=st["dead"])
    if not st["known"]:
        return _f("du-f1c", c, None, "cannot read the DU's SCTP associations", source="kernel SCTP", scope=where)
    return _f("du-f1c", c, False, "the kernel holds NO F1-C association to the CU-CP", source="DU kernel SCTP",
              scope=where)


def _bind_fact(c: dict) -> dict:
    binds = [(e["id"], a) for e in c["eps"] for a in e.get("local") or [] if a not in ("0.0.0.0", "::")]
    scope = f"DU {c['name']} bind addresses " + (", ".join(f"{i}={a}" for i, a in binds) or "(wildcard)")
    if not c["addrs"]:
        return _f("du-binds", c, None, "cannot read the addresses the DU pod holds", source="k8s + pod", scope=scope)
    bad = ocudu.unowned_binds(c["eps"], c["addrs"])
    return _f("du-binds", c, not bad, (f"the DU config binds {['%s=%s' % b for b in bad]} but the pod holds only "
              f"{sorted(c['addrs'])}") if bad else f"every bind address is held by the pod ({sorted(c['addrs'])})",
              source="DU config + pod addresses", scope=scope, **({"cause_measured": True} if bad else {}))


def _gtpu_fact(c: dict) -> dict:
    """F1-U's kernel truth: the GTP-U socket the DU really has open towards the CU-UP."""
    scope = f"DU {c['name']} F1-U GTP-U socket (UDP {'/'.join(map(str, sorted(ocudu.gtpu_ports(c['eps']))))})"
    if c["split"].get("fapi") == "l1":
        return _f("du-gtpu", c, None, "", source="DU config", scope=scope, na="odu_low has no F1-U (odu_high does)")
    if c.get("mono"):           # its GTP-U socket is N3 to the UPF, the CU part's: the CU agent checks it (cu-gtpu)
        return _f("du-gtpu", c, None, "", source="DU config", scope=scope,
                  na="monolithic gNB: no F1-U; its GTP-U socket is N3, checked by the CU agent")
    if c["gtpu"] is None:
        return _f("du-gtpu", c, None, "cannot read the DU pod's UDP sockets", source="kernel /proc/net/udp", scope=scope)
    bound = sorted(f"{a}:{p}" for a, p in c["gtpu"])
    return _f("du-gtpu", c, bool(bound), f"F1-U GTP-U open on {bound}" if bound else
              "the DU has NO GTP-U socket open — no F1-U user plane to the CU-UP", source="kernel /proc/net/udp",
              scope=scope, bound=bound)


def _cell_facts(c: dict) -> list[dict]:
    """Per cell (id by PCI, unique per site; attribute du): on air, FAPI errors, late HARQs, HARQ, RACH."""
    out, cells = [], c["snap"]["cells"]
    st = c["snap"]["state"]
    feed_live = bool(st.get("last_msg")) and time.time() - st["last_msg"] <= ocudu.STALE_S
    want = [str(x["pci"]) for x in c["cells_cfg"] if x.get("pci") is not None] or sorted(cells) or ["?"]
    age = _pod_age(c)
    # a DU whose radio peer(s) are stopped ON PURPOSE has no radio: its cell is off by the operator's intent
    # (live 2026-10-20: the soft UE scaled to 0 raised 'cell not on air' after its radio fact had gone n/a)
    peers_down = _radio_off_on_purpose(c)
    for pci in want:
        scope = f"cell PCI {pci} on DU {c['name']} ({c['split']['label']})"
        cell = cells.get(pci)
        kw = {"source": "DU scheduler metrics", "scope": scope, "du": c["name"]}
        if cell is None:
            if peers_down:
                out.append(fact(f"du-cell:{pci}", None, OWNER, f"cell PCI {pci} is not on air",
                                na=f"its radio peer(s) {c['peers']} are stopped on purpose (replicas 0)", **kw))
            elif not feed_live:
                out.append(fact(f"du-cell:{pci}", None, OWNER, "no live DU metrics to tell whether the cell is on air", **kw))
            elif age is not None and age < CELL_GRACE_S:
                out.append(fact(f"du-cell:{pci}", None, OWNER, f"DU started {age:.0f}s ago — waiting for the cell",
                                na="the DU is still starting", **kw))
            elif ocudu.feed_warming(st):
                out.append(fact(f"du-cell:{pci}", None, OWNER, ocudu.feed_warming(st), **kw))
            else:
                out.append(fact(f"du-cell:{pci}", False, OWNER, f"the DU reports metrics but cell PCI {pci} is NOT on air "
                                f"(cells reporting: {sorted(cells) or 'none'})", **kw))
            continue
        d = cell["data"]
        cm = d.get("cell_metrics") or {}
        ues = [u for u in d.get("ue_list") or [] if isinstance(u, dict)]
        err = int(cm.get("error_indication_count") or 0)
        ev = (f"on air, {len(ues)} UE(s); error indications {err}, failed PDCCH allocs {cm.get('nof_failed_pdcch_allocs')}, "
              f"failed UCI allocs {cm.get('nof_failed_uci_allocs')}, msg3 ok/nok {cm.get('msg3_nof_ok')}/"
              f"{cm.get('msg3_nof_nok')}, PRACH delay {cm.get('avg_prach_delay')}")
        out.append(fact(f"du-cell:{pci}", err == 0, OWNER, ev + (" — the L1 reports FAPI error indications" if err else ""),
                        ues=len(ues), **kw))
        out.append(_access_fact(c, pci, kw))
        late = int(cm.get("late_dl_harqs") or 0) + int(cm.get("late_ul_harqs") or 0)
        out.append(fact(f"du-late-harqs:{pci}", late == 0, OWNER, f"late DL HARQs {cm.get('late_dl_harqs')}, late UL HARQs "
                        f"{cm.get('late_ul_harqs')}, slot latency avg {cm.get('average_latency')} / max {cm.get('max_latency')}"
                        + (" — the DU misses its real-time deadlines (CPU, pinning or isolation)" if late else ""), **kw))
        if not ues:
            out.append(fact(f"du-harq:{pci}", None, OWNER, "", na="no UE on this cell", **kw))
            continue
        dok, dnok = (sum(float(u.get(k) or 0) for u in ues) for k in ("dl_nof_ok", "dl_nof_nok"))
        uok, unok = (sum(float(u.get(k) or 0) for u in ues) for k in ("ul_nof_ok", "ul_nof_nok"))
        dr = dnok / (dok + dnok) if dok + dnok else 0.0
        ur = unok / (uok + unok) if uok + unok else 0.0
        worst = [f"rnti {u.get('rnti')}: CQI {u.get('cqi')}, PUSCH SNR {u.get('pusch_snr_db')} dB, DL MCS {u.get('dl_mcs')}, "
                 f"UL MCS {u.get('ul_mcs')}, BSR {u.get('bsr')}" for u in sorted(
                     ues, key=lambda u: -(float(u.get("dl_nof_nok") or 0) + float(u.get("ul_nof_nok") or 0)))[:3]]
        ok = dr <= HARQ_NOK_MAX and ur <= HARQ_NOK_MAX
        out.append(fact(f"du-harq:{pci}", ok, OWNER, f"DL HARQ NACK {dr:.1%}, UL CRC fail {ur:.1%} (budget "
                        f"{HARQ_NOK_MAX:.0%}); worst UEs: {worst}", **kw))
    return out


def _access_fact(c: dict, pci: str, kw: dict) -> dict:
    """Random access on this cell over the last window: a failed Msg3 is a preamble the DU heard and answered, then
    could not decode the phone's first uplink message (Msg3, on PUSCH) — the phone never gets on. Live 2026-10-29: a
    phone tried every ~10 s for 25 min, msg3 ok 0 / nok 10-25 per burst, no fact failed and no agent saw it."""
    acc = (c["snap"].get("access") or {}).get(str(pci)) or {}
    ok, nok, made = int(acc.get("ok") or 0), int(acc.get("nok") or 0), int(acc.get("ue_created") or 0)
    span = int(time.time() - float(acc.get("since") or time.time()))
    fid = f"du-access:{pci}"
    if not acc:
        return fact(fid, None, OWNER, "no live scheduler reports to judge random access", **kw)
    if not ok + nok:
        return fact(fid, None, OWNER, "", na=f"no phone tried to attach in the last {span} s", **kw)
    ev = f"Msg3 decoded {ok}, failed {nok} in the last {span} s; {made} UE(s) created"
    if nok >= MSG3_NOK_MIN and ok < MSG3_OK_SHARE_MIN * (ok + nok):
        # the power settings beside the failure: the diagnosis sees what the phone was told to send at, not only
        # that it was not heard (live 2026-10-29: all three were below OCUDU's defaults on the failing cell)
        pw = _ul_power(c.get("cfg") or {}, pci)
        knobs = ", ".join(f"{k} {v}" + ("" if v == d else f" (OCUDU default {d})") for k, (v, d) in pw.items())
        return fact(fid, False, OWNER, f"phones try to attach but the DU cannot decode their first uplink message: "
                    f"{ev} — the DU hears the random-access preamble and answers it, then the phone's Msg3 (PUSCH) "
                    f"fails to decode" + (f"; the uplink power the cell runs with: {knobs}" if knobs else ""),
                    cause_measured=True, msg3_ok=ok, msg3_nok=nok, ul_power={k: v for k, (v, _d) in pw.items()}, **kw)
    return fact(fid, True, OWNER, ev, msg3_ok=ok, msg3_nok=nok, **kw)


def _ul_power(cfg: dict, pci: str) -> dict:
    """The uplink power settings cell `pci` runs with, {key: (value, OCUDU default)}; {} when the DU's config was not
    read (claiming defaults for an unread config would be a guess). The cell's own entry in `cells` overrides the
    common `cell_cfg` key by key: a cell that sets only pusch.min_ue_mcs keeps the common msg3_delta_preamble."""
    if not cfg:
        return {}
    common = cfg.get("cell_cfg") if isinstance(cfg.get("cell_cfg"), dict) else {}
    cell = next((x for x in ocudu.as_list(cfg.get("cells")) if isinstance(x, dict)
                 and str(x.get("pci", common.get("pci"))) == str(pci)), {})
    out = {}
    for sec, key, default in UL_POWER:
        own = (cell.get(sec) if isinstance(cell.get(sec), dict) else {}).get(key)
        shared = (common.get(sec) if isinstance(common.get(sec), dict) else {}).get(key)
        value = own if own is not None else shared if shared is not None else default
        out[key] = (value, default)
    return out


def _radio_facts(c: dict) -> list[dict]:
    sp, out = c["split"], []
    if sp["split"] == "7.2":
        ru = (c["snap"]["roots"].get("ru") or {}).get("data")
        if ru is None:
            return [_f("du-ofh", c, None, "no RU (OFH) metrics — enable metrics.layers.enable_ru", source="DU metrics",
                       scope=f"Open Fronthaul of DU {c['name']}")]
        found = ocudu.walk(ru, "cells")
        cells = [x for x in (found[0] if found and isinstance(found[0], list) else []) if isinstance(x, dict)] or [ru]
        for cell in cells:
            pci = cell.get("pci", "?")
            g = lambda k: ocudu.num_sum(cell, k) or 0                     # noqa: E731
            tot = g("total")
            bad_ratio = (g("late") + g("early")) / tot if tot else 0.0
            missed = g("nof_missed_uplink_symbols") + g("nof_missed_prach_occasions")
            late_dl = g("late_dl_slots") + g("late_cp_dl_messages") + g("late_up_dl_messages") + g("late_cp_ul_messages")
            seq = g("nof_future_seqid_messages") + g("nof_past_seqid_messages")
            ok = bad_ratio <= OFH_LATE_MAX and missed == 0 and late_dl == 0
            # some late uplink with nothing missed is a DEGRADATION the cell runs with — not a failure: as a failure it
            # opened 'CU-DU link (F1) is down' while the phone browsed, and the LLM restarted the radio for 3.85 % late
            # (operator 2026-10-21: "when right now my ue is working correctly, why is it saying f1 is down?")
            minor = not ok and missed == 0 and late_dl == 0 and bad_ratio <= OFH_BROKEN
            out.append(fact(f"du-ofh:{pci}", ok or minor, OWNER,
                            f"UL packets {int(tot)}: on time {int(g('on_time'))}, early {int(g('early'))}, late {int(g('late'))} "
                            f"({bad_ratio:.2%}); missed UL symbols {int(g('nof_missed_uplink_symbols'))}, missed PRACH "
                            f"{int(g('nof_missed_prach_occasions'))}; late DL slots / C-plane / U-plane msgs {int(late_dl)}; "
                            f"eCPRI seq-id errors {int(seq)}; dropped {int(g('nof_dropped_messages'))}"
                            + ("" if ok else
                               " — fronthaul timing broken (PTP, RU, NIC or DU real-time)"
                               if missed or late_dl or bad_ratio > OFH_BROKEN else
                               f" — some uplink packets late ({bad_ratio:.2%}, above {OFH_LATE_MAX:.1%}): the cell runs; "
                               f"a timing margin is tight (RU timing window, PTP, NIC or DU real-time)"),
                            source="DU RU/OFH metrics", scope=f"Open Fronthaul cell PCI {pci}", du=c["name"],
                            ofh_grade=("ok" if ok else "broken" if missed or late_dl or bad_ratio > OFH_BROKEN
                                      else "minor"), **({"degraded": True} if minor else {})))
    elif sp["split"] == "8":
        enabled = bool((c["cfg"].get("metrics") or {}).get("enable_log"))
        rt = ocudu.sdr_rt_counts(c["log"])
        scope = f"{sp['label']} radio stream of DU {c['name']}"
        if not c["pod"] or not c["ip"]:
            return [_f("du-radio-rt", c, None, "the DU is not running — no radio stream to judge",
                       source="DU log metrics", scope=scope)]
        if rt:
            out.append(_f("du-radio-rt", c, False, f"radio real-time errors in the log window: late {rt['late']}, "
                          f"underflow {rt['underflow']}, overflow {rt['overflow']} ({rt['lines']} report(s)) — samples "
                          f"were lost between the DU and the {sp['ru']} radio", source="DU log metrics", scope=scope))
        elif enabled:
            out.append(_f("du-radio-rt", c, True, "no late / underflow / overflow reported in the log window",
                          source="DU log metrics", scope=scope))
        else:
            out.append(_f("du-radio-rt", c, None, "radio real-time counters are only reported in the log metrics, "
                          "which are off (metrics.enable_log: true)", source="DU config", scope=scope))
        stall = c.get("stall") or _RADIO_STALL.findall(c["log"] or "")
        age = _pod_age(c)
        if len(stall) >= STALL_MIN and not (age is not None and age < CELL_GRACE_S):
            peer = (sp.get("device_args") or {}).get("rx_port") or (sp.get("device_args") or {}).get("addr") or sp["ru"]
            done, want = stall[-1]
            states = [ocudu.deploy_state(p) for p in c["peers"] or []]
            if states and all(s and s.get("admin_down") for s in states):
                # its radio peer is stopped ON PURPOSE (replicas 0): no samples is the operator's intent, not a fault
                # (live 2026-10-20: the soft UE scaled to 0 left the ZeroMQ DU 'stalled' — 10 sessions, 'needs you')
                out.append(_f("du-radio", c, None, f"the radio receive stream waits for samples ({len(stall)} waits in "
                              f"{STALL_WINDOW_S}s)", source="DU log (radio driver) + peer Deployment", scope=scope,
                              na=f"its radio peer(s) {c['peers']} are stopped on purpose (replicas 0)"))
                return out
            out.append(_f("du-radio", c, False, f"the radio receive stream is STALLED: the DU waited for samples "
                          f"{len(stall)} times in {STALL_WINDOW_S}s, last 'completed {done} of {want} samples' — the "
                          f"{sp['ru']} radio side ({peer}) is not delivering samples, so the PHY cannot run a slot"
                          + (f"; this DU's radio peer(s): {c['peers']}" if c["peers"] else ""),
                          source="DU log (radio driver)", scope=scope, cause_measured=True, peer=str(peer),
                          radio_peers=c["peers"]))
            return out
        err = ocudu.first_line(c["log"], _RADIO_ERR)
        if err:
            out.append(_f("du-radio", c, False, f"DU log: \"{err}\"", source="DU log", scope=scope, confidence="medium"))
    return out


def _max(vals: list) -> float | None:
    nums = [v for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
    return max(nums) if nums else None


def _resource_fact(c: dict) -> dict:
    r = c["snap"]["roots"]
    ru = (r.get("app_resource_usage") or {}).get("data")
    ex = (r.get("executor_metrics") or {}).get("data")
    mac = (r.get("du") or {}).get("data")
    ev = (f"CPU {ocudu.num_sum(ru, 'cpu_usage_percent')}%, memory {ocudu.num_sum(ru, 'memory_usage_mb')} MB; MAC latency "
          f"max {_max(ocudu.walk(mac, 'max_latency_us'))} us; executor task max {_max(ocudu.walk(ex, 'task_max'))}")
    return _f("du-resources", c, None, ev, source="DU metrics", scope=f"DU {c['name']} process",
              na="informational: DU load and processing latency")


def _process_facts(c: dict) -> list[dict]:
    pods = [p for p in restarts.fetch("pods") if ((p.get("metadata") or {}).get("labels") or {}).get("app") == c["name"]]
    out = [{**f, "du": c["name"]} for f in restarts.container_facts(pods, OWNER)]
    if c["pod"]:
        h = ocudu.hung_fact(f"du-hung:{c['name']}", OWNER, f"DU {c['name']}", c.get("live"), c["snap"]["state"],
                            _pod_age(c), CELL_GRACE_S)
        out.append({**h, "du": c["name"]})
    line = ocudu.first_line(c["log"], _FATAL)
    if line:
        out.append(_f("du-fatal", c, False, f"DU log: \"{line}\"", source="DU log", scope=f"DU {c['name']} process",
                      confidence="medium"))
    return out


def _ready_fact(c: dict) -> dict:
    """Meant to run vs runs: replicas desired by the Deployment against pods Ready — a gap is a fault, with the
    reason Kubernetes gives (not schedulable: hugepages / CPU; image; crash loop)."""
    d, fid, scope = c.get("dstate"), f"nf-ready:{c['name']}", f"Deployment {c['name']}"
    if d is None:
        return fact(fid, None, OWNER, f"cannot read Deployment {c['name']}", source="k8s", scope=scope, du=c["name"])
    if d["ready"] >= d["desired"]:
        return fact(fid, True, OWNER, f"{d['ready']}/{d['desired']} DU pod(s) Ready", source="k8s Deployment",
                    scope=scope, du=c["name"])
    pr = tools.pod_readiness(c["pod"]) if c["pod"] else {"failing": {}}
    age = _pod_age(c)
    if c["pod"] and not pr["failing"] and age is not None and age < CELL_GRACE_S:
        return fact(fid, None, OWNER, f"DU pod started {age:.0f}s ago", source="k8s", scope=scope,
                    na="the DU is starting", du=c["name"])
    why = (tools.pod_diagnostics(c["pod"]) or str(pr["failing"] or "not Ready")) if c["pod"] else "no DU pod exists"
    return fact(fid, False, OWNER, f"{d['ready']}/{d['desired']} DU pod(s) Ready — meant to run but not running: {why}",
                source="k8s Deployment + pod status/events", scope=scope, du=c["name"])


def _split_fact(c: dict, declared: bool = False) -> dict:
    sp = c["split"]
    ev = (f"{sp['label']} (from the declared config)" if declared else
          f"{sp['label']}; RU {sp['ru']}" + (f" {sp.get('device_args')}" if sp.get("device_args") else "")
          + (f" OFH {sp.get('ofh_cells')}" if sp.get("ofh_cells") else "")
          + f"; cells {c['cells_cfg']}; radio peers {c['peers'] or 'none (hardware radio)'}; endpoints "
          f"{[e['id'] for e in c['eps']]}; config {c['used'] or 'NOT FOUND'}")
    return _f("du-split", c, None, ev, source="DU ConfigMap", scope=f"DU {c['name']} declared config",
              na="informational: what the DU is configured to be", split=sp["split"], ru=sp["ru"])


def _admin_down_facts(c: dict) -> list[dict]:
    """Stopped ON PURPOSE (replicas 0): one notice + the host pre-flight. No fault, nothing is healed."""
    d = c["dstate"]
    who = d["by"] + (f", reason: {d['reason']}" if d["reason"] else "") + (f", since {d['since']}" if d["since"] else "")
    hf = [{**f, "du": c["name"], "nf_owner": OWNER} for f in hostspec.evaluate(c["name"], c["reqs"], c["nv"], None, c["pj"])]
    return [_f("du-admin-state", c, None, f"DU {c['name']} is stopped on purpose (Deployment {c['name']} replicas 0; "
               f"{who})" + ("" if d["declared"] else " — it was scaled down by hand; ask TossiANAF to start the radio to "
                            "bring it back"), source="k8s Deployment", scope=f"Deployment {c['name']}", admin="down",
               na="stopped on purpose: not a fault, nothing is healed"),
            _split_fact(c, declared=True),
            *hostspec.preflight(hf, f"pre-flight: DU {c['name']} is stopped on purpose; this is what starting it would meet")]


_IPV4 = re.compile(r"IP: ?(\d{1,3}(?:\.\d{1,3}){3})")


def _core_sessions() -> list[str] | None:
    """The UE addresses the core's SMF holds an active PDU session for (the CP agent's published view, fresh only);
    None = not known."""
    try:
        from TossiANAF_core import datapath
        view = datapath._cp_view()
    except Exception:  # noqa: BLE001
        return None
    if not view or view.get("status") != "ok":
        return None
    return [str(x.get("ip")) for x in view.get("list") or [] if isinstance(x, dict) and x.get("ip")]


def _released_attrs(pdu_line: str) -> dict:
    m = _IPV4.search(pdu_line or "")
    if not m:
        return {}
    ip, held = m.group(1), _core_sessions()
    out = {"ue_ip": ip}
    if held is not None and ip not in held:
        # measured from both ends: the UE's own log (its session, its dead pings) and the core's SMF (no session for
        # that address) — the UE uses a session the network released; it must attach again (srsUE ignores a network
        # deregistration; live 2026-10-15 its DU agent then guessed CU-config causes for 11 rounds)
        out.update(cause_measured=True, session_released=True)
    return out


def _released_note(a: dict) -> str:
    return (f" — and the core's SMF holds NO session for its address {a['ue_ip']}: the UE keeps using a session the "
            f"network released, so it must attach again (the soft UE restarts with its DU: ZeroMQ is lock-step)"
            if a.get("session_released") else "")


def _ue_facts(c: dict) -> list[dict]:
    """Each soft UE that is this DU's radio peer: attached with a PDU session, or not — from its own log. A soft UE is
    the DU's test traffic: srsUE cannot leave RRC idle, so a release (e.g. the CU's inactivity release) leaves its
    session dead until it restarts, and a UE that never attaches carries nothing."""
    out = []
    for v in c.get("ues") or []:
        name = v["name"]
        kw = {"source": "soft UE log (srsUE)", "scope": f"soft UE {name} — radio peer of DU {c['name']}",
              "du": c["name"], "ue": name, **({"imsi": v["imsi"]} if v.get("imsi") else {})}
        fid = f"du-ue:{name}"
        if not v.get("pod"):
            st = ocudu.deploy_state(name)
            if st and st.get("admin_down"):
                # stopped ON PURPOSE (replicas 0): nothing to judge — n/a, so its incident closes (live 2026-10-20: the
                # soft UE scaled to 0 left its incident 'Fixing' for hours on an 'unknown' fact)
                out.append(fact(fid, None, OWNER, f"the soft UE {name} has no running pod", na="stopped on purpose "
                                "(replicas 0)", **kw))
            else:
                out.append(fact(fid, None, OWNER, f"the soft UE {name} has no running pod", **kw))
            continue
        ev = v.get("events") or []
        last = ev[-1] if ev else None
        pdu = next((e for e in reversed(ev) if e[1].startswith("PDU Session")), None)
        attach = next((e for e in reversed(ev) if e[1] == "Attaching UE"), None)
        stuck = f"; it could not deliver {v['stuck']} SDU(s) in the last {UE_STUCK_WINDOW_S}s" if v["stuck"] else ""
        if last and last[1] == "Received RRC Release":
            _RELEASED[c["name"]] = time.time()
            out.append(fact(fid, False, OWNER, f"the soft UE was RELEASED to RRC idle at {last[0][:19]}Z and srsUE cannot "
                            f"leave RRC idle: its PDU session carries no data until the UE restarts (together with "
                            f"DU {c['name']}: their ZeroMQ stream is lock-step){stuck}", cause_measured=True,
                            released_at=last[0][:19], **kw))
        elif v.get("desync", 0) >= UE_STUCK_MIN and not (pdu and attach and pdu[0] >= attach[0]
                                                          and pdu[0][:19] > (v.get("desync_line") or "")[:19]):
            out.append(fact(fid, False, OWNER, f"the soft UE LOST its cell's timing: {v['desync']} sync error(s) in the "
                            f"last {UE_STUCK_WINDOW_S}s (\"{v['desync_line'].split(' ', 1)[-1][:160]}\") — the cell of DU {c['name']} "
                            f"restarted or was re-activated under it (a CU that loses and regains N2 deactivates and "
                            f"re-activates its DUs' cells); srsUE does not re-synchronise by itself: the pair (DU + UE) "
                            f"must restart together (ZeroMQ is lock-step)", cause_measured=True, **kw))
        elif v["stuck"] >= UE_STUCK_MIN:
            out.append(fact(fid, False, OWNER, f"the soft UE's data path is broken{stuck} (last step: "
                            f"{last[1] if last else 'none'})", cause_measured=True, **kw))
        elif pdu and (not attach or pdu[0] >= attach[0]) and (v.get("probe") or {}).get("sent") \
                and not v["probe"]["got"] and (rel := _released_attrs(pdu[1])) is not None:
            if rel.get("session_released"):
                _RELEASED[c["name"]] = time.time()
            out.append(fact(fid, False, OWNER, f"the soft UE has its PDU session ({pdu[1].replace('PDU Session Establishment successful. ', '')}"
                            f" since {pdu[0][:19]}Z) but its DATA path is dead: {v['probe']['sent']} ping(s) through "
                            f"{UE_PROBE_IFACE} to {UE_PROBE_TARGET}, none answered — the control plane is up, user data "
                            f"is lost (F1-U, N3 or the UPF)" + _released_note(rel), data_dead=True,
                            **rel, **kw))
        elif pdu and (not attach or pdu[0] >= attach[0]):
            got = (v.get("probe") or {}).get("got")
            out.append(fact(fid, True, OWNER, f"RRC connected; {pdu[1].replace('PDU Session Establishment successful. ', 'PDU session ')} "
                            f"since {pdu[0][:19]}Z" + (f"; data path answers ({got}/{v['probe']['sent']} pings to "
                                                       f"{UE_PROBE_TARGET})" if got else ""), **kw))
        elif v.get("age") is not None and v["age"] < UE_ATTACH_GRACE_S:
            out.append(fact(fid, None, OWNER, f"started {v['age']:.0f}s ago; last step: {last[1] if last else 'starting'}",
                            na="the soft UE is attaching", **kw))
        else:
            rotated = (not ev and v.get("log_from") and v.get("age") and
                       _ts(v["log_from"]) and _ts(v["log_from"]) > time.time() - v["age"] + 60)
            out.append(fact(fid, False, OWNER, f"no PDU session {v.get('age') or 0:.0f}s after the soft UE started (last "
                            f"step: {last[1] if last else ('unknown — its log only reaches back to ' + v['log_from'][:19] + 'Z (rotated), its attach is older' if rotated else 'none — it never reached the cell')})",
                            no_session=True, rrc_connected=bool(last and last[1] == "RRC Connected"), **kw))
    return out


def _du_facts(c: dict) -> list[dict]:
    if c.get("dstate") and c["dstate"].get("absent"):
        return []
    if c.get("dstate") and c["dstate"]["admin_down"]:
        return _admin_down_facts(c)
    out = [_ready_fact(c), _split_fact(c)]
    if not c["used"] and c.get("dstate") is None:
        # the Deployment itself could not be read: nothing can be said about its config (kube-api:<server>)
        out.append(_f("du-config-readable", c, None, f"cannot read the DU's ConfigMap(s) of {c['name']}: the "
                      "Kubernetes API does not answer", source="k8s ConfigMap", scope=f"DU {c['name']} config"))
    elif not c["used"]:
        out.append(_f("du-config-readable", c, False, f"no DU config found in ConfigMap(s) of {c['name']}",
                      source="k8s ConfigMap", scope=f"DU {c['name']} config", cause_measured=True))
    out.append(_metrics_fact(c))
    if c.get("mono"):                                   # F1 inside one gNB process: nothing to check on the wire
        out.append(_f("du-f1c", c, None, "", source="DU config", scope=f"DU {c['name']} F1-C",
                      na="monolithic gNB: its CU part is in the same process, F1 is internal"))
    elif c["split"].get("fapi") != "l1":                # odu_low has no F1 (its odu_high does)
        out.append(_f1c_fact(c))
    out += [_bind_fact(c), _gtpu_fact(c)]
    out += _cell_facts(c)
    out += _radio_facts(c)
    out += _ue_facts(c)
    out.append(_resource_fact(c))
    out += _process_facts(c)
    hf = [{**f, "du": c["name"], "nf_owner": OWNER}
          for f in hostspec.as_perceived(hostspec.evaluate(c["name"], c["reqs"], c["nv"], c["pv"], c["pj"]))]
    return out + hf + [{**hostspec.verdict(c["name"], hf, OWNER, c["node"]), "du": c["name"]}]


def _facts(s) -> list[dict]:
    if not _CYCLE:
        return [fact("du-metrics", None, OWNER, "no measurement this cycle", source=NAME, scope="DU")]
    deployed = [n for n, c in _CYCLE.items() if not (c.get("dstate") and c["dstate"].get("absent"))]
    if not deployed:
        return [deploymode.watched_fact(OWNER, list(_CYCLE)),
                fact("du-deployed", None, OWNER, f"no DU Deployment ({INSTANCES} / {PRIMARY}) in this namespace",
                     source="k8s Deployment", scope="DU Deployments",
                     na="not deployed: nothing is meant to run, nothing to watch or heal")]
    api = kubeapi.fact_for(OWNER)
    out = ([api] if api else []) + [deploymode.watched_fact(OWNER, [c["pod"] or n for n, c in _CYCLE.items() if n in deployed])]
    per = {}
    for n in deployed:
        c = _CYCLE[n]
        cu = c.get("cu")                     # every fact of a DU names its CU: across agents, a CU fault explains it
        per[n] = [{**f, "cu": cu} if cu and f.get("du") == n and not f.get("cu") else f for f in _du_facts(c)]
    for n in deployed:
        out += per[n] + _config_change(_CYCLE[n], per[n]) + _identity_facts(n, deployed, per)
    return out + _scale_facts()


def _gnb_du_id(c: dict) -> str:
    """A DU's gNB-DU ID as it runs (OCUDU's default is 0 when its config names none)."""
    return str((c.get("cfg") or {}).get("gnb_du_id", 0))


def _identity_facts(n: str, deployed: list[str], per: dict) -> list[dict]:
    """`du-identity:<du>`: a DU's gNB-DU ID is unique among the DUs of its CU. Two DUs announcing the same ID: the CU
    refuses the second one's F1 Setup ('Duplicate DU ID' — sent with the same F1AP cause as a refusal for stale CU
    state, so the DU's own log cannot tell them apart; the DUs' configs can). The DU that holds F1 keeps the ID; the
    one refused is the one to change."""
    c = _CYCLE[n]
    did, cu = _gnb_du_id(c), c.get("cu")
    same = [m for m in deployed if m != n and _CYCLE[m].get("cu") == cu and _gnb_du_id(_CYCLE[m]) == did]
    scope = f"DU {n} gNB-DU ID among the DUs of CU {cu}"
    if not same:
        return [_f("du-identity", c, True, f"gNB-DU ID {did} is unique among the DUs of CU {cu}", source="DU configs",
                   scope=scope)]
    f1 = next((f for f in per[n] if f["id"] == f"du-f1c:{n}"), {})
    if f1.get("status") == "ok":
        return [_f("du-identity", c, None, f"gNB-DU ID {did} is ALSO announced by {same} on CU {cu}; this DU holds F1 "
                   f"with it — the CU refuses the other(s)", source="DU configs + DU kernel SCTP", scope=scope,
                   na="this DU keeps the ID (it holds F1); the duplicate is the other DU's fault")]
    return [_f("du-identity", c, False, f"gNB-DU ID {did} is ALSO announced by {same} on the same CU {cu}: the CU refuses "
               f"this DU's F1 Setup ('Duplicate DU ID', F1AP cause message-not-compatible-with-receiver-state) — a DU "
               f"configuration error (gnb_du_id must be unique per CU), not CU state: restarting the CU changes nothing",
               source="DU configs + DU kernel SCTP", scope=scope, cause_measured=True, duplicates=same, gnb_du_id=did)]


def _config_change(c: dict, fs: list[dict]) -> list[dict]:
    """What changed in this DU's declared config since it last ran healthy (ocudu.config_change_fact)."""
    d = c.get("dstate") or {}
    if d.get("absent") or d.get("admin_down") or not c.get("declared"):
        return []
    failing = [f["id"] for f in fs if f.get("status") == "fail" and not f["id"].startswith("host")]
    age = _pod_age(c) if c.get("pj") else None
    # sources are '<configmap>/<file>' (live 2026-10-21: the whole string was looked up and never matched)
    release = next((r for r in (tools.helm_release_of_configmap(str(cm).split("/", 1)[0])
                                for cm in c.get("declared_from") or []) if r), None)
    from TossiANAF_core import service_truth
    sv = service_truth.serving_now() or {}
    if sv.get("serving"):
        # the network delivers its service on this config: it is good, whatever proxy check fails (a config that
        # serves becomes the baseline — live 2026-10-21: the working 7.2 config stayed 'changed since last healthy'
        # because du-ofh failed at 2.8 % late uplink while the phone browsed)
        failing = []
    f = ocudu.config_change_fact(c["name"], OWNER, c["declared"], c.get("declared_from") or [], failing,
                                 time.time() - age if age is not None else None, release=release,
                                 running=c["cfg"] if any("(running)" in u for u in c.get("used") or []) else None,
                                 du=c["name"],
                                 **({"cu": c["cu"]} if c.get("cu") else {}))
    return [f] if f else []


# --- the DU agent's own actions (per DU: the `du` argument names the instance) ------------------------------ #
class _Foci(dict):
    """The log focus follows every DU's current pod (perception reads it each cycle; a pod name is unique where a DU
    name is a prefix of another's pods)."""

    def items(self):
        return [(p, _FOCUS) for p in (du.pod()[0] for du in instances()) if p]


def _resolve_for(a: dict):
    du = instance(a.get("du"))
    return du.resolve() if du else (None, 0, f"name the DU (du: one of {[d.name for d in instances()]})")


RELEASED_WAIT_S = int(os.getenv("TOSSIANAF_OCUDU_RELEASED_WAIT_S", "120"))   # a real UE re-registers within seconds
_RELEASED: dict[str, float] = {}     # DU -> when its soft UE was last seen on a session the network released


def _soft_ue_released(s: Signals) -> Match:
    """Operator rule (2026-10-17): a soft UE whose session the network released (re-registration, a lost session) and
    that has not come back within RELEASED_WAIT_S gets its radio restarted — srsUE does not register again by itself."""
    now = time.time()
    rel = [f for f in s.facts if f["id"].startswith("du-ue:") and f["status"] == "fail"
           and (f.get("session_released") or f.get("released_at"))          # by the core, or to RRC idle by the CU
           and now - float(f.get("first_failed_at") or now) >= RELEASED_WAIT_S]
    if not rel:
        return Match(0.0, [])
    return Match(0.95, [f"{rel[0]['id']} FAILED [{rel[0].get('confidence')}, {rel[0]['source']}]: "
                        f"{rel[0]['evidence'][:240]}",
                        f"{len(rel)} soft UE(s) on a released session for >= {RELEASED_WAIT_S}s: {[f['id'] for f in rel]}"])


ONTOLOGY = [
    FaultSignature(
        id="soft-ue-session-released", name="A soft UE stays on a session the network released",
        detector=_soft_ue_released, event_type="communicationsAlarm", probable_cause="softwareError",
        severity="major", usecase="soft UE (srsUE) recovery after a network-initiated release",
        root_cause="The network released this soft UE's session (re-registration, a session lost in the core) and srsUE "
                   "does not register again by itself. Operator's rule: restart its radio (the DU and its soft UE).",
        attribution="ran"),
]
RUNBOOKS = {
    "soft-ue-session-released": Runbook("soft-ue-session-released", "restart the radio of the released soft UE(s)",
                                        "operator-proven",
                                        "operator: a soft UE that has not come back ~2 min after the network released "
                                        "its session gets its radio restarted",
                                        [Step("restart-radio", {"released": True})]),
}


def _restart_radio(a, authz, dry):
    if a.get("released") in (True, "true", 1) and not a.get("du"):
        from TossiANAF_core.model import ActionResult
        now = time.time()
        dus = [d for d in instances() if now - _RELEASED.get(d.name, 0) <= 300]
        if not dus:
            return ActionResult(False, "restart-radio: no DU whose soft UE is on a released session", dry)
        res = [ocudu.restart_radio_primitive(d.name, d.peers)({**a, "du": d.name}, authz, dry) for d in dus]
        return ActionResult(all(r.ok for r in res), " | ".join(r.detail for r in res), dry)
    du = instance(a.get("du"))
    if du is None:
        from TossiANAF_core.model import ActionResult
        return ActionResult(False, f"restart-radio needs du: one of {[d.name for d in instances()]}", dry)
    return ocudu.restart_radio_primitive(du.name, du.peers)(a, authz, dry)


def _admin_state(a, authz, dry):
    du = instance(a.get("du") or a.get("deploy") or a.get("nf"))
    if du is None:
        from TossiANAF_core.model import ActionResult
        return ActionResult(False, f"set-admin-state needs du: one of {[d.name for d in instances()]}", dry)
    return ocudu.admin_state_primitive(du.name)({**a, "deploy": du.name}, authz, dry)


# --- scaling the RAN by DUs (the operator's request only: an intent, or the answer to its question) ------------- #
INFRA = os.getenv("INFRA_AGENT_NAME", "infra-agent")
QUESTION_TTL_S = int(os.getenv("TOSSIANAF_APPROVAL_TTL_S", "900"))
SCALE_VERIFY_S = int(os.getenv("TOSSIANAF_OCUDU_SCALE_VERIFY_S", "240"))   # a ZeroMQ soft UE attaches in ~2.5 min
PROVISION_TIMEOUT_S = int(os.getenv("TOSSIANAF_OCUDU_PROVISION_TIMEOUT_S", "420"))
_PENDING: dict[str, dict] = {}       # new DU -> the scale-out waiting for the operator's subscriber for its soft UE
_PDU_OK = re.compile(r"PDU Session Establishment successful\. IP: ([0-9.]+)")


def _deployed() -> list[DU]:
    return [d for d in instances() if (st := ocudu.deploy_state(d.name)) and not st.get("absent")]


def _base_for(a: dict) -> DU | None:
    """The DU a new one is cloned from: the one named, else the operator's own DU with a soft-UE radio, else any."""
    dus = _deployed()
    if a.get("base"):
        return next((d for d in dus if d.name == a["base"]), None)
    own = [d for d in dus if not ranscale.is_managed(ranscale.deployment(d.name), NAME)]
    return next((d for d in own if d.peers), None) or (own or dus or [None])[0]


def _new_name(base: str) -> str:
    taken = {i["metadata"]["name"] for i in ranscale._json(["get", "deploy", "-o", "json"]).get("items") or []}
    taken |= set(_PENDING)
    i = 2
    while f"{base}-{i}" in taken:
        i += 1
    return f"{base}-{i}"


def _soft_ue_imsis() -> list[str]:
    out = []
    for du in _deployed():
        for peer in du.peers:
            for cm in ranscale.configmaps_of(ranscale.deployment(peer)):
                for text in (tools.configmap_data(cm) or {}).values():
                    imsi = ranscale.ue_identity(text).get("imsi")
                    if imsi:
                        out.append(imsi)
    return out + [p["imsi"] for p in _PENDING.values() if p.get("imsi")]


def _scale_facts() -> list[dict]:
    """A scale-out waiting for the operator: one question per new DU (its soft UE needs a subscriber the core knows:
    IMSI + K / OPc only the operator has). The master turns `provision_request` into a portal question."""
    now, out = time.time(), []
    for name, p in list(_PENDING.items()):
        if now - p["at"] > QUESTION_TTL_S or ranscale.deployment(name):
            _PENDING.pop(name, None)
            continue
        detail = (f"You asked for {p['count']} DUs. {name} is a clone of {p['base']} with its own F1 DU id, PCI and cell "
                  f"id, and its own ZeroMQ soft UE — which needs a subscriber. Give its IMSI"
                  + (f" (suggested {p['imsi']})" if p.get("imsi") else "") + " and its K / OPc: the DU agent has infra-agent "
                  "provision it in the core if it is new, then creates the DU and its UE and verifies the cell and the UE's "
                  "session.")
        out.append(fact(f"du-scale:{name}", None, OWNER, detail, source="operator request", scope=f"new DU {name}",
                        na="waiting for the operator's answer (portal question)", pending_du=name,
                        provision_request={"agent": NAME, "action": "add-du", "args": {"du": name, "base": p["base"]},
                                           "imsi": p.get("imsi", ""), "needs": ["imsi", "key", "opc"],
                                           # the ask time keeps a new scale-out's question apart from an
                                           # expired one (held back after expiry)
                                           "request": f"add DU {name} with its soft UE (asked "
                                                      f"{time.strftime('%H:%M', time.gmtime(p['at']))} UTC)",
                                           "detail": detail,
                                           "confirm": "Yes, add the DU", "last_at": p["at"]}))
    return out


def _result_of(outcome: dict) -> dict:
    stack = [s.get("outputs") for s in outcome.get("steps") or []]
    while stack:
        it = stack.pop(0)
        if isinstance(it, str):
            try:
                it = json.loads(it)
            except ValueError:
                continue
        if isinstance(it, dict):
            if "results" in it and "planned" in it:
                return it
            stack.extend(it.values())
        elif isinstance(it, (list, tuple)):
            stack.extend(it)
    return {}


def _provision(sub: dict) -> tuple[bool, str, bool]:
    """The infra-agent (the core's executor) provisions the subscriber, over A2A-T, under the operator's approval this
    request carries. -> (ok, detail, it already existed)."""
    import asyncio
    import concurrent.futures
    from TossiANAF_core import config, psop_driver
    appr, corr = config.current_approval(), config.current_corr()

    def _go():
        with config.approval(appr), config.correlation(corr):
            return asyncio.run(psop_driver.execute_action_via_a2at(
                INFRA, "provision-subscriber", dict(sub), f"provision imsi-{sub['imsi']} for a new DU's soft UE"))
    try:
        with concurrent.futures.ThreadPoolExecutor(1) as ex:
            outcome = ex.submit(_go).result(PROVISION_TIMEOUT_S)
    except Exception as e:  # noqa: BLE001
        return False, f"the infra-agent could not be asked to provision imsi-{sub['imsi']}: {e}", False
    if outcome.get("error"):
        return False, f"infra-agent: {outcome['error']}", False
    res = _result_of(outcome)
    detail = " ".join(str(r.get("detail") or "") for r in res.get("results") or []) or str(res.get("message") or "")
    if res.get("resolved"):
        return True, f"imsi-{sub['imsi']} provisioned in the core ({detail[:120]})", False
    if "already in the provisioning config" in detail:
        return True, f"imsi-{sub['imsi']} is already provisioned in the core (its K / OPc must be the ones given)", True
    return False, f"infra-agent did not provision imsi-{sub['imsi']}: {detail[:200] or 'no result'}", False


def _plan(base: DU, name: str, sub: dict) -> tuple[list[dict], dict, list[str]]:
    """The manifests of DU `name` cloned from `base` (+ a clone of each soft-UE radio peer, wired to it)."""
    dj = ranscale.deployment(base.name)
    suffix = name[len(base.name) + 1:] if name.startswith(base.name + "-") else name
    peers = {p: ranscale.deployment(p) for p in base.peers}
    peers = {p: d for p, d in peers.items() if d}
    du_names = ranscale.name_map(dj, name)
    peer_new = {p: f"{p}-{suffix}" for p in peers}
    peer_names = {}
    for p, d in peers.items():
        peer_names.update(ranscale.name_map(d, peer_new[p]))
    ids = ranscale.du_identities([du.cfg.get(du.pod()[0])[0] for du in _deployed()])
    chosen: dict = {}
    index = int(suffix) if suffix.isdigit() else len(_deployed()) + 1

    def du_data(k, v):
        if not k.endswith((".yml", ".yaml")):
            return v
        text, c = ranscale.du_config(ranscale._sub_names(v, peer_names), ids)
        chosen.update(c)
        return text
    out = ranscale.clone_workload(dj, name, base.name, du_names, NAME,
                                  {PEERS_ANNOTATION: ",".join(peer_new.values())} if peers else None, du_data)
    for p, d in peers.items():
        out += ranscale.clone_workload(d, peer_new[p], p, peer_names, NAME, None,
                                       lambda k, v: ranscale.ue_config(ranscale._sub_names(v, du_names), sub, index))
    return out, chosen, list(peer_new.values())


def _await_du(name: str, ues: list[str], budget_s: int) -> tuple[bool, str]:
    """Verified by the new DU's own truth: its pod runs, the kernel holds its F1-C association, its cell reports on
    air, and each of its soft UEs completed a PDU session."""
    _SEEN["at"] = 0
    seen: dict[str, str] = {}
    end = time.time() + budget_s
    while time.time() < end:
        du = instance(name)
        if du is None:
            _SEEN["at"] = 0
        else:
            du._pod["at"] = 0
            pod, _ip = du.pod()
            if pod and ocudu.pod_json(pod).get("status", {}).get("phase") == "Running":
                seen.setdefault("pod", pod)
                ep = next((e for e in ocudu.endpoints_du(du.cfg.get(pod)[0]) if e["id"] == "f1c"), None)
                if ep and ocudu.assoc_state(ep, ocudu.sctp_assocs(pod)).get("up"):
                    seen.setdefault("f1", "F1-C established")
                cells = du.snap()["cells"]
                if cells:
                    seen.setdefault("cell", f"cell PCI {','.join(sorted(cells))} on air")
            for ue in ues:
                up = ocudu.nf_pod([ue])
                m = _PDU_OK.findall(tools.get_logs(up, since_s=900, grep=_PDU_OK.pattern, tail=20000)) if up else []
                if m:
                    seen.setdefault(f"ue:{ue}", f"{ue} PDU session {m[-1]}")
        if {"pod", "f1", "cell"} <= set(seen) and all(f"ue:{u}" in seen for u in ues):
            return True, "VERIFIED: " + "; ".join(v for k, v in seen.items() if k != "pod")
        time.sleep(5)
    missing = [k for k in ("pod", "f1", "cell") if k not in seen] + [f"{u} PDU session" for u in ues
                                                                      if f"ue:{u}" not in seen]
    return False, (f"NOT verified within {budget_s}s — reached: {[v for k, v in seen.items() if k != 'pod'] or 'nothing'}; "
                   f"missing: {missing} (its facts keep watching it)")


def _scale_du(a, authz, dry):
    """Typed action `scale-du {count, reason, base}`: N DUs serve. Scale-in removes the DUs this agent added (newest
    first) with their soft UEs; scale-out asks the operator for each new DU's subscriber (its soft UE), then
    add-du creates and verifies it. Only on the operator's request; a hardware-radio DU is never cloned."""
    from TossiANAF_core import config
    from TossiANAF_core.model import ActionResult
    try:
        count = int(a.get("count"))
    except (TypeError, ValueError):
        return ActionResult(False, "scale-du needs count: how many DUs should serve", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    if not config.operator_requested():
        return ActionResult(False, "scale-du changes the RAN only on the operator's request — never as a repair", dry)
    dus = _deployed()
    if count < 1:
        return ActionResult(False, "scale-du keeps at least one DU — to stop the radio use set-admin-state down", dry)
    for n in sorted(_PENDING)[max(0, count - len(dus)):]:     # fewer asked for than already pending
        _PENDING.pop(n, None)
    if count == len(dus):
        return ActionResult(True, f"{count} DU(s) already serve: {[d.name for d in dus]}", dry, noop=True)
    if count < len(dus):
        mine = [ranscale.deployment(d.name) for d in dus]
        clones = sorted([dj for dj in mine if ranscale.is_managed(dj, NAME)],
                        key=lambda dj: dj["metadata"].get("creationTimestamp") or "", reverse=True)
        drop = clones[:len(dus) - count]
        names = [dj["metadata"]["name"] for dj in drop]
        if dry:
            return ActionResult(True, f"[dry-run] would remove {names} and their soft UEs", True)
        outs, ok = [], True
        for dj in drop:
            peers = [x.strip() for x in ((dj["metadata"].get("annotations") or {}).get(PEERS_ANNOTATION) or "").split(",")
                     if x.strip()]
            for w in [dj["metadata"]["name"], *peers]:
                r_ok, r = ranscale.remove_workload(w, NAME)
                ok = ok and r_ok
                outs.append(r)
        short = len(dus) - count - len(drop)
        _SEEN["at"] = 0
        return ActionResult(ok and not short, "; ".join(outs) + (
            f"; {short} more would have to go, but the remaining DUs are the operator's own (deployed, not added by "
            f"{NAME}) — stop one with set-admin-state down" if short else "")
            + " (their subscribers stay provisioned in the core)")
    base = _base_for(a)
    if base is None:
        return ActionResult(False, "no DU to clone in this namespace", dry)
    if not base.peers:
        return ActionResult(False, f"{base.name} runs on a hardware radio: a new DU needs a radio of its own — deploy it "
                                   f"with its RU config (its own release); this agent supervises every DU it finds", dry)
    want = count - len(dus) - len(_PENDING)
    if want <= 0:
        return ActionResult(True, f"already waiting for the operator's subscriber(s) for {sorted(_PENDING)}", dry,
                            noop=True)
    used = _soft_ue_imsis()
    asked = []
    for _ in range(want):
        name = _new_name(base.name)
        sug = ranscale.next_imsi(used)
        used.append(sug)
        if not dry:
            _PENDING[name] = {"base": base.name, "count": count, "imsi": sug, "at": time.time()}
        asked.append(name)
    return ActionResult(True, f"{'[dry-run] would ask' if dry else 'asked'} the operator for the subscriber of each new "
                              f"DU's soft UE: {asked} (portal question; the IMSI is suggested, the K / OPc are theirs). "
                              f"Each DU is created, wired and verified as soon as they answer.", dry)


def _add_du(a, authz, dry):
    """Typed action `add-du {du, base, imsi, key, opc}` — the operator's ANSWER to a scale-out question (never offered
    to the LLM: it needs a subscriber only the operator has): provision the subscriber (infra-agent), create the DU
    and its soft UE, verify."""
    from TossiANAF_core import config
    from TossiANAF_core.model import ActionResult
    sub = {"imsi": str(a.get("imsi") or "").strip(), "key": str(a.get("key") or "").strip().lower(),
           "opc": str(a.get("opc") or "").strip().lower()}
    bad = ranscale.valid_subscriber(sub)
    if bad:
        return ActionResult(False, f"add-du refused: {bad}", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    if not config.operator_requested():
        return ActionResult(False, "add-du runs only on the operator's answer", dry)
    base = _base_for(a)
    if base is None or not base.peers:
        return ActionResult(False, "no DU with a soft-UE radio to clone (a hardware-radio DU is deployed with its own "
                                   "radio, not cloned)", dry)
    name = str(a.get("du") or "") or _new_name(base.name)
    if ranscale.deployment(name):
        _PENDING.pop(name, None)
        return ActionResult(True, f"{name} already exists", dry, noop=True)
    try:
        manifests, chosen, ues = _plan(base, name, sub)
    except ValueError as e:
        return ActionResult(False, f"cannot clone {base.name}: {e}", dry)
    what = f"{name} (clone of {base.name}: {chosen}) + soft UE(s) {ues}"
    if dry:
        return ActionResult(True, f"[dry-run] would provision imsi-{sub['imsi']} and create {what}: "
                                  f"{[m['kind'] + '/' + m['metadata']['name'] for m in manifests]}", True)
    _PENDING.pop(name, None)                            # answered: not asked again while it is being built
    ok, pdetail, _existed = _provision(sub)
    if not ok:
        return ActionResult(False, f"{pdetail} — nothing created")
    ok, made = ranscale.apply(manifests)
    if not ok:
        for w in [name, *ues]:
            ranscale.remove_workload(w, NAME)
        return ActionResult(False, f"{pdetail}; creating {what} FAILED: {made} — rolled back")
    vok, vdetail = _await_du(name, ues, SCALE_VERIFY_S)
    return ActionResult(vok, f"{pdetail}; created {what}; {vdetail}")


DOMAIN = Domain(
    name=NAME,
    org="ran",                       # the system it manages: any RAN (like the core agents' CORE)
    description=("Observes, diagnoses and heals EVERY OCUDU DU of the site (one `odu` each, any split: split 8 over "
                 "ZeroMQ or a USRP, O-RAN split 7.2 Open Fronthaul, split 6 / FAPI): F1-C to the CU-CP, cells on air, "
                 "FAPI error indications, real-time misses (late HARQs), HARQ / BLER, RACH, fronthaul timing, radio "
                 "under/overflows or a stalled radio stream, hung DU processes, from OCUDU's own metrics, and every host "
                 "prerequisite of each DU's split. It heals its own faults in its namespace and scales the RAN (adds / "
                 "removes DU cells); host faults go to infra-agent."),
    kpis=KPIS,
    log_foci=_Foci(),
    ready_nfs=[],                    # readiness is judged against each Deployment's intent in _ready_fact
    probes=_probe,
    facts=_facts,
    ontology=ONTOLOGY,
    runbooks=RUNBOOKS,
    extra_primitives={"ocudu-command": ocudu.command_primitive(_resolve_for, COMMANDS),
                      "set-admin-state": _admin_state,
                      "restart-radio": _restart_radio,
                      "scale-du": _scale_du,
                      "add-du": _add_du},
    action_hint=("Every DU-level fact names its DU after the colon (du-radio:<du>, du-f1c:<du>, du-hung:<du>, "
                 "nf-ready:<du>); cells are du-cell:<pci> and carry their du. Each action takes du: <that DU>. "
                 "set-admin-state{state: 'up'|'down', du, reason}: start / stop a DU (and its radio) ON PURPOSE — the "
                 "operator's 'stop my radio' / 'start my radio'; it is then never treated as a fault. "
                 f"ocudu-command{{du, cmd, args}}: an OCUDU remote-control command on that DU (allowed: {sorted(COMMANDS)}; "
                 "'log' changes log levels at runtime, 'tx_gain'/'rx_gain' retune the radio). restart-nf{nf: <du>} "
                 "restarts that DU's pod: it re-runs F1 Setup and re-activates its cells (the DU retries F1 Setup only a "
                 "limited number of times, then stops). restart-radio{du, reason} restarts that DU TOGETHER with its "
                 "radio peer(s) (du-split / du-radio facts name them: a ZeroMQ soft UE or RU emulator is the DU's radio; "
                 "its sample stream is lock-step, so one end restarting alone leaves the other waiting on the old peer); "
                 "with a hardware radio it restarts the DU alone. A DU process that is alive but hung or stopped "
                 "(du-hung:<du>) only clears when the process is replaced: restart-radio for a DU with radio peers, "
                 "else restart-nf. patch-config{configmap: '<du>-config', data} edits a DU's config; it takes effect "
                 "after that DU restarts. The DUs' processes, radios and cells are this agent's to heal, through "
                 "Kubernetes in its namespace: it has no host shell (each DU's own /proc state, sockets and log are "
                 "already in its facts); infra-agent owns only the host prerequisites (host:* facts) and cannot see or "
                 "fix a DU. du-ue:<ue> is a soft UE (srsUE) that is a DU's ZeroMQ radio peer, judged from its own log: srsUE "
                 "cannot leave RRC idle, so once released it carries no data until it restarts, and its ZeroMQ stream is "
                 "lock-step with its DU's. "
                 "scale-du{count, reason}: the operator's 'scale the DU to N' / 'add a DU' / 'remove the extra DU' — N DUs "
                 "serve; scale-out clones a DU with a ZeroMQ soft UE (own F1 DU id, PCI, cell id, own soft UE) after the "
                 "operator answers with a subscriber for each new UE (asked in the portal — never guess one); scale-in "
                 "removes the DUs this agent added. Only on the operator's request, never as a repair."),
    conditions={"du_serving": lambda s: bool((s.probes or {}).get("service_active"))},
    slot_schema={"type": "object", "properties": {"target_kpi": {"type": "string"}, "cell": {"type": "string"},
                                                  "du": {"type": "string"}, "fault_hint": {"type": "string"},
                                                  "dry_run": {"type": "boolean"}},
                 "required": ["target_kpi"]},
    baseline="ran-du",
    rag_scope={"domain": "ran", "layer": "du", "vendor": ["ocudu", "generic"]},
)
