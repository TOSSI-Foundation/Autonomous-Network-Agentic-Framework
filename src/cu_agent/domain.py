# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
cu_agent/domain.py — the OCUDU CU domain (data + perception; the engines are shared).

ONE agent supervises EVERY CU of the site (operator 2026-10-14: one agent per NF type, all its instances): each CU
Deployment carrying a CU component label is one instance — a combined CU (`ocu`), or a split CU-CP (`ocucp`) and
CU-UP (`ocuup`) — with its own pod, config, metrics feed and facts. Per-CU fact ids carry the instance
(`cu-n2:ocudu-cu`) and a `cu` attribute, so two CUs never collide in the master and causality links a CU's symptoms
to that same CU only. KPIs are site totals.

What it perceives, each cycle, per CU:
  KPIs      from the CU's Remote-Control JSON metrics ("cu-cp": NGAP/AMF, PDU sessions, RRC, handover;
            "cu-up": PDCP; "app_resource_usage"); procedure counters judged over a recent window.
  ENDPOINTS declared in its config (N2, F1-C, E1, N3, F1-U, E2, remote control), each checked against the
            kernel: SCTP associations inside the pod, and the addresses the pod actually holds.
  F1        the DUs whose F1 points at THIS CU (from their configs) are the ones it should hold.
  LOGS      the CU's own words for setup failures (NG / F1 / E1 Setup, TNL to the AMF).
  POD       restarts / crashes / liveness by progress; and the host the image needs (CPU instruction set).

It heals its OWN faults (owner 'cu') in its namespace with typed actions: restart-nf / rollout-restart /
patch-config and `ocudu-command` (an allowed OCUDU remote command). Host faults are owned by infra; a fault caused
by the core (the AMF) is the core agents'. NO fault->fix rules here: ontology and runbooks start empty; the LLM +
skills diagnose, a fix enters memory only after it verified.
"""
from __future__ import annotations

import json
import os
import re
import time

from TossiANAF_core import deploymode, hostspec, kubeapi, ocudu, ranscale, restarts, target, tools
from TossiANAF_core.model import Domain, FaultSignature, Kpi, Match, Runbook, Step, fact
from TossiANAF_core.names import CP_AGENT

# this instance's name: cu-agent for the first RAN stack watched, cu-agent-<server> for each further one (the fleet
# supervisor sets AGENT_NAME; operator 2026-11-27: every stack has its own agents)
NAME, OWNER = (os.getenv("AGENT_NAME") if str(os.getenv("AGENT_NAME") or "").startswith("cu-agent") else "cu-agent"), "cu"
# the CU this agent watched before it supervised many: the fallback instance while no CU carries the component label
PRIMARY = os.getenv("TOSSIANAF_OCUDU_CU_DEPLOY", "ocudu-cu")
INSTANCES = os.getenv("TOSSIANAF_OCUDU_CU_INSTANCES", "app.kubernetes.io/component in (cu,cu-cp,cu-up)")
PRIMARY_CONFIGMAPS = [x.strip() for x in os.getenv("TOSSIANAF_OCUDU_CU_CONFIGMAPS", "ocudu-cu-config").split(",")
                      if x.strip()]
CONFIG_FILES = [x.strip() for x in os.getenv("TOSSIANAF_OCUDU_CU_CONFIG_FILES", "").split(",") if x.strip()]
RUNTIME = [x.strip() for x in os.getenv("TOSSIANAF_OCUDU_CU_RUNTIME_CONFIG", "/tmp/cu.yml").split(",")]
# DUs that should hold an F1-C association = how many DU pods are MEANT to run (their Deployments' replicas), so a DU
# stopped on purpose is never a CU fault. A number here overrides that (e.g. for DUs outside this cluster).
DU_SELECTOR = os.getenv("TOSSIANAF_OCUDU_DU_SELECTOR", "app.kubernetes.io/component=du")
EXPECTED_DUS = os.getenv("TOSSIANAF_OCUDU_CU_EXPECTED_DUS", "").strip()
CELL_GRACE_S = int(os.getenv("TOSSIANAF_OCUDU_CELL_GRACE_S", "120"))
RRC_MIN = float(os.getenv("TOSSIANAF_OCUDU_RRC_SETUP_MIN", "0.95"))
PDU_MIN = float(os.getenv("TOSSIANAF_OCUDU_PDU_SETUP_MIN", "0.95"))
# CU-CP's procedure counters are cumulative since the CU started: they are judged over this window (an old event
# never sticks), and a PDU session request neither set up nor failed (its UE left mid-procedure) is not a failure
WINDOW_S = int(os.getenv("TOSSIANAF_OCUDU_CU_WINDOW_S", "900"))
COMMANDS = {x.strip() for x in os.getenv("TOSSIANAF_OCUDU_CU_COMMANDS", "log").split(",") if x.strip()}
_FOCUS = (r"NGAP|NG ?Setup|AMF|TNL|F1 ?Setup|F1AP|E1 ?Setup|E1AP|SCTP|assoc|PDU Session|RRC|"
          r"Reached maximum|Rejecting|error|fatal|assert|panic|Exiting")
_COUNTERS = ("attempted_rrc_connection_establishments", "successful_rrc_connection_establishments",
             "nof_pdu_sessions_requested_to_setup", "nof_pdu_sessions_successfully_setup",
             "nof_pdu_sessions_failed_to_setup")


# --- the CU instances ---------------------------------------------------------------------------------- #
class CU:
    """One CU (combined, CU-CP or CU-UP): its Deployment, pod, config, metrics feed and counter window."""

    def __init__(self, name: str, configmaps: list[str] | None = None):
        self.name = name
        self.cfg = ocudu.NFConfig(configmaps or [f"{name}-config"], CONFIG_FILES, runtime_paths=RUNTIME)
        self.feed = ocudu.MetricsFeed(f"cu:{name}", self.resolve)
        self.hist: list[tuple[float, dict]] = []     # (time, cumulative counters), one per ~10 s, WINDOW_S deep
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

    def root(self, name: str):
        return (self.snap()["roots"].get(name) or {}).get("data")

    def window(self) -> dict | None:
        """The CU-CP counters' change over the last WINDOW_S — since this agent's first look while it is younger than
        the window, so nothing from before it is judged. A counter that went DOWN means the CU restarted: the window
        starts again from zero. None = no CU-CP metrics."""
        cp = self.root("cu-cp")
        if cp is None:
            return None
        now = time.time()
        cur = {k: ocudu.num_sum(cp, k) or 0.0 for k in _COUNTERS}
        if self.hist and any(cur[k] < self.hist[-1][1].get(k, 0) for k in _COUNTERS):
            self.hist[:] = [(now, {k: 0.0 for k in _COUNTERS})]
        if not self.hist or now - self.hist[-1][0] >= 10:
            self.hist.append((now, cur))
        while len(self.hist) > 1 and self.hist[1][0] <= now - WINDOW_S:
            self.hist.pop(0)                           # keep the newest snapshot at or before the window's start
        base = self.hist[0][1]
        return {k: cur[k] - base.get(k, 0) for k in _COUNTERS}


_CUS: dict[str, CU] = {}
_SEEN = {"at": 0.0, "names": []}


def instances() -> list[CU]:
    """Every CU of the site, by its component label; the PRIMARY alone while none carries the label."""
    if time.time() - _SEEN["at"] > 15:
        try:
            items = json.loads(tools._kubectl(["get", "deploy", "-l", INSTANCES, "-o", "json"]) or "{}").get("items") or []
        except ValueError:
            items = []
        names = []
        for dj in sorted(items, key=lambda d: d["metadata"]["name"]):
            n = dj["metadata"]["name"]
            names.append(n)
            _CUS.setdefault(n, CU(n, ranscale.configmaps_of(dj) or None))
        # ...and every Deployment whose config runs a CU part, whatever its labels: a monolithic gNB too (live
        # 2026-11-14: the TossiRAN gNB chart sets no component label, the CU agent never saw it)
        for n, cms, _roles in ocudu.discover_ran(tools._kubectl, ocudu.CU_ROLES):
            if n not in names:
                names.append(n)
                _CUS.setdefault(n, CU(n, cms or None))
        if not names:                                   # no CU found: the one this agent was configured for
            names = [PRIMARY]
            _CUS.setdefault(PRIMARY, CU(PRIMARY, PRIMARY_CONFIGMAPS))
        _SEEN.update(at=time.time(), names=sorted(names))
    return [_CUS[n] for n in _SEEN["names"]]


def instance(name: str | None) -> CU | None:
    """A CU by name; with no name, the only CU (None when there are several: the caller must say which)."""
    cus = instances()
    if not name:
        return cus[0] if len(cus) == 1 else None
    return next((c for c in cus if c.name == name), None) or _CUS.get(name)


# --- KPIs: site totals over every CU ----------------------------------------------------------------------- #
def _sum(root: str, key: str) -> float | None:
    vals = [v for cu in instances() if (v := ocudu.num_sum(cu.root(root), key)) is not None]
    return sum(vals) if vals else None


def _windows() -> dict:
    tot: dict = {}
    for cu in instances():
        for k, v in (cu.window() or {}).items():
            tot[k] = tot.get(k, 0.0) + v
    return tot


def _rrc(w: dict) -> tuple[float | None, float, float]:
    att, ok = w.get("attempted_rrc_connection_establishments", 0), w.get("successful_rrc_connection_establishments", 0)
    return (ok / att if att else None), ok, att


def _pdu(w: dict) -> tuple[float | None, float, float, float]:
    """(success over the COMPLETED setups, set up, failed, abandoned) in the window."""
    req, ok = w.get("nof_pdu_sessions_requested_to_setup", 0), w.get("nof_pdu_sessions_successfully_setup", 0)
    bad = w.get("nof_pdu_sessions_failed_to_setup", 0)
    done = ok + bad
    return (ok / done if done else None), ok, bad, max(0.0, req - done)


def amf_connected() -> Kpi:
    cps = [cu.root("cu-cp") for cu in instances() if cu.root("cu-cp") is not None]
    vals = [v for cp in cps for v in ocudu.walk(cp, "connected")]
    if not vals:
        return Kpi("amf_connected", None, None, "no CU-CP metrics")
    up = all(any(v is True for v in ocudu.walk(cp, "connected")) for cp in cps)
    return Kpi("amf_connected", 1.0 if up else 0.0, up, f"every CU-CP's NGAP association to the AMF ({len(cps)} CU-CP)")


# a count the CU reports at or above 2^31 is a counter that went below zero and wrapped (live 2026-10-29: 4294967294 =
# -2 as unsigned 32-bit) — not a number of phones: shown as unknown with the reason, never as 4 billion UEs
WRAPPED = 2 ** 31


def rrc_connected_ues() -> Kpi:
    v = _sum("cu-cp", "mean_nof_rrc_connections")
    if v is not None and v >= WRAPPED:
        return Kpi("rrc_connected_ues", None, None, f"the CU reports {int(v)} RRC connections — a counter that went "
                   f"below zero and wrapped ({int(v) - 2 ** 32} as signed), not a count")
    return Kpi("rrc_connected_ues", v, None if v is None else True, "RRC-connected UEs (mean, all CUs, all DUs)")


def rrc_setup_success_rate() -> Kpi:
    r, n, t = _rrc(_windows())
    return Kpi("rrc_setup_success_rate", r, None if r is None else r >= RRC_MIN,
               f"RRC setup {int(n)}/{int(t)} in the last {WINDOW_S // 60} min (>= {RRC_MIN:.0%})" if r is not None
               else f"idle — no RRC setup attempts in the last {WINDOW_S // 60} min")


def pdu_session_setup_success_rate() -> Kpi:
    r, n, bad, _gone = _pdu(_windows())
    return Kpi("pdu_session_setup_success_rate", r, None if r is None else r >= PDU_MIN,
               f"PDU sessions set up {int(n)}, failed {int(bad)} in the last {WINDOW_S // 60} min (>= {PDU_MIN:.0%})"
               if r is not None else f"idle — no PDU session setup completed in the last {WINDOW_S // 60} min")


def handover_success_rate() -> Kpi:
    n, t = _sum("cu-cp", "nof_successful_handover_executions"), _sum("cu-cp", "nof_handover_executions_requested")
    r = (n or 0.0) / t if t else None
    return Kpi("handover_success_rate", r, None if r is None else r >= 0.9,
               f"handovers {int(n or 0)}/{int(t)}" if r is not None else "no handovers")


def _pdcp(direction: str) -> float | None:
    vals = [v for cu in instances() if (v := ocudu.num_sum(((cu.root("cu-up") or {}).get("pdcp") or {}).get(direction),
                                                           "average_throughput_mbps")) is not None]
    return sum(vals) if vals else None


def pdcp_dl_mbps() -> Kpi:
    v = _pdcp("dl")
    return Kpi("pdcp_dl_mbps", v, None if v is None else True, "CU-UP PDCP downlink throughput (Mbit/s, all CUs)")


def pdcp_ul_mbps() -> Kpi:
    v = _pdcp("ul")
    return Kpi("pdcp_ul_mbps", v, None if v is None else True, "CU-UP PDCP uplink throughput (Mbit/s, all CUs)")


def cu_cpu_percent() -> Kpi:
    v = _sum("app_resource_usage", "cpu_usage_percent")
    return Kpi("cu_cpu_percent", v, None if v is None else True, "CU processes CPU usage (%, all CUs)")


KPIS = [amf_connected, rrc_setup_success_rate, pdu_session_setup_success_rate, rrc_connected_ues,
        handover_success_rate, pdcp_dl_mbps, pdcp_ul_mbps, cu_cpu_percent]


# --- probes: measure once per cycle ------------------------------------------------------------------ #
# Which core agent publishes the AMF's health, and under which fact id — whatever core this RAN is attached to.
# Empty agent = no core agent to consult (the CU then judges its N2 on its own evidence only).
CORE_AMF_AGENT = os.getenv("TOSSIANAF_CORE_AMF_AGENT", CP_AGENT).strip()
CORE_AMF_FACT = os.getenv("TOSSIANAF_CORE_AMF_FACT", "nf-ready:amf").strip()


# what the core serves the RAN (PLMNs, TACs, slices), as the core agent publishes it
CORE_RAN_FACT = os.getenv("TOSSIANAF_CORE_RAN_FACT", "core-ran-config").strip()
_CORE_REC: dict = {"t": 0.0, "facts": None}


def _core_facts() -> dict[str, dict] | None:
    """The core agent's facts as it published them to the master (fresh only), by id; None when not available."""
    if not CORE_AMF_AGENT:
        return None
    if time.time() - _CORE_REC["t"] < 5:
        return _CORE_REC["facts"]
    import urllib.request
    from TossiANAF_core import datapath
    out = None
    try:
        with urllib.request.urlopen(f"{datapath.STATUS_API_URL}/api/v1/agents/facts", timeout=5) as r:
            rec = (json.loads(r.read()).get("facts") or {}).get(CORE_AMF_AGENT) or {}
        if time.time() - float(rec.get("ts") or 0) <= 180:
            out = {f.get("id"): f for f in rec.get("facts") or []}
    except Exception:  # noqa: BLE001
        out = None
    _CORE_REC.update(t=time.time(), facts=out)
    return out


def _core_amf_state() -> str | None:
    """The AMF as the core agent sees it (its facts published to the master): 'ok' / 'fail' / None. Lets the CU tell
    'my N2 is broken' from 'the AMF is down' — the CU re-connects to a returning AMF by itself."""
    return ((_core_facts() or {}).get(CORE_AMF_FACT) or {}).get("status")


def _core_served() -> dict | None:
    """What the core serves the RAN (the core agent's published config): {plmns, tacs, slices}; None = not known."""
    f = (_core_facts() or {}).get(CORE_RAN_FACT) or {}
    if f.get("status") != "ok":
        return None
    return {"plmns": [str(x) for x in f.get("plmns") or []], "tacs": [int(x) for x in f.get("tacs") or []],
            "slices": [(int(x["sst"]), None if x.get("sd") is None else int(x["sd"])) for x in f.get("slices") or []]}


def _role(cfg: dict) -> str:
    cp, up = bool(cfg.get("cu_cp")), bool(cfg.get("cu_up"))
    return "CU-CP + CU-UP (ocu)" if cp and up else "CU-CP (ocucp)" if cp else "CU-UP (ocuup)" if up else "unknown"


def _du_f1_targets() -> list[tuple[str, int, int, list[str]]]:
    """Each DU Deployment: (name, meant to run, Ready, the F1-C address(es) its declared config points at)."""
    import yaml
    try:
        items = json.loads(tools._kubectl(["get", "deploy", "-l", DU_SELECTOR, "-o", "json"]) or "{}").get("items") or []
    except ValueError:
        return []
    out = []
    for dj in items:
        addrs = []
        for cm in ranscale.configmaps_of(dj):
            for text in (tools.configmap_data(cm) or {}).values():
                try:
                    f1 = (ocudu.load_config(text) or {}).get("f1ap") or {}
                except Exception:  # noqa: BLE001
                    continue
                for k in ("addrs", "cu_cp_addr", "cu_cp_addrs"):
                    v = f1.get(k)
                    addrs += [str(x) for x in (v if isinstance(v, list) else [v]) if x]
        out.append((dj["metadata"]["name"], int((dj.get("spec") or {}).get("replicas", 1)),
                    int((dj.get("status") or {}).get("readyReplicas") or 0), addrs))
    return out


def _serves(cu: CU, ip: str | None, svcs: set[str], addr: str) -> bool:
    """Does a DU's F1-C address point at this CU (one of its Services by name, or its pod IP)?"""
    host = addr.split(":")[0].strip()
    return host == ip or host.split(".")[0] in svcs


_CYCLE: dict = {}          # name -> this cycle's measurements of that CU


def _ran_name(cfg: dict) -> str | None:
    """The gNB's RAN node name as the CU declares it (the AMF lists it per gNB) — None when the config does not say."""
    for d in (cfg, cfg.get("cu_cp") or {}, cfg.get("gnb") or {}):
        if isinstance(d, dict) and d.get("ran_node_name"):
            return str(d["ran_node_name"])
    return None


def _measure(cu: CU, amf: str | None, dus: list, n_cus: int, served: dict | None = None) -> dict:
    pod, ip = cu.pod()
    cfg, used = cu.cfg.get(pod)
    dstate = ocudu.deploy_state(cu.name)                # what is MEANT to run
    pj = ocudu.pod_json(pod)
    snap = cu.snap()
    host, port, why = ocudu.remote_control_target(cfg, ip)
    container = ((pj.get("spec") or {}).get("containers") or [{}])[0] if pj else None
    reqs = hostspec.cu_requirements(cfg, container)
    node = hostspec.target_node(pj, "TOSSIANAF_OCUDU_CU_NODE")
    dj = ranscale.deployment(cu.name)
    decl = cu.cfg.declared()
    svcs = {s["metadata"]["name"] for s in ranscale.services_of(dj)} if dj else set()
    # the DUs this CU should hold F1 with: every DU when it is the only CU, else those whose F1 points at it
    mine = dus if n_cus == 1 else [d for d in dus if any(_serves(cu, ip, svcs, a) for a in d[3])]
    expected = int(EXPECTED_DUS) if EXPECTED_DUS.lstrip("-").isdigit() else sum(d[1] for d in mine)
    eps = ocudu.endpoints_cu(cfg)
    return dict(name=cu.name, dstate=dstate, expected_dus=expected, dus_ready=sum(d[2] for d in mine),
                du_names=[d[0] for d in mine], amf=amf, cfg=cfg, used=used, pod=pod, ip=ip, pj=pj, snap=snap,
                served=served, declared=decl[0], declared_from=decl[1], ran=_ran_name(cfg),
                window=cu.window(), rc=(host, port, why), role=_role(cfg), eps=eps,
                addrs=ocudu.pod_addresses(pod, pj) if pod else set(), sctp=ocudu.sctp_assocs(pod),
                gtpu=ocudu.udp_binds(pod, ocudu.gtpu_ports(eps)), reqs=reqs, node=node, live=ocudu.liveness(pod),
                log=tools.get_logs(pod, since_s=600, grep=_FOCUS, tail=400) if pod else "",
                nv=hostspec.node_view(node) if reqs else {},
                pv=hostspec.pod_view(pod, None, [], []) if reqs and pod else None)


def _probe() -> dict:
    cus = instances()
    amf, served, dus = _core_amf_state(), _core_served(), _du_f1_targets()
    _CYCLE.clear()
    for cu in cus:
        _CYCLE[cu.name] = _measure(cu, amf, dus, len(cus), served)
    per, active = {}, []
    for n, c in _CYCLE.items():
        d = c["dstate"]
        cp = (c["snap"]["roots"].get("cu-cp") or {}).get("data")
        if cp is not None:
            active.append(bool((ocudu.num_sum(cp, "mean_nof_rrc_connections") or 0) > 0))
        per[n] = {"pod": c["pod"], "admin": "not deployed" if d and d.get("absent") else
                  "down (on purpose)" if d and d["admin_down"] else "up", "role": c["role"], "config": c["used"],
                  "dus": c["du_names"], "dus_meant_to_run": c["expected_dus"],
                  "metrics_feed": c["snap"]["state"].get("url") or c["rc"][2],
                  "sctp_associations": None if c["sctp"] is None else len(c["sctp"])}
    return {"cu_instances": len(_CYCLE), "cus": per, "service_active": any(active) if active else None}


# --- facts (each per CU: id '<kind>:<cu>', attribute cu=<cu>) ------------------------------------------------ #
_N2_FAIL = re.compile(r"TNL connection establishment to AMF failed|AMF notifier is not set|NG ?Setup.*(fail|reject)", re.I)
# each (re)connection to the AMF prints "N2: Connection to AMF on <addr> completed", then NG Setup runs; OCUDU logs its
# FAILURE at warning ("\"NG Setup Procedure\" failed. AMF NGAP cause: ...") and its success only at debug. When the AMF
# sends no time-to-wait (the core's AMF does not), the CU STOPS: it holds the association but serves no PLMN, and every DU
# F1 Setup is refused "PLMNs not served by the GNB CU-CP" (live 2026-10-21 09:51 and 10:58: the AMF restarted, the
# CU's immediate NG Setup got "Cannot find Served TAI" 3 s before the AMF loaded its config; no internet for hours)
_N2_UP = re.compile(r"Connection to AMF on \S+ (completed|was established)")
_NG_SETUP_FAILED = re.compile(r'"NG Setup Procedure" failed\. AMF NGAP cause: "([^"]*)"|Rx PDU: NGSetupFailure()')
_NG_SETUP_OK = re.compile(r"Rx PDU: NGSetupResponse|Connected to AMF\. Supported PLMNs")
_F1_REJECT = re.compile(r"Rejecting F1 Setup Request\. Cause: .*", re.I)
_E1_GIVEUP = re.compile(r"Reached maximum number of E1 Setup connection retries.*", re.I)
_FATAL = re.compile(r"\bfatal\b|\bpanic\b|Assertion|assert(ion)? fail|segmentation fault|core dumped|Exiting", re.I)


def _f(kind: str, c: dict, ok, evidence: str, **kw) -> dict:
    return fact(f"{kind}:{c['name']}", ok, OWNER, evidence, cu=c["name"],
                **({"ran": c["ran"]} if c.get("ran") else {}), **kw)


def _pod_age(c: dict) -> float | None:
    from TossiANAF_core.restarts import _epoch
    t = _epoch(((c["pj"].get("status") or {}).get("startTime")) or "") if c.get("pj") else None
    return time.time() - t if t else None


def _metrics_fact(c: dict) -> dict:
    host, port, why = c["rc"]
    st = c["snap"]["state"]
    scope = f"CU {c['name']} remote control {host or '-'}:{port}"
    if not c["pod"] or not c["ip"]:                    # not running yet: nf-ready says why; no second fault here
        return _f("cu-metrics", c, None, "the CU pod is not running yet", source="k8s", scope=scope)
    if why:
        return _f("cu-metrics", c, False, f"the agent cannot read the CU's KPIs: {why} (config: {c['used']})",
                  source="CU config", scope=scope, cause_measured=True)
    age = time.time() - st["last_msg"] if st.get("last_msg") else None
    if st.get("connected") and age is not None and age <= ocudu.STALE_S:
        return _f("cu-metrics", c, True, f"metrics feed live ({st['url']}): reports {sorted(c['snap']['roots'])}, "
                  f"last {age:.0f}s ago", source="OCUDU remote control", scope=scope)
    warming = ocudu.feed_warming(st)
    if warming:
        return _f("cu-metrics", c, None, warming, source="OCUDU remote control", scope=scope)
    age_pod = _pod_age(c)
    if age_pod is not None and age_pod < CELL_GRACE_S:   # a NEW pod (a container restart keeps its start time)
        return _f("cu-metrics", c, None, f"metrics feed {st.get('url') or scope}: {st.get('error')}",
                  source="OCUDU remote control", scope=scope,
                  na=f"the CU pod started {age_pod:.0f}s ago — OCUDU opens remote control once it serves")
    return _f("cu-metrics", c, False, f"metrics feed {st.get('url') or scope} is down: {st.get('error')}",
              source="OCUDU remote control", scope=scope, confidence="medium")


def _sctp_fact(ep: dict, c: dict) -> dict:
    st = ocudu.assoc_state(ep, c["sctp"])
    kind, log = f"cu-{ep['id']}", c["log"]
    where = (f"CU {c['name']} {ep['desc']} ({','.join(ep.get('local') or ['*'])} -> "
             f"{','.join(ep.get('peer') or ['*'])}:{ep['port']})")
    if ep["id"] == "n2":
        cp = c["snap"]["roots"].get("cu-cp")
        flag = [v for v in ocudu.walk(cp["data"], "connected")] if cp else []
        hint = ocudu.first_line(log, _N2_FAIL)
        if st["known"]:
            ok = st["up"]
            ev = (f"the kernel holds an ESTABLISHED N2 SCTP association to {st['peers']}" if ok else
                  "the kernel holds NO established N2 SCTP association to the AMF")
        elif flag:
            ok = any(v is True for v in flag)
            ev = f"CU-CP metrics report AMF connected={flag}"
        else:
            return _f(kind, c, None, "cannot read the CU's SCTP associations or its NGAP metrics",
                      source="kernel SCTP + metrics", scope=where)
        if flag and st["known"]:
            ev += f"; CU-CP metrics: connected={flag}"
        if ok:
            refused = _ng_setup_refused(c)
            if refused:                 # the association is up, but the AMF refused this CU: it serves no PLMN
                ok = False
                ev = (f"the N2 association to {st.get('peers') or 'the AMF'} is up, but the AMF REFUSED this CU's NG "
                      f"Setup after its last connection (\"{refused}\") — OCUDU does not retry on the same association: "
                      f"the CU serves no PLMN and refuses every DU's F1 Setup")
        if hint and not ok:
            ev += f"; CU log: \"{hint}\""
        if not ok and st.get("dead"):
            ev += f"; still listed ESTABLISHED to {st['dead'][0]['peers']} but its path is {st['dead'][0]['paths']} — up in name only"
        if not ok and c.get("amf") == "fail":          # the core's AMF is down: the core agents heal it, not us
            return _f(kind, c, None, ev, source="CU kernel SCTP + core agents (via the master)", scope=where,
                      na="the AMF is not running (the core agents heal it); the CU re-connects to it by itself")
        (_N2_DOWN.discard if ok else _N2_DOWN.add)(c["name"])
        return _f(kind, c, ok, ev, source="CU kernel SCTP (/proc/net/sctp/assocs) + metrics + log",
                  scope=where, peers=st["peers"], pod_age_s=int(_pod_age(c) or 0))
    if ep["id"] == "f1c":
        reject = ocudu.first_line(log, _F1_REJECT)
        if reject and re.search(r"Duplicate", reject, re.I):
            # a DU announcing an identity another DU already has (gNB-DU ID, served cell CGI): the DUs' configuration —
            # the DU agent owns it; restarting this CU changes nothing
            return _f(kind, c, False, f"the CU refuses a DU's F1 Setup for a DUPLICATE identity: \"{reject}\" — two DUs "
                      f"of this CU announce the same ID (a DU configuration error, the DU agent's; not CU state)",
                      source="CU log", scope=where, collision=True, peers=st["peers"], dus=c["du_names"])
        if reject:
            return _f(kind, c, False, f"the CU REJECTS a DU's F1 Setup: \"{reject}\"", source="CU log",
                      scope=where, cause_measured=True)
        meant, ready = c.get("expected_dus"), c.get("dus_ready")
        if ocudu.is_monolithic(c.get("cfg") or {}):          # its DU is in the same process: F1 is internal
            return _f(kind, c, None, "", source="CU config", scope=where,
                      na="monolithic gNB: its DU part is in the same process, F1 is internal")
        if meant == 0:
            return _f(kind, c, None, "", source="DU Deployments", scope=where,
                      na=f"no DU is meant to run on this CU (its DUs: {c['du_names'] or 'none'})")
        if ready == 0 and meant:                        # DUs meant to run are not running: the DU agent's fault
            return _f(kind, c, None, "", source="DU Deployments", scope=where,
                      na=f"no DU of this CU is running (0 of {meant} Ready) — the DU agent heals it, not a CU fault")
        if not st["known"]:
            return _f(kind, c, None, "cannot read the CU's SCTP associations", source="kernel SCTP", scope=where)
        want = ready if ready is not None else (meant if meant is not None else 1)
        ok = len(st["peers"]) >= want
        if not ok:                       # a DU that runs but holds no F1: does THIS CU refuse its setup? (its log says)
            refused = _refused_dus(c)
            if refused:
                return _f(kind, c, False, f"this CU REJECTS the F1 Setup of {sorted(refused)}: " + "; ".join(
                          f"{d}: \"{ln}\"" for d, ln in refused.items()) + " — the CU keeps state for that DU (its "
                          "gNB-DU id, from a connection that died without a release), so every new setup is refused "
                          "until the CU drops it", source="DU log (the CU's answer) + CU kernel SCTP", scope=where,
                          cause_measured=True, peers=st["peers"], dus=c["du_names"], refused=sorted(refused))
            young = _young_dus(c)
            if young and want - len(st["peers"]) <= len(young) and not st.get("dead"):
                return _f(kind, c, None, f"{len(st['peers'])} DU(s) hold a live F1-C association: {st['peers']}",
                          source="CU kernel SCTP + DU pods", scope=where, peers=st["peers"], dus=c["du_names"],
                          na=f"DU(s) {young} started less than {CELL_GRACE_S}s ago — their F1 Setup is in progress")
        dead = "; ".join(f"{d['peers']} listed ESTABLISHED but {d['paths']}" for d in st.get("dead") or [])
        return _f(kind, c, ok, f"{len(st['peers'])} DU(s) hold a live F1-C association: {st['peers']}"
                  + ("" if ok else f" — {want} DU pod(s) of this CU ({c['du_names']}) are running and should")
                  + (f"; dead path(s): {dead}" if dead else ""),
                  source="CU kernel SCTP + DU Deployments", scope=where, peers=st["peers"], dus=c["du_names"])
    if ep["id"] == "e1":
        giveup = ocudu.first_line(log, _E1_GIVEUP)
        if giveup:
            return _f(kind, c, False, f"\"{giveup}\" — the CU-UP stopped trying to reach the CU-CP",
                      source="CU log", scope=where, cause_measured=True)
    if not st["known"]:
        return _f(kind, c, None, "cannot read the CU's SCTP associations", source="kernel SCTP", scope=where)
    dead = "; ".join(f"{d['peers']} listed ESTABLISHED but {d['paths']}" for d in st.get("dead") or [])
    return _f(kind, c, st["up"], f"{'established' if st['up'] else 'NO live'} SCTP association"
              f"{(' with ' + str(st['peers'])) if st['peers'] else ''}" + (f"; dead path(s): {dead}" if dead else ""),
              source="CU kernel SCTP", scope=where, peers=st["peers"])


_SETUP_REFUSED = re.compile(r"F1 Setup procedure failed.*CU-CP responded with \"?F1 Setup Failure.*")


def _young_dus(c: dict) -> list[str]:
    """This CU's DUs whose pod started less than CELL_GRACE_S ago (restarted: their F1 Setup is still to come)."""
    out = []
    for du in c.get("du_names") or []:
        started = ocudu.pod_started(ocudu.nf_pod([du]))
        if started and time.time() - started < CELL_GRACE_S:
            out.append(du)
    return out


def _ng_setup_refused(c: dict) -> str:
    """The AMF's cause when this CU's NG Setup after its LAST connection to the AMF failed ('' = not refused / unknown):
    the CU pod's log since it started, in order — a failure printed after the latest 'Connection to AMF ... completed'."""
    pod = c.get("pod")
    if not pod:
        return ""
    log = tools.get_logs(pod, since_s=86400, grep="Connection to AMF|NG Setup Procedure|NGSetup|Connected to AMF",
                         tail=20000) or ""
    last_up, refused = -1, ""
    for i, ln in enumerate(log.splitlines()):
        if _N2_UP.search(ln):
            last_up, refused = i, ""
        elif _NG_SETUP_OK.search(ln):
            refused = ""
        else:
            m = _NG_SETUP_FAILED.search(ln)
            if m and i > last_up >= 0:
                refused = m.group(1) or "NGSetupFailure"
    return refused


def _refused_dus(c: dict) -> dict[str, str]:
    """This CU's DUs whose own log shows the CU refusing their F1 Setup (the CU's answer, quoted)."""
    out = {}
    for du in c.get("du_names") or []:
        pod = ocudu.nf_pod([du])
        if not pod:
            continue
        hit = ocudu.last_line(tools.get_logs(pod, since_s=86400, grep=_SETUP_REFUSED.pattern, tail=20000),
                              _SETUP_REFUSED)
        started = ocudu.pod_started(c.get("pod"))
        if hit and started and (ocudu.log_ts(hit) or 0) < started:
            hit = None                   # refused by an EARLIER instance of this CU: not this CU's state any more
        if hit:
            out[du] = hit[:220]
    return out


# --- the RAN <-> core contract: the tracking areas, PLMNs and slices a CU-CP announces vs what the core serves -------- #
from TossiANAF_core.state import PersistentRecords as _PR  # noqa: E402
_LAST_MATCH: dict = _PR("cu-core-match")   # cu -> the last CU / core pair that MATCHED: which side drifted since


def _sd(v) -> int | None:
    if v is None or v == "":
        return None
    if isinstance(v, int):
        return v
    t = str(v).strip().lower()
    try:                             # an SD written as text is 6 hex digits (24 bits); a YAML number is decimal
        return int(t, 16) if t.startswith("0x") or len(t) == 6 else int(t)
    except ValueError:
        return None


def _tas(cfg: dict) -> list[dict]:
    """The tracking areas a CU-CP announces in its NG Setup: [{plmn, tac, slices: [[sst, sd]]}] ([] = none declared)."""
    cp = cfg.get("cu_cp") or {}
    tas = (cp.get("amf") or {}).get("supported_tracking_areas") or cp.get("supported_tracking_areas") or []
    out = []
    for ta in tas if isinstance(tas, list) else []:
        if not isinstance(ta, dict) or ta.get("tac") is None:
            continue
        for p in ta.get("plmn_list") or []:
            sl = sorted([int(x["sst"]), _sd(x.get("sd"))] for x in p.get("tai_slice_support_list") or []
                        if isinstance(x, dict) and x.get("sst") is not None)
            out.append({"plmn": str(p.get("plmn")), "tac": int(ta["tac"]), "slices": sl})
    return sorted(out, key=lambda x: (x["plmn"], x["tac"]))


def _slice_s(sst, sd) -> str:
    return f"sst {sst}" + (f" sd {sd:06x}" if sd is not None else "")


def _unserved(tas: list[dict], served: dict) -> tuple[list[str], list[str]]:
    """(tracking areas the core does not serve, slices it does not serve)."""
    plmns, tacs = set(served["plmns"]), set(served["tacs"])
    sl = {(a, b) for a, b in served["slices"]}
    bad_ta = [f"PLMN {t['plmn']} TAC {t['tac']}" for t in tas if t["plmn"] not in plmns or t["tac"] not in tacs]
    bad_sl = sorted({_slice_s(a, b) for t in tas for a, b in t["slices"] if (a, b) not in sl and (a, None) not in sl})
    return bad_ta, bad_sl


def _ta_s(tas: list[dict]) -> str:
    return "; ".join(f"PLMN {t['plmn']} TAC {t['tac']} slices {[_slice_s(a, b) for a, b in t['slices']]}" for t in tas)


def _predict(c: dict, bad_ta: list, bad_sl: list, tas: list) -> str:
    if bad_ta and len(bad_ta) == len(tas):
        return (f"the AMF REFUSES this CU's NG Setup (it serves none of its tracking areas): the core loses this gNB, "
                f"the DUs on it ({c['du_names'] or 'none'}) lose service and every UE on them loses registration and "
                f"its PDU sessions")
    out = []
    if bad_ta:
        out.append(f"UEs in {bad_ta} are refused registration by the AMF")
    if bad_sl:
        out.append(f"PDU sessions on {bad_sl} are refused (the core serves no such slice)")
    return "; ".join(out)


def _core_match_fact(c: dict) -> dict:
    """Does what this CU-CP announces (PLMN, TAC, slices) match what the core serves? A mismatch is measured, with its
    PREDICTION (what the core will refuse next) and which side changed since the two last matched. The running config
    is checked, and the ConfigMap too: a mismatch only there is LATENT — the CU's next start (by anyone, a repair
    included) is the one the AMF refuses."""
    scope = f"CU {c['name']} tracking areas / PLMN / slices vs what the core serves"
    if "CU-CP" not in c["role"]:
        return _f("cu-core-match", c, None, "", source="CU config", scope=scope, na=f"{c['role']} announces no tracking area")
    served = c.get("served")
    running = any("(running)" in u for u in c.get("used") or [])
    run_tas = _tas(c["cfg"]) if running else []
    decl_tas = _tas(c.get("declared") or {})
    tas = run_tas or decl_tas
    if served is None:
        return _f("cu-core-match", c, None, f"the CU announces {_ta_s(tas) or 'no tracking area'}; what the core "
                  f"serves is not published (core agent {CORE_AMF_AGENT or 'none'}, fact {CORE_RAN_FACT})",
                  source="CU config + core agent (via the master)", scope=scope)
    srv = (f"PLMN {served['plmns']}, TAC {served['tacs']}, slices "
           f"{[_slice_s(a, b) for a, b in served['slices']]}")
    if not tas:
        return _f("cu-core-match", c, None, f"the CU config declares no tracking area (the core serves {srv})",
                  source="CU config", scope=scope)
    bad_ta, bad_sl = _unserved(tas, served)
    latent = False
    if not bad_ta and not bad_sl and running and decl_tas and decl_tas != run_tas:
        bad_ta, bad_sl = _unserved(decl_tas, served)
        latent = bool(bad_ta or bad_sl)
        tas = decl_tas if latent else tas
    cu_sig = json.dumps(tas, sort_keys=True)
    core_sig = json.dumps(served, sort_keys=True, default=list)
    last = _LAST_MATCH.get(c["name"]) or {}
    if not bad_ta and not bad_sl:
        if last.get("cu") != cu_sig or last.get("core") != core_sig:
            _LAST_MATCH[c["name"]] = {"cu": cu_sig, "core": core_sig, "t": time.time(), "tas": tas,
                                      "served": srv}
        return _f("cu-core-match", c, True, f"the CU announces {_ta_s(tas)}; the core serves {srv} — every tracking "
                  f"area and slice is served", source="CU config + core agent (via the master)", scope=scope)
    cu_moved = bool(last) and last.get("cu") != cu_sig
    core_moved = bool(last) and last.get("core") != core_sig
    drifted = "ran" if cu_moved and not core_moved else "core" if core_moved and not cu_moved else \
        "both" if cu_moved else "unknown"
    when = time.strftime("%H:%M:%S", time.gmtime(float(last["t"]))) if last.get("t") else ""
    what = {"ran": f"the CU's config changed since they last matched ({when}: the CU announced "
                   f"{_ta_s(last.get('tas') or [])}); the core's did not",
            "core": f"the core's served config changed since they last matched ({when}: it served "
                    f"{last.get('served')}); the CU's did not",
            "both": f"both changed since they last matched ({when})",
            "unknown": "they have not been seen matching (no earlier state to compare)"}[drifted]
    where = ("its ConfigMap (what its NEXT start runs with — the running CU still matches)" if latent else
             "its running config")
    pred = _predict(c, bad_ta, bad_sl, tas)
    return _f("cu-core-match", c, False, f"the CU announces in {where} {_ta_s(tas)}, but the core serves {srv}: "
              + "; ".join(x for x in (f"tracking area(s) not served {bad_ta}" if bad_ta else "",
                                      f"slice(s) not served {bad_sl}" if bad_sl else "") if x)
              + f". PREDICTED: {'at its next start, ' if latent else ''}{pred}. {what}",
              source="CU config + core agent (via the master)", scope=scope, cause_measured=True, drifted=drifted,
              latent=latent, unserved_tas=bad_ta, unserved_slices=bad_sl, prediction=pred)


def _bind_fact(c: dict) -> dict:
    binds = [(e["id"], a) for e in c["eps"] for a in e.get("local") or [] if a not in ("0.0.0.0", "::")]
    scope = f"CU {c['name']} bind addresses " + (", ".join(f"{i}={a}" for i, a in binds) or "(wildcard)")
    if not c["addrs"]:
        return _f("cu-binds", c, None, "cannot read the addresses the CU pod holds", source="k8s + pod", scope=scope)
    bad = ocudu.unowned_binds(c["eps"], c["addrs"])
    return _f("cu-binds", c, not bad, (f"the CU config binds {['%s=%s' % b for b in bad]} but the pod holds only "
              f"{sorted(c['addrs'])} — those sockets cannot open (CNI / Multus / node changed?)") if bad else
              f"every bind address is held by the pod ({sorted(c['addrs'])})", source="CU config + pod addresses",
              scope=scope, **({"cause_measured": True, "unowned": bad} if bad else {}))


def _gtpu_fact(c: dict) -> dict:
    """The user plane's kernel truth: the GTP-U sockets (N3 to the UPF, F1-U to the DU) the CU-UP really has open."""
    scope = f"CU {c['name']} CU-UP GTP-U sockets (UDP {'/'.join(map(str, sorted(ocudu.gtpu_ports(c['eps']))))})"
    if "CU-UP" not in c["role"]:
        return _f("cu-gtpu", c, None, "", source="CU config", scope=scope, na=f"{c['role']} carries no user plane")
    if c["gtpu"] is None:
        return _f("cu-gtpu", c, None, "cannot read the CU pod's UDP sockets", source="kernel /proc/net/udp", scope=scope)
    declared = {(a, e["port"]) for e in c["eps"] if e["id"].startswith(("n3", "f1u")) for a in e.get("local") or []}
    missing = sorted(f"{a}:{p}" for a, p in declared if (a, p) not in c["gtpu"] and ("0.0.0.0", p) not in c["gtpu"])
    if not c["gtpu"]:
        return _f("cu-gtpu", c, False, "the CU-UP has NO GTP-U socket open — no N3 / F1-U user plane",
                  source="kernel /proc/net/udp", scope=scope)
    bound = sorted(f"{a}:{p}" for a, p in c["gtpu"])
    return _f("cu-gtpu", c, not missing, f"GTP-U open on {bound}" + (
              f"; declared but NOT open: {missing}" if missing else ""), source="kernel /proc/net/udp", scope=scope,
              bound=bound)


def _service_facts(c: dict) -> list[dict]:
    cp = (c["snap"]["roots"].get("cu-cp") or {}).get("data")
    if cp is None:
        return []
    out, w = [], c.get("window") or {}
    r, n, t = _rrc(w)
    re_att = ocudu.num_sum(cp, "attempted_rrc_connection_reestablishments") or 0
    win = f"in the last {WINDOW_S // 60} min"
    if r is None:
        out.append(_f("cu-rrc-setup", c, None, "", source="CU-CP metrics", scope=f"RRC setup on CU {c['name']}",
                      na=f"no RRC setup attempts {win}"))
    else:
        out.append(_f("cu-rrc-setup", c, r >= RRC_MIN, f"RRC setup {int(n)}/{int(t)} = {r:.1%} {win} "
                      f"(budget {RRC_MIN:.0%}); re-establishment attempts {int(re_att)} since the CU started",
                      source="CU-CP metrics", scope=f"RRC setup on CU {c['name']} (all its DUs)"))
    r, n, bad, gone = _pdu(w)
    left = f"; {int(gone)} request(s) neither set up nor failed (the UE left mid-procedure — not a failure)" if gone else ""
    if r is None:
        out.append(_f("cu-pdu-setup", c, None, left.lstrip("; "), source="CU-CP metrics",
                      scope=f"PDU session setup on CU {c['name']}", na=f"no PDU session setup completed {win}"))
    else:
        out.append(_f("cu-pdu-setup", c, r >= PDU_MIN, f"PDU sessions set up {int(n)}, failed {int(bad)} = "
                      f"{r:.1%} of the completed setups {win} (budget {PDU_MIN:.0%}){left}", source="CU-CP metrics",
                      scope=f"PDU session setup on CU {c['name']} (per S-NSSAI in the evidence)"))
    return out


def _resource_fact(c: dict) -> dict:
    ru = (c["snap"]["roots"].get("app_resource_usage") or {}).get("data")
    up = (c["snap"]["roots"].get("cu-up") or {}).get("data") or {}
    pd = up.get("pdcp") or {}
    ev = (f"CPU {ocudu.num_sum(ru, 'cpu_usage_percent')}%, memory {ocudu.num_sum(ru, 'memory_usage_mb')} MB; "
          f"PDCP DL {ocudu.num_sum(pd.get('dl'), 'average_throughput_mbps')} / UL "
          f"{ocudu.num_sum(pd.get('ul'), 'average_throughput_mbps')} Mbit/s, DL latency "
          f"{ocudu.num_sum(pd.get('dl'), 'average_latency_us')} us")
    return _f("cu-resources", c, None, ev, source="CU metrics", scope=f"CU {c['name']} process",
              na="informational: CU load and PDCP throughput")


def _process_facts(c: dict) -> list[dict]:
    pods = [p for p in restarts.fetch("pods") if ((p.get("metadata") or {}).get("labels") or {}).get("app") == c["name"]]
    tag = {"cu": c["name"], **({"ran": c["ran"]} if c.get("ran") else {})}
    out = [{**f, **tag} for f in restarts.container_facts(pods, OWNER)]
    if c["pod"]:
        h = ocudu.hung_fact(f"cu-hung:{c['name']}", OWNER, f"CU {c['name']}", c.get("live"), c["snap"]["state"],
                            _pod_age(c), CELL_GRACE_S)
        out.append({**h, **tag})
    line = ocudu.first_line(c["log"], _FATAL)
    if line:
        out.append(_f("cu-fatal", c, False, f"CU log: \"{line}\"", source="CU log", scope=f"CU {c['name']} process",
                      confidence="medium"))
    return out


def _ready_fact(c: dict) -> dict:
    """Meant to run vs runs: the Deployment's desired replicas against pods Ready — a gap is a fault with the reason
    Kubernetes gives; a pod still starting gets a grace period."""
    d, fid, scope = c.get("dstate"), f"nf-ready:{c['name']}", f"Deployment {c['name']}"
    if d is None:
        return fact(fid, None, OWNER, f"cannot read Deployment {c['name']}", source="k8s", scope=scope, cu=c["name"])
    if d["ready"] >= d["desired"]:
        return fact(fid, True, OWNER, f"{d['ready']}/{d['desired']} CU pod(s) Ready", source="k8s Deployment",
                    scope=scope, cu=c["name"])
    pr = tools.pod_readiness(c["pod"]) if c["pod"] else {"failing": {}}
    age = _pod_age(c)
    if c["pod"] and not pr["failing"] and age is not None and age < CELL_GRACE_S:
        return fact(fid, None, OWNER, "CU pod starting", source="k8s", scope=scope, na="the CU is starting",
                    cu=c["name"])
    why = (tools.pod_diagnostics(c["pod"]) or str(pr["failing"] or "not Ready")) if c["pod"] else "no CU pod exists"
    return fact(fid, False, OWNER, f"{d['ready']}/{d['desired']} CU pod(s) Ready — meant to run but not running: {why}",
                source="k8s Deployment + pod status/events", scope=scope, cu=c["name"])


def _admin_down_facts(c: dict) -> list[dict]:
    d = c["dstate"]
    who = d["by"] + (f", reason: {d['reason']}" if d["reason"] else "") + (f", since {d['since']}" if d["since"] else "")
    return [_f("cu-admin-state", c, None, f"CU {c['name']} is stopped on purpose (Deployment {c['name']} replicas 0; "
               f"{who})", source="k8s Deployment", scope=f"Deployment {c['name']}", admin="down",
               na="stopped on purpose: not a fault, nothing is healed")]


def _amf_target_fact(c: dict) -> dict:
    """The AMF this CU-CP is set to reach (its N2 target, where that is declared) against where the watched core's AMF
    takes gNBs (the core agent's measured amf-n2-endpoint). Which core a CU joins is the operator's choice: a CU set to
    another AMF is stated, not a fault (live 2026-10-28: "point the CU at the AMF" — neither side was known, the
    operator was asked for both)."""
    cp = (c.get("cfg") or {}).get("cu_cp") or {}
    amf = cp.get("amf") or {}
    addrs = amf.get("addrs") if isinstance(amf.get("addrs"), list) else [amf.get("addrs")] if amf.get("addrs") else []
    port = amf.get("port") or 38412
    scope = f"CU {c['name']} N2 target"
    if not cp:
        return _f("cu-amf-target", c, None, "", source="CU config", scope=scope, na=f"{c['role']} has no N2")
    where = f"declared in {c.get('declared_from') or 'the CU config'} at cu_cp.amf.addrs / cu_cp.amf.port"
    core = (_core_facts() or {}).get("amf-n2-endpoint") or {}
    mine = ", ".join(f"{a}:{port}" for a in addrs) or "no AMF address"
    if core.get("status") != "ok" or not core.get("address"):
        return _f("cu-amf-target", c, None, f"the CU is set to reach the AMF at {mine} ({where}); where the watched "
                  "core's AMF takes gNBs is not known yet", source="CU config + core agent", scope=scope,
                  amf_addrs=addrs, amf_port=port)
    there = f"{core['address']}:{core.get('port') or 38412}"
    same = core["address"] in addrs and int(core.get("port") or 38412) == int(port)
    return _f("cu-amf-target", c, True if same else None,
              f"the CU is set to reach the AMF at {mine} ({where}); the watched core's AMF takes gNBs at {there}"
              + ("" if same else " — the CU points elsewhere: pointing it at the core means setting cu_cp.amf.addrs "
                                 f"to {core['address']}"),
              source="CU config + core agent (amf-n2-endpoint)", scope=scope, amf_addrs=addrs, amf_port=port,
              core_amf=there,
              # the value a reading of "point the CU at the core" must use: measured, never the model's guess
              **({} if same else {"suggest": {"target": c["name"], "what": "cu_cp.amf.addrs", "to": core["address"],
                                              "why": f"the watched core's AMF takes gNBs at {there}"}}))


def _cu_facts(c: dict) -> list[dict]:
    if c.get("dstate") and c["dstate"].get("absent"):
        return []
    if c.get("dstate") and c["dstate"]["admin_down"]:
        return _admin_down_facts(c)
    cfg = c["cfg"]
    out = [_ready_fact(c),
           _f("cu-config", c, None, f"{c['role']}; config {c['used'] or 'NOT FOUND'}; PLMN "
              f"{ocudu.walk(cfg, 'plmn')[:2]}, TAC {ocudu.walk(cfg, 'tac')[:2]}; endpoints "
              f"{[e['id'] for e in c['eps']]}; DUs {c['du_names'] or 'none'}", source="CU ConfigMap",
              scope=f"CU {c['name']} declared config", na="informational: what the CU is configured to be")]
    if not c["used"] and c.get("dstate") is None:
        # the Deployment itself could not be read: nothing can be said about its config (live 2026-10-22 the
        # API refused every call and this read "no config found" — kube-api:<server> says why)
        out.append(_f("cu-config-readable", c, None, f"cannot read the CU's ConfigMap(s) of {c['name']}: the "
                      "Kubernetes API does not answer", source="k8s ConfigMap", scope=f"CU {c['name']} config"))
    elif not c["used"]:
        out.append(_f("cu-config-readable", c, False, f"no CU config found in the ConfigMap(s) of {c['name']}",
                      source="k8s ConfigMap", scope=f"CU {c['name']} config", cause_measured=True))
    out.append(_metrics_fact(c))
    out += [_sctp_fact(e, c) for e in c["eps"] if e["proto"] == "sctp"]
    out.append(_core_match_fact(c))
    out.append(_amf_target_fact(c))
    out.append(_bind_fact(c))
    out.append(_gtpu_fact(c))
    out += _service_facts(c)
    out.append(_resource_fact(c))
    out += _process_facts(c)
    return out + [{**f, "cu": c["name"], "nf_owner": OWNER}
                  for f in hostspec.as_perceived(hostspec.evaluate(c["name"], c["reqs"], c["nv"], c["pv"], c["pj"]))]


def _facts(s) -> list[dict]:
    if not _CYCLE:
        return [fact("cu-metrics", None, OWNER, "no measurement this cycle", source=NAME, scope="CU")]
    deployed = [n for n, c in _CYCLE.items() if not (c.get("dstate") and c["dstate"].get("absent"))]
    if not deployed:
        return [deploymode.watched_fact(OWNER, list(_CYCLE)),
                fact("cu-deployed", None, OWNER, f"no CU Deployment ({INSTANCES} / {PRIMARY}) in this namespace",
                     source="k8s Deployment", scope="CU Deployments",
                     na="not deployed: nothing is meant to run, nothing to watch or heal")]
    api = kubeapi.fact_for(OWNER)
    out = ([api] if api else []) + [deploymode.watched_fact(OWNER, [_CYCLE[n]["pod"] or n for n in deployed])]
    for n in deployed:
        fs = _cu_facts(_CYCLE[n])
        out += fs + _config_change(_CYCLE[n], fs)
    return out


def _config_change(c: dict, fs: list[dict]) -> list[dict]:
    """What changed in this CU's declared config since it last ran healthy (ocudu.config_change_fact)."""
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
                                 cu=c["name"],
                                 **({"ran": c["ran"]} if c.get("ran") else {}))
    return [f] if f else []


# --- the CU agent's own actions (per CU: the `cu` argument names the instance) ------------------------------- #
class _Foci(dict):
    """The log focus follows every CU's current pod (perception reads it each cycle)."""

    def items(self):
        return [(p, _FOCUS) for p in (cu.pod()[0] for cu in instances()) if p]


# ---- operator rule 2026-10-21: "if the CU doesn't connect, TossiANAF should make them connect" ---------------------------
REJOIN_S = int(os.getenv("TOSSIANAF_CU_N2_REJOIN_S", "45"))
_AMF_OK: dict = {"since": None}
_N2_DOWN: set = set()                    # CUs whose N2 association is down while the AMF runs (this cycle)


_LINKS: dict = {"t": 0.0, "down": []}


def _links_down() -> list[str]:
    """Server-to-server links the infra agent measures broken (site-link:* failing), via the master; [] if unknown."""
    if time.time() - _LINKS["t"] < 5:
        return _LINKS["down"]
    import urllib.request
    from TossiANAF_core import datapath
    down: list[str] = []
    try:
        with urllib.request.urlopen(f"{datapath.STATUS_API_URL}/api/v1/agents/facts", timeout=5) as r:
            for rec in (json.loads(r.read()).get("facts") or {}).values():
                down += [f["id"] for f in rec.get("facts") or [] if str(f.get("id", "")).startswith("site-link:")
                         and f.get("status") == "fail"]
    except Exception:  # noqa: BLE001
        down = []
    _LINKS.update(t=time.time(), down=sorted(set(down)))
    return _LINKS["down"]


def _n2_not_rejoined(s) -> Match:
    """The core's AMF has been up for REJOIN_S, yet a CU (itself running for REJOIN_S) holds no N2 association. OCUDU's
    CU-CP retries the SCTP link to the AMF forever but sends NG Setup only ONCE per reconnect (amf_reconnection_routine:
    handle_ng_setup_request(max_setup_retries 1)): an AMF that answered before it had its PLMN — after a core-server
    restart — leaves the CU without N2 for good, and no UE can attach."""
    now = time.time()
    if _core_amf_state() != "ok":
        _AMF_OK["since"] = None
        return Match(0.0, [])
    _AMF_OK["since"] = _AMF_OK["since"] or now
    if now - _AMF_OK["since"] < REJOIN_S:
        return Match(0.0, [])
    if _links_down():                    # the path to the AMF is cut (a cable, a switch): a CU restart cannot help
        return Match(0.0, [])
    f = next((x for x in s.facts if str(x.get("id", "")).startswith("cu-n2:") and x.get("status") == "fail"
              and int(x.get("pod_age_s") or 0) >= REJOIN_S), None)
    if not f:
        return Match(0.0, [])
    return Match(0.95, [f"{f['id']} FAILED [{f.get('source')}]: {str(f.get('evidence'))[:240]} (the AMF is up for "
                        f"{int(now - _AMF_OK['since'])}s)"])


def _reconnect_n2(a, authz, dry):
    """Restart each CU that holds no N2 association while the AMF is up (the operator's rule): the new CU-CP connects
    and runs NG Setup against an AMF that now serves its PLMN; its DUs re-run F1 Setup by themselves."""
    from TossiANAF_core.model import ActionResult
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    down = sorted(n for n in _N2_DOWN if instance(n))
    if a.get("cu"):
        down = [n for n in down if n == a["cu"]]
    if not down:
        return ActionResult(True, "no-op: every CU holds its N2 association", dry)
    out, ok = [], True
    for n in down:
        pod = instance(n).pod()[0]
        if not pod:
            out.append(f"{n}: no pod to restart")
            ok = False
            continue
        r = tools.delete_pod(pod, authorized=authz, dry_run=dry)
        ok = ok and r.ok
        out.append(f"{n}: {'[dry-run] would restart' if dry else 'restarted'} pod {pod} ({r.detail[:80]})")
    return ActionResult(ok, "; ".join(out), dry)


def _resolve_for(a: dict):
    cu = instance(a.get("cu"))
    return cu.resolve() if cu else (None, 0, f"name the CU (cu: one of {[c.name for c in instances()]})")


def _admin_state(a, authz, dry):
    cu = instance(a.get("cu") or a.get("deploy") or a.get("nf"))
    if cu is None:
        from TossiANAF_core.model import ActionResult
        return ActionResult(False, f"set-admin-state needs cu: one of {[c.name for c in instances()]}", dry)
    return ocudu.admin_state_primitive(cu.name)({**a, "deploy": cu.name}, authz, dry)


DOMAIN = Domain(
    name=NAME,
    org="ran",                       # the system it manages: any RAN (like the core agents' CORE)
    description=("Observes, diagnoses and heals EVERY OCUDU CU of the site (combined CU, or split CU-CP / CU-UP): "
                 "N2/NGAP to the AMF, F1-C to its DUs, E1 between CU-CP and CU-UP, N3 to the UPF, F1-U; RRC setup, "
                 "PDU-session setup, handover and PDCP throughput from OCUDU's own JSON metrics; every declared "
                 "endpoint checked against the kernel. It heals its own faults in its namespace; host faults go to "
                 "infra-agent, core faults to the core agents."),
    kpis=KPIS,
    log_foci=_Foci(),
    ready_nfs=[],                    # readiness is judged against each Deployment's intent in _ready_fact
    probes=_probe,
    facts=_facts,
    ontology=[FaultSignature(
        id="cu-n2-not-reconnected", name="A CU never re-joined the AMF after the AMF came back",
        detector=_n2_not_rejoined, event_type="communicationsAlarm", probable_cause="connectionEstablishmentError",
        severity="critical", usecase="TS28.545 RAN-core link supervision",
        cause_ref="cu-n2:<cu> failing while the core agent reports the AMF ready for TOSSIANAF_CU_N2_REJOIN_S",
        root_cause="The CU-CP lost N2 when the AMF went away and its single NG Setup on reconnect did not succeed, so "
                   "it holds no association although the AMF is back: restart the CU so it connects afresh.",
        attribution="cu")],
    # the operator's own rule (2026-10-21: "if the CU doesn't connect, TossiANAF should make them connect") — no LLM
    runbooks={"cu-n2-not-reconnected": Runbook(
        "cu-n2-not-reconnected", "restart the CU that holds no N2 while the AMF is up", "operator-proven",
        "operator: a CU that does not re-join a running AMF is restarted so it connects again",
        [Step("reconnect-cu-n2", {})])},
    extra_primitives={"ocudu-command": ocudu.command_primitive(_resolve_for, COMMANDS),
                      "set-admin-state": _admin_state, "reconnect-cu-n2": _reconnect_n2},
    action_hint=("Every CU-level fact names its CU after the colon (cu-n2:<cu>, cu-f1c:<cu>, cu-hung:<cu>, "
                 "nf-ready:<cu>) and carries cu=<cu>; each action takes that CU. "
                 "set-admin-state{state: 'up'|'down', cu, reason}: start / stop a CU ON PURPOSE (an operator intent); "
                 "it is then never treated as a fault. "
                 f"ocudu-command{{cu, cmd, args}}: an OCUDU remote-control command on that CU (allowed: "
                 f"{sorted(COMMANDS)}; 'log' changes log levels at runtime, e.g. for more evidence). restart-nf{{nf: "
                 "<cu>}} restarts that CU's pod (its Deployment recreates it); every DU of that CU then re-runs F1 "
                 "Setup, retrying a limited number of times. A CU process that is alive but hung or stopped "
                 "(cu-hung:<cu>) only clears when the process is replaced: restart-nf. patch-config{configmap: "
                 "'<cu>-config', data} edits a CU's config; it takes effect after that CU restarts. This agent works "
                 "through Kubernetes in its namespace: it has no host shell (each CU's own /proc state, sockets and log "
                 "are already in its facts); infra-agent owns only the host prerequisites (host:* facts) and cannot see "
                 "or fix a CU itself."),
    conditions={"cu_serving": lambda s: bool((s.probes or {}).get("service_active"))},
    slot_schema={"type": "object", "properties": {"target_kpi": {"type": "string"}, "cu": {"type": "string"},
                                                  "fault_hint": {"type": "string"}, "dry_run": {"type": "boolean"}},
                 "required": ["target_kpi"]},
    baseline="ran-cu",
    rag_scope={"domain": "ran", "layer": "cu", "vendor": ["ocudu", "generic"]},
)
