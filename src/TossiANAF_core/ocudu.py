# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ocudu.py — what the OCUDU CU and DU agents share to perceive and act on an OCUDU NF (plain Kubernetes).

Grounded in TOSSI-Foundation/OCUDU-RAN dev (a91a0f8e5, srsRAN Project 25.10 base), read from the source:

METRICS — JSON over the NF's Remote-Control WebSocket (any path). The NF config must carry
      remote_control: {enabled: true, bind_addr: 0.0.0.0, port: 8001}
      metrics: {enable_json: true, enable_log: true, layers: {...}, periodicity: {...}}
  After {"cmd": "metrics_subscribe"} the NF pushes one JSON object per report, rooted at:
      "cu-cp"   {id, ngaps[], rrcs[]}            NGAP/AMF, PDU sessions per S-NSSAI, paging, RRC, handover
      "cu-up"   {pdcp{dl,ul}} | {nrup{dl,ul}}    PDCP thp/latency/cpu  (nrup = F1-U: a stub in this build)
      "cells"   [{cell_metrics, ue_list, event_list}]   DU scheduler, per cell and per UE
      "du"      {du_high{mac{dl}}}              DU MAC latency/cpu
      "du_low"  {dl{...}, ul{...}}               PHY: LDPC, BLER, EVM, SINR
      "ru"      {ofh{cells[]}}                   split 7.2 fronthaul timing
      "rlc_metrics" {du_id, ue_id, drb_id, tx, rx}  "executor_metrics" [...]  "app_resource_usage" {...}
COMMANDS — the same socket: {"cmd": <name>, ...} -> {"cmd", "timestamp"} | {"error"}. Built in: log,
  tx_gain, rx_gain, cfo, tx_time_offset, ru (DU), ssb_set, rrm_policy_ratio_set (DU-high), ho/cho (CU-CP).
CONFIG — the NF's YAML in its ConfigMap (one or more files; later files override, like `-c a -c b`).
ENDPOINT TRUTH — the kernel's SCTP associations inside the NF pod (/proc/net/sctp/assocs): the same truth the
  core uses for the AMF's N2 (gnb_state). An association is a fact; a log line is only a clue.
LOGS — stdout (log.filename: stdout). Split-8 radio real-time errors exist ONLY as the log-metrics line
  "Late: N; Underflow: N; Overflow: N;" (printed only when non-zero).
"""
from __future__ import annotations

import json
import os
import re
import socket
import threading
import time
from collections import deque

from TossiANAF_core import tools
from TossiANAF_core.gnb_state import _SCTP_ESTABLISHED, _SCTP_ROW
from TossiANAF_core.model import ActionResult, fact
from TossiANAF_core.names import LABEL

STALE_S = int(os.getenv("TOSSIANAF_OCUDU_METRICS_STALE_S", "30"))   # no metrics frame for this long = stale feed
ACCESS_WINDOW_S = int(os.getenv("TOSSIANAF_OCUDU_ACCESS_WINDOW_S", "300"))   # random access judged over this window
N2_PORT = int(os.getenv("TOSSIANAF_OCUDU_N2_PORT", "38412"))
F1C_PORT = int(os.getenv("TOSSIANAF_OCUDU_F1C_PORT", "38472"))
E1_PORT = int(os.getenv("TOSSIANAF_OCUDU_E1_PORT", "38462"))
E2_PORT = 36421
GTPU_PORT = 2152
RC_PORT = 8001
_WILDCARD = ("0.0.0.0", "::", "")


# --- small helpers ------------------------------------------------------------------------------- #
def as_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, (list, tuple)):
        return [x for x in v if x not in (None, "")]
    return [v]


def walk(obj, key: str) -> list:
    """Every value stored under `key` anywhere in a report — tolerant to nesting changes between releases."""
    out, stack = [], [obj]
    while stack:
        o = stack.pop()
        if isinstance(o, dict):
            for k, v in o.items():
                if k == key:
                    out.append(v)
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(o, list):
            stack.extend(x for x in o if isinstance(x, (dict, list)))
    return out


def num_sum(obj, key: str) -> float | None:
    vals = [v for v in walk(obj, key) if isinstance(v, (int, float)) and not isinstance(v, bool)]
    return float(sum(vals)) if vals else None


def num_mean(obj, key: str) -> float | None:
    vals = [v for v in walk(obj, key) if isinstance(v, (int, float)) and not isinstance(v, bool)]
    return float(sum(vals)) / len(vals) if vals else None


def cpu_list(s) -> set[int]:
    """'0-3,8,10-12' (also '(0-1)@(0-23)' tails) -> {0,1,2,3,8,10,11,12}."""
    out: set[int] = set()
    for part in str(s or "").replace(" ", "").replace("(", "").replace(")", "").split(","):
        if re.fullmatch(r"\d+-\d+", part):
            a, b = (int(x) for x in part.split("-"))
            out |= set(range(a, b + 1))
        elif part.isdigit():
            out.add(int(part))
    return out


_SVC_NAME = re.compile(r"^([a-z0-9]([-a-z0-9]*[a-z0-9])?)\.([a-z0-9]([-a-z0-9]*[a-z0-9])?)\.svc(\.cluster\.local)?\.?$")
_SVC_IPS: dict[str, tuple[float, set[str]]] = {}
SVC_TTL_S = 30


def _watched_ns() -> list[str]:
    """The namespaces this agent watches (TOSSIANAF_NAMESPACES), else its stack's (TOSSICORE_NS)."""
    raw = os.getenv("TOSSIANAF_NAMESPACES") or os.getenv("TOSSICORE_NS") or ""
    return [n.strip() for n in raw.split(",") if n.strip()]


def _svc_ips(name: str, ns: str) -> set[str]:
    """A Service's addresses as the target cluster's API gives them: its cluster IP(s) and every endpoint (a headless
    Service, like the CU's, has only endpoints — the kernel then shows the pod IP)."""
    key, now = f"{name}.{ns}", time.time()
    hit = _SVC_IPS.get(key)
    if hit and now - hit[0] < SVC_TTL_S:
        return hit[1]
    ips: set[str] = set()
    try:
        sv = json.loads(tools.kubectl_in(ns, ["get", "svc", name, "-o", "json"]) or "{}").get("spec") or {}
        ips |= {ip for ip in [sv.get("clusterIP"), *(sv.get("clusterIPs") or [])] if ip and ip != "None"}
        ep = json.loads(tools.kubectl_in(ns, ["get", "endpoints", name, "-o", "json"]) or "{}")
        ips |= {a.get("ip") for s in ep.get("subsets") or [] for a in s.get("addresses") or [] if a.get("ip")}
    except ValueError:
        pass
    _SVC_IPS[key] = (now, ips)
    return ips


def _resolve(host: str) -> set[str]:
    """A peer named by DNS (e.g. an AMF Service) resolved to the IPs the kernel shows. A Service name
    (<svc>.<namespace>.svc) is resolved through the TARGET cluster's API first: the agents run on the TossiANAF host
    (§16), where the target cluster's DNS does not answer (2026-10-19: the DU's F1-C to 'ocudu-cu.ocudu.svc' read as
    down while the kernel held it ESTABLISHED to the CU pod)."""
    if re.fullmatch(r"[\d.]+|[0-9a-fA-F:]+", str(host)):
        return {str(host)}
    m = _SVC_NAME.match(str(host).lower())
    if m:
        ips = _svc_ips(m.group(1), m.group(3))
        if ips:
            return ips
    # a bare Service name (a config's "cu-tossi-ran-cu-f1c") is, as in Kubernetes, the Service in the pod's own namespace:
    # one of the namespaces this agent watches (live 2026-11-24: the FAPI DU's F1-C read as down while the kernel held it
    # ESTABLISHED to the CU's Service address, as the name never resolved on the TossiANAF host)
    if re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", str(host).lower()):
        ips = set().union(*[_svc_ips(str(host).lower(), ns) for ns in _watched_ns()] or [set()])
        if ips:
            return ips
    try:
        return {ai[4][0] for ai in socket.getaddrinfo(str(host), None)}
    except OSError:
        return {str(host)}


# --- the NF: pod, config ------------------------------------------------------------------------- #
def nf_pod(substrs: list[str]) -> str | None:
    """The NF's CURRENT pod: by its app label, never one being deleted (a terminating pod still reports phase
    Running — right after a restart it would hand the agent the OLD instance's logs and age, and a verified repair
    reads as failed), newest first. Falls back to the name match when nothing carries the label."""
    for s in substrs:
        try:
            items = json.loads(tools._kubectl(["get", "pods", "-l", f"app={s}", "-o", "json"]) or "{}").get("items")
        except ValueError:
            items = None
        items = [p for p in items or [] if ((p.get("metadata") or {}).get("labels") or {}).get("app") == s]
        if items:
            live = [p for p in items if not (p.get("metadata") or {}).get("deletionTimestamp")]
            if live:
                live.sort(key=lambda p: (p.get("metadata") or {}).get("creationTimestamp") or "", reverse=True)
                return live[0]["metadata"]["name"]
            continue                                     # only terminating pods: none is running this NF now
        p = tools.pod_name(s)
        if p:
            return p
    return None


def pod_json(pod: str | None) -> dict:
    if not pod:
        return {}
    try:
        return json.loads(tools._kubectl(["get", "pod", pod, "-o", "json"]) or "{}")
    except ValueError:
        return {}


def pod_addresses(pod: str | None, pj: dict | None = None) -> set[str]:
    """Every address the pod holds: pod IPs, Multus attachments (network-status), and — when exec works — the
    kernel's local addresses (/proc/net/fib_trie), which for a hostNetwork pod are the node's."""
    if not pod:
        return set()
    pj = pj if pj is not None else pod_json(pod)
    st, md = pj.get("status") or {}, pj.get("metadata") or {}
    ips = {x.get("ip") for x in st.get("podIPs") or []} | {st.get("podIP")}
    try:
        for n in json.loads((md.get("annotations") or {}).get("k8s.v1.cni.cncf.io/network-status") or "[]"):
            ips |= set(n.get("ips") or [])
    except ValueError:
        pass
    out = tools._pod_exec(pod, ["cat", "/proc/net/fib_trie"], pod=pod)
    if "LOCAL" in out:
        last = None
        for ln in out.splitlines():
            m = re.search(r"\|--\s+(\d+\.\d+\.\d+\.\d+)$", ln.strip())
            if m:
                last = m.group(1)
            elif last and "/32 host LOCAL" in ln:
                ips.add(last)
    ips.discard(None)
    ips.discard("")
    return ips


def _deep_merge(a: dict, b: dict) -> dict:
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict):
            _deep_merge(a[k], v)
        else:
            a[k] = v
    return a


class NFConfig:
    """The NF's config. Preferably what it RUNS with — the file(s) inside the pod (`runtime_paths`, e.g. the
    /tmp/du.yml its start command rendered with the pod's own IP) — else what is declared: its YAML file(s) in its
    ConfigMap(s), merged in order (base then overrides). A template's placeholders never reach the checks."""

    def __init__(self, configmaps: list[str], order: list[str] | None = None, ttl_s: int = 60,
                 runtime_paths: list[str] | None = None):
        self.configmaps, self.order, self.ttl = configmaps, order or [], ttl_s
        self.runtime_paths = [p for p in runtime_paths or [] if p]
        self._at, self._cfg, self._used, self._pod = 0.0, {}, [], None

    def get(self, pod: str | None = None) -> tuple[dict, list[str]]:
        if time.time() - self._at < self.ttl and self._used and pod == self._pod:
            return self._cfg, self._used
        import yaml
        merged, used = {}, []
        for path in self.runtime_paths if pod else []:
            out = tools._pod_exec(pod, ["cat", path], pod=pod)
            try:
                doc = None if out.startswith("[") else load_config(out)
            except Exception:  # noqa: BLE001
                doc = None
            if isinstance(doc, dict):
                _deep_merge(merged, doc)
                used.append(f"{pod}:{path} (running)")
        if used:
            self._at, self._cfg, self._used, self._pod = time.time(), merged, used, pod
            return merged, used
        merged, used = self.declared()
        self._at, self._cfg, self._used, self._pod = time.time(), merged, used, pod
        return merged, used

    def declared(self) -> tuple[dict, list[str]]:
        """What is DECLARED — the ConfigMap(s) only: what the NF's next start runs with (it may differ from what runs)."""
        import yaml
        merged, used = {}, []
        for cm in self.configmaps:
            data = tools.configmap_data(cm) or {}
            keys = [k for k in self.order if k in data] + sorted(k for k in data if k not in self.order)
            for k in keys:
                if not k.endswith((".yml", ".yaml")):
                    continue
                try:
                    doc = load_config(data[k])
                except Exception:  # noqa: BLE001 — an unparsable file is reported by its absence from `used`
                    continue
                if isinstance(doc, dict):
                    _deep_merge(merged, doc)
                    used.append(f"{cm}/{k}")
        return merged, used


# --- what is MEANT to run vs what runs ------------------------------------------------------------- #
# The NF's Deployment is the operator's intent: replicas 0 = stopped on purpose (an intent or a manual scale), never
# a fault and never "healed". The annotations say who stopped it, why and since when; set-admin-state writes them.
ADMIN = LABEL + "admin-state"


def deploy_state(name: str) -> dict | None:
    """Desired vs actual for one Deployment: {desired, ready, admin_down, declared, by, reason, since, prev}.
    {absent: True} when it does not exist (the NF is not deployed here at all — nothing is meant to run, so nothing is
    a fault); None when the API cannot be read."""
    out = tools._kubectl(["get", "deploy", name, "-o", "json"])
    if "(NotFound)" in out:
        return {"name": name, "absent": True, "desired": 0, "ready": 0, "admin_down": False, "declared": False,
                "by": "", "reason": "", "since": "", "prev": 0}
    try:
        d = json.loads(out or "{}")
    except ValueError:
        return None
    if not d.get("spec"):
        return None
    ann = (d.get("metadata") or {}).get("annotations") or {}
    desired = int(d["spec"].get("replicas", 1))
    st = d.get("status") or {}
    return {"name": name, "absent": False, "desired": desired, "ready": int(st.get("readyReplicas") or 0),
            "admin_down": desired == 0, "declared": bool(ann.get(ADMIN)),
            "by": ann.get(LABEL + "admin-by") or ("" if ann.get(ADMIN) else "by hand (kubectl scale, no reason given)"),
            "reason": ann.get(LABEL + "admin-reason", ""), "since": ann.get(LABEL + "admin-since", ""),
            "prev": int(ann.get(LABEL + "admin-replicas") or 0)}


def replica_counts(selector: str) -> tuple[int, int] | None:
    """(meant to run, actually Ready) pods of the Deployments matching `selector`; None when unreadable. A peer agent
    uses it to tell its own fault from a peer that is stopped or not running."""
    try:
        items = json.loads(tools._kubectl(["get", "deploy", "-l", selector, "-o", "json"]) or "{}").get("items")
    except ValueError:
        return None
    if items is None:
        return None
    return (sum(int((i.get("spec") or {}).get("replicas", 1)) for i in items),
            sum(int((i.get("status") or {}).get("readyReplicas") or 0) for i in items))


def admin_state_primitive(default_deploy: str):
    """Typed action `set-admin-state {state: up|down, reason, deploy}`: start / stop the NF ON PURPOSE (e.g. "stop
    my radio"). Scales its Deployment and records who / why / since on it, so every agent reads it as intended, not
    as a fault. Undo = the opposite state (back to the replicas it had)."""
    def _prim(a, authz, dry):
        state = str(a.get("state") or "").lower().strip()
        name = str(a.get("deploy") or a.get("nf") or default_deploy)
        if state not in ("up", "down"):
            return ActionResult(False, "set-admin-state needs state 'up' or 'down'", dry)
        if not authz:
            return ActionResult(False, "BLOCKED (authz)", dry)
        from TossiANAF_core import config
        if not config.operator_requested():
            return ActionResult(False, "set-admin-state starts / stops an NF only on the operator's request (an intent "
                                       "or an approval) — never as an autonomous repair", dry)
        st = deploy_state(name)
        if st is None or st.get("absent"):
            return ActionResult(False, f"no Deployment '{name}' in this namespace" if st else
                                f"cannot read Deployment '{name}'", dry)
        if (state == "down") == st["admin_down"]:
            return ActionResult(True, f"{name} is already {state} (replicas {st['desired']})", dry, noop=True)
        target = 0 if state == "down" else max(1, st["prev"] or 1)
        ann = {ADMIN: state, LABEL + "admin-by": str(a.get("by") or "TossiANAF"),
               LABEL + "admin-reason": str(a.get("reason") or "")[:200],
               LABEL + "admin-since": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               LABEL + "admin-replicas": str(st["desired"] if state == "down" else target)}
        if dry:
            return ActionResult(True, f"[dry-run] {name}: admin {state}, replicas {st['desired']} -> {target}", True)
        out = tools._kubectl(["patch", "deploy", name, "--type=merge", "-p",
                              json.dumps({"spec": {"replicas": target}, "metadata": {"annotations": ann}})])
        tools._audit("set-admin-state", name, True, False, out)
        return ActionResult("patched" in out, f"{name}: admin {state}, replicas {st['desired']} -> {target} "
                            f"({out.strip()[:120]})", undo={"action": "set-admin-state", "args": {
                                "deploy": name, "state": "up" if state == "down" else "down", "reason": "undo"}})
    return _prim


def restart_radio_primitive(du_deploy: str, peers: list[str]):
    """Typed action `restart-radio {reason}`: restart the DU TOGETHER with its radio peer(s) — the workloads in this
    namespace that ARE its radio (a ZeroMQ soft UE, an RU emulator), declared per site; with a hardware radio there is
    none and only the DU restarts (re-initialising its radio link). At once, because a ZeroMQ sample stream is
    lock-step: one end restarting alone leaves the other waiting on the old peer. A capability, not a rule — the
    diagnosis decides when to use it; verification judges it by the DU's own radio / cell facts."""
    def _prim(a, authz, dry):
        targets = [du_deploy] + [p for p in peers if p and p != du_deploy]
        if not authz:
            return ActionResult(False, "BLOCKED (authz)", dry)
        if dry:
            return ActionResult(True, f"[dry-run] rollout restart {targets} together", True)
        outs, ok = [], True
        for name in targets:
            st = deploy_state(name)
            if st is None or st.get("absent"):
                ok = False
                outs.append(f"{name}: no such Deployment")
                continue
            if st["admin_down"]:
                outs.append(f"{name}: stopped on purpose — left alone")
                continue
            out = tools._kubectl(["rollout", "restart", f"deploy/{name}"])
            ok = ok and "restarted" in out
            outs.append(f"{name}: {out.strip()[:100]}")
        tools._audit("restart-radio", ",".join(targets), True, False, "; ".join(outs))
        return ActionResult(ok, "restart-radio: " + "; ".join(outs))
    return _prim


# --- liveness by PROGRESS (a hung NF is Running and Ready to Kubernetes) ----------------------------------------- #
HUNG_S = int(os.getenv("TOSSIANAF_OCUDU_HUNG_S", "30"))   # a serving CU / DU logs and reports metrics every second
_PSTATE = {"R": "running", "S": "sleeping", "D": "blocked in the kernel (uninterruptible)", "T": "STOPPED",
           "t": "stopped by a tracer", "Z": "a zombie", "I": "idle"}


def liveness(pod: str | None) -> dict | None:
    """The NF process as the kernel sees it: its state in /proc (PID 1 = ocu / odu: the start script execs it) and
    the age of the last line it logged. None = unreadable."""
    if not pod:
        return None
    st = tools._pod_exec(pod, ["sh", "-c", "grep -m1 '^State:' /proc/1/status"], pod=pod)
    m = re.search(r"State:\s*(\S)", st or "")
    out = tools._kubectl(["logs", pod, "--tail=1", "--timestamps"])
    lm = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", (out or "").strip())
    last = None
    if lm:
        import calendar
        last = calendar.timegm(time.strptime(lm.group(1), "%Y-%m-%dT%H:%M:%S"))
    if not m and last is None:
        return None
    return {"state": m.group(1) if m else None, "last_log_age": time.time() - last if last else None}


def hung_fact(fid: str, owner: str, nf: str, live: dict | None, feed: dict, pod_age: float | None, grace: float):
    """Is the NF process alive AND making progress? Stopped (SIGSTOP / a debugger) is measured from /proc; hung
    (deadlock, blocked) is no log line AND no metrics report for HUNG_S while past its start-up grace."""
    from TossiANAF_core.model import fact
    scope = f"{nf} process (liveness by progress)"
    if live is None:
        return fact(fid, None, owner, f"cannot read the {nf} process state or log", source="kernel /proc + log", scope=scope)
    state, la = live.get("state"), live.get("last_log_age")
    desc = _PSTATE.get(state or "", state or "?")
    if state in ("T", "t"):
        return fact(fid, False, owner, f"the {nf} process is {desc} (State {state} in /proc) — Running and Ready to "
                    f"Kubernetes, but it executes nothing and serves no one", source="kernel /proc", scope=scope,
                    cause_measured=True, process_state=state)
    if pod_age is not None and pod_age < grace:
        return fact(fid, None, owner, f"{nf} pod started {pod_age:.0f}s ago", source="kernel /proc + log", scope=scope,
                    na="the NF is starting")
    now = time.time()
    if not feed.get("last_msg"):
        # no metrics feed has ever reported (remote control off, or not reachable): a quiet log alone is no proof — an
        # NF at log level warning writes nothing while all is well (live 2026-11-27: isac-live-cu read "hung" for 3 h on
        # log silence alone, with no feed to compare; a restart was proposed and rightly held back)
        if la is not None and la > HUNG_S:
            return fact(fid, None, owner, f"the {nf} process is {desc}; its log is quiet ({la:.0f}s) and no metrics feed "
                        f"reports, so its progress cannot be measured", source="kernel /proc + log", scope=scope,
                        na="no metrics feed to measure progress (a quiet log is normal at level warning)")
        return fact(fid, True, owner, f"the {nf} process is {desc}; last log line {la:.0f}s ago" if la is not None
                    else f"the {nf} process is {desc}", source="kernel /proc + log", scope=scope)
    fa = now - feed["last_msg"]
    if la is not None and la > HUNG_S and fa > HUNG_S:
        return fact(fid, False, owner, (f"the {nf} process ({desc}) has logged nothing for {la:.0f}s and sent no metrics "
                    f"for {fa:.0f}s" if fa is not None else f"the {nf} process ({desc}) has logged nothing for {la:.0f}s")
                    + " — alive but making no progress (blocked, deadlocked or starved)",
                    source="kernel /proc + log + metrics feed", scope=scope, cause_measured=True, process_state=state)
    return fact(fid, True, owner, f"the {nf} process is {desc}; last log line {la:.0f}s ago" if la is not None
                else f"the {nf} process is {desc}", source="kernel /proc + log", scope=scope)


# --- endpoints the config declares --------------------------------------------------------------- #
def _sockets(sec) -> list[dict]:
    sec = sec or {}
    socks = [s for s in as_list(sec.get("socket")) if isinstance(s, dict)]
    return socks or ([sec] if isinstance(sec, dict) and sec.get("bind_addr") else [])


def endpoints_cu(cfg: dict) -> list[dict]:
    """Every interface a CU (ocu, or ocucp / ocuup) declares: N2, F1-C, E1, N3, F1-U (+ E2, remote control)."""
    cp, up, out = cfg.get("cu_cp") or {}, cfg.get("cu_up") or {}, []
    amf = cp.get("amf") or cfg.get("amf") or {}
    if amf:
        out.append({"id": "n2", "desc": "N2 / NGAP  CU-CP -> AMF", "proto": "sctp", "role": "client",
                    "peer": as_list(amf.get("addrs") or amf.get("addr")), "port": int(amf.get("port") or N2_PORT),
                    "local": as_list(amf.get("bind_addrs") or amf.get("bind_addr") or amf.get("n2_bind_addr"))})
    if cp:
        f1 = cp.get("f1ap") or {}
        out.append({"id": "f1c", "desc": "F1-C / F1AP  CU-CP <- DU", "proto": "sctp", "role": "server",
                    "local": as_list(f1.get("bind_addrs") or f1.get("bind_addr")),
                    "port": int(f1.get("port") or F1C_PORT), "peer": []})
        e1 = cp.get("e1ap") or {}
        if e1.get("bind_addrs") or e1.get("bind_addr"):
            out.append({"id": "e1", "desc": "E1 / E1AP  CU-CP <- CU-UP", "proto": "sctp", "role": "server",
                        "local": as_list(e1.get("bind_addrs") or e1.get("bind_addr")),
                        "port": int(e1.get("port") or E1_PORT), "peer": []})
    e1u = up.get("e1ap") or {}
    if e1u.get("addrs") or e1u.get("addr"):
        out.append({"id": "e1", "desc": "E1 / E1AP  CU-UP -> CU-CP", "proto": "sctp", "role": "client",
                    "peer": as_list(e1u.get("addrs") or e1u.get("addr")),
                    "local": as_list(e1u.get("bind_addrs") or e1u.get("bind_addr")),
                    "port": int(e1u.get("port") or E1_PORT)})
    for i, s in enumerate(_sockets(up.get("ngu") or cfg.get("ngu"))):
        out.append({"id": "n3" if i == 0 else f"n3-{i}", "desc": "N3 / NG-U GTP-U  CU-UP <-> UPF", "proto": "udp",
                    "role": "bind", "local": as_list(s.get("bind_addr")), "ext": s.get("ext_addr"),
                    "port": GTPU_PORT, "peer": []})
    f1u = up.get("f1u") or {}
    for i, s in enumerate(_sockets(f1u)):
        out.append({"id": "f1u" if i == 0 else f"f1u-{i}", "desc": "F1-U / NR-U GTP-U  CU-UP <-> DU", "proto": "udp",
                    "role": "bind", "local": as_list(s.get("bind_addr")), "port": int(f1u.get("bind_port") or GTPU_PORT),
                    "peer": []})
    return out + _common_endpoints(cfg)


def endpoints_du(cfg: dict) -> list[dict]:
    """Every interface a DU declares: F1-C, F1-U, the radio side (split dependent), E2, remote control."""
    f1 = cfg.get("f1ap") or {}
    out = [{"id": "f1c", "desc": "F1-C / F1AP  DU -> CU-CP", "proto": "sctp", "role": "client",
            "peer": as_list(f1.get("cu_cp_addr") or f1.get("addrs") or f1.get("addr")),
            "local": as_list(f1.get("bind_addr") or f1.get("bind_addrs")), "port": int(f1.get("port") or F1C_PORT)}]
    f1u = cfg.get("f1u") or {}
    for i, s in enumerate(_sockets(f1u)):
        out.append({"id": "f1u" if i == 0 else f"f1u-{i}", "desc": "F1-U / NR-U GTP-U  DU <-> CU-UP", "proto": "udp",
                    "role": "bind", "local": as_list(s.get("bind_addr")), "port": int(f1u.get("bind_port") or GTPU_PORT),
                    "peer": []})
    return out + _common_endpoints(cfg)


def _common_endpoints(cfg: dict) -> list[dict]:
    out = []
    e2 = cfg.get("e2") or {}
    if any(v is True for k, v in e2.items() if str(k).startswith("enable")):
        out.append({"id": "e2", "desc": "E2 / E2AP  -> near-RT RIC", "proto": "sctp", "role": "client",
                    "peer": as_list(e2.get("addrs") or e2.get("addr")), "port": int(e2.get("port") or E2_PORT),
                    "local": as_list(e2.get("bind_addr"))})
    rc = cfg.get("remote_control") or {}
    out.append({"id": "remote-control", "desc": "Remote control + JSON metrics (WebSocket)", "proto": "tcp",
                "role": "server", "local": as_list(rc.get("bind_addr") or "127.0.0.1"),
                "port": int(rc.get("port") or RC_PORT), "peer": [], "enabled": bool(rc.get("enabled"))})
    return out


# --- the DU's split / radio ---------------------------------------------------------------------- #
def parse_device_args(s) -> dict:
    out = {}
    for part in str(s or "").split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def du_split(cfg: dict) -> dict:
    """Which split this DU runs, from its config (one `odu` binary serves every split by config; the FAPI split is
    `odu_high` (fapi_split_l2: no radio of its own) + `odu_low` (fapi_split_l1: owns the radio)). `split` is the RADIO
    split the radio checks key on; `fapi` marks a FAPI-split side."""
    if "fapi_split_l2" in cfg:
        return {"split": "6", "ru": "fapi-l2", "fapi": "l2",
                "label": "split 6 / FAPI: DU-high (odu_high) towards an L1 over xFAPI / xSM"}
    radio = _radio_split(cfg)
    if "fapi_split_l1" in cfg:
        radio.update(fapi="l1", label=f"split 6 / FAPI: DU-low (odu_low) with {radio['label']}")
    return radio


def _radio_split(cfg: dict) -> dict:
    if isinstance(cfg.get("ru_ofh"), dict):
        cells = [c for c in as_list(cfg["ru_ofh"].get("cells")) if isinstance(c, dict)]
        return {"split": "7.2", "ru": "ofh", "label": "O-RAN split 7.2 (Open Fronthaul)",
                "ofh_cells": [{"iface": c.get("network_interface"), "ru_mac": c.get("ru_mac_addr"),
                               "du_mac": c.get("du_mac_addr"), "vlan_cp": c.get("vlan_tag_cp"),
                               "vlan_up": c.get("vlan_tag_up")} for c in cells]}
    if isinstance(cfg.get("ru_sdr"), dict):
        sdr = cfg["ru_sdr"]
        drv = str(sdr.get("device_driver") or "uhd").lower()
        label = {"zmq": "split 8 over ZeroMQ (simulated RF)", "uhd": "split 8 (USRP via UHD)"}.get(drv, f"split 8 ({drv})")
        return {"split": "8", "ru": drv, "label": label, "device_args": parse_device_args(sdr.get("device_args")),
                "srate": sdr.get("srate")}
    if isinstance(cfg.get("ru_dummy"), dict):
        return {"split": "test", "ru": "dummy", "label": "dummy RU (test mode)"}
    return {"split": "unknown", "ru": "unknown", "label": "no RU section found in the DU config"}


def du_cells(cfg: dict) -> list[dict]:
    base = cfg.get("cell_cfg") if isinstance(cfg.get("cell_cfg"), dict) else {}
    cells = [c for c in as_list(cfg.get("cells")) if isinstance(c, dict)] or ([{}] if base else [])
    out = []
    for c in cells:
        cc = {**base, **c}
        out.append({k: cc.get(src) for k, src in (("pci", "pci"), ("dl_arfcn", "dl_arfcn"), ("band", "band"),
                                                  ("bw_mhz", "channel_bandwidth_MHz"), ("scs", "common_scs"),
                                                  ("plmn", "plmn"), ("tac", "tac"))})
    return out


# --- kernel truth: SCTP associations inside the NF pod -------------------------------------------- #
_PATH_STATE = {0: "INACTIVE", 1: "potentially failed", 2: "ACTIVE", 3: "unconfirmed"}


def sctp_assocs(pod: str | None, container: str | None = None) -> list[dict] | None:
    """The pod's live SCTP associations (/proc/net/sctp/assocs) with each one's PATHS (/proc/net/sctp/remaddr: state,
    RTO, retransmissions). An association the kernel still lists as ESTABLISHED can have every path INACTIVE —
    heartbeats unanswered, retransmissions backing off to minutes — and be up in name only (live 2026-10-14: an F1-C
    black-holed by a firewall stayed ESTABLISHED for 10 min on the DU while the CU had already dropped it).
    None = cannot read (no exec / no sctp module)."""
    if not pod:
        return None
    out = tools._pod_exec(pod, ["sh", "-c", "cat /proc/net/sctp/assocs; echo @@PATHS@@; cat /proc/net/sctp/remaddr"],
                          container=container, pod=pod)
    if "ASSOC" not in out:
        return None
    assoc_txt, _, path_txt = out.partition("@@PATHS@@")
    paths: dict[str, list[dict]] = {}
    for ln in path_txt.splitlines():
        p = ln.split()
        if len(p) >= 8 and p[1].isdigit() and p[7].isdigit():
            paths.setdefault(p[1], []).append({"addr": p[0], "rto_ms": int(p[3]), "rtx": int(p[5]),
                                               "state": _PATH_STATE.get(int(p[7]), p[7])})
    rows = []
    for ln in assoc_txt.splitlines():
        m = _SCTP_ROW.match(ln)
        if m:
            aid = ln.split()[6] if len(ln.split()) > 6 else ""
            rows.append({"established": int(m.group(1)) == _SCTP_ESTABLISHED, "lport": int(m.group(2)),
                         "rport": int(m.group(3)), "local": [a.lstrip("*") for a in m.group(4).split()],
                         "remote": [a.lstrip("*") for a in m.group(5).split()],
                         "paths": paths.get(aid) if path_txt.strip() else None})
    return rows


def _alive(a: dict) -> bool:
    """An ESTABLISHED association with at least one path that still answers (paths unknown -> trust the state)."""
    ps = a.get("paths")
    return a["established"] and (ps is None or not ps or any(p["state"] != "INACTIVE" for p in ps))


def _dead_paths(a: dict) -> str:
    return ", ".join(f"{p['addr']} {p['state']} (RTO {p['rto_ms']} ms, {p['rtx']} retransmission(s))"
                     for p in a.get("paths") or [])


def gtpu_ports(eps: list[dict]) -> set[int]:
    """The UDP ports the declared GTP-U sockets use: N3 is always 2152, F1-U is configurable (f1u.bind_port)."""
    return {e["port"] for e in eps if e["proto"] == "udp" and e["id"].startswith(("n3", "f1u"))} or {GTPU_PORT}


def udp_binds(pod: str | None, ports=(GTPU_PORT,), container: str | None = None) -> set[tuple[str, int]] | None:
    """(address, port) of every UDP socket the pod's kernel has bound on `ports` (/proc/net/udp) — the user plane's
    truth: the GTP-U sockets (N3, F1-U) that are really open, whether or not the config declares them.
    None = unreadable."""
    if not pod:
        return None
    out = tools._pod_exec(pod, ["cat", "/proc/net/udp"], container=container, pod=pod)
    if "local_address" not in out:
        return None
    want, binds = {f"{p:04X}": p for p in ports}, set()
    for ln in out.splitlines()[1:]:
        parts = ln.split()
        if len(parts) > 2 and ":" in parts[1]:
            hexip, hexport = parts[1].split(":")
            if hexport.upper() in want and len(hexip) == 8:
                binds.add((".".join(str(int(hexip[i:i + 2], 16)) for i in (6, 4, 2, 0)), want[hexport.upper()]))
    return binds


def assoc_state(ep: dict, assocs: list[dict] | None) -> dict:
    """An SCTP endpoint against the kernel: a client is up when an ESTABLISHED association goes to one of its
    peers on its port; a server lists the peers associated on its listening port. unknown when unreadable."""
    if assocs is None:
        return {"known": False, "up": None, "peers": []}
    if ep["role"] == "client":
        want = set().union(*[_resolve(p) for p in ep.get("peer") or []]) if ep.get("peer") else set()
        est = [a for a in assocs if a["established"] and a["rport"] == ep["port"]
               and (not want or want & set(a["remote"]))]
    else:
        est = [a for a in assocs if a["established"] and a["lport"] == ep["port"]]
    hits = [a for a in est if _alive(a)]
    dead = [a for a in est if not _alive(a)]
    return {"known": True, "up": bool(hits), "peers": sorted({r for a in hits for r in a["remote"]}),
            "dead": [{"peers": a["remote"], "paths": _dead_paths(a)} for a in dead]}


def unowned_binds(eps: list[dict], addrs: set[str]) -> list[tuple[str, str]]:
    """Declared bind addresses the pod does not hold — the socket cannot open (a common break after a CNI/Multus
    change or a reschedule to another node). Empty when the pod's addresses are unknown."""
    if not addrs:
        return []
    return [(ep["id"], a) for ep in eps if ep.get("role") in ("bind", "server", "client")
            for a in ep.get("local") or [] if a not in _WILDCARD and not a.startswith("127.") and a not in addrs
            and "__" not in a and "$" not in a]               # a template placeholder is not an address


# --- metrics: the Remote-Control WebSocket feed --------------------------------------------------- #
WARMUP_S = float(os.getenv("TOSSIANAF_OCUDU_FEED_WARMUP_S", "20"))   # one report period of every layer, with margin


def feed_warming(state: dict) -> str:
    """Why the agent cannot judge the NF's metrics YET (it just started: the feed is connecting, or every layer has
    not reported once) — '' once it can. A restarted agent must not turn its own start-up into a fault."""
    now, started, first = time.time(), state.get("started"), state.get("first_msg")
    if started and not first and now - started < STALE_S:
        return f"the agent's metrics feed started {now - started:.0f}s ago and is still connecting"
    if first and now - first < WARMUP_S:
        return f"the first metrics arrived {now - first:.0f}s ago — not every layer has reported yet"
    return ""


def remote_control_target(cfg: dict, pod_ip: str | None) -> tuple[str | None, int, str]:
    """(host, port, why-not) of the NF's Remote-Control server, from its config. A loopback bind is valid: remote
    control has no authentication, so a deploy may keep it off the network (the TOSSI RAN charts do on a host-network
    pod); it is reached through the cluster's API then (reach), never by an address on the network."""
    rc, m = cfg.get("remote_control") or {}, cfg.get("metrics") or {}
    port = int(rc.get("port") or RC_PORT)
    if not rc.get("enabled"):
        return None, port, "remote_control is not enabled in the NF config (remote_control.enabled: true)"
    bind = str(rc.get("bind_addr") or "127.0.0.1")
    if bind.startswith("127.") or bind in ("localhost", "::1"):
        return ((bind, port, "") if m.get("enable_json") else
                (None, port, "JSON metrics are off in the NF config (metrics.enable_json: true)"))
    if not m.get("enable_json"):
        return None, port, "JSON metrics are off in the NF config (metrics.enable_json: true)"
    host = pod_ip if bind in _WILDCARD else bind
    return (host, port, "") if host else (None, port, "the NF pod has no IP yet")


def reach(cfg: dict, pod_ip: str | None, ns: str, pod: str | None) -> tuple[str | None, int, str]:
    """Where this agent connects to the NF's Remote-Control server: on loopback, a port-forward through the cluster's
    API into the pod (authenticated; for a host-network pod it lands on its node's loopback); else its address, through
    a forward too when the pod is on another server's cluster. -> (host, port, why-not)."""
    from TossiANAF_core import target
    host, port, why = remote_control_target(cfg, pod_ip)
    if not host:
        return host, port, why
    if host.startswith("127.") or host in ("localhost", "::1"):
        if not pod:
            return None, port, "the NF pod is not known yet"
        lport, why = target._forward(ns, f"pod/{pod}", port)
        return ("127.0.0.1", lport, "") if lport else (None, port, why)
    return target.endpoint(ns, pod, host, port)


class MetricsFeed:
    """One subscription per NF: a daemon thread keeps a WebSocket to the NF's Remote-Control server, sends
    metrics_subscribe and stores the latest report per root / cell / RLC bearer with its arrival time. A feed
    that goes silent for STALE_S reconnects; every failure is kept as the feed's state (never silent)."""

    def __init__(self, name: str, resolve):
        self.name, self._resolve = name, resolve            # resolve() -> (host, port, why-not)
        self._lock = threading.Lock()
        self.latest: dict[str, dict] = {}
        self.cells: dict[str, dict] = {}
        self.rlc: dict[tuple, dict] = {}
        self.events: deque = deque(maxlen=200)
        self.access: dict[str, deque] = {}                  # per cell: (at, msg3 ok, msg3 nok, UEs created) per report
        self.state = {"connected": False, "url": None, "error": "not started", "since": None, "last_msg": None,
                      "msgs": 0}
        self._started = False

    def start(self) -> None:
        if not self._started:
            self._started = True
            self._set(started=time.time())
            threading.Thread(target=self._run, daemon=True, name=f"ocudu-metrics-{self.name}").start()

    def _set(self, **kw) -> None:
        with self._lock:
            self.state.update(kw)

    def _run(self) -> None:
        backoff = 2
        while True:
            try:
                import websocket  # websocket-client
            except ImportError:
                self._set(connected=False, error="websocket-client is not installed in the agent image")
                time.sleep(60)
                continue
            host, port, why = self._resolve()
            if not host:
                self._set(connected=False, url=None, error=why or "NF not found")
                time.sleep(backoff)
                backoff = min(backoff * 2, 30)
                continue
            url, ws = f"ws://{host}:{port}/", None
            try:
                ws = websocket.create_connection(url, timeout=10)
                ws.send(json.dumps({"cmd": "metrics_subscribe"}))
                ws.settimeout(STALE_S)
                self._set(connected=True, url=url, error="", since=time.time())
                backoff = 2
                while True:
                    self._ingest(ws.recv())
            except Exception as e:  # noqa: BLE001 — kept as state; the loop reconnects
                err = f"{type(e).__name__}: {str(e)[:160]}"
                if "timed out" in err.lower():
                    err = (f"the NF acknowledged the subscription but sent no report for {STALE_S}s"
                           if (self.state.get("acked") or 0) >= (self.state.get("since") or 0) else
                           f"subscribed but no metrics frame for {STALE_S}s (are the metrics layers enabled?)")
                self._set(connected=False, url=url, error=err)
            finally:
                try:
                    ws and ws.close()
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)

    def _ingest(self, raw) -> None:
        try:
            msg = json.loads(raw)
        except (TypeError, ValueError):
            return
        if isinstance(msg, dict) and msg.get("cmd") == "metrics_subscribe":   # the NF answers: alive, maybe not serving
            self._set(acked=time.time())
            return
        if not isinstance(msg, dict) or "cmd" in msg or "error" in msg:      # a command response, not a report
            return
        now = time.time()
        with self._lock:
            self.state["msgs"] += 1
            self.state["last_msg"] = now
            self.state.setdefault("first_msg", now)
            for k, v in msg.items():
                if k == "timestamp":
                    continue
                if k == "cells" and isinstance(v, list):
                    for c in v:
                        if not isinstance(c, dict):
                            continue
                        cm = c.get("cell_metrics") or {}
                        pci = cm.get("pci", c.get("pci"))
                        self.cells[str(pci)] = {"data": c, "at": now}
                        # a phone attaches in bursts (a few seconds every ~10 s): one report misses them, a window not
                        q = self.access.setdefault(str(pci), deque())
                        q.append((now, int(cm.get("msg3_nof_ok") or 0), int(cm.get("msg3_nof_nok") or 0),
                                  sum(1 for e in c.get("event_list") or [] if e.get("event_type") == "ue_create")))
                        while q and now - q[0][0] > ACCESS_WINDOW_S:
                            q.popleft()
                        for e in c.get("event_list") or []:
                            self.events.append({**e, "pci": pci, "at": now})
                    self.latest["cells"] = {"data": v, "at": now}
                elif k == "rlc_metrics" and isinstance(v, dict):
                    self.rlc[(v.get("du_id"), v.get("ue_id"), v.get("drb_id"))] = {"data": v, "at": now}
                elif k == "cu-up" and isinstance(v, dict):
                    cur = (self.latest.get("cu-up") or {}).get("data") or {}
                    self.latest["cu-up"] = {"data": {**cur, **v}, "at": now}
                else:
                    self.latest[k] = {"data": v, "at": now}

    def snapshot(self, max_age_s: float | None = None) -> dict:
        """The fresh part of the feed: {state, roots{root: {data, age}}, cells{pci: {data, age}}, rlc[], events[]}."""
        max_age = max_age_s or 3 * STALE_S
        now = time.time()
        with self._lock:
            for k in [k for k, r in self.rlc.items() if now - r["at"] > 10 * STALE_S]:
                self.rlc.pop(k, None)
            return {"state": dict(self.state),
                    "roots": {k: {"data": v["data"], "age": now - v["at"]} for k, v in self.latest.items()
                              if now - v["at"] <= max_age},
                    "cells": {p: {"data": c["data"], "age": now - c["at"]} for p, c in self.cells.items()
                              if now - c["at"] <= max_age},
                    "rlc": [{**r["data"], "age": now - r["at"]} for r in self.rlc.values() if now - r["at"] <= max_age],
                    "access": {p: {"ok": sum(x[1] for x in q), "nok": sum(x[2] for x in q),
                                   "ue_created": sum(x[3] for x in q), "since": q[0][0], "reports": len(q)}
                               for p, q in self.access.items() if q and now - q[-1][0] <= max_age},
                    "events": [e for e in list(self.events) if now - e["at"] <= 600][-30:]}


def remote_command(host: str | None, port: int, cmd: str, args: dict | None = None,
                   timeout: int = 10) -> tuple[bool, dict | str]:
    """One Remote-Control command on a fresh connection (not subscribed, so the first reply is the answer)."""
    try:
        import websocket
    except ImportError:
        return False, "websocket-client is not installed in the agent image"
    if not host:
        return False, "no reachable remote_control endpoint"
    ws = None
    try:
        ws = websocket.create_connection(f"ws://{host}:{port}/", timeout=timeout)
        ws.send(json.dumps({"cmd": cmd, **(args or {})}))
        for _ in range(20):
            msg = json.loads(ws.recv())
            if isinstance(msg, dict) and ("cmd" in msg or "error" in msg):
                return "error" not in msg, msg
        return False, "no reply to the command"
    except Exception as e:  # noqa: BLE001
        return False, f"{type(e).__name__}: {str(e)[:200]}"
    finally:
        try:
            ws and ws.close()
        except Exception:  # noqa: BLE001
            pass


def command_primitive(resolve, allowed: set[str]):
    """A typed action `ocudu-command {cmd, args}` for this NF, limited to `allowed` OCUDU remote commands. It goes
    through the same gateway/verification/learning path as every other typed action. `resolve(a)` finds the remote
    control of the instance the action names (an agent supervising several NFs takes it from the args)."""
    def _prim(a, authz, dry):
        cmd = str(a.get("cmd") or "").strip()
        if cmd not in allowed:
            return ActionResult(False, f"'{cmd}' is not an allowed OCUDU command here (allowed: {sorted(allowed)})", dry)
        if not authz:
            return ActionResult(False, "BLOCKED (authz)", dry)
        args = a.get("args") if isinstance(a.get("args"), dict) else {k: v for k, v in a.items() if k not in ("cmd", "du")}
        if dry:
            return ActionResult(True, f"[dry-run] ocudu remote command {cmd} {args}", True)
        host, port, why = resolve(a)
        if not host:
            return ActionResult(False, f"cannot reach the NF's remote control: {why}")
        ok, resp = remote_command(host, port, cmd, args)
        return ActionResult(ok, f"ocudu remote command {cmd} {args} -> {resp}")
    return _prim


# --- logs ---------------------------------------------------------------------------------------- #
_SDR_RT = re.compile(r"Late:\s*(\d+);\s*Underflow:\s*(\d+);\s*Overflow:\s*(\d+);")


def sdr_rt_counts(log: str) -> dict | None:
    """Split-8 radio real-time errors in the log window (the line is printed only when non-zero)."""
    hits = _SDR_RT.findall(log or "")
    if not hits:
        return None
    return {"late": sum(int(h[0]) for h in hits), "underflow": sum(int(h[1]) for h in hits),
            "overflow": sum(int(h[2]) for h in hits), "lines": len(hits)}


def first_line(log: str, rx: re.Pattern) -> str | None:
    for ln in (log or "").splitlines():
        if rx.search(ln):
            return ln.strip()[:240]
    return None


def log_ts(line: str | None) -> float | None:
    """The epoch of an OCUDU / kubelet log line's leading timestamp ('2026-10-14T06:44:50.416687'), None if none."""
    import calendar
    m = re.search(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", line or "")
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) if m else None


def pod_started(pod: str | None) -> float | None:
    """When a pod's current instance started (its status.startTime), epoch."""
    from TossiANAF_core.restarts import _epoch
    st = ((pod_json(pod).get("status") or {}).get("startTime")) if pod else None
    return _epoch(st) if st else None


# --- what changed in an NF's config since it last ran HEALTHY --------------------------------------------------------- #
# Most RAN faults are configuration: a key edited out of band (an ARFCN, a PCI, a TAC, an address). Each agent keeps, per
# NF, the declared config (its ConfigMaps) that NF last ran HEALTHY with; when the NF fails while running a DIFFERENT
# config, `config-change:<nf>` fails and names every key that changed (old -> new) and when the new one took effect.
# A before/after on the same NF is a measured cause (nothing else differs); the fix is still the model's choice and is
# verified like any other — no config value is written here.
_NF_CFG: dict | None = None
GOOD_AFTER_S = int(os.getenv("TOSSIANAF_CONFIG_GOOD_AFTER_S", "300"))   # healthy this long with a config: it is the baseline


def _cfg_store() -> dict:
    global _NF_CFG
    if _NF_CFG is None:
        from TossiANAF_core.state import PersistentRecords
        _NF_CFG = PersistentRecords("nf-config")
    return _NF_CFG


def _first_wins(a, b):
    """Two values of one repeated key, as OCUDU reads them: mappings merge key by key, any other value keeps the first."""
    if isinstance(a, dict) and isinstance(b, dict):
        return {**b, **{k: (_first_wins(v, b[k]) if k in b else v) for k, v in a.items()}}
    return a


def load_config(text: str):
    """An OCUDU config as OCUDU reads it. A key that appears twice in one mapping is merged, and for a setting given
    twice the FIRST value counts; yaml.safe_load keeps only the last. The TOSSI RAN entrypoint writes its overrides as
    a block BEFORE the original one (live 2026-11-18, ntn-pos: cu_cp.amf.bind_addr 192.168.1.113 first and
    192.168.70.129 later, cu_cp.amf.addr only in the later block). The gNB bound .113 and reached the AMF; the agents
    read .70.129 and kept two false incidents open for an hour."""
    import yaml

    class _Loader(yaml.SafeLoader):
        pass

    def _mapping(loader, node):
        loader.flatten_mapping(node)
        out: dict = {}
        for k_node, v_node in node.value:
            k = loader.construct_object(k_node, deep=True)
            v = loader.construct_object(v_node, deep=True)
            out[k] = _first_wins(out[k], v) if k in out else v
        return out

    _Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)
    return yaml.load(text, Loader=_Loader)   # noqa: S506 — a SafeLoader subclass: no arbitrary objects


def flat_config(d, pre: str = "") -> dict[str, str]:
    """A YAML document as {dotted.path: value} (list items by index) — the unit a config diff is told in."""
    out: dict[str, str] = {}
    if isinstance(d, dict):
        for k, v in d.items():
            out.update(flat_config(v, f"{pre}{k}."))
    elif isinstance(d, list):
        for i, v in enumerate(d):
            out.update(flat_config(v, f"{pre}{i}."))
    elif pre:
        # YAML reads an unquoted 2026-11-18T06:00:00 as a datetime, which json cannot encode: written as text instead
        # (live 2026-11-18: an NTN gNB's orbit epoch crashed every DU/CU fact, so the agents never saw the UE's RLF)
        out[pre[:-1]] = d if isinstance(d, str) else json.dumps(d, default=str)
    return out


def config_change_fact(nf: str, owner: str, declared: dict, sources: list[str], failing: list[str],
                       started: float | None, running: dict | None = None, release: str | None = None,
                       **attrs) -> dict | None:
    """`config-change:<nf>`: the NF's declared config against the one it last ran healthy with.
      ok    — the same config (or nothing to compare yet);
      n/a   — changed, but the NF is healthy (a change that works becomes the new baseline once the NF runs it), or the
              NF does not run it yet (it takes effect at the next start);
      fail  — the NF runs a changed config and fails ('failing': its failing facts this cycle): the diff is the cause.
    Whether the NF RUNS the new values is read from its running config (`running`, the file inside its pod) for the
    changed keys; when that cannot be read (a crash loop), from its start time (a restart right with the edit counts)."""
    if not declared:
        return None
    import hashlib
    now = time.time()
    flat = flat_config(declared)
    sig = hashlib.sha1(json.dumps(flat, sort_keys=True).encode()).hexdigest()[:16]
    store = _cfg_store()
    rec = dict(store.get(nf) or {})
    seen, good = rec.get("seen") or {}, rec.get("good") or {}
    dirty = False
    if seen.get("sig") != sig:                       # first look at this content: running since the pod started, or now
        seen = {"sig": sig, "t": (started or now) if not seen else now}
        dirty = True
    old = good.get("flat") or {}
    diff = {k: (old.get(k), flat.get(k)) for k in sorted(set(old) | set(flat)) if old.get(k) != flat.get(k)} if good else {}
    run = flat_config(running) if running else None
    checkable = {k: b for k, (_a, b) in diff.items() if b is not None and "__" not in str(b)}
    if not diff:
        running_it = True
    elif run is not None and checkable:
        running_it = all(run.get(k) == b for k, b in checkable.items())
    else:
        running_it = started is None or started >= float(seen["t"]) - 60
    # a config becomes the baseline only after the NF has RUN it healthy for GOOD_AFTER_S without a break: a quiet
    # moment while it starts (a UE still attaching, a cell coming up) is not health (live 2026-10-14: a DU restarted onto
    # a broken PRACH/ARFCN was recorded as healthy before its UE had tried to attach)
    hs = rec.get("healthy_since") or {}
    if failing or not running_it or hs.get("sig") != sig:
        hs = {} if failing or not running_it else {"sig": sig, "t": now}
        if hs != (rec.get("healthy_since") or {}):
            dirty = True
    if not failing and running_it and good.get("sig") != sig and hs.get("sig") == sig \
            and now - float(hs["t"]) >= GOOD_AFTER_S:
        good, diff = {"sig": sig, "flat": flat, "t": now}, {}
        dirty = True
    if dirty:
        store[nf] = {"seen": seen, "good": good, **({"bad": rec["bad"]} if rec.get("bad") else {}),
                     **({"healthy_since": hs} if hs else {})}
    rec = dict(store.get(nf) or {})
    fid, scope = f"config-change:{nf}", f"{nf} declared config ({', '.join(sources) or '?'}) vs the last config it ran healthy with"
    base = dict(source="k8s ConfigMap(s) + the NF's running config + this agent's record of healthy runs", scope=scope,
                configmaps=sources, **attrs)
    if not good:
        return fact(fid, None, owner, "", na="no healthy run of this NF seen yet — nothing to compare", **base)
    bad = rec.get("bad") or {}
    if not diff:
        # the declared config is back to the healthy one — but OCUDU reads its config at start: while the NF still
        # fails and has not restarted onto it (it still runs the changed values, or started before they were put
        # back), the change is not undone yet
        still = []
        if failing and bad:
            if run is not None:
                still = sorted(k for k, b in bad.items() if b is not None and run.get(k) == b)
            elif started is not None and started < float(seen["t"]) - 5:
                still = sorted(bad)
        if still:
            return fact(fid, False, owner, f"{nf}'s declared config is back to the one it ran healthy with, but {nf} "
                        f"still RUNS the changed value(s) of {still[:6]} and fails ({failing[:4]}) — OCUDU reads its "
                        f"config at start: it takes effect when {nf} restarts", cause_measured=True,
                        changed={k: [old.get(k), bad.get(k)] for k in still}, restart_pending=True,
                        failing=list(failing[:12]), **base)
        if bad:
            store[nf] = {"seen": seen, "good": good, **({"healthy_since": hs} if hs else {})}
        return fact(fid, True, owner, f"{nf} runs the config it last ran healthy with (recorded "
                    f"{time.strftime('%H:%M:%S', time.gmtime(float(good['t'])))})", **base)
    shown = "; ".join(f"{k}: {'(absent)' if a is None else a} -> {'(removed)' if b is None else b}"
                      for k, (a, b) in list(diff.items())[:12]) + (f"; ... {len(diff) - 12} more" if len(diff) > 12 else "")
    at = max(float(seen["t"]), started or 0.0) if not running_it or started is None else min(float(seen["t"]), started)
    ev = (f"{nf}'s config changed since it last ran healthy (recorded "
          f"{time.strftime('%H:%M:%S', time.gmtime(float(good['t'])))}): {shown}")
    extra = dict(changed={k: list(v) for k, v in list(diff.items())[:40]}, since=at, **base)
    if not running_it:
        return fact(fid, None, owner, ev, na=f"{nf} does not run it yet — it takes effect at its next start", **extra)
    if not failing:
        up = int(now - float(hs["t"])) if hs.get("sig") == sig else 0
        return fact(fid, None, owner, ev + f" — {nf} runs it and nothing of it fails (for {up}s)",
                    na=f"a change running without a fault so far: it becomes the baseline after {GOOD_AFTER_S}s healthy",
                    **extra)
    if release:
        # the config is the operator's Helm release (an intent through the Change Engine): never a cause to revert
        # to an older config — what fails is diagnosed on its own (live 2026-10-21: the 7.2 release was 'repaired'
        # back toward the old ZeroMQ cell, band 78 -> 3, and the DU crash-looped)
        return fact(fid, None, owner, ev + f". {nf} runs it and {failing[:6]} fail", **extra,
                    na=f"this config is the operator's release {release} (Helm, changed through the Change Engine): "
                       "TossiANAF does not revert it; the failures are diagnosed on their own")
    if {k: b for k, (_a, b) in diff.items()} != bad:
        store[nf] = {"seen": seen, "good": good, "bad": {k: b for k, (_a, b) in diff.items()},
                     **({"healthy_since": hs} if hs else {})}
    return fact(fid, False, owner, ev + f". {nf} runs it and fails: {failing[:6]} — the same NF ran healthy with the "
                f"previous values, nothing else of it changed (OCUDU reads its config at start: a corrected value "
                f"takes effect when {nf} restarts)", cause_measured=True, failing=list(failing[:12]), **extra)


def last_line(log: str, rx: re.Pattern, limit: int = 400) -> str | None:
    """The LATEST line matching — for a long window, the outcome that holds now, not the first one ever seen."""
    for ln in reversed((log or "").splitlines()):
        if rx.search(ln):
            return ln.strip()[:limit]
    return None


# --- what a RAN workload runs, read from its config (never from labels) ------------------------------------------- #
# Operator 2026-11-14: "make our agents compatible with every stack the RAN can run: gNB, CU, DU, L1, L2, L3". The
# TossiRAN gNB chart sets no app.kubernetes.io/component label, so neither the CU nor the DU agent found a monolithic gNB.
CU_ROLES = frozenset({"cu-cp", "cu-up"})
DU_ROLES = frozenset({"du", "du-high", "du-low"})


def ran_roles(cfg: dict) -> set[str]:
    """The RAN parts one OCUDU config runs: cu-cp (N2, RRC), cu-up (PDCP, N3), du (a DU with its radio), du-high (FAPI L2
    only, odu_high), du-low (FAPI L1 with the radio, odu_low). CU and DU parts in ONE config: a monolithic gNB."""
    if not isinstance(cfg, dict):
        return set()
    roles = set()
    if isinstance(cfg.get("cu_cp"), dict):
        roles.add("cu-cp")
    if isinstance(cfg.get("cu_up"), dict):
        roles.add("cu-up")
    radio = any(isinstance(cfg.get(k), dict) for k in ("ru_ofh", "ru_sdr", "ru_dummy"))
    if "fapi_split_l2" in cfg:
        roles.add("du-high")
    elif "fapi_split_l1" in cfg:
        roles.add("du-low")
    elif radio or "cell_cfg" in cfg or "cells" in cfg:
        roles.add("du")
    return roles


def is_monolithic(cfg: dict) -> bool:
    """CU and DU in one process (F1 and E1 are internal to it): what a gNB config runs."""
    r = ran_roles(cfg)
    return bool(r & CU_ROLES) and bool(r & DU_ROLES)


def discover_ran(kubectl, kinds: set[str] | frozenset[str]) -> list[tuple[str, list[str], set[str]]]:
    """Every Deployment here whose config runs one of `kinds`: (name, its ConfigMaps, its roles), found by what its
    ConfigMaps hold. Unreadable: [] (the label path still stands)."""
    import yaml
    try:
        deps = json.loads(kubectl(["get", "deploy", "-o", "json"]) or "{}").get("items") or []
        cms = {c["metadata"]["name"]: c.get("data") or {}
               for c in json.loads(kubectl(["get", "configmap", "-o", "json"]) or "{}").get("items") or []}
    except (ValueError, TypeError, KeyError):
        return []
    out = []
    for dj in deps:
        vols = (((dj.get("spec") or {}).get("template") or {}).get("spec") or {}).get("volumes") or []
        names = [v["configMap"]["name"] for v in vols if isinstance(v.get("configMap"), dict) and v["configMap"].get("name")]
        cfg: dict = {}
        for n in names:
            for text in (cms.get(n) or {}).values():
                try:
                    y = load_config(text)
                except Exception:  # noqa: BLE001 — a script or other file in the ConfigMap: not a config
                    continue
                if isinstance(y, dict):
                    cfg.update(y)                    # the top-level sections are enough to tell what it runs
        roles = ran_roles(cfg)
        if roles & set(kinds):
            out.append((dj["metadata"]["name"], names, roles))
    return out
