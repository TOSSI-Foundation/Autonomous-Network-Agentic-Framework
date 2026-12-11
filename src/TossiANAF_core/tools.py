# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
tools.py — broad sensory + motor layer over the live cluster and nodes.

Covers every agent's needs: Kubernetes (client or kubectl), Prometheus, Loki, MongoDB
(mongosh), BESS datapath (bessctl exec), and host/node exec (SSH or in-pod) for datapath
ops. All writes are guardian-authorized upstream and audited here. Not a mock.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import time

from TossiANAF_core import config, senses
from TossiANAF_core.model import ActionResult
from TossiANAF_core.names import LABEL

log = logging.getLogger("TossiANAF_core.tools")
NS = config.NS

class _Fresh:
    """A k8s API object rebuilt when the target's kubeconfig changes (its token is rotated by the infra agent, and the
    mounted Secret follows): an instance bound to a remote target (KUBECONFIG, see target.py) never keeps a dead token."""

    def __init__(self, make):
        self._make, self._api, self._mtime = make, None, None

    def __getattr__(self, name):
        path = os.getenv("KUBECONFIG", "")
        try:
            mtime = os.stat(path).st_mtime if path else 0
        except OSError:
            mtime = 0
        if self._api is None or mtime != self._mtime:
            if path:
                _kcfg.load_kube_config(config_file=path)
            self._api, self._mtime = self._make(), mtime
        return getattr(self._api, name)


class _Watched:
    """Every call through the k8s client, noted for the sensor self-check (senses.py): results and errors pass through
    untouched. `connect_*` (exec streams) stays the client's own bound method: stream() needs it."""

    def __init__(self, api):
        self._api = api

    def __getattr__(self, name):
        attr = getattr(self._api, name)
        if not callable(attr) or name.startswith("connect_"):
            return attr

        def call(*a, **k):
            try:
                r = attr(*a, **k)
            except Exception as e:
                senses.note("cluster", f"\n[stderr] {e}")
                raise
            senses.note("cluster", "ok")
            return r
        return call


_kcore = None
try:
    from kubernetes import client as _kc, config as _kcfg  # type: ignore
    if os.getenv("KUBECONFIG"):                       # bound to a target: its API, never the cluster TossiANAF runs in
        _kcfg.load_kube_config()
    else:
        try:
            _kcfg.load_incluster_config()
        except Exception:
            _kcfg.load_kube_config()
    _kcore = _Watched(_Fresh(_kc.CoreV1Api) if os.getenv("KUBECONFIG") else _kc.CoreV1Api())
    _kapps = _Watched(_Fresh(_kc.AppsV1Api) if os.getenv("KUBECONFIG") else _kc.AppsV1Api())
except Exception as e:  # noqa: BLE001
    log.warning("k8s client unavailable (%s); using kubectl", e)
    _kapps = None


# colour codes in a pod's log (an NF whose pod has a terminal colours its lines: TossiCore NFs with tty: true) never
# reach a reader: every pod log is read as plain text
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def plain(out: str) -> str:
    """Text without terminal colour codes."""
    return _ANSI.sub("", out) if "\x1b[" in out else out


# `kubectl logs --timestamps` puts the time the container runtime wrote each line in front of it, in the NODE's time
# zone: 2026-12-11T17:04:56.664947172+05:30 on a node set to India time. Every log reader expects UTC (...Z), so on such
# a node none of the lines matched and the agents read nothing from any log (live 12-11, three: 0 lines from every
# core NF, a PCF failing its NRF registration every 40 s went unseen). Rewritten to UTC once, here, for every reader.
_TS_OFFSET = re.compile(r"(?m)^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?([+-])(\d\d):(\d\d)(?= |$)")


def utc_stamps(out: str) -> str:
    """Each line's leading `--timestamps` time in UTC (`...Z`); lines without one, and lines already in UTC, as they are."""
    import datetime as dt

    def to_utc(m: re.Match) -> str:
        base, frac, sign, hh, mm = m.groups()
        off = dt.timedelta(hours=int(hh), minutes=int(mm))
        t = dt.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S") - (off if sign == "+" else -off)
        return t.strftime("%Y-%m-%dT%H:%M:%S") + (frac or "") + "Z"
    return _TS_OFFSET.sub(to_utc, out) if out[:40].count("T") else out


def log_text(out: str) -> str:
    """`kubectl logs` output as every reader expects it: no colour codes, timestamps in UTC."""
    return utc_stamps(plain(out))


def _kubectl(args: list[str], timeout: int = 30, stdin: str | None = None) -> str:
    if not shutil.which("kubectl"):
        out = "[tool-error] no kubectl / k8s client"
    else:
        try:
            r = subprocess.run(["kubectl", "-n", NS, *args], capture_output=True,
                               text=True, timeout=timeout, input=stdin)
            out = r.stdout if r.returncode == 0 else f"{r.stdout}\n[stderr] {r.stderr.strip()}"
            if args and args[0] == "logs":
                out = log_text(out)
        except Exception as e:  # noqa: BLE001
            out = f"[tool-error] {e}"
    senses.note("cluster", out)                       # the sensor self-check listens to every read
    return out


def kubectl_in(ns: str | None, args: list[str], timeout: int = 30) -> str:
    """kubectl in namespace `ns` (None = this agent's own NS) — for the instances it follows elsewhere (a scaled-out
    UPF in its own namespace), read-only by the callers."""
    if not ns or ns == NS:
        return _kubectl(args, timeout=timeout)
    if not shutil.which("kubectl"):
        return "[tool-error] no kubectl / k8s client"
    try:
        r = subprocess.run(["kubectl", "-n", ns, *args], capture_output=True, text=True, timeout=timeout)
        out = r.stdout if r.returncode == 0 else f"{r.stdout}\n[stderr] {r.stderr.strip()}"
        return log_text(out) if args and args[0] == "logs" else out
    except Exception as e:  # noqa: BLE001
        return f"[tool-error] {e}"


def pod_name(substr: str) -> str | None:
    """Resolve an NF to a concrete pod, scoped to NS (= the ONE stack this agent owns).

    Discovery is label-first, so it is robust to random pod suffixes (amf-6d8f9c…), replicas,
    and lookalike names:
      1. the `app=<substr>` LABEL  — the core's convention (same label Prometheus scrapes)
      2. a RUNNING name-substring match
      3. any name-substring match  (e.g. a specific pod like "mongodb-0")
    """
    if shutil.which("kubectl"):
        out = _kubectl(["get", "pods", "-l", f"app={substr}",
                        "--field-selector=status.phase=Running", "--no-headers",
                        "-o", "custom-columns=:metadata.name"])
        for ln in out.splitlines():
            # an error is never a pod name (live 2026-10-22: "[stderr] The connection to the server ... was refused"
            # became the watched NF's name while the API was down)
            if ln.strip() and "No resources" not in ln and "[tool-error]" not in ln and "[stderr]" not in ln:
                return ln.strip()
        if "[stderr]" in out or "[tool-error]" in out:
            return None
        rows = _kubectl(["get", "pods", "--no-headers",
                         "-o", "custom-columns=:metadata.name,:status.phase"]).splitlines()
        for ln in rows:                                   # running name-substring
            parts = ln.split()
            if len(parts) >= 2 and substr in parts[0] and parts[1] == "Running":
                return parts[0]
        for ln in rows:                                   # any name-substring
            if ln.split() and substr in ln.split()[0]:
                return ln.split()[0]
        return None
    if _kcore:
        try:
            pods = _kcore.list_namespaced_pod(NS).items
            for p in pods:                                # app=<substr> label, running
                if ((p.metadata.labels or {}).get("app") == substr
                        and p.status.phase == "Running" and not p.metadata.deletion_timestamp):
                    return p.metadata.name
            for p in pods:                                # running name-substring
                if (substr in p.metadata.name and p.status.phase == "Running"
                        and not p.metadata.deletion_timestamp):
                    return p.metadata.name
            for p in pods:                                # any name-substring
                if substr in p.metadata.name:
                    return p.metadata.name
        except Exception:  # noqa: BLE001
            return None
    return None


def pods_of(nf: str) -> list[str]:
    """EVERY pod of an NF (its `app=<nf>` label), never one being deleted — the replicas of a scaled NF each serve
    their own UEs / sessions, so the agent that owns the NF follows them all. Falls back to the single pod_name()
    match when nothing carries the label."""
    out = _kubectl(["get", "pods", "-l", f"app={nf}", "-o",
                    r'jsonpath={range .items[*]}{.metadata.name}{"|"}{.metadata.deletionTimestamp}{"|"}'
                    r'{.metadata.creationTimestamp}{"\n"}{end}'])
    rows = [ln.split("|") for ln in out.splitlines() if ln.count("|") == 2 and "[tool-error]" not in ln
            and "[stderr]" not in ln]
    pods = [r[0].strip() for r in sorted(rows, key=lambda r: r[2]) if r[0].strip() and not r[1].strip()]
    if pods:
        return pods
    one = pod_name(nf)
    return [one] if one else []


_READY_DETAIL: dict[str, tuple[int, int]] = {}     # nf -> (Ready pods, pods) at the last ready() call


def readiness(nf: str) -> tuple[int, int]:
    """(Ready pods, pods) of an NF across all its replicas."""
    pods, ok = pods_of(nf), 0
    for pod in pods:
        if _kcore:
            try:
                p = _kcore.read_namespaced_pod(pod, NS)
                ok += {c.type: c.status for c in (p.status.conditions or [])}.get("Ready") == "True"
                continue
            except Exception:  # noqa: BLE001
                pass
        ok += _kubectl(["get", "pod", pod, "-o",
                        "jsonpath={.status.conditions[?(@.type=='Ready')].status}"]).strip() == "True"
    _READY_DETAIL[nf] = (ok, len(pods))
    return ok, len(pods)


def pods_with_container(container: str, name_substr: str = "", running: bool = False) -> list[str]:
    """EVERY pod that has `container` (optionally name-filtered), Running ones first — e.g. every AMF replica.
    running=True: only the Running ones (a replica still starting has nothing to read yet)."""
    out = _kubectl(["get", "pods", "--no-headers", "-o",
                    r'jsonpath={range .items[*]}{.metadata.name}{"|"}{.status.phase}{"|"}{.metadata.deletionTimestamp}'
                    r'{"|"}{range .spec.containers[*]}{.name}{","}{end}{"\n"}{end}'])
    run, other = [], []
    for ln in out.splitlines():
        parts = ln.split("|")
        if len(parts) < 4 or parts[2].strip():
            continue
        name, phase, conts = parts[0].strip(), parts[1].strip(), parts[3]
        if container in [c for c in conts.split(",") if c] and (not name_substr or name_substr in name):
            (run if phase == "Running" else other).append(name)
    return run if running else run + other


def pod_with_container(container: str, name_substr: str = "") -> str | None:
    """Return a pod that ACTUALLY has `container` (optionally name-filtered), preferring a Running
    one but FALLING BACK to any phase — so a Pending/crashed datapath pod (upf-0) is still correctly
    identified rather than mistaken for a lookalike. Robust: the UPF datapath pod upf-0 has the
    `bessd`/`pfcp-agent` containers; the SMF↔UPF PFCP bridge `upf-adapter` (container `upfadapter`)
    does NOT — so a datapath probe resolves by CONTAINER, never by the fuzzy substring 'upf'."""
    any_phase = None
    if shutil.which("kubectl"):
        out = _kubectl(["get", "pods", "--no-headers", "-o",
                        r'jsonpath={range .items[*]}{.metadata.name}{"|"}{.status.phase}{"|"}'
                        r'{range .spec.containers[*]}{.name}{","}{end}{"\n"}{end}'])
        for ln in out.splitlines():
            parts = ln.split("|")
            if len(parts) < 3:
                continue
            name, phase, conts = parts[0].strip(), parts[1].strip(), parts[2]
            if container in [c for c in conts.split(",") if c] and (not name_substr or name_substr in name):
                if phase == "Running":
                    return name
                any_phase = any_phase or name
        return any_phase
    if _kcore:
        try:
            for p in _kcore.list_namespaced_pod(NS).items:
                if p.metadata.deletion_timestamp:
                    continue
                names = [c.name for c in (p.spec.containers or [])]
                if container in names and (not name_substr or name_substr in p.metadata.name):
                    if p.status.phase == "Running":
                        return p.metadata.name
                    any_phase = any_phase or p.metadata.name
        except Exception:  # noqa: BLE001
            return None
    return any_phase


def pod_diagnostics(pod: str) -> str:
    """WHY a pod is unhealthy: the PodScheduled reason/message (Unschedulable → 'insufficient
    memory', node taints, unbound PVC…), container waiting reasons (ImagePullBackOff, CrashLoop…),
    and recent Warning events. This is the evidence an RCA needs to name a SPECIFIC cause + fix for
    a Pending/crashing pod — instead of a generic 'manual triage'."""
    if not pod:
        return ""
    out = []
    cond = _kubectl(["get", "pod", pod, "-o",
                     "jsonpath={range .status.conditions[?(@.type=='PodScheduled')]}"
                     "{.status}|{.reason}|{.message}{end}"]).strip()
    if cond and "|" in cond and not cond.startswith("True"):
        out.append(f"PodScheduled={cond}")
    waiting = _kubectl(["get", "pod", pod, "-o",
                        "jsonpath={range .status.containerStatuses[*]}{.name}:"
                        "{.state.waiting.reason} {.state.waiting.message};{end}"]).strip()
    if waiting and waiting.replace(":", "").replace(";", "").strip():
        out.append(f"containers: {waiting}")
    ev = _kubectl(["get", "events", "--field-selector", f"involvedObject.name={pod}",
                   "--no-headers", "-o", "custom-columns=:reason,:message"])
    warns = [l.strip() for l in ev.splitlines() if l.strip() and "No resources" not in l][-6:]
    if warns:
        out.append("events: " + " | ".join(warns))
    return "\n".join(out)[:1400]


def pod_phase(pod: str) -> str:
    """Lifecycle phase of a named pod (Running / Pending / Failed / ...)."""
    if not pod:
        return "?"
    if _kcore:
        try:
            return _kcore.read_namespaced_pod(pod, NS).status.phase or "?"
        except Exception:  # noqa: BLE001
            return "?"
    return _kubectl(["get", "pod", pod, "-o", "jsonpath={.status.phase}"]).strip() or "?"


def pod_readiness(pod: str) -> dict:
    """Container-level readiness for a pod: how many containers are Ready, and WHY any are not
    (waiting reason like ImagePullBackOff/CrashLoopBackOff, last-terminated reason, restart count).
    A pod can be phase=Running yet only 2/5 Ready — a degraded datapath that the phase alone hides.
    `failing` holds only GENUINE failures (image/crash/backoff/repeated-restart), NOT benign
    still-starting containers (ContainerCreating/PodInitializing) — so a normally-booting pod is
    not misread as a fault, but one stuck failing for minutes is caught immediately."""
    empty = {"ready": 0, "total": 0, "degraded": False, "not_ready": {}, "failing": {}}
    if not pod:
        return empty
    js = (r'{range .status.containerStatuses[*]}{.name}|{.ready}|'
          r'{.state.waiting.reason}|{.lastState.terminated.reason}|'
          r'{.restartCount}|{.state.waiting.message}{"\n"}{end}')
    out = _kubectl(["get", "pod", pod, "-o", f"jsonpath={js}"])
    _FAIL = re.compile(r"ImagePull|ErrImage|InvalidImage|CrashLoop|BackOff|CreateContainer|"
                       r"RunContainer|Error|OOM|Unhealthy", re.I)
    ready = total = 0
    not_ready: dict[str, str] = {}
    failing: dict[str, str] = {}
    for ln in out.splitlines():
        p = ln.split("|")
        if len(p) < 5 or not p[0].strip():
            continue
        name, is_ready, wreason, treason, restarts = (p[i].strip() for i in range(5))
        wmsg = "|".join(p[5:]).strip()   # message is last -> trailing pipes never corrupt restarts
        total += 1
        if is_ready.lower() == "true":
            ready += 1
            continue
        reason = wreason or treason or "NotReady"
        rc = int(restarts) if restarts.isdigit() else 0
        desc = f"{reason}{(' x' + restarts) if rc else ''}" + (f": {wmsg[:160]}" if wmsg else "")
        not_ready[name] = desc
        if _FAIL.search(reason) or rc >= 3:          # a real failure, not benign first-boot pull
            failing[name] = desc
    return {"ready": ready, "total": total, "degraded": total > 0 and ready < total,
            "not_ready": not_ready, "failing": failing}


def _pod_exec(substr: str, cmd: list[str], container: str | None = None, pod: str | None = None) -> str:
    """Exec in a pod. Prefers the kubectl binary (reliable); falls back to the K8s stream API.
    If `pod` is given it is used directly (skip name resolution) — for container-precise targeting."""
    pod = pod or pod_name(substr)
    if not pod:
        return f"[no pod '{substr}']"
    if shutil.which("kubectl"):
        return _kubectl(["exec", pod, *(["-c", container] if container else []), "--", *cmd])
    if _kcore:
        try:
            from kubernetes.stream import stream  # type: ignore
            kw = {"command": cmd, "stderr": True, "stdin": False, "stdout": True,
                  "tty": False, "_preload_content": False}
            if container:
                kw["container"] = container
            resp = stream(_kcore.connect_get_namespaced_pod_exec, pod, NS, **kw)
            resp.run_forever(timeout=30)
            out = (resp.read_stdout(timeout=3) or "") + (resp.read_stderr(timeout=3) or "")
            resp.close()
            return out
        except Exception as e:  # noqa: BLE001
            return f"[exec-error] {e}"
    return "[no exec method]"


_WORKLOADS: dict = {"at": 0.0, "names": None}


def deployed(nf: str) -> bool | None:
    """Is the NF deployed here at all — a Deployment / StatefulSet / DaemonSet whose name contains it? None when the
    cluster cannot be read. A site without an NF (five runs the core without the upf-adapter) has no such workload:
    its missing pods are not a fault (2026-10-19: "upf-adapter pod NOT Ready" on five, stuck for 1.6 h)."""
    now = time.time()
    if _WORKLOADS["names"] is None or now - _WORKLOADS["at"] > 60:
        out = _kubectl(["get", "deploy,sts,ds", "-o", "name"])
        if "[stderr]" in out or "[tool-error]" in out:
            return None
        _WORKLOADS.update(at=now, names=[ln.split("/", 1)[-1] for ln in out.split() if "/" in ln])
    return any(nf in n for n in _WORKLOADS["names"])


# the 5G core's network-function types (3GPP TS 23.501 section 6.2, the LMF of TS 23.273, the SenF of TS 23.137): a workload named after
# one is an NF; any other workload in the core's namespace (its database, message bus, the NMS, helpers) supports the
# NFs but is not one (live 2026-11-13: asked "how many NFs run", the agents counted MongoDB and missed NEF and NWDAF)
NF_TYPES = frozenset(("amf", "smf", "upf", "nrf", "ausf", "udm", "udr", "pcf", "nssf", "nef", "nwdaf", "lmf", "senf", "chf",
                      "bsf", "scp", "sepp", "smsf", "n3iwf", "nssaaf", "udsf", "gmlc", "tngf", "twif", "nsacf", "easdf",
                      "mbsmf", "mbsf", "dccf", "adrf", "mfaf", "eir"))


def nf_type(workload: str) -> str:
    """'nwdaf' for a workload named 'nwdaf' (or 'smf-2', a numbered instance); '' for 'mongodb', 'kafka-controller',
    'upf-adapter': not NFs."""
    m = re.fullmatch(r"([a-z0-9]+?)(-\d+)?", str(workload or "").lower())
    return m.group(1) if m and m.group(1) in NF_TYPES else ""


def workloads() -> list[str] | None:
    """The core namespace's Deployments, StatefulSets and DaemonSets by name (read at most once a minute); None when
    the cluster cannot be read."""
    deployed("")
    return _WORKLOADS["names"]


def ready(substr: str) -> bool:
    """Is the NF serving? Every one of its replicas Ready (one replica down is a degraded NF, not a healthy one)."""
    ok, total = readiness(substr)
    return total > 0 and ok == total


def wait_ready(substr: str, timeout_s: int = 120) -> bool:
    end = time.time() + timeout_s
    while time.time() < end:
        if ready(substr):
            return True
        time.sleep(5)
    return False


# --- SENSE ------------------------------------------------------------------ #
def prom_query(promql: str) -> float | None:
    import urllib.parse, urllib.request
    try:
        from TossiANAF_core import target
        url = target.http_url(f"{config.PROM_URL}/api/v1/query?query={urllib.parse.quote(promql)}")
        with urllib.request.urlopen(url, timeout=15) as r:
            res = json.loads(r.read())["data"]["result"]
        return float(res[0]["value"][1]) if res else None
    except Exception as e:  # noqa: BLE001
        log.debug("prom_query failed: %s", e)
        return None


def loki_query(logql: str, limit: int = 200) -> str:
    if not config.LOKI_URL:
        return ""
    import urllib.parse, urllib.request
    try:
        from TossiANAF_core import target
        url = target.http_url(f"{config.LOKI_URL}/loki/api/v1/query_range?limit={limit}"
                              f"&query={urllib.parse.quote(logql)}")
        with urllib.request.urlopen(url, timeout=15) as r:
            data = json.loads(r.read())["data"]["result"]
        lines = [v[1] for stream in data for v in stream.get("values", [])]
        return "\n".join(lines)[-6000:]
    except Exception:  # noqa: BLE001
        return ""


def _pod_log(pod: str, ns: str, **kw) -> str:
    """A pod's log through the API client, as TEXT. The client (36.x) deserialises it as str(bytes) — "b'...\\n...'",
    no real newline — so every grep over it matched the WHOLE log as one line and kept its last 6000 characters (live
    2026-10-14: a DU's F1 Setup refusal, logged at startup, never reached its fact). Read the raw response, decode."""
    r = _kcore.read_namespaced_pod_log(pod, ns, _preload_content=False, **kw)
    return plain((r.data or b"").decode("utf-8", "replace"))


def get_logs(substr: str, since_s: int = 600, grep: str | None = None, tail: int = 400) -> str:
    many = pods_of(substr) if "-" not in substr or substr.count("-") < 2 else []
    if len(many) > 1:                          # a scaled NF: every replica's log, each line tagged with its pod
        return "\n".join(f"[{p}] {ln}" for p in many
                         for ln in get_logs(p, since_s, grep, tail).splitlines() if ln)[-6000:]
    pod = pod_name(substr)
    if not pod:
        return f"[no pod '{substr}']"
    if _kcore:
        try:
            out = _pod_log(pod, NS, since_seconds=since_s, tail_lines=tail)
        except Exception as e:  # noqa: BLE001
            out = f"[tool-error] {e}"
    else:
        out = _kubectl(["logs", pod, f"--since={since_s}s", f"--tail={tail}"])
    if grep:
        rx = re.compile(grep, re.I)
        out = "\n".join(l for l in out.splitlines() if rx.search(l))
    return out[-6000:]


def get_events(grep: str = "Warning|OOMKilled|BackOff|Unhealthy|Failed",
               recent_s: int = 600) -> str:
    """Recent (last recent_s) namespace events matching grep — avoids stale-event false positives."""
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc)
    if _kcore:
        try:
            lines = []
            for e in _kcore.list_namespaced_event(NS).items:
                ts = e.last_timestamp or e.event_time
                if ts and (now - ts).total_seconds() > recent_s:
                    continue
                lines.append(f"{e.last_timestamp}\t{e.type}\t{e.reason}\t"
                             f"{getattr(e.involved_object, 'name', '')}\t{e.message}")
            out = "\n".join(lines)
        except Exception as e:  # noqa: BLE001
            out = f"[tool-error] {e}"
    else:
        out = _kubectl(["get", "events", "--sort-by=.lastTimestamp", "--no-headers"])
    rx = re.compile(grep, re.I)
    return "\n".join(l for l in out.splitlines() if rx.search(l))[-3000:]


# ---- another namespace (a scaled-out UPF runs in its own): read-only, with the observer role bound there -------
def pods_in(ns: str) -> tuple[list[dict], str]:
    """(pods, error) in namespace `ns`: name, phase, ready containers."""
    try:
        if _kapps is not None:
            items = _kcore.list_namespaced_pod(ns).items
            return [{"name": p.metadata.name, "phase": p.status.phase,
                     "ready": [c.name for c in (p.status.container_statuses or []) if c.ready],
                     "containers": [c.name for c in (p.status.container_statuses or [])]} for p in items], ""
        out = subprocess.run(["kubectl", "-n", ns, "get", "pods", "-o", "json"], capture_output=True, text=True,
                             timeout=30)
        if out.returncode:
            return [], out.stderr.strip()[:200]
        return [{"name": p["metadata"]["name"], "phase": p["status"].get("phase"),
                 "ready": [c["name"] for c in p["status"].get("containerStatuses") or [] if c.get("ready")],
                 "containers": [c["name"] for c in p["status"].get("containerStatuses") or []]}
                for p in json.loads(out.stdout).get("items") or []], ""
    except Exception as e:  # noqa: BLE001
        return [], f"{type(e).__name__}: {str(e)[:200]}"


def exec_in(ns: str, pod: str, container: str, cmd: list[str]) -> str:
    """Run a READ command in a pod of namespace `ns` (callers pass read-only commands only). The kubectl binary first,
    like _pod_exec: the stream API raises reading an EMPTY channel once the exec has closed (live 2026-10-15: every
    bessctl in a scaled-out UPF's namespace read "'NoneType' object has no attribute 'decode'" — its BESS unobservable)."""
    try:
        if shutil.which("kubectl") or _kapps is None:
            r = subprocess.run(["kubectl", "-n", ns, "exec", pod, "-c", container, "--", *cmd], capture_output=True,
                               text=True, timeout=30)
            return r.stdout + (f"\n[stderr] {r.stderr.strip()}" if r.returncode else "")
        from kubernetes.stream import stream  # type: ignore
        resp = stream(_kcore.connect_get_namespaced_pod_exec, pod, ns, command=cmd, container=container,
                      stderr=True, stdin=False, stdout=True, tty=False, _preload_content=False)
        resp.run_forever(timeout=30)
        out = ""
        for read in (resp.read_stdout, resp.read_stderr):
            try:
                out += read(timeout=3) or ""
            except Exception:  # noqa: BLE001 — an empty channel of a closed exec
                pass
        resp.close()
        return out
    except Exception as e:  # noqa: BLE001
        return f"[exec-error] {type(e).__name__}: {str(e)[:200]}"


def logs_in(ns: str, pod: str, container: str, tail: int = 400) -> str:
    try:
        if _kapps is not None:
            return _pod_log(pod, ns, container=container, tail_lines=tail)
        r = subprocess.run(["kubectl", "-n", ns, "logs", pod, "-c", container, f"--tail={tail}"], capture_output=True,
                           text=True, timeout=30)
        return r.stdout if not r.returncode else f"[tool-error] {r.stderr.strip()[:200]}"
    except Exception as e:  # noqa: BLE001
        return f"[tool-error] {type(e).__name__}: {str(e)[:200]}"


def configmap_data(name: str) -> dict | None:
    """One ConfigMap's data in the core namespace (read-only); None when it cannot be read."""
    try:
        if _kapps is not None:
            return dict(_kcore.read_namespaced_config_map(name, NS).data or {})
    except Exception:  # noqa: BLE001
        return None
    out = _kubectl(["get", "configmap", name, "-o", "json"])
    try:
        return dict(json.loads(out).get("data") or {})
    except ValueError:
        return None


def mongo_eval(js: str) -> str:
    return _pod_exec("mongodb", ["mongosh", "--quiet", "--eval", js])


def bessctl(cmd: str, upf_substr: str = "upf") -> str:
    """Run `bessctl <cmd>` inside the UPF DATAPATH pod (the one that actually has the `bessd`
    container — upf-0, not the upf-adapter PFCP bridge)."""
    bp = pod_with_container("bessd", upf_substr) or pod_with_container("bessd")
    if not bp:
        return "[no pod with a bessd container]"
    return _pod_exec(upf_substr, ["bessctl", *cmd.split()], container="bessd", pod=bp)


def host_exec(cmd: str) -> str:
    """Run a command on the node (datapath ops). Uses SSH if AGENT_HOST_SSH set, else local. An instance bound to
    another server (TOSSIANAF_HOST_SERVER) runs it on THAT server, as its own probes do (live 2026-10-22: three's executor
    ran the 'host' primitive inside its pod on the TossiANAF host — diagnosis could look at three but never act on it)."""
    from TossiANAF_core import target
    if not config.HOST_SSH:
        # on the node itself (nsenter into its PID 1), as the agent's own host probes run — never this container's
        # shell, which has no iproute2 (live 2026-10-30: the model's `ip neigh show` on the host, 4 tries, "ip: command
        # not found", while the stale neighbour it was meant to look at broke the uplink)
        from TossiANAF_core import node_tools
        out = node_tools.node_exec(cmd, timeout=30)
        no_host = out.startswith("[node-exec-error]") or "nsenter:" in out.split("[stderr]", 1)[-1][:300]
        if not no_host:
            return out
        if target.HOST_SERVER:
            return f"[tool-error] {out}"
    full = (["ssh", "-o", "BatchMode=yes", config.HOST_SSH, cmd] if config.HOST_SSH
            else ["bash", "-lc", cmd])                 # no host access from this pod: its own shell
    try:
        r = subprocess.run(full, capture_output=True, text=True, timeout=30)
        return r.stdout if r.returncode == 0 else f"{r.stdout}\n[stderr] {r.stderr.strip()}"
    except Exception as e:  # noqa: BLE001
        return f"[tool-error] {e}"


# --- ACT (audited) ---------------------------------------------------------- #
def _audit(action: str, target: str, authorized: bool, dry_run: bool, detail: str) -> None:
    rec = {"ts": int(time.time()), "action": action, "target": target, "ns": NS,
           "authorized": authorized, "dry_run": dry_run, "detail": detail[:400]}
    try:
        os.makedirs(os.path.dirname(config.AUDIT_LOG), exist_ok=True)
        with open(config.AUDIT_LOG, "a") as f:
            f.write(json.dumps(rec) + "\n")
    except Exception:  # noqa: BLE001
        log.info("AUDIT %s", rec)


def delete_pod(substr: str, *, authorized: bool, dry_run: bool, container: str | None = None,
               force: bool = False) -> ActionResult:
    # container-aware: to restart a STUCK datapath pod (upf-0 Pending) we must target the pod that
    # owns `container` (bessd) in ANY phase — not the fuzzy Running-biased name match (upf-adapter).
    # force=True adds --grace-period=0 --force to evict a pod wedged in Terminating (a graceful
    # delete is a no-op on an already-terminating pod; force is the escalation).
    pod = (pod_with_container(container, substr) if container else None) or pod_name(substr)
    if not pod:
        return ActionResult(False, f"no pod '{substr}'", dry_run)
    if not authorized:
        _audit("delete_pod", pod, False, dry_run, "BLOCKED")
        return ActionResult(False, f"BLOCKED (authz) delete {pod}", dry_run)
    if dry_run:
        _audit("delete_pod", pod, True, True, "dry-run")
        return ActionResult(True, f"[dry-run] {'force-' if force else ''}delete pod {pod}", True)
    if force:
        detail = _kubectl(["delete", "pod", pod, "--grace-period=0", "--force"])
        ok = "deleted" in detail or "force deleted" in detail
    elif _kcore:
        try:
            _kcore.delete_namespaced_pod(pod, NS); detail, ok = f"deleted {pod}", True
        except Exception as e:  # noqa: BLE001
            detail, ok = f"delete failed: {e}", False
    else:
        detail = _kubectl(["delete", "pod", pod]); ok = "deleted" in detail
    _audit("delete_pod", pod, True, False, detail)
    return ActionResult(ok, detail, False)


def rollout_restart(deploy: str, *, authorized: bool, dry_run: bool) -> ActionResult:
    if not authorized:
        return ActionResult(False, f"BLOCKED (authz) rollout {deploy}", dry_run)
    if dry_run:
        return ActionResult(True, f"[dry-run] rollout restart deploy/{deploy}", True)
    detail = _kubectl(["rollout", "restart", f"deploy/{deploy}"])
    _audit("rollout_restart", deploy, True, False, detail)
    return ActionResult("restarted" in detail or "rolled" in detail, detail, False)


def consumers_of_configmap(name: str) -> list[str]:
    """The Deployments (in this agent's namespace) whose pods mount ConfigMap `name`, plus their radio peers (annotation
    <label domain>/radio-peers: a ZeroMQ DU and its soft UE restart together)."""
    try:
        items = json.loads(_kubectl(["get", "deploy", "-o", "json"]) or "{}").get("items") or []
    except ValueError:
        return []
    out: list[str] = []
    for d in items:
        vols = ((d.get("spec") or {}).get("template") or {}).get("spec", {}).get("volumes") or []
        names = {((v.get("configMap") or {}).get("name")) for v in vols}
        names |= {((src.get("configMap") or {}).get("name")) for v in vols
                  for src in ((v.get("projected") or {}).get("sources") or [])}
        if name in names:
            n = d["metadata"]["name"]
            out.append(n)
            peers = ((d["metadata"].get("annotations") or {}).get(LABEL + "radio-peers") or "")
            out += [p.strip() for p in peers.split(",") if p.strip()]
    return list(dict.fromkeys(out))


_HELM_CM: dict[str, tuple[float, str | None]] = {}


def helm_release_of_configmap(name: str) -> str | None:
    """The Helm release a ConfigMap belongs to (label managed-by=Helm + meta.helm.sh/release-name), else None."""
    import time as _t
    hit = _HELM_CM.get(name)
    if hit and _t.time() - hit[0] < 60:
        return hit[1]
    try:
        meta = json.loads(_kubectl(["get", "configmap", name, "-o", "json"]) or "{}").get("metadata") or {}
    except ValueError:
        return None
    rel = None
    if (meta.get("labels") or {}).get("app.kubernetes.io/managed-by") == "Helm":
        rel = (meta.get("annotations") or {}).get("meta.helm.sh/release-name") or "?"
    _HELM_CM[name] = (_t.time(), rel)
    return rel


def _helm_refusal(name: str) -> str | None:
    """A Helm release's ConfigMap is the operator's intended configuration: it changes only through the Change Engine
    (an intent -> plan -> helm upgrade), never by a direct patch (live 2026-10-21: the DU agent patched band 78 -> 3
    into the 7.2 release's ConfigMap, 'reverting' the operator's change to an older config, and the DU crash-looped)."""
    rel = helm_release_of_configmap(name)
    if rel:
        return (f"REFUSED: ConfigMap {name} belongs to Helm release {rel} — the operator's intended configuration; it "
                "changes only through the Change Engine (an intent), never by a direct patch")
    return None


def patch_config_key(name: str, key: str, path: str, value, *, authorized: bool, dry_run: bool) -> ActionResult:
    """Set ONE key (dotted path, list items by index) of the YAML file `key` in ConfigMap `name`; the undo puts the
    previous value back (a key that did not exist is removed again)."""
    import yaml
    if not authorized:
        return ActionResult(False, f"BLOCKED (authz) patch cm/{name}", dry_run)
    why = _helm_refusal(name)
    if why:
        return ActionResult(False, why, dry_run)
    data = configmap_data(name)
    if not data or key not in data:
        return ActionResult(False, f"ConfigMap {name} has no file {key!r} (files: {sorted(data or {})})", dry_run)
    try:
        doc = yaml.safe_load(data[key]) or {}
        new = yaml.safe_load(value) if isinstance(value, str) else value
    except Exception as e:  # noqa: BLE001
        return ActionResult(False, f"cannot parse {name}/{key} or the value: {e}", dry_run)
    parts, d = path.split("."), doc
    try:
        for p in parts[:-1]:                 # every level but the last must exist: a mistyped path adds nothing
            d = d[int(p)] if isinstance(d, list) else d[p]
        last = parts[-1]
        old = (d[int(last)] if isinstance(d, list) else d.get(last, "__ABSENT__"))
    except (IndexError, KeyError, ValueError, TypeError, AttributeError) as e:
        return ActionResult(False, f"{path} does not address a key in {name}/{key}: {e}", dry_run)
    if old == new:
        return ActionResult(True, f"{name}/{key} {path} is already {new!r}", dry_run, noop=True)
    if isinstance(d, list):
        d[int(last)] = new
    else:
        d[last] = new
    undo = {"action": "patch-config", "args": {"configmap": name, "key": key, "path": path,
                                               "value": json.dumps(old) if old != "__ABSENT__" else "null"}}
    if dry_run:
        return ActionResult(True, f"[dry-run] {name}/{key} {path}: {old!r} -> {new!r}", True, undo=undo)
    patch = json.dumps({"data": {key: yaml.safe_dump(doc, sort_keys=False)}})
    detail = _kubectl(["patch", "configmap", name, "--type=merge", "-p", patch])
    _audit("patch_configmap", name, True, False, f"{key} {path}: {old!r} -> {new!r}: {detail}")
    return ActionResult("patched" in detail, f"{name}/{key} {path}: {old!r} -> {new!r} ({detail.strip()[:120]})", False,
                        undo=undo)


def patch_configmap(name: str, data: dict, *, authorized: bool, dry_run: bool) -> ActionResult:
    if not authorized:
        return ActionResult(False, f"BLOCKED (authz) patch cm/{name}", dry_run)
    why = _helm_refusal(name)
    if why:
        return ActionResult(False, why, dry_run)
    patch = json.dumps({"data": data})
    if dry_run:
        return ActionResult(True, f"[dry-run] patch cm/{name} {patch}", True)
    detail = _kubectl(["patch", "configmap", name, "--type=merge", "-p", patch])
    _audit("patch_configmap", name, True, False, detail)
    return ActionResult("patched" in detail, detail, False)
