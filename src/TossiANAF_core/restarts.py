# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
restarts.py — NF instance churn as facts, for any agent: a container that crashed (with the crash line from
its previous log) and a deployment that keeps rolling out new pods. "Running" hides both; a restarted
container lost its in-memory state (bessd: every rule table; an adapter: its PFCP association).
"""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from TossiANAF_core import tools
from TossiANAF_core.model import fact

RESTART_RECENT_S = 240               # a container that restarted is a FAULT only this long after its last exit — enough
#                                      to be the root while its cascade is diagnosed+healed, but not so long that a
#                                      transient restart that recovered in seconds keeps the portal "Degraded" for 15
#                                      min after the service is back (operator 2026-10-01). A crash-LOOP keeps resetting
#                                      this window (each new restart), so loops still stay failing; only a one-off clears.
ROLLOUT_WINDOW_S = 3600
ROLLOUT_FLAP = 3                    # this many new pods of one deployment in the window = flapping
_CRASH = re.compile(r"F\d{4} \d\d:\d\d:\d\d\.\d+ .*|Signal: .*|Check failed.*|^panic: .*|^fatal error: .*|"
                    r"\[signal SIG\w+.*", re.M)
_HASH = re.compile(r"-[a-z0-9]{8,10}-[a-z0-9]{5}$")
_FRAME0 = re.compile(r"^(?:\S+Z )?\(0\): [^\s(]*\((_Z\w+)", re.M)   # backtrace frame 0: module(_Zsymbol+0x..)
_crash_cache: dict[tuple, list[str]] = {}


def go_frame(log: str) -> str:
    """First application frame of the goroutine that panicked: 'pkg.Func (file.go:123)'."""
    m = re.search(r"goroutine \d+ .*\[running\]:\n(.*?)(?:\n\n|\Z)", log or "", re.S)
    if not m:
        return ""
    lines = m.group(1).splitlines()
    for i, ln in enumerate(lines):
        fn = ln.strip()
        if fn and not fn.startswith(("runtime.", "panic(", "/")) and "(" in fn and not ln.startswith("\t"):
            loc = re.search(r"([\w.-]+\.go:\d+)", lines[i + 1]) if i + 1 < len(lines) else None
            return f"{fn.split('(')[0]}" + (f" ({loc.group(1)})" if loc else "")
    return ""


def _demangle(sym: str) -> str:
    """Itanium C++ nested name -> A::B (enough to name the crashing function; no c++filt in the image)."""
    m = re.match(r"_ZN?K?(.*)", sym)
    if not m or not sym.startswith("_Z"):
        return sym
    s, parts = m.group(1), []
    while s and s[0].isdigit():
        n = re.match(r"\d+", s).group()
        parts.append(s[len(n):len(n) + int(n)])
        s = s[len(n) + int(n):]
    return "::".join(parts) or sym


def checks_clean(s: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", s or "")


def _epoch(ts: str) -> float | None:
    try:
        return dt.datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def container_facts(pods: list[dict], owner: str, name_of=None, include_stable: bool = False) -> list[dict]:
    """restart:<name> for every container that has restarted: FAIL if the last exit was within
    RESTART_RECENT_S (its state was just lost), ok otherwise. name_of(pod, container) -> fact name."""
    out, now = [], time.time()
    base = (lambda pod, c: name_of(pod, c)) if name_of else (lambda pod, c: f"{_HASH.sub('', pod)}/{c}")
    owners: dict[str, set] = {}
    for p in pods:                              # replicas of one Deployment share a name: each gets its pod's suffix
        for c in (p.get("status") or {}).get("containerStatuses") or []:
            owners.setdefault(base(p["metadata"]["name"], c["name"]), set()).add(p["metadata"]["name"])

    def _name(pod: str, c: str) -> str:
        b = base(pod, c)
        return f"{b}@{pod.rsplit('-', 1)[-1]}" if len(owners.get(b, ())) > 1 else b

    for p in pods:
        pod = p["metadata"]["name"]
        for c in (p.get("status") or {}).get("containerStatuses") or []:
            if not c.get("restartCount"):
                if include_stable:              # "never restarted" is evidence too (rules out a crash there)
                    name = _name(pod, c["name"])
                    out.append(fact(f"restart:{name}", True, owner, f"{c['name']} in {pod} has never restarted "
                                    f"(running since {((c.get('state') or {}).get('running') or {}).get('startedAt')})",
                                    source="k8s container status", scope=f"{pod}/{c['name']}", pod=pod))
                continue
            last = (c.get("lastState") or {}).get("terminated") or {}
            fin = _epoch(last.get("finishedAt", ""))
            recent = fin is not None and now - fin <= RESTART_RECENT_S
            # the crash line stays part of the fact until the next restart: diagnosis needs the WHY later
            key = (pod, p["metadata"].get("uid"), c["name"], c["restartCount"], last.get("finishedAt"))
            if key not in _crash_cache:
                # the WHOLE previous log: a Go panic is followed by thousands of goroutine lines (live: the AMF
                # panic was 3,134 lines from the end, outside a 3,000-line tail)
                prev = tools._kubectl(["logs", pod, "-c", c["name"], "--previous"], timeout=90)
                if "[tool-error]" in prev or "[stderr]" in prev:
                    crash = None                        # could not read: try again next cycle
                else:
                    crash = [m.group(0).strip()[:160] for m in _CRASH.finditer(prev)][:3]
                    f0 = _FRAME0.search(checks_clean(prev))
                    if f0:
                        crash.append(f"crashed in {_demangle(f0.group(1))}")
                    go = go_frame(prev)
                    if go:
                        crash.append(f"crashed in {go}")
                    _crash_cache[key] = crash
            else:
                crash = _crash_cache[key]
            name = _name(pod, c["name"])
            out.append(fact(f"restart:{name}", None if fin is None else not recent, owner,
                            f"{c['name']} in {pod} restarted {c['restartCount']}x; last exit {last.get('reason')} "
                            f"code {last.get('exitCode')} at {last.get('finishedAt')}, running again since "
                            f"{((c.get('state') or {}).get('running') or {}).get('startedAt')}"
                            + (f"; crash: {crash}" if crash else ""),
                            source="k8s container status + previous log", scope=f"{pod}/{c['name']}",
                            finished_at=fin, started_at=((c.get("state") or {}).get("running") or {}).get("startedAt"),
                            pod=pod))
    return out


def rollout_facts(replicasets: list[dict], owner: str, deployments: set[str] | None = None) -> list[dict]:
    """rollouts:<deployment> when a deployment created new pods (ReplicaSets) in the last hour: FAIL when it
    flaps (ROLLOUT_FLAP or more) — every new pod of e.g. the upf-adapter is a new PFCP peer for the UPF."""
    by: dict[str, list[float]] = {}
    now = time.time()
    for rs in replicasets:
        own = next((o["name"] for o in rs["metadata"].get("ownerReferences") or [] if o.get("kind") == "Deployment"), None)
        t = _epoch(rs["metadata"].get("creationTimestamp", ""))
        if own and t and now - t <= ROLLOUT_WINDOW_S and (deployments is None or own in deployments):
            by.setdefault(own, []).append(t)
    out = []
    for d, ts in sorted(by.items()):
        ts.sort()
        hm = [time.strftime("%H:%M", time.gmtime(t)) for t in ts]
        out.append(fact(f"rollouts:{d}", len(ts) < ROLLOUT_FLAP, owner,
                        f"{len(ts)} new pod generation(s) of {d} in the last hour at {hm}"
                        + (" — FLAPPING: something keeps restarting it" if len(ts) >= ROLLOUT_FLAP else ""),
                        source="k8s ReplicaSets", scope=f"deployment {d}, last 60 min", last_at=ts[-1]))
    return out


def fetch(kind: str) -> list[dict]:
    try:
        return json.loads(tools._kubectl(["get", kind, "-o", "json"]) or "{}").get("items") or []
    except ValueError:
        return []
