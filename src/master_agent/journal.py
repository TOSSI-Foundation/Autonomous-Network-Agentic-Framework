# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
journal.py — the master's CHANGE JOURNAL and the CORRELATOR over it.

Every change any agent makes (a repair, an operator intent's change, an approved action, an NF instance added or
removed) is reported here with what it TOUCHED. When a fault begins shortly after a change that touched the same
part of the core, the master relates the two — "this began 40 s after the scale-out that re-provisioned the SMF" —
and hands that to the agent investigating it as evidence, not as a conclusion (2026-09-28: the NRF's dead
subscriptions surfaced the second a scale-out pushed new config; the SMF kept heartbeating a removed UPF right after
a scale-in; both were investigated blind, as if nothing had changed).
"""
from __future__ import annotations

import json
import os
import threading
import time

KEEP_S = 86400
MAX_CHANGES = 500
BEFORE_S = int(os.getenv("TOSSIANAF_CORRELATE_BEFORE_S", "900"))   # a fault may show up to 15 min after the change
AFTER_S = int(os.getenv("TOSSIANAF_CORRELATE_AFTER_S", "300"))     # a long change (a scale-out) is recorded at its end
CP_NFS = {"amf", "smf", "nrf", "ausf", "udm", "udr", "pcf", "nssf", "webui", "simapp"}
_NFS = ("upf-adapter", "amf", "smf", "nrf", "ausf", "udm", "udr", "pcf", "nssf", "webui", "simapp", "mongodb", "upf")

_LOCK = threading.Lock()
_STATE: dict = {"changes": [], "seq": 0}
_LOADED = {"done": False}


def _path() -> str:
    from TossiANAF_core import config
    return os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", "changes.json")


def _load() -> None:
    if _LOADED["done"]:
        return
    _LOADED["done"] = True
    try:
        with open(_path()) as fh:
            _STATE.update(json.load(fh))
    except (OSError, ValueError):
        pass


def _save() -> None:
    tmp = f"{_path()}.tmp"
    try:
        with open(tmp, "w") as fh:
            json.dump(_STATE, fh, default=str)
        os.replace(tmp, _path())
    except OSError:
        pass


def record(p: dict) -> dict:
    """One change, as the agent that made it reported it."""
    with _LOCK:
        _load()
        _STATE["seq"] += 1
        c = {"id": f"C{_STATE['seq']:04d}", "ts": float(p.get("ts") or time.time()), "by": str(p.get("by") or "?"),
             "action": str(p.get("action") or "?"), "target": str(p.get("target") or ""),
             "fault": str(p.get("fault") or ""), "touches": sorted({str(t) for t in p.get("touches") or []}),
             "detail": str(p.get("detail") or "")[:300], "args": p.get("args") or {}, "undo": p.get("undo")}
        now = time.time()
        _STATE["changes"] = [x for x in _STATE["changes"] if now - float(x["ts"]) <= KEEP_S][-(MAX_CHANGES - 1):] + [c]
        _save()
        return c


def recent(window_s: float = KEEP_S) -> list[dict]:
    with _LOCK:
        _load()
        now = time.time()
        return [dict(c) for c in _STATE["changes"] if now - float(c["ts"]) <= window_s]


def snapshot(limit: int = 50) -> dict:
    return {"changes": list(reversed(recent()))[:limit]}


def area(fact: dict) -> set[str]:
    """Which NFs / parts of the core a failing fact is about (from its id, owner and what it names)."""
    fid = str(fact.get("id") or "")
    head, _, rest = fid.partition(":")
    out: set[str] = set()
    name = rest.split("/")[0].split(":")[0].lower()
    if head in ("log", "sbi", "nf-ready", "nrf-heartbeat", "restart", "rollouts", "kpi"):
        out |= {n for n in _NFS if name == n or name.startswith(n + "-") or name.startswith(n + "_")}
    if fid.startswith(("bess", "upf-", "routectl", "hop:", "host-", "l2-")) or fact.get("owner") == "upf":
        out.add("upf")
    if fid.startswith(("n4-", "pfcp")):
        out |= {"upf", "smf"}
    if fid == "sbi-dead-peer":
        out |= {"nrf", *[str(c) for c in fact.get("callers") or []]}
    if fid.startswith(("subscriber:", "ue:", "ue-journey:", "ue-service:", "pdu:", "smf-sessions", "ue-ip-pool")):
        out |= {"amf", "smf", "udr", "udm", "ausf"}
    if fid.startswith(("node:", "pods-not")):
        out |= {"node", "host"}
    if not out and fact.get("owner") == "cp":
        out = set(CP_NFS)
    return out


def overlaps(touches: list[str] | set[str], fault_area: set[str]) -> bool:
    t = set(touches)
    if t & fault_area:
        return True
    if "cp-config" in t and fault_area & CP_NFS:          # a provisioning push re-provisions every CP NF
        return True
    if t & {"host", "node"} and fault_area & {"upf", "host", "node"}:
        return True
    return "data" in t and bool(fault_area & CP_NFS)


def onset_of(fact: dict) -> float:
    return float(fact.get("finished_at") or fact.get("first_failed_at") or fact.get("since") or time.time())


def related(fact: dict, onset: float | None = None) -> list[dict]:
    """Changes that touched the part of the core this fault is about and happened shortly before it began."""
    onset = onset if onset is not None else onset_of(fact)
    fa = area(fact)
    out = []
    for c in recent(BEFORE_S + AFTER_S + 3600):
        dt = onset - float(c["ts"])
        if -AFTER_S <= dt <= BEFORE_S and overlaps(c["touches"], fa):
            out.append({**{k: c[k] for k in ("id", "by", "action", "target", "touches", "detail", "undo")},
                        "at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(c["ts"])),
                        "seconds_before_fault": int(dt)})
    return sorted(out, key=lambda x: abs(x["seconds_before_fault"]))[:5]


def describe(r: dict) -> str:
    when = (f"{r['seconds_before_fault']} s before this fault began" if r["seconds_before_fault"] >= 0 else
            f"while this fault was starting (it finished {-r['seconds_before_fault']} s after the onset)")
    return (f"change {r['id']} at {r['at']} by {r['by']}: {r['action']} {r['target']} — touched "
            f"{', '.join(r['touches']) or '?'}; {r['detail'][:160]} — {when}")
