# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
known_good.py — the master remembers every stack combination that DELIVERED service (operator 2026-10-21: "does TossiANAF
save our current stack env after seeing internet working? not as the only env where it runs, but: at one time our stack
had these things and it worked").

Each judge cycle the master asks service_truth whether a UE is registered, has a PDU session and moves data both ways.
Once that has held for KNOWN_GOOD_AFTER_S, every server's executor reports what it runs (skill stack-state: Helm
releases + values digest, VFs, PTP, NIC addresses) and the master records it as a known-good stack. A different
combination that also serves is another record — many environments can be known-good. A record is refreshed (last_seen,
times) while it keeps serving. Read-only towards the network: this module never changes anything.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

from TossiANAF_core import service_truth

KNOWN_GOOD_AFTER_S = int(os.getenv("TOSSIANAF_KNOWN_GOOD_AFTER_S", "300"))
REFRESH_S = int(os.getenv("TOSSIANAF_KNOWN_GOOD_REFRESH_S", "1800"))
KEEP = int(os.getenv("TOSSIANAF_KNOWN_GOOD_KEEP", "20"))

_LOCK = threading.Lock()
_NOW: dict = {"serving": False, "evidence": "", "since": None, "checked": None}
_BUSY = {"on": False}


_ST: dict = {}


def _store():
    if "s" not in _ST:
        from TossiANAF_core.state import PersistentRecords
        _ST["s"] = PersistentRecords("known-good")
    return _ST["s"]


def fresh_facts(store: dict, now: float, stale_s: float = 180) -> list[dict]:
    out: dict[str, dict] = {}
    for rec in store.values():
        if now - float(rec.get("ts") or 0) > stale_s:
            continue
        for f in rec.get("facts") or []:
            if isinstance(f, dict) and f.get("id") and (f["id"] not in out or
                                                        f.get("collected_at", 0) > out[f["id"]].get("collected_at", 0)):
                out[f["id"]] = f
    return list(out.values())


def fingerprint(servers: dict) -> str:
    """What makes a stack combination: per server, each release (chart, values digest) and each PF's VFs."""
    key = {srv: {"releases": sorted((r.get("name"), r.get("chart"), r.get("values_digest"))
                                    for r in (st.get("releases") or [])),
                 "vfs": sorted((v.get("pf"), json.dumps(v.get("vfs"), sort_keys=True)) for v in (st.get("vfs") or [])),
                 "ptp": bool(st.get("ptp"))}
           for srv, st in sorted(servers.items())}
    return hashlib.sha256(json.dumps(key, sort_keys=True, default=str).encode()).hexdigest()[:16]


def observe(facts: list[dict], collect=None, now: float | None = None) -> dict:
    """One judge cycle: update 'serving now'; record the stack once it has served long enough. `collect()` returns
    {server: stack-state} (default: ask every executor)."""
    now = now or time.time()
    ok, ev = service_truth.serving(facts)
    with _LOCK:
        if ok:
            _NOW["last_served"] = now                 # a server's restart is held to serving again only if it served
        if ok and not _NOW["serving"]:
            _NOW.update(serving=True, since=now)
        elif not ok:
            _NOW.update(serving=False, since=None)
        _NOW.update(evidence=ev, checked=now)
        last = _NOW.get("recorded_at") or 0
        # after a master restart, a stack recorded within the hour that serves again is refreshed at once (a deploy of
        # the agents must not hold the boot-persistence back another 5 minutes)
        recent = (not last and ok and any(now - float((_store().get(k) or {}).get("last_seen") or 0) < 3600
                                          for k in list(_store().keys())))
        due = ok and (now - float(_NOW["since"] or now) >= KNOWN_GOOD_AFTER_S or recent) and not _BUSY["on"]
        due = due and now - last >= REFRESH_S
        if due:
            _BUSY["on"] = True
    if due:
        threading.Thread(target=_record, args=(ev, collect, now), daemon=True, name="known-good").start()
    return dict(_NOW)


def _collect_all() -> dict:
    from master_agent import supervisor
    from TossiANAF_core import psop_driver
    inst = supervisor.instances()
    out = {}
    for exe in sorted(supervisor.executors()):
        r = psop_driver.call(exe, "stack-state", {}, timeout_s=120) or {}
        if r.get("state"):
            out[(inst.get(exe) or {}).get("server") or exe] = r["state"]
    return out


def _record(evidence: str, collect, now: float) -> None:
    try:
        servers = (collect or _collect_all)()
        if not servers:
            return
        fp = fingerprint(servers)
        st = _store()
        rec = st.get(fp) or {"fingerprint": fp, "first_seen": now, "times": 0}
        rec.update(last_seen=now, times=int(rec.get("times") or 0) + 1, evidence=evidence, servers=servers)
        st[fp] = rec
        keys = sorted(st.keys(), key=lambda k: float((st.get(k) or {}).get("last_seen") or 0))
        for k in keys[:-KEEP]:
            st.pop(k, None)
        with _LOCK:
            _NOW["recorded_at"] = now
            _NOW["last_record"] = fp
        if collect is None:                       # the live stack is known-good: make its host side survive a reboot
            persisted = _persist_all()
            if persisted:
                rec["persisted"] = persisted
                st[fp] = rec
        try:
            from master_agent.status_api import record_activity
            record_activity("known-good", "master", f"stack {fp} delivers service ({evidence[:120]}) — recorded "
                                                    f"({rec['times']}x since {time.strftime('%m-%d %H:%M', time.gmtime(rec['first_seen']))} UTC)")
        except Exception:  # noqa: BLE001
            pass
    finally:
        _BUSY["on"] = False


def _persist_all() -> dict:
    """Each executor makes its LIVE host side boot-persistent (VF units from the live VFs, PTP as boot services)."""
    from master_agent import supervisor
    from TossiANAF_core import psop_driver
    inst = supervisor.instances()
    out = {}
    for exe in sorted(supervisor.executors()):
        r = psop_driver.call(exe, "persist-known-good", {}, timeout_s=120) or {}
        out[(inst.get(exe) or {}).get("server") or exe] = r.get("done") or [r.get("error") or "no answer"]
    try:
        from master_agent.status_api import record_activity
        record_activity("known-good", "master", "host side made boot-persistent: " + "; ".join(
            f"{s}: {', '.join(v)[:160]}" for s, v in out.items())[:400])
    except Exception:  # noqa: BLE001
        pass
    return out


def now_view() -> dict:
    with _LOCK:
        return dict(_NOW)


def listing(full: bool = False) -> list[dict]:
    st = _store()
    rows = sorted((st.get(k) or {} for k in st.keys()), key=lambda r: -float(r.get("last_seen") or 0))
    if full:
        return rows
    return [{k: r.get(k) for k in ("fingerprint", "first_seen", "last_seen", "times", "evidence")} |
            {"servers": {s: {"releases": [(x.get("name"), x.get("chart"), x.get("revision")) for x in v.get("releases") or []],
                             "vfs": [(x.get("pf"), [y.get("mac") for y in x.get("vfs") or []]) for x in v.get("vfs") or []],
                             "ptp": [p.get("cmd", "")[:80] for p in v.get("ptp") or []]}
                         for s, v in (r.get("servers") or {}).items()}} for r in rows]


def server_state(server: str) -> dict | None:
    """The newest known-good record's full state of one server (what its executor restores after a reboot)."""
    for r in listing(full=True):
        st = (r.get("servers") or {}).get(server)
        if st:
            return {**st, "fingerprint": r.get("fingerprint"), "recorded": r.get("last_seen")}
    return None


def last_known_good() -> dict | None:
    rows = listing(full=True)
    return rows[0] if rows else None
