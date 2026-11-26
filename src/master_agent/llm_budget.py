# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
llm_budget.py — the master owns the shared model's budget for BACKGROUND investigations (the design fault of
2026-09-28: every agent decided on its own when to investigate, every 2 minutes, with both models — they held all
four slots of the one model server while nobody was using the system, the operator's intent timed out in the
planner, and two agents investigated the same fault).

  ONE PER FAULT     a root fault is investigated by ONE agent at a time, system-wide; any other agent that sees it
                    waits and reuses that diagnosis (published to the master) instead of spending the model on it.
  REAL FAULTS PARALLEL
                    faults that break something (live gNB/UE, a core function, a new fault) investigate CONCURRENTLY,
                    up to MAX_TOTAL — a UE outage with several faults is diagnosed fast, not one-at-a-time over half
                    an hour (the operator, 2026-10-01). Among them the most urgent takes a free slot first.
  HEADROOM KEPT     MAX_TOTAL is below the model server's slot count, so the rest stay FREE for the operator's
                    intents, the Orchestration Center's planner and a repair in flight (keep the model free for
                    other / important work).
  BACKGROUND SERIAL log anomalies / post-mortems / warning patterns run one-at-a-time (MAX_GENERAL) and give up the
                    model the moment a real fault waits — a flood of warnings can't crowd out a real fault.
  NEVER STUCK       a permit expires after TTL_S (its agent died or hung); a waiter that stopped asking is forgotten.

Operator work (intent steps, changes, answers) never needs a permit: it runs in its own lane (config.operator_lane).
"""
from __future__ import annotations

import os
import threading
import time

# The shared model server has ~4 slots. MAX_TOTAL caps all investigations together and stays below that, so the
# operator's intents / a repair in flight always find a free slot. Real faults (live/core/new) fill these in
# priority order and so run in parallel; MAX_GENERAL limits background anomalies to a trickle.
MAX_TOTAL = int(os.getenv("TOSSIANAF_MAX_INVESTIGATIONS", "3"))            # all investigations at once (model headroom)
MAX_GENERAL = int(os.getenv("TOSSIANAF_MAX_GENERAL_INVESTIGATIONS", "1"))  # background / log anomalies: one at a time
LIVE, BACKGROUND, IDLE = 4, 0, -1        # LIVE: live gNB/UE; BACKGROUND: error anomalies / post-mortems; IDLE: warn
LIVE_MAX = 7                             # live severity: more live UE facts broken -> higher, up to this
TTL_S = int(os.getenv("TOSSIANAF_INVESTIGATION_TTL_S", "720"))      # the investigation budget (480 s) + margin
WAIT_S = int(os.getenv("TOSSIANAF_INVESTIGATION_WAIT_S", "240"))    # a waiter re-asks every perception cycle

_LOCK = threading.Lock()
_ACTIVE: dict[str, dict] = {}        # root -> {holder, fault, priority, since}
_WAITING: dict[tuple, dict] = {}     # (holder, root) -> {priority, since, seen}
_ATTRIBUTED: dict[tuple, dict] = {}  # (holder, root) -> {by, owners, first, last, asks}: refused as a consequence

_real = lambda p: p > BACKGROUND     # a real fault (worth parallel model time), vs a background anomaly   # noqa: E731


def _expire(now: float) -> None:
    for r in [r for r, a in _ACTIVE.items() if now - a["since"] > TTL_S]:
        _ACTIVE.pop(r, None)
    for k in [k for k, w in _WAITING.items() if now - w["seen"] > WAIT_S]:
        _WAITING.pop(k, None)
    for k in [k for k, a in _ATTRIBUTED.items() if now - a["last"] > WAIT_S]:
        _ATTRIBUTED.pop(k, None)


def snapshot() -> dict:
    now = time.time()
    with _LOCK:
        _expire(now)
        return {"max": MAX_TOTAL, "max_general": MAX_GENERAL, "model_slots": pool_snapshot(),
                "running": [{"root": r, **a, "for_s": int(now - a["since"])} for r, a in _ACTIVE.items()],
                "live_running": sum(1 for a in _ACTIVE.values() if a["priority"] >= LIVE),
                "waiting": [{"holder": h, "root": r, "priority": w["priority"], "for_s": int(now - w["since"])}
                            for (h, r), w in sorted(_WAITING.items(), key=lambda kv: (-kv[1]["priority"],
                                                                                         kv[1]["since"]))],
                # symptoms whose cause is another failing root: no model time, the cause's owner heals it
                "attributed": [{"holder": h, "root": r, "by": a["by"], "owners": a["owners"], "asks": a["asks"],
                                "for_s": int(now - a["first"])} for (h, r), a in _ATTRIBUTED.items()]}


def attributed(params: dict, ups: list[dict]) -> dict:
    """Refuse model time to a root that follows from another failing root (`ups`, from causality over every agent's
    facts) — counted, so how much was saved is visible."""
    holder, root, now = str(params.get("holder") or ""), str(params.get("root") or ""), time.time()
    by = [u["id"] for u in ups]
    owners = sorted({str(u.get("owner")) for u in ups})
    with _LOCK:
        _WAITING.pop((holder, root), None)
        a = _ATTRIBUTED.setdefault((holder, root), {"first": now, "asks": 0})
        a.update(by=by, owners=owners, last=now, asks=a["asks"] + 1)
    return {"granted": False, "yield": True, "explained_by": ups,
            "reason": f"{root} is a consequence of {by[:3]} (owner {owners}) — no model time for it here; the cause's "
                      f"owner diagnoses and heals it, and this clears with it"}


def _answer() -> str:
    s = snapshot()
    run = ", ".join(f"{a['holder']} on {a['root']}" for a in s["running"]) or "none"
    return f"{len(s['running'])}/{s['max']} investigations running ({run}); {len(s['waiting'])} waiting"


def _ahead(holder: str, root: str, me: dict, real_only: bool) -> int:
    """How many OTHER waiters would take a slot before me: strictly more urgent (higher priority, or equal priority
    and older) and not already running. `real_only` counts only real faults (what a real-fault request competes with)."""
    n = 0
    for (h, r), w in _WAITING.items():
        if (h, r) == (holder, root) or r in _ACTIVE or (real_only and not _real(w["priority"])):
            continue
        if w["priority"] > me["priority"] or (w["priority"] == me["priority"] and w["since"] < me["since"]):
            n += 1
    return n


def _real_waiting(holder: str, root: str) -> bool:
    return any(_real(w["priority"]) for (h, r), w in _WAITING.items()
               if (h, r) != (holder, root) and r not in _ACTIVE)


def lease(params: dict) -> dict:
    """acquire / release a permit to investigate `root`. Without an explicit op + holder (e.g. an operator plan
    step) it only reports the budget."""
    op, holder, root = params.get("op"), str(params.get("holder") or ""), str(params.get("root") or "")
    if op not in ("acquire", "release") or not holder or not root:
        return {"granted": False, "budget": snapshot(), "answer": _answer()}
    try:
        prio = max(IDLE, min(LIVE_MAX, int(params.get("priority") if params.get("priority") is not None else 1)))
    except (TypeError, ValueError):
        prio = 1
    now = time.time()
    with _LOCK:
        _expire(now)
        if op == "release":
            if _ACTIVE.get(root, {}).get("holder") == holder:
                _ACTIVE.pop(root, None)
            _WAITING.pop((holder, root), None)
            return {"released": True}
        cur = _ACTIVE.get(root)
        if cur and cur["holder"] != holder:
            _WAITING.pop((holder, root), None)       # nothing to wait for: the other agent's diagnosis is shared
            return {"granted": False, "by": cur["holder"],
                    "reason": f"{root} is already being investigated by {cur['holder']} — its diagnosis is shared"}
        if cur:
            # a renewal between two rounds. A BACKGROUND investigation gives the model up the moment a real fault
            # waits. A real one yields only when nothing is free and a strictly-more-urgent fault waits, and it is
            # the lowest-priority one running (so parallel peers keep going).
            total = len(_ACTIVE)
            if not _real(cur["priority"]) and _real_waiting(holder, root):
                _ACTIVE.pop(root, None)
                return {"granted": False, "yield": True, "reason": "a real fault waits — the model goes to it"}
            if total >= MAX_TOTAL:
                more = [(w["priority"], -w["since"], r) for (_h, r), w in _WAITING.items()
                        if r not in _ACTIVE and w["priority"] > cur["priority"]]
                lowest = min((a["priority"] for a in _ACTIVE.values()), default=cur["priority"])
                if more and cur["priority"] == lowest:
                    top = max(more)
                    _ACTIVE.pop(root, None)
                    return {"granted": False, "yield": True,
                            "reason": f"{top[2]} (priority {top[0]}) is more urgent and nothing is free — "
                                      f"this one resumes after it"}
            cur["since"] = now
            return {"granted": True}
        if prio <= BACKGROUND:                  # one background request per agent: the newest replaces its older ones of
            for k in [k for k, w in _WAITING.items()          # the same or a lower class (a WARN never replaces an ERROR)
                      if k[0] == holder and k[1] != root and w["priority"] <= prio]:
                _WAITING.pop(k, None)
        me = _WAITING.setdefault((holder, root), {"priority": prio, "since": now, "seen": now})
        me.update(priority=max(me["priority"], prio), seen=now)
        total = len(_ACTIVE)
        free = MAX_TOTAL - total
        running = ", ".join(a["holder"] + " on " + r for r, a in _ACTIVE.items()) or "none"
        pos = lambda real: _ahead(holder, root, me, real) + 1                                # noqa: E731

        if _real(me["priority"]):
            # a real fault: take a free slot, most urgent first — so several live/core faults investigate in parallel
            if free <= 0:
                return {"granted": False, "reason": f"the LLM budget is full ({total}/{MAX_TOTAL} running: {running})",
                        "position": pos(True)}
            if _ahead(holder, root, me, True) >= free:
                return {"granted": False, "reason": f"{_ahead(holder, root, me, True)} more urgent investigation(s) "
                                                    f"go first", "position": pos(True)}
        else:
            # a background anomaly: serial, only on a free slot, and never when a real fault waits
            if _real_waiting(holder, root):
                return {"granted": False, "reason": "a real fault is waiting for the model — it goes first",
                        "position": pos(False)}
            bg = sum(1 for a in _ACTIVE.values() if not _real(a["priority"]))
            if bg >= MAX_GENERAL:
                return {"granted": False, "reason": "a log anomaly / post-mortem runs one at a time",
                        "position": pos(False)}
            if free <= 0:
                return {"granted": False, "reason": f"the LLM budget is full ({total}/{MAX_TOTAL} running: {running})",
                        "position": pos(False)}
            if me["priority"] < BACKGROUND and any(w["priority"] > me["priority"] for k, w in _WAITING.items()
                                                   if k != (holder, root)):
                return {"granted": False, "reason": "a warning pattern runs only on a free place", "position": pos(False)}

        _WAITING.pop((holder, root), None)
        _ACTIVE[root] = {"holder": holder, "fault": params.get("fault"), "priority": me["priority"], "since": now}
        return {"granted": True, **({"slot": "live gNB/UE (parallel)"} if me["priority"] >= LIVE else {})}


# ---- the model servers' SLOTS, call by call (operator 2026-10-16: "we have 4 slots — keep one or two for intents or
# priority things; why can't the agents work in parallel?") ----------------------------------------------------------
# Every model call of every agent takes a slot from this pool, per model server. The operator's work (an intent's
# steps, its answer) may take any free slot; a live fault (a UE / gNB service or a core function down) all but the
# operator's reserve; background work what is left. Before, each agent held ONE call at a time whatever the server had
# free: two faults of one agent queued behind each other while slots sat idle.
MODEL_SLOTS = int(os.getenv("TOSSIANAF_MODEL_SLOTS", "4"))                  # concurrent requests one model server serves
RESERVE_OPERATOR = int(os.getenv("TOSSIANAF_MODEL_RESERVE_OPERATOR", "1"))  # kept free for the operator's intents
RESERVE_LIVE = int(os.getenv("TOSSIANAF_MODEL_RESERVE_LIVE", "1"))          # ... and for live / core faults over background
SLOT_TTL_S = int(os.getenv("TOSSIANAF_MODEL_SLOT_TTL_S", "600"))           # a slot whose caller died is freed by then
_POOL: dict[str, dict[str, dict]] = {}   # model server -> slot id -> {lane, holder, started, since}
# the operator is waiting for an answer: background model work starts nothing new until it is out (operator 2026-10-22:
# "at most 1 min for any answer" — a 20 s question took ~2 min while three background investigations shared the server)
OPERATOR_HOLD_S = int(os.getenv("TOSSIANAF_OPERATOR_HOLD_S", "90"))
# its own name: `_WAITING` above is the investigation queue (live 2026-10-28: one shared dict — every slot
# request crashed comparing a waiter's record with a time, the pool fell back, intents never got model time)
_OPERATOR_WAITING: dict[str, float] = {}  # intent id -> until when it holds the background lane


def operator_waiting(rid: str, on: bool = True) -> None:
    with _LOCK:
        if on:
            _OPERATOR_WAITING[rid] = time.time() + OPERATOR_HOLD_S
        else:
            _OPERATOR_WAITING.pop(rid, None)


def lane_limit(lane: str) -> int:
    """How many of a server's slots a lane may fill: operator all, live all but the operator's reserve, background the
    rest (never less than one)."""
    if lane == "operator":
        return MODEL_SLOTS
    if lane == "live":
        return max(1, MODEL_SLOTS - RESERVE_OPERATOR)
    return max(1, MODEL_SLOTS - RESERVE_OPERATOR - RESERVE_LIVE)


def slot(params: dict) -> dict:
    """acquire / release ONE model call's slot. params: {op, id, model, lane: operator | live | background, holder,
    started (the caller's process start: a restarted agent's old slots are freed)}."""
    op, sid = str(params.get("op") or ""), str(params.get("id") or "")
    model = str(params.get("model") or "").rstrip("/")
    lane = str(params.get("lane") or "background")
    lane = lane if lane in ("operator", "live", "background") else "background"
    holder, started, now = str(params.get("holder") or ""), params.get("started"), time.time()
    with _LOCK:
        for m in list(_POOL):
            for k in [k for k, a in _POOL[m].items() if now - a["since"] > SLOT_TTL_S]:
                _POOL[m].pop(k, None)
        if op not in ("acquire", "release") or not sid or not model:
            return {"granted": False, "pool": pool_snapshot()}
        pool = _POOL.setdefault(model, {})
        if op == "release":
            pool.pop(sid, None)
            return {"released": True}
        if started is not None:                 # this caller restarted: what its old process held is free
            for k in [k for k, a in pool.items() if a["holder"] == holder and a.get("started") not in (None, started)]:
                pool.pop(k, None)
        if sid in pool:
            return {"granted": True, "in_use": len(pool)}
        for k in [k for k, u in _OPERATOR_WAITING.items() if u < now]:
            _OPERATOR_WAITING.pop(k, None)
        if lane == "background" and _OPERATOR_WAITING:
            return {"granted": False, "reason": "the operator is waiting for an answer — background model work waits"}
        limit = lane_limit(lane)
        if lane == "live" and _OPERATOR_WAITING:
            # the operator is waiting: live faults keep ONE call going, the rest of the server is the operator's (live
            # 2026-10-28: three agent calls shared the model with an intent's reading — 4 min instead of 30 s)
            limit = min(limit, 1 + sum(1 for a in pool.values() if a["lane"] == "operator"))
        if len(pool) >= limit:
            busy = ", ".join(f"{a['holder']} ({a['lane']})" for a in pool.values())
            return {"granted": False, "reason": f"{len(pool)}/{MODEL_SLOTS} slots of {model} in use ({busy}); the "
                                                f"{lane} lane may fill {limit}"}
        pool[sid] = {"lane": lane, "holder": holder, "started": started, "since": now}
        return {"granted": True, "in_use": len(pool)}


def pool_snapshot() -> dict:
    now = time.time()
    return {"slots": MODEL_SLOTS, "limits": {x: lane_limit(x) for x in ("operator", "live", "background")},
            "servers": {m: [{"holder": a["holder"], "lane": a["lane"], "for_s": int(now - a["since"])} for a in p.values()]
                        for m, p in _POOL.items()}}
