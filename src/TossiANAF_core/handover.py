# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""handover.py — one acting copy per agent, so an update never leaves the network unwatched (operator 2026-10-29:
"each fix start agent is very bad idea").

A rollout starts the new copy BEFORE it stops the old one. The new copy perceives and investigates at once, but
changes nothing until it holds this agent's act token from the master (skill act-token); the old copy, told to stop,
starts no new repair, lets the ones it runs finish and hands the token back. A copy is Ready — the Service sends it
A2A calls — after its first full perception cycle.

Without the master the last answer stands: the copy that held the token keeps it, a copy that never got it waits (its
repairs need the master's repair lease anyway). An older master that does not know the skill gives no answer either.
"""
from __future__ import annotations

import os
import threading
import time

TTL_S = int(os.getenv("TOSSIANAF_ACT_TTL_S", "60"))              # a copy that stopped renewing has gone (master side)
RENEW_S = float(os.getenv("TOSSIANAF_ACT_RENEW_S", "15"))        # the holder renews this often
POLL_S = float(os.getenv("TOSSIANAF_ACT_POLL_S", "3"))           # a waiting copy asks this often
READY_MAX_S = int(os.getenv("TOSSIANAF_READY_MAX_S", "180"))     # Ready anyway: a slow first cycle never stalls a rollout
STOP_WAIT_S = int(os.getenv("TOSSIANAF_STOP_WAIT_S", "100"))     # repairs in flight finish within the pod's grace period
SKILL = "act-token"
INSTANCE = os.getenv("HOSTNAME", "")                           # the pod's name: one per copy

_lock = threading.RLock()                                      # may_act() asks enabled() under it
_S: dict = {"holds": False, "other": "", "asked": 0.0, "started": time.time(), "ready_at": 0.0,
            "stopping": False, "keeper": False, "stopped": False}


def _agent() -> str:
    return os.getenv("AGENT_NAME", "")


def _possible() -> bool:
    from TossiANAF_core import actgate
    return actgate.MASTER_LEASE and bool(INSTANCE) and bool(_agent())


def enabled() -> bool:
    """The token applies to a served agent (its keeper runs: TossiANAF_core.server) whose repairs take the master's lease
    and whose copy has a name of its own — never to a process that does not ask for one (the master, a tool)."""
    with _lock:
        if not _S["keeper"]:
            return False
    return _possible()


def _ask(op: str) -> dict | None:
    from TossiANAF_core import actgate, psop_driver
    r = psop_driver.call(actgate.MASTER_AGENT, SKILL, {"op": op, "holder": _agent(), "instance": INSTANCE},
                         timeout_s=10)
    return r if isinstance(r, dict) and "granted" in r else None      # no answer: unreachable, or an older master


def _apply(r: dict | None) -> None:
    from TossiANAF_core import config
    if r is None:
        return                                                        # the last answer stands
    with _lock:
        was, _S["asked"] = _S["holds"], time.time()
        _S["holds"], _S["other"] = bool(r.get("granted")), "" if r.get("granted") else str(r.get("instance") or "")
        now = _S["holds"]
    if now != was:
        config.log("HANDOVER", f"{_agent()} ({INSTANCE}): " + ("acts — this copy holds the act token" if now else
                   f"waits — {r.get('reason') or 'another copy holds the act token'}"))


def may_act() -> str:
    """'' = this copy may change things now; else why not."""
    with _lock:
        if _S["stopping"]:
            return f"this copy of {_agent()} is stopping — the new copy takes over"
        if not enabled() or _S["holds"]:
            return ""
        other = _S["other"]
    return (f"another copy of {_agent()} ({other}) still acts — this one takes over when it stops" if other else
            f"this copy of {_agent()} waits for its act token from the master")


def wait_to_act(timeout_s: float | None = None, every_s: float = 1.0) -> str:
    """Block until this copy may act ('' ) or `timeout_s` passes (why not); None waits as long as it takes."""
    end = None if timeout_s is None else time.time() + timeout_s
    while True:
        why = may_act()
        if not why or (end is not None and time.time() >= end):
            return why
        with _lock:
            if _S["stopping"]:
                return why
        time.sleep(every_s)


def keep() -> None:
    """Start the thread that takes and renews this copy's act token (once per process)."""
    if not _possible():
        return
    with _lock:
        if _S["keeper"]:
            return
        _S["keeper"] = True

    def _run() -> None:
        while True:
            with _lock:
                if _S["stopping"]:
                    return
            try:
                _apply(_ask("acquire"))
            except Exception as e:  # noqa: BLE001 — the keeper never dies: the last answer stands meanwhile
                print(f"[{_agent()}] act token: {type(e).__name__}: {e}")
            with _lock:
                holds = _S["holds"]
            time.sleep(RENEW_S if holds else POLL_S)
    threading.Thread(target=_run, daemon=True, name="act-token").start()


def mark_ready() -> None:
    with _lock:
        _S["ready_at"] = _S["ready_at"] or time.time()


def ready() -> bool:
    """For the readiness probe: after the first full perception cycle (or READY_MAX_S), never while stopping."""
    with _lock:
        if _S["stopping"]:
            return False
        return bool(_S["ready_at"]) or time.time() - _S["started"] >= READY_MAX_S


def stop(wait_s: float | None = None) -> None:
    """The pod is told to stop: no new repair starts here, the ones in flight finish (at most `wait_s`), then the act
    token goes back to the master so the new copy acts at once. Idempotent."""
    from TossiANAF_core import actgate, config
    with _lock:
        if _S["stopped"]:
            return
        _S["stopping"] = _S["stopped"] = True
        holds = _S["holds"]
    end = time.time() + (STOP_WAIT_S if wait_s is None else wait_s)
    while actgate.in_flight() and time.time() < end:
        time.sleep(1)
    left = actgate.in_flight()
    if enabled() and holds:
        try:
            _ask("release")
        except Exception:  # noqa: BLE001 — the master's TTL frees it anyway
            pass
    config.log("HANDOVER", f"{_agent()} ({INSTANCE}): stopped — " +
               (f"{len(left)} repair(s) still in flight at the deadline: {left[:3]}" if left else
                "no repair in flight") + ("; act token handed back" if holds else ""))
