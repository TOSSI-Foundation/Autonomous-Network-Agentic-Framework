# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
senses.py — does this agent still see? (addition #1: the sensor self-check)

Every agent reads the world through a few "senses": the core cluster's API (kubectl / the Kubernetes client) and, for
the infra agent, the host itself (nsenter). When a sense breaks, every fact read through it turns "unknown" — and an
unknown is never a fault, so the agent goes quiet instead of raising the alarm (live 2026-10-30: the agents' access
pointed at `https://:6443` for 25 minutes; nobody noticed, the phone had no internet).

This module LISTENS to the reads the agent already makes (no extra calls): each read's output is classified as
"answered" / "could not reach" / "cannot tell", counted per sense for the current perception cycle, and at the end of
the cycle a sense that only failed adds to its streak. Failing BLIND_AFTER cycles in a row makes it blind, and the
fact `agent-senses` fails — a fault about the agent itself, which the master shows and the infra agent can repair.
"""
from __future__ import annotations

import os
import threading

ENABLED = os.getenv("AGENT_SELF_CHECK", "on").lower() in ("on", "1", "true", "yes")
BLIND_AFTER = 2              # cycles in a row in which every read of a sense failed

# a read that never reached the system (no route, refused, no address, a token it rejects, the tool itself broken)
UNREACHABLE = ("[tool-error]", "[node-exec-error]", "connection refused", "was refused", "No host specified",
               "Unauthorized", "i/o timeout", "no route to host", "Unable to connect to the server",
               "TLS handshake timeout", "timed out", "Name or service not known")
# an error that proves the system answered: it looked, and the object is not there / already there
ANSWERED_ERRORS = ("NotFound", "not found", "AlreadyExists")
# reached, but not allowed for THIS object: says nothing about the sense (the infra agent has no ConfigMap grant on
# purpose and reads those through the host)
NOT_ALLOWED = ("Forbidden", "forbidden")
# lower-case once, when the module is imported: the error part is lower-cased before it is searched
_UNREACHABLE = tuple(m.lower() for m in UNREACHABLE)
_NOT_ALLOWED = tuple(dict.fromkeys(m.lower() for m in NOT_ALLOWED))
_ANSWERED = tuple(m.lower() for m in ANSWERED_ERRORS)


def classify(out: str) -> bool | None:
    """What one read's output says about the sense it went through:
    True  = the system answered (data, or an error that proves it looked, like NotFound),
    False = it could not be reached (any UNREACHABLE marker),
    None  = cannot tell (empty output, a Forbidden for that one object, or any other error).
    The helpers mark a failed read: `[stderr] <message>` when the command failed, `[tool-error] ...` /
    `[node-exec-error] ...` when it could not even run."""
    # the rules, checked in this order —
    #   1. empty output                     -> None
    #   2. any UNREACHABLE marker in it     -> False
    #   3. any NOT_ALLOWED marker in it     -> None
    #   4. "[stderr]" in it:  any ANSWERED_ERRORS marker -> True, else -> None
    #   5. anything else (normal output)    -> True
    if not out or not out.strip():
        return None                                   # nothing to judge
    if out.startswith(("[tool-error]", "[node-exec-error]")):
        return False                                  # the tool itself could not run: the sense is broken
    # the helpers append the error part LAST (`stdout + "\n[stderr] " + stderr`); node_exec strips, so with no stdout
    # it starts with "[stderr] ". Only that part is searched: the payload is data ("connection refused" in a log line
    # the read returned is not this read failing)
    i = out.rfind("\n[stderr] ")
    if i < 0 and out.startswith("[stderr] "):
        i = 0
    if i < 0:
        return True                                   # a normal answer
    err = out[i:].lower()
    if any(m in err for m in _UNREACHABLE):
        return False                                  # could not reach the system
    if any(m in err for m in _NOT_ALLOWED):
        return None                                   # reached, not allowed for this one object
    if any(m in err for m in _ANSWERED):
        return True                                   # it looked: NotFound / AlreadyExists
    return None                                       # some other error: cannot tell


_lock = threading.Lock()     # several threads of one agent read at the same time
_cycle: dict[str, dict] = {}     # this cycle, per sense: {"ok": answered reads, "bad": unreachable reads, "why": last}
_streak: dict[str, int] = {}     # per sense: cycles in a row in which it only failed
_why: dict[str, str] = {}        # per sense: the last failure seen (kept until it answers again)
_last: dict[str, str] = {}       # per sense: "working" / "failing" in the last cycle that used it


def note(sense: str, out: str) -> None:
    """Called by the read helpers after every read: count what it says about `sense` ("cluster", "host")."""
    if not ENABLED:
        return
    try:
        v = classify(out)
        if v is None:
            return                                    # this read says nothing about the sense: not even an entry
        with _lock:                                   # `+= 1` is read-add-write: two threads could lose one
            c = _cycle.setdefault(sense, {"ok": 0, "bad": 0, "why": ""})
            if v:
                c["ok"] += 1
            else:
                c["bad"] += 1
                tail = out.rstrip()                   # the failure's last line, found from the end: never split
                c["why"] = tail[tail.rfind("\n") + 1:].strip()[:160]   # a whole large output into lines
    except Exception:  # noqa: BLE001 — the self-check never breaks the read it watches
        pass


def end_cycle() -> dict[str, str]:
    """At the end of a perception cycle: each sense used in it is "working" (at least one read answered) or
    "failing" (every read unreachable); a failing sense adds one to its streak, a working one resets it.
    -> {sense: "working" | "failing"} for this cycle; the next cycle starts empty."""
    if not ENABLED:
        return {}
    with _lock:
        now: dict[str, str] = {}
        for sense, c in _cycle.items():
            if c["ok"] > 0:                           # one answer proves the sense works
                now[sense] = "working"
                _streak[sense] = 0
                _why.pop(sense, None)
            else:                                     # entries exist only for counted reads: all of them failed
                now[sense] = "failing"
                _streak[sense] = _streak.get(sense, 0) + 1
                _why[sense] = c["why"]
        _last.update(now)                             # a sense unused this cycle keeps its last state and streak
        _cycle.clear()
        return now


def fact(owner: str) -> dict:
    """The fact `agent-senses` for this agent: fail = a sense blind (streak >= BLIND_AFTER), ok = every sense used
    answered, unknown = nothing was read yet (or a sense failing for less than BLIND_AFTER cycles)."""
    from TossiANAF_core import target
    from TossiANAF_core.model import fact as _fact
    server = target.here()                            # the server this agent watches: whose access to renew if blind
    with _lock:
        blind = {s: n for s, n in _streak.items() if n >= BLIND_AFTER}
        last, why = dict(_last), dict(_why)
    scope = f"{owner} senses"
    if blind:
        ev = "; ".join(f"{s}: {why.get(s) or 'unreachable'} ({n} cycles)" for s, n in sorted(blind.items()))
        # what only a person can check today — told at once, no model session (it would be as blind as the agent)
        return _fact("agent-senses", False, owner, f"blind — {ev}: every fact read through it is unknown",
                     source="the agent's own reads (senses.py)", scope=scope, blind=sorted(blind),
                     cause_measured=True, server=server,
                     operator_action=f"{owner} cannot read {', '.join(sorted(blind))}: check its access "
                                     "(the kubeconfig Secret tossi-anaf-access-* for this server, and the infra agent's "
                                     "SERVER log)")
    if last and all(v == "working" for v in last.values()):
        return _fact("agent-senses", True, owner, "every sense answered: " + ", ".join(sorted(last)),
                     source="the agent's own reads (senses.py)", scope=scope, server=server)
    pending = [s for s, v in last.items() if v == "failing"]
    return _fact("agent-senses", None, owner,
                 f"{', '.join(pending)} failing for less than {BLIND_AFTER} cycles" if pending else "nothing read yet",
                 source="the agent's own reads (senses.py)", scope=scope, server=server)


def blind_servers(facts: dict) -> set[str]:
    """The servers whose cluster an agent can no longer read, from every agent's published facts
    ({agent: {"facts": [fact, ...]}}, the master's /api/v1/agents/facts): the infra agent renews their access."""
    out: set[str] = set()
    for rec in (facts or {}).values():
        for f in (rec or {}).get("facts") or []:
            if not isinstance(f, dict):
                continue
            if (f.get("id") == "agent-senses" and f.get("status") == "fail"
                    and "cluster" in (f.get("blind") or []) and f.get("server")):
                out.add(f["server"])
    return out
