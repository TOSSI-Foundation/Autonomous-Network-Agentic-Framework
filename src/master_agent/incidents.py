# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
incidents.py — the MASTER agent (operator 2026-09-26): it coordinates all agents.

It already holds every agent's facts and diagnoses and judges the end-to-end service. As master it adds:

  INCIDENTS   one incident per failing root across ALL agents — owner, the services it breaks (the judge's first
              failure per service), status (diagnosing -> proven -> repairing -> resolved) and a timeline of what the
              agents did (hand-offs, repairs, results). The portal reads it; it survives a restart.
  REPAIR LEASE  the one repair allowed at a time in the whole system. Any agent about to change the network asks
              for it over A2A-T (skill repair-lease). It is granted only when no other repair is in flight, the
              stack has settled since the last change, and the fault is NOT a consequence of another failing fact
              (causality over every agent's facts): the upstream fault is fixed first.
"""
from __future__ import annotations

import json
import os
import threading
import time

from master_agent import cases
from TossiANAF_core.names import CP_AGENT, UPF_AGENT

LEASE_TTL_S = int(os.getenv("TOSSIANAF_LEASE_TTL_S", "900"))     # a holder that vanished does not block forever
SETTLE_S = int(os.getenv("TOSSIANAF_SETTLE_S", "90"))
MAX_REPAIRS = int(os.getenv("TOSSIANAF_MAX_REPAIRS", "2"))       # repairs in flight at once; headroom kept for live UE/gNB
CHANGE_ROOT = "change:"
ACT_TTL_S = int(os.getenv("TOSSIANAF_ACT_TTL_S", "60"))          # an agent copy that stopped renewing its act token has gone


def _objects(xs) -> set[str]:
    """A lease's objects: the addresses themselves and the object a fact id names ('nf-ready:ocudu-du-2' ->
    'ocudu-du-2', 'restart:ocudu-du-2/du' -> 'ocudu-du-2')."""
    out = set()
    for x in xs:
        x = str(x)
        out.add(x)
        if ":" in x:
            o = x.split(":", 1)[1]
            out |= {o, o.split("/")[0]}
    return out                                         # lease root of a change transaction (TX-...)
MISSING_S = 120                # a root no agent has reported for this long is closed
_LOCK = threading.RLock()
_STATE: dict = {"incidents": {}, "leases": {}, "settle": {}, "lease": None, "last_change": 0.0, "seq": 0}
_LOADED = {"done": False}


def diagnosed_text(method: str | None, detail: str) -> str:
    """The Diagnosed step of a fault whose cause was measured (or matched an operator rule): what was measured, in the
    agent's words — not only "no LLM needed" (live 12-12: the step said nothing about the cause)."""
    cause = detail.split(" — ", 1)[1] if " — " in detail else ""
    cause = cause.strip()[:300]
    if method == "causal-measured":
        return f"Cause measured directly (no model needed): {cause}" if cause else "Cause measured directly; no LLM needed."
    return f"Matched an operator rule (no model needed): {cause}" if cause else "Matched an operator rule; no LLM needed."


def repair_in_flight(fid: str) -> dict | None:
    """The repair lease held now for this root (by its id or its fact:<id>), None when none runs or it expired."""
    leases = _STATE.get("leases") or {}
    held = leases.get(fid) or leases.get(f"fact:{fid}")
    if held and time.time() - float(held.get("since") or 0) < LEASE_TTL_S:
        return held
    return None


# a fault whose repair PREVENTS the next outage of the whole RAN/core gets a live-service slot (live 2026-10-21: the
# operator's AMF rule waited behind "the last slot is reserved for live UE/gNB faults" — the AMF crashed 9 min later)
# a function out of NRF service discovery fails every new registration and session (live 12-11: a UDR that could not
# register waited 30 min as "priority 2" behind a stuck repair, its proven-enough repair never got a slot)
PREVENTS_OUTAGE = ("amf-ue-context-unreadable", "ue-ip-pool", "nrf-register:")


# the host's side of the user plane: every UE packet crosses it, so a fault here is a live UE fault, not housekeeping
# (live 2026-10-29: the UPF's neighbour and L2 repairs waited as "priority 1" behind the slot kept for live faults)
DATA_PATH = ("host-neighbor-", "l2-adjacency-", "host-upf-route-", "host-upf-vf-link-", "host-subnet-shared-", "host-ue-pool-", "n3-route:",
             "n3-return-route:", "n3-pod-route:", "upf-gateway-neighbors", "upf-xdp-queues", "upf-ports-receiving",
             "upf-next-hops",
             "hop:")


def _repair_priority(root: str) -> int:
    """Live UE/gNB service first (operator 2026-10-01: the upf-route / smf-upf faults made the UE wait — ue/gnb needs
    priority). 3 = a live UE/gNB service is down — a RAN function too: a stalled radio or a cell off air IS the gNB not
    serving; 2 = a core function; 1 = housekeeping (restarts, log anomalies, drift)."""
    from TossiANAF_core import actgate, service_truth
    r = str(root)
    if r.startswith(actgate.SERVICE + actgate.RAN + PREVENTS_OUTAGE + DATA_PATH) or service_truth.is_user_level(r):
        return 3
    if r.startswith(actgate.CORE):
        return 2
    return 1


def _path() -> str:
    from TossiANAF_core import config
    return os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", "incidents.json")


def _load() -> None:
    if _LOADED["done"]:
        return
    _LOADED["done"] = True
    try:
        with open(_path()) as fh:
            _STATE.update(json.load(fh))
    except (OSError, ValueError):
        pass
    for tok in (_STATE.get("act") or {}).values():   # a restarted master gives each recorded holder a full TTL to renew:
        tok["seen"] = time.time()                    # it never hands the token to a newcomer while the holder still runs


def _save() -> None:
    tmp = f"{_path()}.tmp"
    try:
        with open(tmp, "w") as fh:
            json.dump(_STATE, fh, default=str)
        os.replace(tmp, _path())
    except OSError:
        pass


def _event(inc: dict, kind: str, agent: str, detail: str, extra: dict | None = None) -> None:
    inc.setdefault("events", []).append({"ts": time.time(), "kind": kind, "agent": agent, "detail": str(detail)[:300],
                                         **(extra or {})})
    inc["events"] = inc["events"][-40:]


REOPEN_S = int(os.getenv("TOSSIANAF_INCIDENT_REOPEN_S", str(24 * 3600)))
WORKED = ("open", "diagnosing", "proven", "repairing", "verifying", "recovering")   # an agent is on it right now


def _incident(root: str, owner: str = "", agent: str = "") -> dict:
    """The incident of this root. The same problem back within REOPEN_S of its fix is the SAME incident, reopened and
    counted (operator 2026-10-29: "if same problem coming why not give them same tag?"); the earlier occurrence's
    events move to `past`, so each step and time-to-fix is this occurrence's own."""
    inc = _STATE["incidents"].get(root)
    if inc is None or inc.get("status") == "resolved":
        now = time.time()
        again = inc is not None and now - float(inc.get("closed") or 0) <= REOPEN_S
        if again:
            past = (inc.get("past") or [])[-19:] + [{"opened": inc.get("opened"), "closed": inc.get("closed")}]
            iid, first = inc["id"], inc.get("first_opened") or inc.get("opened")
        else:
            _STATE["seq"] += 1
            iid, first, past = f"INC-{_STATE['seq']:04d}", now, []
        inc = _STATE["incidents"][root] = {"id": iid, "root": root, "owner": owner, "agent": agent, "opened": now,
                                           "first_opened": first, "past": past, "status": "open",
                                           "services": [], "events": [],
                                           # the same tag keeps counting its repair runs: their ids never repeat
                                           "attempts": int(inc.get("attempts") or 0) if again else 0}
        _event(inc, "reopened" if again else "opened", agent or "master",
               f"root {root} failing" + (f" again — occurrence {len(past) + 1}" if again else ""))
    return inc


_ATT: dict = {"t": 0.0, "n": -1, "v": {"up": {}, "predicted": {}, "facts": {}}}
ATT_CACHE_S = 5


def attribution(merged: dict) -> dict:
    """Causality over EVERY agent's facts at once — what no single agent sees. {"up": {failing fact: [the failing
    ROOT(s) it follows from, in any agent's facts]}, "predicted": {root: [facts still ok that it will break next]},
    "facts": {root: its fact}}. Past events are left out: they cannot be fixed first (as in the repair lease)."""
    from TossiANAF_core import causality
    now = time.time()
    if now - _ATT["t"] < ATT_CACHE_S and _ATT["n"] == len(merged):
        return _ATT["v"]
    facts = list(merged.values())
    ca = causality.analyze([dict(f) for f in facts])
    up: dict[str, list[str]] = {}
    pred: dict[str, list[str]] = {}
    roots = {}
    for r in ca.get("roots") or []:
        f = r["fact"]
        if f.get("event"):
            continue
        roots[f["id"]] = f
        for e in r.get("explains") or []:
            up.setdefault(e, []).append(f["id"])
        pred[f["id"]] = causality.predicted(f, facts)
    v = {"up": up, "predicted": pred, "facts": roots}
    _ATT.update(t=now, n=len(merged), v=v)
    return v


def upstream_of(fid: str, merged: dict) -> list[dict]:
    """The failing root(s), in any agent's facts, that `fid` is a consequence of — [] when it is a root itself."""
    att = attribution(merged)
    out = []
    for r in att["up"].get(fid) or []:
        f = att["facts"].get(r) or {}
        out.append({"id": r, "owner": f.get("owner"), "evidence": str(f.get("evidence") or "")[:240]})
    return out


def update(diagnoses: dict, merged: dict, verdict: dict) -> None:
    """Each judge cycle: open/advance incidents from every agent's published diagnosis; close the ones whose root
    cleared; record which services each root breaks."""
    with _LOCK:
        _load()
        firsts: dict[str, list] = {}
        for svc, v in (verdict.get("services") or {}).items():
            ff = (v.get("first_failure") or {}).get("id")
            if ff and v.get("health") != "degraded":     # a degraded service (still delivered) is down for no one
                firsts.setdefault(ff, []).append(svc)
        for agent, d in (diagnoses or {}).items():
            inv = ((d.get("explanation") or {}).get("investigation") or {})
            for r in d.get("roots") or []:
                fid = r.get("fact")
                f = merged.get(fid) or {}
                if not fid or f.get("status") not in ("fail",) and not r.get("event"):
                    continue
                inc = _incident(fid, r.get("owner", ""), agent)
                if str(inv.get("key", "")).split("|")[1:2] == [fid]:
                    new = {"proven": "proven"}.get(inv.get("status"), "diagnosing")
                    # every new result of the investigation is a step on the console (operator 2026-10-17: an
                    # incident read "Investigating" for 10 min with nothing shown while its rounds ran)
                    sig = f"{inv.get('status')}|{inv.get('cause')}|{inv.get('attempt')}"
                    if inc["status"] in ("open", "diagnosing", "proven") and sig != inc.get("inv_sig"):
                        inc["inv_sig"] = sig
                        _event(inc, new, agent, f"{inv.get('status')}: {str(inv.get('cause') or '')[:200]}",
                               {"model": inv.get("model_name") or inv.get("model") or ""})
                    if inc["status"] in ("open", "diagnosing"):
                        inc["status"] = new
                    inc["corr"] = inv.get("key")
        from master_agent import journal
        _recovery_pass(merged)
        att = attribution(merged)
        _stall_pass(merged, att)
        for fid, inc in _STATE["incidents"].items():
            if inc.get("status") == "resolved" or fid.startswith(REC):
                continue
            # across agents: an incident that is a CONSEQUENCE of another agent's failing root says so (its agent gets
            # no model time for it); a root says what it will break next, before it does
            ups = [u for u in att["up"].get(fid) or [] if u != fid]
            if ups != (inc.get("consequence_of") or []):
                if ups:
                    owners = sorted({str((att["facts"].get(u) or {}).get("owner")) for u in ups})
                    _event(inc, "attributed", "master", f"{fid} is a consequence of {ups[:3]} (owner {owners}) — no "
                                                        f"model time is spent on it; the cause's owner heals it")
                inc["consequence_of"] = ups
            for u in ups:
                cause = _STATE["incidents"].get(u)
                if cause is not None and cause.get("status") != "resolved":
                    sym = cause.setdefault("symptoms", [])
                    if fid not in sym:
                        sym.append(fid)
                        _event(cause, "symptom", "master", f"{fid} ({inc.get('agent') or inc.get('owner')}) follows "
                                                           f"from this root")
            pred = att["predicted"].get(fid)
            if pred is not None:
                new = [p for p in pred if p not in (inc.get("predicted") or [])]
                if new:
                    _event(inc, "predicted", "master", f"will also break: {new[:8]}")
                inc["predicted"] = pred
            inc["services"] = firsts.get(fid, [])
            f = merged.get(fid)
            if f is not None:                             # the correlator: changes that may have caused it
                rel = journal.related(f)
                known = {r["id"] for r in inc.get("related_changes") or []}
                for r in rel:
                    if r["id"] not in known:
                        _event(inc, "correlated", "master", journal.describe(r))
                inc["related_changes"] = rel
            f = merged.get(fid)
            if f is not None and f.get("status") in ("ok", "n/a"):
                if fid.startswith(PHYSICAL) and not _after_physical(inc, fid, merged):
                    continue                              # the link is back; what it took down is not yet
                held = repair_in_flight(fid)
                if held and inc.get("status") != "resolved":
                    # it cleared while its repair runs: the repair cleared it, and its result (fix applied, verified,
                    # learned) closes it — never "cleared, no fix" (live 12-12, three: the agent restored the route
                    # in 9 s, verified it for 40 s, and the incident had already closed as cleared on its own)
                    if not inc.get("verifying"):
                        inc["verifying"] = time.time()
                        _event(inc, "verifying", "master", f"{fid} reads {f.get('status')} while {held.get('holder')}'s "
                                                           f"repair of it runs: its result decides how it closed")
                    continue
                inc.pop("verifying", None)
                if inc.get("status") != "resolved":
                    inc["status"], inc["closed"] = "resolved", time.time()
                    _event(inc, "resolved", "master", f"root {fid} no longer failing ({f.get('status')})")
                    cases.closed(inc)                     # #5: kept as a replayable case
            elif f is None:                               # no agent reports it any more (e.g. the gNB went away)
                inc.setdefault("missing_since", time.time())
                if time.time() - float(inc["missing_since"]) > MISSING_S:
                    inc["status"], inc["closed"] = "resolved", time.time()
                    _event(inc, "resolved", "master", f"root {fid} no longer reported by any agent")
                    cases.closed(inc)
            else:
                inc.pop("missing_since", None)
        # #5: the picture now, for every root still failing (one shared copy) — its case when it closes
        cases.seen([k for k, v in _STATE["incidents"].items() if v.get("status") != "resolved"
                    and (merged.get(k) or {}).get("status") not in (None, "ok", "n/a")], merged)
        # #5 C: a closed case is reflected on only while no incident is being worked (one waiting for the operator, or
        # between repair attempts, does not hold it back: the background lane gives way to every real fault anyway)
        cases.maybe_reflect(sum(1 for v in _STATE["incidents"].values() if v.get("status") in WORKED))
        # keep the registry small: resolved incidents older than a day go
        cut = time.time() - 86400
        _STATE["incidents"] = {k: v for k, v in _STATE["incidents"].items()
                               if v.get("status") != "resolved" or float(v.get("closed") or 0) > cut}
        _save()


def event(params: dict) -> dict:
    """An agent reports what it did for an incident (Notification-T): handoff / handoff-result / repair-result."""
    root, kind = str(params.get("root") or ""), str(params.get("kind") or "note")
    if not root:
        return {"ok": False, "error": "root required"}
    with _LOCK:
        _load()
        inc = _incident(root, agent=str(params.get("from") or ""))
        _event(inc, kind, str(params.get("from") or "agent"), str(params.get("detail") or ""))
        if kind in ("handoff", "repair-start"):
            inc["status"] = "repairing"
        elif kind in ("handoff-result", "repair-result"):
            inc["status"] = "verifying" if params.get("resolved") else "unresolved"
            inc["attempts"] = int(inc.get("attempts") or 0) + 1
        elif kind == "rollback":                   # a change harmed the stack and was put back
            inc["status"] = "rolled-back" if params.get("resolved") else "harmed"
        elif kind == "stuck":                      # attempts (both models) stopped making progress: needs a human
            inc["status"] = "stuck — needs you"
        elif kind == "needs-operator":             # a measured cause no typed action removes: the change to make
            inc["status"] = "needs you"
            inc["operator_action"] = str(params.get("detail") or "")[:400]
        _save()
        return {"ok": True, "incident": inc["id"], "status": inc["status"]}


RUN_ID_SEARCH = 100                     # run ids looked at past the attempts count before one is taken anyway


def _recorded(run_id: str) -> bool:
    """A repair run with this id was already recorded by the driver (its answer would be restored, not asked)."""
    try:
        from TossiANAF_core import psop_driver
        return psop_driver.load_run(run_id) is not None
    except Exception:  # noqa: BLE001 — an unreadable record: treated as taken, a fresh id costs nothing
        return True


def begin_run(root: str, executor: str, owner_agent: str, cause: str) -> str:
    """The master takes over an incident's repair: one run per attempt (INC-0001-a2). A run the master did not see
    finish (it restarted meanwhile) keeps its id, so the owner's next hand-off RESUMES it instead of repeating it."""
    with _LOCK:
        _load()
        inc = _incident(root, agent=owner_agent)
        runs = inc.setdefault("runs", [])
        # this occurrence's own unfinished run is resumed under its id; any other id that already has a run record (an
        # earlier occurrence's, or one whose incident state was lost) is never handed out again: the driver would
        # restore its stored answer as today's (live 2026-11-15: INC-1787 reopened, its run took the 11-14 id -a1 and
        # the master replayed that answer in the same second; the executor was never asked)
        held = {r.get("run_id") for r in runs if not r.get("finished")}
        n = int(inc.get("attempts") or 0) + 1
        # bounded: records that cannot be read count as taken, and with ALL of them unreadable (a broken records folder)
        # an open search would never end - under the lock every incident waits on (2026-11-27, a test's driver stub)
        last = n + RUN_ID_SEARCH
        while n < last and f"{inc['id']}-a{n}" not in held and _recorded(f"{inc['id']}-a{n}"):
            n += 1
        inc["attempts"] = n - 1
        run_id = f"{inc['id']}-a{n}"
        if not any(r.get("run_id") == run_id for r in runs):
            runs.append({"run_id": run_id, "executor": executor, "from": owner_agent, "started": time.time()})
            inc["runs"] = runs[-10:]
        _event(inc, "handoff", owner_agent or "agent", f"to {executor} (run {run_id}): {cause}")
        inc["status"] = "repairing"
        _save()
        return run_id


def end_run(root: str, run_id: str, executor: str, resolved: bool, detail: str, run: dict) -> None:
    with _LOCK:
        _load()
        inc = _STATE["incidents"].get(root)
        if inc is None:
            return
        for r in inc.get("runs") or []:
            if r.get("run_id") == run_id:
                r.update(finished=time.time(), resolved=resolved, retries=run.get("retries", 0),
                         restored=run.get("restored", 0), error=run.get("error"))
        _event(inc, "handoff-result", executor, f"run {run_id}: resolved={resolved} — {detail}")
        inc["status"] = "verifying" if resolved else "unresolved"
        inc["attempts"] = int(inc.get("attempts") or 0) + 1
        _save()


# The RAN's two elements as one lock each: TOSSI's CU and DU agents and the RAN team's layer agents (master_agent/
# ran_layers: holders "ran-pdcp", "ran-mac" ...) change the same CU and DU, so they take the same element (operator
# 2026-11-14: "my CU agent and the PDCP agent may see the same problem and solve it different ways"). The element
# settles after a change like any object, so a second fix never lands on top of the first.
RAN_CU, RAN_DU = "ran-element:cu", "ran-element:du"
_CU_LAYERS = {"pdcp", "sdap", "rrc"}
_DU_LAYERS = {"phy", "mac", "rlc", "slice", "ru"}
_WHOLE_GNB = {"set_gnb_config", "restart_process", "lock_cell", "unlock_cell", "bar_cell", "unbar_cell"}
ELEMENT_WORDS = {RAN_CU: "the CU", RAN_DU: "the DU"}


def ran_elements(holder: str, fault: str = "", root: str = "") -> set[str]:
    """The RAN element(s) a holder's change touches: {} for an agent that changes no CU or DU."""
    h = holder.lower()
    if h.startswith("cu-agent"):
        return {RAN_CU}
    if h.startswith("du-agent"):
        return {RAN_DU}
    if h.startswith("ran-layers-agent"):
        # one agent for the whole stack (2026-12-07): its root says which element — a CU fact or a CU layer (PDCP, RRC)
        # the CU, a DU fact or a DU layer the DU, anything else both
        r = root.lower()
        if r.startswith("cu-") or r.startswith(("rl-pdcp", "rl-rrc")):
            return {RAN_CU}
        if r.startswith("du-") or r.startswith(("rl-phy", "rl-mac", "rl-rlc", "rl-slice", "rl-ru")):
            return {RAN_DU}
        return {RAN_CU, RAN_DU}
    if not h.startswith("ran-"):
        return set()
    if fault in _WHOLE_GNB:                               # a gNB restart or a cell lock touches both
        return {RAN_CU, RAN_DU}
    layer = h[4:].removesuffix("-agent")
    return {RAN_CU} if layer in _CU_LAYERS else {RAN_DU} if layer in _DU_LAYERS else {RAN_CU, RAN_DU}


def _said(objs) -> list[str]:
    return [ELEMENT_WORDS.get(o, o) for o in sorted(objs)][:3]


def lease(params: dict, merged: dict) -> dict:
    """acquire / release A repair lease. Several repairs run AT ONCE (up to MAX_REPAIRS) while they touch DIFFERENT
    objects and none is a consequence of another (upstream first). Live UE/gNB faults (priority 3) keep a reserved
    slot so housekeeping (restarts, log anomalies) can never make the user wait for internet (operator 2026-10-01).
    A vanished holder's lease expires (LEASE_TTL_S); each object settles on its own after it is changed."""
    from TossiANAF_core import causality
    op, holder = str(params.get("op") or "acquire"), str(params.get("holder") or "")
    root = str(params.get("root") or "")
    now = time.time()
    # a RAN layer problem TOSSI's CU or DU agent is about to repair goes to the RAN team's layer agents (ran_handoff);
    # asked before the lock is taken: their service's answer never holds up another agent's lease
    handoff = ("", False)
    if op == "acquire":
        from master_agent import ran_handoff
        handoff = ran_handoff.claim(holder, root, merged)
    with _LOCK:
        _load()
        leases = _STATE.setdefault("leases", {})
        settle = _STATE.setdefault("settle", {})
        for r in [r for r, l in leases.items() if now - float(l.get("since") or 0) > LEASE_TTL_S]:
            leases.pop(r, None)                          # its holder vanished
        if op == "release":
            l = leases.get(root)
            if l and l.get("holder") == holder:
                leases.pop(root, None)
                if params.get("changed"):
                    settle[root] = now                   # per-object settle, not system-wide
                    for a in l.get("addresses") or []:   # a CU or DU it changed settles too, for every agent
                        if str(a) in ELEMENT_WORDS:
                            settle[str(a)] = now
                if root in _STATE["incidents"]:
                    _event(_STATE["incidents"][root], "lease-released", holder,
                           "a change was made" if params.get("changed") else "no change")
                _save()
            return {"granted": False, "released": True}
        # acquire: one copy of an agent acts at a time (TossiANAF_core.handover) — an older build sends no instance
        inst, tok = str(params.get("instance") or ""), (_STATE.get("act") or {}).get(holder)
        if inst and tok and tok.get("instance") != inst and now - float(tok.get("seen") or 0) <= ACT_TTL_S:
            return {"granted": False, "reason": f"another copy of {holder} ({tok.get('instance')}) acts — this one "
                                                f"takes over when it stops"}
        if handoff[0]:
            if handoff[1] and root in _STATE["incidents"]:
                _event(_STATE["incidents"][root], "handed-off", "master", handoff[0])
                _save()
            return {"granted": False, "reason": handoff[0]}
        prio = _repair_priority(root)
        if prio < 3 and (merged.get(root) or {}).get("datapath"):
            prio = 3                                     # perception marked it as on every UE packet's path
        if prio < 3 and root and root in merged:
            # a root that BREAKS live service (its effects in every agent's facts: a lost gNB, UEs without service,
            # cells off air, a UE's packets dropped in the UPF) is a live fault, whatever its own kind — a config change,
            # or a PAST EVENT whose damage persists (live 2026-10-15: a bessd crash left BESS without routes for 15 h;
            # its repair waited behind the slot kept for live faults as 'priority 1')
            from TossiANAF_core import actgate, causality
            ca = causality.analyze([dict(f) for f in merged.values()])
            fx = next((r.get("explains") or [] for r in ca.get("roots") or [] if r["fact"]["id"] == root), None)
            if fx is None:
                fx = [e for e, cs in (ca.get("explained") or {}).items() if root in cs]
            if any(str(e).startswith(actgate.LIVE_ACROSS + actgate.RAN) for e in fx):
                prio = 3
        addrs = {str(x) for x in params.get("addresses") or []} | ({root} if root else set()) | \
            ran_elements(holder, str(params.get("fault") or ""), root)
        cur = leases.get(root)
        if cur:
            if cur.get("holder") == holder:
                cur["since"] = now                       # a renewal between rounds of the same repair
                return {"granted": True}
            return {"granted": False, "reason": f"a repair of {root} is in flight ({cur.get('holder')})"}
        hot = sorted(o for o in addrs if now - float(settle.get(o) or 0) < SETTLE_S)
        if hot:
            return {"granted": False, "reason": f"{_said(hot)} is settling after its last change — its repair is chosen shortly"}
        for r, l in leases.items():                      # never two repairs touching the SAME object at once
            theirs = {str(x) for x in l.get("addresses") or []} | {str(l.get("root"))}
            clash = addrs & theirs
            if not clash and (str(l.get("root") or "").startswith(CHANGE_ROOT) or str(root or "").startswith(
                    CHANGE_ROOT)):                   # a change holds its workloads: no repair of any fact of theirs
                clash = (_objects(addrs) & _objects(theirs)) - {""}
            if clash:
                return {"granted": False, "reason": f"a repair touching {_said(clash)} is in flight "
                                                    f"({l.get('holder')} on {l.get('root')})"}
        if root and root in merged:                      # upstream first: a consequence waits for its cause
            ca = causality.analyze(list(merged.values()))
            failing = set(ca.get("failed") or [])          # a past event cannot be "fixed first": failing causes only
            causes = [c for c in ca.get("explained", {}).get(root) or [] if c in failing]
            if causes and not (addrs & set(causes)):        # a repair OF an upstream cause is the upstream fix
                return {"granted": False, "reason": f"{root} is a consequence of {causes[:3]} — the upstream fault is "
                                                    f"fixed first"}
        running = len(leases)                            # bounded concurrency + headroom for live UE/gNB faults
        if params.get("operator"):
            # the operator's approved change runs now: the cap and the reserved slot are for the agents' own repairs
            # (live 2026-10-28: an approved intent was "NOT done — the last repair slot is reserved for live UE/gNB
            # faults"); a clash on the SAME object (checked above) still waits
            prio = max(prio, 9)
        elif running >= MAX_REPAIRS:
            return {"granted": False, "reason": f"{running}/{MAX_REPAIRS} repairs already in flight — waiting for a slot"}
        if prio < 3 and running >= MAX_REPAIRS - 1 and not params.get("operator"):
            return {"granted": False, "reason": f"the last repair slot is reserved for live UE/gNB faults — {root} "
                                                f"(priority {prio}) waits ({running}/{MAX_REPAIRS} in flight)"}
        leases[root] = {"holder": holder, "root": root, "fault": params.get("fault"), "since": now,
                        "priority": prio, "addresses": sorted(addrs)}
        # a change transaction has its own record, not an incident; a RAN team agent's change is in its own ledger
        if root and not root.startswith(CHANGE_ROOT) and not root.startswith("ran:"):
            _event(_incident(root, agent=holder), "lease-granted", holder,
                   f"repair of {params.get('fault') or root}" + (" (parallel)" if running else ""))
        _save()
        return {"granted": True}


def act_token(params: dict) -> dict:
    """The one copy of an agent that may change things while an update runs two (TossiANAF_core.handover): granted to
    the copy that holds it, or to any copy once the holder stopped renewing for ACT_TTL_S; handed back on release."""
    op, agent, inst = str(params.get("op") or "acquire"), str(params.get("holder") or ""), str(params.get("instance") or "")
    if not agent or not inst:
        return {"granted": False, "reason": "an agent name and its instance are needed"}
    now = time.time()
    with _LOCK:
        _load()
        acts = _STATE.setdefault("act", {})
        cur = acts.get(agent)
        if op == "release":
            if cur and cur.get("instance") == inst:
                acts.pop(agent, None)
                _save()
            return {"granted": False, "released": True}
        if cur and cur.get("instance") != inst and now - float(cur.get("seen") or 0) <= ACT_TTL_S:
            return {"granted": False, "instance": cur.get("instance"),
                    "reason": f"{cur.get('instance')} acts for {agent} — this copy takes over when it stops"}
        moved = not cur or cur.get("instance") != inst
        acts[agent] = {"instance": inst, "since": now if moved else float(cur.get("since") or now), "seen": now}
        if moved:                                    # renewals stay in memory: a restart gives the holder a full TTL
            _save()
        return {"granted": True, "instance": inst, "ttl_s": ACT_TTL_S}


def where_of(agent: str, root: str = "") -> dict:
    """The server and stack an agent instance watches (the fleet supervisor's binding), for the operator: with several
    servers, "du-agent" alone does not say where a problem is (operator 2026-10-19). {} when unbound or unknown.
    A fault that names its server in its own id (server-nic:<server>/<nic>) is on THAT server, whoever reported it
    (live 2026-10-20: three's NIC showed as 'TossiANAF host · 192.168.1.111' — the TossiANAF host's infra agent watches it)."""
    import re as _re
    m = _re.match(r"^(?:fact:)?server-[a-z-]+:([a-z0-9-]+)(?:/|$)", str(root or ""))
    if m:
        try:
            from master_agent import servers_api
            rec = servers_api._reg().get(m.group(1)) or {}
            return {"server": m.group(1), "address": rec.get("address") or m.group(1).replace("-", "."), "stack": "",
                    "stack_label": "Server host"}
        except Exception:  # noqa: BLE001
            pass
    try:
        from master_agent import servers_api, supervisor
        from TossiANAF_core import servers as _srv
        from TossiANAF_core import target as _tg
        insts = supervisor.instances()
        inst = insts.get(agent) or next((v for k, v in insts.items() if _tg.k8s_name(k) == _tg.k8s_name(agent)), {})
        sid = inst.get("server") or (servers_api.self_name() if agent in ("infra-agent", "master-agent") else "")
        if not sid:
            return {}
        rec = servers_api._reg().get(sid) or {}
        stack = inst.get("stack") or ""
        return {"server": sid, "address": rec.get("address") or sid.replace("-", "."), "stack": stack,
                "stack_label": _srv.STACK_LABEL.get(stack, stack) if stack else "TossiANAF host"}
    except Exception:  # noqa: BLE001
        return {}


def snapshot() -> dict:
    with _LOCK:
        _load()
        incs = sorted(_STATE["incidents"].values(), key=lambda i: -float(i.get("opened") or 0))
        leases = list((_STATE.get("leases") or {}).values())
        last = _STATE.get("last_change")
    incs = [{**i, "where": where_of(i.get("agent") or "", i.get("root") or "")} for i in incs]      # outside the lock: reads the fleet's
    return {"incidents": incs, "leases": leases, "lease": leases[0] if leases else None, "last_change": last}


OWN_CHANGE_S = int(os.getenv("TOSSIANAF_OWN_CHANGE_S", "60"))
# a RAN stack's CU and DU facts are the RAN layers agent's (it took over from the CU and DU agents, 2026-12-07)
_OWNER_AGENT = {"cp": CP_AGENT, "core": CP_AGENT, "upf": UPF_AGENT, "infra": "infra-agent",
                "du": "ran-layers-agent", "cu": "ran-layers-agent", "rl": "ran-layers-agent"}


def own_change_of(root: str, merged: dict) -> dict | None:
    """A PAST EVENT (a windowed count: panics, restarts) that began with one of TossiANAF's own changes to the same part of
    the core, within OWN_CHANGE_S either side of its onset (live 2026-10-17: two re-registrations purged a UE twice and
    the AMF's purge handler panicked; the agent then spent LLM rounds guessing at a stale record)."""
    f = (merged or {}).get(root) or {}
    if f.get("status") != "fail" or not (f.get("window_s") or f.get("event")):
        return None
    from master_agent import journal
    for r in journal.related(f):
        if str(r.get("by") or "").endswith("-agent") and abs(int(r.get("seconds_before_fault") or 0)) <= OWN_CHANGE_S:
            return r
    return None


def note_own_change(root: str, r: dict) -> None:
    with _LOCK:
        _load()
        inc = _STATE["incidents"].get(root)
        if inc is None or inc.get("status") == "resolved" or (inc.get("caused_by_change") or {}).get("id") == r.get("id"):
            return
        inc["caused_by_change"] = {k: r.get(k) for k in ("id", "by", "action", "target", "at", "seconds_before_fault")}
        dt = int(r.get("seconds_before_fault") or 0)
        _event(inc, "own-change", "master",
               f"It began with TossiANAF's own change {r.get('id')}: {r.get('action')} {r.get('target') or ''} by "
               f"{r.get('by')} at {r.get('at')}, {abs(dt)} s {'before' if dt >= 0 else 'after'} its onset. No LLM time is "
               f"spent on it; that change's own verification judges it.")
        _save()


def repairs() -> dict:
    """The repair queue for the console: the repairs in flight (who, on what, priority, for how long) and the objects
    still settling after their last change (operator 2026-10-17: a queue view)."""
    now = time.time()
    with _LOCK:
        _load()
        leases = list((_STATE.get("leases") or {}).values())
        settle = dict(_STATE.get("settle") or {})
    return {"max": MAX_REPAIRS, "settle_s": SETTLE_S,
            "running": [{"holder": l.get("holder"), "root": l.get("root"), "priority": l.get("priority"),
                         "for_s": int(now - float(l.get("since") or now)), "addresses": l.get("addresses") or []}
                        for l in leases],
            "settling": [{"object": o, "left_s": int(SETTLE_S - (now - float(t)))} for o, t in settle.items()
                         if now - float(t) < SETTLE_S]}


# ---- what the agents did about each problem, from their activity reports -------------------------------------------
ATTACH_KINDS = {"detected", "execute", "auto-heal", "verified", "not-verified", "learned", "escalate", "harm", "futile",
                "research", "rollback", "references"}
_KEEP = ("action", "source", "lane", "method", "resolved", "ok", "why", "result", "references", "refs_cited",
         "confirmed_refs")
RECENT_S = 900                 # a report after its problem closed (the learning, the verdict) still belongs to it
STALL_S = int(os.getenv("TOSSIANAF_INCIDENT_STALL_S", "900"))   # Investigating longer than this, no fix: the operator's


_RAN_ROLES = ("ran-layers-agent", "cu-agent", "du-agent")     # the RAN's agent, and its former ones (a catalog of before)
_RAN_ROOTS = ("gnb-n2", "ng-setup", "cu-", "du-", "ran-")


def ran_lead() -> str:
    """Why no agent can fix a RAN-owned root when no RAN runs (live 2026-11-20: three's Kubernetes was reinstalled, the
    RAN was never deployed again, and gnb-n2 read 'investigated 1129 min without a fix TossiANAF can make'). From the
    Agent Manager's fleet view: a RAN stack (the catalog's stacks whose roles are the CU and DU agents) that is waiting,
    or none at all. '' while a RAN stack is bound (then the RAN's own agents own the problem)."""
    try:
        from master_agent import supervisor
        from TossiANAF_core import fleet
        snap, cat = supervisor.snapshot(), (fleet.catalog().get("stacks") or {})
    except Exception:  # noqa: BLE001 — no fleet view: say nothing rather than guess
        return ""
    ran = {k for k, c in cat.items() if any(r in _RAN_ROLES for r in (c or {}).get("roles") or [])}
    waiting = []
    for key, st in sorted((snap.get("status") or {}).items()):
        server, _, stack = str(key).partition("/")
        if stack not in ran:
            continue
        if (st or {}).get("state") == "bound":
            return ""
        waiting.append((server, stack, (st or {}).get("why") or (st or {}).get("state") or "not running"))
    if waiting:
        server, stack, why = waiting[0]
        return (f"no RAN is running: the {stack} stack on {server} is {why.split(' — ')[0]} — deploy it from the NMS "
                f"(TOSSI RAN, Deploy); the RAN's agents bind to it by themselves")
    return "no RAN is deployed on any server — deploy one from the NMS (TOSSI RAN, Deploy)"


def _ran_owned(root: str, owner: str = "") -> bool:
    return owner == "ran" or str(root).startswith(_RAN_ROOTS)


def attach(report: dict) -> None:
    """An agent's activity report that names its problem (root fact) becomes an event of that problem's incident —
    opened if the agent acted before the judge cycle saw the fault (a sentinel repair takes seconds)."""
    kind = str(report.get("kind") or "")
    fid = str(report.get("fault_id") or "")
    root = str(report.get("root") or "") or (fid[5:] if fid.startswith("fact:") else "")
    if kind not in ATTACH_KINDS or not root:
        return
    agent = str(report.get("agent") or "agent")
    with _LOCK:
        _load()
        inc = _STATE["incidents"].get(root)
        recent = inc is not None and (inc.get("status") != "resolved"
                                      or time.time() - float(inc.get("closed") or 0) <= RECENT_S)
        if not recent:
            if kind not in ("detected", "execute"):
                return
            inc = _incident(root, str(report.get("owner") or ""), agent)
        # what was measured while it failed: the detection's evidence, or a fix's (a sentinel replay can report its
        # fix before any detection reaches the master)
        if kind in ("detected", "execute") and report.get("evidence") and not inc.get("problem"):
            inc["problem"] = str(report["evidence"])[:1000]
        if kind == "references" and isinstance(report.get("references"), list):     # the latest set (refs.py)
            if _refs_sig(report["references"]) == _refs_sig(inc.get("references") or []):
                _save()
                return                                    # the same set again: no new step
            inc["references"] = report["references"][:8]
        if kind == "detected" and any(e.get("kind") == "detected" for e in inc.get("events") or []):
            _save()
            return                                        # re-detected while still open: one 'Detected' step per incident
        for r in report.get("confirmed_refs") or []:                                   # what a verified fix confirmed
            if isinstance(r, dict):
                k = _ref_key(r)
                if k not in {_ref_key(x) for x in inc.setdefault("confirmed_refs", [])}:
                    inc["confirmed_refs"].append({x: r.get(x) for x in ("kind", "title", "source")})
        _event(inc, kind, agent, str(report.get("detail") or ""),
               {k: report[k] for k in _KEEP if k in report})
        _save()


# short log-style labels (operator 2026-10-17: the console must read like an ops log, not prose)
_HOW = {"causal-measured": "measured directly", "operator-rule": "operator rule",
        "causal-proven": "proven by investigation", "causal": "LLM investigation", "ontology": "known fault pattern"}
_SRC = {"llm": "LLM", "learned": "learned fix", "rule": "operator rule", "operator": "operator approval"}
NOISE = ("restart:", "rollouts:", "log:", "log-anomaly:", "kpi:")


import re as _re  # noqa: E402

_AGENT = {"master-agent": "Master", "master": "Master", CP_AGENT: "5G Core agent", UPF_AGENT: "UPF agent",
          "infra-agent": "Infra agent", "cu-agent": "RAN CU agent", "du-agent": "RAN DU agent",
          "ran-layers-agent": "RAN layers agent"}
_LANE_TXT = {"sentinel": "the sentinel (5 s host network check)", "measured": "a measurement",
             "proven": "an investigation", "main": "the perception cycle"}


# what a check's id means, in words — the title when the failure itself left no sentence (live 2026-10-28: "The
# pods-not-unhealthy check failed", "The nf-ready:udr check failed" — internal names, and a double negative)
_ROOT_WORDS = (("nf-ready:", "{} was not running"), ("pods-not-unhealthy", "A pod could not start (missing image or crash)"),
               ("pods-not-wedged", "A pod was stuck while starting"), ("restart:", "{} restarted"),
               ("node:", "Server node {} was not ready"), ("server:", "Server {} could not be reached"),
               ("cu-n2:", "The CU {} lost its N2 link to the AMF"), ("cu-f1c:", "The CU {} lost its F1 link"),
               ("du-f1c:", "The DU {} lost its F1 link"), ("gnb-n2", "No gNodeB is connected to the AMF"))


def _root_words(root: str) -> str:
    for pre, words in _ROOT_WORDS:
        if root.startswith(pre):
            obj = root[len(pre):].split("/")[0]
            obj = obj.upper() if obj.isalpha() and len(obj) <= 5 else obj
            return words.format(obj) if "{}" in words else words
    t = _re.sub(r"[-_:]+", " ", root).strip()
    return t[:1].upper() + t[1:]


def _plain(s: str) -> str:
    t = _re.sub(r"^\S+ FAILED \[[^\]]*\]:\s*", "", str(s or "")).strip()
    return t[:1].upper() + t[1:] if t else ""


def _cmd_and_result(detail: str, result: str) -> tuple[str, str]:
    """'fix-x {} -> ok=True: ip route replace ... -> ok | re-check: f=ok' -> ('ip route replace ...', 're-check: f=ok')."""
    body = (result or detail.split(": ", 1)[1] if ": " in (result or detail) else (result or detail)).strip()
    cmd, _, rest = body.partition(" | ")
    cmd = _re.sub(r"\s*->\s*ok\s*$", "", cmd).strip()
    return cmd[:300], rest.strip()[:200]


def _refs_sig(refs: list) -> str:
    return "|".join(f"{r.get('id')}={r.get('kind')}:{r.get('source')}:{r.get('title')}" for r in refs or [])


def _ref_key(r: dict) -> tuple:
    return (str(r.get("kind")), str(r.get("source")), str(r.get("title")))


_REF_KIND = {"check": "TossiANAF check", "spec": "spec", "code": "code", "kb": "related spec", "experience": "past fix"}


def _ref_summary(refs: list) -> str:
    n: dict[str, int] = {}
    for r in refs or []:
        k = _REF_KIND.get(str(r.get("kind")), str(r.get("kind")))
        n[k] = n.get(k, 0) + 1
    return ", ".join(f"{k} ({v})" if v > 1 else k for k, v in n.items())


def _references(inc: dict) -> list[dict]:
    """The incident's references with what happened to them: cited by a fix's reason, confirmed by a verified fix."""
    cited = {i for e in inc.get("events") or [] for i in (e.get("refs_cited") or [])}
    conf = {_ref_key(r) for r in inc.get("confirmed_refs") or []}
    return [{**r, "cited": r.get("id") in cited, "confirmed": _ref_key(r) in conf} for r in inc.get("references") or []]


def _timeline(inc: dict) -> list[dict]:
    """The problem's story in plain sentences: who did what, when, why, with which command and what came of it."""
    out = []
    seen_detected, last_refs = False, None
    for e in inc.get("events") or []:
        k, who = e.get("kind"), _AGENT.get(str(e.get("agent")), str(e.get("agent") or ""))
        if k == "reopened":
            seen_detected = False         # a new occurrence: its own Detected / Diagnosed are shown (live 12-12)
        if k == "detected":
            if seen_detected:
                continue
            seen_detected = True
        if k == "references":
            sig = _refs_sig(e.get("references") or [])
            if sig == last_refs:
                continue
            last_refs = sig
        d = str(e.get("detail") or "")
        row = {"at": e.get("ts"), "kind": k, "agent": who}
        if k == "detected":
            row.update(title="Detected", text=f"Detected by {_LANE_TXT.get(e.get('lane'), 'its checks')}.")
            if e.get("method") in ("causal-measured", "operator-rule"):
                out.append(row)
                row = {"at": e.get("ts"), "kind": "diagnosed", "agent": who,
                       "title": "Diagnosed", "text": diagnosed_text(e.get("method"), d)}
        elif k == "opened" and not any(x.get("kind") == "detected" for x in inc.get("events") or []):
            row.update(title="Detected", text="Reported failing.")
        elif k == "reopened":
            row.update(title="Back again", text=f"The same problem came back (occurrence {len(inc.get('past') or []) + 1});"
                                                f" last fixed {_hms((inc.get('past') or [{}])[-1].get('closed'))} UTC.")
        elif k == "own-change":
            row.update(title="Caused by an TossiANAF change", text=d)
        elif k in ("diagnosing", "proven"):
            st_, _, cause = d.partition(": ") if ": " in d else ("", "", d)
            if k == "diagnosing" and not cause.strip():
                continue
            label = {"probable": "Probable cause (not proven yet)", "proven": "Cause proven",
                     "undetermined": "Not determined yet; best lead so far"}.get(st_.strip(), "Investigating")
            row.update(title="Diagnosed" if k == "proven" else "Investigating",
                       text=f"{'Cause proven' if k == 'proven' else label}: {cause}"
                            + (f" (model {e.get('model')})" if e.get("model") else ""))
        elif k == "references":
            refs = e.get("references") or []
            row.update(title="References", text=f"{len(refs)} found: {_ref_summary(refs)}.", refs=refs)
        elif k == "attributed":
            row.update(title="Linked", text=d)
        elif k == "symptom":
            row.update(title="Also caused", text=d)
        elif k == "handoff":
            row.update(title="Handed over", text=f"Repair handed to the executor: {d}")
        elif k == "execute":
            cmd, res = _cmd_and_result(d, str(e.get("result") or ""))
            src = _SRC.get(str(e.get("source")), str(e.get("source") or ""))
            row.update(title="Fix applied" if e.get("ok") is not False else "Fix failed",
                       text=f"Ran {e.get('action') or 'a change'} ({src}).", action=e.get("action"),
                       why=str(e.get("why") or ""), cmd=cmd, result=res, ok=e.get("ok", True), how=src,
                       based_on=list(e.get("refs_cited") or []))
        elif k == "auto-heal" and e.get("resolved"):
            row.update(title="Verified", text="Check healthy again; no other check regressed.",
                       confirmed=list(e.get("confirmed_refs") or []))
        elif k == "verified":
            row.update(title="Verified", text=d)
        elif k in ("not-verified", "research"):
            row.update(title="Not cleared yet", text=d.split(": ", 1)[-1])
        elif k == "harm":
            row.update(title="Fix broke something", text=d.split(": ", 1)[-1], ok=False)
        elif k == "rollback":
            row.update(title="Rolled back", text=d)
        elif k == "futile":
            row.update(title="Not repeated", text=d.replace("FUTILE: ", ""))
        elif k in ("escalate", "needs-operator", "stuck"):
            row.update(title="Needs action", text=d.split(": ", 1)[-1], ok=False)
        elif k == "learned":
            row.update(title="Learned", text=("Fix stored; next time it runs without the LLM."
                                              if "reinforced" not in d else
                                              "Stored fix worked again; trust score raised."))
        elif k == "resolved":
            row.update(title="Closed", text=d[:1].upper() + d[1:])
        elif k == "seen-before":
            row.update(title="Seen before", text=d[:1].upper() + d[1:])
        elif k == "parked":
            row.update(title="Parked — not affecting", text=d[:1].upper() + d[1:])
        elif k == "assessed":
            row.update(title="Affecting the service", text=d[:1].upper() + d[1:], ok=False)
        elif k == "unparked":
            row.update(title="Investigating again", text=d[:1].upper() + d[1:])
        elif k == "link-back":
            row.update(title="Link back", text=d[:1].upper() + d[1:])
        elif k == "symptom-back":
            row.update(title="Back", text=d[:1].upper() + d[1:])
        elif k == "service-back":
            row.update(title="Service back", text=d[:1].upper() + d[1:])
        elif k == "server-down":
            row.update(title="Server down", text=d[:1].upper() + d[1:])
        elif k == "recovery-step":                       # a server restart: one step of its stack back
            after = e.get("after_boot_s")
            row.update(title=str(e.get("title") or "Back"),
                       text=(f"{after} s after boot — " if after is not None else "") + d)
        else:
            continue
        out.append(row)
    return out


def _owner_agent(inc: dict, f: dict) -> str:
    from TossiANAF_core import target
    role = _OWNER_AGENT.get(str(inc.get("owner") or f.get("owner") or ""))
    who = str(inc.get("agent") or "")
    return who if who and role and target.role_of(who) == role else (role or who)


def problems(facts: dict | None = None, limit: int = 40, by_agent: dict | None = None) -> list[dict]:
    """One clean record per problem for the portal: what broke, its status, and its steps — detected -> diagnosed (how)
    -> fixed (which action, chosen how, by whom) -> verified -> learned — with the time each took."""
    with _LOCK:
        _load()
        incs = sorted(_STATE["incidents"].values(), key=lambda i: float(i.get("opened") or 0), reverse=True)[:limit]
    out = []
    from TossiANAF_core import service_truth
    try:
        from master_agent import known_good
        serving_now = bool(known_good.now_view().get("serving"))
    except Exception:  # noqa: BLE001
        serving_now = False
    for inc in incs:
        ev = inc.get("events") or []
        first = lambda *kinds, **m: next((e for e in ev if e.get("kind") in kinds  # noqa: E731
                                          and all(e.get(k) == v for k, v in m.items())), None)
        opened = float(inc.get("opened") or 0)
        det = first("detected")
        how_m = (det or {}).get("method") or ""
        proven = first("proven")
        diag_at = (det["ts"] if det and how_m in ("causal-measured", "operator-rule", "causal-proven", "ontology")
                   else proven["ts"] if proven else None)
        ex = [e for e in ev if e.get("kind") == "execute"]
        fix = next((e for e in ex if e.get("ok") is not False), ex[0] if ex else None)
        healed = first("auto-heal", resolved=True) or first("verified")
        learned = first("learned")
        needs = next((e for e in reversed(ev) if e.get("kind") in ("escalate", "harm", "needs-operator", "stuck")), None)
        closed = float(inc.get("closed") or 0) or None
        resolved = inc.get("status") == "resolved"
        if resolved and ((fix and fix.get("ok") is not False) or healed):
            status = "fixed"              # a fix that WORKED (a failed one, then a clear, is not a fix: live 2026-10-21
                                          # "restart-radio fixed it in 2 min" — both restarts failed; a CU restart did)
        elif resolved:
            status = "cleared"            # it went away without an agent's change (another fix, or by itself)
        elif inc.get("status") == "recovering":
            status = "fixing"             # its cause is gone (a cable back); what it took down is coming back
        elif inc.get("consequence_of"):
            status = "follows"            # a symptom of another problem: that one is fixed first
        elif inc.get("caused_by_change"):
            status = "own-change"         # a past event that began with one of TossiANAF's own changes
        elif needs and not healed:
            status = "needs-you"
        elif fix:
            status = "fixing"
        else:
            status = "diagnosing"
        if inc.get("parked") and closed is None:
            status = "cleared"
        elif status == "diagnosing" and closed is None and time.time() - float(inc.get("opened") or 0) > STALL_S:
            # never 'Investigating' for hours (operator 2026-10-21: "why is this 2 hr and 35 min ... why didn't it get
            # solved in 2-3 min?"): past STALL_S without a fix TossiANAF can make, it is the operator's to see — with the lead
            lead = next((str(e.get("detail") or "") for e in reversed(ev) if e.get("kind") in ("proven", "diagnosing")
                         and str(e.get("detail") or "").partition(": ")[2].strip()), "")
            status = "needs-you"
            ran = ran_lead() if _ran_owned(inc["root"], str(inc.get("owner") or "")) else ""
            needs = {"detail": ran or (f"investigated for {int((time.time() - float(inc.get('opened') or 0)) // 60)} min "
                                       f"without a fix TossiANAF can make"
                                       + (f" — best lead: {lead.partition(': ')[2][:200]}" if lead else ""))}
        # the fact as the incident's OWN agent reports it: two servers' infra agents both have pods-not-unhealthy (live
        # 2026-10-28: the healthy copy from one was taken for three's failing one — the incident lost its plain title)
        f = (by_agent or {}).get((inc.get("agent"), inc["root"])) or (facts or {}).get(inc["root"]) or {}
        open_now = closed is None
        degraded = serving_now and not service_truth.is_user_level(inc["root"]) and not inc["root"].startswith(REC)
        # the fact's CURRENT evidence describes the problem only while it still fails — after the fix it reads healthy
        # (live 2026-10-17: a fixed NAT problem was titled "MASQUERADE ... present")
        measured = inc.get("problem") or (str(f.get("evidence") or "")[:1000] if f.get("status") == "fail" else "")
        fixed_at = (healed or {}).get("ts") or (closed if resolved and fix else None)
        out.append({
            "where": where_of(inc.get("agent") or _OWNER_AGENT.get(str(inc.get("owner") or f.get("owner") or "")) or "",
                              inc.get("root") or ""),
            "id": inc["id"], "root": inc["root"], "owner": inc.get("owner") or f.get("owner") or "",
            # the owner's agent — the instance the incident recorded when it is one (infra-agent-192-168-1-113 is three's
            # infra agent, never "this server")
            "agent": _owner_agent(inc, f),
            "status": status, "noise": inc["root"].startswith(NOISE) or bool(degraded and open_now)
                                       or bool(inc.get("parked") and open_now),
            "parked": bool(inc.get("parked") and open_now),
            "degraded": bool(degraded and open_now), "caused_by_change": inc.get("caused_by_change"),
            "problem": (f"parked, not affecting the service ({inc['parked'].get('why')}) — {measured or inc['root']}"
                        if inc.get("parked") and open_now else
                        f"degraded while the service works — {measured or inc['root']}" if degraded and open_now
                        else measured or inc["root"]),
            "opened": opened, "closed": closed, "consequence_of": inc.get("consequence_of") or [],
            "occurrences": len(inc.get("past") or []) + 1, "first_opened": inc.get("first_opened") or opened,
            "services": inc.get("services") or [], "needs": (needs or {}).get("detail") if status == "needs-you" else "",
            "steps": {
                "detected": {"at": (det or {}).get("ts") or opened, "agent": (det or {}).get("agent") or inc.get("agent"),
                             "lane": (det or {}).get("lane")},
                "diagnosed": ({"at": diag_at, "how": _HOW.get(how_m, how_m or "investigated")} if diag_at else None),
                "fixed": ({"at": fix["ts"], "action": fix.get("action") or str(fix.get("detail") or "").split(" ")[0],
                           "agent": fix.get("agent"), "how": _SRC.get(str(fix.get("source")), fix.get("source") or ""),
                           "detail": str(fix.get("detail") or "")[:200], "ok": fix.get("ok", True)} if fix else None),
                "verified": ({"at": fixed_at} if fixed_at else None),
                "learned": ({"at": learned["ts"], "detail": str(learned.get("detail") or "")[:160]} if learned else None),
            },
            "attempts": len(ex),
            # the outage ends when the fix runs; verification (the harm check's wait) is its own step after it
            "time_to_fix_s": (round(float(fix["ts"]) - opened, 1) if fix and fixed_at else
                              round(fixed_at - opened, 1) if fixed_at else None),
            "verified_after_s": round(fixed_at - opened, 1) if fixed_at else None,
            "title": _plain(measured) or _root_words(inc["root"]),
            "symptoms": inc.get("symptoms") or [],
            "timeline": _timeline(inc),
            "references": _references(inc),
        })
        if inc["root"].startswith(REC):
            out[-1].update(_recovery_row(inc))
    return _fold_consequences(out)


def _fold_consequences(rows: list[dict]) -> list[dict]:
    """One problem, one row (operator 2026-10-22: "the same problem coming 2-3 times at the same time"): an open
    consequence whose cause is shown as an open row is listed under that row as a knock-on effect, not as a row of its
    own. A consequence whose cause is not shown keeps its row ('caused by another incident')."""
    shown = {r["root"]: r for r in rows if r.get("closed") is None}
    out = []
    for r in rows:
        cause = next((shown[c] for c in r.get("consequence_of") or [] if c in shown and c != r["root"]), None)
        if r.get("status") == "follows" and r.get("closed") is None and cause is not None:
            line = r.get("title") or r["root"]
            if line not in (cause.get("symptoms") or []):
                cause["symptoms"] = list(cause.get("symptoms") or []) + [line]
            continue
        out.append(r)
    return out


# ---- a server restart, as ONE incident on the console (operator 2026-10-21: "my dashboard should show these things,
# when it's doing this — it didn't show anything while TossiANAF was fixing our server env after the reboot") -----------
REC = "recovery:"
BLIP_S = 300                   # a server that answers again without having restarted: a network interruption


def _hms(t) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(float(t))) if t else "?"


def _rec_incident(server: str, opened: float, agent: str) -> dict:
    root = REC + server
    inc = _STATE["incidents"].get(root)
    if inc is None or inc.get("status") == "resolved" and opened > float(inc.get("closed") or 0):
        _STATE["seq"] += 1
        inc = _STATE["incidents"][root] = {"id": f"INC-{_STATE['seq']:04d}", "root": root, "owner": "infra",
                                           "agent": agent, "opened": opened, "status": "open",
                                           "services": ["platform"], "events": [], "recovery": {}}
    return inc


def _at(inc: dict, kind: str, agent: str, detail: str, ts: float, extra: dict | None = None) -> None:
    _event(inc, kind, agent, detail, extra)
    inc["events"][-1]["ts"] = float(ts)
    inc["events"].sort(key=lambda e: float(e.get("ts") or 0))


def _recovery_pass(merged: dict) -> None:
    """down (the central watch waits for it) -> booted -> each step of its known-good stack with its time after boot ->
    service delivered. The executor measures the steps (recovery:<server>, TossiANAF_core.known_good_restore.recovery)."""
    now = time.time()
    for fid, f in merged.items():
        if fid.startswith("server:") and f.get("down_since"):
            n = fid[len("server:"):]
            inc = _rec_incident(n, float(f["down_since"]), f"infra-agent-{n}")
            if inc.get("status") != "resolved" and not any(e.get("kind") == "server-down" for e in inc["events"]):
                _at(inc, "server-down", "infra-agent",
                    f"server {n} stopped answering at {_hms(f['down_since'])} UTC — waiting for it to come back (a "
                    f"restart takes a few minutes); its known-good stack is brought back when it does",
                    float(f["down_since"]))
                inc["problem"] = f"Server {n} is down since {_hms(f['down_since'])} UTC — waiting for it to come back"
    seen = set()
    for fid, f in merged.items():
        if not fid.startswith(REC):
            continue
        rv, n = f.get("recovery") or {}, fid[len(REC):]
        boot = float(rv.get("booted_at") or 0)
        if not boot:
            continue
        seen.add(fid)
        agent = str(f.get("agent") or f"infra-agent-{n}")
        inc = _STATE["incidents"].get(fid)
        if inc is not None and inc.get("status") == "resolved" and float((inc.get("recovery") or {}).get("booted_at")
                                                                          or 0) == boot:
            continue                                   # this restart is already told
        if inc is None or inc.get("status") == "resolved":
            inc = _rec_incident(n, boot, agent)
        inc["agent"], inc["recovery"] = agent, rv
        done = set(inc.setdefault("steps_done", []))
        for st in rv.get("steps") or []:
            if st.get("ok") and st.get("key") not in done and st.get("at"):
                after = st.get("after_boot_s")
                _at(inc, "recovery-step", agent, str(st.get("how") or ""), float(st["at"]),
                    {"title": st.get("title"), "after_boot_s": after, "step": st.get("key")})
                inc["steps_done"].append(st.get("key"))
        steps = rv.get("steps") or []
        back = [s for s in steps if s.get("ok")]
        left = [s for s in steps if not s.get("ok")]
        down = next((e for e in inc["events"] if e.get("kind") == "server-down"), None)
        if rv.get("done") and inc.get("status") != "resolved":
            took = float(rv["done_at"]) - boot
            total = float(rv["done_at"]) - float(inc["opened"])
            inc["problem"] = (f"Server {n} restarted at {_hms(boot)} UTC — its known-good stack was back "
                              f"{int(took)} s after boot" + (f" ({int(total)} s after it went down)" if down else ""))
            inc["status"], inc["closed"] = "resolved", float(rv["done_at"])
            _at(inc, "resolved", "master", f"known-good stack back {int(took)} s after boot: "
                                           f"{', '.join(s['title'] for s in back)}", float(rv["done_at"]))
        elif not rv.get("done"):
            inc["problem"] = (f"Server {n} restarted at {_hms(boot)} UTC — {len(back)}/{len(steps)} back; waiting: "
                              f"{left[0]['title']}" + (f" ({left[0].get('waiting')})" if left and left[0].get('waiting')
                                                       else "") if left else f"Server {n} restarted at {_hms(boot)} UTC")
    try:
        from master_agent import known_good
        served_now = bool(known_good.now_view().get("serving"))
    except Exception:  # noqa: BLE001
        served_now = False
    for root, inc in list(_STATE["incidents"].items()):
        if root.startswith(REC) and inc.get("incomplete") and served_now:
            # the restart window ran out before the stack came back, but it is back now: say so and close it (live
            # 2026-10-21: "4/5 back; waiting: Service delivered" stayed 'Needs action' for 3.5 h after the phone was back)
            inc.pop("incomplete", None)
            inc["status"], inc["closed"] = "resolved", now
            _event(inc, "service-back", "master", "UEs are served again — the stack is back "
                                                  f"({int(now - float(inc['opened'])) // 60} min after the restart)")
            continue
        if not root.startswith(REC) or inc.get("status") == "resolved" or root in seen:
            continue
        srv = merged.get("server:" + root[len(REC):]) or {}
        if srv.get("down_since"):
            inc.pop("back_at", None)
            continue
        inc.setdefault("back_at", now)
        if now - float(inc["back_at"]) < BLIP_S:
            continue
        rv = inc.get("recovery") or {}
        if rv:                                         # the restart window ended before the stack came back
            left = [s["title"] for s in rv.get("steps") or [] if not s.get("ok")]
            _event(inc, "escalate", "master", f"not back within the restart window: still waiting for {left}")
            inc["incomplete"] = True
        else:                                          # it answers again without having restarted
            _event(inc, "resolved", "master", "the server answers again; it did not restart (a network interruption)")
            inc["problem"] = f"Server {root[len(REC):]} did not answer for a while (it did not restart)"
        inc["status"], inc["closed"] = "resolved", now


def _recovery_row(inc: dict) -> dict:
    """The console's fields for a restart incident (problems())."""
    ev = inc.get("events") or []
    rv = inc.get("recovery") or {}
    resolved = inc.get("status") == "resolved"
    acted = [e for e in ev if e.get("kind") == "recovery-step" and "by TossiANAF" in str(e.get("detail") or "")]
    stepped = [e for e in ev if e.get("kind") == "recovery-step"]
    status = ("needs-you" if inc.get("incomplete") else "fixed" if resolved
              else "fixing" if stepped or rv else "diagnosing")
    fix = acted[0] if acted else next((e for e in stepped if e.get("step") == "cluster"), None)
    closed = float(inc.get("closed") or 0) or None
    return {
        "status": status, "noise": False, "degraded": False,
        "needs": next((e.get("detail") for e in reversed(ev) if e.get("kind") == "escalate"), "") if inc.get("incomplete") else "",
        "steps": {
            "detected": {"at": float(inc.get("opened") or 0), "agent": inc.get("agent"), "lane": "main"},
            "diagnosed": ({"at": float(rv["booted_at"]), "how": "measured directly (boot vs known-good record)"}
                          if rv.get("booted_at") else None),
            "fixed": ({"at": fix["ts"], "action": "restore-known-good" if acted else "boot units",
                       "agent": fix.get("agent"), "how": "TossiANAF" if acted else "TossiANAF boot units",
                       "detail": str(fix.get("detail") or "")[:200], "ok": True} if fix else None),
            "verified": ({"at": closed} if resolved and not inc.get("incomplete") else None),
            "learned": None,
        },
        "time_to_fix_s": round(closed - float(inc["opened"]), 1) if closed and not inc.get("incomplete") else None,
        "verified_after_s": round(closed - float(inc["opened"]), 1) if closed and not inc.get("incomplete") else None,
        "recovery": rv,
    }


# ---- a cable / port fault: told until what it took down is back (operator 2026-10-21, after a 2-min LAN cut between
# the RAN and the core: "it's just doing lossy link, that's it, nothing else") ------------------------------------------
PHYSICAL = ("site-link:", "server-nic:")
RECOVER_WAIT_S = 600


def _after_physical(inc: dict, fid: str, merged: dict) -> bool:
    """The link answers again: link back -> each thing it took down back (its symptoms) -> the service delivered again,
    with the outage time. True when that story is complete (the incident then closes)."""
    now = time.time()
    if not inc.get("link_back"):
        inc["link_back"] = now
        inc["status"] = "recovering"
        _event(inc, "link-back", "master", f"the link answers again after {int(now - float(inc['opened']))} s — "
                                           f"waiting for what it took down to come back")
    for s in inc.get("symptoms") or []:
        f = merged.get(s)
        if s not in inc.setdefault("back", []) and (f is None or f.get("status") in ("ok", "n/a")):
            inc["back"].append(s)
            _event(inc, "symptom-back", "master", f"{s} is healthy again")
    try:
        from master_agent import known_good
        served = bool(known_good.now_view().get("serving"))
    except Exception:  # noqa: BLE001
        served = False
    left = [s for s in inc.get("symptoms") or [] if s not in inc["back"]]
    down = int(float(inc["link_back"]) - float(inc["opened"]))
    if served or (not left and now - float(inc["link_back"]) > 120) or now - float(inc["link_back"]) > RECOVER_WAIT_S:
        after = int(now - float(inc["link_back"]))
        if served:
            _event(inc, "service-back", "master", f"UEs are served again {after} s after the link came back "
                                                  f"(outage {int(now - float(inc['opened']))} s)")
        inc["problem"] = (f"The link was cut for {down} s; " + (f"the service was back {after} s after it returned"
                          if served else f"still not back after {after} s: {left}"))
        return True
    inc["problem"] = f"The link was cut for {down} s and is back — waiting for: {left or 'the UEs to be served again'}"
    return False


# ---- stalled incidents: is it hurting the stack? (operator 2026-10-21: "is it affecting our stack and env? if yes, find
# the solution clearly, execute it and learn; if not, find as much as you can, save it, and that's it — so if it comes
# again TossiANAF knows we already researched it, checks whether it affects us NOW, and only then proceeds, with that
# context, without taking much time") ----------------------------------------------------------------------------------
KNOWN_DECIDE_S = int(os.getenv("TOSSIANAF_KNOWN_DECIDE_S", "60"))   # a finding seen before: decide after this, not STALL_S


DATA_PATH_LAYERS = ("ran-transport", "n4", "session", "host-datapath", "upf-bess", "user-plane")


def _impact(inc: dict, merged: dict, att: dict, serving: bool) -> tuple[bool, str]:
    """(affecting, why), MEASURED: the root breaks a service (the judge names it as a service's first failure), or the
    service is not delivered and the root causes a failing UE-level check (causality over every agent's facts)."""
    from master_agent import judge
    from TossiANAF_core import actgate, service_truth
    root = inc["root"]
    gone = _sims_off_network(merged.get(root) or {}, merged)
    if gone:
        # its own evidence is about SIM(s) that are not on the network now (live 2026-10-22: a session the SMF still
        # held for a SIM that left the day before showed 'needs you' during an outage of another phone)
        return False, f"it concerns {gone} — not on the network now, so no user is affected"
    if inc.get("services"):
        return True, f"it is the first failure of {inc['services']}"
    # never 'not affecting' (live 2026-10-21: the phone's failing registration journey, the cell off air and the AMF's
    # unreadable UE context were parked as 'not affecting' and hidden while the phone had no network for an hour)
    if root.startswith(PREVENTS_OUTAGE):
        return True, "its repair prevents the next outage of the RAN / core"
    if service_truth.is_user_level(root) or root.startswith(("ue-journey:", "ue-service:")):
        return True, "it IS the user's service (a UE, its session, its data path, the gNB's N2)"
    if root.startswith(judge.RAN_PATH + actgate.CORE + actgate.RAN) and not serving:
        return True, "a RAN path / core function is failing and no UE is served"
    # a failing root ON the user's data path while no UE is served is never parked (live 2026-11-15: the UPF's route back
    # to the gNB, layer host-datapath, was parked as 'not affecting' while the phone had no internet; no repair came)
    from TossiANAF_core import layers
    n = layers.layer(root)
    if not serving and n < len(layers.LAYERS) and layers.LAYERS[n][0] in DATA_PATH_LAYERS:
        return True, f"the service is not delivered and it is on the user's data path ({layers.LAYERS[n][0]})"
    hit = sorted(f for f, ups in (att.get("up") or {}).items()
                 if root in ups and service_truth.is_user_level(f) and (merged.get(f) or {}).get("status") == "fail")
    if hit and not serving:
        return True, f"the service is not delivered and it causes {hit[:4]}"
    return False, ("the service is delivered (a UE has data both ways)" if serving else
                   "no service names it as its failure and it causes no failing UE-level check")


_IMSI = _re.compile(r"imsi-?(\d{14,15})")


def _sims_off_network(f: dict, merged: dict) -> list[str]:
    """The SIMs a fact is about (its own fields / evidence) when NONE of them is registered now ([] otherwise)."""
    named = sorted(set(_IMSI.findall(" ".join(str(f.get(k) or "") for k in ("supi", "imsi", "evidence")))))
    if not named:
        return []
    on = {i for i in named if (merged.get(f"ue:{i}") or {}).get("status") == "ok"}
    return [] if on else [f"imsi-{i}" for i in named]


def _lead(inc: dict) -> str:
    return next((str(e.get("detail") or "").partition(": ")[2].strip() for e in reversed(inc.get("events") or [])
                 if e.get("kind") in ("proven", "diagnosing") and str(e.get("detail") or "").partition(": ")[2].strip()),
                "")


def _remember(inc: dict, affecting: bool, why: str) -> dict:
    """What TossiANAF found about this root, kept across incidents and restarts (persisted with the registry)."""
    now = time.time()
    fnd = _STATE.setdefault("findings", {}).setdefault(inc["root"], {"root": inc["root"], "first_seen": inc["opened"],
                                                                     "times": 0, "incidents": []})
    if inc["id"] not in fnd["incidents"]:
        fnd["incidents"] = (fnd["incidents"] + [inc["id"]])[-10:]
        fnd["times"] += 1
    lead = _lead(inc)
    fnd.update(last_seen=now, affecting=affecting, why=why,
               evidence=str(inc.get("problem") or "")[:1000] or fnd.get("evidence", ""),
               cause=lead[:400] or fnd.get("cause", ""),
               researched_min=int(fnd.get("researched_min", 0) + (now - float(inc["opened"])) // 60),
               refs=[str(r.get("title") or "") for r in (inc.get("references") or [])][:6] or fnd.get("refs", []))
    return fnd


def _offer_deeper(inc: dict, fnd: dict, affecting: bool) -> None:
    """The operator decides whether it is worth a deep investigation (the agents' 'continue research', resumed from
    what was found)."""
    try:
        from master_agent import status_api
        agent = str(inc.get("agent") or "")
        status_api._add_approval({
            "ts": time.time(), "agent": agent, "action": "continue-research",
            "args": {"research_key": f"{agent}:fact:{inc['root']}"}, "fault_id": f"fact:{inc['root']}",
            "request": f"investigate {inc['root']} deeper",
            "detail": (f"{'AFFECTING' if affecting else 'Not affecting'} the service ({fnd.get('why')}). TossiANAF looked "
                       f"for {fnd.get('researched_min', 0)} min" + (f"; what it found: {fnd['cause'][:220]}"
                                                                    if fnd.get("cause") else "")
                       + (". It is parked: no more model time unless it starts to affect the service."
                          if not affecting else ". No fix TossiANAF can make yet.") + " Investigate deeper?"),
            "reason": "stalled investigation — your call", "no_refresh": True, "hold_on_expiry": True})
    except Exception:  # noqa: BLE001 — the card is best-effort; the incident says it all
        pass


def _stall_pass(merged: dict, att: dict) -> None:
    """Each judge cycle, for incidents still under investigation: past STALL_S (KNOWN_DECIDE_S for a root researched
    before) the impact decides — not affecting: remembered and PARKED (no more model time; the operator may ask for a
    deep investigation); affecting: remembered, told, investigation continues. A parked one that starts affecting
    the service wakes up."""
    try:
        from master_agent import known_good
        serving = bool(known_good.now_view().get("serving"))
    except Exception:  # noqa: BLE001
        serving = False
    now = time.time()
    for root, inc in _STATE["incidents"].items():
        if inc.get("status") in ("resolved", "recovering") or root.startswith(REC) or inc.get("consequence_of"):
            continue
        if any(e.get("kind") in ("execute", "auto-heal") for e in inc.get("events") or []):
            continue                                   # a fix is under way: not stalled
        known = (_STATE.get("findings") or {}).get(root)
        if known and not inc.get("seen_before"):
            inc["seen_before"] = True
            _event(inc, "seen-before", "master",
                   f"seen {known.get('times', 0)} time(s) before (last {time.strftime('%Y-%m-%d %H:%M', time.gmtime(float(known.get('last_seen') or now)))} UTC)"
                   + (f"; researched {known.get('researched_min', 0)} min: {str(known.get('cause'))[:200]}"
                      if known.get("cause") else "") + " — checking whether it affects the service now")
        wait = KNOWN_DECIDE_S if known else STALL_S
        if now - float(inc.get("opened") or now) < wait:
            continue
        affecting, why = _impact(inc, merged, att, serving)
        if inc.get("parked"):
            if affecting:
                inc.pop("parked", None)
                _event(inc, "unparked", "master", f"now AFFECTING the service ({why}) — investigating again, starting "
                                                  f"from what was found before")
            continue
        if inc.get("assessed") == ("affecting" if affecting else "not"):
            continue
        fnd = _remember(inc, affecting, why)
        inc["assessed"] = "affecting" if affecting else "not"
        if affecting:
            _event(inc, "assessed", "master", f"AFFECTING the service ({why}); investigated "
                                              f"{int((now - float(inc['opened'])) // 60)} min without a fix TossiANAF can "
                                              f"make" + (f" — best lead: {fnd['cause'][:200]}" if fnd.get("cause") else ""))
        else:
            inc["parked"] = {"since": now, "why": why}
            _event(inc, "parked", "master", f"not affecting the service ({why}). What TossiANAF found is saved"
                                            + (f": {fnd['cause'][:200]}" if fnd.get("cause") else "")
                                            + ". Parked: no more model time unless it starts to affect the service; "
                                              "next time it is recognised at once")
        if not known and not affecting:
            # an OPTIONAL deeper look at something parked; a fault that affects the service is never put behind the
            # operator's approval — it is worked on autonomously (operator 2026-10-21: "and asking for my approve and
            # continue investigating, for that same error")
            _offer_deeper(inc, fnd, affecting)


def parked(root: str) -> str:
    """Why `root` gets no model time ('' = it may): parked because it does not affect the service."""
    with _LOCK:
        inc = _STATE["incidents"].get(root) or {}
        p = inc.get("parked") if inc.get("status") != "resolved" else None
        return f"parked — not affecting the service ({p['why']}); its findings are saved" if p else ""


def unpark(root: str, by: str = "operator") -> None:
    with _LOCK:
        _load()
        inc = _STATE["incidents"].get(root)
        if inc and inc.get("parked"):
            inc.pop("parked", None)
            inc["assessed"] = "deeper"
            _event(inc, "unparked", by, "the operator asked for a deep investigation — resuming from what was found")
            _save()


def findings() -> list[dict]:
    with _LOCK:
        _load()
        return sorted((_STATE.get("findings") or {}).values(), key=lambda f: -float(f.get("last_seen") or 0))
