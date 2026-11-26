# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
change_records.py — the master's view of every operator change (design §11.5): plans and their transactions as the
executors report them (Notification-T `change-record`), for the dashboard and for the operator's decisions.

A mirror, not the source of truth: each executor's TxnStore is. A record that arrives out of order never moves a
transaction backwards (newer `updated_at` wins), and the operator's approve / cancel / answer go to the executor that
holds the plan, which checks the approval itself (operator token + plan fingerprint).
"""
from __future__ import annotations

import json
import os
import threading
import time

KEEP_S = int(os.getenv("TOSSIANAF_CHANGE_RECORDS_KEEP_S", str(30 * 86400)))
MAX_PLANS = 300
TERMINAL = {"committed", "rolled-back", "refused", "failed", "cancelled"}

_LOCK = threading.Lock()
_STATE: dict = {"plans": {}, "txns": {}}
_LOADED = {"done": False}


def _path() -> str:
    from TossiANAF_core import config
    return os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", "change_records.json")


def _load() -> None:
    if _LOADED["done"]:
        return
    _LOADED["done"] = True
    try:
        with open(_path()) as fh:
            data = json.load(fh)
        _STATE["plans"] = dict(data.get("plans") or {})
        _STATE["txns"] = dict(data.get("txns") or {})
    except (OSError, ValueError):
        pass


def _save() -> None:
    tmp = f"{_path()}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w") as fh:
            json.dump(_STATE, fh, default=str)
        os.replace(tmp, _path())
    except OSError:
        pass


def _prune(now: float) -> None:
    plans, txns = _STATE["plans"], _STATE["txns"]
    for tid in [t for t, x in txns.items() if x.get("state") in TERMINAL
                and now - float(x.get("updated_at") or 0) > KEEP_S]:
        txns.pop(tid, None)
    live = {x.get("plan_id") for x in txns.values()}
    old = sorted((p for p in plans.values() if p["id"] not in live), key=lambda p: float(p.get("created_at") or 0))
    for p in old[:max(0, len(plans) - MAX_PLANS)] + [p for p in old if now - float(p.get("expires_at") or 0) > KEEP_S]:
        plans.pop(p["id"], None)


def record(params: dict) -> dict:
    """{kind: "plan", plan: {...}} | {kind: "txn", txn: {...}} from an executor."""
    kind = params.get("kind")
    now = time.time()
    with _LOCK:
        _load()
        if kind == "plan" and isinstance(params.get("plan"), dict) and params["plan"].get("id"):
            p = dict(params["plan"])
            p["executor"] = p.get("executor") or params.get("by") or "?"
            p["received_at"] = now
            _STATE["plans"][p["id"]] = p
        elif kind == "txn" and isinstance(params.get("txn"), dict) and params["txn"].get("id"):
            t = dict(params["txn"])
            cur = _STATE["txns"].get(t["id"])
            if cur and float(cur.get("updated_at") or 0) > float(t.get("updated_at") or 0):
                return {"recorded": False, "reason": "older than the record held"}
            t["executor"] = t.get("executor") or params.get("by") or "?"
            _STATE["txns"][t["id"]] = t
        else:
            return {"recorded": False, "reason": "kind plan|txn with an id required"}
        _prune(now)
        _save()
    return {"recorded": True}


def _row(p: dict, txns: list[dict]) -> dict:
    t = max(txns, key=lambda x: float(x.get("updated_at") or 0)) if txns else None
    state = t["state"] if t else {"ok": "planned", "clarify": "question", "refused": "refused"}.get(p.get("verdict"),
                                                                                                  "planned")
    if p.get("superseded_by") and not t:
        state = "replaced"
    return {"id": p["id"], "intent": p.get("intent", ""), "operator": p.get("operator", ""), "state": state,
            "replaced_by": p.get("superseded_by"),
            "verdict": p.get("verdict"), "policy": p.get("policy"), "targets": p.get("targets") or [],
            "executor": p.get("executor"), "created_at": p.get("created_at"),
            "updated_at": max(float(p.get("received_at") or 0), float((t or {}).get("updated_at") or 0)),
            "txn": t, "attempts": len(txns), "needs": _needs(p, t)}


def _needs(p: dict, t: dict | None) -> str:
    """What the operator must do now ('' = nothing)."""
    state = (t or {}).get("state")
    if p.get("superseded_by") and not t:
        return ""
    if p.get("verdict") == "clarify" or state == "clarifying":
        return "answer"
    if state == "awaiting-approval" or (p.get("approval") and not t and p.get("verdict") == "ok"):
        return "approve"
    if state == "paused":
        return "resume-or-cancel"
    if state == "failed":
        return "check"
    return ""


def snapshot(limit: int = 50) -> dict:
    with _LOCK:
        _load()
        by_plan: dict[str, list] = {}
        for t in _STATE["txns"].values():
            by_plan.setdefault(t.get("plan_id"), []).append(t)
        rows = [_row(p, by_plan.get(p["id"], [])) for p in _STATE["plans"].values()]
    rows.sort(key=lambda r: -r["updated_at"])
    return {"changes": rows[:limit], "open": sum(1 for r in rows if r["state"] not in TERMINAL | {"planned"}),
            "needs_operator": sum(1 for r in rows if r["needs"])}


def get(cid: str) -> dict | None:
    """A plan (with its transactions) by plan id, or by one of its transaction ids."""
    with _LOCK:
        _load()
        t = _STATE["txns"].get(cid)
        pid = t.get("plan_id") if t else cid
        p = _STATE["plans"].get(pid)
        if p is None:
            return None
        txns = sorted((x for x in _STATE["txns"].values() if x.get("plan_id") == pid),
                      key=lambda x: float(x.get("created_at") or 0))
        return {**_row(p, txns), "plan": p, "transactions": txns}


def act(cid: str, op: str, body: dict) -> dict:
    """The operator's decision on a change, forwarded to the executor that holds it (the request carries the
    operator's approval: the executor checks the token and, for approve, the plan fingerprint)."""
    rec = get(cid)
    if rec is None:
        return {"ok": False, "error": f"no change {cid}"}
    newer = (rec.get("plan") or {}).get("superseded_by")
    if newer:                                    # answered already: the operator acts on the plan that replaced it
        return {"ok": False, "error": f"this plan was replaced by {newer}", "plan_id": newer}
    from TossiANAF_core import psop_driver
    exe, plan, t = rec["executor"], rec["plan"], rec.get("txn") or {}
    by = str(body.get("_by") or "operator")
    if op == "approve":
        params = {"plan_id": plan["id"], "approve": True, "fingerprint": body.get("fingerprint") or "", "by": by}
        if t.get("state") in ("awaiting-approval", "paused"):
            params["txn_id"] = t["id"]
        skill = "execute"
    elif op == "execute":
        params, skill = {"plan_id": plan["id"], "by": by}, "execute"
    elif op == "resume":
        params, skill = {"txn_id": t.get("id"), "by": by}, "execute"
    elif op == "cancel":
        params, skill = {"txn_id": t.get("id"), "by": by}, "cancel-change"
    elif op == "answer":
        from master_agent import profiles
        params, skill = {"plan_id": plan["id"], "answers": body.get("answers") or {}, "by": by, "negotiate": False,
                         "profiles": [p for p in (profiles.get(x["name"]) for x in profiles.listing()) if p]}, \
            "plan-change"
    else:
        return {"ok": False, "error": f"unknown operation {op}"}
    if op in ("resume", "cancel") and not params.get("txn_id"):
        return {"ok": False, "error": "this change has no transaction to act on"}
    import asyncio
    try:      # in THIS thread: the operator's approval (a context variable) must travel with the call
        outcome = asyncio.run(asyncio.wait_for(psop_driver.call_skill(exe, skill, params), 90))
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": f"{exe} did not answer: {type(e).__name__}"}
    res = psop_driver._result(outcome) or {}
    err = (res.get("error") if isinstance(res.get("error"), str) else None) or outcome.get("error")
    new_id = res.get("plan_id")
    if op == "answer" and new_id and new_id != plan["id"]:
        # live 2026-10-18: each answer made a new plan while the panel kept the old one asking — ten clicks, ten plans
        with _LOCK:
            old = _STATE["plans"].get(plan["id"])
            if old is not None:
                old["superseded_by"] = new_id
                _save()
        if body.get("run") and not err and res.get("state") == "ok":   # "accept and continue": the operator consented
            try:
                run = asyncio.run(asyncio.wait_for(psop_driver.call_skill(exe, "execute",
                                                                          {"plan_id": new_id, "by": by}), 90))
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "error": f"accepted, but {exe} did not start it: {type(e).__name__}",
                        "plan_id": new_id}
            r2 = psop_driver._result(run) or {}
            e2 = (r2.get("error") if isinstance(r2.get("error"), str) else None) or run.get("error")
            return {"ok": not e2, **({"error": str(e2)} if e2 else {}), **{k: v for k, v in r2.items() if k != "error"},
                    "plan_id": new_id, "answer": r2.get("answer") or "accepted and started", "record": get(new_id)}
    return {"ok": not err, **({"error": str(err)} if err else {}), **{k: v for k, v in res.items() if k != "error"},
            "record": get(new_id if op == "answer" and new_id else cid)}
