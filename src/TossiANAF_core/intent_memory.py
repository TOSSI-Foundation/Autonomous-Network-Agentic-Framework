# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
intent_memory.py — what an operator intent that was ACHIEVED (goal verified afterwards) did, so the next similar
intent starts from a procedure that is known to work instead of rediscovering it.

Only verified outcomes are stored: the intent, the typed changes that achieved it (secrets masked) and the evidence
the goal check cited. A recalled procedure is a starting point for the model, never replayed blindly — the goal is
checked again afterwards, and a procedure that did not achieve a later intent is scored down (and no longer offered
once it has failed more often than it worked). Research notes of a FAILED attempt are never kept across intents
(2026-09-28: one shared research slot replayed 22-Sep history into a 28-Sep intent).
"""
from __future__ import annotations

import hashlib
import json
import re
import time

from TossiANAF_core import memory, semantic

SIM_WORDS = 0.6          # token overlap that counts as "the same kind of intent" when vector recall is unavailable


def _norm(intent: str) -> str:
    """The operator's intent alone: the planner's wording of a step ("(This plan step: ...)") is not part of it."""
    t = re.split(r"\(\s*this plan step:", str(intent or ""), maxsplit=1, flags=re.I)[0]
    return re.sub(r"\s+", " ", t.strip().lower())


def key_of(intent: str) -> str:
    return "intent:" + hashlib.sha1(_norm(intent).encode()).hexdigest()[:16]


def _db():
    con = memory._learned_db()
    con.execute("CREATE TABLE IF NOT EXISTS intents(key TEXT PRIMARY KEY, intent TEXT, agent TEXT, procedure TEXT, "
                "evidence TEXT, worked INT DEFAULT 0, failed INT DEFAULT 0, ts REAL)")
    return con


def remember(intent: str, agent: str, procedure: list[dict], evidence: str) -> None:
    """An intent ACHIEVED (its goal verified): keep what did it. `procedure` = the typed changes, in order."""
    if not procedure:
        return                                            # met without a change: nothing to reuse
    from TossiANAF_core import checks
    proc = [{"action": p.get("action"), "args": checks._mask(p.get("args") or {})} for p in procedure]
    k = key_of(intent)
    con = _db()
    row = con.execute("SELECT worked FROM intents WHERE key=?", (k,)).fetchone()
    if row:
        con.execute("UPDATE intents SET procedure=?, evidence=?, worked=worked+1, ts=? WHERE key=?",
                    (json.dumps(proc), evidence[:600], time.time(), k))
    else:
        con.execute("INSERT INTO intents(key, intent, agent, procedure, evidence, worked, failed, ts) "
                    "VALUES(?,?,?,?,?,1,0,?)", (k, _norm(intent), agent, json.dumps(proc), evidence[:600], time.time()))
    con.commit()
    try:
        semantic.remember_incident(agent, k, {"probableCause": "operator-intent"}, [_norm(intent)],
                                   json.dumps(proc)[:500], worked=True)
    except Exception:  # noqa: BLE001 — the vector store is a help, not a requirement
        pass


def did_not_work(intent_key: str) -> None:
    """A recalled procedure was tried for a new intent and the goal was still not met."""
    con = _db()
    con.execute("UPDATE intents SET failed=failed+1 WHERE key=?", (intent_key,))
    con.commit()


def _words(t: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", _norm(t)))


def recall(intent: str, k: int = 2) -> list[dict]:
    """Procedures that achieved this intent or a similar one: the same intent first, then vector recall (Milvus),
    then word overlap. Only procedures that worked more often than they failed."""
    con = _db()
    rows = {r[0]: {"key": r[0], "intent": r[1], "procedure": json.loads(r[2] or "[]"), "evidence": r[3],
                   "worked": r[4], "failed": r[5]}
            for r in con.execute("SELECT key, intent, procedure, evidence, worked, failed FROM intents")}
    good = {kk: v for kk, v in rows.items() if v["worked"] > v["failed"]}
    out: list[dict] = []
    if key_of(intent) in good:
        out.append({**good[key_of(intent)], "match": "same intent"})
    try:
        for hit in semantic.recall_similar(_norm(intent), k=k + 2, worked_only=True):
            kk = str(hit.get("fault_id") or "")
            if kk in good and all(o["key"] != kk for o in out):
                out.append({**good[kk], "match": f"similar intent (cosine {hit.get('similarity', hit.get('sim', ''))})"})
    except Exception:  # noqa: BLE001
        pass
    w = _words(intent)
    for kk, v in sorted(good.items(), key=lambda kv: -kv[1]["worked"]):
        if all(o["key"] != kk for o in out) and w:
            ov = len(w & _words(v["intent"])) / max(1, len(w | _words(v["intent"])))
            if ov >= SIM_WORDS:
                out.append({**v, "match": f"similar wording ({ov:.2f})"})
    return out[:k]
