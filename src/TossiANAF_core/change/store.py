# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
store.py — the TxnStore: plans, transactions, their events, idempotency keys and quarantined resources (design §7.7).

SQLite in WAL mode with synchronous=FULL: a transition is on disk before the engine does anything that depends on it,
so a crash at any point resumes from a known state. One file per executor agent instance (the executor, not the
master, is the source of truth for its transactions). Thread-safe: one connection, one lock, short transactions.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Iterable

from TossiANAF_core.change.model import TERMINAL, ChangePlan, NotFound, Txn, TxnState, decode, encode

KEEP_S = int(os.getenv("TOSSIANAF_CHANGE_KEEP_S", str(30 * 86400)))      # finished records kept this long
EVENTS_IN_TXN = 200                                                    # the txn body keeps the newest; the table all

_SCHEMA = """
CREATE TABLE IF NOT EXISTS plans(id TEXT PRIMARY KEY, fingerprint TEXT, created REAL, expires REAL, verdict TEXT,
                                 body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS txns(id TEXT PRIMARY KEY, plan_id TEXT NOT NULL, state TEXT NOT NULL, stage INT,
                                updated REAL, body TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS txns_state ON txns(state);
CREATE INDEX IF NOT EXISTS txns_plan ON txns(plan_id);
CREATE TABLE IF NOT EXISTS txn_events(txn_id TEXT NOT NULL, seq INTEGER NOT NULL, at REAL, kind TEXT, body TEXT,
                                      PRIMARY KEY(txn_id, seq));
CREATE TABLE IF NOT EXISTS idem(key TEXT PRIMARY KEY, txn_id TEXT, result TEXT, at REAL);
CREATE TABLE IF NOT EXISTS quarantine(ref TEXT PRIMARY KEY, txn_id TEXT, reason TEXT, at REAL);
"""


def default_path() -> str:
    from TossiANAF_core import config
    d = os.path.dirname(config.MEMORY_PATH) or "."
    return os.getenv("TOSSIANAF_CHANGE_DB", os.path.join(d, f"change-{os.getenv('AGENT_NAME', 'agent')}.db"))


class TxnStore:
    def __init__(self, path: str | None = None):
        self.path = path or default_path()
        if self.path != ":memory:":
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        self._lock = threading.RLock()
        self._con = sqlite3.connect(self.path, timeout=15, isolation_level=None, check_same_thread=False)
        self._con.execute("PRAGMA journal_mode=WAL")
        self._con.execute("PRAGMA synchronous=FULL")             # every transition durable before we act on it
        self._con.execute("PRAGMA foreign_keys=ON")
        self._con.executescript(_SCHEMA)
        if self.path != ":memory:":
            try:
                os.chmod(self.path, 0o600)                     # plans hold specs: readable by the agent only
            except OSError:
                pass

    def close(self) -> None:
        with self._lock:
            self._con.close()

    def _tx(self, stmts: Iterable[tuple[str, tuple]]) -> None:
        with self._lock:
            cur = self._con.cursor()
            cur.execute("BEGIN IMMEDIATE")
            try:
                for sql, args in stmts:
                    cur.execute(sql, args)
                cur.execute("COMMIT")
            except BaseException:
                cur.execute("ROLLBACK")
                raise

    def _one(self, sql: str, args: tuple) -> tuple | None:
        with self._lock:
            return self._con.execute(sql, args).fetchone()

    def _all(self, sql: str, args: tuple = ()) -> list[tuple]:
        with self._lock:
            return self._con.execute(sql, args).fetchall()

    # ---- plans ----
    def put_plan(self, plan: ChangePlan) -> None:
        self._tx([("INSERT OR REPLACE INTO plans(id, fingerprint, created, expires, verdict, body) VALUES(?,?,?,?,?,?)",
                   (plan.id, plan.fingerprint, plan.created_at, plan.expires_at, plan.verdict,
                    json.dumps(encode(plan), default=str)))])

    def plan(self, plan_id: str) -> ChangePlan:
        row = self._one("SELECT body FROM plans WHERE id=?", (plan_id,))
        if not row:
            raise NotFound(f"no plan {plan_id}")
        return decode(ChangePlan, json.loads(row[0]))

    # ---- transactions ----
    def save(self, txn: Txn, event: dict | None = None) -> None:
        """Persist the txn (and, atomically with it, one event)."""
        with self._lock:                                       # seq read + inserts under one lock
            txn.updated_at = time.time()
            stmts = []
            if event is not None:
                seq = self._one("SELECT COALESCE(MAX(seq), 0) FROM txn_events WHERE txn_id=?", (txn.id,))[0] + 1
                ev = {"seq": seq, "at": txn.updated_at, **event}
                txn.events = (txn.events + [ev])[-EVENTS_IN_TXN:]
                stmts.append(("INSERT INTO txn_events(txn_id, seq, at, kind, body) VALUES(?,?,?,?,?)",
                              (txn.id, seq, ev["at"], str(event.get("kind", "")), json.dumps(encode(ev), default=str))))
            stmts.insert(0, ("INSERT OR REPLACE INTO txns(id, plan_id, state, stage, updated, body) "
                             "VALUES(?,?,?,?,?,?)", (txn.id, txn.plan_id, txn.state.value, txn.stage, txn.updated_at,
                                                     json.dumps(encode(txn), default=str))))
            self._tx(stmts)

    def event(self, txn_id: str, event: dict) -> None:
        """An event only — for a caller that does not own the txn object (the running thread does: never save a
        stale copy of a running transaction over it)."""
        with self._lock:
            seq = self._one("SELECT COALESCE(MAX(seq), 0) FROM txn_events WHERE txn_id=?", (txn_id,))[0] + 1
            ev = {"seq": seq, "at": time.time(), **event}
            self._tx([("INSERT INTO txn_events(txn_id, seq, at, kind, body) VALUES(?,?,?,?,?)",
                       (txn_id, seq, ev["at"], str(event.get("kind", "")), json.dumps(encode(ev), default=str)))])

    def txn(self, txn_id: str) -> Txn:
        row = self._one("SELECT body FROM txns WHERE id=?", (txn_id,))
        if not row:
            raise NotFound(f"no transaction {txn_id}")
        return decode(Txn, json.loads(row[0]))

    def txns(self, states: Iterable[TxnState] | None = None, plan_id: str = "", limit: int = 100) -> list[Txn]:
        q, args = "SELECT body FROM txns", []
        conds = []
        if states is not None:
            st = [s.value for s in states]
            conds.append(f"state IN ({','.join('?' * len(st))})")
            args += st
        if plan_id:
            conds.append("plan_id=?")
            args.append(plan_id)
        if conds:
            q += " WHERE " + " AND ".join(conds)
        q += " ORDER BY updated DESC LIMIT ?"
        args.append(int(limit))
        return [decode(Txn, json.loads(r[0])) for r in self._all(q, tuple(args))]

    def open_txns(self) -> list[Txn]:
        return self.txns([s for s in TxnState if s not in TERMINAL], limit=10_000)

    def events(self, txn_id: str, after_seq: int = 0) -> list[dict]:
        return [json.loads(r[0]) for r in self._all(
            "SELECT body FROM txn_events WHERE txn_id=? AND seq>? ORDER BY seq", (txn_id, after_seq))]

    # ---- idempotency ----
    def idem_get(self, key: str) -> dict | None:
        row = self._one("SELECT result FROM idem WHERE key=?", (key,))
        return json.loads(row[0]) if row else None

    def idem_put(self, key: str, txn_id: str, result: dict) -> None:
        self._tx([("INSERT OR REPLACE INTO idem(key, txn_id, result, at) VALUES(?,?,?,?)",
                   (key, txn_id, json.dumps(result, default=str), time.time()))])

    # ---- quarantine (invariant I5) ----
    def quarantine(self, refs: Iterable[str], txn_id: str, reason: str) -> None:
        now = time.time()
        self._tx([("INSERT OR REPLACE INTO quarantine(ref, txn_id, reason, at) VALUES(?,?,?,?)",
                   (r, txn_id, reason[:500], now)) for r in refs])

    def quarantined(self, refs: Iterable[str] | None = None) -> dict[str, dict]:
        rows = self._all("SELECT ref, txn_id, reason, at FROM quarantine")
        want = set(refs) if refs is not None else None
        return {r[0]: {"txn": r[1], "reason": r[2], "at": r[3]} for r in rows if want is None or r[0] in want}

    def release_quarantine(self, ref: str) -> bool:
        with self._lock:
            had = bool(self._one("SELECT 1 FROM quarantine WHERE ref=?", (ref,)))
            self._tx([("DELETE FROM quarantine WHERE ref=?", (ref,))])
        return had

    # ---- housekeeping ----
    def prune(self, now: float | None = None) -> int:
        """Drop finished transactions, their events and idempotency keys, and expired plans with no open txn,
        older than KEEP_S. Returns the transactions dropped."""
        cut = (now or time.time()) - KEEP_S
        term = [s.value for s in TERMINAL]
        ph = ",".join("?" * len(term))
        old = [r[0] for r in self._all(f"SELECT id FROM txns WHERE state IN ({ph}) AND updated<?", (*term, cut))]
        stmts = []
        for tid in old:
            stmts += [("DELETE FROM txn_events WHERE txn_id=?", (tid,)), ("DELETE FROM idem WHERE txn_id=?", (tid,)),
                      ("DELETE FROM txns WHERE id=?", (tid,))]
        stmts.append(("DELETE FROM plans WHERE expires<? AND id NOT IN (SELECT plan_id FROM txns)", (cut,)))
        self._tx(stmts)
        return len(old)
