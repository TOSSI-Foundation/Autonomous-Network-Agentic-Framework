# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
vecstore.py — the agents' vector memory on SQLite (operator decision 2026-10-28: TEI + SQLite, no Milvus/etcd/MinIO).

One file on the agents' shared state folder (WAL mode: every agent on the host reads and writes it), one table of rows
(collection, id, vector, fields). It answers the part of the Milvus client the agents use — create_collection,
has_collection, insert, search, query, delete — with Milvus's own filter expressions (`worked == false and ts < 1e9`,
`agent == "x"`, `fault_id in ["a", "b"]`, `id > 0`), so semantic.py and skillrag.py keep their code. Search is exact
cosine over the matching rows: the memory holds thousands of incidents, not millions.
"""
from __future__ import annotations

import ast
import json
import math
import os
import sqlite3
import struct
import threading
import time

from TossiANAF_core.names import STATE_DIR as _STATE_DIR  # noqa: E402 - the new state folder, or the old one before migration
PATH = os.getenv("TOSSIANAF_VECTOR_DB", os.path.join(os.getenv("AGENT_STATE_DIR", _STATE_DIR), "vectors.db"))
_LOCK = threading.Lock()


def _pack(v: list[float]) -> bytes:
    return struct.pack(f"<{len(v)}f", *v)


def _unpack(b: bytes) -> list[float]:
    return list(struct.unpack(f"<{len(b) // 4}f", b))


def _cos(a: list[float], b: list[float]) -> float:
    num = sum(x * y for x, y in zip(a, b))
    den = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return num / den if den else 0.0


# --- Milvus filter expressions, evaluated safely (no eval: a whitelist of AST nodes) ------------------------------- #
_OK_NODES = (ast.Expression, ast.BoolOp, ast.And, ast.Or, ast.UnaryOp, ast.Not, ast.Compare, ast.Eq, ast.NotEq, ast.Lt,
             ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn, ast.Name, ast.Load, ast.Constant, ast.List, ast.Tuple,
             ast.USub)


def _compile(expr: str | None):
    """A Milvus boolean expression as a check on one row's fields; None = every row."""
    if not expr or not str(expr).strip():
        return None
    import re
    src = str(expr).replace("&&", " and ").replace("||", " or ")
    for w, py in (("true", "True"), ("false", "False"), ("AND", "and"), ("OR", "or"), ("NOT", "not")):
        src = re.sub(rf"\b{w}\b", py, src)
    tree = ast.parse(src, mode="eval")
    for n in ast.walk(tree):
        if not isinstance(n, _OK_NODES):
            raise ValueError(f"unsupported filter: {expr!r}")

    def ev(node, row):
        if isinstance(node, ast.Expression):
            return ev(node.body, row)
        if isinstance(node, ast.BoolOp):
            vals = (ev(v, row) for v in node.values)
            return all(vals) if isinstance(node.op, ast.And) else any(vals)
        if isinstance(node, ast.UnaryOp):
            v = ev(node.operand, row)
            return (not v) if isinstance(node.op, ast.Not) else -v
        if isinstance(node, ast.Compare):
            left = ev(node.left, row)
            for op, right in zip(node.ops, node.comparators):
                r = ev(right, row)
                try:
                    ok = {ast.Eq: left == r, ast.NotEq: left != r}.get(type(op))
                    if ok is None:
                        ok = {ast.Lt: lambda: left < r, ast.LtE: lambda: left <= r, ast.Gt: lambda: left > r,
                              ast.GtE: lambda: left >= r, ast.In: lambda: left in r,
                              ast.NotIn: lambda: left not in r}[type(op)]()
                except TypeError:              # a missing field (None) compared with a number: no match
                    return False
                if not ok:
                    return False
                left = r
            return True
        if isinstance(node, ast.Name):
            return row.get(node.id) if node.id not in ("True", "False") else node.id == "True"
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, (ast.List, ast.Tuple)):
            return [ev(e, row) for e in node.elts]
        raise ValueError(f"unsupported filter: {expr!r}")
    return lambda row: bool(ev(tree, row))


class Client:
    """The Milvus-client subset the agents use, on one SQLite file."""

    def __init__(self, path: str = PATH):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with self._db() as c:
            c.execute("CREATE TABLE IF NOT EXISTS rows (coll TEXT NOT NULL, id INTEGER PRIMARY KEY AUTOINCREMENT, "
                      "vec BLOB, data TEXT NOT NULL, ts REAL NOT NULL)")
            c.execute("CREATE INDEX IF NOT EXISTS rows_coll ON rows (coll)")
            c.execute("CREATE TABLE IF NOT EXISTS colls (name TEXT PRIMARY KEY, dim INTEGER)")

    def _db(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=15000")
        return c

    # -- collections
    def has_collection(self, name: str) -> bool:
        with self._db() as c:
            return c.execute("SELECT 1 FROM colls WHERE name=?", (name,)).fetchone() is not None

    def create_collection(self, name: str, dimension: int = 0, **_kw) -> None:
        with _LOCK, self._db() as c:
            c.execute("INSERT OR IGNORE INTO colls (name, dim) VALUES (?, ?)", (name, int(dimension or 0)))

    def drop_collection(self, name: str) -> None:
        with _LOCK, self._db() as c:
            c.execute("DELETE FROM rows WHERE coll=?", (name,))
            c.execute("DELETE FROM colls WHERE name=?", (name,))

    # -- rows
    def insert(self, name: str, rows: list[dict]) -> dict:
        ids = []
        with _LOCK, self._db() as c:
            for r in rows:
                r = dict(r)
                vec = r.pop("vector", None)
                cur = c.execute("INSERT INTO rows (coll, vec, data, ts) VALUES (?, ?, ?, ?)",
                                (name, _pack(vec) if vec else None, json.dumps(r, default=str), time.time()))
                ids.append(cur.lastrowid)
        return {"insert_count": len(ids), "ids": ids}

    def _rows(self, name: str, flt: str | None) -> list[tuple[int, list[float] | None, dict]]:
        test = _compile(flt)
        out = []
        with self._db() as c:
            for rid, vec, data in c.execute("SELECT id, vec, data FROM rows WHERE coll=?", (name,)):
                row = json.loads(data)
                row["id"] = rid
                if test is None or test(row):
                    out.append((rid, _unpack(vec) if vec else None, row))
        return out

    def search(self, name: str, data: list[list[float]], limit: int = 10, filter: str | None = None,  # noqa: A002
               output_fields: list[str] | None = None, **_kw) -> list[list[dict]]:
        rows = self._rows(name, filter)
        res = []
        for q in data:
            hits = sorted(((_cos(q, v), rid, row) for rid, v, row in rows if v), key=lambda h: -h[0])[:int(limit)]
            res.append([{"id": rid, "distance": d,
                         "entity": {k: row.get(k) for k in output_fields} if output_fields else dict(row)}
                        for d, rid, row in hits])
        return res

    def query(self, name: str, filter: str | None = None, limit: int = 16384,  # noqa: A002
              output_fields: list[str] | None = None, **_kw) -> list[dict]:
        out = []
        for rid, vec, row in self._rows(name, filter)[:int(limit)]:
            r = {k: row.get(k) for k in output_fields} if output_fields else dict(row)
            r["id"] = rid
            if output_fields and "vector" in output_fields:
                r["vector"] = vec
            out.append(r)
        return out

    def delete(self, name: str, ids: list[int] | None = None, filter: str | None = None, **_kw) -> dict:  # noqa: A002
        gone = [int(i) for i in ids or []] if ids else [rid for rid, _v, _r in self._rows(name, filter)] if filter else []
        with _LOCK, self._db() as c:
            for i in range(0, len(gone), 500):
                part = gone[i:i + 500]
                c.execute(f"DELETE FROM rows WHERE coll=? AND id IN ({','.join('?' * len(part))})", (name, *part))
        return {"delete_count": len(gone)}

    def count(self, name: str) -> int:
        with self._db() as c:
            return int(c.execute("SELECT COUNT(*) FROM rows WHERE coll=?", (name,)).fetchone()[0])


_CLIENT: dict = {}


def client() -> Client | None:
    """The shared store, None when its file cannot be opened (the agents then run without vector memory)."""
    if "c" not in _CLIENT:
        try:
            _CLIENT["c"] = Client()
        except Exception:  # noqa: BLE001
            _CLIENT["c"] = None
    return _CLIENT["c"]
