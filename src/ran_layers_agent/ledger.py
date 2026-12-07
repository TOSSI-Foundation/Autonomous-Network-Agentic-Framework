# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ran_layers_agent/ledger.py — the RAN layers agent's change log (phase 3, from the RAN team's layer agents' ledger).

Every layer change, its undo, what it was expected to improve and how it turned out (verified, no effect, rolled back),
and every refusal, as one JSON line. Each line carries `prev`, the SHA-256 of the line before it, so an edited or deleted
line breaks the chain and verify() says where. Kept in the agents' state folder, beside their audit log.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time

from TossiANAF_core import config

_lock = threading.Lock()


def path() -> str:
    d = os.path.dirname(config.MEMORY_PATH) or "."
    return os.path.join(d, f"rl-ledger-{os.getenv('AGENT_NAME', 'ran-layers-agent')}.jsonl")


def _last_hash(p: str) -> str:
    # ponytail: reads the whole file for its last line; rotate or keep an offset if the log grows past a few MB
    try:
        with open(p, "rb") as fh:
            lines = fh.read().splitlines()
    except FileNotFoundError:
        return ""
    return hashlib.sha256(lines[-1]).hexdigest() if lines else ""


def record(kind: str, **data) -> dict:
    """Append one record; returns it (with its `prev`). Best-effort: a full disk never stops a change or its rollback."""
    rec = {"at": round(time.time(), 3), "kind": kind, **data}
    with _lock:
        p = path()
        rec["prev"] = _last_hash(p)
        line = json.dumps(rec, sort_keys=True, default=str)
        try:
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            with open(p, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError as e:
            config.log("RL-LEDGER", f"not written ({e}): {line[:200]}")
    return rec


def tail(n: int = 50) -> list[dict]:
    try:
        with open(path(), encoding="utf-8") as fh:
            return [json.loads(x) for x in fh.read().splitlines()[-n:] if x.strip()]
    except (FileNotFoundError, ValueError):
        return []


def verify(p: str | None = None) -> dict:
    """{ok, records, broken_at}: every line's `prev` is the hash of the line before it (this agent's log, or `p`)."""
    prev, n = "", 0
    try:
        with open(p or path(), "rb") as fh:
            for n, raw in enumerate(fh.read().splitlines(), 1):
                try:
                    rec = json.loads(raw)
                except ValueError:
                    return {"ok": False, "records": n, "broken_at": n}
                if rec.get("prev", "") != prev:
                    return {"ok": False, "records": n, "broken_at": n}
                prev = hashlib.sha256(raw).hexdigest()
    except FileNotFoundError:
        return {"ok": True, "records": 0, "broken_at": None}
    return {"ok": True, "records": n, "broken_at": None}
