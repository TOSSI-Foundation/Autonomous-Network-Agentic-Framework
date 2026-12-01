# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The agent's files: incidents, learned fixes, governance, the audit log. JSON, written atomically, mode 0600."""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path


class Store:
    def __init__(self, dir_: Path):
        self.dir = dir_
        dir_.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.Lock()

    def load(self, name: str, default):
        try:
            return json.loads((self.dir / name).read_text())
        except (OSError, ValueError):
            return default

    def save(self, name: str, value) -> None:
        with self._lock:
            tmp = self.dir / (name + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(value, f, indent=1, default=str)
            os.replace(tmp, self.dir / name)

    def audit(self, who: str, what: str, **detail) -> None:
        """Append-only: who (agent | operator name), what happened, with the details."""
        line = json.dumps({"at": time.time(), "who": who, "what": what, **detail}, default=str)
        with self._lock:
            fd = os.open(self.dir / "audit.jsonl", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(line + "\n")

    def audit_tail(self, n: int = 200) -> list[dict]:
        try:
            lines = (self.dir / "audit.jsonl").read_text().splitlines()[-n:]
        except OSError:
            return []
        out = []
        for ln in lines:
            try:
                out.append(json.loads(ln))
            except ValueError:
                continue
        return out[::-1]


LEVELS = {
    "L0": "Advisory: sees and tells, never changes anything and uses no model",
    "L1": "Assisted: investigates with the model and proposes, never changes anything",
    "L2": "Supervised: changes only what the operator approves",
    "L3": "Conditional: a known fix proceeds after its notice has stood unanswered; an unknown issue is always asked first",
}


class Governance:
    def __init__(self, store: Store, default: str):
        self.store, self.default = store, default

    def get(self) -> dict:
        g = self.store.load("governance.json", {})
        a = g.get("autonomy") if g.get("autonomy") in LEVELS else self.default
        return {"autonomy": a, "label": LEVELS[a], "frozen": bool(g.get("frozen")), "levels": LEVELS}

    def set(self, by: str, autonomy: str | None = None, frozen: bool | None = None) -> dict:
        g = self.get()
        if autonomy is not None:
            if autonomy not in LEVELS:
                raise ValueError(f"unknown autonomy level '{autonomy}'")
            g["autonomy"] = autonomy
        if frozen is not None:
            g["frozen"] = bool(frozen)
        self.store.save("governance.json", {"autonomy": g["autonomy"], "frozen": g["frozen"]})
        self.store.audit(by, "governance", autonomy=g["autonomy"], frozen=g["frozen"])
        return self.get()
