# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
state.py — the guard state that must survive a restart.

Backoffs (a fix that failed or harmed is not tried again for 30 min / 24 h), per-target restart cooldowns and the
hand-offs in flight used to live only in memory: every agent restart forgot them — and a restart is exactly when an
agent is most likely to repeat what just failed. Each map is a dict persisted atomically on the agent store, one
file per agent (the store is shared by all agents).
"""
from __future__ import annotations

import json
import os
import threading
import time

from TossiANAF_core import config

_LOCK = threading.Lock()
KEEP_S = 86400 * 2          # entries (timestamps) older than this are dropped on load


def _paths(name: str) -> tuple[str, str]:
    """(where this agent's map is written, where it is read from): a renamed agent (AGENT_FORMER_NAMES) reads its map
    under the former name until it first writes it under the current one."""
    d, me = os.path.dirname(config.MEMORY_PATH) or ".", os.getenv("AGENT_NAME", "agent")
    path = os.path.join(d, f"state-{me}-{name}.json")
    if not os.path.exists(path):
        for old in [x.strip() for x in os.getenv("AGENT_FORMER_NAMES", "").split(",") if x.strip()]:
            prev = os.path.join(d, f"state-{old}-{name}.json")
            if os.path.exists(prev):
                return path, prev
    return path, path


class PersistentDict(dict):
    """dict[str, float] that writes itself to <store>/state-<agent>-<name>.json on every change."""

    def __init__(self, name: str):
        super().__init__()
        self._path, src = _paths(name)
        try:
            with open(src) as fh:
                now = time.time()
                super().update({k: float(v) for k, v in json.load(fh).items()
                                if isinstance(v, (int, float)) and abs(now - float(v)) < KEEP_S})
        except (OSError, ValueError):
            pass

    def _save(self) -> None:
        tmp = f"{self._path}.{os.getpid()}.tmp"
        try:
            with _LOCK:
                with open(tmp, "w") as fh:
                    json.dump(dict(self), fh)
                os.replace(tmp, self._path)              # atomic: a crash never leaves half a file
        except OSError:
            pass

    def __setitem__(self, k, v):
        super().__setitem__(k, v)
        self._save()

    def __delitem__(self, k):
        super().__delitem__(k)
        self._save()

    def pop(self, k, *d):
        had = k in self
        v = super().pop(k, *d)
        if had:                                   # nothing removed, nothing to write (callers pop every cycle)
            self._save()
        return v

    def setdefault(self, k, d=None):
        if k not in self:
            self[k] = d                           # through __setitem__: persisted
        return self[k]

    def update(self, *a, **kw):
        super().update(*a, **kw)
        self._save()

    def clear(self):
        super().clear()
        self._save()


class PersistentRecords(PersistentDict):
    """dict[str, <any JSON>] persisted like PersistentDict, without its timestamp filter — for structured per-agent
    state that must survive a restart as it is (e.g. the config each NF last ran healthy with). PersistentDict keeps only
    recent numeric values on load: structured records stored in one were silently dropped by every restart."""

    def __init__(self, name: str):
        dict.__init__(self)
        self._path, src = _paths(name)
        try:
            with open(src) as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                dict.update(self, data)
        except (OSError, ValueError):
            pass
