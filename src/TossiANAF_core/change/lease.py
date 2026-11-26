# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
lease.py — the address lease a transaction holds while it writes (design §7.5, invariant I6).

ONE lease space for repairs and changes: a change holds the addresses it writes, their dependents, the NFs it
reconfigures and the UEs it touches; no repair and no other change overlaps them meanwhile, and faults on them are
attributed to the change (own-change window). The production client is the master's repair lease through
actgate (bounded parallelism, live UE/gNB faults first, per-object settle); LocalLeases is the same rule in memory.
"""
from __future__ import annotations

import threading
import time
from typing import Protocol

LEASE_PREFIX = "change:"


class Leases(Protocol):
    def acquire(self, holder: str, addresses: list[str]) -> str: ...      # '' = granted, else why not
    def renew(self, holder: str) -> bool: ...                             # False = lost: stop writing
    def release(self, holder: str, changed: bool) -> None: ...


class MasterLeases:
    """actgate.claim/renew/release: the local in-flight table + the master's system-wide repair lease."""

    def acquire(self, holder: str, addresses: list[str]) -> str:
        from TossiANAF_core import actgate
        return actgate.claim(holder, root=holder, addresses=addresses)

    def renew(self, holder: str) -> bool:
        from TossiANAF_core import actgate
        return actgate.renew(holder)

    def release(self, holder: str, changed: bool) -> None:
        from TossiANAF_core import actgate
        actgate.release(holder, changed=changed)


class LocalLeases:
    def __init__(self, ttl_s: float = 900.0, clock=time.time):
        self.ttl_s, self.clock = ttl_s, clock
        self._held: dict[str, dict] = {}
        self._lock = threading.Lock()
        self.external: dict[str, set[str]] = {}       # tests: other holders (repairs) and their addresses

    def acquire(self, holder: str, addresses: list[str]) -> str:
        now = self.clock()
        addrs = set(addresses)
        with self._lock:
            for h in [h for h, held in self._held.items() if now - held["since"] > self.ttl_s]:
                self._held.pop(h)
            if holder in self._held:
                self._held[holder]["since"] = now
                return ""
            for h, held in [*self._held.items(), *((h, {"addresses": a}) for h, a in self.external.items())]:
                clash = addrs & held["addresses"]
                if clash:
                    return f"{h} holds {sorted(clash)[:3]}"
            self._held[holder] = {"since": now, "addresses": addrs}
            return ""

    def renew(self, holder: str) -> bool:
        with self._lock:
            lease = self._held.get(holder)
            if lease is None or self.clock() - lease["since"] > self.ttl_s:
                return False
            lease["since"] = self.clock()
            return True

    def release(self, holder: str, changed: bool) -> None:
        with self._lock:
            self._held.pop(holder, None)

    def holders(self) -> list[str]:
        with self._lock:
            return sorted(self._held)
