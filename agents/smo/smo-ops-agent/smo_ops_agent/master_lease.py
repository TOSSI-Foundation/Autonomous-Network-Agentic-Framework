# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The one change lock of the platform (the TossiANAF master's Action Coordinator), taken before every change.

With TOSSI_MASTER_LEASE_URL set (the installer sets it when the platform runs TossiANAF, with the agent token in
TOSSI_MASTER_LEASE_TOKEN), every fix and every undo first takes the master's repair lease on its workload and gives it
back after. The ops agent, the TossiANAF agents and the RAN layer agents then never change the same thing at once, and a
fix waits while the master says a cause upstream of it is being repaired.

Fail closed: when the lease is set but the master does not answer, nothing is changed (Held: the fix is tried again
later). With TOSSI_MASTER_LEASE_URL not set nothing here runs and the ops agent decides alone, as before.
"""
from __future__ import annotations

import contextlib
import json
import os
import urllib.request

HOLDER = "smo-ops-agent"
TIMEOUT_S = 5


class NotGranted(Exception):
    """The master refused the lease (another change is in flight, the object settles, a cause upstream comes first),
    or did not answer."""


def _url() -> str:
    return os.environ.get("TOSSI_MASTER_LEASE_URL", "").strip()


def _post(body: dict) -> dict | None:
    req = urllib.request.Request(_url(), json.dumps(body).encode(), {
        "Content-Type": "application/json", "Authorization": f"Bearer {os.environ.get('TOSSI_MASTER_LEASE_TOKEN', '')}"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return json.loads(r.read() or b"{}")
    except Exception:  # noqa: BLE001 - "did not answer" below, never a guess
        return None


def root_of(ns: str, kind: str, name: str) -> str:
    """The object the lease is on, as the master records it: "smo:<namespace>/<kind>/<workload>"."""
    return f"smo:{ns}/{kind}/{name}"


@contextlib.contextmanager
def held(ns: str, kind: str, name: str, action: str):
    """Hold the master's lease on one workload while the block runs. Yields a dict: set ["changed"] = True when the
    block changed something (the master then lets that workload settle before anyone changes it again)."""
    out = {"changed": False}
    if not _url():
        yield out
        return
    root = root_of(ns, kind, name)
    r = _post({"op": "acquire", "holder": HOLDER, "root": root, "addresses": [root], "fault": action})
    if r is None:
        raise NotGranted("the TossiANAF master (the platform's change lock) did not answer")
    if not r.get("granted"):
        raise NotGranted(r.get("reason") or "the platform's change lock was not given")
    try:
        yield out
    finally:
        _post({"op": "release", "holder": HOLDER, "root": root, "changed": bool(out["changed"])})


def view() -> dict:
    """For the agent's status: whether it takes the platform's lock (never the token)."""
    return {"connected": bool(_url()), "holder": HOLDER}
