# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
master_agent/ran_layers_view.py — what the NMS shows of the RAN layers agent (phase 4, operator 2026-12-07):
GET /api/v1/agents/ran-layers.

Per instance (one per RAN stack): when it last reported, whether it only watches (beside the CU and DU agents) or is
frozen, and its layer facts (PHY, MAC, RLC, PDCP, RRC, slice, RU) with each failing one's recommendation. Then the change
log of every instance (newest first) with whether each log's chain is intact, and the layers whose changes need the
operator's approval after a rollback, and the operator's brakes (kill switch, autonomy level; POST, status_api). The
logs, demotions and brakes are read from the agents' shared state folder.
"""
from __future__ import annotations

import glob
import json
import os
import time

from ran_layers_agent import ledger
from TossiANAF_core import config, target

ROLE = "ran-layers-agent"
CHANGES = 200


def _tail(p: str, n: int) -> list[dict]:
    try:
        with open(p, encoding="utf-8") as fh:
            lines = fh.read().splitlines()[-n:]
    except OSError:
        return []
    out = []
    for x in lines:
        try:
            out.append(json.loads(x))
        except ValueError:
            continue
    return out


def view(store: dict, state_dir: str | None = None, now: float | None = None) -> dict:
    d, now = state_dir or (os.path.dirname(config.MEMORY_PATH) or "."), now or time.time()
    agents = {}
    for name, rec in store.items():
        if target.role_of(name) != ROLE:
            continue
        facts = rec.get("facts") or []
        mode = next((f for f in facts if f.get("id") == "rl-agent"), {})
        agents[name] = {"ts": rec.get("ts"), "health": rec.get("health"), "shadow": mode.get("shadow"),
                        "frozen": mode.get("frozen"), "killed": mode.get("killed"), "autonomy": mode.get("autonomy"),
                        "layers": [f for f in facts if str(f.get("id", "")).startswith("rl-") and f.get("id") != "rl-agent"]}
    changes, chains = [], {}
    for p in glob.glob(os.path.join(d, "rl-ledger-*.jsonl")):
        agent = os.path.basename(p)[len("rl-ledger-"):-len(".jsonl")]
        chains[agent] = ledger.verify(p)
        changes += [{**r, "agent": agent, "_n": i} for i, r in enumerate(_tail(p, CHANGES))]
    # newest first; two records of the same millisecond keep their order in the log (the later line is the newer)
    changes.sort(key=lambda r: (-float(r.get("at") or 0), -r["_n"]))
    for r in changes:
        r.pop("_n", None)
    demoted = {}
    for p in glob.glob(os.path.join(d, "state-*-rl-demoted.json")):
        agent = os.path.basename(p)[len("state-"):-len("-rl-demoted.json")]
        try:
            with open(p) as fh:
                live = {k: v for k, v in json.load(fh).items() if isinstance(v, (int, float)) and v > now}
        except (OSError, ValueError):
            continue
        if live:
            demoted[agent] = live
    from ran_layers_agent import control
    return {"agents": agents, "changes": changes[:CHANGES], "chains": chains, "demoted": demoted,
            "control": control.read(d)}
