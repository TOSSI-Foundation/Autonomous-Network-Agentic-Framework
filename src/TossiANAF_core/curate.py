# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
curate.py — addition #3: the facts an investigation shows the model, ranked by CAUSAL DISTANCE from its root and capped.

Today (investigate._evidence) the root's chain is shown, then EVERY other failing fact with its full text, then the
first CONTEXT_MAX healthy facts of the agent in LIST order. Live 2026-10-31 the cp agent's investigation prompts were
22,700 chars at the median (up to 58,600), 421 calls in a day: 10 s of the model's time just to read each one, and
another phone's failure sat in every prompt about this one.

Ranked here, nearest first (ties: the nearer layer, then the agent's own facts):
  0  could EXPLAIN the root (causality's own rules: a cause upstream of it)
  1  names the SAME OBJECT (the same UE / NF / UPF in its id)
  2  the same or a neighbouring layer
  3  anything else, by layer distance
The root's chain and every check result are never touched; a failing fact cut for length is still NAMED (one line),
so the model knows it exists. TOSSIANAF_CURATE: shadow (default — the old prompt is used, what curation would have kept
is recorded), on (used), off.
"""
from __future__ import annotations

import json
import os
import time

MODE = os.getenv("TOSSIANAF_CURATE", "shadow").lower()
OTHER_MAX = int(os.getenv("TOSSIANAF_CURATE_OTHER_MAX", "12"))     # other failing facts shown with their text
CONTEXT_MAX = int(os.getenv("TOSSIANAF_CURATE_CONTEXT_MAX", "30"))  # healthy facts shown


def _instance(fid: str) -> str:
    """The object a fact is about: what follows its kind ('ue-service:0010101...' -> '0010101...')."""
    return fid.split(":", 1)[1] if ":" in fid else ""


def distance(f: dict, root: dict, owner: str) -> tuple:
    """How far a fact is from the root, causally: smaller = nearer (see the module's tiers)."""
    from TossiANAF_core import causality, layers
    rid = root["id"]
    try:
        explains = causality._explains(f, root) or causality._same_object(f, root)
    except Exception:  # noqa: BLE001 — a fact causality cannot read is just not upstream
        explains = False
    inst, rinst = _instance(f["id"]), _instance(rid)
    same = bool(inst and rinst and (inst == rinst or inst in rinst or rinst in inst))
    gap = abs(layers.layer(f["id"]) - layers.layer(rid))
    tier = 0 if explains else 1 if same else 2 if gap <= 1 else 3
    return (tier, gap, f.get("owner") != owner, f["id"])


def curate(ev: dict, facts: list[dict], root: dict, owner: str) -> dict:
    """The evidence an investigation would show, curated: chain and checks as they are; 'other' and 'context' ranked by
    distance and capped; the failing facts left out named in one entry."""
    by_id = {f["id"]: f for f in facts if isinstance(f, dict) and f.get("id")}
    rf = root["fact"]

    def ranked(role: str) -> list[str]:
        ks = [k for k, v in ev.items() if v.get("role") == role]
        return sorted(ks, key=lambda k: distance(by_id.get(k) or {"id": k}, rf, owner))
    other, context = ranked("other"), ranked("context")
    keep = set(other[:OTHER_MAX]) | set(context[:CONTEXT_MAX])
    out = {k: v for k, v in ev.items() if v.get("role") not in ("other", "context") or k in keep}
    cut = other[OTHER_MAX:]
    if cut:
        out["also-failing"] = {"kind": "fact", "role": "other", "seen": time.time(),
                               "label": f"{len(cut)} more failing fact(s), further from the root — named only",
                               "text": ", ".join(cut)[:1200]}
    return out


def size(ev: dict) -> int:
    return sum(len(str(v.get("text") or "")) + len(str(v.get("label") or "")) + 8 for v in ev.values())


def shadow(agent: str, root_id: str, ev: dict, cur: dict) -> dict:
    """What curation would have changed for this investigation — recorded, never used (MODE shadow)."""
    before, after = size(ev), size(cur)
    rec = {"ts": time.time(), "agent": agent, "root": root_id, "chars_before": before, "chars_after": after,
           "saved_pct": round(100 * (before - after) / before, 1) if before else 0.0,
           "dropped": sorted(k for k in ev if k not in cur),
           "chain_kept": all(k in cur for k, v in ev.items() if v.get("role") in ("chain", "check"))}
    try:
        from TossiANAF_core import config
        path = os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", "curate-shadow.jsonl")
        with open(path, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        if os.path.getsize(path) > 5_000_000:         # bounded: the newest half is kept
            with open(path) as fh:
                lines = fh.readlines()
            with open(path, "w") as fh:
                fh.writelines(lines[len(lines) // 2:])
    except Exception:  # noqa: BLE001
        pass
    return rec


def apply(agent: str, root: dict, ev: dict, facts: list[dict], owner: str) -> dict:
    """The evidence to use: unchanged (off / shadow — shadow records what curation would have kept), or curated (on).
    Never fails the investigation: any error gives back the evidence as it was."""
    if MODE not in ("shadow", "on"):
        return ev
    try:
        cur = curate(ev, facts, root, owner)
        if MODE == "shadow":
            shadow(agent, root["fact"]["id"], ev, cur)
            return ev
        return cur
    except Exception:  # noqa: BLE001
        return ev
