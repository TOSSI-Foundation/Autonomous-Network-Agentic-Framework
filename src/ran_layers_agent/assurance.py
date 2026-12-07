# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ran_layers_agent/assurance.py — a layer change is measured, and undone when it made things worse (phase 3; the RAN
team's layer agents' Assurance, operator 2026-12-07).

A change that states its `expected_effect` {kpi, direction: up | down, within_s, scope: {du, pci, rnti}} is watched:
the KPI is read when it is applied, then every POLL_S until within_s. The result is the mean of the second half of the
samples (the first half is the change settling):
  - better by more than the tolerance (a per-unit floor, or 5 % of the value before): verified;
  - worse by more than twice the tolerance: its undo runs, and the change is rolled back;
  - otherwise: no effect. No reading at all is no effect too, never a rollback on nothing.
A guard rolls back whatever the target did when the cell's DL BLER rose by more than GUARD_BLER. After a rollback the
layer is demoted: its changes need the operator's approval for DEMOTE_S.

The KPIs come from the DU feeds the agent already holds (scheduler reports: per cell and per UE throughput, BLER, CQI,
PUSCH SNR, UEs).
"""
from __future__ import annotations

import os
import threading
import time

from ran_layers_agent import ledger
from TossiANAF_core import config
from TossiANAF_core.state import PersistentDict

POLL_S = float(os.getenv("TOSSIANAF_RL_ASSURE_POLL_S", "2"))
DEFAULT_WITHIN_S, MIN_WITHIN_S, MAX_WITHIN_S = 60, 10, 900
GUARD_BLER = float(os.getenv("TOSSIANAF_RL_GUARD_BLER", "0.05"))
DEMOTE_S = int(os.getenv("TOSSIANAF_RL_DEMOTE_S", "21600"))
FLOOR = {"mbps": 0.5, "bler": 0.01, "ues": 0.5, "cqi": 0.5, "snr": 0.5}
KPIS = ("cell_dl_mbps", "cell_ul_mbps", "cell_dl_bler", "cell_ul_bler", "cell_cqi", "cell_snr", "cell_ues",
        "ue_dl_mbps", "ue_ul_mbps", "ue_dl_bler", "ue_ul_bler", "ue_cqi", "ue_snr")

_DEMOTED = PersistentDict("rl-demoted")      # layer -> until when its changes need the operator's approval
_WATCHES: dict[str, dict] = {}               # live watches by change id (for the NMS and tests)


def _unit(kpi: str) -> str:
    return kpi.rsplit("_", 1)[-1]


def _bler(us: list[dict], d: str) -> float | None:
    ok = sum(float(u.get(f"{d}_nof_ok") or 0) for u in us)
    nok = sum(float(u.get(f"{d}_nof_nok") or 0) for u in us)
    return nok / (ok + nok) if ok + nok else None


def _mean(xs) -> float | None:
    xs = [float(x) for x in xs if isinstance(x, (int, float)) and not isinstance(x, bool)]
    return sum(xs) / len(xs) if xs else None


def kpi(name: str, scope: dict, cells: dict) -> float | None:
    """One KPI from the scheduler reports ({pci: cell data}), scoped to a cell (and a UE, rnti, for ue_*)."""
    c = cells.get(str(scope.get("pci"))) if scope.get("pci") is not None else (next(iter(cells.values())) if len(cells) == 1 else None)
    if not c:
        return None
    ues = [u for u in c.get("ue_list") or [] if isinstance(u, dict)]
    if name.startswith("ue_"):
        ues = [u for u in ues if str(u.get("rnti")) == str(scope.get("rnti"))]
        if not ues:
            return None
    m = name.split("_", 1)[1]
    if m == "ues":
        return float(len(ues))
    if m in ("dl_mbps", "ul_mbps"):
        return sum(float(u.get(f"{m[:2]}_brate") or 0) for u in ues) / 1e6
    if m in ("dl_bler", "ul_bler"):
        return _bler(ues, m[:2])
    if m == "cqi":
        return _mean(u.get("cqi") for u in ues)
    if m == "snr":
        return _mean(u.get("pusch_snr_db") for u in ues)
    return None


def judge(name: str, direction: str, pre: float | None, samples: list[float]) -> tuple[str, float | None]:
    """('verified' | 'rolled_back' | 'no_effect', post)."""
    got = [s for s in samples if s is not None]
    if pre is None or not got:
        return "no_effect", None
    post = sum(got[len(got) // 2:]) / len(got[len(got) // 2:])
    tol = max(FLOOR.get(_unit(name), 0.0), 0.05 * abs(pre))
    delta = (post - pre) * (1 if direction == "up" else -1)
    return ("verified" if delta > tol else "rolled_back" if delta < -2 * tol else "no_effect"), post


def demoted(layer: str) -> float | None:
    """Until when this layer's changes need the operator's approval (a change of it was rolled back), else None."""
    until = _DEMOTED.get(layer)
    return until if until and until > time.time() else None


def check(effect) -> str | None:
    """Why an expected_effect is not usable, or None."""
    if not isinstance(effect, dict):
        return "expected_effect is {kpi, direction, within_s, scope}"
    if effect.get("kpi") not in KPIS:
        return f"expected_effect.kpi is one of {', '.join(KPIS)}"
    if effect.get("direction") not in ("up", "down"):
        return "expected_effect.direction is up or down"
    if str(effect.get("kpi", "")).startswith("ue_") and (effect.get("scope") or {}).get("rnti") is None:
        return "a UE KPI needs scope.rnti"
    return None


def watch(change_id: str, tool: str, layer: str, effect: dict, undo: dict | None, read, run_undo,
          sleep=time.sleep, clock=time.time) -> threading.Thread:
    """Watch one applied change in the background. read() -> {pci: cell data} now; run_undo(undo) -> (ok, detail)."""
    name, direction = effect["kpi"], effect["direction"]
    scope = dict(effect.get("scope") or {})
    within = min(MAX_WITHIN_S, max(MIN_WITHIN_S, int(effect.get("within_s") or DEFAULT_WITHIN_S)))
    cells0 = read() or {}
    pre, bler0 = kpi(name, scope, cells0), kpi("cell_dl_bler", scope, cells0)
    _WATCHES[change_id] = {"tool": tool, "layer": layer, "kpi": name, "pre": pre, "state": "watching", "until": clock() + within}

    def run():
        samples, guard, end = [], None, clock() + within
        while clock() < end:
            sleep(POLL_S)
            cells = read() or {}
            samples.append(kpi(name, scope, cells))
            b = kpi("cell_dl_bler", scope, cells)
            if bler0 is not None and b is not None and b - bler0 > GUARD_BLER:
                guard = f"the cell's DL BLER rose from {bler0:.1%} to {b:.1%}"
                break
        verdict, post = judge(name, direction, pre, samples)
        if guard:
            verdict = "rolled_back"
        out = {"verdict": verdict, "kpi": name, "pre": pre, "post": post, "samples": len([s for s in samples if s is not None]),
               "guard": guard}
        if verdict == "rolled_back":
            if undo:
                ok, detail = run_undo(undo)
                out.update(undo=undo, undo_ok=ok, undo_detail=str(detail)[:300])
            else:
                out.update(undo=None, undo_ok=False, undo_detail="this change has no undo: the operator puts it back")
            _DEMOTED[layer] = time.time() + DEMOTE_S          # real time: the sampling clock may be a test's
            out["demoted_until"] = _DEMOTED[layer]
        _WATCHES[change_id] = {**_WATCHES[change_id], **out, "state": verdict}
        ledger.record("assurance", change=change_id, tool=tool, layer=layer, **out)
        config.report_action("rollback" if verdict == "rolled_back" else "assurance", os.getenv("AGENT_NAME", "ran-layers-agent"),
                             f"{tool}: {verdict} ({name} {pre} -> {post})" + (f"; {guard}" if guard else ""),
                             {"change": change_id, "layer": layer, **{k: v for k, v in out.items() if k != "undo_detail"}})

    t = threading.Thread(target=run, daemon=True, name=f"rl-assure-{change_id}")
    t.start()
    return t
