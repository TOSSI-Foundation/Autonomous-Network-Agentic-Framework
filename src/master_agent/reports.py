# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
reports.py — the operator tells ONE agent "this problem is happening" (operator 2026-11-28): the MDO hands the words to
that agent over A2A-T as a free-form investigation (its 'investigate' skill: it perceives its live telemetry and answers
from it, with the known-fault diagnosis beside it). The report and the agent's answer are kept here for the NMS.
"""
from __future__ import annotations

import asyncio
import threading
import time
import uuid

from TossiANAF_core import config

_REPORTS: list[dict] = []
_LOCK = threading.Lock()
KEEP = 50


def _investigate(agent: str, question: str) -> dict:
    """The agent's own investigation over A2A-T (its 'investigate' skill)."""
    from TossiANAF_core import psop_driver
    return asyncio.run(psop_driver.investigate_via_a2at(agent, question))


def _run(rep: dict) -> None:
    try:
        out = _investigate(rep["agent"], f"The operator reports: {rep['text']}")
        res = (out or {}).get("result") or out or {}
        outs = res.get("outputs") if isinstance(res, dict) else None
        o = outs if isinstance(outs, dict) else (res if isinstance(res, dict) else {})
        rep.update(status="answered", answer=str(o.get("answer") or (out or {}).get("message") or "").strip()[:4000],
                   next_step=str(o.get("next_step") or "")[:600], fault=o.get("fault_id"), root_cause=o.get("root_cause"))
    except Exception as e:  # noqa: BLE001 — an agent that does not answer is said so, never a stuck report
        rep.update(status="failed", answer=f"{rep['agent']} did not answer: {type(e).__name__}: {e}"[:600])
    rep["done"] = time.time()
    config.log("REPORT", f"{rep['id']} {rep['agent']}: {rep['status']}")


def submit(agent: str, text: str, by: str) -> dict:
    agent, text = str(agent or "").strip(), str(text or "").strip()
    if not agent or not text:
        return {"ok": False, "error": "an agent and the problem in words are needed"}
    rep = {"id": f"RP-{uuid.uuid4().hex[:8]}", "agent": agent, "text": text[:2000], "by": by, "at": time.time(),
           "status": "investigating", "answer": ""}
    with _LOCK:
        _REPORTS.insert(0, rep)
        del _REPORTS[KEEP:]
    threading.Thread(target=_run, args=(rep,), daemon=True, name=f"report-{rep['id']}").start()
    return {"ok": True, "id": rep["id"]}


def listing(agent: str = "") -> list[dict]:
    with _LOCK:
        return [dict(r) for r in _REPORTS if not agent or r["agent"] == agent]
