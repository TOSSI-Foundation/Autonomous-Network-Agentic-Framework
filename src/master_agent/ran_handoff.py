# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""One owner per RAN problem (operator 2026-11-14: "my CU agent and the PDCP agent may see the same problem and solve
it different ways; I don't want that").

TOSSI's CU and DU agents own the CU and DU as running things: their process and pod, the N2 and F1 links, PTP, the
fronthaul VF, their config. The RAN team's layer agents (master_agent/ran_layers) own layer tuning: RRC and mobility,
PDCP/SDAP, the scheduler (MAC: BLER, MCS, PRBs, throughput), PHY, RLC, slices, the fronthaul timing. When the CU or DU
agent is about to repair a LAYER problem while those agents can act (their service answers, a RAN feeds them, no kill
switch), the master hands it to their supervisor once (POST /api/agents-ask) and tells TOSSI's agent to leave it; the
incident says so. Otherwise TOSSI's agents act as before.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.request

HANDOFF_S = int(os.getenv("TOSSIANAF_RAN_HANDOFF_S", "1800"))      # one hand-off per problem in this window
# not a layer problem: what TOSSI's CU and DU agents own (checked first)
_OURS = re.compile(r"\bn2\b|ngap|\bf1\b|sctp|\bpod\b|crash|restart|image|\bptp|phc2sys|\bvf\b|sriov|config file|"
                   r"\bnode\b|kubelet|dpdk|hugepage|not running|not ready|process", re.I)
# the layer, by what the problem says (the first that matches)
_LAYERS = [
    ("rrc", r"\brrc\b|handover|mobility|re-?establish|measurement report"),
    ("pdcp", r"pdcp|sdap|cu-up\b"),
    ("slice", r"\bslice\b|s-nssai|prb ratio"),
    ("ru", r"fronthaul|\bofh\b|late (ul|dl)|early (ul|dl)|prach|\bru\b"),
    ("phy", r"\bphy\b|sinr|ldpc|pusch|ssb power|\bevm\b"),
    ("mac", r"\bmac\b|bler|\bmcs\b|\bcqi\b|harq|scheduler|throughput|\bprb"),
    ("rlc", r"\brlc\b|\bsdu\b"),
]
_LOCK = threading.Lock()
_SENT: dict[str, float] = {}


def layer_of(text: str) -> str | None:
    """The RAN layer a problem is about, or None when it is TOSSI's (a process, a link, the platform)."""
    if not text or _OURS.search(text):
        return None
    return next((layer for layer, rx in _LAYERS if re.search(rx, text, re.I)), None)


def _ask(goal: str) -> str:
    """Their supervisor's question id, '' when their service did not take it."""
    from master_agent import ran_layers
    if not ran_layers.URL:
        return ""
    req = urllib.request.Request(f"{ran_layers.URL}/api/agents-ask", json.dumps({"goal": goal}).encode(),
                                 {"Content-Type": "application/json",
                                  **({"Authorization": f"Bearer {ran_layers.TOKEN}"} if ran_layers.TOKEN else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return str(json.loads(r.read() or b"{}").get("id") or "taken")
    except Exception:  # noqa: BLE001 — not handed over: TOSSI's agent goes on
        return ""


def _can_act() -> bool:
    from master_agent import ran_layers
    st = ran_layers.STATUS
    return bool(st.get("answering") and st.get("watching")) and not st.get("killed")


def ask_intent(intent: str) -> str:
    """An operator intent about RAN layer tuning, given to the RAN team's supervisor too: its question id, '' when it is
    not theirs or they cannot act. The intent's answer carries their supervisor's reply (supervisor_reply)."""
    if not _can_act() or not layer_of(intent):
        return ""
    return _ask(f"From the operator, through the TossiANAF master: {intent[:500]}")


def supervisor_reply(qid: str) -> str:
    """Their supervisor's answer to question `qid`; '' while it works on it."""
    from master_agent import ran_layers
    if not qid or qid == "taken" or not ran_layers.URL:
        return ""
    try:
        view = ran_layers._get(ran_layers.URL, ran_layers.TOKEN, "/api/agents", 10)
    except Exception:  # noqa: BLE001
        return ""
    m = next((m for m in view.get("chat") or [] if m.get("id") == qid), None)
    return str(m.get("answer") or "")[:2000] if m and m.get("status") == "answered" else ""


def claim(holder: str, root: str, merged: dict, now: float | None = None) -> tuple[str, bool]:
    """('', False) when TOSSI's agent may go on; (why, first) when the problem is the RAN team's agents' (first: this
    call handed it over, so the incident records it once)."""
    if not holder.startswith(("cu-agent", "du-agent")) or not root:
        return "", False
    from master_agent import ran_layers
    if not _can_act():
        return "", False
    f = merged.get(root) or {}
    layer = layer_of(" ".join([root, str(f.get("evidence") or ""), str(f.get("scope") or "")]))
    if not layer:
        return "", False
    now = time.time() if now is None else now
    who = {"rrc": "RRC / mobility", "pdcp": "PDCP / SDAP", "slice": "slice / SLA", "ru": "RU / fronthaul",
           "phy": "PHY", "mac": "MAC / scheduler", "rlc": "RLC"}[layer]
    with _LOCK:
        first = now - _SENT.get(root, 0.0) > HANDOFF_S
        if first:
            goal = (f"From the TossiANAF master: TOSSI's {holder} sees '{root}': {str(f.get('evidence') or '')[:400]}. "
                    f"It is a {layer.upper()} problem, yours to solve: find its cause in your layers and fix it within "
                    f"your authority, then say what you did. TossiANAF's agents leave it to you.")
            if not _ask(goal):
                return "", False                         # their service did not take it: TOSSI's agent goes on
            _SENT[root] = now
    return (f"a {layer.upper()} problem: handed to the RAN team's {who} agent through their supervisor; "
            f"{holder} leaves it to them"), first
