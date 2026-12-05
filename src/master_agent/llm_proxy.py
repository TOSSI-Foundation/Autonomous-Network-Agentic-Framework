# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The model chosen on the NMS AI model page, for an agent service that is not a TossiANAF agent: the TOSSI RAN layer
agents (the RAN team's ran-agents) call POST /api/v1/agents/llm/v1/chat/completions with the agent token, as an
OpenAI-compatible server (operator 2026-11-14: "they can use the same models we select through the AI model section").

The master puts in the model and its key (never known to the caller), takes a slot of the master's model-call pool
(so their calls queue with every TossiANAF agent's instead of crowding the model server), and passes the answer back.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from TossiANAF_core import config

TIMEOUT_S = 180


def chat(body: dict, *, slot_wait_s: float = 120.0) -> tuple[int, dict]:
    """-> (HTTP status, OpenAI-shaped answer or {"error": {"message": ...}})."""
    if not config.LLM_BASE_URL:
        return 503, {"error": {"message": "no AI model is chosen on the NMS AI model page"}}
    if not isinstance(body.get("messages"), list) or not body["messages"]:
        return 400, {"error": {"message": "messages are required"}}
    payload = {**body, "model": config.LLM_MODEL}           # the chosen model, whatever the caller named
    payload.pop("stream", None)                              # one answer, never a stream through the master
    # the NMS's chat: the operator is waiting for this answer, so it takes the operator lane (a slot kept free for the
    # operator) instead of queueing behind the agents' background calls (operator 2026-12-04: the chat "stuck in loop")
    operator = payload.pop("tossi_lane", None) == "operator"
    with config.operator_lane(operator):
        slot = config._model_slot(config.LLM_BASE_URL, slot_wait_s)
    if not slot.ok:
        return 429, {"error": {"message": f"the model is busy: {slot.why}"}}
    try:
        req = urllib.request.Request(config.LLM_BASE_URL.rstrip("/") + "/chat/completions",
                                     json.dumps(payload).encode(),
                                     {"Content-Type": "application/json",
                                      "Authorization": f"Bearer {config.LLM_KEY or 'none'}"})
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read() or b"{}")
        except ValueError:
            err = {}
        return e.code, err if isinstance(err, dict) and err else {"error": {"message": f"the model answered {e.code}"}}
    except Exception as e:  # noqa: BLE001 — the caller sees why, never a hang
        return 502, {"error": {"message": f"the model did not answer: {type(e).__name__}"}}
    finally:
        slot.release()


def models() -> dict:
    """GET .../v1/models: the one model this proxy serves (its name, never its key or address)."""
    return {"object": "list", "data": [{"id": config.LLM_MODEL, "object": "model", "owned_by": "tossi"}]
            if config.LLM_BASE_URL else []}
