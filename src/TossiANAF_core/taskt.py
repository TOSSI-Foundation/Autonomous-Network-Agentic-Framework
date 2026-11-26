# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
taskt.py — the FIRST-CLASS A2A-T Task-T layer for actionable operations (starting with UPF scale).

The design assessment flagged that we were using A2A-T as a transport for free-form text and
under-using the "T". This module fixes that for the scale operation: it turns a scale request into a
STRUCTURED, SCHEMA-VALIDATED Task-T (slot schema {nf, action, count}) using the real a2a-t-sdk, and
validates an incoming Task-T on the receiving side — surfacing MISSING slots so the caller can drive
Negotiation-T instead of the LLM guessing. The ReAct engine / deterministic operators stay BEHIND
this structured, validated boundary.

The scenario resources (slot schema + template + catalog entry) are injected into the a2a_t package
at image build by deploy/inject_taskt.py, at template URI `Task-T/network-layer/upf-scale/v1`.
Uses the TEMPLATE-URI-DIRECTED SDK methods (no LLM scenario-guessing) for determinism.
"""
from __future__ import annotations

from pathlib import Path

from TossiANAF_core import config

# the SDK reads its LLM config from this .env (image copies env.example here)
_ENV = Path("/opt/app/.env")

SCALE_TEMPLATE_URI = "Task-T/network-layer/upf-scale/v1"
_LANG = "en-US"
SCALE_SCHEMA = {
    "nf": "the 5G-core network function to scale (UPF)",
    "action": "scaling direction: 'out' to add an instance or 'in' to remove one",
    "count": "how many instances to add or remove",
}


def available() -> bool:
    """True if the a2a-t SDK + our injected scenario are usable in this runtime."""
    try:
        from a2a_t.client.a2at_client import A2ATClient  # noqa: F401
        from a2a_t.server.a2at_server import A2ATServer  # noqa: F401
        return _ENV.exists()
    except Exception:  # noqa: BLE001
        return False


def build_scale_taskt(nf: str, action: str, count: int) -> str | None:
    """CLIENT side: render a structured Task-T prompt for a UPF scale from TYPED data, by filling the
    injected A2A-T template ({{nf}}/{{action}}/{{count}}) DETERMINISTICALLY. Returns the Task-T prompt
    text (to carry in an A2A-T message), or None on failure.

    We render deterministically rather than via the SDK's generate_task_prompt_from_data_with_schema
    because that method runs an LLM slot-extraction step — unnecessary when we already hold typed data,
    and unreliable on a completion-only model. The LLM's proper job is free-form NL intent → slots
    (the agent's ReAct); typed slots → text is mechanical. Server-side validation still enforces the
    slot schema. Partial data renders blank so validation surfaces missing slots (→ Negotiation-T)."""
    try:
        try:
            count = int(count)
        except (TypeError, ValueError):
            count = ""
        return _render_template({"nf": nf or "", "action": action or "", "count": count})
    except Exception as e:  # noqa: BLE001
        config.log("TASKT", f"build_scale_taskt failed: {type(e).__name__}: {str(e)[:140]}")
        return None


def _render_template(values: dict) -> str | None:
    """Fill the injected Task-T template's {{slot}} placeholders from typed data — no LLM."""
    import a2a_t
    base = Path(a2a_t.__file__).parent / "prompt_resources"
    text = (base / "templates" / SCALE_TEMPLATE_URI / _LANG / "template.md").read_text()
    for k, v in values.items():
        text = text.replace("{{" + k + "}}", "" if v in (None, "") else str(v))
    return text


def validate_scale_taskt(prompt_text: str) -> dict:
    """SERVER side: validate the incoming scale Task-T against the slot schema and extract TYPED
    slots. Returns {ok:True, slots:{nf,action,count}} on success, or {ok:False, missing:[...],
    reason:...} when a slot is missing/invalid — the caller then drives Negotiation-T (INPUT_REQUIRED)."""
    try:
        from a2a_t.server.a2at_server import A2ATServer
        filled = A2ATServer(env_path=_ENV).validate_task_prompt_and_data_filling(
            prompt=prompt_text, schema=SCALE_SCHEMA, template_uri=SCALE_TEMPLATE_URI)
        data = dict(getattr(filled, "data", filled) or {})
    except Exception as e:  # noqa: BLE001 — the SDK raises ContentValidationError on missing/bad slots
        errs = getattr(e, "errors", None) or []
        missing = [getattr(x, "slot_name", None) or str(x) for x in errs]
        reason = getattr(e, "code_str", None) or f"{type(e).__name__}: {str(e)[:120]}"
        return {"ok": False, "missing": missing, "reason": reason}
    # Enforce the slot schema ourselves: the SDK fills None for an unresolved required slot (instead
    # of raising) when its semantic LLM check is unavailable — so a structurally-parsed but incomplete
    # Task-T reaches here as {count: None}. Treat None/invalid required slots as MISSING → Negotiation-T.
    missing, nf, action, count = [], data.get("nf"), data.get("action"), data.get("count")
    if not nf:
        missing.append("nf")
    if action not in ("out", "in"):
        missing.append("action")
    try:
        count = int(count)
        if count < 1:
            missing.append("count")
    except (TypeError, ValueError):
        missing.append("count")
    if missing:
        return {"ok": False, "missing": missing, "reason": "required slot(s) unfilled/invalid"}
    return {"ok": True, "slots": {"nf": nf, "action": action, "count": count}}


def scale_negotiation_items(missing: list) -> dict:
    """Turn missing scale slots into a REAL A2A-T Negotiation-T INPUT_REQUIRED message — built by the
    SDK via a2at_gates (the same path the feasibility gate uses), not a bespoke dict. Still exposes
    the {state, need, message} keys callers read, now alongside the SDK Negotiation-T content."""
    from TossiANAF_core import a2at_gates
    ask = {m: SCALE_SCHEMA.get(m, "required value") for m in (missing or []) if m} \
        or {"count": SCALE_SCHEMA["count"]}
    return a2at_gates.input_required("upf-scale", ask)
