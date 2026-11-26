# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
a2at_gates.py — guardian/gateway policy expressed via the SDK's A2A-T extension messages.

Policy is OURS (guardian + the tool-gateway); the WIRE FORM is the a2a-t-sdk's. This module is the one
place that turns a policy outcome into a real SDK extension message, so nothing hand-rolls a bespoke
dict:

  * Negotiation-T  — a feasibility PROPOSE, and an INPUT_REQUIRED ask-back for an under-specified
                     cross-agent task (missing Task-T slots) -> generate_negotiation_propose_prompt_from_data.
  * Authorization-T — a request for a human to authorize a gated action (protected resource /
                      low confidence / node-wide) -> generate_auth_prompt_from_data_with_schema.
  * Notification-T  — an incident-raised / service-recovered notification to the operator ->
                      generate_notification_prompt_from_data_with_schema.

Every builder degrades to a plain extension-URI-keyed metadata map if the SDK isn't importable or its
LLM-backed generation is unavailable — the message still carries the SDK's extension URI + structure,
so consumers key off the same contract either way.
"""
from __future__ import annotations

import uuid
from pathlib import Path

from TossiANAF_core import guardian

# the SDK client reads its config (LLM + resources) from this .env — same one taskt/server use.
_ENV = Path("/opt/app/.env")

try:
    from a2a_t.core import metadata as _md  # type: ignore
    from a2a_t.core import standard_templates as _st  # type: ignore
    _FEAS_URI = _st.FEASIBILITY_NEGOTIATION_PROPOSE_URI
    _AUTH_URI = _st.AUTHORIZATION_POLICY_MANAGEMENT_URI
    _NOTIF_URI = _st.SUBSCRIBE_INCIDENT_URI
    _RECOVERY_URI = _st.SERVICE_RECOVERY_URI
    _NEG_EXT = _md.NEGOTIATION_T_EXTENSION_URI
    _AUTH_EXT = getattr(_md, "AUTHORIZATION_T_EXTENSION_URI", _AUTH_URI)
    _NOTIF_EXT = getattr(_md, "NOTIFICATION_T_EXTENSION_URI", _NOTIF_URI)
    _SDK = True
except Exception:  # noqa: BLE001
    _pfx = "https://projects.tmforum.org/a2aproject/telecommunication/extensions"
    _FEAS_URI = "Negotiation-T/feasibility-negotiation/propose/v1"
    _AUTH_URI = "Authorization-T/authorization-policy-management/v1"
    _NOTIF_URI = "Notification-T/network-layer/subscribe-incident/v1"
    _RECOVERY_URI = "Notification-T/network-layer/service-recovery/v1"
    _NEG_EXT = f"{_pfx}/Negotiation-T/v1"
    _AUTH_EXT = f"{_pfx}/Authorization-T/v1"
    _NOTIF_EXT = f"{_pfx}/Notification-T/v1"
    _SDK = False


# ---- guardian feasibility gate (unchanged behaviour; now uses the shared Negotiation-T builder) -- #
def feasibility_gate(skill_id: str, confidence: float, evidence: list[str],
                     allowed: set[str], destructive: bool) -> tuple[bool, dict | None]:
    """(proceed_now, negotiation_payload). None payload + False = hard authz deny."""
    if not guardian.authorize(skill_id, allowed, destructive).allowed:
        return False, None
    feas = guardian.feasibility(skill_id, confidence, evidence, destructive)
    if feas.allowed:
        return True, None
    text = (f"Feasibility check for '{skill_id}' (confidence {confidence:.2f}). Guardian: {feas.reason}. "
            f"Evidence: {'; '.join(evidence) or 'n/a'}. ACCEPT to proceed, REJECT to hold.")
    return False, negotiation_propose(skill_id, text)


# ---- Negotiation-T -------------------------------------------------------------------------------- #
def _feasibility_propose(subject: str, description: str, items: list[tuple]) -> dict:
    """Build a Negotiation-T feasibility PROPOSE via the SDK (a2a-t-sdk 1.1.0 content pipeline, typed +
    LLM-free); `items` = the (name, value) pairs to evaluate. Degrade to a URI-keyed metadata map."""
    ctx_id = str(uuid.uuid4())
    if _SDK:
        try:
            from a2a_t.client.a2at_client import A2ATClient  # type: ignore
            from a2a_t.core.metadata import NegotiationPerformative  # type: ignore
            from a2a_t.negotiation.content.enums import NegotiationAction  # type: ignore
            from a2a_t.negotiation.content.models import (  # type: ignore
                FeasibilityProposeContent, NegotiationContext, NegotiationItem, NegotiationProposeData)
            ctx = NegotiationContext(id=ctx_id, round=1, max_rounds=5,
                                     performative=NegotiationPerformative.PROPOSE)
            content = FeasibilityProposeContent(
                feasibility_negotiation_description=description,
                action=NegotiationAction.REQUEST_FEASIBILITY_EVALUATION,
                contents_to_evaluate=[NegotiationItem(name=str(n), value=(str(v) if v is not None else None))
                                      for n, v in (items or [(subject, None)])],
                infeasibility_details_and_proposal=None, feasibility_confirm_request=None)
            mc = A2ATClient(env_path=_ENV).generate_negotiation_propose_prompt_from_data(
                NegotiationProposeData(context=ctx, content=content), _FEAS_URI)
            md = mc.build_metadata_content()
            return dict(md) if hasattr(md, "keys") else {"negotiationMessage": md, "templateUri": _FEAS_URI}
        except Exception:  # noqa: BLE001
            pass
    return {_NEG_EXT: description, "templateUri": _FEAS_URI, "subject": subject,
            "negotiationContext": {"id": ctx_id, "round": 1, "maxRounds": 5, "performative": "PROPOSE"}}


def negotiation_propose(subject: str, description: str) -> dict:
    """A Negotiation-T feasibility PROPOSE (SDK). Shared by the guardian feasibility gate."""
    return _feasibility_propose(subject, description, [(subject, description[:80])])


def input_required(subject: str, needs: dict) -> dict:
    """Negotiation-T INPUT_REQUIRED ask-back for the missing slots of an under-specified cross-agent
    task — a real SDK Negotiation-T message, not a bespoke dict. Keeps the {state, need, message} keys
    callers already read, alongside the SDK message content."""
    asks = ", ".join(f"{kk} ({vv})" for kk, vv in (needs or {}).items()) or "the missing parameter(s)"
    desc = f"'{subject}' is under-specified. Provide: {asks}. Reply with the value(s) to proceed."
    msg = _feasibility_propose(subject, desc, [(kk, None) for kk in (needs or {})] or [("input", None)])
    msg.update({"state": "INPUT_REQUIRED", "need": dict(needs or {}), "message": desc})
    return msg


# ---- Authorization-T ------------------------------------------------------------------------------ #
def authorization_request(principal: str, tool: str, resource: str, reason: str,
                          confidence: float = 0.0) -> dict:
    """Build an Authorization-T message asking a human to authorize a gated action (the tool-gateway
    PROPOSED it). Built with the SDK; degrades to a URI-keyed metadata map."""
    data = {"principal": principal, "action": tool, "resource": resource or "-",
            "reason": reason, "confidence": round(float(confidence), 2), "decision": "propose"}
    if _SDK:
        try:
            from a2a_t.client.a2at_client import A2ATClient  # type: ignore
            schema = {"principal": "the agent requesting authorization",
                      "action": "the tool / operation to authorize",
                      "resource": "the target resource",
                      "reason": "why this action needs human authorization"}
            mc = A2ATClient(env_path=_ENV).generate_auth_prompt_from_data_with_schema(data, schema, _AUTH_URI)
            return mc.build_metadata_content()
        except Exception:  # noqa: BLE001
            pass
    return {_AUTH_EXT: data, "templateUri": _AUTH_URI}


# ---- Notification-T ------------------------------------------------------------------------------- #
def operator_notification(summary: str, detail: str = "", *, recovered: bool = False) -> dict:
    """Build a Notification-T message to the operator: an incident raised (subscribe-incident) or a
    service recovered (service-recovery). Built with the SDK; degrades to a URI-keyed metadata map."""
    uri = _RECOVERY_URI if recovered else _NOTIF_URI
    data = {"summary": summary, "detail": detail}
    if _SDK:
        try:
            from a2a_t.client.a2at_client import A2ATClient  # type: ignore
            schema = {"summary": "one-line incident / recovery summary",
                      "detail": "supporting detail for the operator"}
            mc = A2ATClient(env_path=_ENV).generate_notification_prompt_from_data_with_schema(data, schema, uri)
            return mc.build_metadata_content()
        except Exception:  # noqa: BLE001
            pass
    return {_NOTIF_EXT: data, "templateUri": uri}
