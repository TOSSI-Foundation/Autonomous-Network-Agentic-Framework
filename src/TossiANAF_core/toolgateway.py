# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
toolgateway.py — the client shim for the tool-access gateway, the SOLE Policy-Decision-Point (PDP).

TossiANAF funnels EVERY tool call through one synchronous gate (remediation._apply_action /
run_approved_action -> toolgateway.check() -> prims[tool]). This module is that gate's client: it
answers "may THIS agent (principal) use THIS tool on THIS resource, given these attributes?" by
asking the external gateway service (toolgateway_service.py), which owns the whole policy —
identity, capability tier, protected resources, operator approval, confidence/self-assessment,
autonomy level, blast radius. There is no in-agent governance layer any more; the gateway decides.

Design:
  * DISABLED by default — if TOSSIANAF_TOOLGATEWAY_URL is unset, check() returns ALLOW (unless MANDATORY),
    so a dev/test image with no gateway still runs. In production the gateway is MANDATORY.
  * When set, check() POSTs the request to the gateway and enforces its verdict. The gateway is the
    authority; Kubernetes RBAC remains a second, independent backstop below it.
  * SYNCHRONOUS + FAIL-CLOSED — the gate blocks before the tool runs. If the gateway is unreachable,
    a DESTRUCTIVE action is DENIED (fail-closed); a read-only action is allowed (fail-open for reads),
    unless TOSSIANAF_TOOLGATEWAY_FAIL_OPEN=1 forces allow-on-error. MANDATORY denies everything if down.

Wire format (documented so you can point your gateway straight at it, or tell me its real contract
and I remap this one function):
  POST {TOSSIANAF_TOOLGATEWAY_URL}
    { "principal": "tossicore-upf-agent", "tool": "kubectl", "args": {...},
      "resource": "statefulset upf", "attributes": {"tier","destructive","risky","needs_approval"},
      "context": {"approved": true, "confidence": 0.9, "has_evidence": true, "fault_id": "..."} }
  200 -> { "decision": "allow" | "deny" | "propose", "reason": "..." }
         (allow=run, deny=block, propose=needs human step-up approval)
  report_outcome() POSTs { "kind":"outcome", "principal", "destructive", "ok" } so the gateway can
  auto-degrade a poorly-performing agent (the self-assessment rail lives in the gateway).
"""
from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass

from TossiANAF_core import config

GATEWAY_URL = os.getenv("TOSSIANAF_TOOLGATEWAY_URL", "").strip()
TIMEOUT_S = float(os.getenv("TOSSIANAF_TOOLGATEWAY_TIMEOUT_S", "5"))
FAIL_OPEN = os.getenv("TOSSIANAF_TOOLGATEWAY_FAIL_OPEN", "0").lower() in ("1", "true", "yes", "on")
# MANDATORY: the gateway is the ONLY door to the tools — if it's not configured or is unreachable,
# NO tool runs (deny everything, not just destructive). This is "without the gateway it can't get my
# tools". Default off = the gateway is additive (allow when absent, so today's behavior is unchanged).
MANDATORY = os.getenv("TOSSIANAF_TOOLGATEWAY_MANDATORY", "0").lower() in ("1", "true", "yes", "on")
ENABLED = bool(GATEWAY_URL)
# with NO gateway configured, a state change is DENIED (fail-closed) — only a dev/test run may opt out
DEV_NO_GATEWAY = os.getenv("TOSSIANAF_TOOLGATEWAY_DEV", "0").lower() in ("1", "true", "yes", "on")


@dataclass
class Verdict:
    allowed: bool
    decision: str   # "allow" | "deny" | "propose"
    reason: str


_ALLOW = Verdict(True, "allow", "tool-gateway disabled" if not ENABLED else "allowed by gateway")
# an agent's own runtime brake, asked before the gateway (the RAN layers agent's kill switch and autonomy level,
# ran_layers_agent/control.py): (principal, tool, attrs, approved) -> None, or ("deny" | "propose", why)
hold = None


def check(principal: str, tool: str, args: dict, resource: str, attrs: dict,
          approved: bool = False, confidence: float = 0.0, fault_id: str = "",
          has_evidence: bool = True, explicit: bool = False) -> Verdict:
    """Ask the tool-gateway whether `principal` may run `tool` on `resource`. Returns a Verdict; when
    the gateway is disabled this is ALLOW (unless MANDATORY). This is the ONLY authorization gate.
    `explicit`=the operator approved THIS exact action (portal Approve) — lets a PROTECTED-resource
    mutation (e.g. restart nrf/mongo) run; a goal-level `approved` alone only proposes it."""
    if config.ACTIONS_FROZEN and not config.frozen_allowed():   # perception-only: nothing, bar an allow-listed runbook
        return Verdict(False, "deny", "actions frozen (perception-only mode)")
    held = hold(principal, tool, attrs, bool(approved or explicit)) if hold else None
    if held:
        return Verdict(False, held[0], held[1])
    if not ENABLED:
        if MANDATORY:      # gateway is the only door, but no door is configured -> nothing runs
            return Verdict(False, "deny", "tool-gateway MANDATORY but TOSSIANAF_TOOLGATEWAY_URL unset")
        if attrs.get("destructive") and not DEV_NO_GATEWAY:
            return Verdict(False, "deny", "no tool-gateway configured: state changes are denied (fail-closed)")
        return _ALLOW
    ctx = {"approved": bool(approved), "explicit": bool(explicit), "confidence": confidence,
           "has_evidence": bool(has_evidence), "fault_id": fault_id}
    if (approved or explicit) and config.current_approval():
        ctx["approval_token"] = config.current_approval()   # the gateway honours a claimed approval only with it
    body = json.dumps({"principal": principal, "tool": tool, "args": args, "resource": resource,
                       "attributes": attrs, "context": ctx}).encode()
    try:
        req = urllib.request.Request(GATEWAY_URL, body, {**config.auth_headers(), "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            resp = json.loads(r.read() or b"{}")
        decision = str(resp.get("decision", "deny")).lower()
        reason = str(resp.get("reason", "") or f"gateway:{decision}")
        return Verdict(decision == "allow", decision if decision in ("allow", "deny", "propose") else "deny",
                       reason)
    except Exception as e:  # noqa: BLE001 — gateway unreachable / bad response
        destructive = bool(attrs.get("destructive"))
        # MANDATORY -> deny EVERYTHING when the only door is down. Otherwise fail-OPEN for read-only.
        if not MANDATORY and (FAIL_OPEN or not destructive):
            config.log("GATEWAY", f"unreachable ({type(e).__name__}) -> fail-open for {tool} (read-only)")
            return Verdict(True, "allow", f"gateway unreachable, fail-open (read-only): {e}")
        config.log("GATEWAY", f"unreachable ({type(e).__name__}) -> FAIL-CLOSED, deny {tool}")
        return Verdict(False, "deny", f"gateway unreachable, fail-closed: {e}")


def report_verified(principal: str, changes: int = 1) -> None:
    """A fix this principal made was VERIFIED to have worked: the budget it was charged goes back (the blast-radius
    limit is there to stop flailing, not to slow a known cure — live 2026-10-22: a PFCP recovery waited 3 min on it)."""
    if not ENABLED or changes <= 0:
        return
    body = json.dumps({"kind": "outcome", "principal": principal, "verified": True, "changes": int(changes),
                       "count": False}).encode()
    try:
        req = urllib.request.Request(GATEWAY_URL, body, config.auth_headers())
        urllib.request.urlopen(req, timeout=TIMEOUT_S).read()
    except Exception:  # noqa: BLE001 — best-effort, like every outcome report
        pass


def report_outcome(principal: str, destructive: bool, ok: bool, detail: str = "", changed: bool = True) -> None:
    """Tell the gateway whether an executed action WORKED, so it can auto-degrade a poorly-performing
    principal (the self-assessment rail lives in the gateway now). Best-effort; never blocks a run."""
    if not ENABLED:
        return
    # Not every failed report says something about the agent's COMPETENCE — none of these ran or changed anything, so
    # they are not counted (they did cost blast-radius budget when the gateway allowed them: that is given back):
    #  - a permission denial (RBAC was missing: counting these once drove the success rate to 0%);
    #  - a malformed command the tool itself rejected (a syntax slip, not a failed fix);
    #  - an action that REFUSED on its own preconditions ("refused: ...", "BLOCKED") — the guard working
    #    (live 2026-09-30: 6 refusals of ensure-ttl-index drove the executor to "0% success").
    import re as _re
    d = detail or ""
    skip = not ok and (
        any(x in d for x in ("Forbidden", "forbidden:", "cannot create resource", "Unauthorized", "(403)",
                             "403 Forbidden", "RBAC"))
        or bool(_re.search(r"Unknown command|No module '[^']*' found|unknown (flag|shorthand|command)|"
                           r"invalid syntax|[Uu]sage:|error: unknown|not a valid|unrecognized", d))
        or bool(_re.match(r"\s*(refused\b|BLOCKED\b|\[Task-T INPUT_REQUIRED\])", d, _re.I)))
    if skip:
        changed = False
    body = json.dumps({"kind": "outcome", "principal": principal, "destructive": bool(destructive), "ok": bool(ok),
                       "count": not skip, "changed": bool(changed)}).encode()
    try:
        req = urllib.request.Request(GATEWAY_URL, body, config.auth_headers())
        urllib.request.urlopen(req, timeout=TIMEOUT_S).read()
    except Exception:  # noqa: BLE001 — outcome reporting is best-effort telemetry
        pass
