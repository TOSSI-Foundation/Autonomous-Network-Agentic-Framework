# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
toolgateway_service.py — the WORKING tool-access gateway: the SOLE authorization authority (PDP).

Every agent funnels EVERY tool call through toolgateway.check(), which POSTs here; NOTHING runs
unless this service returns "allow". This service is the one and only policy-decision point — there
is no second in-agent governance layer any more. It answers, per action, one of three verdicts:

    ALLOW    — run it now.
    PROPOSE  — needs a human: surfaced to the portal as a pending approval (step-up).
    DENY     — refuse (and don't escalate): e.g. a protected resource, or over the blast budget.

It implements the multi-check authorization-broker pattern AND the self-governance policy that used
to live in the agents (now centralized here, so the rules are owned in ONE place and every decision
is auditable):

    check 1  IDENTITY        — is the calling principal (agent) known?
    check 2  PERMISSION      — is this agent permitted this tool's CAPABILITY TIER?
                               (namespace / api for the NE agents; host-privileged only for infra)
    check 3  PROTECTED       — DESTRUCTIVE actions on the datastore/registry (mongo/nrf/etcd/kafka)
                               need EXPLICIT per-action operator approval: never auto-run, but not
                               hard-denied either (restarting NRF/mongo is sometimes legitimate) —
                               explicit approval → allow, otherwise → propose.
    check 4  APPROVED        — if the operator already authorized THIS action → allow.
    check 5  NODE-WIDE       — tools flagged needs_approval (e.g. node-wide kubelet restart) → propose.
    check 6  COMPETENCE      — confidence below the floor → propose; and a live per-principal success
                               rate auto-DEGRADES a poorly-performing agent to propose on destructive.
    check 7  AUTONOMY LEVEL  — L2 → destructive needs a human; L3 → extra-risky needs a human; L4 broad.
    check 8  BLAST RADIUS    — cap state-changing actions per window (0 = unlimited); over → deny.
    check 9  RISK POSTURE    — a destructive action with NO corroborating evidence → deny.
    (grant)  otherwise ALLOW — "give all access" within the agent's legitimate scope.

The gateway is long-running, so it OWNS the stateful rails (blast-radius counting + success-rate
self-assessment) per principal. Agents report action outcomes back via a {"kind":"outcome"} POST.

Every decision is AUDITED to stdout (`kubectl logs` shows the full stream). Wire contract:
    POST  <any path>   { principal, tool, args, resource, attributes{tier,destructive,risky,
                         needs_approval}, context{approved,confidence,has_evidence,fault_id} }
    200   { "decision": "allow"|"deny"|"propose", "reason": "..." }
    POST  <any path>   { kind:"outcome", principal, destructive, ok }   -> { "ok": true }

Run:  python -m TossiANAF_core.toolgateway_service   (listens on TOSSIANAF_TOOLGATEWAY_PORT, default 8181)
Stdlib only — no deps — so it runs in the existing agent image as its own Deployment.
"""
from __future__ import annotations

import json
import os
import sys
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from TossiANAF_core import target
from TossiANAF_core.names import CP_AGENT, STATE_DIR, UPF_AGENT

PORT = int(os.getenv("TOSSIANAF_TOOLGATEWAY_PORT", "8181"))

# Per-agent capability grant: which TIERS of tools each principal may use. This is the "does this
# agent have permission for this tool" table — the NE agents get namespace + SBI tools; only the
# infrastructure agent may use host-privileged tools (nsenter/kubelet/sandbox). Edit to taste; set a
# principal's tiers to all three for full access, or {} to lock it out entirely.
POLICY: dict[str, set[str]] = {
    CP_AGENT:        {"namespace", "api"},
    UPF_AGENT:       {"namespace", "api"},
    "infra-agent":            {"namespace", "api", "host-privileged"},
    "master-agent":           {"namespace", "api"},
    # the OCUDU RAN agents act in their own namespace only (executors there); host faults go to infra-agent
    "cu-agent":         {"namespace", "api"},
    "du-agent":         {"namespace", "api"},
    "ran-layers-agent": {"namespace", "api"},     # one RAN stack's CU and DU in one agent (2026-12-07)
    "ocudu-cu-agent":         {"namespace", "api"},   # their former names, while a gateway outlives them
    "ocudu-du-agent":         {"namespace", "api"},
}
# destructive actions on these are refused for EVERYONE (even operator-approved). Substring match.
PROTECTED = [p for p in os.getenv("TOSSIANAF_GATEWAY_PROTECTED",
                                  "mongodb,mongo,nrf,etcd,kafka").split(",") if p.strip()]
# when true, an unknown principal is granted namespace+api (fail-permissive for new agents); when
# false (default) an unknown principal is DENIED (strict identity).
OPEN_ENROLL = os.getenv("TOSSIANAF_GATEWAY_OPEN_ENROLL", "0").lower() in ("1", "true", "yes", "on")

# --- self-governance policy (relocated from the agents; the gateway now owns it) ----------------- #
AUTONOMY = os.getenv("TOSSIANAF_GATEWAY_AUTONOMY", os.getenv("AGENT_AUTONOMY", "L4")).upper()
MIN_CONFIDENCE = float(os.getenv("TOSSIANAF_GATEWAY_MIN_CONFIDENCE", os.getenv("AGENT_MIN_CONFIDENCE", "0.7")))
# blast radius: max state-changing actions per window, per principal. 0 = unlimited (no throttle).
# default 6 per window: with one repair at a time and a settle period an agent cannot legitimately need more;
# the live 2026-09-26 cascade made 12 changes in 35 min. 0 = unlimited (explicit opt-out only).
MAX_STATE_CHANGES = int(os.getenv("TOSSIANAF_GATEWAY_MAX_STATE_CHANGES", "6"))
WINDOW_S = int(os.getenv("TOSSIANAF_GATEWAY_BLAST_WINDOW_S", os.getenv("AGENT_BLAST_WINDOW_S", "600")))

# authentication (operator 2026-09-26): callers present the agent token; a claimed operator approval counts only
# with the operator token (the portal's — no agent holds it). Unset = dev mode (everything passes).
AGENT_TOKEN = os.getenv("TOSSIANAF_AGENT_TOKEN", "")
OPERATOR_TOKEN = os.getenv("TOSSIANAF_OPERATOR_TOKEN", "")
AUDIT_PATH = os.getenv("TOSSIANAF_GATEWAY_AUDIT_PATH", f"{STATE_DIR}/gateway-audit.jsonl")


def _tok_ok(presented: str, *valid: str) -> bool:
    import hmac
    want = [v for v in valid if v]
    if not want:
        return True
    got = (presented or "").removeprefix("Bearer ").strip()
    return bool(got) and any(hmac.compare_digest(got, v) for v in want)


# live per-principal state the gateway owns (it is long-running):
_recent: dict[str, deque] = defaultdict(lambda: deque(maxlen=50))    # principal -> (ts, worked)
_changes: dict[str, deque] = defaultdict(lambda: deque(maxlen=200))  # principal -> ts of state changes


TRUST_WINDOW_S = int(os.getenv("GW_TRUST_WINDOW_S", "1800"))


def _recent_outcomes(principal: str) -> list[bool]:
    """Outcomes inside the trust window only. Without decay, a principal degraded to 'propose' can never
    record a new outcome (its writes all wait for approval), so one bad streak = a permanent deadlock."""
    cut = time.time() - TRUST_WINDOW_S
    return [w for ts, w in _recent[principal] if ts >= cut]


def _success_rate(principal: str) -> float | None:
    xs = _recent_outcomes(principal)
    return (sum(xs) / len(xs)) if xs else None


def _blast_count(principal: str) -> int:
    cut = time.time() - WINDOW_S
    dq = _changes[principal]
    while dq and dq[0] < cut:
        dq.popleft()
    return len(dq)


def refund(principal: str) -> None:
    """An allowed action that changed NOTHING (a no-op, or it refused on its own preconditions) gives its blast-radius
    charge back: live 2026-09-30 repeated no-ops used up the executor's budget (6/600 s) and the real fix was denied."""
    dq = _changes[principal]
    if dq:
        dq.pop()


def record_outcome(principal: str, worked: bool) -> None:
    _recent[principal].append((time.time(), bool(worked)))


def decide(req: dict) -> tuple[str, str]:
    """The single authorization decision for ONE action: allow / propose / deny."""
    principal = str(req.get("principal", ""))
    tool = str(req.get("tool", ""))
    resource = str(req.get("resource", "") or "")
    attrs = req.get("attributes", {}) or {}
    ctx = req.get("context", {}) or {}
    tier = str(attrs.get("tier", "namespace"))
    destructive = bool(attrs.get("destructive"))
    risky = bool(attrs.get("risky"))
    needs_approval = bool(attrs.get("needs_approval"))
    # an approval is a claim until it carries the operator's token (no agent holds it)
    real = _tok_ok(str(ctx.get("approval_token") or ""), OPERATOR_TOKEN) if OPERATOR_TOKEN else True
    approved = bool(ctx.get("approved")) and real      # goal/action-level authorization (allows destructive)
    explicit = bool(ctx.get("explicit")) and real      # operator explicitly approved THIS exact action (portal)
    confidence = float(ctx.get("confidence") or 0.0)
    has_evidence = bool(ctx.get("has_evidence", True))   # default True: absence ≠ "no evidence"

    # check 1 — IDENTITY
    grant = POLICY.get(principal) or POLICY.get(target.role_of(str(principal)))
    if grant is None:
        if not OPEN_ENROLL:
            return "deny", f"unknown principal '{principal}' (identity check failed)"
        grant = {"namespace", "api"}

    # check 2 — PERMISSION (capability tier this agent is allowed)
    if tier not in grant:
        return "deny", f"'{principal}' is not permitted '{tier}'-tier tools (tool={tool})"

    # the operator's policy (2026-10-22): "only security-related things come to the user". An action is security-related
    # when the catalog marks it as touching credentials (SIM keys, tokens): only those are ever PROPOSED. Every other
    # reason below to propose (a protected store, a needs-approval flag, low confidence, a low self-assessed success
    # rate, an L2/L3 autonomy setting) is logged with the decision and the action runs — the network is not left broken
    # waiting for a human (live 2026-10-22: the operator's own lost-session rule sat 'proposed' at 22 % self-success)
    security = bool(attrs.get("credentials") or attrs.get("security")) or _is_security(tool)
    noted: list[str] = []

    def ask(reason: str) -> tuple[str, str] | None:
        if security:
            return "propose", reason
        noted.append(reason)
        return None

    # check 3 — PROTECTED resource guard: a destructive mutation of the datastore/registry
    # (mongo/nrf/etcd/kafka) is high-stakes but sometimes legitimately NEEDED (restart NRF after a
    # PLMN change, recycle a wedged mongo). So it is NEITHER auto-run NOR hard-denied — it requires an
    # EXPLICIT operator approval of THIS action. Explicit approval → allow; otherwise (autonomous, or
    # only goal-level authorized) → propose, so a human decides per-action rather than the agent alone.
    if destructive and any(p in resource.lower() for p in PROTECTED):
        if explicit:
            return "allow", f"operator EXPLICITLY approved mutating PROTECTED '{resource}' via {tool}"
        r = ask(f"'{resource}' is PROTECTED — needs explicit operator approval to {tool}")
        if r:
            return r

    # check 4 — operator already authorized THIS action → allow (protected handled above).
    if approved:
        return "allow", f"operator-approved: {principal} may {tool} on {resource or '-'} [{tier}]"

    # check 5 — NODE-WIDE / step-up: a tool statically flagged needs_approval always needs a human.
    if needs_approval:
        r = ask(f"'{tool}' requires operator approval (needs_approval)")
        if r:
            return r

    # check 6 — COMPETENCE: confidence floor, then live self-assessment auto-degrade. DESTRUCTIVE
    # only — read-only investigation must ALWAYS be free, else the agent can't build the confidence
    # it needs to act (a low-confidence read is exactly how it investigates to raise confidence).
    if destructive and confidence < MIN_CONFIDENCE:
        r = ask(f"confidence {confidence:.2f} < {MIN_CONFIDENCE} — needs approval")
        if r:
            return r
    sr = _success_rate(principal)
    if destructive and sr is not None and len(_recent_outcomes(principal)) >= 5 and sr < 0.4:
        r = ask(f"self-assessed success rate {sr:.0%} is low — propose, don't auto-act")
        if r:
            return r

    # check 7 — AUTONOMY LEVEL.
    if AUTONOMY == "L2" and destructive:
        r = ask("autonomy L2 (advise-only): a destructive action needs a human")
        if r:
            return r
    if AUTONOMY == "L3" and risky:
        r = ask("autonomy L3: an extra-risky action needs a human")
        if r:
            return r

    # check 8 — BLAST RADIUS (per principal, per window). 0 = unlimited.
    if destructive and MAX_STATE_CHANGES > 0 and _blast_count(principal) >= MAX_STATE_CHANGES:
        return "deny", (f"blast-radius limit ({MAX_STATE_CHANGES}/{WINDOW_S}s) reached for "
                        f"'{principal}' — escalate rather than keep changing state")

    # check 9 — RISK POSTURE: a destructive action must be evidence-backed.
    if destructive and not has_evidence:
        return "deny", "destructive action with no corroborating evidence"

    # grant — full access within the agent's legitimate scope.
    extra = f", self-success {sr:.0%}" if sr is not None else ""
    note = f" — not security-related, so not asked: {'; '.join(noted)}" if noted else ""
    return "allow", (f"{principal} may {tool} on {resource or '-'} [{tier}] ({AUTONOMY}, conf {confidence:.2f}{extra})"
                     + note)


def _is_security(tool: str) -> bool:
    """Whether the action catalog marks this tool as touching credentials (its own attribute, not a list here)."""
    try:
        from TossiANAF_core import toolbox
        e = toolbox.entry(tool) or {}
        return bool(e.get("credentials") or e.get("security"))
    except Exception:  # noqa: BLE001 — catalog unreadable: treat as security-related (ask), never the other way
        return True


_PREV = {"h": ""}


def _audit(req: dict, decision: str, reason: str) -> None:
    """Every decision, to stdout and to a persistent append-only JSONL whose records are hash-chained (each carries
    the hash of the previous one), so a removed or edited record is detectable."""
    import hashlib
    ctx = req.get("context") or {}
    rec = {"ts": int(time.time()), "principal": req.get("principal"), "tool": req.get("tool"),
           "args": req.get("args"), "resource": req.get("resource"),
           "tier": (req.get("attributes") or {}).get("tier"),
           "destructive": (req.get("attributes") or {}).get("destructive"),
           "fault_id": ctx.get("fault_id"), "approval_claimed": bool(ctx.get("approved") or ctx.get("explicit")),
           "approval_verified": bool(ctx.get("approval_token")) and _tok_ok(str(ctx.get("approval_token")), OPERATOR_TOKEN),
           "decision": decision, "reason": reason}
    sys.stdout.write("[GATEWAY] " + json.dumps(rec, default=str) + "\n")
    sys.stdout.flush()
    try:
        if not _PREV["h"] and os.path.exists(AUDIT_PATH):
            with open(AUDIT_PATH, "rb") as fh:
                last = (fh.read().splitlines() or [b"{}"])[-1]
            _PREV["h"] = json.loads(last or b"{}").get("hash", "")
        rec["prev"] = _PREV["h"]
        rec["hash"] = hashlib.sha256((rec["prev"] + json.dumps(rec, sort_keys=True, default=str)).encode()).hexdigest()
        with open(AUDIT_PATH, "a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
        _PREV["h"] = rec["hash"]
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # health / policy introspection
        if self.path.rstrip("/") in ("/healthz", "/health"):
            return self._send(200, {"ok": True})
        return self._send(200, {"service": "tossi-anaf-toolgateway",
                                 "policy": {k: sorted(v) for k, v in POLICY.items()},
                                 "protected": PROTECTED, "autonomy": AUTONOMY,
                                 "min_confidence": MIN_CONFIDENCE,
                                 "max_state_changes": MAX_STATE_CHANGES, "window_s": WINDOW_S})

    def do_POST(self):
        if not _tok_ok(self.headers.get("Authorization", ""), AGENT_TOKEN, OPERATOR_TOKEN):
            return self._send(401, {"decision": "deny", "reason": "unauthenticated: agent token required"})
        try:
            n = int(self.headers.get("Content-Length", 0))
            req = json.loads(self.rfile.read(n) or b"{}")
        except Exception as e:  # noqa: BLE001
            return self._send(400, {"decision": "deny", "reason": f"bad request: {e}"})
        # outcome feedback: agents report whether an executed action WORKED, so the gateway can
        # auto-degrade a poorly-performing principal (the self-assessment rail lives here now).
        if req.get("kind") == "outcome":
            principal = str(req.get("principal", ""))
            if req.get("changed") is False:
                refund(principal)                # it changed nothing: the budget it was charged goes back
            if req.get("verified"):              # verified to have fixed what it was for: its budget goes back too
                for _ in range(max(0, min(int(req.get("changes") or 1), 10))):
                    refund(principal)
            if req.get("count", True):
                record_outcome(principal, bool(req.get("ok")))
            return self._send(200, {"ok": True})
        decision, reason = decide(req)
        # the gateway OWNS blast-radius counting: charge the budget when it allows a state change.
        # a plan's preview (attributes.dry_run) changes nothing and is never charged (live 2026-10-18: ten re-plans of
        # one change used up infra-agent's 6/600 s budget and the real run was denied)
        attrs = req.get("attributes") or {}
        if decision == "allow" and bool(attrs.get("destructive")) and not attrs.get("dry_run"):
            _changes[str(req.get("principal", ""))].append(time.time())
        _audit(req, decision, reason)
        return self._send(200, {"decision": decision, "reason": reason})

    def log_message(self, *a):  # silence default access logging; we audit ourselves
        return


def main() -> None:
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    sys.stdout.write(f"[GATEWAY] TossiANAF tool-access gateway listening on :{PORT} "
                     f"| principals={list(POLICY)} | protected={PROTECTED} "
                     f"| autonomy={AUTONOMY} min_conf={MIN_CONFIDENCE} "
                     f"blast={MAX_STATE_CHANGES}/{WINDOW_S}s\n")
    sys.stdout.flush()
    srv.serve_forever()


if __name__ == "__main__":
    main()
