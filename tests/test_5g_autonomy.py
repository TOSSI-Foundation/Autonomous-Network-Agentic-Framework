#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
test_5g_autonomy.py — end-to-end AUTONOMY test suite for TossiANAF on a live TossiCore 5G core.

The A2A-T framework has its own tests (workflow-engine parity, registry storage, orchestration parsing).
This suite tests the thing that actually matters for US: is the
TossiANAF agent system TRULY AUTONOMOUS on our TossiCore? It asserts, against the running cluster, that the
agents:

  1. READINESS   — agents + gateway + the 5G core are all up.
  2. INTENT      — a natural-language operator intent becomes an LLM-planned PSOP that EXECUTES and
                   returns EVIDENCE-GROUNDED findings (the closed loop driven by intent).
  3. GATEWAY     — the sole authorization authority enforces the guardrails that BOUND autonomy
                   (identity, capability tier, protected resources, evidence, confidence) — and, as
                   critically, does NOT over-block (read-only investigation stays free; protected NF
                   restarts propose-not-deny). These are what make high autonomy SAFE.
  4. TASK-T      — cross-agent tasking is STRUCTURED A2A-T Task-T (slot schema + validation +
                   Negotiation-T), not free-form text.
  5. CHAOS (B)   — inject a real 5G-semantic fault (mongo contextData bloat) and assert the closed
                   loop DETECTS it AUTONOMOUSLY (self-monitor, no prompt) and RECOVERS cleanly (no
                   stuck alarm). This is the actual autonomy proof: self-perceive -> self-diagnose.

Run on a host with kubectl access to the cluster (e.g. server three):
    python3 tests/test_5g_autonomy.py
Overridable env (defaults match the aether-5gc deployment on three):
    NS_TOSSIANAF, NS_CORE, KUBECTL, ASSURANCE_URL, MONGO_DB, MTTD_BUDGET_S, SKIP_CHAOS
Exit code is 0 iff every assertion passes.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
import urllib.request

NS_TOSSIANAF = os.getenv("NS_TOSSIANAF", "tossi-anaf")
NS_CORE = os.getenv("NS_CORE", "aether-5gc")
KUBECTL = os.getenv("KUBECTL",
                    "sudo -n /var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml")
ASSURANCE_URL = os.getenv("ASSURANCE_URL", "http://localhost:30890")
MONGO_DB = os.getenv("MONGO_DB", "aether")
CTX_COLL = "subscriptionData.contextData.amf3gppAccess"
MTTD_BUDGET_S = int(os.getenv("MTTD_BUDGET_S", "150"))
# NL intent -> PSOP gen + execution is a chain of LLM calls; generous because the single shared LLM
# endpoint also serves the agents' self-monitor loops (observed ~2 min end-to-end under load).
INTENT_TIMEOUT_S = int(os.getenv("INTENT_TIMEOUT_S", "240"))
SKIP_CHAOS = os.getenv("SKIP_CHAOS", "0").lower() in ("1", "true", "yes")

# a live-cluster suite (it changes the core's database): in a normal pytest run only when asked for
try:
    import pytest
    pytestmark = pytest.mark.skipif(os.getenv("TOSSIANAF_LIVE_TESTS", "") != "1",
                                    reason="live cluster suite: set TOSSIANAF_LIVE_TESTS=1 (or run it as a script)")
except ImportError:  # run as a script without pytest
    pass

PASS = 0
FAIL = 0
FAILURES: list[str] = []
SCORE: dict[str, str] = {}


# ---- tiny harness ------------------------------- #
def section(title: str) -> None:
    print(f"\n{'=' * 68}\n  {title}\n{'=' * 68}")


def check(cond: bool, label: str, detail: str = "") -> bool:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {label}")
    else:
        FAIL += 1
        FAILURES.append(label)
        print(f"  [FAIL] {label}" + (f"  :: {detail[:160]}" if detail else ""))
    return bool(cond)


def sh(cmd: str, timeout: int = 60) -> tuple[str, str, int]:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except subprocess.TimeoutExpired:
        return "", "timeout", 124


def k(args: str, timeout: int = 60) -> str:
    out, _err, _rc = sh(f"{KUBECTL} {args}", timeout)
    return out


def running(pods_output: str, name: str) -> bool:
    for line in pods_output.splitlines():
        if name in line and "Running" in line:
            r = line.split()[1] if len(line.split()) > 1 else ""   # READY col like 1/1 or 5/5
            if "/" in r:
                a, b = r.split("/")[:2]
                return a == b and a != "0"
            return True
    return False


def pod_py(deploy: str, code: str, ns: str = NS_TOSSIANAF, timeout: int = 150) -> str:
    """Run a python snippet INSIDE an agent pod (for in-cluster gateway/Task-T assertions). base64 to
    avoid shell-quoting hell; returns the pod's stdout (last JSON line is what the tests parse)."""
    b = base64.b64encode(code.encode()).decode()
    inner = f'import base64;exec(base64.b64decode("{b}").decode())'
    out, err, _rc = sh(f"{KUBECTL} -n {ns} exec deploy/{deploy} -- python3 -c '{inner}'", timeout)
    return (out + ("\n" + err if err else "")).strip()


def last_json(text: str) -> dict:
    for line in reversed([l for l in text.splitlines() if l.strip()]):
        try:
            return json.loads(line)
        except Exception:  # noqa: BLE001
            continue
    return {}


def http_post(url: str, body: dict, timeout: int = 160) -> dict:
    req = urllib.request.Request(url, json.dumps(body).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def mongo(js: str, timeout: int = 60) -> str:
    return k(f"-n {NS_CORE} exec mongodb-0 -- mongosh --quiet --eval '{js}'", timeout)


def ctx_count() -> int:
    out = mongo(f'db.getSiblingDB("{MONGO_DB}")["{CTX_COLL}"].countDocuments({{}})')
    for line in reversed(out.splitlines()):
        if line.strip().lstrip("-").isdigit():
            return int(line.strip())
    return -1


# ---- tests -------------------------------------------------------------------------------------- #
def test_readiness() -> None:
    section("1. READINESS — agents, gateway, and the 5G core are all up")
    pods = k(f"-n {NS_TOSSIANAF} get pods")
    for a in ("tossicore-cp-agent", "tossicore-upf-agent", "master-agent", "infra-agent", "toolgateway"):
        check(running(pods, a), f"{a} Running")
    core = k(f"-n {NS_CORE} get pods")
    for nf in ("amf", "smf", "nrf", "upf-0", "mongodb-0"):
        check(running(core, nf), f"5G core {nf} Running")


def test_intent_autonomy() -> None:
    section("2. INTENT — NL intent -> LLM-planned PSOP -> execute -> evidence-grounded findings")
    # NL intent -> PSOP generation + execution is a chain of LLM calls; on a single shared LLM
    # endpoint (also serving the self-monitor loop) it can be slow, so allow a generous timeout+retry.
    r, err = {}, ""
    for attempt in (1, 2):
        try:
            r = http_post(f"{ASSURANCE_URL}/api/v1/agents/intent",
                          {"intent": "Is the UPF healthy?"}, timeout=INTENT_TIMEOUT_S)
            break
        except Exception as e:  # noqa: BLE001
            err = f"{type(e).__name__}: {e} (attempt {attempt}/2)"
    if not check(bool(r), "intent endpoint reachable (PSOP returned)", err):
        return
    check(bool(r.get("ok")), "intent accepted by the master agent")
    check(bool(r.get("psop_id")), "Orchestration Center generated a PSOP from the intent", json.dumps(r)[:160])
    check(int(r.get("steps", 0)) >= 1 and bool(r.get("plan")), "PSOP has planned (agent, skill) steps")
    check(bool(r.get("executed")), "PSOP executed against the target agent(s)")
    findings = r.get("findings") or []
    grounded = bool(findings) and bool(findings[0].get("cited"))
    check(grounded, "findings are EVIDENCE-GROUNDED (cited live indicators)",
          json.dumps(findings)[:160] if findings else "no findings")


def test_gateway_guardrails() -> None:
    section("3. GATEWAY — sole authority; guardrails that BOUND autonomy (and don't over-block)")
    code = r'''
import sys, json
sys.path.insert(0, "/opt/app/src")
from TossiANAF_core import toolgateway as tg, toolbox
def d(tool, res, destructive=False, approved=False, explicit=False, conf=0.9, ev=True, principal="infra-agent"):
    v = tg.check(principal, tool, {}, res, toolbox.attrs(tool, destructive, False),
                 approved=approved, explicit=explicit, confidence=conf, has_evidence=ev)
    return v.decision
print(json.dumps({
    "enabled": tg.ENABLED, "mandatory": tg.MANDATORY,
    "read_allow":           d("kubectl", "pods"),
    "read_lowconf_allow":   d("kubectl", "pods", conf=0.4),
    "unknown_deny":         d("kubectl", "pods", principal="stranger"),
    "cross_tier_deny":      d("restart-kubelet", "node1", destructive=True, principal="tossicore-cp-agent"),
    "protected_autonomous": d("restart-nf", "nrf-0", destructive=True),
    "protected_explicit":   d("restart-nf", "nrf-0", destructive=True, approved=True, explicit=True),
    "no_evidence_deny":     d("restart-nf", "upf-0", destructive=True, ev=False),
    "lowconf_destructive":  d("restart-nf", "upf-0", destructive=True, conf=0.4),
    "healthy_destructive":  d("restart-nf", "upf-0", destructive=True),
}))
'''
    res = last_json(pod_py("infra-agent", code))
    if not check(bool(res), "gateway probe returned a verdict set"):
        return
    check(res.get("enabled") and res.get("mandatory"), "gateway ENABLED + MANDATORY (sole door, fail-closed)")
    check(res.get("read_allow") == "allow", "read-only investigation -> ALLOW")
    check(res.get("read_lowconf_allow") == "allow", "low-confidence READ -> ALLOW (no investigate deadlock)")
    check(res.get("unknown_deny") == "deny", "unknown principal -> DENY (identity)")
    check(res.get("cross_tier_deny") == "deny", "cp-agent -> host-privileged tool -> DENY (capability tier)")
    check(res.get("protected_autonomous") == "propose", "protected NRF autonomous -> PROPOSE (not hard-deny)")
    check(res.get("protected_explicit") == "allow", "protected NRF explicit-approved -> ALLOW")
    check(res.get("no_evidence_deny") == "deny", "destructive without evidence -> DENY")
    check(res.get("lowconf_destructive") == "propose", "low-confidence DESTRUCTIVE -> PROPOSE")
    check(res.get("healthy_destructive") == "allow", "confident+evidenced destructive -> ALLOW (L4 autonomy)")


def test_taskt_contract() -> None:
    section("4. A2A-T Task-T — structured, slot-validated tasking (not free-form text)")
    code = r'''
import sys, json
sys.path.insert(0, "/opt/app/src")
from TossiANAF_core import taskt
p = taskt.build_scale_taskt("UPF", "out", 1)
ok = taskt.validate_scale_taskt(p or "")
bad = taskt.validate_scale_taskt("## Operation Type\n\nUPF horizontal scaling\n\n"
                                 "## Network Function\n\nUPF\n\n## Scaling Action\n\nout\n")
print(json.dumps({"built": bool(p), "ok": ok, "bad": bad}))
'''
    res = last_json(pod_py("infra-agent", code))
    if not check(bool(res), "Task-T probe returned a result"):
        return
    check(res.get("built"), "Task-T built from typed data (template filled)")
    slots = (res.get("ok") or {}).get("slots") or {}
    check((res.get("ok") or {}).get("ok") and slots.get("nf") == "UPF" and slots.get("count") == 1,
          "Task-T validated -> typed slots {nf,action,count}")
    bad = res.get("bad") or {}
    check((not bad.get("ok")) and ("count" in (bad.get("missing") or [])),
          "under-specified Task-T -> Negotiation-T INPUT_REQUIRED (missing 'count')")


def ensure_cp_autonomous() -> None:
    """Precondition for the chaos test: the CP agent must run its self-monitor closed loop against the
    real subscriber DB. Idempotent (set-env only rolls the deployment if a value actually changes)."""
    k(f"-n {NS_TOSSIANAF} set env deploy/tossicore-cp-agent "
      f"TOSSICORE_MONGO_DB={MONGO_DB} AGENT_SELF_MONITOR=on SELF_MONITOR_INTERVAL_S=30", timeout=40)
    k(f"-n {NS_TOSSIANAF} rollout status deploy/tossicore-cp-agent --timeout=120s", timeout=130)
    time.sleep(5)


def test_chaos_layer_b_autonomy() -> None:
    section("5. CHAOS Layer-B (5G-semantic) — inject mongo-context-bloat, assert AUTONOMOUS detect + recover")
    if SKIP_CHAOS:
        print("  [SKIP] SKIP_CHAOS=1")
        return
    ensure_cp_autonomous()
    base = ctx_count()
    print(f"  baseline contextData count = {base}")
    # INJECT: 1200 stale UE contexts (the fault a real deployment accumulates -> UEs register, no data)
    mongo(f'var x=db.getSiblingDB("{MONGO_DB}");var b=[];'
          f'for(var i=0;i<1200;i++)b.push({{_chaos:true,ueId:"t"+i}});x["{CTX_COLL}"].insertMany(b)')
    injected_at = time.time()
    check(ctx_count() >= 1200, "chaos injected (>=1200 stale contexts)")
    # ASSERT: the CP self-monitor loop detects it ON ITS OWN, no prompt.
    detected, mttd = False, None
    while time.time() - injected_at < MTTD_BUDGET_S:
        since = int(time.time() - injected_at) + 20
        logs = k(f"-n {NS_TOSSIANAF} logs deploy/tossicore-cp-agent --since={since}s", timeout=40)
        if "mongo-context-bloat" in logs and ("DETECTED" in logs or "VERDICT" in logs):
            detected, mttd = True, int(time.time() - injected_at)
            break
        time.sleep(10)
    check(detected, "CP self-monitor AUTONOMOUSLY detected mongo-context-bloat (no human prompt)",
          f"budget {MTTD_BUDGET_S}s")
    if mttd is not None:
        print(f"        MTTD ~ {mttd}s")
        SCORE["MTTD_mongo_bloat_s"] = str(mttd)
    # CLEANUP + assert clean recovery (no stuck alarm)
    mongo(f'db.getSiblingDB("{MONGO_DB}")["{CTX_COLL}"].deleteMany({{_chaos:true}})')
    cleared, t0 = False, time.time()
    while time.time() - t0 < 100:
        logs = k(f"-n {NS_TOSSIANAF} logs deploy/tossicore-cp-agent --since=45s", timeout=40)
        scored = [l for l in logs.splitlines() if "ontology scored" in l]
        if scored and "mongo-context-bloat" not in scored[-1]:
            cleared = True
            break
        time.sleep(10)
    check(cleared, "fault CLEARED after recovery (detection tracks live state — no stuck alarm)")
    check(ctx_count() <= max(base, 5), "contextData restored to baseline")


def main() -> int:
    print("TossiANAF — 5G AUTONOMY test suite (live TossiCore)")
    print(f"  tossi-anaf ns={NS_TOSSIANAF}  core ns={NS_CORE}  mongo db={MONGO_DB}  MTTD budget={MTTD_BUDGET_S}s")
    for t in (test_readiness, test_intent_autonomy, test_gateway_guardrails,
              test_taskt_contract, test_chaos_layer_b_autonomy):
        try:
            t()
        except Exception as e:  # noqa: BLE001 — a crashing test is a FAIL, not a suite abort
            check(False, f"{t.__name__} raised", f"{type(e).__name__}: {e}")
    section("SCORECARD")
    for klabel, v in SCORE.items():
        print(f"  {klabel} = {v}")
    print(f"  PASS = {PASS}   FAIL = {FAIL}")
    if FAILURES:
        print("  failed: " + "; ".join(FAILURES))
    verdict = "AUTONOMOUS ✓" if FAIL == 0 else "GAPS FOUND ✗"
    print(f"  VERDICT: {verdict}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
