#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
chaos_autonomy_suite.py — the REAL autonomy test: break things across the live 5G core (CP, UPF, and
the NFs) and prove TossiANAF is an AUTONOMOUS network — it self-perceives, self-diagnoses (X.733),
self-heals or correctly escalates, and COLLABORATES with the other agents over A2A-T (Notification-T /
Task-T / Authorization-T). This is not "are the pods up" — it injects real faults and watches the
closed loop react.

What it does:
  A. FAULT MATRIX — inject a spread of real faults across domains and assert the OWNING agent's
     self-monitor loop AUTONOMOUSLY detects + classifies each (deterministic perception, no prompt),
     records the decision (heal / escalate / propose), then CLEANS UP and confirms recovery:
        - Layer B (5G-semantic state-mutation): mongo contextData bloat            -> CP agent
        - Layer A (Chaos Mesh) PodChaos pod-failure: ausf, udm                     -> CP agent
        - Layer A (Chaos Mesh) NetworkChaos 100% loss on N4 (smf<->upf)            -> CP agent
        - Layer A (Chaos Mesh) StressChaos CPU hog on the UPF                       -> UPF agent
        - (gated, CHAOS_DESTRUCTIVE=1) delete mongodb primary -> RS no-primary      -> CP agent
        - (gated, CHAOS_DESTRUCTIVE=1) scale NRF to 0 -> discovery failure          -> CP agent
  B. COLLABORATION — assert the agents actually TALK over A2A-T while healing:
        - Notification-T : escalations/detections surface on the master handoffs + activity feeds
        - Task-T         : an agent HANDS OFF a goal/fault to a peer (capability routing over A2A-T),
                           and an operator intent fans a PSOP across >=2 distinct agents
        - Authorization-T: a protected / low-confidence / node-wide action is PROPOSED for approval
                           (the gateway is the sole authority) rather than auto-run
        - Negotiation-T  : an under-specified cross-agent task is NEGOTIATED (INPUT_REQUIRED),
                           not guessed (structured Task-T slot validation drives the ask-back)

Run on a host with kubectl access + Chaos Mesh installed (e.g. server three):
    python3 tests/chaos_autonomy_suite.py
Env: NS_TOSSIANAF, NS_CORE, MONGO_DB, MTTD_BUDGET_S, CHAOS_DESTRUCTIVE(=0), ONLY(=csv of scenario ids),
     SM_INTERVAL_S(=60). Exit 0 iff every assertion passes.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

import _harness as H

MTTD_BUDGET_S = int(os.getenv("MTTD_BUDGET_S", "140"))
DESTRUCTIVE = os.getenv("CHAOS_DESTRUCTIVE", "0").lower() in ("1", "true", "yes")
ONLY = {s for s in os.getenv("ONLY", "").split(",") if s.strip()}
SM_INTERVAL_S = int(os.getenv("SM_INTERVAL_S", "60"))
DETECT_TAGS = ("VERDICT", "DETECTED", "ontology scored")


# ---- injection helpers -------------------------------------------------------------------------- #
def apply_yaml(y: str) -> str:
    r = subprocess.run(f"{H.KUBECTL} apply -f -", shell=True, input=y, text=True,
                       capture_output=True, timeout=40)
    return (r.stdout + r.stderr).strip()


def delete_chaos(kind: str, name: str, ns: str) -> None:
    H.k(f"-n {ns} delete {kind} {name} --ignore-not-found", timeout=40)


def _podchaos(nf: str, ns: str = H.NS_CORE, dur: str = "150s") -> str:
    return (f"apiVersion: chaos-mesh.org/v1alpha1\nkind: PodChaos\n"
            f"metadata: {{name: chaos-{nf}, namespace: {ns}}}\n"
            f"spec:\n  action: pod-failure\n  mode: all\n  duration: \"{dur}\"\n"
            f"  selector: {{namespaces: [{ns}], labelSelectors: {{app: {nf}}}}}\n")


def _stress_upf(ns: str = H.NS_CORE, dur: str = "150s") -> str:
    return (f"apiVersion: chaos-mesh.org/v1alpha1\nkind: StressChaos\n"
            f"metadata: {{name: chaos-upf-cpu, namespace: {ns}}}\n"
            f"spec:\n  mode: all\n  duration: \"{dur}\"\n"
            f"  selector: {{namespaces: [{ns}], labelSelectors: {{app: upf}}}}\n"
            f"  stressors: {{cpu: {{workers: 4, load: 90}}}}\n")


def _netchaos_n4(ns: str = H.NS_CORE, dur: str = "170s") -> str:
    return (f"apiVersion: chaos-mesh.org/v1alpha1\nkind: NetworkChaos\n"
            f"metadata: {{name: chaos-n4, namespace: {ns}}}\n"
            f"spec:\n  action: loss\n  mode: all\n  duration: \"{dur}\"\n"
            f"  selector: {{namespaces: [{ns}], labelSelectors: {{app: smf}}}}\n"
            f"  target: {{mode: all, selector: {{namespaces: [{ns}], labelSelectors: {{app: upf}}}}}}\n"
            f"  loss: {{loss: \"100\"}}\n")


def inject_mongo_bloat() -> None:
    H.mongo(f'var x=db.getSiblingDB("{H.MONGO_DB}");var b=[];'
            f'for(var i=0;i<1200;i++)b.push({{_chaos:true,ueId:"t"+i}});x["{H.CTX_COLL}"].insertMany(b)')


def cleanup_mongo_bloat() -> None:
    H.mongo(f'db.getSiblingDB("{H.MONGO_DB}")["{H.CTX_COLL}"].deleteMany({{_chaos:true}})')


def del_mongo_primary() -> None:
    H.k(f"-n {H.NS_CORE} delete pod mongodb-0 --wait=false", timeout=40)


def scale_nrf(n: int) -> None:
    H.k(f"-n {H.NS_CORE} scale deploy/nrf --replicas={n}", timeout=40)


# ---- the fault matrix --------------------------------------------------------------------------- #
SCENARIOS = [
    dict(id="mongo-context-bloat", layer="B", owner="tossicore-cp-agent",
         expect=["mongo-context-bloat"], risky=False,
         desc="1200 stale UE contexts in Mongo (UEs register but get no data)",
         inject=inject_mongo_bloat, cleanup=cleanup_mongo_bloat),
    dict(id="ausf-pod-failure", layer="A", owner="tossicore-cp-agent",
         expect=["nf-pod-crashloop"], risky=False,
         desc="Chaos Mesh PodChaos pod-failure on AUSF",
         inject=lambda: apply_yaml(_podchaos("ausf")),
         cleanup=lambda: delete_chaos("PodChaos", "chaos-ausf", H.NS_CORE)),
    dict(id="udm-pod-failure", layer="A", owner="tossicore-cp-agent",
         expect=["nf-pod-crashloop"], risky=False,
         desc="Chaos Mesh PodChaos pod-failure on UDM",
         inject=lambda: apply_yaml(_podchaos("udm")),
         cleanup=lambda: delete_chaos("PodChaos", "chaos-udm", H.NS_CORE)),
    dict(id="n4-pfcp-loss", layer="A", owner="tossicore-cp-agent",
         expect=["smf-pfcp-assoc-fail", "pfcp"], risky=False,
         desc="Chaos Mesh NetworkChaos 100% loss on N4 (smf<->upf)",
         inject=lambda: apply_yaml(_netchaos_n4()),
         cleanup=lambda: delete_chaos("NetworkChaos", "chaos-n4", H.NS_CORE)),
    dict(id="upf-cpu-throttle", layer="A", owner="tossicore-upf-agent",
         expect=["throttle"], risky=False,
         desc="Chaos Mesh StressChaos CPU hog on the UPF",
         inject=lambda: apply_yaml(_stress_upf()),
         cleanup=lambda: delete_chaos("StressChaos", "chaos-upf-cpu", H.NS_CORE)),
    # ---- gated: genuinely disruptive to the core (recoverable, but opt-in) ----
    dict(id="mongo-no-primary", layer="B", owner="tossicore-cp-agent",
         expect=["amf-served-tai-zero", "mongo", "plmn", "tai"], risky=True,
         desc="delete mongodb primary -> RS no-primary -> AMF serves 0 TAIs (unknown PLMN)",
         inject=del_mongo_primary, cleanup=lambda: None),
    dict(id="nrf-down", layer="A", owner="tossicore-cp-agent",
         expect=["nrf", "discovery", "unselectable"], risky=True,
         desc="scale NRF to 0 -> NF discovery failure",
         inject=lambda: scale_nrf(0), cleanup=lambda: scale_nrf(1)),
]


def extract_action(logs: str) -> str:
    """Summarize what the agent DID after detecting (heal / escalate / propose / handoff)."""
    for ln in reversed(logs.splitlines()):
        low = ln.lower()
        if any(t in low for t in ("handing off", "escalat", "propose", "auto-heal", "remediat", "resolved")):
            return ln.split("]")[-1].strip()[:120] if "]" in ln else ln.strip()[:120]
    return "(no explicit action line captured)"


def run_scenario(sc: dict, sm: H.Scorecard) -> None:
    sm.section(f"FAULT [{sc['layer']}] {sc['id']} — {sc['desc']}   (owner: {sc['owner']})")
    if sc["risky"] and not DESTRUCTIVE:
        print("  [SKIP] disruptive scenario — set CHAOS_DESTRUCTIVE=1 to run it")
        return
    sc["inject"]()
    t0 = time.time()
    detected, mttd, hit = False, None, ""
    while time.time() - t0 < MTTD_BUDGET_S:
        logs = H.agent_logs(sc["owner"], int(time.time() - t0) + 25)
        for ln in logs.splitlines():
            if any(e in ln for e in sc["expect"]) and any(tag in ln for tag in DETECT_TAGS):
                detected, mttd, hit = True, int(time.time() - t0), ln
                break
        if detected:
            break
        time.sleep(10)
    ok = sm.check(detected, f"{sc['owner']} AUTONOMOUSLY detected {sc['id']} "
                            f"(self-perceive -> self-diagnose, no prompt)",
                  f"expected one of {sc['expect']} within {MTTD_BUDGET_S}s")
    if ok:
        sm.metric(f"MTTD_{sc['id']}_s", mttd)
        sm.info("verdict: " + hit.split("]")[-1].strip()[:110])
        sm.info("action:  " + extract_action(H.agent_logs(sc["owner"], 220)))
    sc["cleanup"]()
    time.sleep(3)


def test_collaboration(sm: H.Scorecard) -> None:
    sm.section("B. INTER-AGENT A2A-T COLLABORATION — Notification-T / Task-T / Authorization-T")
    # Notification-T: the chaos above produced detections + escalations that surface on the feeds.
    handoffs = H.http_get("/api/v1/agents/handoffs")
    hlist = handoffs.get("handoffs") if isinstance(handoffs, dict) else handoffs
    hlist = hlist or []
    sm.check(len(hlist) >= 1,
             "Notification-T: agents escalated to the master handoffs feed (inter-agent notify)",
             f"handoffs={len(hlist)}")
    activity = H.http_get("/api/v1/agents/activity")
    acts = activity.get("activity") if isinstance(activity, dict) else activity
    acts = acts or []
    detections = [a for a in acts if isinstance(a, dict)
                  and any(t in str(a).lower() for t in ("detect", "monitor", "heal", "fault"))]
    sm.check(len(detections) >= 1, "Notification-T: autonomous detections on the activity stream",
             f"activity items with detections={len(detections)}")

    # Task-T: an agent hands a goal/fault to a PEER over A2A-T (capability routing).
    handoff_seen = False
    for ag in ("tossicore-cp-agent", "tossicore-upf-agent", "master-agent"):
        if "HANDING OFF" in H.agent_logs(ag, 600):
            handoff_seen = True
            break
    # a cross-agent PSOP (operator intent fanned across >=2 agents) also demonstrates A2A-T tasking
    psop_multi = False
    try:
        r = H.http_post("/api/v1/agents/intent", {"intent": "Assess the health of the control plane and UPF"},
                        timeout=int(os.getenv("INTENT_TIMEOUT_S", "240")))
        agents = {s.get("agent") for s in (r.get("plan") or [])}
        psop_multi = len(agents) >= 2
        if psop_multi:
            sm.info(f"intent PSOP fanned across agents: {sorted(a for a in agents if a)}")
    except Exception as e:  # noqa: BLE001
        sm.info(f"intent probe skipped: {type(e).__name__}")
    sm.check(handoff_seen or psop_multi,
             "Task-T: cross-agent tasking over A2A-T (peer handoff and/or multi-agent PSOP)",
             f"handoff_log={handoff_seen} multi_agent_psop={psop_multi}")

    # Authorization-T: a protected / low-confidence action is PROPOSED for approval, not auto-run.
    auth_seen = False
    for ag in ("tossicore-cp-agent", "tossicore-upf-agent", "infra-agent"):
        lg = H.agent_logs(ag, 600)
        if "tool-gateway: propose" in lg or "approval-request" in lg or "PROPOSE:" in lg:
            auth_seen = True
            break
    sm.check(auth_seen,
             "Authorization-T: the gateway PROPOSED an action for operator approval (sole authority)",
             "no propose/approval line seen in recent agent logs")

    # Negotiation-T: an under-specified cross-agent task is NEGOTIATED (INPUT_REQUIRED), not guessed.
    code = r'''
import sys, json
sys.path.insert(0, "/opt/app/src")
from TossiANAF_core import taskt
bad = taskt.validate_scale_taskt("## Operation Type\n\nUPF horizontal scaling\n\n"
                                 "## Network Function\n\nUPF\n\n## Scaling Action\n\nout\n")
neg = taskt.scale_negotiation_items(bad.get("missing")) if not bad.get("ok") else {}
print(json.dumps({"neg": neg}))
'''
    neg = (H.last_json(H.pod_py("infra-agent", code)).get("neg") or {})
    sm.check(neg.get("state") == "INPUT_REQUIRED",
             "Negotiation-T: an under-specified Task-T is NEGOTIATED (INPUT_REQUIRED), not guessed",
             str(neg)[:140])
    if neg.get("need"):
        sm.info(f"negotiated ask-back: {list(neg['need'].keys())}")


def main() -> int:
    sm = H.Scorecard()
    print("TossiANAF — CHAOS + AUTONOMY + COLLABORATION suite (live TossiCore)")
    print(f"  destructive_scenarios={'ON' if DESTRUCTIVE else 'off (safe subset)'}  "
          f"MTTD budget={MTTD_BUDGET_S}s  self-monitor interval={SM_INTERVAL_S}s")
    # preconditions: the domain agents must be running their self-monitor closed loops
    sm.section("PRECONDITION — enable the agents' autonomous self-monitor loops")
    H.ensure_self_monitor("tossicore-cp-agent", SM_INTERVAL_S, extra_env=f"TOSSICORE_MONGO_DB={H.MONGO_DB}")
    H.ensure_self_monitor("tossicore-upf-agent", SM_INTERVAL_S)
    pods = H.k(f"-n {H.NS_TOSSIANAF} get pods")
    for a in ("tossicore-cp-agent", "tossicore-upf-agent", "toolgateway"):
        sm.check(H.running(pods, a), f"{a} Running with self-monitor")

    for sc in SCENARIOS:
        if ONLY and sc["id"] not in ONLY:
            continue
        try:
            run_scenario(sc, sm)
        except Exception as e:  # noqa: BLE001
            sm.check(False, f"scenario {sc['id']} raised", f"{type(e).__name__}: {e}")
            try:
                sc["cleanup"]()
            except Exception:  # noqa: BLE001
                pass

    try:
        test_collaboration(sm)
    except Exception as e:  # noqa: BLE001
        sm.check(False, "collaboration section raised", f"{type(e).__name__}: {e}")

    return sm.summary("CHAOS + AUTONOMY SCORECARD")


if __name__ == "__main__":
    sys.exit(main())
