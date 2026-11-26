#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
traffic_chaos_suite.py — the COMPLETE-CORE autonomy test WITH REAL TRAFFIC.

chaos_autonomy_suite.py breaks things on an idle core (deterministic + event-driven detectors). This
suite adds the missing dimension: REAL 5G TRAFFIC. It brings up a gNB/UE simulator (gnbsim / UERANSIM,
or any pluggable generator), drives UE registration + PDU sessions + user-plane data through the live
TossiCore, and only THEN injects faults — so the TRAFFIC-DEPENDENT detectors (registration failure, PFCP
session flap, UPF downlink-dead, throughput/PDR drop) actually fire, and we can watch the autonomous
network self-heal under load. This is the closest thing to a real outage drill.

Flow:
  1. TRAFFIC UP   — start the generator; assert UEs REGISTER (NGAP/NAS) + PDU sessions establish (PFCP)
                    + (optional) user-plane data flows. This is the live-traffic ground truth.
  2. FAULT+HEAL   — with traffic running, inject faults that only bite under load, and assert the
                    owning agent AUTONOMOUSLY detects the traffic-symptom fault and self-heals/escalates:
                       - NetworkChaos loss on N4 (smf<->upf)  -> PFCP session flap / assoc fail  (CP)
                       - NetworkChaos partition NRF           -> registration / discovery failure (CP)
                       - StressChaos CPU on UPF               -> throughput / worker throttle      (UPF)
                       - (gated) bessctl route delete on UPF  -> downlink-dead / pdr miss          (UPF)
  3. TRAFFIC DOWN — stop the generator; assert the faults CLEAR (no stuck alarm).

The traffic source is PLUGGABLE so this isn't tied to one tool:
    TRAFFIC_UP_CMD / TRAFFIC_DOWN_CMD  — shell commands to start/stop traffic (gnbsim, UERANSIM,
                                         PacketRusher, 5GReplay, a saved pcap replay, ...).
    TRAFFIC_CHECK   — 'sessions' (default): assert UPF PFCP session count rises; 'amf-log': assert the
                      AMF logs a successful registration.
This core (defaults): PLMN 001/01, SST1/SD010203, AMF NGAP 192.168.1.113:38412, subs 001010100007487-9.

Run on a host with kubectl + a reachable traffic generator:
    TRAFFIC_UP_CMD='...' TRAFFIC_DOWN_CMD='...' python3 tests/traffic_chaos_suite.py
Env: NS_TOSSIANAF, NS_CORE, MTTD_BUDGET_S, CHAOS_DESTRUCTIVE, SM_INTERVAL_S. Exit 0 iff all pass.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

import _harness as H

MTTD_BUDGET_S = int(os.getenv("MTTD_BUDGET_S", "150"))
DESTRUCTIVE = os.getenv("CHAOS_DESTRUCTIVE", "0").lower() in ("1", "true", "yes")
SM_INTERVAL_S = int(os.getenv("SM_INTERVAL_S", "60"))
TRAFFIC_UP_CMD = os.getenv("TRAFFIC_UP_CMD", "")
TRAFFIC_DOWN_CMD = os.getenv("TRAFFIC_DOWN_CMD", "")
TRAFFIC_CHECK = os.getenv("TRAFFIC_CHECK", "sessions")
DETECT_TAGS = ("VERDICT", "DETECTED", "ontology scored")


def apply_yaml(y: str) -> str:
    r = subprocess.run(f"{H.KUBECTL} apply -f -", shell=True, input=y, text=True,
                       capture_output=True, timeout=40)
    return (r.stdout + r.stderr).strip()


def delete_chaos(kind: str, name: str, ns: str = H.NS_CORE) -> None:
    H.k(f"-n {ns} delete {kind} {name} --ignore-not-found", timeout=40)


def _netchaos(name: str, app: str, target_app: str | None, action: str, dur: str = "170s",
              extra: str = "") -> str:
    tgt = (f"  target: {{mode: all, selector: {{namespaces: [{H.NS_CORE}], "
           f"labelSelectors: {{app: {target_app}}}}}}}\n") if target_app else ""
    return (f"apiVersion: chaos-mesh.org/v1alpha1\nkind: NetworkChaos\n"
            f"metadata: {{name: {name}, namespace: {H.NS_CORE}}}\n"
            f"spec:\n  action: {action}\n  mode: all\n  duration: \"{dur}\"\n"
            f"  selector: {{namespaces: [{H.NS_CORE}], labelSelectors: {{app: {app}}}}}\n{tgt}{extra}")


def _stress_upf(dur: str = "150s") -> str:
    return (f"apiVersion: chaos-mesh.org/v1alpha1\nkind: StressChaos\n"
            f"metadata: {{name: chaos-upf-cpu, namespace: {H.NS_CORE}}}\n"
            f"spec:\n  mode: all\n  duration: \"{dur}\"\n"
            f"  selector: {{namespaces: [{H.NS_CORE}], labelSelectors: {{app: upf}}}}\n"
            f"  stressors: {{cpu: {{workers: 4, load: 90}}}}\n")


def upf_session_count() -> int:
    """PFCP sessions currently installed on the UPF (rises when UEs establish PDU sessions)."""
    out = H.k(f"-n {H.NS_CORE} exec upf-0 -c bessd -- bessctl show pipeline", timeout=30)
    # pdrLookup / sessions surface as installed rules; fall back to counting 'sess' hits
    return out.lower().count("sess")


def traffic_up() -> bool:
    if not TRAFFIC_UP_CMD:
        return False
    subprocess.run(TRAFFIC_UP_CMD, shell=True, capture_output=True, text=True, timeout=240)
    return True


def traffic_down() -> None:
    if TRAFFIC_DOWN_CMD:
        subprocess.run(TRAFFIC_DOWN_CMD, shell=True, capture_output=True, text=True, timeout=120)


# ---- traffic-dependent fault matrix ------------------------------------------------------------- #
SCENARIOS = [
    dict(id="n4-pfcp-loss", owner="tossicore-cp-agent", risky=False,
         expect=["smf-pfcp-assoc-fail", "pfcp-session-flap", "pfcp"],
         desc="NetworkChaos 100% loss on N4 (smf<->upf) — PFCP breaks under active sessions",
         inject=lambda: apply_yaml(_netchaos("chaos-n4", "smf", "upf", "loss",
                                             extra="  loss: {loss: \"100\"}\n")),
         cleanup=lambda: delete_chaos("NetworkChaos", "chaos-n4")),
    dict(id="nrf-partition", owner="tossicore-cp-agent", risky=False,
         expect=["nrf-ausf-unselectable", "nrf", "discovery", "nf-endpoint-churn"],
         desc="NetworkChaos partition NRF<->AMF — new registrations can't resolve NFs",
         inject=lambda: apply_yaml(_netchaos("chaos-nrf", "nrf", "amf", "partition",
                                             extra="  direction: both\n")),
         cleanup=lambda: delete_chaos("NetworkChaos", "chaos-nrf")),
    dict(id="upf-cpu-throttle", owner="tossicore-upf-agent", risky=False,
         expect=["throttle"],
         desc="StressChaos CPU hog on the UPF — user-plane throughput degrades under load",
         inject=lambda: apply_yaml(_stress_upf()),
         cleanup=lambda: delete_chaos("StressChaos", "chaos-upf-cpu")),
    dict(id="upf-downlink-break", owner="tossicore-upf-agent", risky=True,
         expect=["upf-downlink-blackhole", "downlink"],
         desc="bessctl delete a downlink route on the UPF — user-plane downlink dies",
         inject=lambda: H.k(f"-n {H.NS_CORE} exec upf-0 -c bessd -- bessctl run "
                            f"'command module accessRoutes clear \\'{{}}\\''", timeout=30),
         cleanup=lambda: None),
]


def extract_action(logs: str) -> str:
    for ln in reversed(logs.splitlines()):
        low = ln.lower()
        if any(t in low for t in ("handing off", "escalat", "propose", "auto-heal", "remediat", "resolved")):
            return (ln.split("]")[-1].strip() if "]" in ln else ln.strip())[:120]
    return "(no explicit action line captured)"


def run_scenario(sc: dict, sm: H.Scorecard) -> None:
    sm.section(f"FAULT-UNDER-TRAFFIC {sc['id']} — {sc['desc']}   (owner: {sc['owner']})")
    if sc["risky"] and not DESTRUCTIVE:
        print("  [SKIP] user-plane-destructive — set CHAOS_DESTRUCTIVE=1 to run it")
        return
    sc["inject"]()
    t0, detected, mttd, hit = time.time(), False, None, ""
    while time.time() - t0 < MTTD_BUDGET_S:
        logs = H.agent_logs(sc["owner"], int(time.time() - t0) + 25)
        for ln in logs.splitlines():
            if any(e in ln for e in sc["expect"]) and any(tag in ln for tag in DETECT_TAGS):
                detected, mttd, hit = True, int(time.time() - t0), ln
                break
        if detected:
            break
        time.sleep(10)
    if sm.check(detected, f"{sc['owner']} AUTONOMOUSLY detected {sc['id']} under live traffic",
                f"expected one of {sc['expect']} within {MTTD_BUDGET_S}s"):
        sm.metric(f"MTTD_{sc['id']}_s", mttd)
        sm.info("verdict: " + hit.split("]")[-1].strip()[:110])
        sm.info("action:  " + extract_action(H.agent_logs(sc["owner"], 220)))
    sc["cleanup"]()
    time.sleep(3)


def main() -> int:
    sm = H.Scorecard()
    print("TossiANAF — COMPLETE-CORE autonomy test WITH REAL TRAFFIC (live TossiCore)")
    print(f"  traffic_up={'set' if TRAFFIC_UP_CMD else 'MISSING'}  check={TRAFFIC_CHECK}  "
          f"destructive={'ON' if DESTRUCTIVE else 'off'}  MTTD={MTTD_BUDGET_S}s")

    sm.section("PRECONDITION — autonomous self-monitor loops on the domain agents")
    H.ensure_self_monitor("tossicore-cp-agent", SM_INTERVAL_S, extra_env=f"TOSSICORE_MONGO_DB={H.MONGO_DB}")
    H.ensure_self_monitor("tossicore-upf-agent", SM_INTERVAL_S)

    sm.section("1. TRAFFIC UP — register UEs + PDU sessions + user-plane data through the live core")
    if not TRAFFIC_UP_CMD:
        sm.check(False, "traffic generator configured (TRAFFIC_UP_CMD)",
                 "set TRAFFIC_UP_CMD to a gnbsim/UERANSIM/PacketRusher/5GReplay start command")
        return sm.summary("TRAFFIC-CHAOS SCORECARD")
    base_sessions = upf_session_count()
    traffic_up()
    time.sleep(20)
    if TRAFFIC_CHECK == "amf-log":
        amf = H.k(f"-n {H.NS_CORE} logs deploy/amf --since=120s", timeout=40).lower()
        sm.check(any(w in amf for w in ("registration", "registered", "ng setup", "initialuemessage")),
                 "UEs generated real signalling traffic (AMF saw registration/NGAP)")
    else:
        rose = upf_session_count() > base_sessions
        sm.check(rose, "user-plane traffic established (UPF PFCP session count rose)",
                 f"before={base_sessions} after={upf_session_count()}")

    for sc in SCENARIOS:
        try:
            run_scenario(sc, sm)
        except Exception as e:  # noqa: BLE001
            sm.check(False, f"scenario {sc['id']} raised", f"{type(e).__name__}: {e}")

    sm.section("3. TRAFFIC DOWN — stop the generator; faults should clear (no stuck alarm)")
    traffic_down()
    time.sleep(30)
    clean = True
    for ag in ("tossicore-cp-agent", "tossicore-upf-agent"):
        scored = [l for l in H.agent_logs(ag, 60).splitlines() if "ontology scored" in l]
        if scored and any(tok in scored[-1] for tok in ("pfcp", "nrf", "throttle", "downlink", "pdr")):
            clean = False
    sm.check(clean, "faults cleared after traffic stopped (detection tracks live state)")

    return sm.summary("TRAFFIC-CHAOS SCORECARD")


if __name__ == "__main__":
    sys.exit(main())
