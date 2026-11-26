# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
_harness.py — shared test harness for the TossiANAF 5G autonomy suites.

One place for the config, the kubectl / pod-exec / HTTP / mongo helpers, and the PASS/FAIL scorecard,
so test_5g_autonomy.py (smoke) and chaos_autonomy_suite.py (deep chaos + inter-agent collaboration)
don't duplicate plumbing. Runs on a host with kubectl access to the cluster (e.g. server three).
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import time
import urllib.request

# ---- config (defaults match the aether-5gc deployment on server three) -------------------------- #
NS_TOSSIANAF = os.getenv("NS_TOSSIANAF", "tossi-anaf")
NS_CORE = os.getenv("NS_CORE", "aether-5gc")
KUBECTL = os.getenv("KUBECTL",
                    "sudo -n /var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml")
ASSURANCE_URL = os.getenv("ASSURANCE_URL", "http://localhost:30890")
MONGO_DB = os.getenv("MONGO_DB", "aether")
CTX_COLL = "subscriptionData.contextData.amf3gppAccess"


def sh(cmd: str, timeout: int = 60) -> tuple[str, str, int]:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except subprocess.TimeoutExpired:
        return "", "timeout", 124


def k(args: str, timeout: int = 60) -> str:
    out, _e, _rc = sh(f"{KUBECTL} {args}", timeout)
    return out


def kd(args: str, timeout: int = 60) -> tuple[str, str, int]:
    """kubectl with full (stdout, stderr, rc) — for apply/delete where errors matter."""
    return sh(f"{KUBECTL} {args}", timeout)


def running(pods_output: str, name: str) -> bool:
    for line in pods_output.splitlines():
        if name in line and "Running" in line:
            cols = line.split()
            ready = cols[1] if len(cols) > 1 else ""
            if "/" in ready:
                a, b = ready.split("/")[:2]
                return a == b and a != "0"
            return True
    return False


def pod_py(deploy: str, code: str, ns: str = NS_TOSSIANAF, timeout: int = 150) -> str:
    """Run a python snippet INSIDE an agent pod (in-cluster gateway/Task-T/SBI assertions)."""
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


def http_get(path: str, timeout: int = 20) -> dict:
    try:
        with urllib.request.urlopen(f"{ASSURANCE_URL}{path}", timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except Exception:  # noqa: BLE001
        return {}


def http_post(path_or_url: str, body: dict, timeout: int = 160) -> dict:
    url = path_or_url if path_or_url.startswith("http") else f"{ASSURANCE_URL}{path_or_url}"
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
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


def agent_logs(deploy: str, since_s: int, ns: str = NS_TOSSIANAF) -> str:
    return k(f"-n {ns} logs deploy/{deploy} --since={since_s}s", timeout=40)


def ensure_self_monitor(deploy: str, interval_s: int = 60, extra_env: str = "") -> None:
    """Turn on an agent's self-monitor closed loop (idempotent — set-env only rolls on a real change).
    interval defaults to 60s to keep the single shared LLM from being starved by too-frequent ReAct."""
    k(f"-n {NS_TOSSIANAF} set env deploy/{deploy} AGENT_SELF_MONITOR=on "
      f"SELF_MONITOR_INTERVAL_S={interval_s} {extra_env}", timeout=40)
    k(f"-n {NS_TOSSIANAF} rollout status deploy/{deploy} --timeout=120s", timeout=130)


class Scorecard:
    """PASS/FAIL accumulator + metrics."""

    def __init__(self) -> None:
        self.p = 0
        self.f = 0
        self.failures: list[str] = []
        self.metrics: dict[str, str] = {}

    def section(self, title: str) -> None:
        print(f"\n{'=' * 72}\n  {title}\n{'=' * 72}")

    def check(self, cond: bool, label: str, detail: str = "") -> bool:
        if cond:
            self.p += 1
            print(f"  [PASS] {label}")
        else:
            self.f += 1
            self.failures.append(label)
            print(f"  [FAIL] {label}" + (f"  :: {detail[:180]}" if detail else ""))
        return bool(cond)

    def info(self, msg: str) -> None:
        print(f"        {msg}")

    def metric(self, key: str, value) -> None:
        self.metrics[key] = str(value)
        print(f"        {key} = {value}")

    def summary(self, title: str = "SCORECARD") -> int:
        self.section(title)
        for kk, vv in self.metrics.items():
            print(f"  {kk} = {vv}")
        print(f"  PASS = {self.p}   FAIL = {self.f}")
        if self.failures:
            print("  failed: " + "; ".join(self.failures))
        print(f"  VERDICT: {'AUTONOMOUS ✓' if self.f == 0 else 'GAPS FOUND ✗'}")
        return 0 if self.f == 0 else 1
