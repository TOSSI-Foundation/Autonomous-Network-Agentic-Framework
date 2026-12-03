# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
agent_control.py — the agents as the operator controls them from the NMS (operator 2026-11-28: "if I want to spawn any
agent myself from my NMS"): every agent and TOSSI service on this server, whether it runs and why not, and start / stop /
restart one. Only these, nothing else:
  the agents' Deployments in the agents' namespace (TOSSIANAF_NAMESPACE): start = 1 replica, stop = 0, restart = a rollout
  the TOSSI services on this host (systemd units tossi-*.service): systemctl start / stop / restart
The deploy agent itself is never stopped from here (the NMS could not start it again).
"""
from __future__ import annotations

import json
import os
import re
import subprocess

from deploy_agent.ran_contexts import ADMINS

NAMESPACE = os.getenv("TOSSIANAF_NAMESPACE", "tossi-anaf")
SELF_UNIT = "tossi-deploy.service"
ACTIONS = ("start", "stop", "restart")
_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{0,80}$")


def _kube() -> list[str]:
    for f in ADMINS:
        if os.path.isfile(f) and os.path.getsize(f) > 0:
            return ["kubectl", "--kubeconfig", f]
    return ["kubectl"]


def _run(argv: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def _why_pods(pods: list[dict], name: str) -> str:
    """The reason a Deployment's pod is not ready (CrashLoopBackOff, ImagePullBackOff, Pending: Unschedulable ...)."""
    for p in pods:
        if not p["metadata"]["name"].startswith(name + "-"):
            continue
        for c in (p.get("status") or {}).get("containerStatuses") or []:
            w = ((c.get("state") or {}).get("waiting") or {}).get("reason")
            if w:
                return w
        if (p.get("status") or {}).get("phase") == "Pending":
            for cd in (p.get("status") or {}).get("conditions") or []:
                if cd.get("type") == "PodScheduled" and cd.get("status") == "False":
                    return "Pending: " + str(cd.get("reason") or cd.get("message") or "")
            return "Pending"
    return ""


def listing() -> dict:
    """Every agent Deployment and every TOSSI service of this server: {agents: [...], services: [...], errors: [...]}."""
    out: dict = {"namespace": NAMESPACE, "agents": [], "services": [], "errors": []}
    rc, txt = _run([*_kube(), "-n", NAMESPACE, "get", "deploy,pods", "-o", "json"])
    if rc == 0:
        items = json.loads(txt or "{}").get("items") or []
        pods = [i for i in items if i.get("kind") == "Pod"]
        for d in (i for i in items if i.get("kind") == "Deployment"):
            n = d["metadata"]["name"]
            want = int((d.get("spec") or {}).get("replicas") or 0)
            ready = int((d.get("status") or {}).get("readyReplicas") or 0)
            img = (((d.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or [{}]
            out["agents"].append({"name": n, "kind": "deployment", "wanted": want, "ready": ready,
                                  "state": "stopped" if want == 0 else "running" if ready >= want else "starting",
                                  "why": "" if ready >= want else _why_pods(pods, n),
                                  "image": str(img[0].get("image") or "").rsplit("/", 1)[-1]})
    else:
        out["errors"].append(f"the agents' namespace cannot be read: {txt.strip()[:200]}")
    rc, txt = _run(["systemctl", "list-units", "tossi-*.service", "--all", "--no-legend", "--plain"])
    for line in (txt or "").splitlines() if rc == 0 else []:
        f = line.split()
        if len(f) >= 4 and f[0].endswith(".service"):
            out["services"].append({"name": f[0], "kind": "service", "state": f[3], "active": f[2],
                                    "controllable": f[0] != SELF_UNIT})
    # installed but neither running nor enabled (a domain's deploy agent laid down off, Q125): systemd has not loaded
    # it, so list-units leaves it out and the NMS said "not installed" - its switch could never turn it on (live
    # 2026-12-03: three, .62, .63). Its unit file is there: it is listed, off
    seen = {x["name"] for x in out["services"]}
    rc, txt = _run(["systemctl", "list-unit-files", "tossi-*.service", "--no-legend", "--plain"])
    for line in (txt or "").splitlines() if rc == 0 else []:
        f = line.split()
        if len(f) >= 2 and f[0].endswith(".service") and "@" not in f[0] and f[0] not in seen:
            out["services"].append({"name": f[0], "kind": "service", "state": "dead", "active": "inactive",
                                    "controllable": f[0] != SELF_UNIT})
    out["services"].sort(key=lambda x: x["name"])
    out["agents"].sort(key=lambda a: a["name"])
    return out


def act(name: str, action: str) -> tuple[int, dict]:
    """Start / stop / restart one agent Deployment or TOSSI service, by its exact name from listing()."""
    if action not in ACTIONS or not _NAME.match(name or ""):
        return 400, {"ok": False, "why": "unknown action or name"}
    now = listing()
    # idempotent (operator 2026-11-28: "it doesn't do anything if the agent is already running"): a start of what runs
    # changes nothing — never scales an agent that runs 2 replicas down to 1, never restarts a running service
    cur = next((x for x in now["agents"] + now["services"] if x["name"] == name), None)
    if action == "start" and cur and (cur.get("wanted", 0) > 0 if cur.get("kind") == "deployment" else cur.get("active") == "active"):
        return 200, {"ok": True, "name": name, "action": action, "said": "already running: nothing changed", "changed": False}
    if any(a["name"] == name for a in now["agents"]):
        k = _kube()
        argv = ([*k, "-n", NAMESPACE, "rollout", "restart", f"deployment/{name}"] if action == "restart" else
                [*k, "-n", NAMESPACE, "scale", f"deployment/{name}", f"--replicas={1 if action == 'start' else 0}"])
    elif any(s["name"] == name for s in now["services"]):
        if name == SELF_UNIT and action != "restart":
            return 400, {"ok": False, "why": "the deploy agent is not stopped from the NMS: nothing could start it again"}
        # its own restart is queued (--no-block): a waiting systemctl would be stopped with this process, the NMS no answer
        # turned on / off from the NMS stays so after a reboot (Q125): start = enable --now, stop = disable --now
        verb = {"start": ["enable", "--now"], "stop": ["disable", "--now"]}.get(action, [action])
        argv = ["systemctl", "--no-block", action, name] if name == SELF_UNIT else ["systemctl", *verb, name]
    else:
        return 404, {"ok": False, "why": f"no agent or TOSSI service named {name} on this server"}
    rc, txt = _run(argv, 60)
    return (200 if rc == 0 else 500), {"ok": rc == 0, "name": name, "action": action, "said": txt.strip()[-300:]}
