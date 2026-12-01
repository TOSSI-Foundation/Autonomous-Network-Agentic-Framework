# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What the pods of the SMO are doing, as findings. Rules only: every cause named here comes from a field the kubelet or the
scheduler wrote (a waiting reason, a terminated reason, a pod's own reason and message). Nothing is inferred from a name.

cause           the kubelet's / scheduler's own words
dead-leftover   phase Failed: every container has terminated (evicted, shut down, errored); the kubelet will not run it again
state-unknown   phase Unknown: the node did not report; the pod may still be running, so it is never treated as dead
image-pull      ErrImagePull / ImagePullBackOff (the events tell whether the image exists: diagnose.py)
crash-loop      CrashLoopBackOff
oom-killed      the last termination was OOMKilled and the container is not ready
config-error    CreateContainerConfigError / CreateContainerError / InvalidImageName / RunContainerError
unschedulable   Pending with PodScheduled=False, reason Unschedulable
not-ready       Running for longer than `young_s` and a container is still not ready, no waiting error
stuck-terminating   deletionTimestamp set for longer than 10 minutes
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

CONFIG_WAIT = {"CreateContainerConfigError", "CreateContainerError", "InvalidImageName", "RunContainerError"}
PULL_WAIT = {"ErrImagePull", "ImagePullBackOff", "ErrImageNeverPull"}


def _ts(v: str | None) -> float:
    if not v:
        return 0.0
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
    except ValueError:
        return 0.0


def owner(pod: dict) -> tuple[str, str]:
    """-> (kind, name) of what makes this pod: deployment, statefulset, daemonset, job or pod (alone)."""
    md = pod.get("metadata") or {}
    for o in md.get("ownerReferences") or []:
        k, n = o.get("kind"), o.get("name", "")
        if k == "ReplicaSet":
            return "deployment", re.sub(r"-[a-z0-9]{6,10}$", "", n)
        if k in ("StatefulSet", "DaemonSet", "Job"):
            return k.lower(), n
    return "pod", md.get("name", "")


def uses_volume_claim(pod: dict) -> bool:
    """A pod with a PersistentVolumeClaim holds data: it is never restarted or deleted without a person saying so."""
    return any("persistentVolumeClaim" in v for v in (pod.get("spec") or {}).get("volumes") or [])


def classify(pod: dict, now: float, young_s: int) -> dict:
    """-> {state: ok|completed|dead|bad|starting, cause, detail}. `detail` is the kubelet's own wording."""
    st, md = pod.get("status") or {}, pod.get("metadata") or {}
    phase = st.get("phase", "")
    if phase == "Succeeded":
        return {"state": "completed", "cause": "", "detail": ""}
    if md.get("deletionTimestamp"):
        if now - _ts(md["deletionTimestamp"]) > 600:
            return {"state": "bad", "cause": "stuck-terminating", "detail": "it has been terminating for more than 10 minutes"}
        return {"state": "starting", "cause": "", "detail": "terminating"}
    if phase == "Unknown":
        # the node could not report: the pod may still be running there. It is never called dead.
        return {"state": "bad", "cause": "state-unknown", "detail": "its node did not report its state (phase Unknown): it may still be running"}
    if phase == "Failed":
        reason = st.get("reason") or phase
        return {"state": "dead", "cause": "dead-leftover", "detail": f"{reason}: {st.get('message', '')}".strip(": ")[:400]}
    cs = (st.get("initContainerStatuses") or []) + (st.get("containerStatuses") or [])
    for c in cs:
        w = (c.get("state") or {}).get("waiting") or {}
        r = w.get("reason", "")
        where = f"container {c.get('name')}: {r}"
        if r in PULL_WAIT:
            return {"state": "bad", "cause": "image-pull", "detail": f"{where} {w.get('message', '')}".strip()[:400]}
        if r == "CrashLoopBackOff":
            return {"state": "bad", "cause": "crash-loop", "detail": f"{where} (restarts {c.get('restartCount', 0)})"}
        if r in CONFIG_WAIT:
            return {"state": "bad", "cause": "config-error", "detail": f"{where} {w.get('message', '')}".strip()[:400]}
        t = (c.get("lastState") or {}).get("terminated") or {}
        if t.get("reason") == "OOMKilled" and not c.get("ready"):
            return {"state": "bad", "cause": "oom-killed", "detail": f"container {c.get('name')} was OOMKilled (restarts {c.get('restartCount', 0)})"}
    for cond in st.get("conditions") or []:
        if cond.get("type") == "PodScheduled" and cond.get("status") == "False" and cond.get("reason") == "Unschedulable":
            if now - _ts(cond.get("lastTransitionTime")) > young_s:
                return {"state": "bad", "cause": "unschedulable", "detail": (cond.get("message") or "")[:400]}
            return {"state": "starting", "cause": "", "detail": "waiting to be scheduled"}
    regular = st.get("containerStatuses") or []
    if phase == "Running" and regular and all(c.get("ready") for c in regular):
        return {"state": "ok", "cause": "", "detail": ""}
    since = _ts(st.get("startTime")) or _ts(md.get("creationTimestamp"))
    if phase == "Running" and regular and since and now - since > young_s:
        names = ", ".join(c.get("name", "") for c in regular if not c.get("ready"))
        return {"state": "bad", "cause": "not-ready", "detail": f"running for {int((now - since) // 60)} min but not ready: {names}"}
    return {"state": "starting", "cause": "", "detail": ""}


def findings(pods: list[dict], now: float | None = None, young_s: int = 300) -> dict:
    """-> {"workloads": {...}, "findings": [...], "counts": {...}}. One finding per (workload, cause)."""
    now = time.time() if now is None else now
    by_job: dict[tuple, bool] = {}
    for p in pods:
        k, n = owner(p)
        if k == "job" and (p.get("status") or {}).get("phase") != "Failed":
            by_job[((p.get("metadata") or {}).get("namespace"), n)] = True
    work: dict[tuple, dict] = {}
    for p in pods:
        md = p.get("metadata") or {}
        ns, kind_name = md.get("namespace"), owner(p)
        if kind_name[0] == "job":
            continue                      # a Job retries by design; the deploy agent's rule too
        c = classify(p, now, young_s)
        w = work.setdefault((ns, *kind_name), {"namespace": ns, "kind": kind_name[0], "name": kind_name[1], "pods": [], "ready": 0})
        w["pods"].append({"name": md.get("name"), "state": c["state"], "cause": c["cause"], "detail": c["detail"],
                          "data": uses_volume_claim(p), "restarts": sum(int(x.get("restartCount") or 0) for x in (p.get("status") or {}).get("containerStatuses") or [])})
        if c["state"] == "ok":
            w["ready"] += 1
    out = []
    for w in work.values():
        causes: dict[str, list[dict]] = {}
        for p in w["pods"]:
            if p["cause"]:
                causes.setdefault(p["cause"], []).append(p)
        for cause, ps in causes.items():
            out.append({"key": f"{w['namespace']}/{w['kind']}/{w['name']}:{cause}", "namespace": w["namespace"], "kind": w["kind"],
                        "workload": w["name"], "cause": cause, "pods": ps, "healthy_pods": w["ready"],
                        "data": any(x["data"] for x in w["pods"]), "detail": ps[0]["detail"]})
    states = [p["state"] for w in work.values() for p in w["pods"]]
    return {"findings": sorted(out, key=lambda f: f["key"]),
            "counts": {s: states.count(s) for s in ("ok", "completed", "dead", "bad", "starting")}, "pods": len(states)}
