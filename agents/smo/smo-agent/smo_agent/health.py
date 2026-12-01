# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Pod health: what the pods of the SMO namespaces are doing, in the four states the NMS shows.

running    every container ready
completed  a finished Job's pod (not a problem)
pending    starting: not scheduled, pulling, initialising, or running but not ready yet
failed     an error state: crash loop, image cannot be pulled, bad config, a failed pod
Only `failed` makes an attempt fail, and only once the deployment is COMPLETE (nothing is left to be deployed) and the
grace period has passed: start-up errors clear by themselves, and the install is left to run to its end first.

A pod of a Job that failed is not a fault while its Job has a retry running or has succeeded: Jobs retry by design.
"""
from __future__ import annotations

# a container waiting for one of these is in trouble (they are the kubelet's own reasons)
ERROR_WAIT = {"CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError",
              "InvalidImageName", "RunContainerError", "ErrImageNeverPull"}


def _statuses(pod: dict) -> list[dict]:
    st = pod.get("status") or {}
    return (st.get("initContainerStatuses") or []) + (st.get("containerStatuses") or [])


def classify(pod: dict) -> tuple[str, str]:
    """-> (state, why). `why` is the kubelet's reason for a failed pod, else ''."""
    st = pod.get("status") or {}
    phase = st.get("phase", "")
    if phase == "Succeeded":
        return "completed", ""
    if phase == "Failed":
        return "failed", st.get("reason") or st.get("message") or "Failed"
    for c in _statuses(pod):
        waiting = (c.get("state") or {}).get("waiting") or {}
        if waiting.get("reason") in ERROR_WAIT:
            return "failed", f"{c.get('name')}: {waiting['reason']}"
        term = (c.get("lastState") or {}).get("terminated") or {}
        if term.get("reason") == "OOMKilled" and (c.get("restartCount") or 0) > 0 and not c.get("ready"):
            return "failed", f"{c.get('name')}: OOMKilled"
    cs = st.get("containerStatuses") or []
    if phase == "Running" and cs and all(c.get("ready") for c in cs):
        return "running", ""
    return "pending", ""


def snapshot(items: list[dict], namespaces) -> dict:
    """The SMO's pods from `kubectl get pods -A -o json`'s items, grouped by namespace."""
    by: dict[str, list[dict]] = {}
    # Jobs: one that has a pod that finished, or one still on its way, has no failed pod worth speaking of
    job_ok: set = set()
    for p in items:
        md = p.get("metadata") or {}
        owner = next((o.get("name") for o in md.get("ownerReferences") or [] if o.get("kind") == "Job"), None)
        if owner and (p.get("status") or {}).get("phase") != "Failed":
            job_ok.add((md.get("namespace"), owner))
    for p in items:
        md = p.get("metadata") or {}
        ns = md.get("namespace")
        if ns not in namespaces:
            continue
        state, why = classify(p)
        owner = next((o.get("name") for o in md.get("ownerReferences") or [] if o.get("kind") == "Job"), None)
        if state == "failed" and owner and (ns, owner) in job_ok:
            state, why = "completed", "an earlier try of a Job that went on"
        cs = (p.get("status") or {}).get("containerStatuses") or []
        total = len(cs) or len((p.get("spec") or {}).get("containers") or [])
        by.setdefault(ns, []).append({
            "name": md.get("name", ""), "ready": f"{sum(1 for c in cs if c.get('ready'))}/{total}", "state": state,
            "restarts": sum(int(c.get("restartCount") or 0) for c in cs), "why": why})
    order = [n for n in namespaces if n in by]
    ns_list = [{"name": n, "pods": sorted(by[n], key=lambda x: x["name"])} for n in order]
    pods = [p for n in ns_list for p in n["pods"]]
    return {"namespaces": ns_list, "total": len(pods),
            "failed": [p for p in pods if p["state"] == "failed"],
            "pending": [p for p in pods if p["state"] == "pending"]}


def healthy(snap: dict) -> bool:
    """Every pod is up (or a finished Job) and there is something to be up."""
    return snap["total"] > 0 and not snap["failed"] and not snap["pending"]


class Settle:
    """Decides, look by look, whether the SMO is up, or the attempt has failed. `started` is when the deployment was
    COMPLETE (the install script returned: nothing is left to be deployed), whatever state the pods are in.

    up       `samples` healthy looks in a row, at any time
    failed   `grace_s` after the deployment was complete a pod is still in an error state, or `converge_s` after it the
             pods are still not all up
    """

    def __init__(self, started: float, samples: int, grace_s: int, converge_s: int):
        self.t0, self.samples, self.grace_s, self.converge_s = started, samples, grace_s, converge_s
        self.good = 0

    def look(self, snap: dict, now: float) -> tuple[str, str]:
        """-> ("up" | "failed" | "wait", reason)"""
        if healthy(snap):
            self.good += 1
            return ("up", "") if self.good >= self.samples else ("wait", "")
        self.good = 0
        if snap["failed"] and now - self.t0 >= self.grace_s:
            return "failed", "; ".join(f"{p['name']} ({p['why']})" for p in snap["failed"][:6])
        if now - self.t0 >= self.converge_s:
            names = [p["name"] for p in (snap["pending"] or snap["failed"])[:6]]
            return "failed", f"not all pods were up after {self.converge_s // 60} min: {', '.join(names) or 'no pods yet'}"
        return "wait", ""
