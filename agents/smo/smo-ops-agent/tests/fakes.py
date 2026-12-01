# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A fake cluster and a fake deploy agent folder for the ops agent's tests. Nothing real is touched."""
from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path

from smo_ops_agent.config import Config
from smo_ops_agent.llm import Model


def pod(ns, name, *, phase="Running", ready=True, owner=("ReplicaSet", None), waiting=None, reason=None, message=None, pvc=False, restarts=0, age=3600, terminated=None):
    now = time.time()
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))      # noqa: E731
    base = name.rsplit("-", 1)[0]
    kind, oname = owner
    oname = oname or (base if kind != "ReplicaSet" else base)
    cs = {"name": "main", "ready": ready, "restartCount": restarts, "state": {"running": {}}}
    if waiting:
        cs["state"] = {"waiting": {"reason": waiting}}
    if terminated:
        cs["lastState"] = {"terminated": {"reason": terminated}}
    st = {"phase": phase, "startTime": iso(now - age), "containerStatuses": [cs] if phase == "Running" else []}
    if reason:
        st["reason"] = reason
    if message:
        st["message"] = message
    spec = {"containers": [{"name": "main"}], "volumes": [{"name": "d", "persistentVolumeClaim": {"claimName": "x"}}] if pvc else []}
    return {"metadata": {"namespace": ns, "name": name, "creationTimestamp": iso(now - age), "ownerReferences": [{"kind": kind, "name": oname}]}, "spec": spec, "status": st}


class Cluster:
    """kubectl for the tests: a pod list that deletes and restarts do change, and a log of every call."""

    def __init__(self):
        self.pods: list[dict] = []
        self.calls: list[list[str]] = []
        self.logs: dict[str, str] = {}
        self.events: dict[str, list[dict]] = {}
        self.fail_restart = False
        self.workloads: dict[str, dict] = {}

    def run(self, args, timeout):
        self.calls.append(list(args))
        a = args
        if a[:4] == ["kubectl", "get", "pods", "-A"]:
            return 0, json.dumps({"items": self.pods})
        if a[:3] == ["kubectl", "get", "events"]:
            name = a[a.index("--field-selector") + 1].split("=")[1]
            return 0, json.dumps({"items": self.events.get(name, [])})
        if a[:3] == ["kubectl", "describe", "pod"]:
            pd = next((p for p in self.pods if p["metadata"]["name"] == a[5]), None)
            if not pd:
                return 1, "not found"
            st = pd["status"]
            return 0, f"Name: {a[5]}\nStatus: {st.get('phase')}\nReason: {st.get('reason', '')}\nMessage: {st.get('message', '')}"
        if a[:2] == ["kubectl", "logs"]:
            return (0, self.logs[a[4]]) if a[4] in self.logs else (1, "container is waiting to start")
        if a[:3] == ["kubectl", "delete", "pod"]:
            name = a[5]
            self.pods = [p for p in self.pods if p["metadata"]["name"] != name]
            return 0, f'pod "{name}" deleted'
        if a[:3] == ["kubectl", "rollout", "restart"]:
            if getattr(self, "on_restart", None):
                self.on_restart()
            return 0, "restarted"
        if a[:3] == ["kubectl", "rollout", "status"]:
            return (1, "timed out") if self.fail_restart else (0, "successfully rolled out")
        if a[:2] == ["kubectl", "get"] and a[2] in ("deployment", "statefulset") and "-o" in a:
            return (0, json.dumps(self.workloads[a[5]])) if a[5] in self.workloads else (1, "not found")
        if a[:2] == ["kubectl", "patch"]:
            return 0, "patched"
        if a[:3] == ["kubectl", "get", "nodes"]:
            return 0, json.dumps({"items": []})
        return 1, f"unknown call {a}"

    def writes(self) -> list[list[str]]:
        return [c for c in self.calls if c[:2] in (["kubectl", "delete"], ["kubectl", "rollout"], ["kubectl", "patch"]) and c[2] != "status"]


class Deploy:
    """The deploy agent's folder: state.json, the lock file, jobs/."""

    def __init__(self, **state):
        self.dir = Path(tempfile.mkdtemp(prefix="ops-deploy-"))
        (self.dir / "jobs").mkdir()
        (self.dir / "lock").write_text("")
        self.set(**{"phase": "healthy", "installed": True, "healthy_once": True, **state})

    def set(self, **kw):
        p = self.dir / "state.json"
        st = json.loads(p.read_text()) if p.exists() else {}
        st.update(kw)
        p.write_text(json.dumps(st))

    def job_ended(self, t):
        d = self.dir / "jobs" / "j1"
        d.mkdir(exist_ok=True)
        (d / "job.json").write_text(json.dumps({"ended": t}))


class ScriptedModel(Model):
    """A model that answers from a script: a list of {text, calls} turns."""

    def __init__(self, turns, state_dir):
        super().__init__(Path(state_dir) / "llm.json")
        self.turns, self.asked = list(turns), 0

    def cfg(self):
        return {"provider": "openai", "base_url": "http://x", "model": "m", "source": "test"}

    def complete(self, system, items, tools):
        self.asked += 1
        return self.turns.pop(0) if self.turns else {"text": "", "calls": []}


def config(deploy: Deploy, **kw) -> Config:
    c = Config(state_dir=Path(tempfile.mkdtemp(prefix="ops-state-")), deploy_dir=deploy.dir, scan_s=1, grace_s=600, young_s=300, settle_s=60,
               cooldown_s=900, max_attempts=2, deploy_quiet_s=300, rollout_wait_s=3)
    for k, v in kw.items():
        setattr(c, k, v)
    return c
