# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""kubectl, as the ops agent uses it: argument lists (never shell strings), only the SMO's namespaces, one place for every call.

Reads are free; the three writes (delete a pod, restart a workload) are here too but only actions.py calls them, behind the
guards. Nothing here ever names a namespace the config does not list.
"""
from __future__ import annotations

import base64
import json
import os
import re
import socket
import subprocess
import urllib.error
import urllib.request

from .config import Config

NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")


class KubeError(Exception):
    pass


class Kube:
    def __init__(self, cfg: Config, kubeconfig: str = "", runner=None):
        self.cfg, self.kubeconfig = cfg, kubeconfig
        self._runner = runner or self._subprocess

    def _env(self) -> dict:
        env = dict(os.environ)
        if self.kubeconfig:
            env["KUBECONFIG"] = self.kubeconfig
        return env

    def _subprocess(self, args: list[str], timeout: int) -> tuple[int, str]:
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, env=self._env(), stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as e:
            return 127, str(e)
        return p.returncode, (p.stdout if p.returncode == 0 else (p.stderr or p.stdout))

    def run(self, args: list[str], timeout: int = 60) -> str:
        rc, out = self._runner(args, timeout)
        if rc != 0:
            raise KubeError(out.strip()[:400] or f"{args[0]} exited {rc}")
        return out

    def _ns(self, ns: str) -> str:
        if ns not in self.cfg.namespaces:
            raise KubeError(f"namespace '{ns}' is not one the ops agent may use ({', '.join(self.cfg.namespaces)})")
        return ns

    @staticmethod
    def _name(n: str) -> str:
        if not NAME.match(n or ""):
            raise KubeError(f"'{n}' is not a Kubernetes name")
        return n

    # ---- reads ------------------------------------------------------------------------------------------------
    def pods(self) -> list[dict]:
        items = json.loads(self.run(["kubectl", "get", "pods", "-A", "-o", "json"], 90) or "{}").get("items") or []
        return [p for p in items if (p.get("metadata") or {}).get("namespace") in self.cfg.namespaces]

    def events(self, ns: str, pod: str) -> list[dict]:
        out = self.run(["kubectl", "get", "events", "-n", self._ns(ns), "--field-selector", f"involvedObject.name={self._name(pod)}", "-o", "json"], 30)
        ev = json.loads(out or "{}").get("items") or []
        ev.sort(key=lambda e: e.get("lastTimestamp") or e.get("eventTime") or "")
        return ev

    def logs(self, ns: str, pod: str, container: str = "", tail: int = 80, previous: bool = False) -> str:
        args = ["kubectl", "logs", "-n", self._ns(ns), self._name(pod), f"--tail={int(tail)}"]
        if container:
            args += ["-c", self._name(container)]
        if previous:
            args.append("--previous")
        return self.run(args, 45)

    def describe(self, ns: str, pod: str) -> str:
        return self.run(["kubectl", "describe", "pod", "-n", self._ns(ns), self._name(pod)], 30)

    def workload(self, ns: str, kind: str, name: str) -> dict:
        if kind not in ("deployment", "statefulset"):
            raise KubeError(f"kind '{kind}' is not supported")
        return json.loads(self.run(["kubectl", "get", kind, "-n", self._ns(ns), self._name(name), "-o", "json"], 30) or "{}")

    def node_disk(self) -> str:
        """The host's disk (the agent runs on the node): df of the places the kubelet and containers write to."""
        p = subprocess.run(["df", "-h", "/", "/var/lib/kubelet", "/var/lib/containerd"], capture_output=True, text=True, timeout=20)
        return p.stdout or p.stderr

    def services(self, ns: str) -> list[dict]:
        return json.loads(self.run(["kubectl", "get", "svc", "-n", self._ns(ns), "-o", "json"], 30) or "{}").get("items") or []

    def endpoints(self, ns: str) -> list[dict]:
        return json.loads(self.run(["kubectl", "get", "endpoints", "-n", self._ns(ns), "-o", "json"], 30) or "{}").get("items") or []

    def secret_login(self, ns: str, name: str) -> tuple[str, str] | None:
        """login/password of one Secret (the ONAP API users), for an authenticated GET. Never shown to the model or logged."""
        try:
            d = json.loads(self.run(["kubectl", "get", "secret", "-n", self._ns(ns), self._name(name), "-o", "jsonpath={.data}"], 20) or "{}")
            return base64.b64decode(d["login"]).decode(), base64.b64decode(d["password"]).decode()
        except (KubeError, KeyError, ValueError):
            return None

    @staticmethod
    def http_get(url: str, auth: tuple[str, str] | None = None, timeout: int = 5, limit: int = 4000) -> tuple[int, str]:
        """-> (HTTP status, start of the body). Status 0 with the error when nothing answered."""
        req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json, */*"})
        if auth:
            req.add_header("Authorization", "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode())
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read(limit).decode(errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read(limit).decode(errors="replace")
        except (urllib.error.URLError, OSError, ValueError) as e:
            return 0, str(getattr(e, "reason", e))

    @staticmethod
    def http_send(method: str, url: str, body=None, auth: tuple[str, str] | None = None, timeout: int = 15) -> tuple[int, str]:
        """A change on an SMO API (only rapps.py calls it, behind the guards). -> (status, start of the body); 0 when nothing answered."""
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", "Accept": "application/json"})
        if auth:
            req.add_header("Authorization", "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode())
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read(4000).decode(errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read(4000).decode(errors="replace")
        except (urllib.error.URLError, OSError, ValueError) as e:
            return 0, str(getattr(e, "reason", e))

    def acm_select(self, pod: str, sql: str) -> str:
        """The ACM rows: a fixed SELECT through psql in the clampacm database pod (the dashboard's acmDbService). Read-only."""
        if not sql.lstrip().upper().startswith("SELECT ") or ";" in sql.replace("';'", ""):
            raise KubeError("only the fixed ACM SELECT runs here")
        return self.run(["kubectl", "exec", "-n", self._ns("onap"), self._name(pod), "-c", "policy-postgres", "--",
                         "psql", "-U", "postgres", "-d", "clampacm", "-tAF,", "-c", sql], 30)

    @staticmethod
    def tcp(ip: str, port: int, timeout: float = 3) -> tuple[bool, str]:
        try:
            with socket.create_connection((ip, int(port)), timeout=timeout):
                return True, "open"
        except OSError as e:
            return False, str(e)

    def nodes(self) -> list[dict]:
        return json.loads(self.run(["kubectl", "get", "nodes", "-o", "json"], 30) or "{}").get("items") or []

    def helm_releases(self) -> list[dict]:
        out = self.run(["helm", "list", "-A", "-o", "json"], 30)
        return [r for r in json.loads(out or "[]") if r.get("namespace") in self.cfg.namespaces]

    # ---- writes (only actions.py) -----------------------------------------------------------------------------
    def delete_pod(self, ns: str, name: str) -> str:
        return self.run(["kubectl", "delete", "pod", "-n", self._ns(ns), self._name(name), "--wait=false"], 60).strip()

    def set_emptydir_limit(self, ns: str, kind: str, name: str, volume: str, size: str | None) -> str:
        """Raise the sizeLimit of one emptyDir volume of a Deployment/StatefulSet's pod template (rolls the pods)."""
        w = self.workload(ns, kind, name)
        vols = ((w.get("spec") or {}).get("template") or {}).get("spec", {}).get("volumes") or []
        idx = next((i for i, v in enumerate(vols) if v.get("name") == volume and "emptyDir" in v), None)
        if idx is None:
            raise KubeError(f"{kind} {name} has no emptyDir volume '{volume}'")
        path = f"/spec/template/spec/volumes/{idx}/emptyDir/sizeLimit"
        patch = json.dumps([{"op": "add", "path": path, "value": size}] if size else [{"op": "remove", "path": path}])
        t = f"{kind}/{self._name(name)}"
        self.run(["kubectl", "patch", t, "-n", self._ns(ns), "--type=json", "-p", patch], 60)
        return self.run(["kubectl", "rollout", "status", t, "-n", self._ns(ns), f"--timeout={self.cfg.rollout_wait_s}s"], self.cfg.rollout_wait_s + 30).strip()

    def restart(self, ns: str, kind: str, name: str) -> str:
        if kind not in ("deployment", "statefulset"):
            raise KubeError(f"kind '{kind}' is not supported")
        t = f"{kind}/{self._name(name)}"
        self.run(["kubectl", "rollout", "restart", t, "-n", self._ns(ns)], 60)
        return self.run(["kubectl", "rollout", "status", t, "-n", self._ns(ns), f"--timeout={self.cfg.rollout_wait_s}s"], self.cfg.rollout_wait_s + 30).strip()
