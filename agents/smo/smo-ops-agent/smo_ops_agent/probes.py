# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Does each SMO component ANSWER, not only run? (The unified dashboard's health service does the same: pod state plus an HTTP call.)

A pod can be Running and ready while its API is dead: a container without a readiness probe always looks ready. So every Service of the
SMO's namespaces that has pods behind it is called on its ClusterIP from the node (the agent runs there):
  - a component in HEALTH below: an HTTP GET of its health path. Any answer below 500 means it is up and serving (a 401 too: it
    answered, it only wants a login). 5xx is `api-error`; no answer (refused, timeout) is `api-down`.
  - any other port: a TCP connect. Refused or timeout is `api-down`.
A port is EXPECTED to answer when its health path is in HEALTH (checked on this SMO) or when it has answered before (remembered
across restarts). A port that never answered is not a fault: charts declare Service ports for apps that serve nothing (live:
ncmp-to-teiv-adapter is a Spring app without a web server; it works, polling cps-core every minute, and port 8080 never answers).
Those are listed in the probe table as "never answered", not opened as incidents.
A component counts as not answering only when NONE of its Services' ports answers: charts declare ports nothing listens on in
normal use (a JVM debug port, a second HTTPS port), and one answering port means the component is serving.
A Service with no pods behind it is not a fault (some charts leave aliases nobody uses) and is not called. A probe has to fail
`fails_needed` times in a row (about 90 s) before it is a finding, and only while the pods behind it are ready (a pod that is not
ready is already a finding of its own).

HEALTH was checked against this SMO (it/dep n-release, 2026-11-19): every path answered from the node.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from . import perceive

# (namespace, service, port) -> health path. Verified on the live SMO; any other port is TCP-checked.
HEALTH = {
    ("nonrtric", "rappmanager", 8080): "/actuator/health",
    ("nonrtric", "policymanagementservice", 8081): "/status",
    ("nonrtric", "informationservice", 9082): "/status",
    ("nonrtric", "nonrtricgateway", 9090): "/actuator/health",
    ("nonrtric", "capifcore", 8090): "/",
    ("nonrtric", "servicemanager", 8095): "/",
    ("nonrtric", "oran-nonrtric-kong-admin", 8001): "/status",
    ("nonrtric", "controlpanel", 8182): "/",
    ("nonrtric", "dmaapadapterservice", 9087): "/actuator/health",
    ("onap", "sdnc", 8282): "/rests/operations",
    ("onap", "sdnc-web", 8080): "/odlux/index.html",
    ("onap", "policy-api", 6969): "/policy/api/v1/healthcheck",
    ("onap", "policy-pap", 6969): "/policy/pap/v1/healthcheck",
    ("onap", "policy-clamp-runtime-acm", 6969): "/onap/policy/clamp/acm/health",
    ("onap", "policy-apex-pdp", 6969): "/policy/apex-pdp/v1/healthcheck",
    ("onap", "dcae-ves-collector", 8080): "/healthcheck",
    ("onap", "cps-core", 8080): "/actuator/health",
    ("onap", "cps-temporal", 8080): "/actuator/health",
    ("onap", "ncmp-dmi-plugin", 8080): "/actuator/health",
    ("smo", "topology-exposure", 8080): "/actuator/health",
    ("smo", "topology-ingestion", 8080): "/actuator/health",
}
for _i in ("osc-0", "osc-1", "std-0", "std-1", "std2-0", "std2-1"):
    HEALTH[("nonrtric", f"a1-sim-{_i}", 8085)] = "/"

# the ONAP APIs that want a login, and the Secret (in onap) the chart made for it: the unified dashboard's platformAuth list
LOGINS = {
    ("onap", "policy-clamp-runtime-acm"): "onap-policy-app-user-creds",
    ("onap", "sdnc"): "onap-sdnc-odl-creds",
    ("onap", "policy-api"): "onap-policy-api-user-creds",
    ("onap", "policy-pap"): "onap-policy-pap-user-creds",
}


def targets(kube, namespaces, pods: list[dict]) -> list[dict]:
    """Every (service, port) with ready pods behind it, and the workload those pods belong to."""
    by_pod = {(p["metadata"]["namespace"], p["metadata"]["name"]): p for p in pods}
    out = []
    for ns in namespaces:
        eps = {e["metadata"]["name"]: e for e in kube.endpoints(ns)}
        for s in kube.services(ns):
            name, sp = s["metadata"]["name"], s.get("spec") or {}
            ip = sp.get("clusterIP")
            if not ip or ip == "None":
                continue
            backing = [a["targetRef"]["name"] for sub in (eps.get(name) or {}).get("subsets") or [] for a in sub.get("addresses") or []
                       if (a.get("targetRef") or {}).get("kind") == "Pod"]
            if not backing:
                continue                     # no pods behind it: not called, not a fault
            bp = [by_pod[(ns, n)] for n in backing if (ns, n) in by_pod]
            if not bp:
                continue
            kind, wl = perceive.owner(bp[0])
            for port in sp.get("ports") or []:
                if (port.get("protocol") or "TCP") != "TCP":
                    continue
                out.append({"namespace": ns, "service": name, "ip": ip, "port": int(port["port"]), "path": HEALTH.get((ns, name, int(port["port"]))),
                            "kind": kind, "workload": wl, "pods": bp})
    return out


def check(kube, t: dict) -> tuple[str, str]:
    """-> (ok | api-error | api-down, what happened in words)."""
    if t["path"] is not None:
        code, body = kube.http_get(f"http://{t['ip']}:{t['port']}{t['path']}")
        if code == 0:
            return "api-down", f"GET {t['path']} on service {t['service']}:{t['port']} got no answer ({body})"
        if code >= 500:
            return "api-error", f"GET {t['path']} on service {t['service']}:{t['port']} answered HTTP {code}: {body[:200]}"
        return "ok", f"HTTP {code}"
    ok, why = kube.tcp(t["ip"], t["port"])
    return ("ok", "open") if ok else ("api-down", f"service {t['service']} port {t['port']} does not accept connections ({why})")


class Prober:
    def __init__(self, fails_needed: int = 3, answered: set | None = None):
        self.fails_needed = fails_needed
        self.answered: set = answered if answered is not None else set()     # (ns, service, port) that answered at least once
        self.fails: dict[tuple, int] = {}
        self.last: list[dict] = []

    def findings(self, kube, namespaces, pods: list[dict], now: float, young_s: int) -> list[dict]:
        out: dict[str, dict] = {}
        seen, table = set(), []
        ts = [t for t in targets(kube, namespaces, pods) if all(perceive.classify(p, now, young_s)["state"] == "ok" for p in t["pods"])]
        with ThreadPoolExecutor(max_workers=16) as pool:          # a dead port costs a timeout: they are called side by side
            results = list(pool.map(lambda t: check(kube, t), ts))
        by_wl: dict[tuple, list] = {}
        for t, (state, words) in zip(ts, results):
            k = (t["namespace"], t["service"], t["port"])
            seen.add(k)
            self.fails[k] = self.fails.get(k, 0) + 1 if state != "ok" else 0
            if state == "ok":
                self.answered.add(k)
            expected = t["path"] is not None or k in self.answered
            table.append({"namespace": t["namespace"], "service": t["service"], "port": t["port"], "path": t["path"], "state": state if expected or state == "ok" else "never-answered",
                          "words": words, "fails_in_a_row": self.fails[k], "workload": t["workload"]})
            if not expected and state != "ok":
                continue                     # nothing says it should answer: not a fault
            by_wl.setdefault((t["namespace"], t["kind"], t["workload"]), []).append((t, state, words, self.fails[k]))
        for (ns, kind, wl), rows in by_wl.items():
            if any(state == "ok" for _, state, _, _ in rows):
                continue                     # one port answers: the component is serving
            bad = [r for r in rows if r[3] >= self.fails_needed]
            if len(bad) < len(rows):
                continue                     # not yet failed long enough on every port
            state = "api-error" if any(r[1] == "api-error" for r in rows) else "api-down"
            words = "; ".join(r[2] for r in rows)
            t = rows[0][0]
            key = f"{ns}/{kind}/{wl}:{state}"
            out[key] = {"key": key, "namespace": ns, "kind": kind, "workload": wl, "cause": state,
                        "pods": [{"name": p["metadata"]["name"], "state": "ok", "cause": state, "detail": words, "data": perceive.uses_volume_claim(p), "restarts": 0} for p in t["pods"]],
                        "healthy_pods": len(t["pods"]), "data": any(perceive.uses_volume_claim(p) for p in t["pods"]), "detail": words}
        for k in list(self.fails):
            if k not in seen:
                del self.fails[k]
        self.last = table
        return list(out.values())
