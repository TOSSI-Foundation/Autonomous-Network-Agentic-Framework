# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""keycloak.py — Keycloak came back without its realms (Q139, operator 2026-11-29: "my agents should fix this, but they must not
hallucinate: only when sure, then apply").

Seen 2026-11-29: the SMO's Keycloak runs `start-dev` (in memory, no database, no volume); its realms are made once, by the
Job keycloak-init at install. Server one rebooted, Keycloak came back empty, and every component that logs in through it
failed: the ONAP Kafka broker (OAuth: "Realm does not exist") crash-looped, then the Strimzi entity operator and the
redpanda console after it.

No model decides anything here. The fix is applied only when ALL of this is read, live, just before it:
  1. the failing pod's own log names the realm and Keycloak's exact answer (404 "Realm does not exist");
  2. Keycloak answers: its `master` realm 200 (it runs and is reachable), the named realm 404 with that same text;
  3. the Job that makes the realms (keycloak-init, the install's own) exists and once succeeded.
The fix: that same Job made again from its own spec (nothing new is written), waited for, the realm checked (200); then the
failing pods that named the realm are restarted, and only those that are not serving (a pod's data volume stays).
"""
from __future__ import annotations

import json
import re
import tempfile
import time

# Keycloak's answer as the Strimzi OAuth client logs it
REALM_GONE = re.compile(r'GET request to (https?://[^\s/]+)/realms/([A-Za-z0-9._-]+)/protocol/openid-connect/certs failed with '
                        r'status 404: \{"error":"Realm does not exist"\}')
INIT_JOB = re.compile(r"^keycloak-init(-[a-z0-9]+)?$")


def realm_gone(log_text: str) -> tuple[str, str] | None:
    """(keycloak base url, realm) when the log carries Keycloak's exact 'Realm does not exist' answer, else None."""
    m = REALM_GONE.search(log_text or "")
    return (m.group(1), m.group(2)) if m else None


def proposal(finding: dict, log_text: str) -> dict | None:
    """A known-issue proposal for a crash loop whose own log says Keycloak lost the realm, else None."""
    got = realm_gone(log_text)
    if not got or finding.get("cause") != "crash-loop":
        return None
    base, realm = got
    return {"action": "restore_keycloak_realms", "cls": "guarded", "data_safe": True,
            "namespace": finding["namespace"], "workload": finding["workload"], "kind": finding["kind"],
            "keycloak": base, "realm": realm, "pods": [p["name"] for p in finding.get("pods") or []],
            "label": f"make Keycloak's realms again (its own keycloak-init Job), then restart {finding['workload']}",
            "why": (f"{finding['workload']} logs in through Keycloak, and Keycloak answers 'Realm does not exist' for {realm}: "
                    "Keycloak lost its realms (it keeps them in memory, so a restart empties it) and only its install Job makes them. "
                    "Before anything is changed the agent checks Keycloak itself (master realm answers, this realm 404) and that the "
                    "Job exists; the Job is made again from its own spec, then only the pods that named this realm are restarted "
                    "(their data volume stays).")}


def _svc_url(kube, base: str) -> str:
    """http://keycloak.smo:8080 -> http://<the Service's cluster IP>:8080 (the agent runs on the node, not in a pod)."""
    m = re.match(r"^(https?)://([a-z0-9-]+)\.([a-z0-9-]+)(?:\.svc(?:\.cluster\.local)?)?(?::(\d+))?$", base)
    if not m:
        raise ValueError(f"{base} is not a Kubernetes Service address")
    scheme, svc, ns, port = m.group(1), m.group(2), m.group(3), m.group(4) or ("443" if m.group(1) == "https" else "80")
    s = next((x for x in kube.services(ns) if (x.get("metadata") or {}).get("name") == svc), None)
    if s is None:
        raise ValueError(f"no Service {svc} in {ns}")
    ip = (s.get("spec") or {}).get("clusterIP") or ""
    if not ip or ip == "None":
        raise ValueError(f"the Service {svc} has no cluster address")
    return f"{scheme}://{ip}:{port}"


def evidence(kube, base: str, realm: str) -> dict:
    """What Keycloak says now. -> {url, master, realm, gone}: gone only when master is 200 and the realm 404 'Realm does not exist'."""
    url = _svc_url(kube, base)
    m, _ = kube.http_get(f"{url}/realms/master")
    r, body = kube.http_get(f"{url}/realms/{realm}")
    return {"url": url, "master": m, "realm": r, "gone": m == 200 and r == 404 and "Realm does not exist" in body}


def init_job(kube, namespaces: tuple) -> tuple[str, dict] | None:
    """(namespace, the Job) of the install's keycloak-init Job that once succeeded, in the SMO's namespaces, else None."""
    for ns in namespaces:
        try:
            items = json.loads(kube.run(["kubectl", "get", "jobs", "-n", ns, "-o", "json"], 30) or "{}").get("items") or []
        except Exception:  # noqa: BLE001 — a namespace that cannot be read has no Job for us
            continue
        for j in items:
            if INIT_JOB.match((j.get("metadata") or {}).get("name", "")) and int((j.get("status") or {}).get("succeeded") or 0) >= 1:
                return ns, j
    return None


def fresh(job: dict) -> dict:
    """The Job as it can be made again: its own spec, without what Kubernetes added (ids, status, the generated selector)."""
    j = json.loads(json.dumps(job))
    md = j.get("metadata") or {}
    j["metadata"] = {k: v for k, v in md.items() if k in ("name", "namespace", "labels", "annotations")}
    gen = ("controller-uid", "batch.kubernetes.io/controller-uid", "job-name", "batch.kubernetes.io/job-name")
    for where in (j["metadata"], ((j.get("spec") or {}).get("template") or {}).get("metadata") or {}):
        for k in gen:
            (where.get("labels") or {}).pop(k, None)
    (j["metadata"].get("annotations") or {}).pop("kubectl.kubernetes.io/last-applied-configuration", None)
    spec = j.get("spec") or {}
    spec.pop("selector", None)
    spec.pop("manualSelector", None)
    j.pop("status", None)
    return j


def restore(cfg, kube, p: dict, sleep=time.sleep, clock=time.time) -> dict:
    """The fix, after the evidence is read again now. -> {ok, did, detail}. Raises ValueError (refused) when anything is not as expected."""
    ev = evidence(kube, p["keycloak"], p["realm"])
    steps = []
    if ev["realm"] == 200:
        steps.append(f"Keycloak has the realm {p['realm']} again: no Job needed")
    elif not ev["gone"]:
        raise ValueError(f"Keycloak does not answer as expected (master {ev['master']}, {p['realm']} {ev['realm']}): nothing is changed")
    else:
        found = init_job(kube, cfg.namespaces)
        if found is None:
            raise ValueError("the Job that makes Keycloak's realms (keycloak-init) is not in the SMO's namespaces: a person must restore them")
        ns, job = found
        name = job["metadata"]["name"]
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=True) as fh:
            json.dump(fresh(job), fh)
            fh.flush()
            kube.run(["kubectl", "delete", "job", "-n", ns, name, "--wait=true"], 90)
            kube.run(["kubectl", "create", "-f", fh.name], 60)
        steps.append(f"made the Job {ns}/{name} again from its own spec")
        end = clock() + 300
        while True:
            st = json.loads(kube.run(["kubectl", "get", "job", "-n", ns, name, "-o", "json"], 30) or "{}").get("status") or {}
            if int(st.get("succeeded") or 0) >= 1:
                break
            if int(st.get("failed") or 0) >= 1 or clock() > end:
                raise ValueError(f"the Job {ns}/{name} did not succeed: its log says why (kubectl logs -n {ns} job/{name})")
            sleep(5)
        ev = evidence(kube, p["keycloak"], p["realm"])
        if ev["realm"] != 200:
            raise ValueError(f"the Job ran but Keycloak still has no realm {p['realm']} ({ev['realm']}): nothing more is changed")
        steps.append(f"Keycloak answers for {p['realm']} again")
    # only the pods that named the realm and are not serving: Strimzi / the workload makes them again, their volume stays
    gone = []
    for pod in kube.pods():
        md = pod.get("metadata") or {}
        if md.get("namespace") != p["namespace"] or md.get("name") not in p.get("pods", []):
            continue
        ready = all(c.get("ready") for c in (pod.get("status") or {}).get("containerStatuses") or [{}])
        if ready:
            continue
        kube.delete_pod(p["namespace"], md["name"])
        gone.append(md["name"])
    steps.append(f"restarted {', '.join(gone)}" if gone else "no failing pod left to restart")
    return {"ok": True, "did": "; ".join(steps), "detail": f"Keycloak {ev['url']}: master {ev['master']}, {p['realm']} {ev['realm']}"}
