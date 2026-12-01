# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""rApps: what the rApp Manager, ACM, Helm and the SME (Kong + CAPIF) hold for each one, what of it is a leftover, and the clean-up.
A port of the unified dashboard's footprint (footprint.ts, platformRegistry.ts, acmDbService.ts), checked against this SMO:

  rApp Manager   GET http://rappmanager.nonrtric:8080/rapps[/<name>]          (no login)
  ACM            the rows of database `clampacm` in the policy-postgres primary pod (a fixed SELECT through psql, read-only);
                 changes through the ACM REST API, which needs the ACM login (TOSSI_OPS_SMO_LOGINS=1)
  Helm           `helm list` in nonrtric
  Kong           GET/DELETE http://oran-nonrtric-kong-admin.nonrtric:8001/services (tags "apiId: <id>", "apfId: <id>")
  CAPIF          DELETE http://capifcore.nonrtric:8090/published-apis/v1/<apfId>/service-apis/<apiId>
ChartMuseum is not part of this SMO (no Service of it exists), so charts are not looked at.

Only the SME entries an rApp itself declares (rappResources.sme.serviceApis) are ever removed: Kong also holds the platform's own
(PMS, rApp Manager), which are never touched. Nothing is removed while the rApp runs.
"""
from __future__ import annotations

import json
import re
import time

from . import probes
from .kube import KubeError

DEPLOY = {0: "DEPLOYED", 1: "DEPLOYING", 2: "UNDEPLOYED", 3: "UNDEPLOYING", 4: "DELETING", 5: "DELETED", 6: "UPDATING", 7: "MIGRATING"}
RESULT = {0: "NO_ERROR", 1: "FAILED", 2: "TIMEOUT"}
TRANSITIONAL = ("DEPLOYING", "UNDEPLOYING", "UPDATING", "MIGRATING", "DELETING")
UUID = re.compile(r"^[0-9a-fA-F-]{36}$")
ACM_SQL = ("SELECT a.instanceid,a.compositionid,a.name,a.deploystate,a.lockstate,a.statechangeresult,"
           "coalesce(string_agg(substring(e.properties from '\"releaseName\":\"([^\"]+)\"'),';'),'') "
           "FROM automationcomposition a LEFT JOIN automationcompositionelement e ON e.instanceid=a.instanceid GROUP BY 1,2,3,4,5,6")


def dead(row: dict) -> bool:
    """An ACM row stuck mid-transition with FAILED or TIMEOUT never moves again by itself (in flight = NO_ERROR: wait)."""
    return row["deployState"] in TRANSITIONAL and row["changeResult"] in ("FAILED", "TIMEOUT")


class Rapps:
    def __init__(self, kube, cfg):
        self.kube, self.cfg = kube, cfg

    # ---- the sources ------------------------------------------------------------------------------------------
    def _url(self, ns: str, svc: str, port: int) -> str:
        s = next((x for x in self.kube.services(ns) if x["metadata"]["name"] == svc), None)
        if not s:
            raise KubeError(f"no Service {svc} in {ns}")
        return f"http://{s['spec']['clusterIP']}:{port}"

    def _get(self, ns, svc, port, path, auth=None):
        code, body = self.kube.http_get(self._url(ns, svc, port) + path, auth, timeout=10, limit=400_000)
        if code == 0:
            raise KubeError(f"{svc} did not answer: {body}")
        return code, body

    def rapps(self) -> list[dict]:
        code, body = self._get("nonrtric", "rappmanager", 8080, "/rapps")
        if code != 200:
            raise KubeError(f"rappmanager answered HTTP {code}")
        return json.loads(body or "[]")

    def rapp(self, name: str) -> dict | None:
        if not re.fullmatch(r"[\w.-]{1,120}", name or ""):
            raise KubeError(f"'{name}' is not an rApp name")
        code, body = self._get("nonrtric", "rappmanager", 8080, f"/rapps/{name}")
        return json.loads(body) if code == 200 and body else None

    def acm_rows(self) -> list[dict]:
        pod = next((p for p in self.kube.pods() if p["metadata"]["namespace"] == "onap" and "policy-postgres-primary" in p["metadata"]["name"]
                    and (p.get("status") or {}).get("phase") == "Running"), None)
        if not pod:
            raise KubeError("the clampacm database pod (policy-postgres-primary) is not running in onap")
        out = self.kube.acm_select(pod["metadata"]["name"], ACM_SQL)
        rows = []
        for line in [x.strip() for x in out.splitlines() if x.strip()]:
            iid, cid, name, ds, ls, scr, rel = (line.split(",") + [""] * 7)[:7]
            rows.append({"instanceId": iid, "compositionId": cid, "name": name, "deployState": DEPLOY.get(int(ds or -1), "UNKNOWN"),
                         "changeResult": RESULT.get(int(scr or -1), "UNKNOWN"), "releases": [r for r in rel.split(";") if r]})
        return rows

    def kong_services(self) -> list[dict]:
        code, body = self._get("nonrtric", "oran-nonrtric-kong-admin", 8001, "/services?size=1000")
        out = []
        for s in (json.loads(body or "{}").get("data") or []):
            tags = {t.split(":", 1)[0].strip(): t.split(":", 1)[1].strip() for t in s.get("tags") or [] if ":" in t}
            out.append({"id": s["id"], "name": s["name"], "apiId": tags.get("apiId", ""), "apfId": tags.get("apfId", "")})
        return out

    def helm_releases(self) -> set:
        return {r["name"] for r in self.kube.helm_releases() if r.get("namespace") == "nonrtric"}

    # ---- the footprint ----------------------------------------------------------------------------------------
    def footprint(self, app: str) -> dict:
        detail = self.rapp(app)
        instances = list(((detail or {}).get("rappInstances") or {}).values())
        acm_ids = {((i.get("acm") or {}).get("acmInstanceId")) for i in instances} - {None}
        try:
            rows, acm_ok = self.acm_rows(), True
        except KubeError as e:
            rows, acm_ok, acm_why = [], False, str(e)
        named = [r for r in rows if r["instanceId"] in acm_ids or r["name"].startswith(f"{app}-instance-")]
        own_rel = {app, *[x for r in named for x in r["releases"]]}
        mine = [r for r in rows if r in named or (r["releases"] and all(x in own_rel for x in r["releases"]))]
        installed = sorted(self.helm_releases() & ({app} | {x for r in mine for x in r["releases"]}))
        apis = [str(a) for a in (((detail or {}).get("rappResources") or {}).get("sme") or {}).get("serviceApis") or []]
        wanted = {a if a.startswith("api_id_") else f"api_id_{a}" for a in apis}
        kong = [k for k in self.kong_services() if k["apiId"] in wanted] if wanted else []
        running = any(i.get("state") in ("DEPLOYED", "DEPLOYING") for i in instances) and bool(installed)
        fp = {"app": app, "onboarded": bool(detail), "state": (detail or {}).get("state"),
              "instances": [{"id": str(i.get("rappInstanceId")), "state": str(i.get("state"))} for i in instances],
              "running": running, "acm_readable": acm_ok, "acm": [{**r, "current": r["instanceId"] in acm_ids, "dead": dead(r)} for r in mine],
              "helm_releases": installed, "service_apis": apis, "kong_services": sorted({k["apiId"] for k in kong}),
              "provider_functions": [str(x) for i in instances for x in ((i.get("sme") or {}).get("providerFunctionIds") or [])]}
        if not acm_ok:
            fp["acm_error"] = acm_why
        fp["verdict"] = verdict(fp)
        return fp

    # ---- changes ----------------------------------------------------------------------------------------------
    def _acm_auth(self):
        if not self.cfg.use_logins:
            raise PermissionError("ACM only accepts changes with its login, and reading it is switched off (TOSSI_OPS_SMO_LOGINS=1 switches it on)")
        auth = self.kube.secret_login("onap", probes.LOGINS[("onap", "policy-clamp-runtime-acm")])
        if not auth:
            raise PermissionError("the ACM login (Secret onap-policy-app-user-creds) could not be read")
        return auth

    def release_row(self, row: dict, sleep=time.sleep) -> tuple[bool, str]:
        """Undeploy (if needed) and delete one ACM instance. A row whose Helm release is gone is NOT ordered to undeploy: ACM's helm
        uninstall would fail and wedge it (the dashboard recreates an empty release first; this agent does not install anything)."""
        if not (UUID.match(row.get("compositionId", "")) and UUID.match(row.get("instanceId", ""))):
            return False, "not an ACM instance id"
        if row["deployState"] != "UNDEPLOYED":
            gone = [r for r in row["releases"] if r not in self.helm_releases()]
            if gone:
                return False, (f"its Helm release {', '.join(gone)} is gone, so an UNDEPLOY would make ACM run helm uninstall on nothing and wedge the row "
                               f"for good. A person recreates the release first (helm upgrade --install {gone[0]} <chart> -n nonrtric), then this can run")
        auth = self._acm_auth()
        base = self._url("onap", "policy-clamp-runtime-acm", 6969) + f"/onap/policy/clamp/acm/v2/compositions/{row['compositionId']}/instances/{row['instanceId']}"
        state = row["deployState"]
        if state != "UNDEPLOYED":
            code, body = self.kube.http_send("PUT", base, {"deployOrder": "UNDEPLOY"}, auth)
            if code >= 400 or code == 0:
                return False, f"ACM refused the UNDEPLOY order (HTTP {code}: {body[:200]})"
            for _ in range(10):
                sleep(2)
                code, body = self.kube.http_get(base, auth, timeout=8, limit=200_000)
                if code == 404:
                    return True, "undeployed and deleted in ACM"
                state = (json.loads(body or "{}") or {}).get("deployState", state) if code == 200 else state
                if state == "UNDEPLOYED":
                    break
            if state != "UNDEPLOYED":
                return False, f"ACM is still {state} 20 s after the UNDEPLOY order; the participant serving it may have lost it (restart that participant, then retry)"
        code, body = self.kube.http_send("DELETE", base, None, auth)
        if code >= 400 or code == 0:
            return False, f"ACM reached UNDEPLOYED but refused the delete (HTTP {code}: {body[:200]})"
        return True, "undeployed and deleted in ACM"

    def clear_sme(self, fp: dict) -> list[str]:
        wanted = {a if a.startswith("api_id_") else f"api_id_{a}" for a in fp["service_apis"]}
        removed = []
        if not wanted:
            return removed
        kong = self._url("nonrtric", "oran-nonrtric-kong-admin", 8001)
        capif = self._url("nonrtric", "capifcore", 8090)
        for k in self.kong_services():
            if k["apiId"] not in wanted:
                continue                                   # the platform's own registrations are never touched
            code, body = self.kube.http_get(f"{kong}/services/{k['id']}/routes", limit=200_000)
            for r in (json.loads(body or "{}").get("data") or []) if code == 200 else []:
                self.kube.http_send("DELETE", f"{kong}/routes/{r['id']}")
            if self.kube.http_send("DELETE", f"{kong}/services/{k['id']}")[0] < 300:
                removed.append(f"kong:{k['name']}")
            if k["apfId"] and self.kube.http_send("DELETE", f"{capif}/published-apis/v1/{k['apfId']}/service-apis/{k['apiId']}")[0] < 300:
                removed.append(f"capif:{k['apiId']}")
        for pf in fp["provider_functions"]:
            if re.fullmatch(r"[\w.-]{1,120}", pf) and self.kube.http_send("DELETE", f"{capif}/api-provider-management/v1/registrations/{pf}")[0] < 300:
                removed.append(f"capif-provider:{pf}")
        return sorted(set(removed))


def plan(fp: dict) -> tuple[list[dict], list[tuple[dict, str]]]:
    """Which ACM rows may go: never the one serving a running instance, nor one sharing its Helm release."""
    serving = {x for a in fp["acm"] if a["current"] and fp["running"] for x in a["releases"]}
    go, keep = [], []
    for row in sorted(fp["acm"], key=lambda a: not a["dead"]):
        if fp["running"] and row["current"]:
            continue
        shared = next((x for x in row["releases"] if x in serving), None) if row["deployState"] != "UNDEPLOYED" else None
        if shared:
            keep.append((row, f"it shares Helm release {shared} with the running instance; removing it would uninstall the running rApp"))
        else:
            go.append(row)
    return go, keep


def verdict(fp: dict) -> dict:
    """in-use | leftovers | orphaned | clean, with what to do, in the dashboard's words."""
    stale = [a for a in fp["acm"] if not a["current"]]
    dead_rows = [a for a in fp["acm"] if a["dead"]]
    claimed = [i for i in fp["instances"] if i["state"] == "DEPLOYED"]
    sme = len(fp["kong_services"]) + len(fp["provider_functions"])
    held = [x for x in (f"{len(fp['acm'])} ACM instance(s)" if fp["acm"] else "", f"Helm release {fp['helm_releases'][0]}" if fp["helm_releases"] else "",
                        "SME registrations" if sme else "") if x]
    if not fp["onboarded"]:
        if not held:
            return {"state": "clean", "advice": ["Nothing of this rApp is left on the platform."]}
        if not fp["acm"] and not sme and fp["helm_releases"]:
            return {"state": "in-use", "advice": [f"Installed directly with Helm as release {fp['helm_releases'][0]}, outside the rApp Manager and ACM: not a leftover. Nothing is cleared."]}
        return {"state": "orphaned", "advice": [f"Not in the rApp Manager, yet it still holds {', '.join(held)}. Nothing manages it: remove its ACM instance(s), then its SME registrations."]}
    if not fp["running"] and claimed:
        return {"state": "leftovers", "advice": [
            f"The rApp Manager reports instance {', '.join(i['id'][:8] for i in claimed)} DEPLOYED, but no Helm release is installed: the deploy did not finish"
            + (f", and ACM stopped at {', '.join(a['deployState'] + ' (' + a['changeResult'] + ')' for a in dead_rows)}" if dead_rows else "") + ".",
            "A row stuck mid-transition with FAILED or TIMEOUT never moves again on its own: clear it, then undeploy and deploy the app again." if dead_rows
            else "Undeploy the app and deploy it again; the instance state is stale."]}
    if fp["running"]:
        if not stale:
            return {"state": "in-use", "advice": ["Every layer belongs to its running instance. Clear nothing."]}
        go, keep = plan(fp)
        return {"state": "leftovers", "advice": [f"Running normally, but {len(stale)} ACM instance(s) are left over from earlier deploys; {len(go)} can be removed safely."]
                + [f"{r['name'][:48]} must stay: {why}." for r, why in keep]}
    adv = [x for x in (f"{len(stale)} ACM instance(s) belong to no running instance and can be removed." if stale else "",
                       "SME registrations remain although nothing is deployed; the next deploy fails with 502 'Unable to deploy SME' until they are cleared." if sme else "") if x]
    return {"state": "leftovers", "advice": adv} if adv else {"state": "clean", "advice": ["Onboarded but not deployed, and nothing is left behind."]}


def findings(r: Rapps) -> list[dict]:
    """rApp-level problems, as findings: an rApp whose footprint has leftovers or is orphaned, and an ACM row stuck mid-transition
    that belongs to no rApp the rApp Manager knows."""
    out = []
    names = [str(x.get("name")) for x in r.rapps() if x.get("name")]
    owned = set()
    for n in names:
        fp = r.footprint(n)
        owned |= {a["instanceId"] for a in fp["acm"]}
        if fp["verdict"]["state"] in ("leftovers", "orphaned"):
            out.append(_finding(n, "rapp-leftovers", " ".join(fp["verdict"]["advice"])))
    try:
        rows = r.acm_rows()
    except KubeError:
        rows = []
    for row in rows:
        if row["instanceId"] not in owned and dead(row):
            out.append(_finding(f"acm-{row['instanceId'][:8]}", "acm-stuck",
                                f"ACM instance {row['name']} ({row['instanceId']}) is stuck at {row['deployState']} ({row['changeResult']}) and belongs to no rApp the rApp Manager knows"))
    return out


def _finding(name: str, cause: str, detail: str) -> dict:
    return {"key": f"nonrtric/rapp/{name}:{cause}", "namespace": "nonrtric", "kind": "rapp", "workload": name, "cause": cause,
            "pods": [], "healthy_pods": 0, "data": False, "detail": detail[:600]}
