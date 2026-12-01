# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The Policy Management Service (PMS) of the SMO reads a working RIC list, and the Near-RT RICs the RIC agent reports are in it.

Why the agent does this (every point was proven on the live SMO, 2026-11-20):
  * the PMS 2.11.0 chart is broken for its configuration. application.yml (ConfigMap policymanagementservice-application-configmap)
    says `app.filepath: /opt/app/policy-agent/data/application_configuration.json`, a file that does not exist (the image's
    folder is not a volume), while the chart's init container copies the data ConfigMap (policymanagementservice-data-configmap)
    to /var/policy-management-service/application_configuration.json on the PMS volume, only if that file is absent. PMS ran
    with ZERO RICs and said nothing (a missing file looks "unchanged" to its refresh task).
  * PMS re-reads the file when its modification time changes (every minute, no restart); `app.filepath` is read once at start.
  * a RIC reached directly over A1 must have no `controller` entry, and a ric-plt A1 Mediator needs the custom adapter class below
    (the standard A1-P v2 client looks for `policySchema`, the mediator answers `create_schema`).

What one sync does (all of it idempotent; a second run changes nothing and restarts nothing):
  1 the BASE is the chart's own configuration (the data ConfigMap as the chart made it: the simulators and the rest). It is kept in
    the agent's state the first time (`pms_base`), and in the ConfigMap itself under a second key, so that it survives the agent
    rewriting the ConfigMap.
  2 the agent's own entries are the RICs the RIC agent reports as available. The agent only ever adds, updates and removes the
    entries it added (`pms_managed`); an entry of the chart is never edited or removed.
  3 the data ConfigMap and the file on the PMS pod get BASE + the agent's entries; application.yml gets the path of the file on the
    volume; the pod is restarted ONCE, and only when application.yml changed. Nothing outside the PMS objects of nonrtric is touched,
    and the PMS volume (its policies) is never touched.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shlex
import urllib.request

NS = "nonrtric"
STS = "policymanagementservice"
DATA_CM = "policymanagementservice-data-configmap"
APP_CM = "policymanagementservice-application-configmap"
DATA_KEY = "application_configuration.json"
BASE_KEY = "application_configuration.json.tossi-base"      # the chart's own copy, kept in the ConfigMap too
YML_KEY = "application.yml"
CONF_PATH = "/var/policy-management-service/application_configuration.json"
ADAPTER = "org.onap.ccsdk.oran.a1policymanagementservice.clients.A1MediatorAdapterI$Factory"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
FILEPATH = re.compile(r"^(\s*filepath:\s*)(\S.*?)\s*$", re.M)


class PmsError(Exception):
    pass


def http_json(url: str, token: str = "", timeout: int = 5):
    """GET a JSON document (stdlib only). Raises on any failure."""
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"} if token else {})
    with urllib.request.urlopen(req, timeout=timeout) as r:            # noqa: S310 - the URL is the operator's own setting
        return json.loads(r.read().decode())


def sha(text: str) -> str:
    return hashlib.sha256(text.strip().encode()).hexdigest()


def fix_yml(text: str) -> tuple[str, bool]:
    """application.yml with `filepath:` pointing at the file on the volume. -> (text, changed)."""
    m = FILEPATH.search(text or "")
    if not m:
        raise PmsError("application.yml of the PMS has no `filepath:` line")
    if m.group(2).strip("'\"") == CONF_PATH:
        return text, False
    return text[:m.start()] + m.group(1) + CONF_PATH + text[m.end():], True


def ric_key(name: str) -> str:
    """A RIC's name for comparing: the RIC agent's former default `nearrt-ric-m[-<server>]` (2026-11-27 renamed
    `tossi-nrt-ric[-<server>]`) is the same RIC, so a choice made under either name holds with an old or a new RIC agent."""
    return re.sub(r"^nearrt-ric-m(?=$|-)", "tossi-nrt-ric", str(name or ""))


def chosen_rics(st: dict) -> list[str]:
    """The Near-RT RICs this SMO controls over A1, as the operator chose them. An SMO from before the choice existed keeps
    the RICs its PMS already had (nothing that runs is dropped by an upgrade)."""
    v = st.get("a1_rics")
    return list(v) if isinstance(v, list) else list(st.get("pms_managed") or [])


def entries_from(doc, own_uid: str) -> tuple[list[dict], list[str]]:
    """The agent's PMS entries from the RIC agent's registration, and what was left out (with the reason)."""
    out, left = [], []
    rics = doc.get("rics") if isinstance(doc, dict) else None
    if not isinstance(rics, list):
        raise PmsError("the RIC agent's answer has no list `rics`")
    for r in rics:
        if not isinstance(r, dict):
            continue
        name = r.get("name")
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            left.append(f"{name!r}: not a valid name")
            continue
        if not r.get("available"):
            left.append(f"{name}: not available")
            continue
        a1 = r.get("a1") or {}
        same = bool(own_uid) and r.get("cluster_uid") == own_uid
        url = (a1.get("in_cluster_url") if same else a1.get("external_url")) or ""
        if not url and same:
            url = a1.get("external_url") or ""
        if not re.match(r"^https?://\S+$", url):
            left.append(f"{name}: no usable A1 address")
            continue
        ids = r.get("managed_element_ids")
        out.append({"name": name, "baseUrl": url, "managedElementIds": [x for x in ids if isinstance(x, str)] if isinstance(ids, list) else [],
                    "customAdapterClass": a1.get("adapter_class") or ADAPTER})
    return out, left


def merge(base: dict, entries: list[dict]) -> tuple[dict, list[str], list[str]]:
    """BASE + the agent's entries. -> (config, the names the agent manages in it, entries left out because the chart has that name)."""
    cfg = json.loads(json.dumps(base))
    c = cfg.setdefault("config", {})
    rics = [r for r in (c.get("ric") or []) if isinstance(r, dict)]
    taken = {r.get("name") for r in rics}
    managed, conflicts = [], []
    for e in entries:
        if e["name"] in taken:
            conflicts.append(e["name"])                  # the chart's own entry of that name is never edited
            continue
        rics.append(e)
        managed.append(e["name"])
    c["ric"] = rics
    return cfg, managed, conflicts


CTRL_HOST = re.compile(r"^https?://([a-z0-9-]+)\.([a-z0-9-]+)(?:\.svc[\w.]*)?(?::\d+)?(?:/|$)")


def direct(cfg: dict, missing: set[str]) -> tuple[dict, list[str]]:
    """The RICs whose A1 controller is not installed (`missing`: controller names) reached directly over A1: their `controller`
    entry goes, and those controllers with it (the PMS reaches a RIC with no controller directly). -> (config, RICs changed)."""
    if not missing:
        return cfg, []
    cfg = json.loads(json.dumps(cfg))
    c = cfg.get("config") or {}
    changed = []
    for r in c.get("ric") or []:
        if isinstance(r, dict) and r.get("controller") in missing:
            r.pop("controller")
            changed.append(str(r.get("name")))
    if isinstance(c.get("controller"), list):
        c["controller"] = [x for x in c["controller"] if not (isinstance(x, dict) and x.get("name") in missing)]
        if not c["controller"]:
            c.pop("controller")
    return cfg, changed


def render(cfg: dict) -> str:
    return json.dumps(cfg, indent=2)


class Pms:
    """The PMS side of a Deployer `d` (its kubectl, state, clock and job log)."""

    def __init__(self, d):
        self.d = d

    # ---- reading -----------------------------------------------------------------------------------------------
    def _kget(self, what: str, name: str) -> dict:
        rc, out = self.d.sh(f"kubectl get {what} {name} -n {NS} -o json", 30)
        try:
            doc = json.loads(out)
        except ValueError:
            doc = None
        if rc != 0 or not isinstance(doc, dict) or not doc.get("metadata"):
            raise PmsError(f"{what} {name} in {NS} could not be read: the Policy Management Service is not installed here")
        return doc

    def pod(self) -> tuple[str, str]:
        """(pod, container) of the PMS, from its StatefulSet."""
        sts = self._kget("sts", STS)
        cs = (((sts.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
        if not cs or not cs[0].get("name"):
            raise PmsError("the PMS StatefulSet has no container")
        return f"{(sts.get('metadata') or {}).get('name') or STS}-0", cs[0]["name"]

    def own_uid(self) -> str:
        rc, out = self.d.sh("kubectl get ns kube-system -o jsonpath={.metadata.uid}", 20)
        return out.strip() if rc == 0 else ""

    def registration(self) -> dict | None:
        """The RIC agent's answer, or None when no RIC agent is set. Raises PmsError when it cannot be had."""
        c = self.d.cfg
        if not c.ric_url:
            return None
        try:
            return self.d.http(c.ric_url.rstrip("/") + "/api/ric/registration", c.ric_token, 5)
        except Exception as e:  # noqa: BLE001 - the RIC agent being down is reported, never fatal
            raise PmsError(f"the RIC agent could not be asked ({type(e).__name__})") from None

    # ---- the desired state -------------------------------------------------------------------------------------
    def base(self, st: dict, data_cm: dict) -> dict:
        """The chart's own configuration: from the state, else the ConfigMap's second key, else the ConfigMap as it is now."""
        if isinstance(st.get("pms_base"), dict):
            return st["pms_base"]
        data = data_cm.get("data") or {}
        text = data.get(BASE_KEY) or data.get(DATA_KEY)
        try:
            doc = json.loads(text or "")
        except ValueError:
            doc = None
        if not isinstance(doc, dict) or not isinstance((doc.get("config") or {}).get("ric"), list):
            raise PmsError(f"the PMS data ConfigMap has no configuration in {DATA_KEY}")
        return doc

    def desired(self, st: dict, data_cm: dict) -> tuple[dict, dict]:
        """-> (config, info): BASE + the RICs the RIC agent reports (the ones applied last time when it cannot be asked)."""
        base = self.base(st, data_cm)
        info: dict = {"asked": False, "error": "", "left_out": []}
        entries = st.get("pms_entries") or []
        try:
            reg = self.registration()
            if reg is not None:
                info["asked"] = True
                uid = self.own_uid() if any(isinstance(r, dict) and r.get("available") for r in reg.get("rics") or []) else ""
                entries, info["left_out"] = entries_from(reg, uid)
        except PmsError as e:
            info["error"] = str(e)                       # a RIC agent that is down changes nothing: what was applied stays
        # A1: only the Near-RT RICs the operator chose for this SMO (operator 2026-11-26: never every RIC automatically; one
        # RIC in two SMOs' PMS makes each delete the other's policies on every sync)
        chosen = {ric_key(x) for x in chosen_rics(st)}
        info["left_out"] = info["left_out"] + [f"{e['name']}: not chosen for this SMO" for e in entries if ric_key(e["name"]) not in chosen]
        entries = [e for e in entries if ric_key(e["name"]) in chosen]
        cfg, managed, conflicts = merge(base, entries)
        # the chart's RICs go through an A1 controller (SDNC); a choice without it would leave every one of them UNAVAILABLE
        cfg, info["direct"] = direct(cfg, self.missing_controllers(cfg))
        info.update(entries=entries, managed=managed, conflicts=conflicts, base=base)
        return cfg, info

    def missing_controllers(self, cfg: dict) -> set[str]:
        """The A1 controllers of the configuration whose Service is not on this cluster (read: kubectl get svc)."""
        out = set()
        for x in (cfg.get("config") or {}).get("controller") or []:
            m = CTRL_HOST.match(str((x or {}).get("baseUrl") or ""))
            if not m:
                continue
            rc, _ = self.d.sh(f"kubectl get svc {m.group(1)} -n {m.group(2)} -o name", 30)
            if rc != 0:
                out.add(str(x.get("name")))
        return out

    def pending(self) -> bool:
        """Is there anything to do now? Reads only the state and the RIC agent (no kubectl unless a RIC is reported)."""
        st = self.d.state()
        if not st.get("pms_applied") or not isinstance(st.get("pms_base"), dict):
            return True
        cfg, info = self.desired(st, {})
        return sha(render(cfg)) != st.get("pms_applied")

    # ---- writing -----------------------------------------------------------------------------------------------
    def _patch_cm(self, name: str, data: dict) -> None:
        body = json.dumps({"data": data})
        rc, out = self.d.sh(f"kubectl patch cm {name} -n {NS} --type merge -p {shlex.quote(body)}", 60)
        if rc != 0:
            raise PmsError(f"ConfigMap {name} could not be changed: {out.strip().splitlines()[-1][:160] if out.strip() else rc}")

    def _write_file(self, pod: str, cont: str, text: str) -> None:
        """The file on the PMS pod, written through the target's runner (the text goes as base64 inside the command, so nothing local is
        read by a command that runs on another server)."""
        b64 = base64.b64encode(text.encode()).decode()
        rc, out = self.d.sh(f"printf %s {b64} | base64 -d | kubectl exec -i -n {NS} {shlex.quote(pod)} -c {shlex.quote(cont)} -- sh -c "
                            f"{shlex.quote('cat > ' + CONF_PATH)}", 60)
        if rc != 0:
            raise PmsError(f"the configuration could not be written to the PMS pod {pod}: {out.strip().splitlines()[-1][:160] if out.strip() else rc}")

    def _read_file(self, pod: str, cont: str) -> str:
        rc, out = self.d.sh(f"kubectl exec -n {NS} {shlex.quote(pod)} -c {shlex.quote(cont)} -- cat {CONF_PATH}", 30)
        return out if rc == 0 else ""

    def _pod_state(self, pod: str) -> tuple[str, bool]:
        rc, out = self.d.sh(f"kubectl get pod {shlex.quote(pod)} -n {NS} -o json", 30)
        try:
            p = json.loads(out)
        except ValueError:
            return "", False
        st = p.get("status") or {}
        cs = st.get("containerStatuses") or []
        return (p.get("metadata") or {}).get("uid", ""), st.get("phase") == "Running" and bool(cs) and all(c.get("ready") for c in cs)

    def _restart(self, pod: str, log) -> None:
        old, _ = self._pod_state(pod)
        rc, out = self.d.sh(f"kubectl delete pod {shlex.quote(pod)} -n {NS} --wait=false", 60)
        if rc != 0:
            raise PmsError(f"the PMS pod could not be restarted: {out.strip()[-160:]}")
        end = self.d.clock() + self.d.cfg.pms_wait_s
        while True:
            uid, ready = self._pod_state(pod)
            if ready and uid != old:
                log("the PMS pod is back and ready")
                return
            if self.d.clock() >= end:
                raise PmsError(f"the PMS pod was not ready {self.d.cfg.pms_wait_s // 60} min after its restart")
            self.d.sleep(min(5, max(self.d.cfg.poll_s, 1)))

    # ---- the sync ----------------------------------------------------------------------------------------------
    def sync(self, log=lambda s: None, step=lambda s: None, force: bool = False) -> dict:
        """-> the record kept in the state under `pms`. Raises ValueError when this agent installed no SMO here; any other
        failure is in the record (ok false, error)."""
        d = self.d
        st = d.state()
        if not st.get("installed"):
            raise ValueError("this agent installed no SMO here (it never changes one it did not install)")
        rec = {"synced_at": d.clock(), "ok": False, "error": "", "managed": [], "rics": [], "restarted": False, "left_out": [], "conflicts": []}
        try:
            step("Read the PMS configuration")
            data_cm = self._kget("cm", DATA_CM)
            app_cm = self._kget("cm", APP_CM)
            pod, cont = self.pod()
            cfg, info = self.desired(st, data_cm)
            text = render(cfg)
            applied = sha(text) == st.get("pms_applied")
            yml, ymlchanged = fix_yml((app_cm.get("data") or {}).get(YML_KEY, ""))
            rec.update(managed=info["managed"], left_out=info["left_out"], conflicts=info["conflicts"],
                       rics=[{"name": e["name"], "base_url": e["baseUrl"], "state": "configured"} for e in info["entries"] if e["name"] in info["managed"]])
            if info.get("direct"):
                log(f"the A1 controller of {', '.join(info['direct'])} is not installed with this choice: they are reached directly over A1")
            if info["error"]:
                rec["error"] = info["error"]
                log(f"!! {info['error']}: the RICs applied last time stay")
            # what is kept before anything is changed: the chart's own copy
            keep = {"pms_base": info["base"]}
            if not ymlchanged and applied and not force:
                log("the PMS configuration is already as wanted: nothing to do")
                d._set(**keep, pms=rec | {"ok": not info["error"]}, pms_synced_at=d.clock())
                rec["ok"] = not info["error"]
                return rec
            step("Write the PMS configuration")
            data = {DATA_KEY: text}
            if BASE_KEY not in (data_cm.get("data") or {}):
                data[BASE_KEY] = render(info["base"])
            if (data_cm.get("data") or {}).get(DATA_KEY, "").strip() != text.strip() or BASE_KEY in data:
                self._patch_cm(DATA_CM, data)
                log(f"the data ConfigMap holds {len(info['managed'])} RIC(s) of the agent next to the chart's own")
            self._write_file(pod, cont, text)
            log(f"the file {CONF_PATH} on {pod} holds the same")
            if ymlchanged:
                self._patch_cm(APP_CM, {YML_KEY: yml})
                log(f"application.yml now reads the file on the volume ({CONF_PATH})")
                step("Restart the PMS once")
                self._restart(pod, log)
                rec["restarted"] = True
                # the volume of the new pod: written again, so that nothing depends on what the init container did
                pod, cont = self.pod()
                self._write_file(pod, cont, text)
            step("Check the PMS configuration")
            if sha(self._read_file(pod, cont)) != sha(text):
                self._write_file(pod, cont, text)            # once more: the file on the pod must be what was meant
                if sha(self._read_file(pod, cont)) != sha(text):
                    raise PmsError("the file on the PMS pod is not what was written")
            rec["ok"] = not info["error"]
            d._set(pms_base=info["base"], pms_entries=info["entries"], pms_managed=info["managed"], pms_applied=sha(text), pms=rec,
                   pms_synced_at=d.clock())
            log("the PMS configuration is in place" + (f" ({', '.join(info['managed'])})" if info["managed"] else " (no RIC of the agent)"))
        except PmsError as e:
            rec["error"] = str(e)
            log(f"!! {e}")
            d._set(pms=rec, pms_synced_at=d.clock())
        return rec

    # ---- reading it back ---------------------------------------------------------------------------------------
    def live(self) -> tuple[list | None, str]:
        """The RICs as the PMS itself reports them (its own REST API through its NodePort), or (None, why)."""
        d = self.d
        try:
            rc, out = d.sh("kubectl get svc -A -o json", 60)
            rc2, nodes = d.sh("kubectl get nodes -o json", 60)
            port = ""
            for s in json.loads(out).get("items") or []:
                md, sp = s.get("metadata") or {}, s.get("spec") or {}
                if md.get("namespace") == NS and md.get("name") == STS:
                    port = next((p.get("nodePort") for p in sp.get("ports") or [] if p.get("nodePort")), "")
            ips = [a["address"] for n in json.loads(nodes).get("items") or [] for a in (n.get("status") or {}).get("addresses") or []
                   if a.get("type") == "InternalIP"]
            if not port or not ips:
                return None, "the PMS NodePort or the node address was not found"
            # asked on the target itself: a NodePort answers on the node's address, which the agent's own server may not reach
            rc3, body = d.sh(f"curl -s -m 5 http://{ips[0]}:{port}/a1-policy/v2/rics", 15)
            if rc3 != 0:
                return None, "the PMS could not be asked (no answer from its NodePort)"
            doc = json.loads(body)
            return [{"ric_id": r.get("ric_id"), "state": r.get("state"), "policytype_ids": r.get("policytype_ids") or []}
                    for r in doc.get("rics") or []], ""
        except Exception as e:  # noqa: BLE001 - the page shows what it has
            return None, f"the PMS could not be asked ({type(e).__name__})"
