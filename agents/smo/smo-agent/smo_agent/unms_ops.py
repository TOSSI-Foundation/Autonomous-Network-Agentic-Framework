# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""UNMS (+ AIF) on the SMO's server, as jobs of this agent: install, look, remove. Every command runs on that server
through the job's runner (here or over SSH), like the SMO's own deploy.

  put_tree(sh, local, remote)   a folder of this agent's host onto the server (a tar, sent in base64 pieces: no scp, the
                                same on this host and over SSH)
  install(job, run, sh, ...)    AIF first when its box is on (aif.steps), then the UNMS Secret and chart
  look(sh, address)             what runs: the UNMS Deployment, AIF's containers, the portal's address
  remove(job, run, aif_too)     the UNMS release and namespace (its data folder on the node is kept); AIF when asked
"""
from __future__ import annotations

import base64
import re
import io
import json
import shlex
import tarfile
import time
from pathlib import Path

from . import aif, unms, unms_view

CHUNK = 96 * 1024                       # base64 characters per command: one command-line argument may be at most 128 KB (MAX_ARG_STRLEN)
CHART_DIR = "/var/lib/tossi/smo-agent/charts/tossi-unms"


def tar_b64(local: Path) -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for p in sorted(local.rglob("*")):
            rel = p.relative_to(local)
            skip = any(part in (".git", "__pycache__", "node_modules") for part in rel.parts) or rel.parts[:2] == ("agents", "provisioned")
            if p.is_file() and not skip:
                t.add(p, arcname=str(rel))
    return base64.b64encode(buf.getvalue()).decode()


def put_tree(sh, local: Path, remote: str) -> None:
    """Copy `local` onto the server at `remote` (its files replaced, others kept). Raises ValueError on a failure."""
    data, r = tar_b64(local), shlex.quote(remote)
    tmp = shlex.quote(f"{remote}.b64")
    rc, out = sh(f"mkdir -p {r} && : > {tmp}", 30)
    for i in range(0, len(data), CHUNK):
        if rc == 0:
            rc, out = sh(f"printf %s {data[i:i + CHUNK]} >> {tmp}", 60)
    if rc == 0:
        rc, out = sh(f"base64 -d {tmp} | tar -xzf - -C {r} && rm -f {tmp}", 300)
    if rc:
        raise ValueError(f"{local} could not be put at {remote} on the server: {out.strip()[-200:]}")


def node_of(sh, address: str) -> tuple[str, str]:
    """The Kubernetes node of the SMO's server and its address: the node with `address`, else the first Ready one."""
    rc, out = sh("kubectl get nodes -o json", 60)
    nodes = json.loads(out).get("items", []) if rc == 0 and out.strip() else []
    def ips(n):
        return [a["address"] for a in n.get("status", {}).get("addresses", []) if a.get("type") == "InternalIP"]
    ready = [n for n in nodes if any(c.get("type") == "Ready" and c.get("status") == "True" for c in n.get("status", {}).get("conditions", []))]
    pick = next((n for n in ready if address in ips(n)), None) or (ready[0] if ready else None)
    if not pick:
        raise ValueError("no Ready Kubernetes node on the SMO's server")
    return pick["metadata"]["name"], (address if address in ips(pick) else (ips(pick) or [""])[0])


DEFAULT_OWNER = "unms-operator@tossi.local"
OWNER = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}")



# ---- UNMS on another server than the SMO's (operator 2026-11-26) -------------------------------------------------------------
# UNMS reads the SMO's pods through Kubernetes and its APIs over HTTP. Next to the SMO it uses its own cluster; on another server it
# gets a kubeconfig for the SMO's cluster (an account there with exactly the rights the chart gives UNMS in its own cluster, made
# from the chart's own rbac.yaml) and the SMO's public addresses (the Non-RT RIC gateway, which also answers for PMS and ICS).
ACCESS = "tossi-unms-access"                   # the account on the SMO's cluster
SMO_SECRET = "tossi-unms-smo"                  # the kubeconfig, on UNMS's cluster
GATEWAY_PORT = 30093


def public_server(server: str, address: str) -> str:
    """The SMO cluster's API address as another server reaches it: a loopback address (RKE2, K3s) becomes the SMO's own."""
    m = re.match(r"^(https?://)(\[[^\]]+\]|[^:/]+)(.*)$", server or "")
    if not m:
        return server
    host = m.group(2).strip("[]")
    if host in ("127.0.0.1", "localhost", "::1") and address:
        return f"{m.group(1)}{address}{m.group(3)}"
    return server


def kubeconfig_text(server: str, ca_b64: str, token: str) -> str:
    """A kubeconfig for UNMS's account on the SMO's cluster (it holds a token: never written to a log)."""
    return json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": "smo",
                       "clusters": [{"name": "smo", "cluster": {"server": server, "certificate-authority-data": ca_b64}}],
                       "users": [{"name": ACCESS, "user": {"token": token}}],
                       "contexts": [{"name": "smo", "context": {"cluster": "smo", "user": ACCESS}}]})


def smo_access(job, sh, smo_address: str, tries: int = 15, pause=None) -> str:
    """On the SMO's server (`sh` runs there): UNMS's account and its token. -> the kubeconfig text. Raises ValueError."""
    import time
    pause = pause or time.sleep
    job.step("UNMS's access to the SMO's cluster (the same rights UNMS has next to an SMO)")
    put_tree(sh, unms.CHART, CHART_DIR)
    ns, q = unms.NAMESPACE, shlex.quote
    rc, out = sh(f"kubectl get ns {ns} >/dev/null 2>&1 || kubectl create ns {ns}; helm template {ACCESS} {q(CHART_DIR)} -n {ns} "
                 f"--show-only templates/rbac.yaml | kubectl apply -f -", 120)
    if rc:
        raise ValueError(f"the account on the SMO's cluster could not be made: {out.strip()[-200:]}")
    tok = {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token",
           "metadata": {"name": f"{ACCESS}-token", "namespace": ns, "annotations": {"kubernetes.io/service-account.name": ACCESS}}}
    rc, out = sh(f"printf %s {q(base64.b64encode(json.dumps(tok).encode()).decode())} | base64 -d | kubectl apply -f -", 60)
    if rc:
        raise ValueError(f"the account's token could not be made: {out.strip()[-200:]}")
    data = {}
    for _ in range(tries):                         # Kubernetes fills the token in a moment after the Secret is made
        rc, out = sh(f"kubectl -n {ns} get secret {ACCESS}-token -o json", 30)
        data = (json.loads(out).get("data") or {}) if rc == 0 and out.strip().startswith("{") else {}
        if data.get("token") and data.get("ca.crt"):
            break
        pause(2)
    if not (data.get("token") and data.get("ca.crt")):
        raise ValueError("the SMO's cluster gave UNMS's account no token")
    rc, server = sh("kubectl config view --minify --raw -o jsonpath='{.clusters[0].cluster.server}'", 30)
    if rc or not server.strip():
        raise ValueError("the SMO cluster's API address is unknown")
    return kubeconfig_text(public_server(server.strip(), smo_address), data["ca.crt"], base64.b64decode(data["token"]).decode())


def remove_access(sh) -> None:
    """On the SMO's server: UNMS's account there and its token (the namespace stays when something else is in it)."""
    ns, q = unms.NAMESPACE, shlex.quote
    sh(f"helm template {ACCESS} {q(CHART_DIR)} -n {ns} --show-only templates/rbac.yaml 2>/dev/null | kubectl delete --ignore-not-found -f -; "
       f"kubectl -n {ns} delete secret {ACCESS}-token --ignore-not-found", 120)

def install(job, run, sh, address: str, admin_password: str, with_aif: bool, aif_source: str, owner: str = "",
            remote: dict | None = None, pre: list | None = None) -> bool:
    """`remote` {kubeconfig, address}: the SMO is on another server (smo_access made the kubeconfig there)."""
    owner = (owner or "").strip() or DEFAULT_OWNER    # optional in the NMS: AIF still records an owner for every agent
    if with_aif and not OWNER.fullmatch(owner):
        job.log("!! AIF: the owner of UNMS's agents must be an email address (or left empty for the default)")
        return False
    if with_aif:
        src = Path(aif_source) if aif_source else None
        if not src or not src.is_dir():
            job.log(f"!! AIF: no AIF source folder on this agent's host ({aif_source or 'TOSSI_AIF_SOURCE not set'}); "
                    "set TOSSI_AIF_SOURCE, or deploy UNMS with AIF off")
            return False
        defs = aif.definitions(str(src))
        if not defs:
            job.log(f"!! AIF: {src}/agents has none of the UNMS agents' definitions (agents/*.yaml): without them AIF "
                    "gives UNMS's agents no tools. Add them there, or deploy UNMS with AIF off")
            return False
        if pre and not run_steps(job, run, pre):
            return False
        job.step(f"AIF source onto the server ({len(defs)} agent definitions: {', '.join(d[:-5] for d in defs)})")
        put_tree(sh, src, aif.HOME)
        rc, out = sh(owner_cmd(owner, [f"{aif.HOME}/agents/{d}" for d in defs]), 30)
        if rc:
            job.log(f"!! AIF: the agents' owner could not be set: {out.strip()[-200:]}")
            return False
        rc, out = sh(f"printf %s {shlex.quote(base64.b64encode(aif.override(unms.TOOL_PORT).encode()).decode())} | base64 -d "
                     f"> {shlex.quote(aif.HOME + '/' + aif.OVERRIDE)}", 30)
        if rc:
            job.log(f"!! AIF: its compose override could not be written: {out.strip()[-200:]}")
            return False
        if not run_steps(job, run, [(f"AIF: {t}", c) for t, c in aif.steps(aif.HOME, unms.TOOL_PORT) + [aif.sdk_step(aif.HOME)]], 3600):
            return False
    job.step("UNMS: its Secret (the admin's password hash and a session key; never shown)")
    rc, out = sh(f"kubectl get ns {unms.NAMESPACE} >/dev/null 2>&1 || kubectl create ns {unms.NAMESPACE}; "
                 f"kubectl -n {unms.NAMESPACE} get secret {unms.SECRET} -o json 2>/dev/null", 60)
    try:
        data = unms.secret_data(secret_of(out), admin_password)
    except ValueError as x:
        job.log(f"!! UNMS: {x}")
        return False
    rc, out = apply_secret(sh, data)
    if rc:
        job.log(f"!! UNMS: the Secret could not be applied: {out.strip()[-200:]}")
        return False
    if remote:
        job.step(f"UNMS: the SMO on {remote['address']} (its cluster's access, never shown)")
        doc = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": SMO_SECRET, "namespace": unms.NAMESPACE},
               "stringData": {"kubeconfig": remote["kubeconfig"]}}
        rc, out = sh(f"printf %s {shlex.quote(base64.b64encode(json.dumps(doc).encode()).decode())} | base64 -d | kubectl apply -f -", 60)
        if rc:
            job.log(f"!! UNMS: the SMO's access could not be stored: {out.strip()[-200:]}")
            return False
    job.step("UNMS: its chart onto the server, then installed")
    put_tree(sh, unms.CHART, CHART_DIR)
    node, ip = node_of(sh, address)
    sets = " ".join(f"--set{'-string' if v.startswith('image.tag=') else ''} {shlex.quote(v)}" for v in unms.helm_args(
        node, aif=with_aif, aif_home=aif.HOME, smo_secret=SMO_SECRET if remote else "", smo_address=(remote or {}).get("address", "")))
    rc, _ = run(job, f"helm upgrade --install {unms.RELEASE} {shlex.quote(CHART_DIR)} -n {unms.NAMESPACE} --create-namespace "
                     f"{sets} --wait --timeout 15m", 1200)
    if rc:
        return False
    job.log(f"== UNMS is up: http://{ip or node}:{unms.PORT} (sign in as admin with the password given in the NMS)"
            + ("; its agents call their tools through AIF" if with_aif else "; AIF is off: agent tool calls are not gateway-checked"))
    return True


def operators(out: str) -> list[dict]:
    rows = [e.split(":") for e in out.strip().split(",") if e]
    return [{"name": r[0], "role": r[1]} for r in rows if len(r) >= 2 and r[1] in ("admin", "viewer")]


def look(sh, address: str) -> dict:
    rc, out = sh(f"kubectl -n {unms.NAMESPACE} get deploy {unms.RELEASE} -o json 2>/dev/null", 30)
    d = json.loads(out) if rc == 0 and out.strip().startswith("{") else {}
    want = (d.get("spec") or {}).get("replicas", 0)
    ready = (d.get("status") or {}).get("readyReplicas", 0) or 0
    env = {e.get("name"): e.get("value") for c in ((d.get("spec") or {}).get("template", {}).get("spec", {}).get("containers") or [])
           for e in c.get("env") or []}
    rc, ps = sh(unms_view.DOCKER_PS, 30)
    boxes = unms_view.aif_info(unms_view.containers(ps) if rc == 0 else [], "")["containers"]
    rc_ops, ops = sh(f"kubectl -n {unms.NAMESPACE} get secret {unms.RELEASE} -o jsonpath='{{.data.OPERATORS}}' 2>/dev/null | base64 -d 2>/dev/null", 20) if d else (1, "")
    rc, ips = sh("hostname -I", 10)
    return {"installed": bool(d), "operators": operators(ops) if rc_ops == 0 else [], "ready": bool(d) and ready >= max(want, 1), "url": f"http://{address}:{unms.PORT}" if d else "",
            "aif": env.get("AIF_ENABLED") == "true", "aif_containers": sum(1 for b in boxes if b["state"] == "running"), "aif_total": len(boxes),
            "host_ips": [x for x in ips.split() if "." in x] if rc == 0 else [],
            "image": ((d.get("spec") or {}).get("template", {}).get("spec", {}).get("containers") or [{}])[0].get("image", ""),
            **look_more(sh, bool(d))}


def look_issues(sh) -> dict:
    more = look_more(sh, True)
    return {**more, "installed": more["pod"] is not None}


def look_more(sh, installed: bool) -> dict:
    pod = unms_view.pod_view(sh(f"kubectl -n {unms.NAMESPACE} get pods -o json 2>/dev/null", 30)[1]) if installed else None
    rows = unms_view.containers(sh(unms_view.DOCKER_PS, 30)[1])
    info = unms_view.aif_info(rows, sh(unms_view.EXPIRES_CMD, 30)[1])
    return {"pod": pod, "aif_info": info,
            "outside": {"unms_units": unms_view.units(sh(unms_view.UNITS_CMD, 30)[1]),
                        "aif": unms_view.outside_aif(rows, info["installed"])}}


def secret_of(out: str) -> dict:
    if not out.strip().startswith("{"):
        return {}
    return {k: base64.b64decode(v).decode() for k, v in (json.loads(out).get("data") or {}).items()}


def read_secret(sh) -> dict:
    rc, out = sh(f"kubectl -n {unms.NAMESPACE} get secret {unms.SECRET} -o json 2>/dev/null", 30)
    return secret_of(out) if rc == 0 else {}


def apply_secret(sh, data: dict) -> tuple[int, str]:
    doc = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "metadata": {"name": unms.SECRET, "namespace": unms.NAMESPACE},
           "stringData": data}
    return sh(f"printf %s {shlex.quote(base64.b64encode(json.dumps(doc).encode()).decode())} | base64 -d | kubectl apply -f -", 60)


def run_steps(job, run, steps: list, timeout: int = 900) -> bool:
    for title, cmd in steps:
        job.step(title)
        if run(job, cmd, timeout)[0]:
            job.log(f"!! stopped at: {title}")
            return False
    return True


def owner_cmd(owner: str, files: list[str]) -> str:
    return f"sed -i {shlex.quote(f's/^owner: .*/owner: {owner}/')} " + " ".join(shlex.quote(f) for f in files)


def check_admin(sh, password: str, what: str = "the admin password is not the current one") -> None:
    ops = read_secret(sh).get("OPERATORS", "")
    if ops and not unms.verify_password(unms.admin_entry(ops), password):
        raise ValueError(what)


NS_GONE = (f"if kubectl get ns {unms.NAMESPACE} >/dev/null 2>&1; then kubectl wait --for=delete ns/{unms.NAMESPACE} --timeout=300s; fi")
RESTART = [("UNMS: restarted", f"kubectl -n {unms.NAMESPACE} rollout restart deploy/{unms.RELEASE}"),
           ("UNMS: ready again", f"kubectl -n {unms.NAMESPACE} rollout status deploy/{unms.RELEASE} --timeout=300s")]
OUTSIDE_UNITS = ("unms-backend", "unms-frontend")
BACKUP_ROOT = "/var/lib/tossi-aif"
SUDO = 'S=""; [ "$(id -u)" = 0 ] || S="sudo -n"; '


SELECT = (
    "set -e; sel() { docker ps -a --filter label=com.docker.compose.project=$1 --format '{{.ID}} {{.Label \"com.docker.compose.project.working_dir\"}}' | "
    "awk -v b=\"$2\" '$2 == b || index($2, b \"/\") == 1 {print $1}'; }; "
    "C=$(sel agent-identity-fabric HOME; sel network NETDIR; docker ps -aq --filter name=dev-peer); "
    "V=$([ -z \"$C\" ] || docker inspect -f '{{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}}{{\"\\n\"}}{{end}}{{end}}' $C | sort -u); "
    "N=$([ -z \"$C\" ] || docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{\"\\n\"}}{{end}}' $C | "
    "grep -vE '^(bridge|host|none)$' | sort -u); ")


def replace_steps(home: str = "", stamp: str = "") -> list[tuple[str, str]]:
    home = home or aif.HOME
    dest = f"{BACKUP_ROOT}/backup-{stamp or time.strftime('%Y%m%d-%H%M%S')}"
    d = shlex.quote(dest)
    sel = SELECT.replace("HOME", shlex.quote(home)).replace("NETDIR", shlex.quote(home.rstrip("/") + "/network"))
    backup = (f"{sel}{SUDO}[ -z \"$C\" ] || docker stop $C >/dev/null; $S mkdir -p {d}; for v in $V; do "
              f"$S tar czf {d}/$v.tgz -C \"$(docker volume inspect -f '{{{{.Mountpoint}}}}' $v)\" . ; done")
    gone = (f"{sel}[ -z \"$C\" ] || docker rm -f $C >/dev/null; [ -z \"$V\" ] || docker volume rm -f $V >/dev/null; "
            "[ -z \"$N\" ] || docker network rm $N >/dev/null || true")
    return [(f"AIF: back up the old AIF's data to {dest}", backup),
            ("AIF: remove the old AIF (containers, volumes, networks; its folder is kept)", gone)]


def plan_install(with_aif: bool, remote: bool, replace: bool) -> int:
    n = 2 + (2 if remote else 0)
    if with_aif:
        n += 1 + len(aif.steps()) + 1 + (2 if replace else 0)
    return n


def plan_remove(aif_too: bool) -> int:
    return 1 + (len(aif.down_steps()) if aif_too else 0)


def refuse_outside(st: dict, with_aif: bool, replace: bool | None) -> None:
    out = st.get("outside") or {}
    live = next((u["name"] for u in out.get("unms_units") or [] if u.get("active")), "")
    if live:
        raise ValueError(f"UNMS installed outside the NMS is running ({live}): stop it first")
    old = out.get("aif")
    ours = (st.get("aif_info") or {}).get("installed")
    if not (with_aif and old):
        return
    if ours:
        raise ValueError(f"an AIF installed outside the NMS ({old['home']}) is on this server next to the NMS's own: remove it first")
    if replace is None:
        raise ValueError(f"an AIF installed outside the NMS is on this server ({old['home']}): use the fix for \"outside-aif\" on the "
                         "UNMS issues window to replace it first (its ledger, Keycloak users and agent delegations are replaced; "
                         "a backup of its volumes is kept)")
    if not replace:
        raise ValueError(f"an AIF installed outside the NMS is on this server ({old['home']}): deploying AIF here replaces it, so its ledger, "
                         "Keycloak users and agent delegations are replaced (a backup of its volumes is kept); confirm the replacement to go on")


def needs_replace(st: dict, with_aif: bool, replace: bool) -> bool:
    return bool(replace and with_aif and (st.get("outside") or {}).get("aif") and not (st.get("aif_info") or {}).get("installed"))


def remove(job, run, aif_too: bool) -> bool:
    job.step("UNMS: its release and namespace (its data folder on the node is kept)")
    ok = run(job, f"helm uninstall {unms.RELEASE} -n {unms.NAMESPACE} --ignore-not-found --wait --timeout 5m && "
                  f"kubectl delete ns {unms.NAMESPACE} --ignore-not-found --wait=false", 400)[0] == 0
    if aif_too:
        for title, cmd in aif.down_steps():
            job.step(f"AIF: {title}")
            ok = run(job, cmd, 900)[0] == 0 and ok
    return ok
