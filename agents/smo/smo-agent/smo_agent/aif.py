# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""AIF, the agent identity gateway UNMS's agents call their tools through, on the SMO's server's Kubernetes: AIF's own
deploy (its deploy/ folder: `make install`, an Ansible play with its Helm chart, as TOSSI-CORE installs itself), given
the settings that tie it to UNMS. Nothing of it runs in Docker any more (operator 2026-12-10: everything else runs in
Kubernetes; AIF and UNMS move there too).

The wiring, both ways (AIF's Keycloak, identity service and gateway use the node's network, as UNMS does):
  gateway -> UNMS   https://host.docker.internal:<tool port> (127.0.0.1 in the gateway pod), trusting UNMS's own server
                    certificate (unms-tool-tls/server.crt, handed to the chart as gateway.downstream_ca_file)
  UNMS -> gateway   UNMS accepts the gateway's client certificate (CN system-provisioner) issued by AIF's security CA
                    (<DATA>/organizations/fabric-ca/securityorg/ca-cert.pem, made by the chart's setup Job)
Every AIF pod runs on UNMS's node: they share its data folder, and the host-side tools (make provision) reach them there.

  SOURCE              where the AIF source comes from: a folder on this agent's host or a git URL (TOSSI_AIF_SOURCE)
  definitions(dir)    the UNMS agents' manifests in a source tree (agents/*.yaml, the template excluded)
  settings(...)       the deploy's settings for this server (vars on top of deploy/vars/aif.yml)
  steps(...)          the shell steps on the server, in order: (title, command)
  shim_cmd(...)       the command that writes <home>/.tossi-bin/make: what UNMS's `make validate-agents` and `make provision-reprovision` reach this agent through
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import shlex
from pathlib import Path

HOME = os.environ.get("TOSSI_AIF_HOME", "/var/lib/tossi-aif/AgentIdentityFabric")      # where AIF lives on the SMO's server (the UNMS chart mounts it)
# the AIF source: for now the TOSSI-Foundation copy on this agent's host; a git URL once it is published
SOURCE = os.environ.get("TOSSI_AIF_SOURCE", "")
# KC_URL_MGMT: Keycloak's management port, as AIF's Kubernetes deploy set it (deploy/vars/aif.yml keycloak.management_port;
# 9000, compose's, when the file names none). AIF's scripts read it; they run in AIF's folder (live 12-10: :9000 hardcoded)
KC_MGMT = ('KC_URL_MGMT="http://localhost:$(sed -n "/^keycloak:/,/^[^ ]/s/^  management_port: *\\([0-9][0-9]*\\).*/\\1/p" '
           'deploy/vars/aif.yml 2>/dev/null | head -1 | grep . || echo 9000)"')
GO = 'PATH="/usr/local/go/bin:$PATH" ' + KC_MGMT
TO_UNMS = " && chown -R 1000:1000 agents/provisioned"
WAIT_ID = "timeout 180 bash -c 'until (exec 3<>/dev/tcp/127.0.0.1/8082) 2>/dev/null; do sleep 2; done' && sleep 5 && "
SYNC_PATH = "/api/smo/aif/sync"
SYNC_CMDS = {"validate-agents": "python3 scripts/validate-agents.py",
             "provision-reprovision": f"{GO} make provision-reprovision ARGS=--yes </dev/null{TO_UNMS}"}
SHIM = """#!/usr/bin/env node
const http = require("http");
const fs = require("fs");
const path = require("path");
const target = process.argv[2];
if (target !== "validate-agents" && target !== "provision-reprovision") {
  console.error("only validate-agents and provision-reprovision run here");
  process.exit(2);
}
const token = fs.readFileSync(path.join(__dirname, "token"), "utf8").trim();
const url = new URL(process.env.TOSSI_AIF_SYNC_URL || "http://127.0.0.1:8097/api/smo/aif/sync");
const body = JSON.stringify({ target });
const req = http.request(url, { method: "POST", timeout: 650000, headers: {
  "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body), Authorization: "Bearer " + token } }, (res) => {
  let data = "";
  res.on("data", (c) => (data += c));
  res.on("end", () => {
    if (res.statusCode !== 200) {
      console.error(data);
      process.exit(1);
    }
    const r = JSON.parse(data);
    process.stdout.write(r.output || "", () => process.exit(r.rc));
  });
});
req.on("timeout", () => req.destroy(new Error("timed out")));
req.on("error", (e) => {
  console.error(e.message);
  process.exit(1);
});
req.end(body);
"""


def sync_token(state_dir: Path) -> str:
    env = os.environ.get("TOSSI_SMO_AIF_SYNC_TOKEN", "").strip()
    f = Path(state_dir) / "aif-sync-token"
    if env:
        return env
    if not f.is_file():
        f.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as w:
            w.write(secrets.token_urlsafe(32))
    return f.read_text().strip()


def shim_cmd(home: str, token: str, uid: int = 1000) -> str:
    d = shlex.quote(f"{home}/.tossi-bin")
    put = lambda name, text, mode: (f"printf %s {shlex.quote(base64.b64encode(text.encode()).decode())} | base64 -d > {d}/{name} && "
                                    f"chmod {mode} {d}/{name}")
    return (f"mkdir -p {d} && {put('make', SHIM, '755')} && {put('token', token, '600')} && chmod 755 {d} && "
            f"chown -R {uid}:{uid} {d}")


def definitions(src: str) -> list[str]:
    """The agent manifests in an AIF source tree: agents/*.yaml but the template."""
    d = Path(src) / "agents"
    return sorted(p.name for p in d.glob("*.yaml") if p.name != "_template.yaml") if d.is_dir() else []


def tls_cmd(home: str = HOME) -> str:
    """UNMS's tool-server certificate (self-signed, for host.docker.internal and localhost; the gateway trusts this very
    certificate), made once and kept."""
    d = shlex.quote(f"{home}/unms-tool-tls")
    return (f"mkdir -p {d} && [ -s {d}/server.crt ] || openssl req -x509 -newkey rsa:3072 -nodes -days 3650 "
            f"-subj /CN=unms-tool-server -addext subjectAltName=DNS:host.docker.internal,DNS:localhost,IP:127.0.0.1 "
            f"-keyout {d}/server.key -out {d}/server.crt 2>&1 | tail -2; chmod 644 {d}/server.crt; chmod 640 {d}/server.key; "
            f"chown 1000:1000 {d}/server.key")


# --- on Kubernetes --------------------------------------------------------------------------------------------------
NS = RELEASE = "tossi-aif"
DATA = "/var/lib/tossi-aif/data"                  # the chart's data folder on the node (identities, ledger, Keycloak)
DEPLOY = "/var/lib/tossi-aif/deploy"              # the deploy's work folder (its role puts the chart and values there)
VARS = f"{DEPLOY}/tossi-vars.yml"                 # this agent's settings for it, kept for the fixes that run it again
PLAY = "ANSIBLE_NOCOLOR=1 ansible-playbook -i inventory.ini aif.yml"
FABRIC = ("ca-securityorg", "ca-businessorg", "ca-auditorg", "orderer", "peer0-securityorg", "peer0-businessorg", "peer0-auditorg")
CHAINCODE = ("cc-agentregistry", "cc-delegationchain", "cc-revocationmgr")
SERVICES = ("keycloak", "identity-service", "gateway", "mcp-demo")
GROUP = {**{n: "fabric" for n in FABRIC}, **{n: "chaincode" for n in CHAINCODE}, **{n: "service" for n in SERVICES}}
SUDO = 'S=""; [ "$(id -u)" = 0 ] || S="sudo -n"; '


def settings(tool_port: int, node: str, home: str = HOME, remove_data: bool = False) -> str:
    """The deploy's settings for this server, on top of its deploy/vars/aif.yml (JSON is YAML for ansible-playbook -e @file).
    @KUBECONFIG@ is filled in on the server (settings_cmd): the kubeconfig kubectl uses there."""
    return json.dumps({
        "k8s": {"install": False, "kubeconfig": "@KUBECONFIG@", "become": False, "namespace": NS, "release": RELEASE,
                "pod_cidr": "10.244.0.0/16"},
        "node": node,
        "data_dir": DATA,
        "gateway": {"downstream_ca_file": f"{home}/unms-tool-tls/server.crt",
                    "env": {"DOWNSTREAM_URL": f"https://host.docker.internal:{tool_port}", "TOOL_ROUTES_PATH": "",
                            "HLF_CACHE_TTL": "25s"}},
        "remove": {"data": bool(remove_data)},
    }, indent=1) + "\n"


def settings_cmd(text: str, path: str = VARS) -> str:
    b64 = base64.b64encode(text.encode()).decode()
    f, d = shlex.quote(path), shlex.quote(os.path.dirname(path))
    return (f'KC="${{KUBECONFIG:-$HOME/.kube/config}}"; [ -r "$KC" ] || KC=/etc/kubernetes/admin.conf; '
            f"mkdir -p {d} && printf %s {b64} | base64 -d | sed \"s#@KUBECONFIG@#$KC#\" > {f} && chmod 600 {f}")


def play(home: str, tags: str) -> str:
    return f"cd {shlex.quote(home)}/deploy && {PLAY} --tags {tags} -e @{VARS} </dev/null"


# Go, for `make provision` (scripts/provision.sh runs the provisioning tool with go run on this server), at the version its
# go.mod asks for, from go.dev as AIF's own prerequisite script installs it; jq and curl, which that script also needs
GO_CMD = (SUDO + 'need=$(sed -n "s/^go \\([0-9][0-9.]*\\).*/\\1/p" cmd/provision-agents/go.mod | head -1); '
          '[ -n "$need" ] || { echo "cmd/provision-agents/go.mod names no Go version"; exit 1; }; '
          'have=$(/usr/local/go/bin/go env GOVERSION 2>/dev/null | sed "s/^go//"); '
          'if [ -z "$have" ] || [ "$(printf "%s\\n%s\\n" "$need" "$have" | sort -V | head -1)" != "$need" ]; then '
          'case "$(uname -m)" in x86_64) a=amd64;; aarch64) a=arm64;; *) echo "no Go build for $(uname -m)"; exit 1;; esac; '
          'v=$need; case "$v" in *.*.*) ;; *) v=$v.0;; esac; '
          'curl -fsSL --retry 3 -o /tmp/tossi-go.tgz "https://go.dev/dl/go$v.linux-$a.tar.gz" && '
          '$S rm -rf /usr/local/go && $S tar -C /usr/local -xzf /tmp/tossi-go.tgz && rm -f /tmp/tossi-go.tgz || exit 1; fi; '
          'for t in jq curl; do command -v $t >/dev/null 2>&1 || $S env DEBIAN_FRONTEND=noninteractive apt-get install -y $t >/dev/null 2>&1 || '
          '{ echo "$t is missing and could not be installed"; exit 1; }; done; /usr/local/go/bin/go version')

# Ansible, which AIF's deploy is: the TOSSI install brings it to the platform's server; another SMO server gets Ubuntu's
ANSIBLE_CMD = (SUDO + "command -v ansible-playbook >/dev/null 2>&1 || $S env DEBIAN_FRONTEND=noninteractive apt-get install -y ansible-core "
               ">/dev/null 2>&1 || { echo 'ansible-playbook is missing and could not be installed'; exit 1; }; "
               "command -v helm >/dev/null 2>&1 || { echo 'helm is missing on this server'; exit 1; }; ansible-playbook --version | head -1")


def steps(home: str = HOME, tool_port: int = 8181, node: str = "") -> list[tuple[str, str]]:
    """The AIF install on the server, after its source is in `home`. Nothing waits for a terminal."""
    h = shlex.quote(home)
    return [
        ("Ansible and Helm (AIF's own deploy runs with them)", ANSIBLE_CMD),
        ("Go, jq and curl (for the agents' identities)", f"cd {h} && {GO_CMD}"),
        ("UNMS's tool-server certificate", tls_cmd(home)),
        ("its settings for this server (the node, the gateway -> UNMS link)", settings_cmd(settings(tool_port, node, home))),
        ("on Kubernetes: checks, chart (Fabric, chaincode, Keycloak, identity service, gateway), health", play(home, "install")),
        ("the UNMS agents' identities", f"cd {h} && {WAIT_ID}{GO} make provision ARGS=--yes </dev/null{TO_UNMS}"),
    ]


# --include=dev: the UNMS image sets NODE_ENV=production, and npm then leaves out devDependencies, TypeScript among
# them: the build stopped at `tsc: not found` (live 12-10)
def sdk_step(home: str = HOME, node: str = "", image: str = "") -> tuple[str, str]:
    """AIF's TypeScript SDK, which UNMS loads from <home>/sdk/typescript/dist, built in a pod of UNMS's own image (Node 22,
    npm; uid 1000 as UNMS) on UNMS's node: nothing is built with Docker on the server."""
    sdk = f"{home}/sdk/typescript"
    spec = {"restartPolicy": "Never", "securityContext": {"runAsUser": 1000, "runAsGroup": 1000},
            "containers": [{"name": "sdk", "image": image, "workingDir": "/w", "env": [{"name": "HOME", "value": "/tmp"}],
                            "command": ["sh", "-c", "npm ci --include=dev --no-audit --no-fund && npm run build"],
                            "volumeMounts": [{"name": "w", "mountPath": "/w"}]}],
            "volumes": [{"name": "w", "hostPath": {"path": sdk, "type": "Directory"}}]}
    if node:
        spec["nodeSelector"] = {"kubernetes.io/hostname": node}
    over = json.dumps({"apiVersion": "v1", "spec": spec})
    return ("the SDK UNMS signs with (built in a pod)",
            f"{SUDO}$S chown -R 1000:1000 {shlex.quote(sdk)} && kubectl -n {NS} delete pod aif-sdk-build --ignore-not-found >/dev/null && "
            f"kubectl -n {NS} run aif-sdk-build --rm -i --restart=Never --pod-running-timeout=10m --image={shlex.quote(image)} "
            f"--overrides={shlex.quote(over)} </dev/null")


def down_steps(home: str = HOME) -> list[tuple[str, str]]:
    """AIF removed from the server: its release, namespace and data folder (identities and ledger); the folder is kept."""
    return [("its settings for the removal", settings_cmd(settings(8181, "", home, remove_data=True))),
            ("removed from Kubernetes, with its data folder", play(home, "remove"))]


def rollout(names: tuple) -> str:
    deps = " ".join(f"deployment/{n}" for n in names)
    return (f"kubectl -n {NS} rollout restart {deps} && "
            + " && ".join(f"kubectl -n {NS} rollout status deployment/{n} --timeout=600s" for n in names))


def restart_steps(home: str = HOME) -> list[tuple[str, str]]:
    return [("the Fabric network (CAs, orderer, peers)", rollout(FABRIC)),
            ("the chaincode", rollout(CHAINCODE)),
            ("Keycloak, identity service, gateway", rollout(("keycloak", "identity-service", "gateway")))]


def start_steps(home: str = HOME) -> list[tuple[str, str]]:
    """AIF's pods back: its deploy run again with the settings it was installed with (it changes only what differs),
    then every pod restarted in order."""
    return [("its deploy again (what differs from the release is put back)", play(home, "install"))] + restart_steps(home)


PODS_CMD = f"kubectl -n {NS} get pods -o json 2>/dev/null"


def pods(out: str, now: float | None = None) -> list[dict]:
    """AIF's pods as the NMS shows them: one row per workload (its newest pod), name, state, status, group."""
    import calendar
    import time as _t
    try:
        items = json.loads(out).get("items", []) if out.strip().startswith("{") else []
    except ValueError:
        return []
    now = _t.time() if now is None else now
    best: dict = {}
    for p in items:
        app = ((p.get("metadata") or {}).get("labels") or {}).get("app", "")
        if app not in GROUP or (p.get("metadata") or {}).get("deletionTimestamp"):
            continue
        if app not in best or p["metadata"].get("creationTimestamp", "") > best[app]["metadata"].get("creationTimestamp", ""):
            best[app] = p
    rows = []
    for app in [n for n in GROUP if n in best]:
        p = best[app]
        st = p.get("status") or {}
        cs = st.get("containerStatuses") or []
        ready = bool(cs) and all(c.get("ready") for c in cs)
        why = next(((c.get("state") or {}).get("waiting", {}).get("reason") for c in cs if (c.get("state") or {}).get("waiting")), "")
        try:
            up = int(now - calendar.timegm(_t.strptime(st.get("startTime", ""), "%Y-%m-%dT%H:%M:%SZ")))
        except ValueError:
            up = -1
        age = "" if up < 0 else (f"{up // 86400} days" if up >= 172800 else f"{up // 3600} hours" if up >= 7200 else f"{max(1, up // 60)} minutes")
        restarts = sum(int(c.get("restartCount", 0)) for c in cs)
        rows.append({"name": app, "group": GROUP[app], "state": "running" if ready else (why or st.get("phase", "Pending")).lower(),
                     "status": (f"Up {age}" if ready else (why or st.get("phase", "Pending"))) + (f", {restarts} restarts" if restarts else "")})
    return rows
