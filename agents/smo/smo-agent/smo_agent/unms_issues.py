# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import shlex
import time
from pathlib import Path

from . import aif, unms, unms_ops

IDS = ("outside-unms", "outside-aif", "unms-crash", "unms-pull", "aif-down", "aif-delegations", "aif-tool-cert", "aif-agent-creds", "compose-missing", "aif-source")
CRASH = ("CrashLoopBackOff", "Error")
PULL = ("ImagePullBackOff", "ErrImagePull")
SOON_S = 3 * 86400
CERT = f"{aif.HOME}/unms-tool-tls/server.crt"
PROBE = (f"command -v docker >/dev/null 2>&1; echo docker=$?; docker compose version >/dev/null 2>&1; echo compose=$?; "
         f"[ -s {shlex.quote(CERT)} ] && {{ openssl x509 -checkend 604800 -noout -in {shlex.quote(CERT)} >/dev/null 2>&1; echo cert=$?; }}; true")


def issue(id_: str, title: str, detail: str, solution: str, fixable: bool = True, confirm: str = "") -> dict:
    return {"id": id_, "title": title, "detail": detail, "solution": solution, "fixable": fixable, "confirm": confirm}


def outside_issues(st: dict) -> list[dict]:
    out, res = st.get("outside") or {}, []
    live = [u["name"] for u in out.get("unms_units") or [] if u.get("active")]
    if live:
        res.append(issue("outside-unms", "A UNMS installed outside the NMS is running",
                         f"{', '.join(live)} holds ports {unms.PORT} and {unms.TOOL_PORT}, which the NMS's UNMS needs.",
                         "Stop it and keep it off at boot (its data is kept).", True,
                         "The outside UNMS stops and stays off at boot. Its data is kept; systemctl enable --now brings it back."))
    old = out.get("aif")
    if old and not (st.get("aif_info") or {}).get("installed"):
        res.append(issue("outside-aif", "An AIF installed outside the NMS is on this server",
                         f"{old['home']}: {old['running']} of {old['total']} containers running.",
                         "Replace it with the NMS's AIF (a backup of its volumes is kept first).", True,
                         f"The old AIF's ledger, Keycloak users and agent delegations go away. A backup of its volumes is kept in "
                         f"{unms_ops.BACKUP_ROOT}/backup-<date and time>."))
    return res


def pod_issues(st: dict, sh) -> list[dict]:
    pod = st.get("pod")
    if not pod:
        return []
    res = []
    if not pod["ready"] and (pod["reason"] in CRASH or pod["restarts"] >= 3):
        res.append(issue("unms-crash", "UNMS keeps stopping", crash_log(sh, pod["reason"]),
                         "Restart UNMS and wait until it is ready."))
    if pod["reason"] in PULL:
        res.append(issue("unms-pull", "UNMS's image cannot be pulled", f"The pod {pod['name']} is in {pod['reason']}.",
                         "Delete the pod so Kubernetes pulls the image again."))
    return res


def crash_log(sh, reason: str) -> str:
    base = f"kubectl -n {unms.NAMESPACE} logs deploy/{unms.RELEASE} --tail=12 2>&1"
    out = sh(base, 30)[1]
    if not out.strip():
        out = sh(base + " --previous", 30)[1]
    return out.strip() or reason


def aif_issues(st: dict, probe: str) -> list[dict]:
    info = st.get("aif_info") or {}
    if not info.get("installed"):
        return []
    res = []
    down = [c["name"] for c in info["containers"] if c["state"] != "running" and c["group"] != "chaincode"]
    if down:
        res.append(issue("aif-down", "AIF containers are not running", ", ".join(down[:12]),
                         "Start the Fabric network, the chaincode and the AIF services again."))
    exp = info.get("expires")
    soon = min(SOON_S, info["hours"] * 900) if info.get("hours") else SOON_S
    if exp is not None and exp - time.time() < soon:
        left = "have expired" if exp < time.time() else f"expire within {max(1, round(soon / 3600))} hours"
        res.append(issue("aif-delegations", "The agents' delegations are running out",
                         f"The agents' delegations {left} (on {time.strftime('%Y-%m-%d %H:%M', time.gmtime(exp))} UTC).",
                         "Issue the agents' delegations again and restart UNMS."))
    if "cert=1" in probe:
        res.append(issue("aif-tool-cert", "UNMS's tool-server certificate expires within 7 days", CERT,
                         "Make a new certificate, restart the gateway and UNMS."))
    return res


CREDS_IN_POD = ('for e in "$AIF_HOME"/agents/provisioned/*/agent.env; do [ -r "$e" ] || { echo "bad $e"; continue; }; '
                'for p in $(sed -n "s/^AGENT_[A-Z]*_PATH=//p" "$e" | tr -d \'"\'); do [ -r "$p" ] || echo "bad $p"; done; done; echo checked')


def creds_issues(st: dict, sh) -> list[dict]:
    if not (st.get("ready") and st.get("aif") and (st.get("aif_info") or {}).get("installed")):
        return []
    out = sh(f"kubectl -n {unms.NAMESPACE} exec deploy/{unms.RELEASE} -c unms -- sh -c {shlex.quote(CREDS_IN_POD)} 2>&1", 30)[1]
    bad = [l[4:] for l in out.splitlines() if l.startswith("bad ")]
    if "checked" not in out or not bad:
        return []
    return [issue("aif-agent-creds", "UNMS cannot read its agents' AIF credentials",
                  f"{len(bad)} file(s) not readable inside the UNMS pod, e.g. {bad[0]}. Every agent tool call fails as 'the identity fabric was unreachable'.",
                  "Hand the credentials to the UNMS user and restart UNMS. If it stays, Redeploy UNMS: its chart mounts AIF at the same path as on the server.")]


def detect(st: dict, sh, source: str = "") -> list[dict]:
    probe = sh(PROBE, 30)[1]
    res = outside_issues(st) + pod_issues(st, sh) + aif_issues(st, probe) + creds_issues(st, sh)
    if "docker=1" in probe:            # no Docker at all (a Kubernetes server runs containerd alone): the Compose add-on cannot help
        res.append(issue("compose-missing", "Docker is missing", "This server has no docker command; AIF runs in Docker Compose.",
                         "Install Docker Engine beside the server's containerd (nothing Kubernetes uses is replaced), then Docker Compose v2."))
    elif "compose=" in probe and "compose=0" not in probe:
        res.append(issue("compose-missing", "Docker Compose v2 is missing", "docker compose version fails.",
                         "Install Docker Compose v2 (the NMS's own AIF steps need it)."))
    src = Path(source) if source else None
    if not src or not src.is_dir() or not aif.definitions(str(src)):
        res.append(issue("aif-source", "The AIF source is missing", f"{source or 'TOSSI_AIF_SOURCE is not set'}: no agents/*.yaml found.",
                         "Set TOSSI_AIF_SOURCE to a folder with the AIF source (its agents/*.yaml) and restart the agent.", False))
    return res


def restart_if(st: dict) -> list:
    return unms_ops.RESTART if st.get("installed") else []


def delegation_steps(st: dict) -> list[tuple[str, str]]:
    h = shlex.quote(aif.HOME)
    return [("AIF: the agents' delegations issued again", f"cd {h} && {aif.GO} make provision-reprovision ARGS=--yes </dev/null{aif.TO_UNMS}")] + restart_if(st)


def lifetime_step(days: int) -> tuple[str, str]:
    pat = shlex.quote(f"{aif.HOME}/agents/")
    sed = shlex.quote(f"s/^delegation_expires_hours: .*/delegation_expires_hours: {int(days) * 24}/")
    return (f"AIF: delegation lifetime set to {days} days",
            f"for f in {pat}*.yaml; do case \"$f\" in */_template.yaml) ;; *) sed -i {sed} \"$f\" ;; esac; done")


def fix_steps(id_: str, st: dict) -> list[tuple[str, str]]:
    if id_ == "outside-unms":
        units = " ".join(unms_ops.OUTSIDE_UNITS[::-1])
        return [("UNMS: stop the outside UNMS and keep it off at boot",
                 f"{unms_ops.SUDO}$S systemctl stop {units} && $S systemctl disable {units}")]
    if id_ == "outside-aif":
        return unms_ops.replace_steps(st["outside"]["aif"]["home"])
    if id_ == "unms-crash":
        return unms_ops.RESTART
    if id_ == "unms-pull":
        return [("UNMS: delete the pod (it is pulled again)", f"kubectl -n {unms.NAMESPACE} delete pod {st['pod']['name']} --wait=false")]
    if id_ == "aif-down":
        return [(f"AIF: {t}", c) for t, c in aif.start_steps(aif.HOME)]
    if id_ == "aif-delegations":
        return delegation_steps(st)
    if id_ == "aif-tool-cert":
        d = shlex.quote(f"{aif.HOME}/unms-tool-tls")
        return [("AIF: a new tool-server certificate", f"rm -f {d}/server.crt {d}/server.key; {aif.tls_cmd(aif.HOME)}"),
                ("AIF: the gateway uses it", f"{aif.compose_cmd(aif.HOME)} up -d --no-deps --force-recreate gateway")] + restart_if(st)
    if id_ == "aif-agent-creds":
        return [("AIF: the agents' credentials readable by UNMS", f"cd {shlex.quote(aif.HOME)} && chown -R 1000:1000 agents/provisioned")] + restart_if(st)
    if id_ == "compose-missing":
        return [("AIF: Docker Engine", aif.DOCKER), ("AIF: Docker Compose v2", aif.COMPOSE)]
    return []
