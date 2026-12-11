# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
servers.py — the servers TossiANAF manages beyond its own cluster, reached from the central agents over SSH.

The operator adds a server in the portal (name, address, SSH user, site); TossiANAF has ONE key pair whose public key the
operator puts in that server's authorized_keys — no private key ever leaves TossiANAF. From then on the infra agent:
  * discovers what runs there (host, NICs, Kubernetes, every pod / container / NF process) and classifies each workload
    (5G core control plane, UPF, CU, DU, gNB, UE, TossiANAF, other) — nothing about a site is hand-written;
  * watches the server and the wires between servers every few seconds: SSH reachable, every NIC's carrier (a pulled or
    flapping cable), loss / RTT to the other servers — the faults an edge site has.
SSH runs on the infra agent's node (its privileged host path) with one multiplexed connection per server, so a check
costs a few milliseconds. Every knob is an environment variable; nothing here knows server three or five.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import time
from TossiANAF_core.names import CORE, TAG

SSH_DIR = os.getenv("TOSSIANAF_SSH_DIR", f"/var/lib/{TAG}/ssh")
SSH_KEY = os.path.join(SSH_DIR, "id_ed25519")
CONNECT_S = int(os.getenv("TOSSIANAF_SSH_CONNECT_S", "5"))
PERSIST_S = int(os.getenv("TOSSIANAF_SSH_PERSIST_S", "300"))
_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$")
_USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")
_HOST = re.compile(r"^[A-Za-z0-9.:-]{1,253}$")


def validate(rec: dict) -> str:
    """'' if a server record is well formed, else what is wrong (checked before it is stored or used)."""
    if not _NAME.match(str(rec.get("name") or "")):
        return "name: lowercase letters, digits and '-' (e.g. 'edge-site-1')"
    if not _HOST.match(str(rec.get("address") or "")):
        return "address: an IP address or a host name"
    if not _USER.match(str(rec.get("user") or "")):
        return "user: the SSH login on that server (e.g. 'ubuntu')"
    try:
        port = int(rec.get("port") or 22)
    except (TypeError, ValueError):
        return "port: a number"
    if not 0 < port < 65536:
        return "port: 1-65535"
    return ""


def ssh_command(srv: dict, remote: str) -> str:
    """The host command that runs `remote` on the server (BatchMode: never prompts; one multiplexed connection)."""
    opts = (f"-i {SSH_KEY} -p {int(srv.get('port') or 22)} -o BatchMode=yes -o StrictHostKeyChecking=accept-new "
            f"-o UserKnownHostsFile={SSH_DIR}/known_hosts -o ConnectTimeout={CONNECT_S} -o ServerAliveInterval=2 "
            f"-o ServerAliveCountMax=2 "
            f"-o ControlMaster=auto -o ControlPath={SSH_DIR}/cm-%r@%h:%p -o ControlPersist={PERSIST_S}")
    return f"ssh {opts} {shlex.quote(srv['user'])}@{shlex.quote(srv['address'])} {shlex.quote(remote)}"


def ensure_key_command() -> str:
    """Host command: create TossiANAF's key pair once (0600, its own directory) and print the public key."""
    return (f"mkdir -p {SSH_DIR} && chmod 700 {SSH_DIR} && "
            f"([ -f {SSH_KEY} ] || ssh-keygen -q -t ed25519 -N '' -C {TAG} -f {SSH_KEY}) && cat {SSH_KEY}.pub")


def authorized_line(pubkey: str, from_ips: list[str]) -> str:
    """TossiANAF's line for a server's authorized_keys: usable only from the TossiANAF host's addresses, no forwarding."""
    ips = ",".join(ip for ip in from_ips if is_ip(ip))
    origin = f'from="{ips}",' if ips else ""          # no backslash inside an f-string: Python 3.10 hosts load this too
    return f"{origin}no-port-forwarding,no-agent-forwarding,no-X11-forwarding {pubkey.strip()}"


def install_key_command(srv: dict, line: str) -> str:
    """Host command installing TossiANAF's key on a server with its SSH password, ONCE (operator 2026-10-16: "how will any
    client know to add the key?"). The password is read from STDIN into the environment of ssh's askpass helper — never
    on a command line, never on disk beyond a 0700 helper that only prints the variable, never logged; gone on exit.
    Prints @@KEY-INSTALLED when the line is in place (added once: a second run changes nothing)."""
    body = line.split()[-2] if len(line.split()) >= 2 else line          # the key itself, to find it again
    remote = ("umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
              f"(grep -qF {shlex.quote(body)} ~/.ssh/authorized_keys || echo {shlex.quote(line)} >> ~/.ssh/authorized_keys) "
              "&& chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys && echo @@KEY-INSTALLED")
    opts = (f"-p {int(srv.get('port') or 22)} -o BatchMode=no -o PubkeyAuthentication=no "
            f"-o PreferredAuthentications=password,keyboard-interactive -o NumberOfPasswordPrompts=1 "
            f"-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile={SSH_DIR}/known_hosts -o ConnectTimeout={CONNECT_S}")
    return ("IFS= read -r TOSSIANAF_PW; export TOSSIANAF_PW; A=$(mktemp); chmod 700 $A; "
            "printf '%s\\n' '#!/bin/sh' 'printf \"%s\\n\" \"$TOSSIANAF_PW\"' > $A; "
            f"SSH_ASKPASS=$A SSH_ASKPASS_REQUIRE=force ssh {opts} {shlex.quote(srv['user'])}@{shlex.quote(srv['address'])} "
            f"{shlex.quote(remote)} </dev/null; rc=$?; rm -f $A; unset TOSSIANAF_PW; exit $rc")


def install_key_error(out: str, name: str, user: str = "") -> str:
    """A failed key install, in the operator's words (the output never holds the password: it is not echoed). ssh lists
    the methods the server accepts ("Permission denied (publickey)"): without password ones, no password can work."""
    who = f"user {user}" if user else "this user"
    m = re.search(r"permission denied \(([^)]*)\)", out, re.I)
    if m and not re.search(r"password|keyboard-interactive", m.group(1), re.I):
        return (f"{name} does not accept SSH passwords (its SSH server allows keys only) — add TossiANAF's key to "
                f"~/.ssh/authorized_keys of {who} there instead")
    if m or re.search(r"permission denied|authentication failed", out, re.I):
        return f"wrong password, or {who} does not exist on {name} — check the SSH user"
    if re.search(r"no route|timed out|refused|unreachable|resolve", out, re.I):
        return f"cannot reach {name} on the network"
    if re.search(r"host key verification failed|remote host identification has changed", out, re.I):
        return f"{name}'s SSH host key changed since TossiANAF last saw it — check it is the right machine"
    return (out.strip().splitlines() or ["no answer"])[-1][:200]


# --- discovery: one script, one SSH round trip, JSON sections ------------------------------------------------------
# Kubernetes is read with whatever the server has (rke2 / k3s / kubeadm kubectl), through sudo -n when the login needs
# it; a server without Kubernetes still reports its containers and NF processes.
DISCOVER_SCRIPT = r"""
echo '@@HOST'; (hostname; uname -r; nproc; awk '/MemTotal/{print $2}' /proc/meminfo; . /etc/os-release 2>/dev/null; echo "$PRETTY_NAME") 2>/dev/null
echo '@@ADDR'; ip -j addr 2>/dev/null
echo '@@NIC'; for n in /sys/class/net/*; do b=$(basename $n); [ -e $n/device ] || continue; echo "$b $(cat $n/carrier 2>/dev/null || echo -) $(cat $n/carrier_changes 2>/dev/null || echo -) $(cat $n/speed 2>/dev/null || echo -) $(cat $n/operstate 2>/dev/null)"; done
K=""; F=""; for c in "/var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml" "k3s kubectl" "microk8s kubectl" "kubectl --kubeconfig /etc/kubernetes/admin.conf" "kubectl"; do
  set -- $c; command -v $1 >/dev/null 2>&1 || [ -x "$1" ] || continue
  [ -z "$F" ] && F="$c"
  if $c get nodes >/dev/null 2>&1; then K="$c"; elif sudo -n $c get nodes >/dev/null 2>&1; then K="sudo -n $c"; fi
  [ -n "$K" ] && break; done
echo '@@K8SFLAVOR'; if [ -n "$K" ]; then echo "$K"; elif [ -n "$F" ]; then
  U=$(systemctl list-unit-files rke2-server.service rke2-agent.service k3s.service k3s-agent.service snap.microk8s.daemon-kubelite.service kubelet.service --no-legend 2>/dev/null | awk 'NF{printf "%s ", $1}')
  if [ -z "$U" ]; then :; elif systemctl is-active -q $U 2>/dev/null; then echo "unreadable $F $U"; else echo "stopped $F $U"; fi; fi
echo '@@K8S'
[ -n "$K" ] && $K get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.status.phase}{"\t"}{.status.podIP}{"\t"}{range .spec.containers[*]}{.image}{" "}{end}{"\n"}{end}' 2>/dev/null
echo '@@DOCKER'; (docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}' 2>/dev/null || sudo -n docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}' 2>/dev/null)
echo '@@PROC'; ps -eo args= 2>/dev/null | grep -v '^\[' | cut -c1-240 | sort -u
echo '@@END'
"""

# what a workload IS, from its own name / image / process (generic patterns: OCUDU / srsRAN / OAI / Open5GS
# naming); TOSSIANAF_WORKLOAD_PATTERNS adds or overrides as "kind=regex;kind=regex"
_KINDS = [
    # image build tools (docker buildx's BuildKit builder, named after what it builds: "buildx_buildkit_tossi-ran0" was
    # taken for a TossiRAN stack on one, 2026-11-18): the platform's, never a 5G stack
    ("platform", r"moby/buildkit|\bbuildx_buildkit|\bbuildkitd\b"),
    ("tossi-anaf", r"tossi-anaf|tossicore-(?:cp|upf)-agent|master-agent|infra-agent|cu-agent|du-agent|ran-layers-agent|toolgateway|tossi-anaf-registry|orchestration"),
    ("upf", r"\bupf\b|upf-|bessd|bess-upf|pfcpiface|upf-adapter|\bupfd?\b"),
    ("core-cp", r"\b(amf|smf|nrf|ausf|udm|udr|pcf|nssf|nef|webui|webconsole|simapp|mongodb|metricfunc)\b|open5gs-(amf|smf|nrf)"),
    ("cu", r"\b(cu|cucp|cuup|ocu|ocucp|ocuup|srscu)\b|ocudu-cu|-cu-|cu-cp|cu-up|cu_cp|cu_up"),
    ("du", r"\b(du|odu|srsdu)\b|ocudu-du|-du-|\bl2\b|xfapi|aerial|cuphy|l1"),
    ("gnb", r"\bgnb\b|nr-softmodem|srsgnb|ocudu-gnb|gnb-|gnbsim"),
    ("ue", r"\bue\b|srsue|nr-uesoftmodem|ueransim|-ue-|ocudu-ue"),
]


def _patterns() -> list[tuple[str, re.Pattern]]:
    extra = [p.split("=", 1) for p in os.getenv("TOSSIANAF_WORKLOAD_PATTERNS", "").split(";") if "=" in p]
    return [(k.strip(), re.compile(v.strip(), re.I)) for k, v in extra] + [(k, re.compile(v, re.I)) for k, v in _KINDS]


def classify(*names: str) -> str:
    """The kind of a workload from its names (pod / container / image / process): the first pattern that matches."""
    text = " ".join(n for n in names if n)
    for kind, pat in _patterns():
        if pat.search(text):
            return kind
    return "other"


# which STACK a workload belongs to (operator 2026-10-16: "a server runs many things — normal ones, AI, some stack, and
# the core or OCUDU or OAI — how does TossiANAF know to watch only those?"): from its namespace, name and images. The operator
# then confirms per server which stacks TossiANAF watches (servers_api op "stacks"); everything else there is ignored.
# A 5G workload of no known stack is "Other 5G" (e.g. a MongoDB an AI app uses is not ticked). TOSSIANAF_STACK_PATTERNS
# adds "id=regex;id=regex" (checked first).
STACKS = [
    ("tossi-anaf", "TossiANAF", r"\btossi-anaf\b|a2a-t"),
    # only what is named TossiCore / TossiRAN is ours (tossi-core is the namespace the TOSSI deploy agent puts the core in);
    # a core or RAN deployed some other way is the stack it is (operator 2026-11-13: another core in aether-5gc on three
    # showed as "TossiCore running")
    (CORE, "TossiCore", r"tossi-?core"),
    ("tossiran", "TossiRAN", r"tossi-?ran"),
    # the SMO and the Near-RT RIC by their namespaces (a workload's text starts with its namespace): their images come
    # from our Docker Hub under plain names, and a TOSSI agent process named *smo* is not an SMO
    ("smo", "TOSSI SMO", r"^(onap|nonrtric|smo|strimzi-system|mariadb-operator) "),
    ("ric", "Near-RT RIC", r"^(ricplt|ricinfra|ricxapp) "),
    ("open5gs", "Open5GS", r"open5gs"),
    ("oai", "OAI", r"oaisoftwarealliance|openairinterface|\boai\b|softmodem"),
    ("ocudu", "OCUDU", r"ocudu|\bocu(cp|up)?\b|\bodu\b"),
    ("srsran", "srsRAN", r"srsran|\bsrs(gnb|enb|epc|cu|du|ue)\b"),
    ("ueransim", "UERANSIM", r"ueransim|\bnr-(gnb|ue)\b"),
]
OTHER_5G = "other-5g"
STACK_LABEL = {**{i: label for i, label, _ in STACKS}, OTHER_5G: "Other 5G"}


def _stack_patterns() -> list[tuple[str, re.Pattern]]:
    extra = [p.split("=", 1) for p in os.getenv("TOSSIANAF_STACK_PATTERNS", "").split(";") if "=" in p]
    return [(k.strip(), re.compile(v.strip(), re.I)) for k, v in extra] + [(i, re.compile(r, re.I)) for i, _, r in STACKS]


def stack_of(w: dict) -> str:
    """The stack of one discovered workload: '' when it is neither part of a known stack nor a 5G workload."""
    if w.get("kind") == "platform":
        return ""
    text = " ".join([w.get("namespace") or "", w.get("name") or "", *(w.get("images") or [])])
    for sid, pat in _stack_patterns():
        if pat.search(text):
            return sid
    return OTHER_5G if w.get("kind") not in (None, "other", "platform") else ""


def _image(ref: str) -> str:
    """'docker.io/tossifoundation/amf:3.3.2' -> 'amf:3.3.2'."""
    return (ref or "").rsplit("/", 1)[-1][:60]


def own_agents(disc: dict | None) -> bool:
    """The server runs its own TOSSI Agents (a TossiANAF install of its own): they look after its stacks. Another install
    may show it but never binds agents to it, sets up access on it or revokes access there (live 12-11: four's agents
    repaired three's core next to three's own agents, and four's revoke deleted the access three's agents used)."""
    # its own master (only a full install has one: agents another install binds to it run on that install's host)
    return any(w.get("namespace") == "tossi-anaf" and str(w.get("name") or "").startswith("master-agent")
               and str(w.get("phase") or "").startswith(("Running", "Up")) for w in (disc or {}).get("workloads") or [])


def stacks(disc: dict) -> list[dict]:
    """The stacks found on a server: [{id, label, where (namespaces), via {k8s, docker, process: n}, count, running,
    roles, items (a few workloads: name, via, where, how)}] — how and where each stack runs, for the operator."""
    out: dict[str, dict] = {}
    for w in disc.get("workloads") or []:
        sid = w["stack"] if "stack" in w else stack_of(w)
        if not sid:
            continue
        st = out.setdefault(sid, {"id": sid, "label": STACK_LABEL.get(sid, sid), "where": set(), "count": 0,
                                  "running": 0, "roles": {}, "via": {}, "items": []})
        st["count"] += 1
        st["running"] += str(w.get("phase") or "").startswith(("Running", "Up"))
        via = w.get("via") or "process"
        st["via"][via] = st["via"].get(via, 0) + 1
        if w.get("namespace"):
            st["where"].add(w["namespace"])
        if w.get("kind") not in ("other", "platform"):
            st["roles"][w["kind"]] = st["roles"].get(w["kind"], 0) + 1
        if len(st["items"]) < 12:
            st["items"].append({"name": w.get("name", ""), "via": via, "where": w.get("namespace") or "",
                                "how": w.get("how") or _image((w.get("images") or [""])[0]),
                                "phase": w.get("phase") or "", "kind": w.get("kind")})
    return sorted(({**st, "where": sorted(st["where"])} for st in out.values()),
                  key=lambda st: (st["id"] == OTHER_5G, -st["count"], st["id"]))


_INFRA_NS = ("kube-system", "calico-system", "tigera-operator", "cattle-system", "kube-flannel", "metallb-system",
             "cert-manager", "local-path-storage", "ingress-nginx", "monitoring", "default")


def parse_discovery(out: str) -> dict:
    """The discovery script's output -> {host, addrs, nics, k8s, workloads}. Tolerant: a missing section is empty."""
    sec: dict[str, list[str]] = {}
    cur = None
    for line in (out or "").splitlines():
        if line.startswith("@@"):
            cur = line[2:].strip()
            sec[cur] = []
        elif cur:
            sec[cur].append(line)
    host = [x.strip() for x in sec.get("HOST", [])]
    info = {"hostname": host[0] if host else "", "kernel": host[1] if len(host) > 1 else "",
            "cpus": int(host[2]) if len(host) > 2 and host[2].isdigit() else None,
            "mem_gb": round(int(host[3]) / 1048576, 1) if len(host) > 3 and host[3].isdigit() else None,
            "os": host[4] if len(host) > 4 else ""}
    addrs: dict[str, list[str]] = {}
    try:
        for a in json.loads("\n".join(sec.get("ADDR", [])) or "[]"):
            ips = [f"{x['local']}/{x.get('prefixlen')}" for x in a.get("addr_info") or [] if x.get("family") == "inet"]
            if ips:
                addrs[a.get("ifname", "?")] = ips
    except ValueError:
        pass
    nics = {}
    for line in sec.get("NIC", []):
        p = line.split()
        if len(p) >= 4:
            nics[p[0]] = {"carrier": None if p[1] == "-" else p[1] == "1",
                          "carrier_changes": int(p[2]) if p[2].isdigit() else None,
                          "speed_mbps": int(p[3]) if p[3].lstrip("-").isdigit() and int(p[3]) > 0 else None,
                          "oper": p[4] if len(p) > 4 else "", "ips": addrs.get(p[0], [])}
    workloads = []
    k8s_lines = [x for x in sec.get("K8S", []) if x.strip()]
    for line in k8s_lines:
        p = line.split("\t")
        if len(p) < 5:
            continue
        ns, name, phase, ip, images = p[0], p[1], p[2], p[3], p[4].split()
        # its own name / images decide; a system namespace only makes the REST platform (live 2026-11-15: the TossiRAN
        # deploy agent runs the gNB in 'default', every pod there was 'platform', and no CU / DU agent ever started)
        kind = classify(name, *images)
        if ns in _INFRA_NS and kind == "other":
            kind = "platform"
        workloads.append({"via": "k8s", "namespace": ns, "name": name, "phase": phase, "ip": ip,
                          "images": images[:4], "kind": kind})
    for line in sec.get("DOCKER", []):
        p = line.split("\t")
        if len(p) >= 2 and p[0]:
            workloads.append({"via": "docker", "name": p[0], "images": [p[1]], "phase": p[2] if len(p) > 2 else "",
                              "kind": classify(p[0], p[1])})
    # bare-metal NFs: a process of a kind no pod / container of this server already is (an NF in a pod is also a
    # process on its host — counted once, as its pod)
    contained = {w["kind"] for w in workloads}
    seen = set()
    for line in sec.get("PROC", []):
        comm, how = _proc(line)
        if not comm or comm in seen:
            continue
        kind = classify(comm)
        if kind not in ("other", "tossi-anaf", "platform") and kind not in contained:
            seen.add(comm)
            workloads.append({"via": "process", "name": comm, "kind": kind, "phase": "Running", "how": how})
    for w in workloads:
        w["stack"] = stack_of(w)
    flavour = " ".join(x.strip() for x in sec.get("K8SFLAVOR", []) if x.strip())
    return {"host": info, "addrs": addrs, "nics": nics, "k8s": bool(k8s_lines), "workloads": workloads,
            "k8s_flavour": k8s_flavour(flavour), "discovered_at": time.time()}


def k8s_flavour(line: str) -> dict:
    """'sudo -n microk8s kubectl' -> {name: 'MicroK8s', readable: True}; 'unreadable microk8s kubectl' -> readable False
    (it runs, this user cannot read it); 'stopped rke2 ...' -> readable False, stopped True (installed, not running: three
    after its reboot 2026-10-19 — not a permission problem)."""
    if not line:
        return {}
    name = ("MicroK8s" if "microk8s" in line else "RKE2" if "rke2" in line else "K3s" if "k3s" in line
            else "kubeadm" if "/etc/kubernetes/admin.conf" in line else "Kubernetes")
    if line.startswith("stopped"):
        return {"name": name, "readable": False, "stopped": True}
    return {"name": name, "readable": not line.startswith("unreadable")}


_CFG = re.compile(r"(?:^|\s)(?:-c|-cfg|--cfg|-config|--config|--config-file)[ =]([^\s-]\S*)")


def _proc(line: str) -> tuple[str, str]:
    """A process's name (its program) and how it was started: program + config file only — never the whole command
    line, which can hold secrets. '/bin/sh /opt/amf-run.sh' is the script's: amf-run.sh."""
    toks = line.strip().split()
    if not toks:
        return "", ""
    lead = toks[0]
    if lead.rsplit("/", 1)[-1] in ("sh", "bash", "python3", "python", "perl", "env") and len(toks) > 1 \
            and not toks[1].startswith("-"):
        lead = toks[1]                                   # the script is the program
    prog = lead.rsplit("/", 1)[-1]
    if prog.endswith(".sh"):
        return "", ""                                    # a start-up wrapper: its program is listed itself
    m = _CFG.search(line)
    how = lead if lead.startswith(("./", "/")) else prog
    return prog[:40], (f"{how} · {m.group(1).rsplit('/', 1)[-1]}" if m else how)[:80]


def summary(disc: dict, only: list[str] | None = None) -> dict[str, list[str]]:
    """kind -> workload names (the boxes the topology shows), platform pods left out; `only`: of these stacks."""
    out: dict[str, list[str]] = {}
    for w in disc.get("workloads") or []:
        if w.get("kind") in ("platform", "other"):
            continue
        if only is not None and (w["stack"] if "stack" in w else stack_of(w)) not in only:
            continue
        out.setdefault(w["kind"], []).append(w["name"])
    return out


# --- the fast watch: reachable, every NIC's carrier, loss to the other servers -------------------------------------
def watch_script(peers: list[str]) -> str:
    """One round trip: NIC carrier + carrier_changes, then 3 quick pings to each peer server."""
    pings = " ; ".join(f"echo \"@@PING {shlex.quote(p)} $(ping -c 3 -i 0.2 -W 1 {shlex.quote(p)} 2>/dev/null | "
                       f"grep -E 'packet loss|rtt' | tr '\\n' ' ')\"" for p in peers if _HOST.match(p))
    return ("for n in /sys/class/net/*; do b=$(basename $n); [ -e $n/device ] || continue; "
            "echo \"@@NIC $b $(cat $n/carrier 2>/dev/null || echo -) $(cat $n/carrier_changes 2>/dev/null || echo -)\"; done"
            + (f" ; {pings}" if pings else ""))


_LOSS = re.compile(r"(\d+(?:\.\d+)?)% packet loss")
_RTT = re.compile(r"= [\d.]+/([\d.]+)/")


def parse_watch(out: str) -> dict:
    nics, pings = {}, {}
    for line in (out or "").splitlines():
        p = line.split()
        if line.startswith("@@NIC") and len(p) >= 4:
            nics[p[1]] = {"carrier": None if p[2] == "-" else p[2] == "1",
                          "carrier_changes": int(p[3]) if p[3].isdigit() else None}
        elif line.startswith("@@PING") and len(p) >= 2:
            lo, rt = _LOSS.search(line), _RTT.search(line)
            pings[p[1]] = {"loss": float(lo.group(1)) if lo else 100.0, "rtt_ms": float(rt.group(1)) if rt else None}
    return {"nics": nics, "pings": pings}


FLAP_CHANGES = int(os.getenv("TOSSIANAF_NIC_FLAP_CHANGES", "4"))      # carrier changes between two watches = flapping
LOSS_FAIL = float(os.getenv("TOSSIANAF_LINK_LOSS_FAIL", "34"))        # % loss to a peer server that is a broken link


def nic_watch_facts(name: str, site: str, baseline: dict, now_nics: dict, prev: dict | None, fact) -> list[dict]:
    """One fact per NIC that MATTERS: it carried traffic when discovered (carrier up; an IP counts only where the carrier
    could not be read). Down = a pulled / broken cable or a dead port; carrier changes since the previous watch = a
    flapping link. A NIC down since discovery (never used) is not a fault — an address on a port that never had a link
    is not use either (live 2026-10-20: three's enp175s0f0, configured for a radio that was off, raised 'NO CARRIER'
    for 6 h while nothing depended on it)."""
    out = []
    for nic, base in (baseline or {}).items():
        if not (base.get("carrier") is True or (base.get("ips") and base.get("carrier") is None)):
            continue
        cur = now_nics.get(nic)
        if cur is None:
            out.append(fact(f"server-nic:{name}/{nic}", None, "infra", f"NIC {nic} of server {name} not read this time",
                            source="SSH: /sys/class/net", scope=f"server {name} NIC {nic}", server=name, site=site,
                            nic=nic))
            continue
        flaps = None
        if prev and (prev.get(nic) or {}).get("carrier_changes") is not None and cur.get("carrier_changes") is not None:
            flaps = cur["carrier_changes"] - prev[nic]["carrier_changes"]
        down = cur.get("carrier") is False
        flapping = flaps is not None and flaps >= FLAP_CHANGES
        ok = None if cur.get("carrier") is None else not (down or flapping)
        ev = (f"server {name} NIC {nic} has NO CARRIER — its cable or the far-end port is down"
              + (f" (IPs {base.get('ips')})" if base.get("ips") else "") if down else
              f"server {name} NIC {nic} is FLAPPING: {flaps} carrier changes since the last watch" if flapping else
              f"server {name} NIC {nic} carrier up" + (f" ({flaps} carrier change(s) since the last watch)" if flaps else ""))
        out.append(fact(f"server-nic:{name}/{nic}", ok, "infra", ev, source="SSH: /sys/class/net carrier + carrier_changes",
                        scope=f"server {name} NIC {nic}", confidence="high", server=name, site=site, nic=nic,
                        **({"cause_measured": True} if ok is False else {})))
    return out


def link_facts(name: str, site: str, pings: dict, peers: dict[str, str], fact) -> list[dict]:
    """site-link:<a>~<b> from server a's pings to each other server (peers: address -> server name)."""
    out = []
    for addr, r in pings.items():
        other = peers.get(addr)
        if not other:                 # no longer a peer (removed, or never connected): its last ping is not a link
            continue
        a, b = sorted([name, other])
        ok = r["loss"] < LOSS_FAIL
        # every packet lost between two servers that both answer TossiANAF: the path between them (a cable, a switch port)
        # is down — measured, and nothing in software brings it back: the operator is told at once (live 2026-10-21)
        cut = (not ok and r["loss"] >= 100)
        extra = ({"cause_measured": True,
                  "operator_action": (f"the LAN path between server {name} and server {other} ({addr}) is down: every "
                                      f"packet is lost while both servers answer TossiANAF — check the cable / switch "
                                      f"port between them. Nothing in software can bring it back; once the path is "
                                      f"back, TossiANAF re-checks and the RAN re-joins the core by itself")}
                 if cut else {})
        out.append(fact(f"site-link:{a}~{b}", ok, "infra",
                        f"from server {name} to server {other} ({addr}): {r['loss']:.0f}% loss"
                        + (f", rtt {r['rtt_ms']:.1f} ms" if r.get("rtt_ms") is not None else "")
                        + ("" if ok else " — the link between the two sites is broken or degraded"),
                        source=f"SSH: ping from server {name}", scope=f"link {a} <-> {b}", confidence="high",
                        server=name, peer=other, site=site, loss=r["loss"], rtt_ms=r.get("rtt_ms"), **extra))
    return out


def is_ip(x: str) -> bool:
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return False


# --- the networks TossiANAF's own host sits on: which servers it can reach (operator 2026-10-15: "clear available servers
# I can use, connected to my TossiANAF server by local IP"; 2026-10-16: "focus on the LAN") ------------------------------
# Runs on the TossiANAF host (the infra agent's node), not over SSH. Every local IPv4 network of a real interface whose kind
# is in SCAN_NETWORKS (default: the LAN only) is swept for SSH (port 22) by one asyncio prober — a few seconds for a /24.
# The Tailscale + WireGuard peers are probed too, but only to NAME the LAN machines (one machine = one SSH host key);
# a machine reachable only over a VPN is not offered unless SCAN_NETWORKS includes that kind.
SCAN_MAX_HOSTS = int(os.getenv("TOSSIANAF_SCAN_MAX_HOSTS", "1024"))       # per network: a /22 at most
SCAN_SKIP_IFACES = os.getenv("TOSSIANAF_SCAN_SKIP_IFACES",
                             r"^(lo|docker\d*|cali.*|veth.*|cni.*|flannel.*|vxlan.*|tunl.*|kube.*|br-.*|virbr.*|nodelocaldns)$")
SCAN_NETWORKS = os.getenv("TOSSIANAF_SCAN_NETWORKS", "lan")            # comma list of lan, wireguard, tailscale


def net_kind(ifname: str, ip: str) -> str:
    """lan | wireguard | tailscale for one local address (the same rule runs inside the host prober)."""
    if ifname.startswith("tailscale") or ip.startswith("100."):
        return "tailscale"
    if ifname.startswith(("wg", "Server_")) or "wg" in ifname.lower():
        return "wireguard"
    return "lan"


_PROBER = r"""
import asyncio, ipaddress, json, re, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
skip, cap, kinds = re.compile(sys.argv[1]), int(sys.argv[2]), set(sys.argv[3].split(","))
peers = [l.split("\t")[0].strip() for f in sys.argv[4:] for l in open(f) if l.strip()]


def kind(ifname, ip):
    if ifname.startswith("tailscale") or ip.startswith("100."):
        return "tailscale"
    return "wireguard" if ifname.startswith(("wg", "Server_")) or "wg" in ifname.lower() else "lan"


sweep, mine = [], set()
for a in json.loads(subprocess.run(["ip", "-j", "-4", "addr"], capture_output=True, text=True).stdout or "[]"):
    mine |= {x["local"] for x in a.get("addr_info") or []}
    if skip.match(a.get("ifname", "")):
        continue
    for x in a.get("addr_info") or []:
        if x.get("scope") != "global" or x.get("prefixlen", 32) >= 31 or kind(a["ifname"], x["local"]) not in kinds:
            continue
        net = ipaddress.ip_network(f"{x['local']}/{x['prefixlen']}", strict=False)
        if net.num_addresses <= cap + 2:
            sweep += [str(h) for h in net.hosts()]
todo = {ip: 0.8 for ip in sweep if ip not in mine}
todo.update({ip: 3.0 for ip in peers if re.match(r"^[0-9.]+$", ip) and ip not in mine})   # a relayed peer is slower


async def probe(ip, wait, sem):
    async with sem:
        t0 = time.monotonic()
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(ip, 22), wait)
        except Exception:
            return None
        rtt = (time.monotonic() - t0) * 1000
        try:
            banner = (await asyncio.wait_for(r.readline(), 1.5)).decode("ascii", "replace")
        except Exception:
            banner = ""
        w.close()
        return ip, rtt, "".join(c for c in banner if " " <= c <= "~")[:90]


async def rtt(ip, wait, sem):
    async with sem:                       # the sweep's burst inflates connect times: re-time the answering hosts
        t0 = time.monotonic()
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection(ip, 22), wait)
        except Exception:
            return None
        ms = (time.monotonic() - t0) * 1000
        w.close()
        return ms


async def main():
    sem = asyncio.Semaphore(256)
    found = [x for x in await asyncio.gather(*(probe(i, t, sem) for i, t in todo.items())) if x]
    few = asyncio.Semaphore(4)
    again = await asyncio.gather(*(rtt(x[0], todo[x[0]], few) for x in found))
    return [(ip, a if a is not None else r, b) for (ip, r, b), a in zip(found, again)]


up = asyncio.run(main())
ips = [u[0] for u in up]


def fingerprints(hosts, types):
    if not hosts:
        return {}
    ks = subprocess.run(["ssh-keyscan", "-T", "3", *types, "-f", "-"], input="\n".join(hosts), capture_output=True,
                        text=True, timeout=30).stdout
    out = {}
    for line in ks.splitlines():
        if line and not line.startswith("#") and line.split()[0] not in out:
            fp = subprocess.run(["ssh-keygen", "-lf", "-"], input=line, capture_output=True, text=True).stdout.split()
            if len(fp) > 1:
                out[line.split()[0]] = fp[1]
    return out


fp = fingerprints(ips, ["-t", "ed25519"])
fp.update(fingerprints([i for i in ips if i not in fp], []))


def name(ip):
    try:
        r = subprocess.run(["getent", "hosts", ip], capture_output=True, text=True, timeout=1).stdout.split()
        return r[1] if len(r) > 1 else ""
    except Exception:
        return ""


with ThreadPoolExecutor(32) as ex:
    names = dict(zip(ips, ex.map(name, ips)))
for ip, rtt, banner in up:
    print(f"@@SSH\t{ip}\t{fp.get(ip, '')}\t{names.get(ip, '')}\t{rtt:.3f}\t{banner}")
"""


def scan_script() -> str:
    """One bash script for the TossiANAF host: its identity, networks and default route, the Tailscale + WireGuard peers,
    then the prober (SSH answer, banner, host key fingerprint, name, connect time)."""
    return r"""
T=$(mktemp -d)
echo '@@SELF'; hostname
for k in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_*_key.pub; do [ -f $k ] && ssh-keygen -lf $k 2>/dev/null | awk '{print $2}' && break; done
echo '@@NETS'; ip -j -4 addr 2>/dev/null; echo
echo '@@ROUTE'; ip -j -4 route show default 2>/dev/null; echo
echo '@@TS'
(tailscale status --json 2>/dev/null || sudo -n tailscale status --json 2>/dev/null) | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit()
for p in (d.get("Peer") or {}).values():
    print("\t".join([str((p.get("TailscaleIPs") or [""])[0]), str(p.get("HostName") or ""), str(p.get("DNSName") or ""),
                     str(p.get("OS") or ""), str(p.get("Online"))]))
' | tee $T/ts
echo '@@WG'
(wg show all allowed-ips 2>/dev/null || sudo -n wg show all allowed-ips 2>/dev/null) | tr '\t ' '\n\n' | grep -E '^[0-9.]+/32$' | cut -d/ -f1 | tee $T/wg
echo '@@PROBE'
cat > $T/probe.py <<'PY'
""" + _PROBER + r"""
PY
python3 $T/probe.py '""" + SCAN_SKIP_IFACES + "' " + str(SCAN_MAX_HOSTS) + " '" + SCAN_NETWORKS + r"""' $T/wg $T/ts
rm -rf $T
echo '@@END'
"""


def scan_command() -> str:
    """Host command running the scan (on the TossiANAF host, as root via the infra agent's node path)."""
    return "bash -c " + shlex.quote(scan_script())


_VIRTUAL = re.compile(SCAN_SKIP_IFACES)


# the OpenSSH package of each Ubuntu LTS (the banner names the package, not the release)
_UBUNTU_SSH = {"7.6p1": "18.04", "8.2p1": "20.04", "8.9p1": "22.04", "9.6p1": "24.04"}


def os_of_banner(banner: str) -> str:
    """'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10' -> 'Ubuntu 22.04'; '...Debian-2+deb12u3' -> 'Debian 12'."""
    m = re.search(r"OpenSSH_([\w.]+)\s+Ubuntu", banner or "")
    if m:
        return f"Ubuntu {_UBUNTU_SSH[m.group(1)]}" if m.group(1) in _UBUNTU_SSH else "Ubuntu"
    m = re.search(r"deb(\d+)u", banner or "")
    if m:
        return f"Debian {m.group(1)}"
    m = re.search(r"(Ubuntu|Debian|Raspbian|CentOS|RHEL|Rocky|Alma|Fedora|FreeBSD|Alpine)", banner or "", re.I)
    if m:
        return m.group(1)
    return "network device" if re.search(r"dropbear|cisco|mikrotik|routeros|huawei", banner or "", re.I) else ""


# A machine found on the LAN is offered as a SERVER only when it looks like one (operator 2026-10-16: "no personal
# laptops in the list"): its SSH answer names a server OS — a Linux distribution or a BSD — not a client OS (macOS,
# Windows, a phone), not a network or embedded device, not an OS it does not name; and its host name does not read like a
# personal computer (desktop installers name a machine "<user>-<model>": aditya-ThinkPad-T14, someone-hp). The pattern is
# a site knob. Anything else is still added by its IP; an offered one the operator hides stays hidden.
SCAN_PERSONAL = re.compile(os.getenv(
    "TOSSIANAF_SCAN_PERSONAL",
    r"(^|[-_])(ubuntu|desktop|laptop|notebook|pc|hp|dell|lenovo|thinkpad|thinkbook|ideapad|yoga|legion|asus|zenbook|"
    r"vivobook|rog|tuf|acer|aspire|nitro|predator|msi|inspiron|latitude|vostro|xps|alienware|probook|elitebook|"
    r"pavilion|envy|omen|spectre|victus|mac|macbook|imac|mbp|mba|iphone|ipad|android|pixel|galaxy|surface|windows|"
    r"win|virtualbox|vmware)([-_]|\d|$)"), re.I)
# ... unless the name says server (vendor words name servers too: a Dell PowerEdge, an HP ProLiant)
SCAN_SERVER_NAMES = re.compile(os.getenv(
    "TOSSIANAF_SCAN_SERVER_NAMES",
    r"(^|[-_])(srv|server|node|host|edge|core|ran|gnb|upf|k8s|kube|rack|lab|poweredge|proliant|thinksystem|"
    r"r\d{3}|dl\d{3})([-_]|\d|$)"), re.I)
_SERVER_OS = re.compile(r"^(Ubuntu|Debian|Raspbian|CentOS|RHEL|Rocky|Alma|Fedora|FreeBSD|Alpine)\b", re.I)


def not_a_server(m: dict) -> str:
    """'' when a machine found on the LAN is offered as a server, else why not: 'personal computer', 'network device'
    or 'unknown system' (counted, never named)."""
    os_ = str(m.get("os") or "")
    if os_ == "network device":
        return "network device"
    if not os_:
        return "unknown system"
    if not _SERVER_OS.match(os_):
        return "personal computer"                       # macOS, Windows, a phone
    labels = [str(n).split(".")[0] for n in m.get("names") or []]
    if any(SCAN_PERSONAL.search(x) for x in labels) and not any(SCAN_SERVER_NAMES.search(x) for x in labels):
        return "personal computer"
    return ""


def server_id(address: str) -> str:
    """A server's id in the registry, from its address: the tab shows servers by IP, never by a host name."""
    return re.sub(r"[^a-z0-9-]", "-", str(address).strip().lower()).strip("-")[:42]


def parse_scan(out: str) -> dict:
    """-> {self: {hostname, key}, networks: [{iface, cidr, kind}], servers: [{key, names, os, addresses: [{ip, network,
    kind, rtt_ms}], tailscale: {...}}]} — one entry per SSH host key (the same machine on several networks once)."""
    sec: dict[str, list[str]] = {}
    cur = None
    for line in (out or "").splitlines():
        if line.startswith("@@SSH\t"):
            sec.setdefault("SSH", []).append(line)
            continue
        if line.startswith("@@"):
            cur = line[2:].strip()
            sec.setdefault(cur, [])
        elif cur:
            sec[cur].append(line)
    me = [x.strip() for x in sec.get("SELF", []) if x.strip()]
    try:
        uplinks = {r.get("dev") for r in json.loads("\n".join(sec.get("ROUTE", [])) or "[]")}
    except ValueError:
        uplinks = set()
    nets = []
    try:
        for a in json.loads("\n".join(sec.get("NETS", [])) or "[]"):
            if _VIRTUAL.match(a.get("ifname", "")):
                continue
            for x in a.get("addr_info") or []:
                if x.get("scope") != "global":
                    continue
                cidr = str(ipaddress.ip_network(f"{x['local']}/{x['prefixlen']}", strict=False))
                nets.append({"iface": a["ifname"], "ip": x["local"], "cidr": cidr,
                             "kind": net_kind(a["ifname"], x["local"]), "uplink": a["ifname"] in uplinks})
    except ValueError:
        pass
    ts = {}
    for line in sec.get("TS", []):
        p = line.split("\t")
        if len(p) >= 5 and p[0]:
            ts[p[0]] = {"host": p[1], "dns": p[2].rstrip("."), "os": p[3], "online": p[4] == "True"}
    wg = {x.strip() for x in sec.get("WG", []) if x.strip()}

    def network_of(ip: str) -> tuple[str, str]:
        if ip in ts:
            return "tailscale", "tailscale"
        for n in nets:
            if ipaddress.ip_address(ip) in ipaddress.ip_network(n["cidr"]):
                return n["iface"], ("wireguard" if ip in wg else n["kind"])
        return ("wireguard", "wireguard") if ip in wg else ("other", "other")

    by_key: dict[str, dict] = {}
    for line in sec.get("SSH", []):
        p = line.split("\t")
        if len(p) < 6:
            continue
        ip, key, name, rtt, banner = p[1], p[2], p[3], p[4], "\t".join(p[5:])
        net, kind = network_of(ip)
        ident = key or f"ip:{ip}"
        s = by_key.setdefault(ident, {"key": key, "names": [], "os": "", "addresses": [], "self": bool(key) and len(me) > 1
                                       and key == me[1]})
        for n in (name, (ts.get(ip) or {}).get("host"), (ts.get(ip) or {}).get("dns")):
            if n and n not in s["names"]:
                s["names"].append(n)
        s["os"] = s["os"] or os_of_banner(banner) or (ts.get(ip) or {}).get("os") or ""
        s["banner"] = banner[:90]
        s["addresses"].append({"ip": ip, "network": net, "kind": kind,
                               "rtt_ms": float(rtt) if re.match(r"^[\d.]+$", rtt or "") else None})
    order = {"lan": 0, "wireguard": 1, "tailscale": 2, "other": 3}
    servers_ = []
    for s in by_key.values():
        # by network kind, the default route's LAN first, then by address: a machine with two addresses on one LAN
        # keeps one name (round-trip times differ by noise and flipped it between scans), and a VPN interface that
        # looks like a LAN (one's 10.8.0.0/24 'one') never names it
        s["addresses"].sort(key=lambda a: (order.get(a["kind"], 9), a["network"] not in uplinks,
                                           ipaddress.ip_address(a["ip"])))
        s["name"] = (s["names"][0].split(".")[0] if s["names"] else s["addresses"][0]["ip"]) if s["addresses"] else "?"
        servers_.append(s)
    servers_.sort(key=lambda s: (not s["self"], s["name"]))
    return {"self": {"hostname": me[0] if me else "", "key": me[1] if len(me) > 1 else ""}, "networks": nets,
            "servers": servers_, "tailscale_peers": len(ts), "scanned_at": time.time()}
