# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Can the SMO be deployed on this cluster? Every requirement of smo-install's README, found against needed.

A check that fails is one of two kinds:
  fixable   the install scripts set it up themselves (Helm, its plugins, git, make, yq, jq): the deploy does it
  blocking  nothing here can fix it (no cluster, too old, too small, no network, no sudo): the deploy does not start
Nothing is changed here.
"""
from __future__ import annotations

import json
import re
import time

from . import images

SOFT_AT = float(__import__('os').environ.get('TOSSI_SMO_SOFT_AT', '0.75'))   # a resource at >= 75% of the need: a condition, not a refusal

REACH = [("gerrit.o-ran-sc.org", "https://gerrit.o-ran-sc.org/r/it/dep"), ("nexus3.o-ran-sc.org", "https://nexus3.o-ran-sc.org/repository/helm.release/index.yaml"),
         ("strimzi.io", "https://strimzi.io/charts/index.yaml"), ("github.com", "https://github.com"), ("get.helm.sh", "https://get.helm.sh"),
         ("openebs.github.io", "https://openebs.github.io/openebs/index.yaml"), ("helm.mariadb.com", "https://helm.mariadb.com/mariadb-operator/index.yaml"),
         ("registry-1.docker.io", "https://registry-1.docker.io/v2/"), ("auth.docker.io", "https://auth.docker.io/token?service=registry.docker.io")]
HELM_MIN, HELM_MAX = (3, 12, 0), (4, 0, 0)
K8S_MIN = (1, 30)

# The SMO never shares a server with the RAN (the SMO and the Near-RT RIC may share one). A server is a RAN server when any of these
# holds; every one was read from the real RAN host (`seven`) and checked NOT to hold on the server that runs the SMO and the RIC. What
# is deliberately not a signal: tossi-o1-agent.service and netopeer2-server (the O1 agent runs beside the SMO), the SMO's and the RIC's
# namespaces, tossi-deploy.service and the TossiANAF master (the core's deploy agent and its agents live on the SMO's server too).
RAN_CHARTS = ("tossi-ran", "tossi-ran-cu", "tossi-ran-du", "tossi-ran-ru-emulator", "tossi-ran-rfsim-testbed", "oai-nrue-rfsim", "srsue-zmq",
              "isac-node", "leo-tracker", "tossi-ptp")
# The rule is about the RAN RUNNING on a server, nothing else: a gNB process, or a pod of a RAN Helm release that is Running. The
# agents that manage the RAN (the RAN deploy agent, the NMS's ran-agents / ran-live, TossiANAF's cu/du agent templates) live on the
# platform host and are not the RAN; a RAN chart that is installed but runs no pod is not a running RAN either.
# S4 (a gNB runs): one read-only command; a missing tool says nothing, and is never taken for a RAN. `grep -qx gnb` is an exact
# process name (never pgrep -f / pkill -f: they match themselves).
RAN_HOST_PROBE = "ps -eo comm 2>/dev/null | grep -qx gnb && echo gnb; true"
PLUGINS = ("deploy", "undeploy", "cm-push")


# a command that may meet a slow moment of a server on the internet: tried up to three times, 3 s apart; its last exit code counts
_TRIES = "for t in 1 2 3; do {cmd} && exit 0; [ $t = 3 ] || sleep ${{TOSSI_SMO_RETRY_S:-3}}; done; exit 1"


def ver(text: str) -> tuple:
    m = re.search(r"v?(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(x or 0) for x in m.groups()) if m else ()


def cpu_m(q: str) -> int:
    q = str(q or "0")
    return int(q[:-1]) if q.endswith("m") else int(float(q) * 1000)


def mem_gb(q: str) -> float:
    q = str(q or "0")
    units = {"Ki": 1 / 1024 ** 2, "Mi": 1 / 1024, "Gi": 1, "Ti": 1024, "K": 1e3 / 2 ** 30, "M": 1e6 / 2 ** 30, "G": 1e9 / 2 ** 30}
    for u, f in units.items():
        if q.endswith(u):
            return float(q[:-len(u)]) * f
    return float(q) / 2 ** 30


# what the SMO's installs bring to a cluster, and so what an operator or a storage class of someone else's would collide with
SMO_CRD_GROUPS = ("kafka.strimzi.io", "core.strimzi.io", "k8s.mariadb.com")
SMO_STORAGE_CLASS = "smo-storage"
SYSTEM_NAMESPACES = ("kube-system", "kube-public", "kube-node-lease", "default", "calico-system", "calico-apiserver", "tigera-operator",
                     "local-path-storage", "cert-manager", "ingress-nginx", "metallb-system",
                     "openebs")                      # the SMO's own storage layer: a cluster with only OpenEBS runs nothing else


def _items(sh, cmd: str, timeout: int = 60) -> list[dict]:
    rc, out = sh(cmd, timeout)
    try:
        return json.loads(out).get("items") or [] if rc == 0 else []
    except ValueError:
        return []


def _chart_name(chart: str) -> str:
    """"tossi-ptp-0.1.0" -> "tossi-ptp" (Helm's `chart` column is name-version)."""
    return re.sub(r"-v?\d[\w.+]*$", "", chart or "")


def running_ran(releases: list, pods: list) -> list[str]:
    """The RAN Helm releases that have a Running pod, in words. A pod is the release's by its Helm labels or by its name
    ("<release>-..."), in the release's namespace."""
    out = []
    for r in releases:
        if not isinstance(r, dict):
            continue
        chart, name, ns = _chart_name(str(r.get("chart") or "")), str(r.get("name") or ""), str(r.get("namespace") or "")
        if not name or not any(chart.startswith(c) for c in RAN_CHARTS):
            continue
        n = 0
        for p in pods:
            md = (p or {}).get("metadata") or {}
            if md.get("namespace") != ns or ((p.get("status") or {}).get("phase")) != "Running":
                continue
            lb = md.get("labels") or {}
            if name in (lb.get("app.kubernetes.io/instance"), lb.get("release")) or str(md.get("name") or "").startswith(name + "-"):
                n += 1
        if n:
            out.append(f"the RAN is running: Helm release {name} ({chart}), {n} pod{'s' if n > 1 else ''} running")
    return out


def ran_signals(cfg, sh, kube: str, namespaces: set | None, target: str = "", info: dict | None = None) -> list[str]:
    """Why the RAN runs on this server (reasons, in words), or [] when nothing says so. Read-only. `namespaces`: the cluster's
    namespaces when a cluster answered, else None (the cluster's signals are then no signal)."""
    out: list[str] = []
    info = info or {}
    if getattr(cfg, "is_ran", False) and (info.get("host") or not info):
        out.append("the operator declared it a RAN server (TOSSI_SMO_IS_RAN=1)")
    if str(info.get("role") or "") == "ran":
        out.append("it is declared a RAN server (its role is ran)")
    if target in getattr(cfg, "ran_servers", ()) or str(info.get("name") or "") in getattr(cfg, "ran_servers", ()):
        out.append("it is named in TOSSI_SMO_RAN_SERVERS")
    rc, text = sh(RAN_HOST_PROBE, 15)
    if rc == 0 and "gnb" in (text or "").split():
        out.append("a gNB process runs on this server")
    if namespaces is None:
        return out
    rc, text = sh("helm list -A -o json 2>/dev/null", 30)
    try:
        releases = json.loads(text) if rc == 0 and (text or "").strip() else []
    except ValueError:
        releases = []
    if any(isinstance(r, dict) and any(_chart_name(str(r.get("chart") or "")).startswith(c) for c in RAN_CHARTS) for r in releases or []):
        rc, text = sh(f"{kube} get pods -A -o json", 60)
        try:
            pods = (json.loads(text).get("items") or []) if rc == 0 else []
        except ValueError:
            pods = []
        out += running_ran(releases if isinstance(releases, list) else [], pods)
    return out

def run_checks(cfg, sh, kube: str, flavour: str, target: str, owned: bool = False, plan_k8s: bool = False, quick: bool = False, sel: dict | None = None, info: dict | None = None) -> dict:
    """sh(cmd, timeout) -> (rc, output); kube: the kubectl command with the target's context; owned: this agent installed an
    SMO here before (what is on the cluster is then its own); quick: only what tells whether the SMO can go here (the survey of a
    server before it is chosen): not the tools, the plugins and the registries."""
    checks: list[dict] = []

    def add(name, need, found, ok, fix="", fixable=False, ratio=None):
        # ratio (found / needed) of a resource: within reach (>= SOFT_AT) is a condition the operator is told, not a refusal
        # (operator 2026-11-27: "don't refuse everything; where it can run with a condition, say it in yellow")
        soft = not ok and ratio is not None and ratio >= SOFT_AT
        checks.append({"name": name, "need": need, "found": found, "ok": bool(ok), "fixable": bool(fixable and not ok), "soft": soft,
                       **({"fix": fix} if fix and not ok else {})})

    if getattr(cfg, "ran_servers_bad", ()):
        add("Settings", "TOSSI_SMO_RAN_SERVERS lists server names only",
            "not server names: " + ", ".join(repr(x) for x in cfg.ran_servers_bad), False,
            "Fix the setting: a RAN declaration that is silently dropped would let the SMO onto a RAN server.")

    rc, out = sh("sudo -n true", 10)
    add("sudo without a password", "yes (the scripts call sudo)", "yes" if rc == 0 else "no", rc == 0,
        "Give the user running this agent passwordless sudo (the agent runs as root under systemd).")

    rc, out = sh(f"{kube} version -o json", 30)
    sv = {}
    try:
        sv = json.loads(out).get("serverVersion") or {}
    except ValueError:
        pass
    k = ver(sv.get("gitVersion", ""))
    no_cluster = not sv
    if no_cluster and plan_k8s:
        # no cluster, and the deploy may install one: judged on this server instead, and the cluster's own checks come after
        add("Kubernetes", f"v{K8S_MIN[0]}.{K8S_MIN[1]} or newer", "no cluster reached",  False,
            f"The deploy installs Kubernetes {cfg.k8s_version} here (it/dep's setup_k8s.sh: containerd, kubeadm, Calico; swap is turned off).",
            fixable=True)
    else:
        add("Kubernetes", f"v{K8S_MIN[0]}.{K8S_MIN[1]} or newer", sv.get("gitVersion") or "no cluster reached", bool(k) and k[:2] >= K8S_MIN,
            "Install Kubernetes and point the agent at it, or ask the deploy to install it on this server.")

    nodes, pods = [], []
    if sv:
        rc, out = sh(f"{kube} get nodes -o json", 30)
        try:
            nodes = json.loads(out).get("items") or []
        except ValueError:
            pass
        rc, out = sh(f"{kube} get pods -A -o json", 60)
        try:
            pods = json.loads(out).get("items") or []
        except ValueError:
            pass
    if no_cluster and plan_k8s:
        rc, out = sh("nproc; free -g | awk '/^Mem:/{print $2}'", 10)
        hv = (out or "").split()
        hc, hm = (int(hv[0]), int(hv[1])) if len(hv) >= 2 and hv[0].isdigit() and hv[1].isdigit() else (0, 0)
        add("CPUs on this server", f"{cfg.need_cpu}", str(hc), hc >= cfg.need_cpu, "The server is too small for the SMO.", ratio=hc / max(cfg.need_cpu, 1))
        add("Memory on this server", f"{cfg.need_mem_gb} GB", f"{hm} GB", hm >= cfg.need_mem_gb, "The server is too small for the SMO.", ratio=hm / max(cfg.need_mem_gb, 1))
        # setup_k8s.sh runs `apt-get -y autoremove` without asking: on a server with packages nobody needs any more, that removes them
        rc, out = sh("apt-get -s autoremove 2>/dev/null | grep '^Remv' | awk '{print $2}'", 60)
        gone = [x for x in (out or "").split() if x]
        add("Nothing for apt autoremove to remove", "no unused package (the Kubernetes install script runs `apt-get autoremove`)",
            ", ".join(gone[:6]) + (f" and {len(gone) - 6} more" if len(gone) > 6 else "") if gone else "none", not gone,
            "Run `sudo apt autoremove` yourself first and look at what it removes, or install Kubernetes yourself and point the agent at it.")
    ready = [n for n in nodes if any(c.get("type") == "Ready" and c.get("status") == "True" for c in (n.get("status") or {}).get("conditions") or [])
             and not (n.get("spec") or {}).get("unschedulable")]
    if not (no_cluster and plan_k8s):
        add("Nodes", "one Ready, schedulable node", f"{len(ready)} of {len(nodes)}", bool(ready), "Bring a node to Ready.")
    cpu = sum(cpu_m((n["status"].get("allocatable") or {}).get("cpu")) for n in ready) / 1000
    mem = sum(mem_gb((n["status"].get("allocatable") or {}).get("memory")) for n in ready)
    if not (no_cluster and plan_k8s):
        add("CPUs", f"{cfg.need_cpu}", f"{cpu:g}", cpu >= cfg.need_cpu, "The cluster is too small for the SMO.", ratio=cpu / max(cfg.need_cpu, 1))
        add("Memory", f"{cfg.need_mem_gb} GB", f"{mem:.0f} GB", mem >= cfg.need_mem_gb, "The cluster is too small for the SMO.", ratio=mem / max(cfg.need_mem_gb, 1))
    # the SMO shares the cluster with what runs there now: what is still unreserved
    used_cpu = sum(cpu_m(((c.get("resources") or {}).get("requests") or {}).get("cpu")) for p in pods
                   if (p.get("status") or {}).get("phase") in ("Running", "Pending") for c in (p.get("spec") or {}).get("containers") or []) / 1000
    used_mem = sum(mem_gb(((c.get("resources") or {}).get("requests") or {}).get("memory")) for p in pods
                   if (p.get("status") or {}).get("phase") in ("Running", "Pending") for c in (p.get("spec") or {}).get("containers") or [])
    if ready:
        free_c, free_m = cpu - used_cpu, mem - used_mem
        # the pods now running reserve part of it: a warning, not a block (the SMO's own requests are small)
        add("Unreserved CPUs", f"{cfg.need_cpu}", f"{free_c:g}", free_c >= cfg.need_cpu, "What runs on this cluster already reserves most of it.")
        add("Unreserved memory", f"{cfg.need_mem_gb} GB", f"{free_m:.0f} GB", free_m >= cfg.need_mem_gb, "What runs on this cluster already reserves most of it.")

    rc, out = sh("df -P -BG /dockerdata-nfs 2>/dev/null || df -P -BG /", 10)
    free = 0
    m = re.search(r"\s(\d+)G\s+\d+%", out or "")
    if m:
        free = int(m.group(1))
    add("Disk", f"{cfg.need_disk_gb} GB free", f"{free} GB", free >= cfg.need_disk_gb, "Free disk space where /dockerdata-nfs lives.", ratio=free / max(cfg.need_disk_gb, 1))

    # a host firewall that drops routed traffic breaks pod networking (Kubernetes sets bridge-nf-call-iptables): the agent
    # says so and never changes the operator's firewall
    rc, out = sh("sudo -n ufw status verbose 2>/dev/null", 15)
    if "Status: active" in (out or ""):
        routed = (re.search(r"(\w+) \(routed\)", out) or [None, "deny"])[1]
        add("Host firewall (ufw)", "inactive, or routed traffic allowed", f"active, routed: {routed}", routed == "allow",
            "ufw drops the traffic between pods. Run `sudo ufw default allow routed` (or `sudo ufw disable`) yourself: this agent never changes your firewall.")
    rc, out = sh(". /etc/os-release 2>/dev/null; echo \"$PRETTY_NAME\"; uname -m", 10)
    lines = (out or "").strip().splitlines()
    osn, arch = (lines[0] if lines else "unknown"), (lines[-1] if len(lines) > 1 else "unknown")
    add("Operating system", "Ubuntu on x86_64 (the scripts use apt-get and amd64 downloads)", f"{osn}, {arch}",
        osn.lower().startswith("ubuntu") and arch == "x86_64", "Untested elsewhere: the install scripts may fail here.")

    # what the scripts install themselves: said as such, never a block
    rc, out = sh("helm version --template='{{.Version}}' 2>/dev/null", 10)
    h = ver(out) if rc == 0 else ()
    if h and h >= HELM_MAX:
        add("Helm", "3.12.0 or newer, below 4.0.0", out.strip(), False, "Install Helm 3 (the smo-install scripts do not work with Helm 4).")
    else:
        add("Helm", "3.12.0 or newer, below 4.0.0", out.strip() if h else "not installed", bool(h) and h >= HELM_MIN,
            "layer-0/0-setup-helm3.sh installs Helm 3.12.3.", fixable=True)
    for t in (() if quick else ("git", "make", "yq", "jq", "curl")):
        rc, _ = sh(f"command -v {t}", 10)
        add(t, "installed", "installed" if rc == 0 else "missing", rc == 0,
            "The smo-install scripts install it." if t != "curl" else "Install curl (apt install curl).", fixable=t != "curl")
    rc, out = sh("helm plugin list 2>/dev/null", 20) if not quick else (1, "")
    have = {ln.split()[0] for ln in (out or "").splitlines()[1:] if ln.split()}
    for p in (() if quick else PLUGINS):
        add(f"Helm plugin {p}", "installed", "installed" if p in have else "missing", p in have, "layer-0/0-setup-helm3.sh installs it.", fixable=True)

    # a server on the internet that is slow for a moment is not "unreachable": up to three tries, 20 s each, before it is said
    # all asked at the same time (operator 2026-12-06: Check took ages): a slow line costs one host's time, not the sum of them all
    regs = [] if quick else list(cfg.registries)
    rcs = _reach_all(sh, [url for _, url in ([] if quick else REACH)] + [f"https://{reg}/v2/" for reg in regs])
    for (host, url), rc in zip([] if quick else REACH, rcs):
        add(f"Reach {host}", "reachable", "reachable" if rc == 0 else "no answer", rc == 0, "Allow this server to reach it (firewall, proxy).")
    # the registries the SMO's images come from (read off the pods of a live SMO): a 401 is the registry asking to log in, which is an answer
    for reg, rc in zip(regs, rcs[len(rcs) - len(regs):]):
        add(f"Registry {reg}", "reachable (the SMO's images are pulled from it)", "reachable" if rc == 0 else "no answer", rc == 0,
            "Allow the cluster's nodes to reach it (firewall, proxy), or give them a mirror.")

    if sel is not None:
        _hub_images(cfg, sh, sel, add)

    if sv:
        rc, out = sh(f"{kube} get ns -o json", 30)
        try:
            ns = {n["metadata"]["name"]: (n.get("status") or {}).get("phase") for n in json.loads(out).get("items") or []}
        except ValueError:
            ns = {}
        stuck = [n for n in cfg.namespaces if ns.get(n) == "Terminating"]
        # an SMO this agent did not install is never adopted, cleaned up or wiped: uninstall-all.sh deletes these namespaces,
        # and a stranger's cluster may use them (Strimzi, a MariaDB operator ...)
        present = [n for n in cfg.namespaces if ns.get(n) and ns.get(n) != "Terminating"]
        if not owned:
            add("No SMO already on this cluster", "none of the SMO's namespaces exist", ", ".join(present) + " exist" if present else "none", not present,
                "This agent only manages an SMO it installed itself, and never removes one it did not. Use a cluster without them, "
                "or remove them yourself first.")
        add("Earlier uninstall finished", "no namespace of the SMO still being deleted", ", ".join(stuck) + " still deleting" if stuck else "yes", not stuck,
            "Wait for it: an install into a namespace that is being deleted fails.")

    cluster = _shared_cluster(cfg, sh, kube, checks, add, nodes, pods, ready, cpu, mem, used_cpu, used_mem, owned) if sv else {"exists": False}

    # the RAN never shares a server with the SMO: no override. Read-only, before anything changes. An SMO this agent already installed is
    # said (a warning), never removed because of it.
    why = ran_signals(cfg, sh, kube, set(ns) if sv else None, target, info)
    add("No RAN on this server", "no RAN on this server, or a warning: the SMO then shares its CPU and memory (operator 2026-11-29)",
        "; ".join(why) if why else "none", not why,
        "Allowed: the SMO shares this server's CPU and memory with the RAN. On a busy RAN server, a server of its own is better.")

    advisory = ("Unreserved", "Operating system", "No RAN on this server")           # said, never a block (a RAN server is allowed)
    blocks = [c for c in checks if not c["ok"] and not c["fixable"] and not c["soft"] and not c["name"].startswith(advisory)]
    warns = [c for c in checks if not c["ok"] and (c["soft"] or c["name"].startswith(advisory))]
    prep = [c for c in checks if c["fixable"]]
    return {
        "flavour": flavour, "target": target, "t": time.time(), "checks": checks, "cluster": cluster,
        "verdict": "incompatible" if blocks else "prepare" if prep else "ready",
        "problems": [{"level": "block", "text": f"{c['name']}: needs {c['need']}; found: {c['found']}.", "fix": c.get("fix", "")} for c in blocks]
                    + [{"level": "warn", "text": f"{c['name']}: needs {c['need']}; found: {c['found']}.", "fix": c.get("fix", "")} for c in warns],
        "prepare": [f"{c['name']}: {c['fix']}" for c in prep],
    }


def _shared_cluster(cfg, sh, kube, checks, add, nodes, pods, ready, cpu, mem, used_cpu, used_mem, owned) -> dict:
    """What the SMO needs of a cluster that is already there, and what it would share it with. Every check is a read."""
    # rights: the SMO makes namespaces, CRDs, storage classes and volumes
    rc, out = sh(f"{kube} auth can-i '*' '*' --all-namespaces", 30)
    lines = (out or "").strip().splitlines()
    answer = lines[-1].strip() if lines else ""
    add("Cluster-admin rights", "yes (the SMO creates CRDs, namespaces, storage classes and volumes)", answer or "no answer", rc == 0 and answer == "yes",
        "Use the cluster's admin kubeconfig.")

    # health of what is there: a node under pressure evicts pods, and DNS is what the SMO's services find each other by
    pressure = [f"{n['metadata']['name']}: {c['type']}" for n in ready for c in (n.get("status") or {}).get("conditions") or []
                if c.get("type") in ("DiskPressure", "MemoryPressure", "PIDPressure") and c.get("status") == "True"]
    add("Nodes under pressure", "none (disk, memory, PIDs)", ", ".join(pressure) if pressure else "none", not pressure,
        "Free what the node is short of first: the SMO would be evicted from it.")
    notready = [n["metadata"]["name"] for n in nodes if n not in ready]
    if notready:
        add("Other nodes", "all Ready and schedulable", f"not usable: {', '.join(notready)}", False, "Not a block: the SMO goes on the nodes that are ready.")
        checks[-1]["ok"], checks[-1]["advisory"] = True, True
    dns = [p for p in pods if p["metadata"]["namespace"] == "kube-system" and (
        ((p["metadata"].get("labels") or {}).get("k8s-app") == "kube-dns")          # the standard label (kubeadm, RKE2, K3s)
        or "coredns" in p["metadata"]["name"] or p["metadata"]["name"].startswith("kube-dns"))]
    dns_ok = [p for p in dns if (p.get("status") or {}).get("phase") == "Running"
              and all(c.get("ready") for c in (p["status"].get("containerStatuses") or []))]
    add("Cluster DNS", "a CoreDNS pod running (the SMO's services find each other by name)", f"{len(dns_ok)} of {len(dns)} running", bool(dns_ok),
        "Repair the cluster's DNS first.")

    # room: pods (the kubelet's limit is per node, 110 by default) beside CPU and memory
    slots = sum(int((n["status"].get("allocatable") or {}).get("pods") or 0) for n in ready)
    # the room that is left for the SMO: the pods of the SMO's own namespaces are not counted against it (a fresh deploy has none, and a
    # reinstall removes them first)
    running = sum(1 for p in pods if (p.get("status") or {}).get("phase") in ("Running", "Pending") and p["metadata"]["namespace"] not in cfg.namespaces)
    add("Pod slots", f"{cfg.need_pods} free (the SMO is about 70 pods)", f"{slots - running} free of {slots}", slots - running >= cfg.need_pods,
        "Raise the kubelet's maxPods or add a node: a node takes 110 pods by default.", ratio=(slots - running) / max(cfg.need_pods, 1))

    # what it would collide with
    services = _items(sh, f"{kube} get svc -A -o json", 60)
    held = {}
    for sv_ in services:
        ns = sv_["metadata"]["namespace"]
        if ns in cfg.namespaces:
            continue                                     # the SMO's own namespaces: whether they are there at all is the check "No SMO already on this cluster"
        for pt in (sv_.get("spec") or {}).get("ports") or []:
            if pt.get("nodePort") in cfg.smo_node_ports:
                held[pt["nodePort"]] = f"{ns}/{sv_['metadata']['name']}"
    add("The SMO's NodePorts free", f"none of {', '.join(str(x) for x in cfg.smo_node_ports[:5])} ... ({len(cfg.smo_node_ports)}) held by another service",
        ", ".join(f"{k} ({v})" for k, v in sorted(held.items())) if held else "free", not held,
        "Another service holds a port the SMO exposes its dashboards on: move that service to another NodePort.")
    rc, out = sh(f"{kube} get crd -o name", 60)
    crds = [x.split("/")[-1] for x in (out or "").splitlines() if rc == 0]
    foreign = [c for c in crds if any(c.endswith("." + g) or c.endswith(g) for g in SMO_CRD_GROUPS)]
    rc, out = sh(f"{kube} get sc -o name", 30)
    classes = [x.split("/")[-1] for x in (out or "").splitlines() if rc == 0]
    foreign_sc = [SMO_STORAGE_CLASS] if SMO_STORAGE_CLASS in classes else []
    # CRDs an earlier SMO left (Helm keeps CRDs when it uninstalls): no object of any of them and no Strimzi or MariaDB operator
    # running = nobody uses them, so the deploy removes them first; any in use is somebody else's install
    unused = False
    if foreign and not foreign_sc:
        rc, n = sh(f"{kube} get {','.join(foreign)} -A -o name 2>/dev/null | wc -l", 60)
        ro, ops = sh(f"{kube} get deploy -A -o name 2>/dev/null | grep -cE 'strimzi-cluster-operator|mariadb-operator'", 30)
        unused = rc == 0 and n.strip() == "0" and ops.strip() in ("", "0")
    if not owned and unused:
        add("No operator or storage class of the SMO's already there", "no Strimzi or MariaDB CRD in use",
            f"{len(foreign)} unused CRDs an earlier SMO left (no object of them, no operator)", False,
            "The deploy removes them first.", fixable=True)
    elif not owned:
        # the SMO's charts install Strimzi's and MariaDB's operators with their CRDs; Helm refuses to take over CRDs somebody else made
        add("No operator or storage class of the SMO's already there", "no Strimzi or MariaDB CRD, no storage class smo-storage",
            ", ".join((foreign[:4] + foreign_sc)) + (f" and {len(foreign) - 4} more" if len(foreign) > 4 else "") if (foreign or foreign_sc) else "none",
            not (foreign or foreign_sc),
            "Another install of Strimzi, the MariaDB operator or a storage class of that name is on this cluster, in use: the SMO's install "
            "would fail on it. Use a cluster without them.")

    others = sorted({p["metadata"]["namespace"] for p in pods if p["metadata"]["namespace"] not in cfg.namespaces + SYSTEM_NAMESPACES})
    other_pods = sum(1 for p in pods if p["metadata"]["namespace"] in others and (p.get("status") or {}).get("phase") in ("Running", "Pending"))
    return {"exists": True, "nodes": len(nodes), "ready": len(ready), "cpu": round(cpu, 1), "mem_gb": round(mem), "free_cpu": round(cpu - used_cpu, 1),
            "free_mem_gb": round(mem - used_mem), "other_namespaces": others, "other_pods": other_pods, "shared": bool(others),
            "adds": [f"namespaces {', '.join(cfg.namespaces)}", f"{len(cfg.smo_node_ports)} NodePorts ({cfg.smo_node_ports[0]}-{cfg.smo_node_ports[-1]})",
                     f"storage class {SMO_STORAGE_CLASS} and OpenEBS (volumes under /dockerdata)", "the CRDs of Strimzi and the MariaDB operator"],
            "leaves": ("every other namespace, workload, volume and the cluster's own settings: " + ", ".join(others[:6]) + (" ..." if len(others) > 6 else "")) if others
            else "nothing else runs here"}


def _reach_all(sh, urls: list[str]) -> list[int]:
    """One exit code per URL (0 = it answered). Every URL is asked at the same time, each with its own three tries."""
    if not urls:
        return []
    jobs = []
    for i, url in enumerate(urls):
        try3 = _TRIES.format(cmd=f"curl -sS -m 20 -o /dev/null -w '%{{http_code}}' {url}")
        jobs.append(f'( ( {try3} ) >/dev/null 2>&1; echo "@@ {i} $?" ) &')
    _, out = sh("\n".join(jobs) + "\nwait\n", 100)
    rcs = [1] * len(urls)                                 # a URL with no line back did not answer
    for ln in (out or "").splitlines():
        p = ln.split()
        if len(p) == 3 and p[0] == "@@" and p[1].isdigit() and p[2].isdigit() and int(p[1]) < len(urls):
            rcs[int(p[1])] = int(p[2])
    return rcs


def _hub_images(cfg, sh, sel: dict, add) -> None:
    """Every image of the choice must be on our Docker Hub: the agent installs from nowhere else. One that is not (the admin team has not pushed it
    yet) blocks the deploy by name, before anything is changed."""
    hub = images.hub_of(cfg.image_hub)
    targets = [r["target"] for r in images.required(sel, hub)]
    rc, out = sh(images.check_script(targets), 300)
    missing, unchecked = images.parse_check(out, targets)
    if missing:
        found = f"{len(missing)} of {len(targets)} are not on {hub}: " + ", ".join(missing)
    elif unchecked:
        found = f"Docker Hub did not answer for {len(unchecked)} of {len(targets)}: " + ", ".join(unchecked[:6])
    else:
        found = "all there"
    fix = (images.PUSH_HINT[0].upper() + images.PUSH_HINT[1:] + " (and the repositories must be public), then check again.") if missing \
        else "Allow this server to reach registry-1.docker.io and auth.docker.io, then check again."
    add(f"Images on Docker Hub ({hub})", f"all {len(targets)} images of this choice on {hub} ({images.PUSH_HINT})", found, not missing and not unchecked, fix)
