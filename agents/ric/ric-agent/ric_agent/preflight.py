# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Can the Near-RT RIC be deployed on this server's cluster? Every requirement, found against needed. Every check is a read, run ON
THE TARGET through the runner (`sh`); nothing is changed here.

A check that fails is one of three kinds:
  fixable   the deploy installs it itself (Helm 3, git, curl, python3, and Kubernetes when asked on a bare server): "prepare"
  blocking  nothing here can fix it (too old, too small, no registry, a stranger's RIC or cluster roles, a NodePort in use ...)
  advisory  said, never a block (the OS, reserved resources, GitHub as a fallback, an image that could not be looked up)

The RAN on this server is a warning, never a block (operator 2026-11-29: everything may run on one server; ran_reasons
below reads whether the RAN runs there, read-only).

The numbers are those of a live M-release RIC (2026-11-20): 14 pods, ~0.7 GiB, no resource requests (config.py).
"""
from __future__ import annotations

import json
import re
import time

from . import images

SOFT_AT = float(__import__('os').environ.get('TOSSI_RIC_SOFT_AT', '0.75'))   # a resource at >= 75% of the need: a condition, not a refusal

K8S_MIN = (1, 30)
HELM_MIN, HELM_MAX = (3, 0, 0), (4, 0, 0)
MANIFEST_ACCEPT = ("application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json, "
                   "application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json")
ADVISORY = ("Operating system", "Reach github.com", "Images (not looked up)", "Unreserved", "Other nodes", "RAN on this server")
KONG_CRD_GROUP = "configuration.konghq.com"          # shared with the SMO's Kong (the same chart): never a block, never deleted
SYSTEM_NAMESPACES = ("kube-system", "kube-public", "kube-node-lease", "default", "calico-system", "calico-apiserver", "tigera-operator",
                     "local-path-storage", "cert-manager", "ingress-nginx", "metallb-system")


# ---- the RAN guard ----------------------------------------------------------------------------------------------------------
# The rule is about the RAN RUNNING on a server, nothing else. S1 is the operator's word (a server's role, TOSSI_RIC_RAN_SERVERS); S2 a
# gNB process runs (RAN_PROBE, the exact command name); S3 a pod of a RAN Helm release is Running. The agents that manage the RAN (the
# RAN deploy agent, the NMS's ran-agents / ran-live, TossiANAF's cu/du agent templates, the O1 integration) live on the platform host and
# are not the RAN; a RAN chart that is installed but runs no pod is not a running RAN either.
RAN_CHARTS = ("tossi-ran", "tossi-ran-cu", "tossi-ran-du", "tossi-ran-ru-emulator", "tossi-ran-rfsim-testbed", "oai-nrue-rfsim", "srsue-zmq",
              "isac-node", "leo-tracker", "tossi-ptp")               # Helm charts that are the RAN (by chart name, not by prefix)
# One read-only command, run ON THE TARGET (here or over SSH): it prints "proc gnb" or nothing; a command that is not there prints nothing.
RAN_PROBE = r"""ps -eo comm 2>/dev/null | grep -qx gnb && echo "proc gnb"
true
"""
CHART_VERSION = re.compile(r"-v?\d+(?:\.\d+){1,3}(?:[-+][\w.]+)?$")
RAN_FIX = "Allowed: the RIC shares this server's CPU and memory with the RAN. On a busy RAN server, a server of its own is better."


def chart_name(chart: str) -> str:
    """A Helm `chart` field ("tossi-ran-cu-0.1.0") without its version: the exact chart name ("tossi-ran-cu")."""
    return CHART_VERSION.sub("", chart or "")


def running_ran(releases: list, pods: list) -> list[str]:
    """The RAN Helm releases that have a Running pod, in words. A pod is the release's by its Helm labels or by its name
    ("<release>-..."), in the release's namespace."""
    out = []
    for r in releases:
        if not isinstance(r, dict):
            continue
        chart, name, ns = chart_name(str(r.get("chart") or "")), str(r.get("name") or ""), str(r.get("namespace") or "")
        if not name or chart not in RAN_CHARTS:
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


def ran_reasons(cfg, sh, target: str, info: dict | None = None) -> list[str]:
    """Why the RAN runs on this server, one sentence per signal; empty: it does not. Read-only."""
    why: list[str] = []
    info = info or {}
    if str(info.get("role") or "") == "ran":
        why.append("it is declared a RAN server (its role is ran)")
    if target in cfg.ran_servers or str(info.get("name") or "") in cfg.ran_servers:
        why.append("it is named in TOSSI_RIC_RAN_SERVERS")
    rc, out = sh(RAN_PROBE, 60)
    if rc == 0 and any(line.strip() == "proc gnb" for line in (out or "").splitlines()):
        why.append("a gNB process (gnb) is running")
    rc, out = sh("helm list -A -o json", 30)
    try:
        releases = json.loads(out) if rc == 0 and (out or "").strip() else []
    except ValueError:
        releases = []
    releases = [r for r in releases if isinstance(r, dict)] if isinstance(releases, list) else []
    if any(chart_name(str(r.get("chart") or "")) in RAN_CHARTS for r in releases):
        rc, out = sh("kubectl get pods -A -o json", 60)
        try:
            pods = (json.loads(out).get("items") or []) if rc == 0 else []
        except (ValueError, AttributeError):
            pods = []
        why += running_ran(releases, pods)
    return list(dict.fromkeys(why))

# a command that may meet a slow moment of a server on the internet: tried up to three times, 3 s apart; its last exit code counts
_TRIES = "for t in 1 2 3; do {cmd} && exit 0; [ $t = 3 ] || sleep ${{TOSSI_RIC_RETRY_S:-3}}; done; exit 1"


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


def cluster_names(cfg) -> dict:
    """The cluster-scoped objects the RIC's charts make (read off the live RIC's Helm manifests), by kind."""
    p = cfg.release_prefix
    roles = [f"{p}-infrastructure-kong", f"{p}-infrastructure-prometheus-server", f"{p}-infrastructure-prometheus-alertmanager",
             "svcacct-ricplt-appmgr-ricxapp-access", "svcacct-ricplt-appmgr-ricxapp-getappconfig"]
    return {"clusterrole": roles, "clusterrolebinding": roles[:3], "validatingwebhookconfiguration": [f"{p}-infrastructure-kong-validations"]}


def _items(sh, cmd: str, timeout: int = 60) -> list[dict]:
    rc, out = sh(cmd, timeout)
    try:
        return json.loads(out).get("items") or [] if rc == 0 else []
    except ValueError:
        return []


def _code(sh, cmd: str, tries: int = 3, answers: tuple = ("200", "404")) -> str:
    """The HTTP code of a lookup, tried up to `tries` times: the registries answer slowly or not at all now and then (000 = timeout),
    and only the codes in `answers` are answers."""
    code = ""
    for _ in range(tries):
        rc, out = sh(cmd, 40)
        out = (out or "").strip().splitlines()
        code = out[-1].strip() if out else ""
        if code in answers:
            break
    return code


# an image Docker Hub has said is there, kept HUB_OK_S: a second Check never asks again (a missing one is always asked again,
# so an image pushed meanwhile shows at once)
_HUB_OK: dict[str, float] = {}
HUB_OK_S = 600


def hub_image_checks(sh, hub: str) -> tuple[list[str], list[str], list[str]]:
    """The same, for our own Docker Hub (TOSSI_RIC_IMAGE_HUB): every image the RIC pulls as <hub>/<name>:<tag>. Only registry-1.docker.io is asked.

    What the real Docker Hub answers (seen 2026-11-20, anonymous token): 200 = the tag is there; 404 = the repository is there and the tag is
    not; 401 UNAUTHORIZED = the repository does not exist yet, or it is private. The nodes pull anonymously (no pull secret for the hub), so a
    401 with a good token is an image that cannot be pulled: missing, like a 404. No token at all (the auth server did not answer) is "unknown".

    Every image is asked at once, in one batch on the target, and a second batch only for those that did not answer (live 2026-12-06 four:
    one after another, three tries of 12 s + 12 s each, the Check took many minutes on a slow line)."""
    imgs = list(images.hub_images(hub))
    now = time.time()
    codes: dict[str, str] = {f"{n}:{t}": "200" for n, t in imgs if now - _HUB_OK.get(f"{n}:{t}", 0) < HUB_OK_S}
    todo = [(n, t) for n, t in imgs if f"{n}:{t}" not in codes]
    for _ in range(2):
        if not todo:
            break
        script = "d=$(mktemp -d); "
        for i, (name, tag) in enumerate(todo):
            script += (f"( tok=$(curl -s -m 12 'https://auth.docker.io/token?service=registry.docker.io&scope=repository:{name}:pull' | "
                       "python3 -c 'import sys,json;print(json.load(sys.stdin)[\"token\"])' 2>/dev/null); "
                       f"if [ -n \"$tok\" ]; then curl -s -m 12 -o /dev/null -w '%{{http_code}}' -I -H \"Authorization: Bearer $tok\" "
                       f"-H 'Accept: {MANIFEST_ACCEPT}' https://registry-1.docker.io/v2/{name}/manifests/{tag} > $d/{i}; "
                       f"else echo 000 > $d/{i}; fi ) & ")
        script += f"wait; for i in $(seq 0 {len(todo) - 1}); do echo \"@@ $i $(cat $d/$i 2>/dev/null || echo 000)\"; done; rm -rf $d"
        rc, out = sh(script, 60)
        got = {}
        for line in (out or "").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "@@" and parts[1].isdigit():
                got[int(parts[1])] = parts[2][-3:]
        left = []
        for i, (name, tag) in enumerate(todo):
            code = got.get(i, "000")
            if code in ("200", "404", "401"):
                codes[f"{name}:{tag}"] = code
                if code == "200":
                    _HUB_OK[f"{name}:{tag}"] = time.time()
            else:
                left.append((name, tag))
        todo = left
    missing, unknown, ok = [], [], []
    for name, tag in imgs:
        code = codes.get(f"{name}:{tag}", "000")
        (ok if code == "200" else missing if code in ("404", "401") else unknown).append(f"docker.io/{name}:{tag}")
    return missing, unknown, ok


def run_checks(cfg, sh, target: str, owned: bool = False, plan_k8s: bool = False, quick: bool = False, info: dict | None = None) -> dict:
    """sh(cmd, timeout) -> (rc, output), run on the target with the RIC's own Helm environment; owned: this agent installed the RIC
    there (what is in the RIC's namespaces is then its own); plan_k8s: the deploy may install Kubernetes on a server that has none;
    quick: only what tells whether the RIC can go here (the survey of a server before it is chosen): not the tools, the registries and
    the images; info: the server's description (its role) from targets.py."""
    checks: list[dict] = []

    def add(name, need, found, ok, fix="", fixable=False, ratio=None):
        # ratio (found / needed) of a resource: within reach (>= SOFT_AT) is a condition the operator is told, not a refusal
        # (operator 2026-11-27: "don't refuse everything; where it can run with a condition, say it in yellow")
        soft = not ok and ratio is not None and ratio >= SOFT_AT
        checks.append({"name": name, "need": need, "found": found, "ok": bool(ok), "fixable": bool(fixable and not ok), "soft": soft,
                       **({"fix": fix} if fix and not ok else {})})

    for msg in cfg.problems():
        add("Settings", "valid", msg, False, "Change the setting (TOSSI_RIC_*).")

    rc, out = sh("sudo -n true", 10)
    add("sudo without a password", "yes (the prerequisites and the volume folders need root)", "yes" if rc == 0 else "no", rc == 0,
        "Give the agents' user passwordless sudo on this server (or let them log in as root).")

    # the RAN never shares a server with the RIC (the SMO may): before anything else, no exception, no setting that allows it. A RIC this
    # agent installed there stays (it is never removed because of this): said as a warning
    ran = ran_reasons(cfg, sh, target, info)
    need_ran = "no RAN on this server, or a warning: the RIC then shares its CPU and memory (operator 2026-11-29)"
    add("RAN on this server", need_ran, "; ".join(ran) if ran else "none", not ran, RAN_FIX)   # advisory: a warning, never a block

    rc, out = sh("kubectl version -o json", 30)
    sv = {}
    try:
        sv = json.loads(out).get("serverVersion") or {}
    except ValueError:
        pass
    k = ver(sv.get("gitVersion", ""))
    no_cluster = not sv
    if no_cluster and plan_k8s:
        add("Kubernetes", f"v{K8S_MIN[0]}.{K8S_MIN[1]} or newer", "no cluster reached", False,
            f"The deploy installs Kubernetes {cfg.k8s_version} here (it/dep's setup_k8s.sh: containerd, kubeadm, Calico; swap is turned off "
            "for good, /etc/fstab and sysctl are edited).", fixable=True)
    else:
        add("Kubernetes", f"v{K8S_MIN[0]}.{K8S_MIN[1]} or newer", sv.get("gitVersion") or "no cluster reached", bool(k) and k[:2] >= K8S_MIN,
            "Install Kubernetes 1.30 or newer and give the agent its admin kubeconfig, or ask the deploy to install it on this server "
            "(a server without any Kubernetes part).")

    nodes = _items(sh, "kubectl get nodes -o json", 30) if sv else []
    pods = _items(sh, "kubectl get pods -A -o json", 60) if sv else []
    if no_cluster and plan_k8s:
        rc, out = sh("nproc; free -g | awk '/^Mem:/{print $2}'", 10)
        hv = (out or "").split()
        hc, hm = (int(hv[0]), int(hv[1])) if len(hv) >= 2 and hv[0].isdigit() and hv[1].isdigit() else (0, 0)
        add("CPUs on this server", f"{cfg.need_cpu}", str(hc), hc >= cfg.need_cpu, "The server is too small for the RIC.", ratio=hc / max(cfg.need_cpu, 1))
        add("Memory on this server", f"{cfg.need_mem_gb} GB", f"{hm} GB", hm >= cfg.need_mem_gb, "The server is too small for the RIC.", ratio=hm / max(cfg.need_mem_gb, 1))
        # setup_k8s.sh runs `apt-get -y autoremove` without asking: on a server with packages nobody needs any more, that removes them
        rc, out = sh("apt-get -s autoremove 2>/dev/null | grep '^Remv' | awk '{print $2}'", 60)
        gone = [x for x in (out or "").split() if x]
        add("Nothing for apt autoremove to remove", "no unused package (the Kubernetes install script runs `apt-get autoremove`)",
            ", ".join(gone[:6]) + (f" and {len(gone) - 6} more" if len(gone) > 6 else "") if gone else "none", not gone,
            "Run `sudo apt autoremove` yourself first and look at what it removes, or install Kubernetes yourself.")
    ready = [n for n in nodes if any(c.get("type") == "Ready" and c.get("status") == "True" for c in (n.get("status") or {}).get("conditions") or [])
             and not (n.get("spec") or {}).get("unschedulable")]
    cpu = sum(cpu_m((n["status"].get("allocatable") or {}).get("cpu")) for n in ready) / 1000
    mem = sum(mem_gb((n["status"].get("allocatable") or {}).get("memory")) for n in ready)
    used_cpu = sum(cpu_m(((c.get("resources") or {}).get("requests") or {}).get("cpu")) for p in pods
                   if (p.get("status") or {}).get("phase") in ("Running", "Pending") for c in (p.get("spec") or {}).get("containers") or []) / 1000
    used_mem = sum(mem_gb(((c.get("resources") or {}).get("requests") or {}).get("memory")) for p in pods
                   if (p.get("status") or {}).get("phase") in ("Running", "Pending") for c in (p.get("spec") or {}).get("containers") or [])
    if not (no_cluster and plan_k8s):
        add("Nodes", "one Ready, schedulable node", f"{len(ready)} of {len(nodes)}", bool(ready), "Bring a node to Ready.")
        add("CPUs", f"{cfg.need_cpu}", f"{cpu:g}", cpu >= cfg.need_cpu, "The cluster is too small for the RIC.", ratio=cpu / max(cfg.need_cpu, 1))
        add("Memory", f"{cfg.need_mem_gb} GB", f"{mem:.0f} GB", mem >= cfg.need_mem_gb, "The cluster is too small for the RIC.", ratio=mem / max(cfg.need_mem_gb, 1))
    if ready:
        # what runs there reserves part of it: said, never a block (the RIC itself requests nothing)
        add("Unreserved CPUs", f"{cfg.need_cpu}", f"{cpu - used_cpu:g}", cpu - used_cpu >= cfg.need_cpu, "What runs on this cluster already reserves most of it.")
        add("Unreserved memory", f"{cfg.need_mem_gb} GB", f"{mem - used_mem:.0f} GB", mem - used_mem >= cfg.need_mem_gb,
            "What runs on this cluster already reserves most of it.")

    # the images (~1.2 GB) go to the container runtime's folder, the RIC's two small volumes to /mnt
    rc, out = sh("df -P -BG /var/lib/containerd 2>/dev/null || df -P -BG /", 10)
    m = re.search(r"\s(\d+)G\s+\d+%", out or "")
    free = int(m.group(1)) if m else 0
    add("Disk", f"{cfg.need_disk_gb} GB free", f"{free} GB", free >= cfg.need_disk_gb, "Free disk space on this server (the RIC's images and volumes).", ratio=free / max(cfg.need_disk_gb, 1))

    # a host firewall that drops routed traffic breaks pod networking: said, never changed
    rc, out = sh("sudo -n ufw status verbose 2>/dev/null", 15)
    if "Status: active" in (out or ""):
        routed = (re.search(r"(\w+) \(routed\)", out) or [None, "deny"])[1]
        add("Host firewall (ufw)", "inactive, or routed traffic allowed", f"active, routed: {routed}", routed == "allow",
            "ufw drops the traffic between pods. Run `sudo ufw default allow routed` yourself: this agent never changes your firewall.")
    rc, out = sh(". /etc/os-release 2>/dev/null; echo \"$PRETTY_NAME\"; uname -m", 10)
    lines = (out or "").strip().splitlines()
    osn, arch = (lines[0] if lines else "unknown"), (lines[-1] if len(lines) > 1 else "unknown")
    add("Operating system", "Ubuntu on x86_64 or aarch64", f"{osn}, {arch}", osn.lower().startswith("ubuntu") and arch in ("x86_64", "aarch64"),
        "Untested elsewhere: the prerequisites are installed with apt-get.")

    # what the deploy installs itself, only when missing: said as such, never a block
    rc, out = sh("helm version --template='{{.Version}}' 2>/dev/null", 10)
    h = ver(out) if rc == 0 else ()
    if not h:
        add("Helm", "3.x (below 4.0.0)", "not installed", False, f"The deploy installs Helm {cfg.helm_version} (from get.helm.sh) to /usr/local/bin.", fixable=True)
    else:
        add("Helm", "3.x (below 4.0.0)", out.strip(), HELM_MIN <= h < HELM_MAX,
            "Install Helm 3: the RIC's scripts do not work with Helm 2, and are untested with Helm 4. This agent never replaces a Helm that is there.")
    for t in (() if quick else ("git", "curl", "python3")):
        rc, _ = sh(f"command -v {t}", 10)
        add(t, "installed", "installed" if rc == 0 else "missing", rc == 0, "The deploy installs it (apt-get install).", fixable=True)

    if not quick:
        reach = {}
        for host, url in (("gerrit.o-ran-sc.org", "https://gerrit.o-ran-sc.org/r/ric-plt/ric-dep"), ("github.com", "https://github.com")):
            rc, out = sh(_TRIES.format(cmd=f"curl -sS -m 20 -o /dev/null -w '%{{http_code}}' {url}"), 80)
            reach[host] = rc == 0
        add("Reach the ric-dep repository", "gerrit.o-ran-sc.org or github.com", "reachable" if reach["gerrit.o-ran-sc.org"] or reach["github.com"] else "no answer",
            reach["gerrit.o-ran-sc.org"] or reach["github.com"], "Allow this server to reach gerrit.o-ran-sc.org (or github.com).")
        add("Reach github.com", "reachable (the fallback for gerrit)", "reachable" if reach["github.com"] else "no answer", reach["github.com"],
            "Allow this server to reach github.com.")
        if not h:
            rc, out = sh(_TRIES.format(cmd="curl -sS -m 20 -o /dev/null -w '%{http_code}' https://get.helm.sh"), 80)
            add("Reach get.helm.sh", "reachable (Helm is installed from it)", "reachable" if rc == 0 else "no answer", rc == 0,
                "Allow this server to reach get.helm.sh, or install Helm 3 yourself.")
        # the registries the RIC's images come from (read off the pods of a live RIC): a 401 is the registry asking to log in, an answer
        regs = {}
        for reg in cfg.registries:
            rc, out = sh(_TRIES.format(cmd=f"curl -sS -m 20 -o /dev/null -w '%{{http_code}}' https://{reg}/v2/"), 80)
            regs[reg] = rc == 0
            add(f"Registry {reg}", "reachable (the RIC's images are pulled from it)", "reachable" if rc == 0 else "no answer", rc == 0,
                "Allow this server's nodes to reach it (firewall, proxy), or give them a mirror.")
        if all(regs.values()):
            missing, unknown, _ = hub_image_checks(sh, cfg.image_hub)
            add("Images exist", f"every image of the RIC is on docker.io/{cfg.image_hub} (our Docker Hub), with the tag its source has",
                ", ".join(missing) + (" are missing" if len(missing) > 1 else " is missing") if missing else "all there", not missing,
                f"The admin team must push the images from {images.PUSH_FROM} first (push-with-skopeo.sh or push-with-ctr.sh there), and the "
                f"repositories on docker.io/{cfg.image_hub} must be public (an image that does not exist yet, or a private one, cannot be pulled by the nodes). The agent installs the RIC from there and from nowhere else: it never falls "
                "back to the ONAP, O-RAN SC, quay or GHCR registries. Nothing was changed on this server.")
            if unknown:
                add("Images (not looked up)", "answered", ", ".join(unknown[:4]), False, "The registry did not answer for these; the pull will tell.")

    if sv:
        ns = {n["metadata"]["name"]: (n.get("status") or {}).get("phase") for n in _items(sh, "kubectl get ns -o json", 30)}
        rics = [n for n in cfg.namespaces if ns.get(n) and ns.get(n) != "Terminating"]
        stuck = [n for n in cfg.namespaces if ns.get(n) == "Terminating"]
        if not owned:
            add("No RIC already on this cluster", "none of ricplt, ricinfra, ricxapp exist", ", ".join(rics) + " exist" if rics else "none", not rics,
                "This agent only manages a RIC it installed itself, and never takes over or removes one it did not. Use a cluster without "
                "these namespaces, or remove that RIC yourself first.")
        add("Earlier uninstall finished", "no namespace of the RIC still being deleted", ", ".join(stuck) + " still deleting" if stuck else "yes", not stuck,
            "Wait for it: an install into a namespace that is being deleted fails.")

    cluster = _shared_cluster(cfg, sh, checks, add, nodes, pods, ready, cpu, mem, used_cpu, used_mem, owned) if sv else {"exists": False}

    blocks = [c for c in checks if not c["ok"] and not c["fixable"] and not c["soft"] and not c["name"].startswith(ADVISORY)]
    warns = [c for c in checks if not c["ok"] and (c["soft"] or c["name"].startswith(ADVISORY))]
    prep = [c for c in checks if c["fixable"]]
    return {
        "release": cfg.ref, "sha": cfg.sha, "target": target, "t": time.time(), "checks": checks, "cluster": cluster, "ran": ran,
        "verdict": "incompatible" if blocks else "prepare" if prep else "ready",
        "problems": [{"level": "block", "text": f"{c['name']}: needs {c['need']}; found: {c['found']}.", "fix": c.get("fix", "")} for c in blocks]
                    + [{"level": "warn", "text": f"{c['name']}: needs {c['need']}; found: {c['found']}.", "fix": c.get("fix", "")} for c in warns],
        "prepare": [f"{c['name']}: {c['fix']}" for c in prep],
    }


def _shared_cluster(cfg, sh, checks, add, nodes, pods, ready, cpu, mem, used_cpu, used_mem, owned) -> dict:
    """What the RIC needs of a cluster that is already there, and what it would share it with. Every check is a read."""
    rc, out = sh("kubectl auth can-i '*' '*' --all-namespaces", 30)
    lines = (out or "").strip().splitlines()
    answer = lines[-1].strip() if lines else ""
    add("Cluster-admin rights", "yes (the RIC creates namespaces, cluster roles, an ingress class, a webhook and volumes)", answer or "no answer",
        rc == 0 and answer == "yes", "Use the cluster's admin kubeconfig on that server.")

    # health of what is there: a node under pressure evicts pods, and DNS is how the RIC's components find each other
    pressure = [f"{n['metadata']['name']}: {c['type']}" for n in ready for c in (n.get("status") or {}).get("conditions") or []
                if c.get("type") in ("DiskPressure", "MemoryPressure", "PIDPressure") and c.get("status") == "True"]
    add("Nodes under pressure", "none (disk, memory, PIDs)", ", ".join(pressure) if pressure else "none", not pressure,
        "Free what the node is short of first: the RIC would be evicted from it.")
    notready = [n["metadata"]["name"] for n in nodes if n not in ready]
    if notready:
        add("Other nodes", "all Ready and schedulable", f"not usable: {', '.join(notready)}", False, "Not a block: the RIC goes on the nodes that are ready.")
    dns = [p for p in pods if p["metadata"]["namespace"] == "kube-system" and (
        ((p["metadata"].get("labels") or {}).get("k8s-app") == "kube-dns")          # the standard label (kubeadm, RKE2, K3s)
        or "coredns" in p["metadata"]["name"] or p["metadata"]["name"].startswith("kube-dns"))]
    dns_ok = [p for p in dns if (p.get("status") or {}).get("phase") == "Running"
              and all(c.get("ready") for c in (p["status"].get("containerStatuses") or []))]
    add("Cluster DNS", "a CoreDNS pod running (the RIC's components find each other by name)", f"{len(dns_ok)} of {len(dns)} running", bool(dns_ok),
        "Repair the cluster's DNS first.")

    slots = sum(int((n["status"].get("allocatable") or {}).get("pods") or 0) for n in ready)
    running = sum(1 for p in pods if (p.get("status") or {}).get("phase") in ("Running", "Pending") and p["metadata"]["namespace"] not in cfg.namespaces)
    add("Pod slots", f"{cfg.need_pods} free (the RIC is 14 pods)", f"{slots - running} free of {slots}", slots - running >= cfg.need_pods,
        "Raise the kubelet's maxPods or add a node: a node takes 110 pods by default.", ratio=(slots - running) / max(cfg.need_pods, 1))

    # the RIC's NodePorts: its Kong's (settings) and the two the charts fix
    wanted = {cfg.kong_http: "the RIC's Kong (HTTP)", cfg.kong_tls: "the RIC's Kong (TLS)", cfg.o1_netconf_port: "the o1mediator's NETCONF port (fixed by the chart)",
              cfg.e2term_sctp_port: "the e2term's SCTP port (fixed by the chart)"}
    held: dict[int, str] = {}
    for s in _items(sh, "kubectl get svc -A -o json", 60):
        md = s.get("metadata") or {}
        if md.get("namespace") in cfg.namespaces:
            continue                     # the RIC's own namespaces: whether they are there at all is the check "No RIC already on this cluster"
        for p in (s.get("spec") or {}).get("ports") or []:
            if p.get("nodePort") in wanted:
                held[p["nodePort"]] = f"{md.get('namespace')}/{md.get('name')}"
    add("The RIC's NodePorts free", ", ".join(f"{p} ({w})" for p, w in wanted.items()), ", ".join(f"{p} held by {u}" for p, u in sorted(held.items())) if held else "free",
        not held, "Set another Kong port (TOSSI_RIC_KONG_HTTP / TOSSI_RIC_KONG_TLS). The o1mediator and e2term ports are fixed by the charts: "
        "free them on the cluster or use another cluster.")

    # cluster-scoped objects the RIC's charts make: someone else's of the same name would make the install fail (or be taken over)
    names = cluster_names(cfg)
    classes = [(i.get("metadata") or {}).get("name") for i in _items(sh, "kubectl get ingressclass -o json", 30)]
    found = {}
    for kind, want in names.items():
        rc, out = sh(f"kubectl get {kind} -o name", 30)
        have = {x.split("/")[-1] for x in (out or "").splitlines()} if rc == 0 else set()
        found[kind] = [n for n in want if n in have]
    if not owned:
        add("Ingress class free", f"no IngressClass {cfg.ingress_class}", "exists" if cfg.ingress_class in classes else "none", cfg.ingress_class not in classes,
            "Set another class (TOSSI_RIC_INGRESS_CLASS): the SMO's class `kong` is never used or touched by this agent.")
        taken = [f"{k} {n}" for k, ns in found.items() for n in ns]
        add("No cluster role or webhook of another RIC", "none of the RIC's cluster roles, bindings and its Kong webhook exist",
            ", ".join(taken[:4]) + (f" and {len(taken) - 4} more" if len(taken) > 4 else "") if taken else "none", not taken,
            "Another RIC (or a leftover of one) holds these names on this cluster: remove it yourself first; this agent never takes one over.")
    rc, out = sh("kubectl get crd -o name", 60)
    kong_crds = [x.split("/")[-1] for x in (out or "").splitlines() if rc == 0 and x.strip().endswith("." + KONG_CRD_GROUP)]

    others = sorted({p["metadata"]["namespace"] for p in pods if p["metadata"]["namespace"] not in cfg.namespaces + SYSTEM_NAMESPACES})
    other_pods = sum(1 for p in pods if p["metadata"]["namespace"] in others and (p.get("status") or {}).get("phase") in ("Running", "Pending"))
    return {"exists": True, "nodes": len(nodes), "ready": len(ready), "cpu": round(cpu, 1), "mem_gb": round(mem), "free_cpu": round(cpu - used_cpu, 1),
            "free_mem_gb": round(mem - used_mem), "pod_slots_free": slots - running, "other_namespaces": others, "other_pods": other_pods, "shared": bool(others),
            "adds": [f"namespaces {', '.join(cfg.namespaces)} (14 pods)",
                     f"NodePorts {cfg.kong_http}, {cfg.kong_tls} (its Kong), {cfg.o1_netconf_port} (o1mediator), {cfg.e2term_sctp_port} (e2term SCTP)",
                     f"IngressClass {cfg.ingress_class}", "cluster roles " + ", ".join(names["clusterrole"]),
                     f"webhook {names['validatingwebhookconfiguration'][0]}", "volumes pv-ricplt-e2term-alpha and pv-ricplt-alarmmanager (/mnt on the node)"],
            "shares": (f"the Kong CRDs ({len(kong_crds)} *.{KONG_CRD_GROUP}) that are already there: used as they are, never changed or removed"
                       if kong_crds else f"the Kong CRDs (*.{KONG_CRD_GROUP}) are added; another Kong on the cluster would use them too"),
            "leaves": ("every other namespace, workload, volume, ingress class and the cluster's own settings: " + ", ".join(others[:6])
                       + (" ..." if len(others) > 6 else "")) if others else "nothing else runs here"}
