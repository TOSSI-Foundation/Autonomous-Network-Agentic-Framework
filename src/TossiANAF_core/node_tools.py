# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
node_tools.py — the NODE/infrastructure sensory+motor layer for the TossiANAF Infrastructure Agent.

The domain agents (CP/UPF) are namespace-scoped by design (least privilege). Some faults live BELOW
that line — a wedged kubelet pod-worker, a stuck containerd sandbox, node pressure — which no
namespace-scoped agent can touch. The infrastructure agent runs as a privileged, host-scoped pod and
owns exactly these node operations, bounded to TossiANAF's footprint. It reaches the node via nsenter
into host PID 1 (hostPID + privileged) and the node's own crictl against the containerd socket.

Everything here is READ-heavy; the few WRITE ops (restart a wedged sandbox, restart the kubelet) are
gated by the tool-gateway policy + explicit approval for node-wide blast radius, and every
executed command is reported to the TossiANAF portal so an operator always sees what ran.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess

from TossiANAF_core import config, tools
from TossiANAF_core.model import ActionResult
from TossiANAF_core.names import NS

# how the infra agent reaches the host: nsenter into PID 1 (requires hostPID:true + privileged).
_NSENTER = os.getenv("NODE_NSENTER", "nsenter -t 1 -m -u -i -n -p --").split()
CRICTL = os.getenv("NODE_CRICTL",
                   "/var/lib/rancher/rke2/bin/crictl --runtime-endpoint unix:///run/k3s/containerd/containerd.sock")
# the systemd unit that IS the kubelet on this distro (rke2-server on a server node, rke2-agent on a
# worker; k3s uses 'k3s'/'k3s-agent'; vanilla uses 'kubelet'). Space-separated candidates, tried in order.
KUBELET_UNITS = os.getenv("NODE_KUBELET_UNITS", "rke2-server rke2-agent k3s kubelet").split()
# The cluster's kubectl / helm on a node, picked in the shell when the command runs: the first (binary, kubeconfig) pair
# that exists — RKE2, kubeadm, k3s, microk8s. A site detail is found, never assumed (live 2026-10-28: an RKE2 path on
# kubeadm server one — "kubectl: command not found" — every intent look-up there came back empty).
KUBECTL_SH = os.getenv("NODE_KUBECTL") or (
    '$(for p in "/var/lib/rancher/rke2/bin/kubectl /etc/rancher/rke2/rke2.yaml" "kubectl /etc/kubernetes/admin.conf" '
    '"kubectl /etc/rancher/k3s/k3s.yaml" "k3s -" "microk8s.kubectl -" "kubectl -"; do set -- $p; '
    'command -v "$1" >/dev/null 2>&1 || continue; if [ "$2" = - ]; then [ "$1" = k3s ] && echo "k3s kubectl" || '
    'echo "$1"; break; fi; [ -r "$2" ] && { echo "$1 --kubeconfig $2"; break; }; done)')
HELM_SH = os.getenv("NODE_HELM") or (
    '$(for c in /etc/rancher/rke2/rke2.yaml /etc/kubernetes/admin.conf /etc/rancher/k3s/k3s.yaml; do '
    '[ -r "$c" ] && { echo "helm --kubeconfig $c"; break; }; done; true)')
# TossiANAF's own footprint — the infra agent refuses to act on anything outside these namespaces.
TOSSIANAF_NS = set(filter(None, os.getenv(
    "TOSSIANAF_NAMESPACES", f"aether-5gc,{NS},monitoring").split(",")))
# a pod is only "wedged" once it has stayed NotReady this long: every pod that is merely starting (running
# containers, readiness probe not yet passed) looked wedged for a moment, e.g. during an agent rollout.
WEDGE_MIN_S = int(os.getenv("NODE_WEDGE_MIN_S", "180"))


def node_exec(cmd: str, *, timeout: int = 30, stdin: str | None = None, local: bool = False) -> str:
    """Run ONE command on the host node (via nsenter into PID 1). Read or write — the caller governs. `stdin`: data
    the command reads (a secret goes here, never on the command line, where every process list would show it).
    An infra instance bound to another server (target.HOST_SERVER) runs it on that server over SSH; `local` keeps it
    on the TossiANAF host (the server watch, the SSH key itself)."""
    from TossiANAF_core import target
    try:
        r = subprocess.run([*_NSENTER, "bash", "-lc", cmd if local else target.host_command(cmd)], capture_output=True,
                           text=True, timeout=timeout, input=stdin)
        out = (r.stdout if r.returncode == 0 else f"{r.stdout}\n[stderr] {r.stderr.strip()}").strip()
    except Exception as e:  # noqa: BLE001
        out = f"[node-exec-error] {e}"
    from TossiANAF_core import senses
    senses.note("host", out)                          # the sensor self-check listens to every host read
    return out


def crictl(args: str, *, timeout: int = 30) -> str:
    """Run the node's crictl against containerd (ps/inspect/inspectp/stop/rm/...)."""
    return node_exec(f"{CRICTL} {args}", timeout=timeout)


def node_conditions() -> dict:
    """Node health: Ready + the pressure conditions (kubectl, cluster-scoped read)."""
    out = tools._kubectl(["get", "nodes", "-o",
                          "jsonpath={range .items[*]}{.metadata.name}|{range .status.conditions[*]}"
                          "{.type}={.status},{end}{'\\n'}{end}"])
    nodes = {}
    for ln in out.splitlines():
        if "|" in ln:
            name, conds = ln.split("|", 1)
            nodes[name.strip()] = dict(
                c.split("=") for c in conds.strip(",").split(",") if "=" in c)
    return nodes


def node_capacity() -> dict:
    """Per node: what it can give (Allocatable) and what the scheduled pods already request / limit (Allocated
    resources) — the headroom a new workload (e.g. a second UPF for a new slice) needs. Read-only (kubectl describe).
    Live 2026-09-30 "can we add another slice?" got "cannot evaluate: no CPU/memory headroom in the telemetry"."""
    out, nodes, cur, sect = tools._kubectl(["describe", "nodes"]), {}, None, None
    for ln in out.splitlines():
        m = re.match(r"^Name:\s+(\S+)", ln)
        if m:
            cur, sect = nodes.setdefault(m.group(1), {"allocatable": {}, "requested": {}, "limits": {}}), None
            continue
        if cur is None:
            continue
        if ln.startswith("Allocatable:"):
            sect = "alloc"
            continue
        if ln.startswith("Allocated resources:"):
            sect = "req"
            continue
        if re.match(r"^\S", ln):
            sect = None
            continue
        if sect == "alloc":
            m = re.match(r"^\s+([\w./-]+):\s+(\S+)", ln)
            if m:
                cur["allocatable"][m.group(1)] = m.group(2)
        elif sect == "req":
            m = re.match(r"^\s+([\w./-]+)\s+(\S+(?: \(\d+%\))?)\s{2,}(\S+(?: \(\d+%\))?)\s*$", ln)
            if m and m.group(1) not in ("Resource", "--------"):
                cur["requested"][m.group(1)], cur["limits"][m.group(1)] = m.group(2), m.group(3)
    return nodes


def wedged_pods() -> list[dict]:
    """TossiANAF pods stuck NotReady while their sandbox is up — the kubelet↔containerd desync class.
    A pod is 'wedged' when phase=Pending/containers not-ready for a while but its containerd sandbox
    is SANDBOX_READY and at least one container is Running (so it's a node/kubelet issue, not the pod).
    Bounded to TossiANAF namespaces."""
    import datetime as _dt
    now = _dt.datetime.now(_dt.timezone.utc)

    def _not_ready_s(ts: str) -> float:
        try:
            return (now - _dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))).total_seconds()
        except ValueError:
            return 0.0
    wedged = []
    for ns in TOSSIANAF_NS:
        out = tools._kubectl(["get", "pods", "-n", ns, "--no-headers", "-o",
                              "custom-columns=:.metadata.name,:.status.phase,"
                              ":.status.containerStatuses[*].ready,"
                              ':.status.conditions[?(@.type=="Ready")].lastTransitionTime'])
        for ln in out.splitlines():
            p = ln.split()
            if (len(p) >= 4 and p[1] in ("Pending", "Running") and "true" not in p[2].lower()
                    and _not_ready_s(p[3]) >= WEDGE_MIN_S):
                # candidate not-ready pod; confirm at the runtime that the sandbox is actually up
                pid = crictl(f"pods --namespace {ns} --name {p[0]} -q").strip().splitlines()
                if pid and pid[0]:
                    sb = crictl(f"inspectp {pid[0]}")
                    running = crictl(f"ps --pod {pid[0]} --state Running -q").strip()
                    if "SANDBOX_READY" in sb and running:
                        wedged.append({"ns": ns, "pod": p[0], "phase": p[1], "not_ready_s": int(_not_ready_s(p[3])),
                                       "sandbox": pid[0][:12], "running_containers": len(running.splitlines())})
    return wedged


POD_START_GRACE_S = int(os.getenv("TOSSIANAF_POD_START_GRACE_S", "120"))


def image_failing_pods() -> list[dict]:
    """TossiANAF pods whose containers cannot start because of an IMAGE problem: ImagePullBackOff /
    ErrImagePull / InvalidImageName / CreateContainer* (or a container CrashLooping). Image/registry
    is the resource layer — so a domain agent delegates these here, and this agent verifies them from
    live state before acting. Bounded to TossiANAF namespaces; reports the exact image + reason."""
    bad = []
    # a GENUINE image/create failure reason — NOT benign startup (PodInitializing/ContainerCreating).
    _FAIL = re.compile(r"ImagePull|ErrImage|InvalidImage|CreateContainer|RunContainer|"
                       r"RegistryUnavailable|CrashLoopBackOff", re.I)
    # kubelet's first try at a NEW pod can time out syncing its ConfigMap / Secret cache and succeeds on the retry a
    # few seconds later (seen on every agent roll 2026-10-17/18): a young pod with that message is starting, not failing
    _CACHE = re.compile(r"failed to sync (configmap|secret) cache", re.I)
    import datetime as _dt
    now = _dt.datetime.now(_dt.timezone.utc)
    for ns in TOSSIANAF_NS:
        out = tools._kubectl(
            ["get", "pods", "-n", ns, "-o",
             r'jsonpath={range .items[*]}{.metadata.name}^{.metadata.creationTimestamp}'
             r'{range .status.containerStatuses[*]}'
             r'|{.name}~{.ready}~{.image}~{.state.waiting.reason}~{.state.waiting.message}~{.restartCount}'
             r'{end}{"\n"}{end}'])
        for ln in out.splitlines():
            if "|" not in ln:
                continue
            head, *conts = ln.split("|")
            pod, _, born = head.partition("^")
            try:
                age = (now - _dt.datetime.fromisoformat(born.strip().replace("Z", "+00:00"))).total_seconds()
            except ValueError:
                age = None
            for c in conts:
                f = c.split("~")
                if len(f) < 6:
                    continue
                name, ready, image, reason, msg, restarts = (f[i].strip() for i in range(6))
                # ONLY a container that is NOT Ready RIGHT NOW with a real failure reason counts. A high
                # restart count on a currently-Ready container is HISTORY, not a live fault (that was the
                # false-positive that flagged healthy amf/mongo). PodInitializing/ContainerCreating is
                # benign startup -> left to the desync detector, not reported as an image/crash fault.
                if ready.lower() == "true" or not _FAIL.search(reason):
                    continue
                if _CACHE.search(msg) and age is not None and age < POD_START_GRACE_S:
                    continue
                bad.append({"ns": ns, "pod": pod.strip(), "container": name, "image": image,
                            "reason": reason, "detail": msg[:180],
                            "restarts": int(restarts) if restarts.isdigit() else 0})
    return bad


# The cluster's container runtime on the node, found rather than assumed: its containerd socket (rke2/k3s keep their
# own, a kubeadm node the system one) and the ctr/crictl that ship with it. Space-separated candidates, tried in order.
RUNTIME_SOCKETS = os.getenv("NODE_RUNTIME_SOCKETS", "/run/k3s/containerd/containerd.sock /run/containerd/containerd.sock")
_RUNTIME_SH = (
    f'for s in {RUNTIME_SOCKETS}; do [ -S "$s" ] && SOCK=$s && break; done; '
    'for c in /var/lib/rancher/rke2/bin/ctr /usr/local/bin/ctr /usr/bin/ctr; do [ -x "$c" ] && CTR=$c && break; done; '
    'for c in /var/lib/rancher/rke2/bin/crictl /usr/local/bin/crictl /usr/bin/crictl; do [ -x "$c" ] && CRI=$c && break; '
    'done; ')
_REF = re.compile(r"^[a-z0-9][a-z0-9._/:@-]{0,254}$", re.I)
PINNED = "io.cri-containerd.pinned=pinned"          # kubelet image GC leaves a pinned image alone


def _full_ref(image: str) -> str:
    """The name containerd keeps an image under: 'ocudu/ocudu:x' -> 'docker.io/ocudu/ocudu:x', 'busybox' ->
    'docker.io/library/busybox' (a first part with a '.' or ':' or 'localhost' is a registry already)."""
    first, _, rest = image.partition("/")
    if rest and ("." in first or ":" in first or first == "localhost"):
        return image
    return f"docker.io/{image}" if rest else f"docker.io/library/{image}"


def image_presence(image: str) -> dict:
    """Where an image is on this node: in the cluster's runtime (what the kubelet starts containers from), and in the
    node's Docker store (a locally built or loaded image the registry may never have had). Read-only."""
    if not _REF.match(image or ""):
        return {"image": image, "error": "not an image reference"}
    q = shlex.quote(image)
    out = node_exec(
        _RUNTIME_SH
        + f'echo "runtime-socket=${{SOCK:-none}}"; '
        + f'if [ -n "$CRI" ] && [ -n "$SOCK" ]; then o=$($CRI --runtime-endpoint unix://$SOCK inspecti -o go-template '
          f'--template "{{{{.status.id}}}} pinned={{{{.status.pinned}}}}" {q} 2>/dev/null) && echo "runtime=$o" || '
          f'echo runtime=absent; fi; '
        + f'if command -v docker >/dev/null; then o=$(docker image inspect --format "{{{{.Id}}}} {{{{.Size}}}}" {q} '
          f'2>/dev/null) && echo "docker=$o" || echo docker=absent; else echo docker=no-docker; fi', timeout=40)
    got = dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln and ln.split("=", 1)[0] in
               ("runtime-socket", "runtime", "docker"))
    rt, dk = got.get("runtime", "unknown"), got.get("docker", "unknown")
    return {"image": image, "socket": got.get("runtime-socket", "none"),
            "in_runtime": None if rt == "unknown" else rt != "absent", "runtime": rt,
            "in_docker": None if dk in ("unknown", "no-docker") else dk != "absent", "docker": dk}


PRESENCE_MAX_IMAGES = int(os.getenv("NODE_PRESENCE_MAX_IMAGES", "4"))


def with_image_presence(bad: list[dict]) -> list[dict]:
    """Each pod failing to PULL its image, with where that image is on the node ('where': runtime / docker): measured,
    so no one has to guess whether a local copy exists (live 2026-10-28: the model concluded 'absent from the runtime
    and Docker' without reading Docker — it was in Docker). At most PRESENCE_MAX_IMAGES distinct images a cycle."""
    seen: dict[str, dict] = {}
    for b in bad:
        img = b.get("image") or ""
        if not img or not re.search(r"ImagePull|ErrImage", b.get("reason") or "", re.I):
            continue
        if img not in seen and len(seen) < PRESENCE_MAX_IMAGES:
            seen[img] = image_presence(img)
        h = seen.get(img)
        if h and not h.get("error"):
            b["where"] = {"runtime": h.get("in_runtime"), "docker": h.get("in_docker")}
    return bad


def import_image(image: str, *, authorized: bool, dry_run: bool) -> ActionResult:
    """Copy an image from the node's Docker store into the cluster's runtime, for a TossiANAF pod that fails because the
    runtime does not have it (the registry cannot give it). Pinned there, so image garbage collection on a full disk
    does not remove it again; the failing pods are then recreated to start from it. Verified: the runtime has it."""
    if not authorized:
        return ActionResult(False, "BLOCKED (authz)", dry_run)
    wanted = [b for b in image_failing_pods() if b.get("image") == image or b.get("image", "").endswith("/" + image)
              or image.endswith("/" + b.get("image", ""))]
    if not wanted:
        failing = sorted({b["image"] for b in image_failing_pods() if b.get("image")})
        return ActionResult(False, f"REFUSED: no TossiANAF pod is failing on {image!r}; images failing now: "
                            + (", ".join(failing) or "none"), dry_run)
    have = image_presence(image)
    if have.get("error"):
        return ActionResult(False, f"REFUSED: {have['error']}", dry_run)
    if have["in_runtime"]:
        return ActionResult(False, f"the cluster's runtime already has {image} ({have['runtime']}): nothing to "
                            "import — the pull fails for another reason", dry_run)
    if not have["in_docker"]:
        return ActionResult(False, f"{image} is not in this node's Docker store either ({have['docker']}): there is "
                            "no local copy to import — it has to be built or pulled from a registry that has it",
                            dry_run)
    if dry_run:
        return ActionResult(True, f"[dry-run] import {image} from Docker into the cluster runtime ({have['socket']}), "
                            f"pin it, recreate {len(wanted)} pod(s)", True)
    q = shlex.quote(image)
    out = node_exec(_RUNTIME_SH + f'[ -n "$CTR" ] && [ -n "$SOCK" ] || {{ echo "[stderr] no ctr / containerd socket"; '
                    f'exit 1; }}; docker save {q} | $CTR --address $SOCK -n k8s.io images import - >/dev/null && '
                    f'$CTR --address $SOCK -n k8s.io images label {shlex.quote(_full_ref(image))} {PINNED} >/dev/null; '
                    f'echo "import rc=$?"',
                    timeout=900)
    after = image_presence(image)
    if not after["in_runtime"]:
        return ActionResult(False, f"import of {image} did not land in the cluster runtime: {out[-300:]}")
    gone = []
    for b in {(w["ns"], w["pod"]) for w in wanted}:
        tools._kubectl(["-n", b[0], "delete", "pod", b[1], "--wait=false"])
        gone.append(f"{b[0]}/{b[1]}")
    return ActionResult(True, f"imported {image} into the cluster runtime ({after['runtime']}); recreated "
                        f"{', '.join(gone)} to start from it")


def restart_sandbox(ns: str, pod: str, *, authorized: bool, dry_run: bool) -> ActionResult:
    """Targeted, low-blast fix for a wedged pod: force-delete it so the kubelet rebuilds a clean pod
    worker + sandbox. (kubectl delete --force; the namespace/RBAC boundary still applies.)"""
    if not pod:                                # help the caller self-correct (don't guess for it)
        w = wedged_pods()
        return ActionResult(False, "restart-sandbox needs 'pod' (and 'ns'). Wedged pods right now: "
                            + (", ".join(f"{x['ns']}/{x['pod']}" for x in w) or "none detected"))
    if ns not in TOSSIANAF_NS:
        return ActionResult(False, f"'{ns}' is outside TossiANAF's scope ({sorted(TOSSIANAF_NS)}) — refused")
    if not authorized:
        return ActionResult(False, f"BLOCKED (authz) restart {ns}/{pod}", dry_run)
    if dry_run:
        return ActionResult(True, f"[dry-run] force-delete {ns}/{pod}", True)
    out = tools._kubectl(["delete", "pod", pod, "-n", ns, "--grace-period=0", "--force"])
    return ActionResult("deleted" in out.lower(), out)


def restart_kubelet(*, authorized: bool, dry_run: bool) -> ActionResult:
    """HIGH-BLAST node op: restart the kubelet unit on the node (clears a wedged pod-worker but
    briefly disrupts every pod on the node). Governed as node-wide -> requires explicit approval."""
    if not authorized:
        return ActionResult(False, "BLOCKED (authz/approval) restart kubelet", dry_run)
    unit = next((u for u in KUBELET_UNITS
                 if "active" in node_exec(f"systemctl is-active {u} 2>/dev/null")), KUBELET_UNITS[0])
    if dry_run:
        return ActionResult(True, f"[dry-run] systemctl restart {unit}", True)
    out = node_exec(f"systemctl restart {unit}")
    return ActionResult("[stderr]" not in out and "error" not in out.lower()[:100], f"restarted {unit}: {out}"[:300])
