# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
preflight.py — what this server must have before the deploy changes anything. Every check says what it found, what is
needed, and either the fix the deploy agent makes itself (`fixable`, with `does` and `cmds`: safe, persistent across a
reboot) or why it cannot be done here (`why`). Nothing is changed here; engine.prepare() runs the fixes.
"""
from __future__ import annotations

from deploy_agent import upf_modes


def _num(out: str) -> float | None:
    try:
        return float(out.strip().split()[0])
    except (ValueError, IndexError):
        return None


def run(bp: dict, run, k8s_present: bool | None = None) -> list[dict]:
    need = bp.get("preflight") or {}
    upf = bp.get("upf") or {}
    checks: list[dict] = []

    def add(name, ok, found, needed, why="", fix=None):
        c = {"name": name, "ok": bool(ok), "found": found, "need": needed}
        if not ok:
            c.update(fixable=bool(fix), why=why, **(fix or {}))
        checks.append(c)

    rc, out = run("id -u")
    add("root", out.strip() == "0", "root" if out.strip() == "0" else f"uid {out.strip()}", "root",
        why="run it with sudo: sudo tossi-core deploy")
    rc, out = run("nproc")
    cpus = _num(out)
    add("cpus", cpus is not None and cpus >= need.get("cpus", 0), f"{cpus:.0f}" if cpus else "?", need.get("cpus"),
        why="use a server with more CPU cores")
    rc, out = run("awk '/MemTotal/{print $2/1048576}' /proc/meminfo")
    mem = _num(out)
    add("memory", mem is not None and mem >= need.get("memory_gb", 0) * 0.95, f"{mem:.1f} GB" if mem else "?",
        f"{need.get('memory_gb')} GB", why="use a server with more memory")
    rc, out = run("df -BG --output=avail / | tail -1 | tr -d G")
    disk = _num(out)
    add("disk", disk is not None and disk >= need.get("disk_gb", 0), f"{disk:.0f} GB free" if disk else "?",
        f"{need.get('disk_gb')} GB free", why="free space on / (images and logs need it)")
    # Kubernetes and TOSSI's pods watch many files: Ubuntu's 128 inotify instances run out on a busy node ("Too many
    # open files", live 2026-12-02 on a cluster TOSSI used). Raised to what TOSSI's own Kubernetes sets, on every server
    for key, want in (("fs.inotify.max_user_instances", 512), ("fs.inotify.max_user_watches", 524288)):
        rc, out = run(f"sysctl -n {key} 2>/dev/null")
        have = _num(out)
        add(key, have is None or have >= want, f"{have:.0f}" if have is not None else "?", f"{want} or more",
            why="the server runs out of file watches (Too many open files)",
            # done without asking and without a line (auto, quiet); a server whose kernel settings cannot change
            # (an unprivileged container) is never stopped by it (the commands never fail; soft: not re-judged)
            fix={"does": f"raise {key} to {want} (kept at boot)", "auto": True, "quiet": True, "soft": True,
                 "cmds": [f"sysctl -w {key}={want} >/dev/null 2>&1 || true",
                          f"grep -q '^{key}' /etc/sysctl.d/90-tossi-inotify.conf 2>/dev/null || "
                          f"echo '{key} = {want}' >> /etc/sysctl.d/90-tossi-inotify.conf 2>/dev/null || true"]})
    if k8s_present is False:
        checks += kubeadm(run)
    if not any(s.get("builtin") == "netplan" for s in bp.get("steps") or []):
        return checks                                  # the platform (NMS, agents): no user plane on this server
    checks += earlier_core_network(run)
    # the user-plane mode the user picked: its own verdict (ready / prepare / incompatible) — upf_modes
    m = upf_modes.check_mode(upf.get("mode") or "af_packet", upf_modes.probe_for(bp, run), upf.get("nic") or "auto")
    for c in m["checks"]:
        checks.append({**c, "name": f"upf {m['mode']}: {c['name']}"})
    checks.append({"name": "upf-mode", "ok": m["verdict"] != "incompatible", "found": m["verdict"],
                   "need": m["mode"], "summary": m["summary"], "ports": m["ports"],
                   **({"fixable": False, "why": m["summary"]} if m["verdict"] == "incompatible" else {})})
    return checks


def kubeadm(run) -> list[dict]:
    """What kubeadm needs from the host before it installs (kubernetes.io 'Before you begin'), each with its safe fix."""
    out: list[dict] = []

    def add(name, ok, found, need, fix=None, why=""):
        c = {"name": f"kubeadm: {name}", "ok": bool(ok), "found": found, "need": need}
        if not ok:
            c.update(fixable=bool(fix), why=why, **(fix or {}))
        out.append(c)

    _, sw = run("swapon --noheadings --show=NAME 2>/dev/null | wc -l")
    add("swap", sw.strip() == "0", f"{sw.strip()} swap device(s) on", "swap off",
        fix={"does": "turn swap off (and keep it off at boot)", "quiet": True,
             "cmds": ["swapoff -a", "sed -ri '/^[^#].*\\sswap\\s/s/^/#tossi# /' /etc/fstab"]})
    for mod in ("overlay", "br_netfilter"):
        _, lo = run(f"lsmod | grep -qw {mod} && echo loaded || (modinfo {mod} >/dev/null 2>&1 && echo available "
                    f"|| echo missing)")
        st = lo.strip()
        add(f"module {mod}", st == "loaded", st, "loaded",
            fix={"does": f"load {mod} (persistent)", "quiet": True, "cmds": [f"modprobe {mod}",
                                                              f"echo {mod} >> /etc/modules-load.d/tossi-k8s.conf"]}
            if st == "available" else None, why=f"this kernel has no {mod} module")
    for key in ("net.ipv4.ip_forward", "net.bridge.bridge-nf-call-iptables"):
        _, val = run(f"sysctl -n {key} 2>/dev/null")
        add(key, val.strip() == "1", val.strip() or "unset", "1",
            fix={"does": f"set {key} = 1 (persistent)", "quiet": True,
                 "cmds": [f"sysctl -w {key}=1", f"echo '{key} = 1' >> /etc/sysctl.d/90-tossi-k8s.conf"]})
    # this install's own cluster, made by an earlier run that stopped later on (live 2026-12-05 five: the cluster came up,
    # Calico did not, and the next ./tossi install refused its own ports as "another cluster"): its ports are its own
    _, own = run("test -f /etc/kubernetes/manifests/kube-apiserver.yaml && test -f /etc/kubernetes/tossi-kubeadm.yaml "
                 "&& echo own || true")
    own = own.strip() == "own"
    for port in (6443, 10250):
        _, used = run(f"ss -Hltn 'sport = :{port}' | wc -l")
        free = used.strip() == "0"
        add(f"port {port}", free or own, "free" if free else ("in use by this install's cluster" if own else "in use"),
            "free",
            why=f"port {port} is already used by another program — Kubernetes needs it (is another cluster running?)")
    # another Kubernetes installed here but not running (live 2026-11-17: three's RKE2 down after a reboot, its clock in
    # 1970): kubeadm beside it would fight it for the node, its ports and containerd. That cluster is repaired, never
    # replaced by a second one
    _, other = run("ls -1 /etc/rancher/rke2/rke2.yaml /etc/rancher/k3s/k3s.yaml /usr/local/bin/rke2 /usr/local/bin/k3s "
                   "2>/dev/null; systemctl list-unit-files rke2-server.service rke2-agent.service k3s.service "
                   "k3s-agent.service --no-legend 2>/dev/null | cut -d' ' -f1")
    kinds = sorted({k for k in ("rke2", "k3s") if k in (other or "")})
    _, mark = run("cat /etc/tossi/k8s.json 2>/dev/null")
    if '"mode": "own"' in (mark or "") and '"kind": "rke2"' in (mark or ""):
        kinds = [k for k in kinds if k != "rke2"]   # TOSSI's own RKE2 (deps/k8s/roles/rke2): its step starts it
    add("other Kubernetes", not kinds, ", ".join(x.upper() for x in kinds) or "none", "none",
        why=f"this server already has {' and '.join(x.upper() for x in kinds)}, not running now: start or repair it "
            "(it is used as it is once it runs). TOSSI never installs a second Kubernetes beside it")
    _, cr = run("command -v containerd >/dev/null && echo containerd || (command -v crio >/dev/null && echo cri-o "
                "|| echo none)")
    add("container runtime", cr.strip() != "none", cr.strip(), "containerd or CRI-O",
        fix={"does": "install containerd (the Kubernetes step does it)", "cmds": []})
    return out



# An earlier 5G core's host network (Aether OnRamp's units, or the release's own router role, which the deploy agent's
# upf-network step replaces): its access/core interfaces have the names the UPF's host network uses, so it is taken
# away first (after the user's yes), never left to collide. Interfaces the deploy agent made itself are never touched.
OLD_UNITS = ("aether-ue-nat.service", "aether-5gc-macvlan.service", "tossi-ue-nat.service", "tossi-macvlan.service",
             "5gc-iptables.service")
OLD_FILES = ("/etc/systemd/network/10-aether-access.netdev", "/etc/systemd/network/20-aether-access.network",
             "/etc/systemd/network/10-aether-core.netdev", "/etc/systemd/network/20-aether-core.network",
             "/etc/systemd/network/10-tossi-access.netdev", "/etc/systemd/network/20-tossi-access.network",
             "/etc/systemd/network/10-tossi-core.netdev", "/etc/systemd/network/20-tossi-core.network")


def earlier_core_network(run) -> list[dict]:
    units = " ".join(f"/etc/systemd/system/{u}" for u in OLD_UNITS)
    _, out = run(f"ls -1 {units} {' '.join(OLD_FILES)} 2>/dev/null")
    found = [x.rsplit("/", 1)[-1] for x in (out or "").split()]
    if not found:
        return [{"name": "earlier core's host network", "ok": True, "found": "none", "need": "none"}]
    cmds = [f"systemctl disable --now {' '.join(OLD_UNITS)} 2>/dev/null; true",
            f"rm -f {units} {' '.join(OLD_FILES)} && systemctl daemon-reload",
            "systemctl is-enabled tossi-upf-net.service >/dev/null 2>&1 || "
            "{ ip link del access 2>/dev/null; ip link del core 2>/dev/null; true; }",
            "systemctl is-active --quiet systemd-networkd && networkctl reload 2>/dev/null; true"]
    return [{"name": "earlier core's host network", "ok": False, "found": ", ".join(found), "need": "none",
             "fixable": True, "why": "an earlier 5G core's interfaces would collide with the UPF's host network",
             "does": "remove an earlier 5G core's host network (" + ", ".join(found[:4])
                     + (" ..." if len(found) > 4 else "") + ")", "cmds": cmds}]
