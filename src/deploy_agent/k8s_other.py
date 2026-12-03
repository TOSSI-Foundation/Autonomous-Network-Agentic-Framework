# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
k8s_other.py — another Kubernetes on this server (one TOSSI did not install): which one, and what the operator chose.

Asked only when there is a real conflict (operator 2026-12-02): no Kubernetes, or a kubeadm cluster (TOSSI's own, or one
TOSSI's install step takes as it is), asks nothing. A running Canonical Kubernetes (snap k8s), MicroK8s, RKE2 or K3s:

  use      TOSSI goes on that cluster. Safety checks first, which change nothing: its nodes are Ready, Multus can run
           beside its network plugin, TOSSI's namespaces and NodePorts are free. Then the Kubernetes step adds only
           what TOSSI needs (kubectl, the NodePort range holding the NMS's port 5000, Multus and CNI plugins when
           missing) and records it, so an uninstall removes exactly that and never the cluster.
  replace  that cluster is removed with its own uninstaller, after every namespace and its pods are listed and the
           word "delete" is typed; its leftovers (CNI files, rules, interfaces, /etc/kubernetes) go too, and the
           ports are checked free. Then TOSSI's own cluster is installed.
  stop     nothing changes.

The choice is kept in CHOICE (root only): a later install on the same cluster asks nothing. Without a terminal
(the NMS, a script) nothing is ever removed: `--k8s replace` is the only way; otherwise use, when every safety check
passes, else stop with the reason.
"""
from __future__ import annotations

import json
import re
import shlex
from typing import Callable

CHOICE = "/etc/tossi/k8s.json"
NODE_PORTS = (5000, 30890)                         # the NMS, the master agent
NAMESPACES = ("tossi-nms", "tossi-anaf", "tossi-core")
CORE_NF = re.compile(r"^(amf|smf|upf|nrf|ausf|udm)(-|$)")
LEFTOVERS = [
    # a removed cluster's processes (their kubelet is gone), files and rules: TOSSI's kubeadm starts clean
    "for c in /proc/[0-9]*/cgroup; do grep -qE '^0::/kubepods' \"$c\" 2>/dev/null && "
    "{ p=${c#/proc/}; kill -9 \"${p%/cgroup}\" 2>/dev/null; }; done; true",
    "rm -rf /etc/kubernetes /etc/cni/net.d/*",
    "for l in cilium_host cilium_net cilium_vxlan flannel.1 cni0 vxlan.calico tunl0 kube-ipvs0; do "
    "ip link del \"$l\" 2>/dev/null; done; true",
    "for t in iptables ip6tables; do command -v $t-save >/dev/null || continue; "
    "$t-save | grep -vE 'KUBE-|CILIUM|cali-|flannel|FLANNEL' | $t-restore 2>/dev/null; done; true",
    # the removed cluster's own uninstaller may delete the CNI folder itself: containerd's watch on it is then gone
    # for good and the new cluster's network config is never read (node NotReady, "cni plugin not initialized")
    "mkdir -p /etc/cni/net.d && systemctl is-active -q containerd && systemctl restart containerd; true",
]
KINDS: dict[str, dict] = {
    "canonical-k8s": {"label": "Canonical Kubernetes (snap k8s)", "unit": "snap.k8s.kubelet.service",
                      "kubectl": "/snap/bin/k8s kubectl", "kubeconfig": "/etc/kubernetes/admin.conf",
                      "remove": ["snap remove k8s --purge"]},
    "microk8s": {"label": "MicroK8s", "unit": "snap.microk8s.daemon-kubelite.service",
                 "kubectl": "/snap/bin/microk8s kubectl", "kubeconfig": "",
                 "remove": ["snap remove microk8s --purge"]},
    "rke2": {"label": "RKE2", "unit": "rke2-server.service",
             "kubectl": "/var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml",
             "kubeconfig": "/etc/rancher/rke2/rke2.yaml",
             "remove": ["for f in /usr/local/bin/rke2-uninstall.sh /usr/bin/rke2-uninstall.sh; do "
                        "[ -x \"$f\" ] && exec \"$f\"; done; echo 'no rke2-uninstall.sh'; exit 1"]},
    "k3s": {"label": "K3s", "unit": "k3s.service", "kubectl": "/usr/local/bin/k3s kubectl",
            "kubeconfig": "/etc/rancher/k3s/k3s.yaml",
            "remove": ["for f in /usr/local/bin/k3s-uninstall.sh /usr/bin/k3s-uninstall.sh; do "
                       "[ -x \"$f\" ] && exec \"$f\"; done; echo 'no k3s-uninstall.sh'; exit 1"]},
}
Run = Callable[[str], tuple]


def detect(run: Run) -> dict | None:
    """The other Kubernetes that runs here ({kind, label, unit, kubectl, kubeconfig, remove}), or None."""
    for kind, k in KINDS.items():
        # the word itself, not only the exit code: a unit that is not there must never read as running
        rc, out = run(f"systemctl is-active {k['unit']} 2>/dev/null")
        if rc == 0 and (out or "").strip() == "active":
            return {"kind": kind, **k}
    return None


def kept(run: Run) -> dict:
    rc, out = run(f"cat {CHOICE} 2>/dev/null")
    try:
        return json.loads(out) if rc == 0 and out.strip() else {}
    except ValueError:
        return {}


def _keep(run: Run, choice: dict) -> None:
    js = json.dumps(choice, sort_keys=True)
    run(f"mkdir -p /etc/tossi && umask 077 && printf '%s\\n' {shlex.quote(js)} > {CHOICE}")


def inventory(run: Run, k: dict) -> dict[str, list[str]]:
    """Every namespace of that cluster with its pods."""
    _, out = run(f"{k['kubectl']} get pods -A --no-headers -o custom-columns=NS:.metadata.namespace,N:.metadata.name")
    inv: dict[str, list[str]] = {}
    for line in (out or "").splitlines():
        p = line.split()
        if len(p) == 2:
            inv.setdefault(p[0], []).append(p[1])
    return inv


def other_core(inv: dict[str, list[str]]) -> list[str]:
    """Namespaces of that cluster that run a 5G core (not TOSSI's)."""
    return sorted(ns for ns, pods in inv.items() if not ns.startswith("tossi")
                  and sum(bool(CORE_NF.match(p)) for p in pods) >= 2)


def safety(run: Run, k: dict, again: bool) -> list[str]:
    """Why TOSSI cannot go on that cluster as it is ([] = it can). Reads only, changes nothing."""
    kc, why = k["kubectl"], []
    rc, out = run(f"{kc} get nodes --no-headers")
    lines = [x for x in (out or "").splitlines() if x.strip()]
    if rc != 0 or not lines or any(len(x.split()) < 2 or x.split()[1] != "Ready" for x in lines):
        why.append("not every node of it is Ready")
    rc, out = run(f"{kc} get ds -A -o name")
    if "multus" not in (out or ""):
        _, ex = run(f"{kc} -n kube-system get cm cilium-config -o jsonpath='{{.data.cni-exclusive}}' 2>/dev/null")
        if (ex or "").strip() == "true":
            why.append("its Cilium owns the network plugin folder alone (cni-exclusive: true): Multus, which the UPF "
                       "needs, cannot run beside it")
    if not again:
        _, out = run(f"{kc} get ns -o name")
        taken = [n for n in NAMESPACES if f"namespace/{n}\n" in (out or "") + "\n"]
        if "tossi-core" in taken:
            # TossiCore deployed by hand (TOSSI-CORE/deploy, make install): its own Helm release in that namespace;
            # the NMS's TossiCore would collide with it, so the exact way out, not only the namespace's name
            _, rel = run(f"{kc} -n tossi-core get secret -o name")
            if "sh.helm.release.v1.tossi-core." in (rel or ""):
                taken.remove("tossi-core")
                why.append("TossiCore deployed by hand (TOSSI-CORE/deploy) runs in it: remove that one first "
                           "(make remove in TOSSI-CORE/deploy); TossiCore is then deployed from the NMS")
        if taken:
            why.append(f"it already has namespaces TOSSI uses ({', '.join(taken)}) that TOSSI did not make")
    _, out = run(f"{kc} get svc -A --no-headers -o custom-columns=NS:.metadata.namespace,N:.metadata.name,"
                 f"P:.spec.ports[*].nodePort")
    for line in (out or "").splitlines():
        p = line.split()
        if len(p) >= 3 and not p[0].startswith("tossi"):
            used = {int(x) for x in re.findall(r"\d+", p[2])}
            for port in NODE_PORTS:
                if port in used:
                    why.append(f"its service {p[0]}/{p[1]} holds NodePort {port}, which TOSSI needs")
    if not again:
        rc, out = run("ss -Hltn 'sport = :5000' | wc -l")
        if (out or "0").strip() not in ("", "0"):
            why.append("a program on this server listens on port 5000, the NMS's port")
    return why


def decide(run: Run, flag: str, ask: Callable[[str], str] | None, say: Callable[[str], None]) -> tuple[str, str]:
    """-> (mode, why it stops). mode: 'none' (no other Kubernetes), 'use' or 'replace' (done: TOSSI installs its
    own next). why is '' to go on."""
    k = detect(run)
    if k is None:
        return "none", ""
    c = kept(run)
    if c.get("mode") == "own" and c.get("kind") == k["kind"]:
        return "none", ""                           # TOSSI's own cluster (deps/k8s/roles/rke2 marked it): nothing to ask
    again = c.get("mode") == "use" and c.get("kind") == k["kind"]
    flag = (flag or "").strip().lower()
    if again and flag in ("", "use"):
        why = safety(run, k, again=True)
        return ("use", "") if not why else ("use", f"the {k['label']} TOSSI uses here is not usable now: " + "; ".join(why))
    inv = inventory(run, k)
    pods = sum(len(v) for v in inv.values())
    cores = other_core(inv)
    ours = sorted(ns for ns in inv if ns.startswith("tossi"))
    if ours and flag in ("", "use"):
        # TOSSI's own stacks run in it (put there by its deploy agents or by hand): replacing it would delete them,
        # so there is nothing to choose (operator 2026-12-03: ask only on a real choice)
        say(f"Kubernetes: the {k['label']} here, which already runs TOSSI ({', '.join(ours)})")
        why = safety(run, k, again=False)
        if why:
            return "use", (f"TOSSI cannot go on this {k['label']} as it is: " + "; ".join(why) + ". Nothing changed")
        _keep(run, {"mode": "use", "kind": k["kind"], "kubectl": k["kubectl"], "kubeconfig": k["kubeconfig"]})
        return "use", ""
    say(f"This server already runs Kubernetes: {k['label']}, {pods} pods in {len(inv)} namespaces.")
    if cores:
        say(f"  It runs another 5G core ({', '.join(cores)}): TossiCore itself then goes on another server.")
    say("  use      install TOSSI on it (nothing of it is deleted; TOSSI adds only what it needs)  [default]\n"
        "  replace  delete it with everything running in it, then install TOSSI's own Kubernetes\n"
        "  stop     change nothing")
    if flag in ("use", "replace", "stop"):
        choice = flag
    elif ask is not None:
        choice = (ask("  Choice [use/replace/stop] (use): ") or "use").strip().lower()
    else:
        choice = "use"                              # no one to ask: never delete anything
    if choice == "stop":
        return "none", "stopped: nothing changed (run again and choose use or replace)"
    if choice == "use":
        why = safety(run, k, again=False)
        if why:
            return "use", (f"TOSSI cannot go on this {k['label']} as it is: " + "; ".join(why)
                           + ". Nothing changed. Fix that, or run again and choose replace")
        _keep(run, {"mode": "use", "kind": k["kind"], "kubectl": k["kubectl"], "kubeconfig": k["kubeconfig"]})
        say(f"  OK   TOSSI goes on this {k['label']}")
        return "use", ""
    if choice != "replace":
        return "none", f"'{choice}' is not use, replace or stop: nothing changed"
    say(f"  replace deletes this {k['label']} and everything in it:")
    for ns in sorted(inv):
        say(f"    {ns}: {len(inv[ns])} pods ({', '.join(sorted(inv[ns])[:4])}{' ...' if len(inv[ns]) > 4 else ''})")
    if ask is not None and flag != "replace":
        if (ask('  Type "delete" to delete it: ') or "").strip() != "delete":
            return "none", "not deleted: nothing changed"
    elif flag != "replace":
        return "none", "not deleted: deleting a cluster needs --k8s replace"
    for cmd in k["remove"] + LEFTOVERS:
        rc, out = run(cmd)
        if rc != 0 and cmd in k["remove"]:
            return "replace", f"removing the {k['label']} failed: {(out or '').strip()[-200:]}"
    left = [p for p in (6443, 10250, 2379) if (run(f"ss -Hltn 'sport = :{p}' | wc -l")[1] or "0").strip() not in ("", "0")]
    if detect(run) is not None or left:
        return "replace", (f"the {k['label']} is not fully gone"
                           + (f" (ports still in use: {', '.join(map(str, left))})" if left else "")
                           + ": nothing more was changed; check it and run again")
    run(f"rm -f {CHOICE}")
    say(f"  OK   the {k['label']} is deleted; TOSSI installs its own Kubernetes")
    return "replace", ""


# the Kubernetes step's check on a cluster TOSSI uses (not its own: no Calico, its Multus left as it is)
USE_CHECK = ("command -v crictl >/dev/null && {kube} get nodes --no-headers 2>/dev/null | grep -qw Ready && "
             "{kube} get nodes -l node-role.tossi.org/upf=true -o name 2>/dev/null | grep -q . && "
             "{kube} get ds -A -o name 2>/dev/null "
             "| grep -q multus && ({kube} get svc -A --no-headers -o custom-columns=P:.spec.ports[*].nodePort "
             "2>/dev/null | tr ',' '\\n' | grep -qx 5000 || ({kube} -n default delete svc tossi-nodeport-probe "
             "--ignore-not-found >/dev/null 2>&1; {kube} -n default create service nodeport tossi-nodeport-probe "
             "--tcp=5000:5000 --node-port=5000 >/dev/null 2>&1 && {kube} -n default delete svc tossi-nodeport-probe "
             ">/dev/null 2>&1))")
