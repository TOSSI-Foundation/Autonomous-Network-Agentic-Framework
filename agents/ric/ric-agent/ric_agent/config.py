# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Settings of the Near-RT RIC deploy agent: every one has a default and can be set in the environment (the systemd unit).

Two kinds of paths:
  state_dir                      on the AGENT's server: its state, its jobs, servers.json (the only files the agent touches locally)
  dep_dir, remote_dir, itdep_dir on the TARGET (the server the RIC goes on, this one or another): reached only through the runner
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .images import DEFAULT_HUB, HUB_RE


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


# the RIC releases bin/install makes (bin/install: COMPONENTS), in its order
RELEASES = ("infrastructure", "dbaas", "appmgr", "rtmgr", "e2mgr", "e2term", "a1mediator", "submgr", "vespamgr", "o1mediator", "alarmmanager")
# the SMO's fixed NodePorts (read off a live SMO, 2026-11-20): the RIC's own settings may never take one of them
SMO_NODE_PORTS = (30091, 30092, 30093, 30094, 30095, 30205, 30266, 30267, 30417, 30490, 30493, 31575, 32001, 32080, 32081)


@dataclass
class Config:
    state_dir: Path = Path("/var/lib/tossi/ric-agent")
    # on the target
    dep_dir: str = "/opt/tossi/ric-agent/ric-dep"
    remote_dir: str = "/var/lib/tossi/ric-agent"           # the RIC's Helm home, the recipe, the chart repository, bin/install's work folder
    itdep_dir: str = "/opt/tossi/ric-agent/it-dep"         # it/dep, only for its Kubernetes installer (setup_k8s.sh)
    # ric-plt/ric-dep: the m-release branch, pinned to one commit (the N release of the Near-RT RIC does not exist: N reuses M)
    repo_url: str = "https://gerrit.o-ran-sc.org/r/ric-plt/ric-dep"
    repo_fallback: str = "https://github.com/o-ran-sc/ric-plt-ric-dep.git"
    ref: str = "m-release"
    sha: str = "d9298b0865b69847c2ed0885f5077e703e5a6638"
    itdep_url: str = "https://gerrit.o-ran-sc.org/r/it/dep"
    itdep_fallback: str = "https://github.com/o-ran-sc/it-dep.git"
    itdep_ref: str = "n-release"
    itdep_sha: str = "8f797d67cc00e1130b60be582393cbaabebd93fe"
    recipe_base: str = "RECIPE_EXAMPLE/example_recipe_oran_m_release.yaml"
    patch_file: Path = Path(__file__).parent / "patches" / "ric-dep-m-release-ingress.patch"   # shipped with the agent, copied to the target
    name: str = "tossi-nrt-ric"         # how the RIC on this server is named to the SMO (PMS ric name); another server: <name>-<server>
    #                                     (was nearrt-ric-m until 2026-11-27; the SMO agent treats both as the same RIC)
    names: dict = field(default_factory=dict)   # per-server names: TOSSI_RIC_NAMES="edge1=ric-edge,lab=ric-lab"
    release_prefix: str = "r4"
    namespaces: tuple = ("ricplt", "ricinfra", "ricxapp")
    # the RIC's Kong: its own NodePorts and ingress class, so that it can share a cluster with the SMO (whose Kong has 32080/32081, class `kong`)
    kong_http: int = 32180
    kong_tls: int = 32543
    ingress_class: str = "ric-kong"
    # fixed by the charts (ric-common _o1mediator.tpl `common.nodeport.o1mediator.tcp.netconf`; e2term service-sctp.yaml: 32222 + instance)
    o1_netconf_port: int = 30830
    e2term_sctp_port: int = 32222
    smo_node_ports: tuple = SMO_NODE_PORTS
    smo_url: str = ""                   # the SMO the RIC is linked to (PMS, O1/VES): a setting, never assumed to be this server
    # the servers an operator declares as RAN servers (TOSSI_RIC_RAN_SERVERS="name,name"): the RIC never goes on one (preflight.ran_reasons).
    # There is no setting that allows it: the RAN never shares a server with the RIC or the SMO.
    ran_servers: tuple = ()
    ran_servers_bad: tuple = ()         # entries of that setting that are not server names (kept to be said: a guard that silently shrinks is worse than none)
    # the deploy: how many install attempts the first deploy gets (install, wait, verify, and on trouble clean up)
    max_cycles: int = 2
    partial_min_up_pct: int = 80
    poll_s: int = 20
    settle_samples: int = 3
    fail_grace_s: int = 600
    converge_s: int = 1800
    verify_s: int = 300             # Kong syncs its routes late: the HTTP checks are repeated for this long
    verify_poll_s: int = 10
    monitor_s: int = 60
    gone_s: int = 600
    install_timeout_s: int = 1800
    # what the RIC needs, MEASURED on a live M-release RIC (2026-11-20): 14 pods, 19 containers, ~0.7 GiB working set, no resource
    # requests at all, ~1.2 GB of images. Room above that: 2 CPUs, 2 GB, 20 pod slots, 10 GB of disk for the images and volumes.
    need_cpu: int = 2
    need_mem_gb: int = 2
    need_pods: int = 20
    need_disk_gb: int = 10
    # the only registry the nodes pull from: our Docker Hub (images.py). No upstream registry is needed, none is used.
    registries: tuple = ("registry-1.docker.io",)
    # Our own Docker Hub: every image the RIC pulls is docker.io/<hub>/<name>:<same tag> (images.py). The only mode: no "off", no fallback;
    # TOSSI_RIC_IMAGE_HUB may name another account, and an empty value is the default.
    image_hub: str = DEFAULT_HUB
    helm_version: str = "3.18.6"
    # the chart repository `local` that bin/install needs for ric-common: a throwaway server on the target's loopback, always stopped
    chart_port: int = 8879
    chart_server_cmd: str = "exec python3 -m http.server {port} --bind 127.0.0.1"
    # Kubernetes on a server that has none: it/dep's tools/setup_k8s/scripts/setup_k8s.sh, opt-in (swap off, /etc/fstab, sysctl)
    k8s_version: str = "1.32.8"
    k8s_timeout_s: int = 3600
    kubelet_config: str = "/var/lib/kubelet/config.yaml"
    parallel_pulls: int = 5
    k8s_leftovers: tuple = ("kubeadm", "kubelet", "kubectl", "containerd", "crictl", "docker")
    k8s_folders: tuple = ("/etc/kubernetes", "/var/lib/kubelet", "/var/lib/etcd", "/etc/containerd")
    kubeconfig: str = ""            # KUBECONFIG on THIS server; another server: found there (kubeadm, RKE2, K3s)
    external_ip: str = ""           # this server's RIC is reached by this address from outside; empty: the first node's InternalIP
    # the servers (targets.py): the TossiANAF master's list, else servers.json; reached with the agents' SSH key
    master_url: str = ""
    ops_unit: str = ""             # the RIC ops agent unit that runs the repairs while a RIC is up (TOSSI_RIC_OPS_UNIT)
    master_token: str = ""
    # an onboarded (bring your own) xApp's image may come from any registry; a site that allows only one sets it here
    # (TOSSI_XAPP_REGISTRY, e.g. docker.io/myorg). Our own xApps' images stay on our Docker Hub (the catalog).
    xapp_registry: str = ""
    ssh_dir: str = "/var/lib/tossi-anaf/ssh"

    def __post_init__(self):
        self.image_hub = (self.image_hub or "").strip() or DEFAULT_HUB        # empty never switches it off

    @property
    def helm_env(self) -> dict:
        """The RIC's own Helm state ON THE TARGET: root's Helm config belongs to the SMO deploy agent and is never touched."""
        h = f"{self.remote_dir}/helm"
        return {"HELM_CONFIG_HOME": f"{h}/config", "HELM_CACHE_HOME": f"{h}/cache", "HELM_DATA_HOME": f"{h}/data",
                "HELM_REPOSITORY_CONFIG": f"{h}/config/repositories.yaml", "HELM_REPOSITORY_CACHE": f"{h}/cache/repository"}

    def ric_name(self, target: str, host: bool) -> str:
        return self.names.get(target) or (self.name if host else f"{self.name}-{target}")

    @classmethod
    def from_env(cls) -> "Config":
        e = os.environ
        c = cls()
        c.state_dir = Path(e.get("TOSSI_RIC_VAR", c.state_dir))
        c.dep_dir = e.get("TOSSI_RIC_DEP_DIR", c.dep_dir)
        c.remote_dir = e.get("TOSSI_RIC_REMOTE_DIR", c.remote_dir)
        c.itdep_dir = e.get("TOSSI_RIC_ITDEP_DIR", c.itdep_dir)
        c.repo_url = e.get("TOSSI_RIC_REPO", c.repo_url)
        c.repo_fallback = e.get("TOSSI_RIC_REPO_FALLBACK", c.repo_fallback)
        c.ref = e.get("TOSSI_RIC_REF", c.ref)
        c.sha = e.get("TOSSI_RIC_SHA", c.sha)
        c.name = e.get("TOSSI_RIC_NAME", c.name)
        c.names = {k.strip(): v.strip() for k, v in (x.split("=", 1) for x in e.get("TOSSI_RIC_NAMES", "").split(",") if "=" in x)}
        c.kong_http = _int("TOSSI_RIC_KONG_HTTP", c.kong_http)
        c.kong_tls = _int("TOSSI_RIC_KONG_TLS", c.kong_tls)
        c.ingress_class = e.get("TOSSI_RIC_INGRESS_CLASS", c.ingress_class)
        c.smo_url = e.get("TOSSI_RIC_SMO_URL", c.smo_url).strip()
        declared = [x.strip() for x in e.get("TOSSI_RIC_RAN_SERVERS", "").split(",") if x.strip()]
        c.ran_servers = tuple(x for x in declared if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", x))
        c.ran_servers_bad = tuple(x[:40] for x in declared if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", x))
        c.max_cycles = _int("TOSSI_RIC_CYCLES", c.max_cycles)
        c.partial_min_up_pct = _int("TOSSI_RIC_PARTIAL_PCT", c.partial_min_up_pct)
        c.poll_s = _int("TOSSI_RIC_POLL_S", c.poll_s)
        c.settle_samples = _int("TOSSI_RIC_SETTLE", c.settle_samples)
        c.fail_grace_s = _int("TOSSI_RIC_FAIL_GRACE_S", c.fail_grace_s)
        c.converge_s = _int("TOSSI_RIC_CONVERGE_S", c.converge_s)
        c.verify_s = _int("TOSSI_RIC_VERIFY_S", c.verify_s)
        c.monitor_s = _int("TOSSI_RIC_MONITOR_S", c.monitor_s)
        c.gone_s = _int("TOSSI_RIC_GONE_S", c.gone_s)
        c.need_cpu = _int("TOSSI_RIC_NEED_CPU", c.need_cpu)
        c.need_mem_gb = _int("TOSSI_RIC_NEED_MEM_GB", c.need_mem_gb)
        c.need_pods = _int("TOSSI_RIC_NEED_PODS", c.need_pods)
        c.need_disk_gb = _int("TOSSI_RIC_NEED_DISK_GB", c.need_disk_gb)
        c.k8s_version = e.get("TOSSI_RIC_K8S_VERSION", c.k8s_version)
        c.kubeconfig = e.get("TOSSI_RIC_KUBECONFIG", c.kubeconfig)
        c.external_ip = e.get("TOSSI_RIC_EXTERNAL_IP", c.external_ip)
        c.master_url = e.get("TOSSI_RIC_MASTER_URL", c.master_url).rstrip("/")
        c.ops_unit = e.get("TOSSI_RIC_OPS_UNIT", c.ops_unit).strip()
        c.master_token = e.get("TOSSI_RIC_MASTER_TOKEN", c.master_token)
        c.xapp_registry = e.get("TOSSI_XAPP_REGISTRY", c.xapp_registry)
        c.ssh_dir = e.get("TOSSI_RIC_SSH_DIR", c.ssh_dir)
        c.image_hub = e.get("TOSSI_RIC_IMAGE_HUB", "").strip() or DEFAULT_HUB
        return c

    def problems(self) -> list[str]:
        """What is wrong with the settings themselves (checked before a deploy)."""
        bad = []
        if self.ingress_class == "kong":
            bad.append("The ingress class `kong` is the SMO's Kong: the RIC needs a class of its own (default ric-kong).")
        elif not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", self.ingress_class or ""):
            bad.append(f"The ingress class {self.ingress_class!r} is not a valid name.")
        for n, p in (("Kong HTTP", self.kong_http), ("Kong TLS", self.kong_tls)):
            if not 30000 <= p <= 32767:
                bad.append(f"{n} NodePort {p} is outside 30000-32767.")
            if p in self.smo_node_ports:
                bad.append(f"{n} NodePort {p} is one of the SMO's fixed NodePorts: choose another.")
            if p in (self.o1_netconf_port, self.e2term_sctp_port):
                bad.append(f"{n} NodePort {p} is taken by the RIC's own o1mediator or e2term.")
        if self.kong_http == self.kong_tls:
            bad.append("The Kong HTTP and TLS NodePorts must differ.")
        if not HUB_RE.fullmatch(self.image_hub):
            bad.append(f"TOSSI_RIC_IMAGE_HUB {self.image_hub!r} is not a Docker Hub namespace (lowercase letters, digits, - _ .).")
        if self.ran_servers_bad:
            bad.append("TOSSI_RIC_RAN_SERVERS has entries that are not server names (" + ", ".join(repr(x) for x in self.ran_servers_bad)
                       + "): the list of RAN servers must be exact.")
        return bad
