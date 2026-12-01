# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Settings of the SMO deploy agent: every one has a default and can be set in the environment (the systemd unit)."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from .images import DEFAULT_HUB, hub_of


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class Config:
    state_dir: Path = Path("/var/lib/tossi/smo-agent")
    # the it/dep clone: the n-release branch, pinned to one commit (what the release was tested with)
    dep_dir: Path = Path("/opt/tossi/smo-agent/it-dep")
    repo_url: str = "https://gerrit.o-ran-sc.org/r/it/dep"
    ref: str = "n-release"
    sha: str = "8f797d67cc00e1130b60be582393cbaabebd93fe"
    # the deploy: how many install attempts the first deploy gets (an attempt = install, wait, and on trouble clean up)
    max_cycles: int = 2
    # after the attempts, an SMO with at least this share of its pods up is "up with problems" (the operator decides), not failing
    partial_min_up_pct: int = 80
    # how a deploy judges the pods
    poll_s: int = 20                # between two looks at the pods
    settle_samples: int = 3         # this many healthy looks in a row = the SMO is up
    fail_grace_s: int = 600         # a pod in an error state is given this long (start-up errors clear by themselves)
    converge_s: int = 3600          # the pods must all be up within this, else the attempt failed
    monitor_s: int = 60             # after the first success the pods are only watched, never repaired
    # a dedicated cluster may run uninstall-all.sh as it is (it deletes EVERY PersistentVolume of the cluster);
    # on a cluster shared with other things (TossiCore, the NMS) the agent cleans only what the SMO made
    dedicated_cluster: bool = False
    # the operator declares THIS server a RAN server: the SMO is then never deployed on it (the SMO never shares a server with the RAN)
    is_ran: bool = False
    # the servers an operator declares as RAN servers (TOSSI_SMO_RAN_SERVERS="name,name"), beside a server's `role` ("ran") from the master or
    # servers.json: the SMO is never deployed on one. Entries that are not server names are kept to be SAID (a guard that silently shrinks
    # is worse than none): they block every deploy
    ran_servers: tuple = ()
    ran_servers_bad: tuple = ()
    namespaces: tuple = ("onap", "nonrtric", "smo", "strimzi-system", "mariadb-operator")
    need_cpu: int = 20              # smo-install README: VM 64GB memory, 20 vCPU, 100GB disk
    need_mem_gb: int = 64
    need_disk_gb: int = 100
    # nothing runs before the namespaces of an earlier uninstall are gone
    gone_s: int = 600
    install_timeout_s: int = 5400
    # Kubernetes on a server that has none: it/dep's tools/setup_k8s/scripts/setup_k8s.sh (kubeadm, containerd, Calico). It
    # changes the host (swap off, /etc/fstab, sysctl, packages), so it runs only when the deploy asks for it
    k8s_version: str = "1.32.8"
    k8s_timeout_s: int = 3600
    # a new cluster's kubelet pulls images one at a time, and the SMO has dozens: pods wait in that queue for many minutes
    # (live: an init image took 17 s to pull and 8 min of waiting). A cluster the agent made pulls in parallel.
    kubelet_config: str = "/var/lib/kubelet/config.yaml"
    parallel_pulls: int = 5
    # what means "this server already has Kubernetes or containers": setup_k8s.sh would purge them, so it does not run
    k8s_leftovers: tuple = ("kubeadm", "kubelet", "kubectl", "containerd", "crictl", "docker")
    k8s_folders: tuple = ("/etc/kubernetes", "/var/lib/kubelet", "/var/lib/etcd", "/etc/containerd")
    # every image comes from this Docker Hub account (images.py): there is no other source and no way to turn that off; an empty setting is the default
    image_hub: str = DEFAULT_HUB
    kubeconfig: str = ""            # KUBECONFIG for every command; empty: the environment's, or the one Kubernetes install makes
    # where the SMO can go: this server, or the servers the TOSSI agents reach over SSH (targets.py). The list comes from the TossiANAF
    # master (the one the core's deploy agent reads) and the key is the agents' own; without a master, from servers.json in state_dir
    master_url: str = ""
    ops_unit: str = ""            # the SMO ops agent unit that follows this host's SMO (TOSSI_SMO_OPS_UNIT; "" = none)
    master_token: str = ""
    ssh_dir: str = "/var/lib/tossi-anaf/ssh"
    # the SMO's fixed NodePorts (the ones both real installs of the pinned release had: the others are Kubernetes's to assign): another
    # service on the cluster that already holds one of them blocks the deploy
    smo_node_ports: tuple = (30091, 30092, 30093, 30094, 30095, 30205, 30266, 30267, 30417, 30490, 30493, 31575, 32001, 32081)
    # the pods of a live SMO (63 running, 5 completed) and the room it needs on the cluster's nodes (kubelet's default is 110 per node)
    need_pods: int = 80
    # the registries its images come from: only our own Docker Hub now (images.py: every image is docker.io/<hub>/..., no fallback), so
    # a registry nobody pulls from (ONAP's, O-RAN SC's, quay, ghcr) can never block a deploy
    registries: tuple = ("registry-1.docker.io",)
    # the RIC agent (ric-agent/): the Near-RT RICs it reports are put into the PMS configuration (pms.py). Empty: none is asked.
    ric_url: str = ""
    ric_token: str = ""
    pms_wait_s: int = 300           # the PMS pod gets this long to be ready after its (one) restart
    pms_sync_min_s: int = 60        # the watch looks at the PMS configuration at most this often

    @classmethod
    def from_env(cls) -> "Config":
        e = os.environ
        c = cls()
        c.state_dir = Path(e.get("TOSSI_SMO_VAR", c.state_dir))
        c.dep_dir = Path(e.get("TOSSI_SMO_DEP_DIR", c.dep_dir))
        c.repo_url = e.get("TOSSI_SMO_REPO", c.repo_url)
        c.ref = e.get("TOSSI_SMO_REF", c.ref)
        c.sha = e.get("TOSSI_SMO_SHA", c.sha)
        c.max_cycles = _int("TOSSI_SMO_CYCLES", c.max_cycles)
        c.partial_min_up_pct = _int("TOSSI_SMO_PARTIAL_PCT", c.partial_min_up_pct)
        c.poll_s = _int("TOSSI_SMO_POLL_S", c.poll_s)
        c.settle_samples = _int("TOSSI_SMO_SETTLE", c.settle_samples)
        c.fail_grace_s = _int("TOSSI_SMO_FAIL_GRACE_S", c.fail_grace_s)
        c.converge_s = _int("TOSSI_SMO_CONVERGE_S", c.converge_s)
        c.monitor_s = _int("TOSSI_SMO_MONITOR_S", c.monitor_s)
        c.dedicated_cluster = e.get("TOSSI_SMO_DEDICATED_CLUSTER", "") == "1"
        c.is_ran = e.get("TOSSI_SMO_IS_RAN", "") == "1"
        declared = [x.strip() for x in e.get("TOSSI_SMO_RAN_SERVERS", "").split(",") if x.strip()]
        c.ran_servers = tuple(x for x in declared if re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", x))
        c.ran_servers_bad = tuple(x[:40] for x in declared if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", x))
        c.gone_s = _int("TOSSI_SMO_GONE_S", c.gone_s)
        c.k8s_version = e.get("TOSSI_SMO_K8S_VERSION", c.k8s_version)
        c.kubeconfig = e.get("TOSSI_SMO_KUBECONFIG", c.kubeconfig)
        c.master_url = e.get("TOSSI_SMO_MASTER_URL", c.master_url).rstrip("/")
        c.ops_unit = e.get("TOSSI_SMO_OPS_UNIT", c.ops_unit).strip()
        c.master_token = e.get("TOSSI_SMO_MASTER_TOKEN", c.master_token)
        c.ssh_dir = e.get("TOSSI_SMO_SSH_DIR", c.ssh_dir)
        c.image_hub = hub_of(e.get("TOSSI_SMO_IMAGE_HUB", ""))
        c.ric_url = e.get("TOSSI_SMO_RIC_URL", c.ric_url).strip()
        c.ric_token = e.get("TOSSI_SMO_RIC_TOKEN", c.ric_token).strip()
        c.pms_wait_s = _int("TOSSI_SMO_PMS_WAIT_S", c.pms_wait_s)
        return c
