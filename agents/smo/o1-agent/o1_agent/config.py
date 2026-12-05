# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Settings of the O1 integration agent: every one has a default and can be set in the environment (the systemd unit)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class Config:
    state_dir: Path = Path("/var/lib/tossi/o1-agent")
    # the two images each RAN gets (release.yaml pins them): the O1 adapter and the NETCONF server, both from the
    # TOSSI-Foundation forks, tagged 0.1.0-<commit>
    adapter_image: str = "docker.io/tossifoundation/ocudu-o1-adapter:0.1.0-62906ab"
    netconf_image: str = "docker.io/tossifoundation/ocudu-netconf:0.1.0-c3e17d3"
    # on the RAN's cluster: the namespace the agent works in (made once when the RAN is onboarded) and the ports
    namespace: str = "tossi-o1"
    health_port: int = 5100               # the adapter's health API, inside its pod (read through the Kubernetes API)
    node_port_base: int = 30830           # the NETCONF server of the first RAN; the next RAN gets the next port
    netconf_user: str = "root"            # the image's login (set in its Dockerfile)
    netconf_password: str = "root"
    # the SMO's SDNC (RESTCONF), as this server reaches it; and the node name a RAN is mounted under
    sdnc_url: str = "http://127.0.0.1:30267"
    sdnc_user: str = "admin"
    sdnc_password: str = ""
    # the SMO's VES collector, as the RAN's pods reach it (an address of this server that the RAN can route to)
    ves_host: str = ""
    ves_port: int = 30417
    ves_scheme: str = "http"
    ves_user: str = "sample1"
    ves_password: str = "sample1"
    # how long each wait may take, seconds
    pod_ready_s: int = 600                # the first start pulls two images
    mount_s: int = 180                    # SDNC: connecting -> connected
    adapter_s: int = 120                  # the adapter: NETCONF and gNB connections up
    pm_s: int = 45                        # PM: the first deliveries after the job is unlocked
    cm_s: int = 60                        # CM round trip: the gNB acknowledges a change
    ws_probe_s: int = 8                   # the gNB's WebSocket: connect and the first metrics frame
    monitor_s: int = 60                   # between two looks at a RAN that is up
    bad_looks: int = 3                    # looks in a row with a problem before a RAN is "degraded"
    max_cycles: int = 2                   # the first deploy: attempts (an attempt = apply, wait, register, verify)
    # last resort of the heal: restart SDNC (onap-sdnc-0). Reached through this server's own kubeconfig.
    sdnc_namespace: str = "onap"
    sdnc_pod: str = "onap-sdnc-0"
    smo_kubeconfig: str = ""

    @classmethod
    def from_env(cls) -> "Config":
        e = os.environ
        c = cls()
        c.state_dir = Path(e.get("TOSSI_O1_VAR", c.state_dir))
        c.adapter_image = e.get("TOSSI_O1_ADAPTER_IMAGE", c.adapter_image)
        c.netconf_image = e.get("TOSSI_O1_NETCONF_IMAGE", c.netconf_image)
        c.namespace = e.get("TOSSI_O1_NAMESPACE", c.namespace)
        c.node_port_base = _int("TOSSI_O1_NODE_PORT_BASE", c.node_port_base)
        c.netconf_user = e.get("TOSSI_O1_NETCONF_USER", c.netconf_user)
        c.netconf_password = e.get("TOSSI_O1_NETCONF_PASSWORD", c.netconf_password)
        c.sdnc_url = e.get("TOSSI_O1_SDNC_URL", c.sdnc_url).rstrip("/")
        c.sdnc_user = e.get("TOSSI_O1_SDNC_USER", c.sdnc_user)
        c.sdnc_password = e.get("TOSSI_O1_SDNC_PASSWORD", c.sdnc_password)
        c.ves_host = e.get("TOSSI_O1_VES_HOST", c.ves_host)
        c.ves_port = _int("TOSSI_O1_VES_PORT", c.ves_port)
        c.ves_scheme = e.get("TOSSI_O1_VES_SCHEME", c.ves_scheme)
        c.ves_user = e.get("TOSSI_O1_VES_USER", c.ves_user)
        c.ves_password = e.get("TOSSI_O1_VES_PASSWORD", c.ves_password)
        c.pod_ready_s = _int("TOSSI_O1_POD_READY_S", c.pod_ready_s)
        c.mount_s = _int("TOSSI_O1_MOUNT_S", c.mount_s)
        c.monitor_s = _int("TOSSI_O1_MONITOR_S", c.monitor_s)
        c.max_cycles = _int("TOSSI_O1_CYCLES", c.max_cycles)
        c.smo_kubeconfig = e.get("TOSSI_O1_SMO_KUBECONFIG", c.smo_kubeconfig)
        return c
