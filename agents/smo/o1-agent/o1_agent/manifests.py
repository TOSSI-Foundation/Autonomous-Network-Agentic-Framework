# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What a RAN gets on its cluster: one pod with the NETCONF server and the O1 adapter, and the NodePort SDNC mounts it by.

JSON, which kubectl applies as it is. The adapter runs with --no_restart: it applies at run time what the gNB takes at run
time, and refuses (visibly) what needs a gNB restart, because nothing here can restart the gNB with a new config file.
"""
from __future__ import annotations

import json

from .config import Config

MANAGED = "tossi-o1-agent"


def names(ran: dict) -> dict:
    n = ran["name"]
    return {"deploy": f"o1-{n}", "svc": f"o1-{n}-netconf"}


def labels(ran: dict) -> dict:
    return {"app.kubernetes.io/name": "ocudu-o1", "app.kubernetes.io/managed-by": MANAGED, "tossi.org/ran": ran["name"]}


def adapter_args(cfg: Config, ran: dict) -> list[str]:
    return ["python3", "./src/o1_adapter.py",
            "--netconf_host", "127.0.0.1", "--netconf_port", "830",
            "--netconf_username", cfg.netconf_user, "--netconf_password", cfg.netconf_password,
            "--profile", "gnb", "--config", "/tmp/gnb-config.yml",
            "--ws_host", ran["ws_host"], "--ws_port", str(ran["ws_port"]),
            "--health_port", str(cfg.health_port), "--no_restart",
            "--ves_host", ran.get("ves_host") or cfg.ves_host, "--ves_port", str(ran.get("ves_port") or cfg.ves_port),
            "--ves_scheme", cfg.ves_scheme, "--ves_username", cfg.ves_user, "--ves_password", cfg.ves_password,
            "--oam_ipv4_address", ran["node_ip"], "--registration", "--loglevel", "INFO"]


def render(cfg: Config, ran: dict) -> list[dict]:
    nm, lb = names(ran), labels(ran)
    deploy = {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": nm["deploy"], "namespace": cfg.namespace, "labels": lb},
        "spec": {
            "replicas": 1, "strategy": {"type": "Recreate"},
            "selector": {"matchLabels": {"tossi.org/ran": ran["name"]}},
            "template": {
                "metadata": {"labels": lb},
                "spec": {
                    # a non-root NETCONF server must bind port 830 (the O1 chart sets the same sysctl)
                    "securityContext": {"sysctls": [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}]},
                    "containers": [
                        {"name": "netconf", "image": cfg.netconf_image, "imagePullPolicy": "IfNotPresent",
                         "args": ["--config", "gnb"], "ports": [{"containerPort": 830, "name": "netconf"}],
                         "readinessProbe": {"tcpSocket": {"port": 830}, "initialDelaySeconds": 10, "periodSeconds": 5},
                         "resources": {"requests": {"cpu": "100m", "memory": "256Mi"}, "limits": {"memory": "1Gi"}}},
                        {"name": "adapter", "image": cfg.adapter_image, "imagePullPolicy": "IfNotPresent",
                         "command": adapter_args(cfg, ran),
                         "readinessProbe": {"httpGet": {"path": "/status", "port": cfg.health_port}, "periodSeconds": 5},
                         "resources": {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}}},
                    ],
                },
            },
        },
    }
    svc = {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": nm["svc"], "namespace": cfg.namespace, "labels": lb},
        "spec": {"type": "NodePort", "selector": {"tossi.org/ran": ran["name"]},
                 "ports": [{"name": "netconf", "port": 830, "targetPort": 830, "nodePort": ran["netconf_node_port"]}]},
    }
    return [deploy, svc]


def render_json(cfg: Config, ran: dict) -> str:
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": render(cfg, ran)})
