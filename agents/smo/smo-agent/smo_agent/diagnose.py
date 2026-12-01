# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What a failed pod means, in words an operator can act on, and what the SMO offers to open.

Only causes the kubelet's own messages show are named; anything else is left as the kubelet's reason, never guessed.
"""
from __future__ import annotations

import re

# the image of a pull that FAILED: never one the kubelet reports as present or pulled (that is another container's)
IMAGE = re.compile(r'(?:Failed to pull image|Back-off pulling image)\s+"([^"]+)"')
MISSING = re.compile(r"not ?found|manifest unknown|no such manifest|\b404\b", re.I)
PULL = re.compile(r"ErrImagePull|ImagePullBackOff|Failed to pull image", re.I)
VOLUME = re.compile(r"VolumeMismatch|storageClassName does not match|unbound immediate PersistentVolumeClaims", re.I)


def explain(why: str, events: str = "") -> dict:
    """-> {hint, reinstall_helps, image?}. `why` is the kubelet reason of the pod ("c: ImagePullBackOff"), `events` the
    messages of the pod's events."""
    text = f"{why}\n{events}"
    if PULL.search(text):
        m = IMAGE.search(text)
        image = m.group(1) if m else ""
        if MISSING.search(text):
            return {"hint": f"Its image {image or ''} does not exist in the registry (it was removed upstream). A reinstall cannot fix this.".replace("image  ", "image "),
                    "reinstall_helps": False, "image": image}
        return {"hint": f"Its image {image or ''} could not be pulled (the network or the registry). A reinstall may help once the registry answers.".replace("image  ", "image "),
                "reinstall_helps": True, "image": image}
    if VOLUME.search(text):
        return {"hint": "Its storage claim cannot bind to a volume (the storage class does not match). Check the storage class of the cluster.",
                "reinstall_helps": False}
    if "CrashLoopBackOff" in text:
        return {"hint": "It keeps restarting. If it waits for another component (a database, a service) it recovers when that one is up.",
                "reinstall_helps": True}
    return {"hint": "", "reinstall_helps": True}


def component_of(pod: str) -> str:
    """A pod's component: its name without the suffixes Kubernetes adds ("kong-7bfdd99dd-zss52" -> "kong", "dfc-0" -> "dfc")."""
    return re.sub(r"(-[a-f0-9]{8,10}-[a-z0-9]{5}|-\d+|-[a-z0-9]{5})$", "", pod)


# What the SMO exposes that a person opens. The ports are the services' own (the NodePort is looked up on the cluster, never
# assumed): the NONRTRIC Control Panel and the SDNR web of ONAP's SDNC, both plain http.
KNOWN_LINKS = {
    ("nonrtric", "controlpanel"): {"label": "NONRTRIC Control Panel", "port": 8182, "path": "/"},
    ("onap", "sdnc-web"): {"label": "SDNR Web", "port": 8080, "path": "/odlux/index.html"},
}


def links(services: list[dict], node_ip: str, namespaces, host_ips: list[str] | None = None) -> dict:
    """The NodePort services of the SMO's namespaces: the known ones as links, the rest listed with their ports."""
    out, other = [], []
    for s in services:
        md, sp = s.get("metadata") or {}, s.get("spec") or {}
        ns, name = md.get("namespace"), md.get("name")
        if ns not in namespaces or sp.get("type") != "NodePort":
            continue
        for p in sp.get("ports") or []:
            known = KNOWN_LINKS.get((ns, name))
            if known and p.get("port") == known["port"] and p.get("nodePort"):
                out.append({"label": known["label"], "url": f"http://{node_ip}:{p['nodePort']}{known['path']}", "service": name, "namespace": ns})
            elif p.get("nodePort"):
                other.append({"service": name, "namespace": ns, "port": p.get("port"), "node_port": p["nodePort"]})
    return {"node_ip": node_ip, "host_ips": host_ips or [], "links": sorted(out, key=lambda x: x["label"]), "other": sorted(other, key=lambda x: (x["namespace"], x["service"], x["node_port"]))}
