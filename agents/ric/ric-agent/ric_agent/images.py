# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The RIC from our own Docker Hub: every image the RIC pulls, under `docker.io/<hub>/<name>:<same tag>`.

This is the ONLY way the agent installs the RIC: there is no "off" mode and no fallback to the ONAP, O-RAN SC, quay or GHCR registries. The
hub is `tossifoundation` (TOSSI_RIC_IMAGE_HUB may name another account; an empty value is the default, never "off"). The images must have been
pushed by the admin team first (the archives and scripts are in /home/four/sushant/images-oci): a server that cannot find them stops at the
preflight check "Images exist", before anything is installed or changed.

How an image is named there: Docker Hub has no nested paths, so the new name is the LAST part of the source's path (onap/sdnc-image ->
sdnc-image, helm/tiller -> tiller) and the tag is the source's, unchanged. No two of the images the RIC and the SMO pull collide on that.

Every image is set through values the charts already read (found in the pristine m-release charts at the pinned commit and checked by
rendering them offline with `helm template`, tests/test_images.py): no chart is edited. Two shapes of key exist:
  rnt   {registry, name, tag}  the RIC's own components and the tiller helper: the chart builds <registry>/<name>:<tag>
  repo  {repository, tag}      the third-party subcharts (Kong, Prometheus): the chart builds <repository>:<tag>
"""
from __future__ import annotations

import copy
import re

DEFAULT_HUB = "tossifoundation"
PUSH_FROM = "/home/four/sushant/images-oci"
HUB_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,60}")

# (value path, shape, the source image it replaces) for every image the 11 default components render. The source's tag is the chart's own
# default (m-release at the pinned commit); a component's tag is taken from the recipe when the recipe has one.
ENTRIES = [
    ("a1mediator.image", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-a1:3.2.3"),
    ("appmgr.image.init", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/it-dep-init:0.0.1"),
    ("appmgr.image.appmgr", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-appmgr:0.5.10"),
    ("dbaas.image", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-dbaas:0.6.5"),
    ("e2mgr.image", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-e2mgr:6.0.8"),
    ("e2term.alpha.image", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-e2:6.0.8"),
    ("rtmgr.image", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-rtmgr:0.9.7"),
    ("submgr.image", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-submgr:0.10.4"),
    ("vespamgr.image", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-vespamgr:0.7.5"),
    ("o1mediator.image", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-o1:0.6.4"),
    ("alarmmanager.image", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/ric-plt-alarmmanager:0.5.17"),
    ("common.tillers.ricxapp.image.tillerTLSSecrets", "rnt", "nexus3.o-ran-sc.org:10002/o-ran-sc/it-dep-secret:0.0.2"),
    ("common.tillers.ricxapp.image.tiller", "rnt", "ghcr.io/helm/tiller:v2.16.12"),
    ("kong.image", "repo", "kong:3.6"),
    ("kong.ingressController.image", "repo", "kong/kubernetes-ingress-controller:3.1"),
    ("prometheus.server.image", "repo", "prom/prometheus:v2.18.1"),
    ("prometheus.alertmanager.image", "repo", "prom/alertmanager:v0.20.0"),
    ("prometheus.configmapReload.prometheus.image", "repo", "jimmidyson/configmap-reload:v0.3.0"),
    ("prometheus.configmapReload.alertmanager.image", "repo", "jimmidyson/configmap-reload:v0.3.0"),
]


def split(ref: str) -> tuple[str, str]:
    """('kong/kubernetes-ingress-controller', '3.1') from 'kong/kubernetes-ingress-controller:3.1' (the registry host, if any, is dropped)."""
    name, _, tag = ref.rpartition(":") if ":" in ref.split("/")[-1] else (ref, "", "latest")
    parts = name.split("/")
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0]):
        parts = parts[1:]
    return "/".join(parts), tag


def hub_name(source_name: str) -> str:
    """The name under the hub: the last part of the source's path."""
    return source_name.split("/")[-1]


def hub_ref(source: str, hub: str) -> str:
    """'tossifoundation/sdnc-image:2.6.1' for a source image (no registry host: Docker Hub is the default)."""
    name, tag = split(source)
    return f"{hub}/{hub_name(name)}:{tag}"


def sources() -> list[str]:
    """The distinct source images of ENTRIES (what the RIC pulls today)."""
    return sorted({s for _, _, s in ENTRIES})


def hub_images(hub: str) -> list[tuple[str, str]]:
    """[(repository on Docker Hub, tag)] for the manifest check, one per distinct image."""
    out = []
    for s in sources():
        name, tag = split(s)
        out.append((f"{hub}/{hub_name(name)}", tag))
    return out


def _dig(d: dict, path: str) -> dict:
    cur = d
    for p in path.split("."):
        cur = cur.setdefault(p, {})
        if not isinstance(cur, dict):
            raise ValueError(f"{path}: {p} is not a mapping in the recipe")
    return cur


def apply(recipe: dict, hub: str) -> dict:
    """The recipe with every image of ENTRIES pointing at `docker.io/<hub>/<name>:<tag>`. A component's tag stays the recipe's own."""
    if not HUB_RE.fullmatch(hub or ""):
        raise ValueError(f"{hub!r} is not a Docker Hub namespace")
    d = copy.deepcopy(recipe or {})
    for path, shape, source in ENTRIES:
        name, tag = split(source)
        node = _dig(d, path)
        if shape == "rnt":
            tag = str(node.get("tag") or tag)          # the recipe's own tag wins: a newer recipe pulls its own, which the hub must have
            node.clear()
            node.update(registry=f"docker.io/{hub}", name=hub_name(name), tag=tag)
        else:
            node.clear()
            node.update(repository=f"docker.io/{hub}/{hub_name(name)}", tag=tag)
    return d
