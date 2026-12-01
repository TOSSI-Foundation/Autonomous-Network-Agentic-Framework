# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The recipe bin/install is given: the m-release example recipe, plus what lets the RIC share a cluster with the SMO.

Verified live (2026-11-20): with these keys the RIC's Kong answers on the NodePorts below and its controller serves only the
ingress class below, so the SMO's Kong (32080/32081, class `kong`) and the RIC's do not meet. The base recipe is read on the
target, from the ric-dep checkout there, and the result is written there: both through `fs` (fs.CommandFs).
"""
from __future__ import annotations

import copy

import yaml

from . import images

HEADER = "# written by the TOSSI Near-RT RIC deploy agent: the m-release recipe with the RIC's own Kong ports and ingress class, and every image from our Docker Hub\n"


def build(base: dict, cfg, node_ip: str) -> dict:
    d = copy.deepcopy(base or {})
    common = d.setdefault("common", {})
    common["releasePrefix"] = cfg.release_prefix
    # ric-common's helper reads the ports from here (extsvcplt's aux-entry); Kong's own NodePorts are set under `kong`
    common["ingresscontroller"] = {"port": {"http": cfg.kong_http, "https": cfg.kong_tls}}
    d["extsvcplt"] = {"ricip": node_ip, "auxip": node_ip}
    kong = d.setdefault("kong", {})
    kong["proxy"] = {"http": {"nodePort": cfg.kong_http}, "tls": {"nodePort": cfg.kong_tls}}
    kong["ingressController"] = {**(kong.get("ingressController") or {}), "ingressClass": cfg.ingress_class}
    # Kong Manager stays inside the cluster: its random NodePort could take one of ONAP's 302xx ports
    kong["manager"] = {"type": "ClusterIP"}
    # our own Docker Hub: every image the RIC pulls, same tag (images.py). Always: there is no other source of images.
    return images.apply(d, cfg.image_hub)


def write(fs, cfg, node_ip: str, out: str) -> str:
    base = yaml.safe_load(fs.read(f"{cfg.dep_dir}/{cfg.recipe_base}")) or {}
    fs.write(out, HEADER + yaml.safe_dump(build(base, cfg, node_ip), sort_keys=False), mode="0600")
    return out
