# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
deploymode.py — per-NF config + the set of NFs an agent watches, on plain Kubernetes.

An agent reads a watched NF's declared config from its workload ConfigMap, and its logs / metrics /
state via kubectl (tools.*), all within the agent's TOSSICORE_NS. That is the whole model here.

Juju / charm handling is intentionally NOT in this project — reading a charmed NF's config via
`juju config` is a separate project. This project is pure plain-Kubernetes.
"""
from __future__ import annotations

from TossiANAF_core import tools
from TossiANAF_core.model import fact


def nf_config(nf: str, *, configmap: str = "") -> tuple[dict | None, str]:
    """(config, source) for `nf`, read from its workload ConfigMap in the agent's namespace. Tries the
    explicit `configmap` name first, then the NF name. None when neither is readable (the agent then has
    no config fact rather than a guessed one). Logs/state are NOT read here (always kubectl, via tools.*)."""
    for cm in filter(None, [configmap, nf]):
        data = tools.configmap_data(cm)
        if data:
            return data, f"k8s configmap {cm}"
    return None, "no reachable config source"


def watched_fact(owner: str, nfs: list[str]) -> dict:
    """One informational (n/a) fact naming the NF(s) this agent perceives in its namespace — so the agent
    (and the portal) state precisely what it is handling. Never a fault."""
    names = [n for n in nfs if n]
    return fact("watched-nfs", None, owner, "watching NF(s): " + (", ".join(names) or "none"),
                source="agent config (TOSSICORE_NS + vendor profile)", scope="watched NFs (k8s)",
                na="informational: the NF(s) this agent perceives in its namespace")
