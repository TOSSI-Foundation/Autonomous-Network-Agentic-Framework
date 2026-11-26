# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
names.py — the agent system's own names, in one place.

TAG names what the agents create outside their own code: systemd units and scripts on a server, the access namespace
and ServiceAccounts on a watched cluster, the site ConfigMap, the vector collections, rule and index tags, chart
descriptors: "tossi-anaf" (TOSSIANAF_TAG overrides). One install uses one tag: a unit under any other name is not the
agents' own and is left alone (never rewritten, never disabled, never duplicated — a second PTP unit next to the
running one would fight it for the port).

The core is TossiCore (`tossicore`). Every TOSSICORE_X setting the code reads also comes from SDCORE_X when it is not
set.
"""
from __future__ import annotations

import os

for _k, _v in list(os.environ.items()):
    if _k.startswith("SDCORE_"):
        os.environ.setdefault("TOSSICORE_" + _k[len("SDCORE_"):], _v)

TAG = os.getenv("TOSSIANAF_TAG") or "tossi-anaf"
LABEL = "agents.tossi.org/"                                       # label / annotation domain
CORE = "tossicore"                                                # the core's stack id
CP_AGENT, UPF_AGENT = f"{CORE}-cp-agent", f"{CORE}-upf-agent"       # the core's two agents
STATE_DIR = "/var/lib/tossi-anaf"                                                # memory, records, audit


def _own_namespace() -> str:
    try:
        with open("/var/run/secrets/kubernetes.io/serviceaccount/namespace") as f:
            return f.read().strip()
    except OSError:
        return ""


NS = os.getenv("TOSSIANAF_NAMESPACE") or _own_namespace() or TAG      # the namespace the agents run in
