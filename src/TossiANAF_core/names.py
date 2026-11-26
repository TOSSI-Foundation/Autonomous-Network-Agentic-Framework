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
    # the ANAF rename (2026-11-26): a setting still under its old name (a unit, an env file, a ConfigMap of an install from
    # before) is read under the new one; one set under the new name wins
    if _k.startswith("TOSSIAN_") and not _k.startswith("TOSSIANAF_"):
        os.environ.setdefault("TOSSIANAF_" + _k[len("TOSSIAN_"):], _v)

TAG = os.getenv("TOSSIANAF_TAG") or "tossi-anaf"
LABEL = "agents.tossi.org/"                                       # label / annotation domain
CORE = "tossicore"                                                # the core's stack id
CP_AGENT, UPF_AGENT = f"{CORE}-cp-agent", f"{CORE}-upf-agent"       # the core's two agents
OLD_STATE_DIR = "/var/lib/tossi-an"                                              # before the ANAF rename (2026-11-26)


def state_dir(new: str = "/var/lib/tossi-anaf", old: str = OLD_STATE_DIR) -> str:
    """The agents' state folder: the new one; on a server that has only the one from before the rename (not migrated yet),
    that one, so a new agent never starts with its memory, keys and records missing."""
    return old if not os.path.isdir(new) and os.path.isdir(old) else new


STATE_DIR = state_dir()                                                          # memory, records, audit


def _own_namespace() -> str:
    try:
        with open("/var/run/secrets/kubernetes.io/serviceaccount/namespace") as f:
            return f.read().strip()
    except OSError:
        return ""


NS = os.getenv("TOSSIANAF_NAMESPACE") or _own_namespace() or TAG      # the namespace the agents run in
