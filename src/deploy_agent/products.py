# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
products.py — which TOSSI products the platform install puts on this server.

The platform (Kubernetes, the NMS, the TossiANAF agents: the MDO, the MAOs, the shared services) and the core deploy agent
are always installed. On top of them the operator picks products; each platform step that installs a product's agents
names it (`product: ran` / `product: smo` in platform.yaml; a step without one is the platform's own):

  core   the TossiCore deploy agent — this deploy agent itself, always there
  ran    the TOSSI RAN deploy agent and the RAN services
  smo    the TOSSI SMO deploy agent, the SMO ops agent, the Near-RT RIC deploy agent and the O1 integration agent

  ./tossi install                  a new server: every product; a server installed before: the products it has
  ./tossi install --core           a new server: the core only
  ./tossi add --ran   (install --ran)   the products it has, and the RAN

The choice only grows: asking for fewer products never removes one that is installed (a product is taken away with its
agents' uninstall, never by a smaller install). It is kept in the platform's state folder, so an update keeps it.
"""
from __future__ import annotations

import json
import os

PRODUCTS = ("core", "ran", "smo")
ALL = frozenset(PRODUCTS)
FILE = "products.json"


def parse(text: str) -> set[str]:
    """'core,ran' -> {'core', 'ran'}; the core is always in. A name that is not a product is an error, in words."""
    names = {p.strip().lower() for p in str(text or "").split(",") if p.strip()}
    bad = sorted(names - ALL)
    if bad:
        raise ValueError(f"not a TOSSI product: {', '.join(bad)} (the products are {', '.join(PRODUCTS)})")
    return names | {"core"}


def saved(state_dir: str) -> set[str] | None:
    """The products this server was installed with, None when it never was (or the record cannot be read)."""
    try:
        with open(os.path.join(state_dir, FILE)) as f:
            got = set(json.load(f).get("products") or [])
    except (OSError, ValueError, AttributeError):
        return None
    return (got & ALL) | {"core"} if got else None


def chosen(state_dir: str, requested: set[str] | None) -> set[str]:
    """What this install installs: nothing asked -> what the server has (every product on a new server); asked -> what
    the server has and what was asked (the choice only grows)."""
    have = saved(state_dir)
    if requested is None:
        return set(ALL) if have is None else have
    return (have or {"core"}) | requested


def save(state_dir: str, products: set[str]) -> None:
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    tmp = os.path.join(state_dir, FILE + ".tmp")
    with open(tmp, "w") as f:
        json.dump({"products": sorted(products)}, f)
    os.replace(tmp, os.path.join(state_dir, FILE))


def product_of(step: dict) -> str:
    return str(step.get("product") or "core")


def steps_for(bp: dict, products: set[str]) -> dict:
    """The blueprint with only the steps of these products (the platform's own steps always)."""
    return {**bp, "steps": [s for s in bp.get("steps") or [] if product_of(s) in products]}


def left_out(bp: dict, products: set[str]) -> list[str]:
    """The products of this release that the choice leaves out (to say so: `./tossi add --<product>` installs them)."""
    return sorted({product_of(s) for s in bp.get("steps") or []} - products)
