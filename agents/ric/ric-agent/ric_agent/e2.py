# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The RIC's E2 nodes as the NMS shows them: what the E2 Manager answers on GET /e2mgr/v1/nodeb/states, with the part of
the gNB each one is. An OCUDU gNB with all three E2 agents on shows up three times: gnb_<plmn>_<id> (the CU-CP),
gnbd_<plmn>_<id>_<du> (the DU) and gnbc_<plmn>_<id>_<cu-up> (the CU-UP); O-RAN SC names them after the E2 Setup."""
from __future__ import annotations

import json
import re

PARTS = (("gnbd_", "DU"), ("gnbc_", "CU-UP"), ("gnb_", "CU-CP"), ("enb_", "eNB"), ("ng_enb", "ng-eNB"))


def part(name: str) -> str:
    n = (name or "").lower()
    return next((p for pre, p in PARTS if n.startswith(pre)), "E2 node")


def gnb_of(name: str) -> str:
    """The gNB an E2 node belongs to (its PLMN and gNB id), so the three parts of one gNB group together."""
    m = re.match(r"(?:gnb[dc]?|enb|ng_enb)_(\d+)_(\d+)_([0-9a-fA-F]+)", name or "")
    return f"{m.group(1)}-{m.group(2)}/{m.group(3)}" if m else (name or "")


def nodes(text: str) -> list[dict]:
    """Parse the E2 Manager's answer; raises ValueError on anything but a JSON list."""
    got = json.loads(text or "null")
    if not isinstance(got, list):
        raise ValueError("the E2 Manager did not answer a list")
    out = [{"name": n.get("inventoryName", ""), "status": n.get("connectionStatus", "UNKNOWN"),
            "part": part(n.get("inventoryName", "")), "gnb": gnb_of(n.get("inventoryName", ""))} for n in got if isinstance(n, dict)]
    return sorted(out, key=lambda n: (n["gnb"], n["part"]))
