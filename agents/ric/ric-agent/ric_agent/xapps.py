# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""xApps this agent installs on a Near-RT RIC it deployed: each one's chart (the one O-RAN SC's dms_cli onboarding makes
from the xApp's descriptor, kept in this package under xapp_charts/), its image on Docker Hub, and the A1 policy types it
serves. The chart is written to the RIC's server and installed with the RIC's own Helm into ricxapp, as dms_cli install
does. A policy type an xApp serves is created when it is missing: after an install, and whenever the RIC lost it (a RIC
restart drops A1 policy types that were created by hand)."""
from __future__ import annotations

import json

import yaml
from pathlib import Path

CHARTS = Path(__file__).parent / "xapp_charts"
NAMESPACE = "ricxapp"

# A1 policy type 20100 of the handover xApp (its BUILD.md, section 6): a direct handover command sent over E2SM-RC
HANDOVER_TYPE = {
    "name": "handover-command",
    "description": "Direct handover command executed over E2SM-RC",
    "policy_type_id": 20100,
    "create_schema": {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "type": "object",
        "properties": {
            "amf_ue_ngap_id": {"type": "integer"},
            "target_nr_cell_id": {"type": ["string", "integer"]},
            "plmn": {"type": "string"},
            "gnb_cu_ue_f1ap_id": {"type": "integer"},
            "e2_node_id": {"type": "string"},
        },
        "required": ["amf_ue_ngap_id", "target_nr_cell_id", "plmn"],
        "additionalProperties": False,
    },
}

CATALOG = [
    {"name": "handover-xapp", "title": "Handover xApp",
     "what": "Reads cell and per-phone measurements over E2 (KPM) and hands a phone over to another cell (E2SM-RC) when an "
             "A1 handover policy (type 20100) asks for it.",
     "chart": "handover-xapp", "image": "docker.io/tossifoundation/handover-xapp:1.0.2", "a1_types": [HANDOVER_TYPE],
     "source": "https://github.com/coranlabs/Handover_xapp"},
]
BY_NAME = {x["name"]: x for x in CATALOG}


def chart_files(name: str) -> list[tuple[str, str]]:
    """(path inside the chart, text) of every file of an xApp's chart."""
    root = CHARTS / BY_NAME[name]["chart"]
    return [(str(p.relative_to(root)), p.read_text()) for p in sorted(root.rglob("*")) if p.is_file()]


def image_values(name: str, image: str) -> str:
    """A values file (YAML) that puts `image` (registry/name:tag) in the chart's first container. The whole container list is
    given, copied from the chart: Helm replaces a list as a whole, so `--set containers[0].image...` would drop the container's
    name and command (Kubernetes then refuses it: "containers[0].name: Required value")."""
    ref, _, tag = image.rpartition(":")
    registry, _, nm = ref.rpartition("/")
    vals = yaml.safe_load(dict(chart_files(name))["values.yaml"]) or {}
    containers = [dict(c) for c in vals.get("containers") or [{}]]
    containers[0]["image"] = {**(containers[0].get("image") or {}), "registry": registry, "name": nm, "tag": tag}
    return yaml.safe_dump({"containers": containers}, sort_keys=False)


def missing_types(have: str, x: dict) -> list[dict]:
    """The A1 policy types `x` serves that the A1 mediator's list (its JSON answer) lacks."""
    try:
        ids = {int(i) for i in json.loads(have or "[]")}
    except (ValueError, TypeError):
        ids = set()
    return [t for t in x.get("a1_types", []) if t["policy_type_id"] not in ids]


def view(x: dict, releases: list[dict], pods: list[dict]) -> dict:
    """One catalog xApp as the NMS shows it: installed or not, its release's state, its pods' readiness."""
    rel = next((r for r in releases if r.get("name") == x["name"]), None)
    mine = [p for p in pods if (p.get("metadata", {}).get("labels") or {}).get("release") == x["name"]]
    ready = sum(1 for p in mine if all(c.get("ready") for c in p.get("status", {}).get("containerStatuses") or [{}]))
    return {"name": x["name"], "title": x["title"], "what": x["what"], "image": x["image"], "source": x.get("source", ""),
            "a1_types": [t["policy_type_id"] for t in x.get("a1_types", [])],
            "installed": bool(rel), "release_status": (rel or {}).get("status", ""), "chart": (rel or {}).get("chart", ""),
            "pods": len(mine), "ready": ready}
