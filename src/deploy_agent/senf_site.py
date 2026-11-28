# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
senf_site.py — the SenF's site settings the operator sets in the NMS (Sensing page): its service area and the AFs it
authorizes (TS 23.137 table 5.1.2-1). Kept in the deploy agent's state folder (senf.json) and merged into the blueprint,
so they are part of the SenF's stamp: the next core deploy rolls out only the SenF with them.
"""
from __future__ import annotations

import json
import os

FILE = "senf.json"
# the sensing types the SenF serves (tossi-senf internal/service/validate.go refuses the others as unknown)
TYPES = {"OBJECT_DETECTION", "OBJECT_TRACKING"}


def circle(lat, lon, radius_m) -> dict:
    lat, lon, r = float(lat), float(lon), float(radius_m)
    if not (-90 <= lat <= 90 and -180 <= lon <= 180 and 1 <= r <= 1_000_000):
        raise ValueError("an area is a point (latitude -90..90, longitude -180..180) and a radius of 1 m to 1000 km")
    return {"shape": "POINT_UNCERTAINTY_CIRCLE", "point": {"lat": lat, "lon": lon}, "uncertainty": r}


def check(body: dict) -> dict:
    """{areas: [{lat, lon, radius_m}], afs: [{afId, sensingTypes: [...], areas: [index into areas]}]} -> senf site values."""
    areas = [circle(a.get("lat"), a.get("lon"), a.get("radius_m")) for a in body.get("areas") or []]
    afs = []
    for a in body.get("afs") or []:
        af_id = str(a.get("afId") or "").strip()
        if not af_id or len(af_id) > 64:
            raise ValueError("an AF needs its id (1-64 characters)")
        types = [str(t).upper() for t in a.get("sensingTypes") or [] if str(t).strip()]
        if not types or any(t not in TYPES for t in types):
            raise ValueError(f"an AF's sensing types are some of {', '.join(sorted(TYPES))}")
        allowed = [{"targetArea": areas[int(i)]} for i in a.get("areas") or [] if 0 <= int(i) < len(areas)]
        afs.append({"afId": af_id, "sensingTypes": types, **({"allowedAreas": allowed} if allowed else {})})
    return {"service_area": areas, "afs": afs}


def load(state_dir: str) -> dict:
    try:
        with open(os.path.join(state_dir, FILE)) as fh:
            v = json.load(fh)
        return {"service_area": list(v.get("service_area") or []), "afs": list(v.get("afs") or [])}
    except (OSError, ValueError):
        return {"service_area": [], "afs": []}


def save(state_dir: str, body: dict) -> tuple[int, dict]:
    try:
        v = check(body)
    except (ValueError, TypeError) as e:
        return 400, {"ok": False, "why": str(e)}
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, FILE), "w") as fh:
        json.dump(v, fh, indent=1)
    return 200, {"ok": True, **v, "note": "saved: Deploy › TossiCore rolls out the SenF with it (only the SenF changes)"}
