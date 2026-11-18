# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
lmfsite.py — what TossiCore's LMF must know about the cells of the RAN stacks connected to it, read from each gNB's own
config, so a UE can be positioned without editing the LMF by hand (TS 38.305: Cell ID and NR E-CID; clause 8.10.1 NR
Multi-RTT over a satellite, with the satellites' OAM data of clause 5.4).

From each connected gNB's config (its Helm release's rendered ConfigMap: the config its pod runs):
  its cells       NR cell identity = gnb_id << (36 - gnb_id_bit_length) | the cell's local id, as 9 hex digits; PCI;
                  ARFCN; and where the cell is: cell_cfg.ntn.reference_location, else cell_cfg.geo_coordinates. A cell
                  whose config says nowhere is not placed (said why): the site file's lmf.cells must give it.
  its satellites  for an NTN cell: the ephemeris (ECEF position and velocity) at its epoch, which the RAN deploy stamps
                  again at every deploy, and how the LMF reads a round trip on that kind of link (CHANNELS).
The LMF reads lmfcfg.yaml only when it starts, and satellites.yaml (ConfigMap lmf-ntn) again whenever it changes.

Pure: everything here is tested offline. Reading the RAN and changing the core is the caller's (api.Service.sync_lmf).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json

import yaml

SATELLITES_FILE = "/etc/lmf/ntn/satellites.yaml"   # the lmf-ntn ConfigMap, mounted as a directory (never subPath)
LEO_BEAM_M = 50_000                                 # a LEO beam: the uncertainty of a Cell ID fix in an NTN cell
CELL_RADIUS_M = 1_000                               # a terrestrial cell whose size nobody gave (site file: radius)
DEFAULT_BITS = 22                                   # OCUDU's gnb_id_bit_length when its config does not set it
DEFAULT_PCI = 1                                     # OCUDU's pci when its config does not set it
# OCUDU answers an E-CID measurement with sS-RSRP; asked for rSRP it declines the whole request
ECID_QUANTITIES = ["cell-ID", "sS-RSRP"]
TRP_REFRESH_S = 60                                  # the LMF asks a gNB for its TRPs again after this long
# how long and how often the LMF collects round trips before it gives a Multi-RTT fix
NTN = {"minRounds": 10, "minSpanSeconds": 120, "roundIntervalMs": 1000, "historySeconds": 900, "granularity": 0,
       "rangeSigma": 30}
# how the LMF reads a satellite round trip on each kind of link (the OAM data of TS 38.305 clause 5.4). The site file's
# lmf.ntn.channel overrides any of them for its own link.
CHANNELS = {
    # OCUDU's rfsimulator: no feeder link, the whole round trip on the uplink; calibrated on an OCUDU rfsim pass
    "rfsimulator": {"commonDelayUs": 0, "rttCalibrationNs": 15.5, "timeOffsetUs": 1658, "rangeInstant": "uplink"},
    # a real satellite: the range at the midpoint of the round trip; its calibration is measured on site
    "satellite": {"commonDelayUs": 0, "rttCalibrationNs": 0, "timeOffsetUs": 0, "rangeInstant": "midpoint"},
}


# ---- reading a gNB config ---------------------------------------------------------------------------------------------
def _first_wins(a, b):
    """Two values of one repeated key, as OCUDU reads them: mappings merge key by key, any other value keeps the first."""
    if isinstance(a, dict) and isinstance(b, dict):
        return {**b, **{k: (_first_wins(v, b[k]) if k in b else v) for k, v in a.items()}}
    return a


def load_config(text: str):
    """An OCUDU config as OCUDU reads it: a key given twice is merged and its first value counts (yaml.safe_load keeps
    the last one; the TOSSI RAN entrypoint writes its overrides above the original block)."""
    class _Loader(yaml.SafeLoader):
        pass

    def _mapping(loader, node):
        loader.flatten_mapping(node)
        out: dict = {}
        for k_node, v_node in node.value:
            k = loader.construct_object(k_node, deep=True)
            v = loader.construct_object(v_node, deep=True)
            out[k] = _first_wins(out[k], v) if k in out else v
        return out

    _Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)
    return yaml.load(text, Loader=_Loader)   # noqa: S506 — a SafeLoader subclass: no arbitrary objects


def gnb_configs(manifest: str) -> list[dict]:
    """Every OCUDU gNB config (one with a gnb_id and a cell) in a release's rendered manifest."""
    out = []
    for doc in yaml.safe_load_all(manifest or ""):
        if not isinstance(doc, dict) or doc.get("kind") != "ConfigMap":
            continue
        for text in (doc.get("data") or {}).values():
            if "gnb_id" not in str(text) or "cell_cfg" not in str(text):
                continue
            try:
                cfg = load_config(str(text))
            except yaml.YAMLError:
                continue
            if isinstance(cfg, dict) and "gnb_id" in cfg and isinstance(cfg.get("cell_cfg"), dict):
                out.append(cfg)
    return out


def cell_id(gnb_id, bits, local_id=0) -> str:
    """The NR cell identity (36 bits, TS 38.413): the gNB ID in its top `bits` bits, the cell's local id below."""
    bits = int(bits)
    if not 22 <= bits <= 32:
        raise ValueError(f"gnb_id_bit_length {bits} is not 22..32")
    return f"{(int(gnb_id) << (36 - bits)) | int(local_id):09x}"


def _place(cell: dict) -> tuple[float, float] | None:
    """Where a cell is, from its own config: the NTN reference location, else its geo coordinates."""
    ref = (cell.get("ntn") or {}).get("reference_location") or {}
    geo = cell.get("geo_coordinates") or {}
    geo = geo.get("high_accuracy") or geo
    for p in (ref, geo):
        if isinstance(p, dict) and p.get("latitude") is not None and p.get("longitude") is not None:
            return float(p["latitude"]), float(p["longitude"])
    return None


def _cells(cfg: dict) -> list[tuple[int, dict]]:
    """Each cell of a gNB config with its local id: `cells:` (each over cell_cfg), or cell_cfg alone."""
    base = cfg.get("cell_cfg") or {}
    listed = cfg.get("cells") if isinstance(cfg.get("cells"), list) else None
    if not listed:
        return [(int(base.get("sector_id", 0) or 0), base)]
    return [(int((c or {}).get("sector_id", i) or i), {**base, **(c or {})}) for i, c in enumerate(listed)]


def channel_of(cfg: dict) -> str:
    """The kind of link a gNB's satellite runs on: OCUDU's rfsimulator, or a real satellite."""
    return "rfsimulator" if str((cfg.get("ru_sdr") or {}).get("device_driver") or "") == "rfsimulator" else "satellite"


def _epoch(v) -> str:
    """An ephemeris epoch as the LMF reads it: UTC with Z (YAML may have turned it into a datetime)."""
    if isinstance(v, _dt.datetime):
        v = v.replace(tzinfo=None).isoformat(timespec="seconds")
    s = str(v or "").strip()
    return s if not s or s.endswith("Z") or "+" in s[10:] else s + "Z"


def cells_and_satellites(cfg: dict, plmn: dict, channel: dict | None = None) -> tuple[list[dict], list[dict], list[str]]:
    """One gNB config -> (its cells for the LMF, the satellites of its NTN cells, why a cell or satellite is left out)."""
    gid, bits = cfg.get("gnb_id"), cfg.get("gnb_id_bit_length") or DEFAULT_BITS
    cells, sats, notes = [], [], []
    for local, c in _cells(cfg):
        try:
            nci = cell_id(gid, bits, local)
        except (TypeError, ValueError) as e:
            notes.append(f"gNB {gid}: no cell identity ({e})")
            continue
        ntn = c.get("ntn") if isinstance(c.get("ntn"), dict) else None
        place = _place(c)
        if not place:
            notes.append(f"cell {nci}: its config gives no position (cell_cfg.geo_coordinates or ntn.reference_location)"
                         " — give it in the site file's lmf.cells")
        else:
            cells.append({"plmn": plmn, "nrCellId": nci, "latitude": place[0], "longitude": place[1],
                          "radius": LEO_BEAM_M if ntn else CELL_RADIUS_M,
                          "pci": int(c.get("pci", DEFAULT_PCI)), "arfcn": int(c.get("dl_arfcn") or 0)})
        if ntn is None:
            continue
        eph = ntn.get("ephemeris_info_ecef") or {}
        keys = ("pos_x", "pos_y", "pos_z", "vel_x", "vel_y", "vel_z")
        if not all(k in eph for k in keys) or not ntn.get("epoch_timestamp"):
            notes.append(f"cell {nci}: NTN without an ECEF ephemeris and its epoch — no Multi-RTT for it")
            continue
        sats.append({"id": 0, "epoch": _epoch(ntn["epoch_timestamp"]),
                     "position": [float(eph[k]) for k in keys[:3]], "velocity": [float(eph[k]) for k in keys[3:]],
                     **{**CHANNELS[channel_of(cfg)], **(channel or {})}, "cells": [nci]})
    return cells, sats, notes


# ---- what the LMF gets --------------------------------------------------------------------------------------------------
def plan(configs: list[dict], plmn: dict, site: dict | None = None) -> dict:
    """The LMF's cells and satellites from the connected gNBs' configs and the site file's lmf (its cells first: the
    operator's position of a cell is never replaced) -> {cells, satellites, ntn, notes}."""
    site = site or {}
    cells = [dict(c) for c in site.get("cells") or []]
    have = {str(c.get("nrCellId") or "").lower() for c in cells}
    sats, notes = [], []
    channel = (site.get("ntn") or {}).get("channel") or {}
    for cfg in configs:
        cs, ss, ns = cells_and_satellites(cfg, plmn, channel)
        cells += [c for c in cs if c["nrCellId"] not in have]
        have |= {c["nrCellId"] for c in cs}
        sats += ss
        notes += ns
    for i, s in enumerate(sats):
        s["id"] = i
    return {"cells": cells, "satellites": sats, "ntn": bool(sats), "notes": notes}


def positioning(ntn_on: bool, site: dict | None = None) -> dict:
    """The LMF's positioning block: E-CID with the quantities OCUDU answers, Multi-RTT over NTN when a satellite is
    known (the site file's lmf.ntn.solver overrides its numbers)."""
    solver = {**NTN, **(((site or {}).get("ntn") or {}).get("solver") or {})}
    quantities = list((site or {}).get("ecid_quantities") or ECID_QUANTITIES)   # an older OCUDU: the site says rSRP
    return {"ellipseConfidence": 68, "maxResponseSeconds": 30,
            "ecid": {"enabled": True, "quantities": quantities},
            # trpRefreshSeconds: how long the LMF keeps a gNB's TRP answer, and a missing one. Unset, a TRP request sent
            # while the gNB was still starting was remembered as "no TRPs" for good and Multi-RTT never ran (live
            # 2026-11-18); with it the LMF asks again a minute later
            "uplink": {"enabled": False, "trpRefreshSeconds": TRP_REFRESH_S},
            "ntn": {"enabled": True, "satellitesFile": SATELLITES_FILE, **solver} if ntn_on else {"enabled": False}}


def render_lmfcfg(current: str, pl: dict, site: dict | None = None) -> str:
    """The LMF's lmfcfg.yaml with this plan's cells and positioning; everything else in it (its NF instance, NRF, SBI,
    TLS, PLMNs, logging) as it was."""
    doc = yaml.safe_load(current or "") or {}
    pos = dict(doc.get("positioning") or {})
    pos.update(positioning(pl["ntn"], site))
    doc["positioning"], doc["cells"] = pos, pl["cells"]
    return yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)


def satellites_yaml(sats: list[dict]) -> str:
    return yaml.safe_dump({"satellites": sats}, sort_keys=False, default_flow_style=None)


def digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]
