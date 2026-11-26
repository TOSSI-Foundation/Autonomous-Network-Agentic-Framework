# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ranscale.py — scale the RAN by DUs, on the operator's request only (an intent, or a portal answer). Never autonomous.

A new DU is a CLONE of a DU the site already runs (its Deployment, ConfigMap(s) and Services), with the identities
that must be unique per DU changed: its F1 DU id (gnb_du_id), its cell's PCI and NR cell identity (sector_id). The
gNB id stays the CU's. A DU whose radio is a ZeroMQ soft UE (its declared radio peer) gets a soft UE of its own, wired
to it over its own ZeroMQ Services; that UE needs a SUBSCRIBER the core knows, which only the operator can give (IMSI +
its K / OPc). The DU agent asks for it, the infra-agent provisions it, then the DU and its UE are created and verified.
A DU on a hardware radio needs a radio of its own: it is deployed with its RU config, and the DU agent supervises it
from then on (it finds every DU by its component label).

Everything a clone consists of is marked with the agent that created it (managed-by <agent>) + clone-of <base>;
scale-in removes only those (newest first), never a DU the operator deployed. Site-neutral: names, keys and wiring
come from the objects themselves.
"""
from __future__ import annotations

import copy
import json
import os
import re
import tempfile

from TossiANAF_core import config, tools
from TossiANAF_core.names import LABEL

MANAGED, CLONE_OF, PEERS = LABEL + "managed-by", LABEL + "clone-of", LABEL + "radio-peers"
COMPONENT = "app.kubernetes.io/component"
_DROP_META = ("resourceVersion", "uid", "creationTimestamp", "managedFields", "generation", "selfLink",
              "ownerReferences", "namespace")
_DROP_ANN = ("meta.helm.sh/", "kubectl.kubernetes.io/last-applied", "deployment.kubernetes.io/", LABEL + "admin-")
_IMSI, _HEX32 = re.compile(r"^\d{5,15}$"), re.compile(r"^[0-9a-fA-F]{32}$")


def _json(args: list[str]) -> dict:
    try:
        return json.loads(tools._kubectl(args) or "{}")
    except ValueError:
        return {}


def deployment(name: str) -> dict:
    return _json(["get", "deploy", name, "-o", "json"]) if name else {}


def is_managed(obj: dict, by: str) -> bool:
    """Created by agent `by` (a clone it may remove), never an object the operator deployed."""
    return ((obj.get("metadata") or {}).get("annotations") or {}).get(MANAGED) == by


def configmaps_of(dj: dict) -> list[str]:
    vols = (((dj.get("spec") or {}).get("template") or {}).get("spec") or {}).get("volumes") or []
    return [v["configMap"]["name"] for v in vols if isinstance(v.get("configMap"), dict) and v["configMap"].get("name")]


def _app(dj: dict) -> str:
    return (((dj.get("spec") or {}).get("selector") or {}).get("matchLabels") or {}).get("app") or dj["metadata"]["name"]


def services_of(dj: dict) -> list[dict]:
    app = _app(dj)
    return [s for s in _json(["get", "svc", "-o", "json"]).get("items") or []
            if ((s.get("spec") or {}).get("selector") or {}).get("app") == app]


def _renamed(name: str, old: str, new: str) -> str:
    return new + name[len(old):] if name.startswith(old) else f"{new}-{name}"


def _labels(labels: dict | None, by: str) -> dict:
    out = {k: v for k, v in (labels or {}).items() if k != "helm.sh/chart"}
    if "app.kubernetes.io/managed-by" in out:
        out["app.kubernetes.io/managed-by"] = by
    return out


def _strip(obj: dict, by: str) -> dict:
    """A live object as a creatable manifest: no server fields, no Helm ownership (Helm must never adopt or delete
    it), no admin-state of the object it was copied from; managed by the agent `by` that creates it."""
    o = copy.deepcopy(obj)
    o.pop("status", None)
    md = o.setdefault("metadata", {})
    for k in _DROP_META:
        md.pop(k, None)
    md["annotations"] = {k: v for k, v in (md.get("annotations") or {}).items() if not k.startswith(_DROP_ANN)}
    md["labels"] = _labels(md.get("labels"), by)
    if o.get("kind") == "Service":
        sp = o.setdefault("spec", {})
        sp.pop("clusterIPs", None)
        if sp.get("clusterIP") != "None":               # a headless Service stays headless
            sp.pop("clusterIP", None)
    return o


def _sub_names(text: str, names: dict[str, str]) -> str:
    """Rewire a config: every renamed object's name (whole names only, longest first) -> its clone's."""
    for old in sorted(names, key=len, reverse=True):
        text = re.sub(rf"(?<![\w-]){re.escape(old)}(?![\w-])", names[old], text)
    return text


def name_map(dj: dict, new: str) -> dict[str, str]:
    """{old name: clone's name} for a workload's Deployment, ConfigMaps and Services."""
    old = dj["metadata"]["name"]
    names = {old: new}
    names.update({c: _renamed(c, old, new) for c in configmaps_of(dj)})
    names.update({s["metadata"]["name"]: _renamed(s["metadata"]["name"], old, new) for s in services_of(dj)})
    return names


def clone_workload(dj: dict, new: str, base: str, names: dict[str, str], by: str, extra_ann: dict | None = None,
                   data_fn=None) -> list[dict]:
    """The manifests of a workload's clone named `new` (Deployment + its ConfigMaps + its Services), renamed by
    `names` (name_map). `data_fn(key, text) -> text` rewrites its config data."""
    cms, svcs = configmaps_of(dj), services_of(dj)
    out = []
    for c in cms:
        cm = _json(["get", "cm", c, "-o", "json"])
        if not cm:
            continue
        m = _strip(cm, by)
        m["metadata"]["name"] = names[c]
        m["data"] = {k: (data_fn(k, v) if data_fn else v) for k, v in (cm.get("data") or {}).items()}
        out.append(m)
    d = _strip(dj, by)
    md = d["metadata"]
    md["name"] = new
    md["labels"]["app"] = new
    md["annotations"].update({MANAGED: by, CLONE_OF: base, **(extra_ann or {})})
    sp = d["spec"]
    sp["replicas"] = 1
    sp["selector"] = {"matchLabels": {"app": new}}
    tpl = sp.setdefault("template", {})
    tpl.setdefault("metadata", {})["labels"] = {**_labels(tpl["metadata"].get("labels"), by), "app": new}
    tpl["metadata"]["annotations"] = {k: v for k, v in (tpl["metadata"].get("annotations") or {}).items()
                                      if not k.startswith("checksum/")}
    for v in (tpl.get("spec") or {}).get("volumes") or []:
        if isinstance(v.get("configMap"), dict) and v["configMap"].get("name") in names:
            v["configMap"]["name"] = names[v["configMap"]["name"]]
    out.append(d)
    for s in svcs:
        m = _strip(s, by)
        m["metadata"]["name"] = names[s["metadata"]["name"]]
        m["metadata"].setdefault("annotations", {}).update({MANAGED: by, CLONE_OF: base})
        m["spec"]["selector"] = {**m["spec"].get("selector", {}), "app": new}
        out.append(m)
    for m in out:
        if m.get("kind") == "ConfigMap":
            m["metadata"].setdefault("annotations", {}).update({MANAGED: by, CLONE_OF: base})
    return out


# --- the identities a DU clone must not share --------------------------------------------------------------- #
def du_identities(cfgs: list[dict]) -> dict:
    """What the site's DUs already use (from their DECLARED configs): F1 DU ids, PCIs, sector ids. An id a config
    leaves to the default is counted as the defaults it may take (0 and 1), so a clone never collides with it."""
    du_ids, pcis, sectors = set(), set(), set()
    for c in cfgs:
        du_ids |= {int(c["gnb_du_id"])} if str(c.get("gnb_du_id", "")).isdigit() else {0, 1}
        cells = c.get("cells") if isinstance(c.get("cells"), list) else [c.get("cell_cfg") or {}]
        for cell in cells:
            cell = cell.get("cell", cell) if isinstance(cell, dict) else {}
            if str(cell.get("pci", "")).isdigit():
                pcis.add(int(cell["pci"]))
            sectors |= {int(cell["sector_id"])} if str(cell.get("sector_id", "")).isdigit() else {0, 1}
    return {"du_ids": du_ids, "pcis": pcis, "sectors": sectors}


def _free(taken: set[int], start: int, limit: int) -> int:
    n = max(start, 0)
    while n in taken and n < limit:
        n += 1
    return n


def du_config(text: str, ids: dict) -> tuple[str, dict]:
    """A DU config with a fresh F1 DU id and, per cell, a fresh PCI and sector id. -> (yaml, what was chosen)."""
    import yaml
    d = yaml.safe_load(text) or {}
    du_id = _free(ids["du_ids"], max(ids["du_ids"] | {0}) + 1, 2 ** 36)
    d["gnb_du_id"] = du_id
    ids["du_ids"].add(du_id)
    chosen = {"gnb_du_id": du_id, "cells": []}
    cells = d.get("cells") if isinstance(d.get("cells"), list) else [d.setdefault("cell_cfg", {})]
    for cell in cells:
        cell = cell.get("cell", cell)
        pci = _free(ids["pcis"], max(ids["pcis"] | {0}) + 1, 1008)
        sector = _free(ids["sectors"], max(ids["sectors"] | {0}) + 1, 2 ** 14)
        cell["pci"], cell["sector_id"] = pci, sector
        ids["pcis"].add(pci)
        ids["sectors"].add(sector)
        chosen["cells"].append({"pci": pci, "sector_id": sector})
    return yaml.safe_dump(d, sort_keys=False, default_flow_style=False), chosen


# --- a soft UE's subscriber (srsUE [usim]) ---------------------------------------------------------------------- #
_USIM = ("imsi", "k", "opc", "imei")


def ue_identity(text: str) -> dict:
    return {k: m.group(1) for k in _USIM if (m := re.search(rf"(?m)^\s*{k}\s*=\s*(\S+)", text))}


def ue_config(text: str, sub: dict, index: int) -> str:
    """The soft UE's config with the operator's subscriber (IMSI, K, OPc) and an IMEI of its own."""
    cur = ue_identity(text)
    if not {"imsi", "k", "opc"} <= set(cur):
        raise ValueError("the radio peer's config has no [usim] imsi / k / opc to set (not a soft UE?)")
    imei = cur.get("imei", "")
    vals = {"imsi": sub["imsi"], "k": sub["key"], "opc": sub["opc"]}
    if imei.isdigit():
        vals["imei"] = imei[:-3] + f"{index % 1000:03d}"
    for k, v in vals.items():
        text = re.sub(rf"(?m)^(\s*{k}\s*=\s*)\S+", lambda m, v=v: m.group(1) + v, text, count=1)
    return text


def next_imsi(used: list[str]) -> str:
    """A suggestion only (the operator decides): the next IMSI after the site's soft UEs' highest."""
    nums = [u for u in used if u.isdigit()]
    if not nums:
        return ""
    top = max(nums, key=int)
    return str(int(top) + 1).zfill(len(top))


def valid_subscriber(sub: dict) -> str:
    if not _IMSI.match(str(sub.get("imsi") or "")):
        return "the IMSI must be 5-15 digits"
    if not _HEX32.match(str(sub.get("key") or "")) or not _HEX32.match(str(sub.get("opc") or "")):
        return "K and OPc must each be 32 hex characters (from the SIM / subscriber data)"
    return ""


# --- apply / remove ----------------------------------------------------------------------------------------- #
def apply(manifests: list[dict]) -> tuple[bool, str]:
    """Create the objects (`create`, not `apply`: apply would copy the whole manifest — a soft UE's K / OPc included —
    into a last-applied annotation). The manifest file can hold them too: owner-only, removed at once, never logged."""
    state = os.path.dirname(config.MEMORY_PATH) or tempfile.gettempdir()
    fd, path = tempfile.mkstemp(prefix=".ranscale-", suffix=".json", dir=state)
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump({"apiVersion": "v1", "kind": "List", "items": manifests}, fh)
        out = tools._kubectl(["create", "-f", path], timeout=60)
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    made = [ln.strip() for ln in out.splitlines() if ln.strip().endswith("created")]
    ok = len(made) == len(manifests) and "[stderr]" not in out and "[tool-error]" not in out
    tools._audit("ranscale-apply", ",".join(f"{m['kind']}/{m['metadata']['name']}" for m in manifests), ok, False,
                 "; ".join(made) or out.strip()[:200])
    return ok, "; ".join(made) if ok else out.strip()[:300]


def remove_workload(name: str, by: str) -> tuple[bool, str]:
    """Delete one workload agent `by` created (Deployment + its ConfigMaps + Services). Refused for anything else."""
    dj = deployment(name)
    if not dj:
        return True, f"{name}: already gone"
    if not is_managed(dj, by):
        return False, f"{name} was not created by {by} (no {MANAGED}={by}) — left alone"
    objs = [f"deploy/{name}"]
    objs += [f"cm/{c}" for c in configmaps_of(dj) if is_managed(_json(["get", "cm", c, "-o", "json"]), by)]
    objs += [f"svc/{s['metadata']['name']}" for s in services_of(dj) if is_managed(s, by)]
    out = tools._kubectl(["delete", *objs, "--ignore-not-found", "--wait=false"], timeout=60)
    ok = "[stderr]" not in out and "[tool-error]" not in out
    tools._audit("ranscale-remove", ",".join(objs), ok, False, out.strip()[:200])
    return ok, f"{name}: removed {objs}" if ok else f"{name}: {out.strip()[:200]}"
