# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
blueprint.py — what a TossiCore deploy produces: the shipped defaults (defaults/tossi-core.yaml), overridden only where
a site file says otherwise. One file in, one fingerprint out: the same blueprint always deploys the same core.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path

import yaml

DEFAULTS = Path(__file__).parent / "defaults"


def load(site: str | None = None, kind: str = "core") -> dict:
    """The defaults, with the site file's keys over them (dicts merge key by key; steps merge by name). kind "platform":
    the same values with the platform's own steps (NMS and agents on this host, no core)."""
    bp = yaml.safe_load((DEFAULTS / "tossi-core.yaml").read_text())
    bp["kind"] = kind                                       # core | platform: how an extra that is not up is said
    if kind == "platform":
        plat = yaml.safe_load((DEFAULTS / "platform.yaml").read_text())
        bp["steps"] = plat["steps"]
        bp["rollback"] = plat.get("rollback", True)        # the platform keeps what works when a later step fails
    if site:
        merge(bp, yaml.safe_load(Path(site).read_text()) or {})
    return bp


def merge(base: dict, over: dict) -> dict:
    for k, v in over.items():
        if k == "steps" and isinstance(v, list):
            by = {s["name"]: s for s in base.get("steps") or []}
            for s in v:                                  # a named step overrides that step's keys; a new name is added
                if s.get("name") in by:
                    by[s["name"]].update(s)
                else:
                    base.setdefault("steps", []).append(s)
        elif isinstance(v, dict) and isinstance(base.get(k), dict):
            merge(base[k], v)
        else:
            base[k] = v
    return base


# The user plane: BESS in one of its four packet-I/O modes, or the eUPF (eBPF/XDP in the kernel), attached natively
# (the NIC driver runs the XDP program: needs an XDP-capable driver) or generically (any NIC, slower).
UPF_TYPES = ("bess", "eupf")
BESS_MODES = ("af_packet", "af_xdp", "dpdk", "cndp")
EUPF_MODES = {"af_xdp": "native", "af_packet": "generic"}


def upf_type(upf: dict | None) -> str:
    """BESS or the eUPF. Before the type was asked, AF_XDP meant the eUPF and everything else BESS."""
    u = upf or {}
    if u.get("type") in UPF_TYPES:
        return str(u["type"])
    return "eupf" if u.get("mode") == "af_xdp" else "bess"


def dnns(bp: dict) -> list[dict]:
    """The data networks of this deploy: [{dnn, ue_pool, qos}], the first being network.dnn / network.ue_pool."""
    n = bp.get("network") or {}
    return list(n.get("dnns") or [{"dnn": n.get("dnn"), "ue_pool": n.get("ue_pool"), "qos": dict(n.get("qos") or {})}])


def ue_pools(bp: dict) -> list[str]:
    """Every UE address pool of this deploy (one per data network), first first."""
    return [str(d["ue_pool"]) for d in dnns(bp) if d.get("ue_pool")]


def release_upf(upf: dict) -> dict:
    """The user plane in the release's own settings (tossi-deploy `core.upf`)."""
    mode = str(upf.get("mode") or "af_packet")
    if upf_type(upf) == "eupf":
        return {"type": "eupf", "eupf": {"attach": EUPF_MODES.get(mode, "native")}}
    return {"type": "bess", "mode": mode}


def release_upf_modes(bp: dict) -> tuple[str, ...]:
    """The modes the release's BESS image runs (release.yaml `release.upf_modes`: one image, every mode compiled in).
    A release that does not say is one from before CNDP was built into BESS: the three its image always ran."""
    d = (bp.get("release") or {}).get("dir")
    try:
        import yaml
        with open(os.path.join(str(d), "release.yaml")) as fh:
            modes = ((yaml.safe_load(fh) or {}).get("release") or {}).get("upf_modes")
        if modes:
            return tuple(str(m) for m in modes)
    except Exception:  # noqa: BLE001
        pass
    return ("af_packet", "af_xdp", "dpdk")


def _release_image(bp: dict, key: str) -> str:
    """An image of the release (its release.yaml), '' when it has none or the release cannot be read."""
    d = (bp.get("release") or {}).get("dir")
    try:
        import yaml
        with open(os.path.join(str(d), "release.yaml")) as fh:
            return str(((yaml.safe_load(fh) or {}).get("release") or {}).get("images", {}).get(key) or "")
    except Exception:  # noqa: BLE001
        return ""


def lmf_vars(bp: dict) -> dict:
    """The LMF in the release's own settings (tossi-deploy `core.lmf`): on/off and the cells from the site file, and
    the deployed PLMN for its NRF profile (left to the release's default when the blueprint has none)."""
    site = bp.get("lmf") or {}
    plmn = (bp.get("network") or {}).get("plmn") or {}
    cells = [dict(c) for c in site.get("cells") or []]
    # and the cells the deploy agent read from the gNBs connected to this core (api.sync_lmf): the site file's own
    # entry for a cell wins; with an NTN cell, Multi-RTT over its satellite (ConfigMap lmf-ntn, written by sync_lmf)
    found = site.get("discovered") or {}
    have = {str(c.get("nrCellId") or "").lower() for c in cells}
    cells += [dict(c) for c in found.get("cells") or [] if str(c.get("nrCellId") or "").lower() not in have]
    lmf: dict = {"enabled": bool(site.get("enabled", True)), "cells": cells}
    if (found.get("ntn") or {}).get("enabled"):
        lmf["ntn"] = dict(found["ntn"])
    if plmn.get("mcc") and plmn.get("mnc"):
        lmf["plmns"] = [{"mcc": str(plmn["mcc"]), "mnc": str(plmn["mnc"])}]
    return lmf


def mcx_vars(bp: dict) -> dict:
    """TossiCore MCX in the release's own settings (tossi-deploy `mcx`): on/off, the core's namespace (its PCF and CA
    are there) and the deployed PLMN (its SIP domain is that PLMN's IMS domain). Everything else is found on the server
    by the release (its address, the node, a hand-run MCX to take over): nothing about a server is written here."""
    site = bp.get("mcx") or {}
    plmn = (bp.get("network") or {}).get("plmn") or {}
    out: dict = {"enabled": bool(site.get("enabled", True)), "namespace": str(bp.get("namespace") or "tossi-core")}
    if plmn.get("mcc") and plmn.get("mnc"):
        out["plmn"] = {"mcc": str(plmn["mcc"]), "mnc": str(plmn["mnc"])}
    return out


def ims_vars(bp: dict) -> dict:
    """Our IMS (Q177) in the release's settings (deps/ims): on/off, the core's namespace (its PCF, UDR, AMF Services) and the
    PLMN (the IMS domain). Its address and node are found on the server by the release."""
    site = bp.get("ims") or {}
    plmn = (bp.get("network") or {}).get("plmn") or {}
    out: dict = {"enabled": bool(site.get("enabled", False)), "core_namespace": str(bp.get("namespace") or "tossi-core")}
    if plmn.get("mcc") and plmn.get("mnc"):
        out["plmn"] = {"mcc": str(plmn["mcc"]), "mnc": str(plmn["mnc"])}
    return out


def senf_vars(bp: dict) -> dict:
    """The SenF in the release's own settings (tossi-deploy `senf`): on/off, the core's namespace (its NRF and CA), the
    deployed PLMN (it registers with it), and the site's own service area and authorized AFs, as given in the site file
    (none: it serves any area and refuses every AF until the operator authorizes one). Nothing about a server here."""
    site = bp.get("senf") or {}
    plmn = (bp.get("network") or {}).get("plmn") or {}
    out: dict = {"enabled": bool(site.get("enabled", True)), "namespace": str(bp.get("namespace") or "tossi-core"),
                 "service_area": list(site.get("service_area") or []), "afs": list(site.get("afs") or [])}
    if plmn.get("mcc") and plmn.get("mnc"):
        out["plmn"] = {"mcc": str(plmn["mcc"]), "mnc": str(plmn["mnc"])}
    return out


def senf_stamp(bp: dict) -> str:
    """What the SenF is deployed from (its settings and the image the release pins): kept on its Deployment, so a changed
    area, AF list or image is rolled out by the next deploy, and nothing else redeploys the core."""
    body = {"senf": senf_vars(bp), "image": str(release_images(bp).get("senf") or "")}
    # ...and how the release deploys it (deps/senf): a changed manifest is a different SenF (live 2026-11-27: its
    # log colour was added to the manifest and nothing rolled it out)
    d = (bp.get("release") or {}).get("dir")
    root = Path(d) / "deps" / "senf" if d else None
    if root and root.is_dir():
        h = hashlib.sha256()
        for f in sorted(x for x in root.rglob("*") if x.is_file()):
            h.update(str(f.relative_to(root)).encode() + b"\0" + f.read_bytes() + b"\0")
        body["files"] = h.hexdigest()[:16]
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:12]


def release_vars(bp: dict) -> dict:
    """The blueprint's choices in the release's own settings (tossi-deploy `core:`), for its playbooks. The PLMN, slice,
    DNN and QoS are not here: the deploy agent writes them into the NMS, which configures the network functions."""
    upf = {**release_upf(bp["upf"]), "default_upf": {"ue_ip_pool": str(bp["network"]["ue_pool"])},
           "ue_pools": ue_pools(bp)}                    # every data network's pool (the eUPF routes each one out)
    # the UPF's subnets this deploy uses (Q194: chosen free on this server's network), never the release's fixed ones
    from deploy_agent import netplan as _np
    _a = _np._addressing(bp)
    upf["access_subnet"], upf["core_subnet"] = _np._ip(_a["access"]["subnet"], _a["access"]["gw"]), _np._ip(_a["core"]["subnet"], _a["core"]["gw"])
    upf["default_upf"]["ip"] = {k: _np._ip(_a[k]["subnet"], _a[k]["upf"]).split("/")[0] for k in ("access", "core")}
    # the ports the host plan gave the UPF (the engine keeps them as "a,b"): read from this server, never assumed
    raw = (bp.get("upf") or {}).get("ports") or []
    ports = [x for x in (raw.split(",") if isinstance(raw, str) else [str(x) for x in raw]) if x]
    whole = (upf["type"] == "bess" and upf.get("mode") in ("af_xdp", "cndp")) or \
        (upf["type"] == "eupf" and (upf.get("eupf") or {}).get("attach") == "native")
    if whole and len(ports) >= 2:
        upf.update(access_iface=ports[0], core_iface=ports[1])     # the whole NICs the host plan gives the UPF
        # BESS on whole ports cannot learn its gateways' MAC by ARP (it reads the replies itself): the host plan
        # measured it, the UPF pod pins it (netplan: upf_gateway_mac). The eUPF passes ARP to its kernel: not given.
        gw_mac = str((bp.get("upf") or {}).get("gateway_mac") or "")
        if upf["type"] == "bess" and re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", gw_mac.lower()):
            upf["gateway_mac"] = gw_mac.lower()
    if upf["type"] == "eupf" and not whole and ports and ":" in ports[0]:
        from deploy_agent import netplan                # the fixed MACs the host plan pins (netplan.eupf_mac)
        parent = ports[0].split(":", 1)[0]
        upf["eupf"]["macs"] = {k: netplan.eupf_mac(parent, k) for k in ("access", "core")}
    if (bp.get("upf") or {}).get("bess_memory"):
        upf["bess_memory"] = str(bp["upf"]["bess_memory"])      # raised by the deploy agent after an OOM kill
    # gNBs on other servers linked to this core: the UPF routes their N3 through its access gateway (values: routes)
    gnbs = sorted({str(x) for x in (bp.get("upf") or {}).get("ran_n3") or [] if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", str(x))})
    if gnbs:
        upf["ran_routes"] = gnbs
    if upf["type"] == "bess":
        # the BESS UPF registers at the NRF with the PLMN, slice and DNNs it serves, and serves Nupf_EventExposure:
        # the NWDAF's per-slice user-plane usage. Always on (operator 2026-11-04); the eUPF has neither.
        n, sl = bp["network"], bp["network"].get("slice") or {}
        plmn = n.get("plmn") or {}
        names = [str(d["dnn"]) for d in dnns(bp) if d.get("dnn")]
        on = bool(plmn.get("mcc") and plmn.get("mnc") and names)     # the UPF refuses an NRF part without them
        upf["nrf"] = {"enable": on,
                      "plmns": [{"mcc": str(plmn.get("mcc", "")), "mnc": str(plmn.get("mnc", ""))}],
                      "slices": [{"sst": int(sl.get("sst", 1)), "sd": str(sl.get("sd", "")).lower(), "dnns": names}]}
        upf["nupf"] = {"enable": on}
    core = {"upf": upf}
    if (bp.get("network") or {}).get("pcscf"):
        core["pcscf"] = str(bp["network"]["pcscf"])   # ims: the address the SMF gives phones ("host": the server's)
        if bp["network"].get("setu"):
            core["setu"] = str(bp["network"]["setu"])  # SETU (our IMS bridge) on another server: the AMF's SMSF there
    # TossiCore's NWDAF judges the slice's load against the PDU sessions it is sized for: the SIMs this deploy
    # provisions (about one session each), else the UE pool's addresses (no slice holds more sessions than those)
    n, sl = bp["network"], bp["network"].get("slice") or {}
    pool = ipaddress.ip_network(str(n["ue_pool"]), strict=False).num_addresses - 2
    core["nwdaf"] = {"slices": [{"sst": int(sl.get("sst", 1)), "sd": str(sl.get("sd", "")).lower(),
                                 "capacity": max(1, int(n.get("sims") or 0) or pool)}],
                     # the user plane's usage per slice (Nupf_EventExposure): always collected — the NWDAF follows
                     # every UPF the NRF knows and subscribes to those that serve it (operator 2026-11-04)
                     "upf": True}
    # TossiCore's LMF registers at the NRF with the deployed PLMN. Its cells (where each one is) are the site's own:
    # given in the site file (lmf.cells), never assumed; without them it runs and positions no UE yet
    core["lmf"] = lmf_vars(bp)
    out = {"core": core}
    out["mcx"] = mcx_vars(bp)
    out["ims"] = ims_vars(bp)
    out["senf"] = senf_vars(bp)
    nic = str((bp.get("upf") or {}).get("nic") or "auto")
    if upf["type"] == "bess" and upf["mode"] == "dpdk" and ports and ":" in ports[0]:
        # the PF the host plan made the UPF's VFs on: the chart takes its SR-IOV pool from core.data_iface (live
        # 2026-10-29: left on the server's network NIC, the core step looked for the VFs there and stopped)
        core["data_iface"] = ports[0].split(":", 1)[0]
    elif nic != "auto" and "," not in nic:
        core["data_iface"] = nic                       # the NIC the operator named for the UPF (AF_PACKET's macvlans)
    return out


def for_target(bp: dict, t: dict) -> dict:
    """The blueprint for one target (targets.find): the release's inventory name, how Ansible reaches it, and, for a core,
    the NMS stays the operator's (one NMS; the fixed-address step is the host platform's)."""
    import copy
    bp = copy.deepcopy(bp)
    host = bool(t.get("host"))
    bp["target"] = {"name": "host" if host else t["name"], "ssh": "local" if host else f"{t.get('user') or 'root'}@{t['address']}",
                    "port": int(t.get("port") or 22), "address": t.get("address") or "", "host": host,
                    "server": t.get("name") or "host"}
    nms = bp.setdefault("nms", {})
    # one NMS: a core is configured in the operator's TOSSI NMS (nms.url) wherever it runs; it has no NMS of its own
    if not host:
        nms["address"] = ""
    return bp


# GTP-U on N3 adds 44 B to every phone packet (outer IPv4 20 + UDP 8 + GTP-U 8 + its optional fields 4 + the PDU
# session container 4). A packet over the N3 link's MTU is dropped with no error back: ping and small pages work,
# downloads, sign-in and calls stall (live 2026-11-12: DNN MTU 1460 + 44 = 1504 > 1500). TOSSI_N3_MTU: a jumbo N3.
GTPU_OVERHEAD = 44
N3_MTU = int(os.getenv("TOSSI_N3_MTU", "1500"))
UE_MTU_MIN, UE_MTU_MAX = 1280, N3_MTU - GTPU_OVERHEAD   # 1280: the smallest MTU IPv6 allows


RELEASE_NAMESPACE = "tossi-core"   # where the release's core role deploys the core


def validate(bp: dict) -> list[str]:
    """What is wrong with the blueprint, in words — empty when it can be deployed."""
    errs, n = [], bp.get("network") or {}
    # the release deploys the core into tossi-core (its core role and charts name it); its MCX, NEF and the deploy
    # agent's own checks must look there too, so another name is refused rather than half followed
    if str(bp.get("namespace") or "tossi-core") != RELEASE_NAMESPACE:
        errs.append(f"namespace must be {RELEASE_NAMESPACE}: this release deploys the core there (another namespace "
                    "would split TossiCore MCX and the deploy's checks from the core)")
    plmn = n.get("plmn") or {}
    if not re.fullmatch(r"\d{3}", str(plmn.get("mcc", ""))):
        errs.append("network.plmn.mcc must be 3 digits")
    if not re.fullmatch(r"\d{2,3}", str(plmn.get("mnc", ""))):
        errs.append("network.plmn.mnc must be 2 or 3 digits")
    sl = n.get("slice") or {}
    if not (isinstance(sl.get("sst"), int) and 0 <= sl["sst"] <= 255):
        errs.append("network.slice.sst must be a number 0-255")
    if not re.fullmatch(r"[0-9a-fA-F]{6}", str(sl.get("sd", ""))):
        errs.append("network.slice.sd must be 6 hex digits")
    try:
        ipaddress.ip_network(str(n.get("ue_pool")))
    except ValueError:
        errs.append("network.ue_pool must be a network like 172.250.0.0/16")
    try:
        mtu = int(n.get("mtu"))
    except (TypeError, ValueError):
        mtu = 0
    if not UE_MTU_MIN <= mtu <= UE_MTU_MAX:
        errs.append(f"network.mtu must be {UE_MTU_MIN}-{UE_MTU_MAX} (1400 recommended): each phone packet gets "
                    f"{GTPU_OVERHEAD} B of GTP-U on N3 and must still fit its {N3_MTU}-byte link")
    t = bp.get("target") or {}
    if t and not t.get("host", True) and not (bp.get("nms") or {}).get("remote_cores"):
        errs.append("TossiCore on another server is not ready yet: with one NMS its network functions and the UDR read "
                    "this NMS (its configuration and its database), which is not reachable from another server yet")
    u = bp.get("upf") or {}
    kind, mode = upf_type(u), u.get("mode")
    if u.get("type") not in (None, *UPF_TYPES):
        errs.append("upf.type must be bess or eupf")
    elif kind == "bess" and mode not in BESS_MODES:
        errs.append("the BESS UPF's upf.mode must be af_packet, af_xdp, dpdk or cndp")
    elif kind == "eupf" and mode not in EUPF_MODES:
        errs.append("the eUPF runs XDP: upf.mode must be af_xdp (native XDP, an XDP-capable NIC) or af_packet "
                    "(generic XDP, any NIC)")
    elif kind == "bess" and mode not in release_upf_modes(bp):
        errs.append(f"this TossiCore release's BESS image does not run {mode} (release.yaml upf_modes: "
                    f"{', '.join(release_upf_modes(bp))}) — choose one of those, or the eUPF")
    rel = bp.get("release") or {}
    used = " ".join(str(s.get(k) or "") for s in bp.get("steps") or [] for k in ("check", "apply", "undo", "health"))
    for k in ("dir", "user"):
        if f"{{release.{k}}}" in used and not rel.get(k):
            errs.append(f"release.{k} is not set — install with ./tossi install (it sets the release folder and user)")
    names = [s.get("name") for s in bp.get("steps") or []]
    if len(names) != len(set(names)) or not all(names):
        errs.append("every step needs a unique name")
    return errs


def release_images(bp: dict) -> dict:
    """The images the release folder's release.yaml pins now ({} when there is no folder or file)."""
    d = (bp.get("release") or {}).get("dir")
    rel: dict = {}
    if d:
        try:
            rel = yaml.safe_load((Path(d) / "release.yaml").read_text()) or {}
        except (OSError, yaml.YAMLError):
            pass
    return dict((rel.get("release") or {}).get("images") or {})


def release_files(bp: dict) -> str:
    """A digest of how the release deploys the core and TossiCore MCX (its deps/5gc and deps/mcx playbooks, roles,
    templates): a release that deploys them differently is a different core, so the next deploy rolls it out. '' when
    there is no release folder."""
    d = (bp.get("release") or {}).get("dir")
    roots = [r for r in ((Path(d) / "deps" / n) for n in ("5gc", "mcx", "ims")) if r.is_dir()] if d else []
    if not roots:
        return ""
    h = hashlib.sha256()
    for root in roots:
        for f in sorted(p for p in root.rglob("*") if p.is_file()):
            h.update(str(f.relative_to(root.parent)).encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()[:16]


def fingerprint(bp: dict) -> str:
    """What the core is deployed FROM (release and the images it pins, UPF, namespace, the LMF's cells): equal
    fingerprints = nothing to redeploy, so a newly pinned image or a changed cell list is rolled out by the next deploy.
    Network settings are not in it — they are written through the NMS, compared value by value."""
    core = {k: bp.get(k) for k in ("release", "upf", "namespace", "lmf", "mcx", "ims")}
    core["images"] = release_images(bp)
    core["release_files"] = release_files(bp)
    return hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()[:12]


_TOKEN = re.compile(r"\{\{|\}\}|\{([a-z_][\w.]*)\}")


def render(template: str, bp: dict, extra: dict | None = None) -> str:
    """{a.b} -> that blueprint value; {{ and }} -> literal braces (for kubectl jsonpath)."""
    vals = {**(extra or {})}

    def one(m: re.Match) -> str:
        if m.group(0) in ("{{", "}}"):
            return m.group(0)[0]
        key = m.group(1)
        if key in vals:
            return str(vals[key])
        cur = bp
        for part in key.split("."):
            if not isinstance(cur, dict) or part not in cur:
                raise KeyError(f"the template names {{{key}}}, which the blueprint does not have")
            cur = cur[part]
        return str(cur)
    return _TOKEN.sub(one, template)


def presets() -> dict:
    return (yaml.safe_load((DEFAULTS / "sim-presets.yaml").read_text()) or {}).get("presets") or {}


def resolved(bp: dict, run) -> dict:
    """The blueprint with what 'auto' means on THIS server filled in (the UPF NIC: the default route's)."""
    bp = copy.deepcopy(bp)
    if (bp.get("upf") or {}).get("nic") == "auto" and (bp.get("upf") or {}).get("mode", "af_packet") == "af_packet":
        rc, out = run("ip -o route show default | awk '{for(i=1;i<NF;i++) if($i==\"dev\"){print $(i+1); exit}}'")
        bp["upf"]["nic"] = out.strip() if rc == 0 and out.strip() else "auto"
    u = bp.setdefault("upf", {})
    # the ports the deploy steps use: AF_PACKET's NIC now; a fast mode's spare NICs once preflight has chosen them
    u.setdefault("ports", u.get("nic", "") if u.get("mode", "af_packet") == "af_packet" and u.get("nic") != "auto" else "")
    return bp
