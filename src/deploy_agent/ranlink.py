# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ranlink.py — TossiCore and TossiRAN connected to each other, whichever of them was deployed first.

A RAN stack (deployed by the TOSSI RAN deploy agent, deps/ran, on any server) works with a core through a few
settings: the AMF's address (N2, the gNB's control link), the network code (PLMN), the tracking area (TAC) and the
slice (SST, SD). Its user data (N3) must reach the UPF, and simulated UEs need SIMs the core knows. This module finds
every deployed TossiCore and every deployed RAN stack, says for each pair whether they work together and, when they do
not, offers to connect them, naming every change and the server it is made on:
  on the RAN's server   the stack's core settings (the RAN deploy agent redeploys the stack once: its gNB restarts),
                        and a route to the UPF's N3 address through the core's server when they are different servers
  on the core           SIMs for the stack's simulated UEs (their keys go to the RAN; nobody is shown them)
and how the result is checked: the AMF holds an N2 association from the RAN's server (the master's kernel SCTP view).
The RAN takes the core's values, never the other way round: the core already serves phones.

What is found -> what is offered is pure (tested offline); reading the servers and changing them is passed in.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.request

import yaml


class Cancelled(RuntimeError):
    """The operator stopped the running link job (Stop on the Deploy page): raised at the job's next pause."""

CORE_NS = "tossi-core"
N2_PORT = 38412
RAN_ENV = "/etc/tossi/ran-deploy.env"                 # the RAN deploy agent's address and token (root only)
RAN_KUBECONFIG = "/var/lib/tossi/ran-agent/kubeconfig"
CATALOG = "ran/tossi-ran-helm/agent/stacks.yaml"      # its stacks, in the release folder
SIM_BASE = 9_000_000_000                              # simulated UEs' MSINs start above this: clear of phones' SIMs
# a release TossiRAN did not deploy but that may run a gNB (its chart's name): read too, so the page shows every gNB
OTHER_GNB_CHART = re.compile(r"(^|[-_])(ocudu|gnb|ran|cu|srsran|oai)([-_]|$)", re.I)
ROUTE_UNIT = "tossi-n3-route"                         # keeps the N3 route on the RAN's server across reboots
GNB_WAIT_S = 180

# the settings a gNB reaches a core with: (setting, what the NMS calls it, what it is, in plain words)
ROWS = (
    ("AMF", "AMF address (N2)", "where the gNB opens its control link to the core (SCTP port 38412)"),
    ("PLMN", "Network code (PLMN)", "the MCC + MNC the cell broadcasts; the core serves only its own"),
    ("TAC", "Tracking area (TAC)", "the core accepts a gNB only in one of its tracking areas"),
    ("SST", "Slice type (SST)", "the slice the gNB offers phones"),
    ("SD", "Slice id (SD)", "with the slice type, names the slice exactly"),
)
# what simulated UEs that attach to an rfsim gNB (no gNB of their own) need from the core
UE_ROWS = (
    ("PLMN", "Network code (PLMN)", "the network the simulated UEs register with; their IMSIs start with it"),
    ("SST", "Slice type (SST)", "the slice the simulated UEs ask for"),
    ("SD", "Slice id (SD)", "with the slice type, names the slice exactly"),
    ("DNN", "Data network (DNN)", "the data network the simulated UEs open a session to"),
)
UE_WAIT_S = 180


# ---- small conversions -----------------------------------------------------------------------------------------------

def plmn_of(record: dict) -> str:
    """The deploy record's "001/01" -> "00101" (what a gNB config holds)."""
    mcc, _, mnc = str((record or {}).get("plmn") or "").partition("/")
    return f"{mcc}{mnc}" if mcc.isdigit() and mnc.isdigit() else ""


def _sd(v, base: int) -> str:
    s = str(v if v is not None else "").strip().lower()
    if not s:
        return ""
    try:
        return f"{int(s[2:], 16) if s.startswith('0x') else int(s, base):06x}"
    except ValueError:
        return ""


def sd_from_core(v) -> str:
    """The core's slice id, kept in hex ("010203"), as six hex digits."""
    return _sd(v, 16)


def sd_from_gnb(v) -> str:
    """A gNB config's slice id, kept as a decimal number (66051), as the core writes it ("010203")."""
    return _sd(v, 10)


def sd_decimal(hex6: str) -> str:
    """The RAN deploy agent's SD setting: decimal ("010203" -> "66051")."""
    return str(int(hex6, 16)) if hex6 else ""


def core_settings(core: dict) -> dict:
    """The settings a RAN stack reaches this core with, in the RAN deploy agent's names ('' = the core has none)."""
    return {"AMF": core["amf"], "PLMN": core["plmn"], "TAC": core["tac"], "SST": core["sst"],
            "SD": sd_decimal(core["sd"]), "DNN": core["dnn"], "CORE_PROFILE": "tossicore",
            # what the RAN's simulated UEs ping through their session (keep-alive, ping test): a server the core itself
            # tells every UE to use
            **({"PING_TARGET": core["dns"][0]} if core.get("dns") else {})}


SHOWN = ("AMF", "PLMN", "TAC", "SST", "SD", "DNN")    # what the page may show of a stack's settings (never a key)


def matches(saved: dict, core: dict) -> bool:
    """A stack's saved settings already reach this core (every value the core has is the stack's)."""
    want = {k: v for k, v in core_settings(core).items() if k in SHOWN and v != ""}
    return bool(want) and all(str(saved.get(k) or "") == str(v) for k, v in want.items())


def _host(addr: str) -> str:
    """"10.0.0.5:38412" / "[fd00::1]:38412" / "10.0.0.5" -> the address alone."""
    a = str(addr or "").strip()
    if a.startswith("["):
        return a[1:].split("]", 1)[0]
    return a.rsplit(":", 1)[0] if a.count(":") == 1 else a


# ---- the core ---------------------------------------------------------------------------------------------------------

def amf_address(services: dict) -> str:
    """The AMF's N2 address from the core's Services (kubectl get svc -o json): the address a gNB outside the cluster
    reaches (externalIP, or the load balancer's), "" when the Service offers none."""
    for s in (services or {}).get("items") or []:
        spec = s.get("spec") or {}
        if not any(int(p.get("port") or 0) == N2_PORT for p in spec.get("ports") or []):
            continue
        ext = spec.get("externalIPs") or []
        lb = [i.get("ip") for i in ((s.get("status") or {}).get("loadBalancer") or {}).get("ingress") or [] if i.get("ip")]
        if ext or lb:
            return str((ext or lb)[0])
    return ""


def core_view(t: dict, upf_n3: str, n3_subnet: str, amf: str) -> dict | None:
    """A deployed TossiCore as the RAN must see it, from its deploy record and answers (None: no core there)."""
    rec = t.get("record") or {}
    if not t.get("deployed") or not rec:
        return None
    sl = rec.get("slice") or {}
    a = t.get("answers") or {}
    return {"server": t["name"], "host": bool(t.get("host")), "address": str(t.get("address") or ""),
            "amf": amf or str(t.get("address") or ""), "amf_from": "its AMF Service" if amf else "the server's address",
            "plmn": plmn_of(rec), "tac": str(a.get("tac") or ""), "sst": str(sl.get("sst") or ""),
            "slice_name": str(sl.get("name") or ""),
            "sd": sd_from_core(sl.get("sd")), "dnn": str(rec.get("dnn") or ""),
            "dnns": [d.get("dnn") for d in rec.get("dnns") or [] if d.get("dnn")],
            "dns": core_dns(rec),
            "upf_n3": upf_n3, "n3_subnet": n3_subnet}


def core_dns(rec: dict) -> list[str]:
    """The DNS servers the core's SMF gives its UEs: the deploy record's, else (a core deployed before records kept
    them) the blueprint's, which that deploy used."""
    from deploy_agent import blueprint
    got = rec.get("dns") or (blueprint.load().get("network") or {}).get("dns") or []
    return [str(x) for x in got]


def upf_n3(addressing: dict) -> tuple[str, str]:
    """The UPF's N3 address and its subnet, from the deploy's addressing (netplan._addressing(bp))."""
    a = addressing["access"]
    net = ipaddress.ip_network(a["subnet"], strict=False)
    return str(net.network_address + int(a["upf"])), str(net)


# ---- the RAN ----------------------------------------------------------------------------------------------------------

def gnb_settings(manifest: str) -> dict | None:
    """What a running gNB (or CU) reaches its core with, from its release's rendered manifest (the config its pod
    runs): {AMF, PLMN, TAC, SST, SD}, values as text. None when the release holds no gNB config."""
    for doc in yaml.safe_load_all(manifest or ""):
        if not isinstance(doc, dict) or doc.get("kind") != "ConfigMap":
            continue
        for text in (doc.get("data") or {}).values():
            if "cu_cp" not in str(text) and "cell_cfg" not in str(text):
                continue
            try:
                cfg = yaml.load(str(text), Loader=yaml.BaseLoader)    # every value as text: "00101" stays "00101"
            except yaml.YAMLError:
                continue
            if not isinstance(cfg, dict) or not ({"cu_cp", "cell_cfg"} & set(cfg)):
                continue
            amf = ((cfg.get("cu_cp") or {}).get("amf") or {})
            addr = amf.get("addr") or amf.get("addrs") or ""
            if isinstance(addr, list):
                addr = addr[0] if addr else ""
            cell = cfg.get("cell_cfg") or {}
            ta = (amf.get("supported_tracking_areas") or [{}])[0] if isinstance(
                amf.get("supported_tracking_areas"), list) else {}
            pl = ((ta.get("plmn_list") or [{}])[0] if isinstance(ta.get("plmn_list"), list) else {}) or {}
            sl = (cell.get("slicing") or pl.get("tai_slice_support_list") or [{}])
            sl = (sl[0] if isinstance(sl, list) and sl else {}) or {}
            return {"AMF": _host(str(addr)), "PLMN": str(cell.get("plmn") or pl.get("plmn") or ""),
                    "TAC": str(cell.get("tac") or ta.get("tac") or ""), "SST": str(sl.get("sst") or ""),
                    "SD": sd_from_gnb(sl.get("sd"))}
    return None


def stack_of(release: str, catalog: list[dict], jobs: list[dict]) -> tuple[str | None, list[str]]:
    """Which stack a running release belongs to, as the RAN deploy agent tells it: the stack its last deploy job ran
    (stacks can share a release name: every gNB stack installs `gnb`). -> (stack or None, every stack that names it)."""
    mine = [s["name"] for s in catalog if release in str(s.get("rel") or "").split()]
    last = next((j.get("stack") for j in jobs if j.get("action") == "deploy"
                 and j.get("state") in ("ok", "running", "failed") and j.get("stack") in mine), None)
    return (last or (mine[0] if len(mine) == 1 else None)), mine


def has_ues(s: dict, knobs: dict) -> bool:
    """A stack that runs simulated UEs: one that attaches to an rfsim gNB, takes another stack's SIMs, says how many
    software UEs it runs (sim_ues: an ISAC UE), or has a UE count of its own."""
    return ("rfsim" in (s.get("needs") or []) or bool(s.get("sims_from")) or bool(s.get("sim_ues"))
            or any((knobs.get(k) or {}).get("key", k) == "UES" for k in s.get("knobs") or []))


def sim_count(knobs: dict) -> int:
    """SIMs enough for the most UEs a stack can be set to (the largest UES choice)."""
    return max([int(c) for k, v in knobs.items() if v.get("key", k) == "UES" for c in v.get("choices") or []] or [8])


def ran_items(server: str, releases: list[dict], catalog: list[dict], knobs: dict, jobs: list[dict]) -> list[dict]:
    """The RAN stacks running on one server (its releases: [{name, namespace, chart, manifest}]) that need a core."""
    by_stack: dict[str, dict] = {}
    for r in releases:
        stack, names = stack_of(r["name"], catalog, jobs)
        if not names:
            now = gnb_settings(r.get("manifest") or "")
            if now:                                   # a gNB deployed some other way: shown, not redeployed by TossiRAN
                by_stack[f"!{r['name']}"] = {"server": server, "stack": None, "candidates": [], "foreign": True,
                                             "desc": f"a gNB deployed outside TossiRAN (Helm release {r['name']}, "
                                                     f"chart {r.get('chart') or '?'})",
                                             "releases": [f"{r.get('namespace')}/{r['name']}"], "now": now, "ues": False}
            continue                                  # else not a RAN release (the core's own, a tool)
        key = stack or f"?{r['name']}"
        s = next((c for c in catalog if c["name"] == stack), {})
        if s and "core" not in (s.get("needs") or []):
            continue
        it = by_stack.setdefault(key, {"server": server, "stack": stack, "candidates": names,
                                       "desc": str(s.get("desc") or ""), "releases": [], "now": None,
                                       "ues": bool(s) and has_ues(s, knobs),
                                       # UEs that attach to an rfsim gNB: no gNB (no N2, no N3) of their own
                                       "ue_only": "rfsim" in (s.get("needs") or [])})
        it["releases"].append(f"{r.get('namespace')}/{r['name']}")
        now = gnb_settings(r.get("manifest") or "")
        if now and not it["now"]:
            it["now"] = now
    return list(by_stack.values())


# ---- the offer --------------------------------------------------------------------------------------------------------

def wanted(core: dict) -> dict:
    return {"AMF": core["amf"], "PLMN": core["plmn"], "TAC": core["tac"], "SST": core["sst"], "SD": core["sd"],
            "DNN": core.get("dnn") or ""}


def rows(core: dict, ran: dict) -> list[dict]:
    """Each core setting of the RAN: now, after, the same or not — in the words the NMS shows."""
    now, want = ran.get("now"), wanted(core)
    out = []
    for key, label, what in (UE_ROWS if ran.get("ue_only") else ROWS):
        a, b = str((now or {}).get(key) or ""), str(want.get(key) or "")
        same = now is not None and (a.lstrip("0") == b.lstrip("0") if key == "TAC" else a == b)
        out.append({"key": key, "label": label, "what": what,
                    "now": a or ("(not set)" if now is not None else "(not read)"), "new": b, "same": same})
    return out


def status(core: dict, ran: dict) -> str:
    """linked: every setting already the core's | other-core: its AMF is not this core's | differs: this core's AMF,
    something else not | unknown: its gNB config could not be read."""
    if not ran.get("now"):
        return "unknown"
    rs = rows(core, ran)
    if all(r["same"] for r in rs):
        return "linked"
    return "differs" if next(r for r in rs if r["key"] == "AMF")["same"] else "other-core"


def same_server(core: dict, ran: dict) -> bool:
    return core["server"] == ran["server"] or (core.get("host") and ran["server"] == "host")


def where(name: str, host_name: str) -> str:
    return f"{host_name} (this server)" if name == "host" else name


def offer(core: dict, ran: dict, host_name: str = "host") -> dict:
    """One RAN stack and one core: whether they are connected and, if not, everything connecting them changes."""
    st = status(core, ran)
    rs = rows(core, ran)
    ue_only = bool(ran.get("ue_only"))
    rserver = where(ran["server"], host_name)
    cserver = f"{core['server']} (this server)" if core.get("host") else core["server"]
    name = ran.get("stack") or " / ".join(ran.get("candidates") or []) or (
        f"the gNB of release {(ran.get('releases') or ['?'])[0]}" if ran.get("foreign") else "RAN")
    why = {"linked": f"{name} on {rserver} already uses TossiCore on {cserver}.",
           "differs": f"{name} on {rserver} reaches TossiCore's AMF but with other settings, so the core refuses it "
                      f"(NG Setup fails) or phones see the wrong network.",
           "other-core": (f"{name} on {rserver} is set to no core (no AMF address)." if not (ran.get("now") or {}).get("AMF")
                          else f"{name} on {rserver} is set to another core (AMF {(ran.get('now') or {}).get('AMF')}), "
                               f"not TossiCore on {cserver}."),
           "unknown": (f"{name} on {rserver} runs simulated UEs: TossiCore serves them only with SIMs it knows and its "
                       f"network code, slice and data network." if ue_only else
                       f"The gNB settings of {name} on {rserver} could not be read, so it is not known which core it "
                       f"uses. Connecting sets them to TossiCore's.")}[st]
    if why.startswith("the "):                         # a sentence; a stack's own name keeps its case
        why = "The" + why[3:]
    on_ran = [{"what": r["label"], "about": r["what"], "now": r["now"], "new": r["new"], "same": r["same"]} for r in rs]
    network = []
    if not same_server(core, ran) and not ue_only:
        network.append({"what": "Route to the UPF (N3, the phones' data)",
                        "about": f"the gNB on {rserver} sends user data to the UPF at {core['upf_n3']}, which only "
                                 f"{cserver} can reach: {rserver} sends it through {cserver} ({core['address']})",
                        "now": "checked when connecting", "new": f"{core['upf_n3']} via {core['address']}",
                        "same": False})
    on_core = []
    if ran.get("ues"):
        on_core.append({"what": "SIMs for the simulated UEs",
                        "about": "each simulated UE needs a SIM the core knows; their keys are made here and given "
                                 "to the RAN only — nobody is shown them",
                        "now": "none for these UEs", "new": f"added to {core['plmn']}'s subscribers, data network "
                                                            f"{core['dnn']}", "same": False})
    can = bool(ran.get("stack")) and st != "linked"
    promise = can                                     # what connecting does: said only when it can be done here
    return {"id": f"{core['server']}|{ran['server']}|{ran.get('stack') or ''}", "status": st, "why": why,
            "ran": {"server": ran["server"], "where": rserver, "stack": ran.get("stack"), "desc": ran.get("desc", ""),
                    "foreign": bool(ran.get("foreign")), "ue_only": ue_only,
                    "releases": ran.get("releases", []), "candidates": ran.get("candidates", [])},
            "core": {"server": core["server"], "where": cserver, "amf": core["amf"], "amf_from": core.get("amf_from"),
                     "upf_n3": core["upf_n3"], "plmn": core["plmn"], "tac": core["tac"]},
            "changes": {"ran": on_ran, "network": network, "core": on_core},
            "impact": "" if not promise else (
                f"The RAN deploy agent redeploys {name} on {rserver} once with these settings: the simulated UEs "
                f"restart and register again (about a minute). TossiCore and real phones are not touched." if ue_only else
                f"The RAN deploy agent redeploys {name} on {rserver} once with these settings: its gNB "
                f"restarts (about a minute) and phones on it lose service meanwhile. TossiCore on {cserver} "
                f"keeps running; phones on other gNBs are not touched."),
            "checks": [] if not promise else (["TossiCore's agents see a simulated UE registered and served (data both ways)"] if ue_only else
                       [f"{rserver} reaches the AMF at {core['amf']} (the route there)"]
                       + ([f"{rserver} reaches the UPF's N3 address {core['upf_n3']} through {cserver}"] if network else [])
                       + [f"TossiCore's AMF shows the gNB from {rserver} connected (NG Setup accepted)"]
                       + (["the simulated UEs register and get an address"] if ran.get("ues") else [])),
            "can_apply": can,
            "cannot": "" if can or st == "linked" else (
                f"it was not deployed by TossiRAN, so TossiRAN cannot redeploy it with these settings: set them where "
                f"it was deployed, or deploy the RAN from the TossiRAN tab" if ran.get("foreign") else
                f"which stack runs there is not known ({', '.join(ran.get('candidates') or [])} all install "
                f"{', '.join(ran.get('releases') or [])}): redeploy it once from the TossiRAN tab, then it can be "
                f"connected here")}


def offers(cores: list[dict], rans: list[dict], host_name: str = "host") -> list[dict]:
    """Every pair of a running TossiCore and a running RAN stack, the unconnected ones first."""
    out = [offer(c, r, host_name) for r in rans for c in cores]
    order = {"other-core": 0, "differs": 1, "unknown": 2, "linked": 3}
    # what can be connected here first, then what cannot (said why), then what is connected
    return sorted(out, key=lambda o: (o["status"] == "linked", not o["can_apply"], order[o["status"]],
                                      o["ran"]["server"], o["ran"]["stack"] or ""))


def summary(cores: list[dict], rans: list[dict], host_name: str = "host") -> str:
    """One plain line for the Deploy page when there is nothing to pair."""
    if not cores and not rans:
        return "Neither TossiCore nor a TossiRAN stack is deployed yet."
    if not rans:
        return (f"TossiCore runs on {', '.join(where(c['server'], host_name) for c in cores)}; no TossiRAN stack "
                f"runs yet. Deploy one from the TossiRAN tab and it is offered here, to connect to this core.")
    if not cores:
        return (f"TossiRAN runs on {', '.join(sorted({where(r['server'], host_name) for r in rans}))} but no TossiCore is "
                f"deployed. Deploy TossiCore from the TossiCore tab and connecting them is offered here.")
    return ""


def sims(plmn: str, count: int, taken: set[str], base: int = SIM_BASE) -> tuple[int, list[str]]:
    """The simulated UEs' IMSIs as their chart makes them (PLMN + base + N + 1 on 10 digits), on a base none of the
    core's subscribers uses. -> (base, IMSIs)."""
    if len(plmn) != 5:
        raise ValueError("simulated UEs need a 5-digit PLMN (MCC + 2-digit MNC): their chart makes 15-digit IMSIs")
    while True:
        imsis = [f"{plmn}{base + i:010d}" for i in range(1, count + 1)]
        if not taken & set(imsis):
            return base, imsis
        base += 1000


def add_sims(client, slice_name: str, plmn: str, subs: list[dict]) -> list[str]:
    """The SIMs into the core's NMS, and into every device group of its slice (as the deploy puts every SIM in every
    group, so they may use every data network). Nothing else of the core is touched. -> what was done."""
    sl = client._get(f"/config/v1/network-slice/{slice_name}") or {}
    groups = list(sl.get("site-device-group") or [])
    if not groups:
        raise RuntimeError(f"the core's slice {slice_name or '?'} has no device group in the NMS: deploy TossiCore once "
                           f"from the TossiCore tab, then connect")
    for x in subs:
        client._write("POST", f"/api/subscriber/imsi-{x['imsi']}", {"plmnID": plmn, "key": x["key"], "opc": x["opc"],
                                                                    "sequenceNumber": "000000000020"})
    new = {x["imsi"] for x in subs}
    for g in groups:
        dg = client._get(f"/config/v1/device-group/{g}") or {}
        if not dg:
            continue
        dg["imsis"] = sorted(set(dg.get("imsis") or []) | new)
        client._write("PUT", f"/config/v1/device-group/{g}", dg)
    return groups


def new_sim() -> dict:
    """A SIM's key and OPc, random (never shown, never logged)."""
    return {"key": secrets.token_hex(16), "opc": secrets.token_hex(16)}


def route_cmds(n3: str, via: str) -> str:
    """On the RAN's server: the UPF's N3 address through the core's server, now and at every boot. A /32: it never
    replaces a route of the server's own (a whole subnet would, when the server has one like it)."""
    return (f"ip route replace {n3}/32 via {via} || exit 1\n"
            f"cat > /etc/systemd/system/{ROUTE_UNIT}.service <<'UNIT'\n"
            f"[Unit]\nDescription=TOSSI N3 route: the UPF {n3} through the core server {via}\n"
            f"After=network-online.target\nWants=network-online.target\n"
            f"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/sbin/ip route replace {n3}/32 via {via}\n"
            f"[Install]\nWantedBy=multi-user.target\nUNIT\n"
            f"systemctl daemon-reload && systemctl enable {ROUTE_UNIT} >/dev/null 2>&1\n"
            f"ip -o route get {n3}")


def upf_route_cmds(gnb: str, ns: str = CORE_NS, kube: str = "kubectl") -> str:
    """Shell for the core's server (root): the UPF's access route to a gNB on another server, taken by BESS. The same
    steps as the agents' learned fix (set-upf-route, then routectl): from the node, in the UPF pod's network namespace,
    `ip route replace <gNB>/32 via <its access gateway> dev access`; routectl programs it into BESS accessRoutes, or is
    restarted to (it reads the routes when it starts). Says ALREADY / PROGRAMMED / ROUTECTL-RESTARTED / NO-UPF /
    NO-GATEWAY on its last line. Live 2026-11-14: without it every downlink packet to the gNB on three was dropped."""
    sel = f"--label io.kubernetes.pod.name=upf-0 --label io.kubernetes.pod.namespace={ns} --state Running -q"
    # the eUPF (Q180, live 11-30: "NO-UPF" with an eUPF core): its XDP program looks routes up in the pod's own kernel
    # table, so the gNB's /32 via the access gateway is all it needs (no routectl, nothing to restart)
    eupf = (
        f"e=$(crictl ps --name '^eupf$' --label io.kubernetes.pod.namespace={ns} --state Running -q | head -1); "
        "[ -n \"$e\" ] || { echo NO-UPF; exit 0; }; "
        "pid=$(crictl inspect --output go-template --template '{{.info.pid}}' \"$e\"); "
        "gw=$(nsenter -t \"$pid\" -n ip -4 route show dev access | grep -o 'via [0-9.]*' | awk '{print $2}' | sort -u | head -1); "
        "[ -n \"$gw\" ] || { echo NO-GATEWAY; exit 0; }; "
        f"if nsenter -t \"$pid\" -n ip -4 route get {gnb} | grep -q ' dev access'; then echo \"ALREADY via $gw\"; exit 0; fi; "
        f"nsenter -t \"$pid\" -n ip route replace {gnb}/32 via \"$gw\" dev access || {{ echo FAILED; exit 1; }}; "
        "echo \"PROGRAMMED via $gw (eUPF)\"; exit 0")
    return (
        f"cid=$(crictl ps --name '^bessd$' {sel} | head -1); [ -n \"$cid\" ] || {{ {eupf}; }}; "
        "pid=$(crictl inspect --output go-template --template '{{.info.pid}}' \"$cid\"); "
        "gw=$(nsenter -t \"$pid\" -n ip -4 route show dev access | grep -o 'via [0-9.]*' | awk '{print $2}' | sort -u | head -1); "
        "[ -n \"$gw\" ] || { echo NO-GATEWAY; exit 0; }; "
        f"if nsenter -t \"$pid\" -n ip -4 route get {gnb} | grep -q ' dev access'; then echo \"ALREADY via $gw\"; exit 0; fi; "
        f"nsenter -t \"$pid\" -n ip route replace {gnb}/32 via \"$gw\" dev access || {{ echo FAILED; exit 1; }}; "
        f"for i in 1 2 3 4 5 6 7 8 9 10 11 12; do {kube} -n {ns} logs upf-0 -c routectl --since=90s 2>/dev/null "
        f"| grep -q 'Route entry {gnb}/32 added to accessRoutes' && {{ echo \"PROGRAMMED via $gw\"; exit 0; }}; sleep 5; done; "
        f"rc=$(crictl ps --name '^routectl$' {sel} | head -1); crictl stop \"$rc\" >/dev/null && echo \"ROUTECTL-RESTARTED via $gw\"")


def src_of(route_out: str) -> str:
    """The address a server sends from on a route (`ip route get` / the N3 route line): its gNB's N3 address."""
    m = re.search(r"\bsrc (\d{1,3}(?:\.\d{1,3}){3})\b", route_out or "")
    return m.group(1) if m else ""


def remote_gnbs(links: dict, core_names: set[str]) -> list[str]:
    """The N3 addresses of the gNBs on other servers linked to this core (its UPF needs a route back to each)."""
    return sorted({str(x.get("gnb_n3")) for x in (links or {}).values()
                   if x.get("core") in core_names and x.get("gnb_n3")})


def served(facts: dict, imsis: list[str]) -> str:
    """One of these simulated UEs served now, as TossiCore's agents see it (their ue-service:<IMSI> fact): its IMSI,
    or ""."""
    want = {f"ue-service:{i}" for i in imsis}
    for body in ((facts or {}).get("facts") or {}).values():
        for f in (body or {}).get("facts") or []:
            if f.get("id") in want and f.get("ok") is True:
                return str(f["id"]).split(":", 1)[1]
    return ""


def connected_from(gnbs: dict, addresses: set[str]) -> bool:
    """The AMF holds an N2 association from one of these addresses (the master's /api/v1/agents/gnb)."""
    return any(_host(str(g.get("addr") or "")) in addresses for g in (gnbs or {}).get("gnbs") or [])


# ---- the TOSSI RAN deploy agent ---------------------------------------------------------------------------------------

def access_rows(ts: list[dict], ctx_err: dict[str, str], api_of: dict[str, str], said: dict[str, str]) -> list[dict]:
    """How the RAN agents on this server reach each server: through its Kubernetes API (a context of the RAN deploy
    agent's kubeconfig, read once over TossiANAF's SSH). ctx_err: each context -> "" (it answered) or why not;
    said: what the last try to add a server's context said."""
    out = []
    for t in ts:
        name, ctx = str(t.get("name") or "host"), "host" if t.get("host") else str(t.get("name") or "")
        where = f"{name} (this server)" if t.get("host") else name
        row = {"server": name, "where": where, "ok": False, "how": "", "why": "", "fix": ""}
        if not t.get("host") and not t.get("connected"):
            row.update(why="TossiANAF's SSH key is not on it yet", fix="connect it on the NMS Servers page")
        elif ctx not in ctx_err:
            line = said.get(name, "")
            if "no Kubernetes" in line:
                # picked like any server on the RAN Server card: the TossiRAN deploy installs Kubernetes there first
                # (POST /api/deploy/kubernetes), with the same checks and kubeadm step as a TossiCore deploy (operator
                # 2026-11-18: "like we have in the TossiCore section")
                row.update(why="it runs no Kubernetes yet", install=True,
                           fix="pick it: the TossiRAN deploy installs Kubernetes there first (kubeadm, Calico, Multus), "
                               "as a TossiCore deploy does")
            elif "passwordless sudo" in line:
                user = t.get("user") or "its SSH user"
                row.update(why=f"{user} needs passwordless sudo there: the deploy agent runs its commands as root",
                           fix=f"on the server: echo '{user} ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/tossi, "
                               "or add the server with the SSH user root")
            elif "not added" in line:
                row.update(why=f"its admin kubeconfig could not be read {line.split('not added', 1)[1].strip()}",
                           fix="check its Kubernetes (kubeadm, RKE2 or K3s) and that TossiANAF's SSH user may use sudo")
            elif t.get("host"):
                row.update(why="this server's own context is missing", fix="update the platform (it is added then)")
            else:
                row.update(why="not added yet", fix="it is added within two minutes")
        elif ctx_err[ctx]:
            row.update(why=f"its Kubernetes API {api_of.get(ctx, '')} did not answer ({ctx_err[ctx][-120:]})".replace("  ", " "),
                       fix="check that the server is up and its API port is reachable from this server")
        else:
            row.update(ok=True, how=f"Kubernetes API {api_of.get(ctx, '')}".strip())
        out.append(row)
    return out


def api_addresses(kubeconfig_text: str) -> dict[str, str]:
    """Each context's cluster address in a kubeconfig (no credentials read)."""
    doc = yaml.safe_load(kubeconfig_text or "") or {}
    if not isinstance(doc, dict):
        return {}                                     # not a kubeconfig: no addresses, never an error on the page
    cl = {c.get("name"): (c.get("cluster") or {}).get("server", "") for c in doc.get("clusters") or []}
    return {c.get("name"): cl.get((c.get("context") or {}).get("cluster"), "") for c in doc.get("contexts") or []}


def ran_env(path: str = RAN_ENV) -> dict:
    """Its address and token from its env file: only these two names are read."""
    out = {}
    try:
        with open(path) as fh:
            for line in fh:
                k, _, v = line.strip().partition("=")
                if k in ("TOSSI_RAN_AGENT_ADDR", "TOSSI_RAN_DEPLOY_TOKEN"):
                    out[k] = v.strip().strip('"')
    except OSError:
        pass
    return out


class RanAgent:
    """The TOSSI RAN deploy agent's API (the NMS's /api/ran/deploy), as the deploy agent calls it."""

    def __init__(self, url: str, token: str, opener=urllib.request.urlopen):
        self.url, self.token, self.opener = url.rstrip("/"), token, opener

    @classmethod
    def here(cls) -> "RanAgent | None":
        e = ran_env()
        if not e.get("TOSSI_RAN_AGENT_ADDR"):
            return None
        return cls(f"http://{e['TOSSI_RAN_AGENT_ADDR']}", e.get("TOSSI_RAN_DEPLOY_TOKEN", ""))

    def call(self, method: str, path: str, body: dict | None = None, timeout: int = 60):
        req = urllib.request.Request(f"{self.url}/api/deploy{path}", None if body is None else json.dumps(body).encode(),
                                     {"Content-Type": "application/json",
                                      **({"Authorization": f"Bearer {self.token}"} if self.token else {})},
                                     method=method)
        try:
            with self.opener(req, timeout=timeout) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read() or b"{}").get("detail")
            except ValueError:
                detail = None
            raise RuntimeError(f"the RAN deploy agent answered {e.code}: {detail or e.reason}") from None

    def deploy(self, server: str, stack: str, settings: dict, say=print, sleep=time.sleep,
               timeout_s: int = 1800) -> None:
        """The stack's core settings changed and the stack redeployed on that server (the agent deploys on the server
        selected in its TossiRAN tab: selected for this, then the operator's selection is put back)."""
        before = (self.call("GET", "/targets") or {}).get("selected")
        self.call("POST", "/targets", {"name": server})
        try:                                          # kept selected until the job ends: it reads the selection late
            have = (self.call("GET", f"/stacks/{stack}/configs") or {}).get("settings") or {}
            self.call("PUT", f"/stacks/{stack}/settings", {"settings": {**have, **settings}})
            say(f"{stack}: its core settings are saved in the RAN deploy agent")
            job = self.call("POST", f"/stacks/{stack}/deploy", {"user": "tossi-deploy"})
            say(f"{stack}: redeploying on {server} (RAN deploy agent job {job.get('id')})")
            end = time.time() + timeout_s
            while True:
                j = self.call("GET", f"/jobs/{job['id']}") or {}
                if j.get("state") == "ok":
                    say(f"{stack}: redeployed")
                    return
                if j.get("state") in ("failed", "cancelled"):
                    tail = "\n".join(str(j.get("log") or "").strip().splitlines()[-6:])
                    raise RuntimeError(f"the RAN deploy agent's redeploy of {stack} {j.get('state')}: {tail}")
                if time.time() > end:
                    raise RuntimeError(f"the redeploy of {stack} did not finish in {timeout_s // 60} minutes")
                sleep(5)
        finally:
            if before and before != server:
                self.call("POST", "/targets", {"name": before})


# ---- reading the servers and connecting them ---------------------------------------------------------------------------

def _q(s: str) -> str:
    import shlex
    return shlex.quote(str(s))



def ai_variants(stacks: list[dict], ai: dict) -> list[dict]:
    """The AI-RAN stacks the RAN deploy agent makes from its catalog (its ai_variants): every stack of the radio and simulation
    groups that runs no ML feature, once per feature, named <stack>-<feature> (split72-fapi-ml-mcs), with the feature's knob.
    A name the catalog already has is not made again."""
    names = {x.get("name") for x in stacks}
    out = []
    for x in stacks:
        if x.get("group") not in ("Radio & RAN", "Simulation") or x.get("ml") or (x.get("facets") or {}).get("ai"):
            continue
        for key, m in ai.items():
            name = f"{x.get('name')}-{key}"
            if name in names or not isinstance(m, dict):
                continue
            out.append({**x, "name": name, "ml": m, "variant_of": x.get("name"),
                        "knobs": [*(x.get("knobs") or []), *([m["knob"]] if m.get("knob") else [])]})
    return out

class Linker:
    """Finds the cores and RAN stacks (view) and connects one pair (apply), step by step, each step said in plain words.
    Its inputs are the deploy agent's own: its targets (with each one's record and answers), each target's blueprint,
    how commands reach a target, this server's shell, the RAN deploy agent, the master's gNB view, the core's NMS."""

    def __init__(self, targets_fn, bp_for, run_for, run_local, agent_fn=None, gnb_fn=None, nms_for=None,
                 state_dir: str = "", sleep=time.sleep, clock=time.time, facts_fn=None, contexts_refresh=None):
        self.targets_fn, self.bp_for, self.run_for, self.run_local = targets_fn, bp_for, run_for, run_local
        self.agent_fn = agent_fn or RanAgent.here
        self.gnb_fn, self.nms_for, self.dir, self._raw_sleep, self.clock = gnb_fn, nms_for, state_dir, sleep, clock
        # every pause of a link job goes through _nap: a Stop is noticed there (live 12-12, three: "Connect UE sim"
        # waited on a UE that could get no data, every core deploy was refused meanwhile, and there was no way out)
        self.sleep, self._stop = self._nap, False
        self.facts_fn = facts_fn
        # adds missing servers to the RAN deploy agent's kubeconfig (ran_contexts.refresh): tried again at most every
        # two minutes per server, so a server added on the Servers page shows its access here soon
        self.contexts_refresh = contexts_refresh
        self._tried: dict[str, float] = {}
        self._said: dict[str, str] = {}
        self.ctx_err: dict[str, str] = {}
        self._added_now = False
        self.job: dict | None = None
        # the rendered manifests rans() read, per server context and release ("ns/name"): the LMF sync reads each
        # connected gNB's own config from them (lmfsite), without asking the servers again
        self.manifests: dict[str, dict[str, str]] = {}

    # -- what is there --
    def catalog(self, bp: dict) -> tuple[list[dict], dict]:
        d = (bp.get("release") or {}).get("dir") or ""
        try:
            with open(os.path.join(d, CATALOG)) as fh:
                c = yaml.safe_load(fh) or {}
            stacks = [x for x in c.get("stacks") or [] if isinstance(x, dict)]
            return stacks + ai_variants(stacks, c.get("ai") or {}), dict(c.get("knobs") or {})
        except (OSError, yaml.YAMLError):
            return [], {}

    def cores(self, ts: list[dict], errors: list[str]) -> list[dict]:
        out = []
        for t in ts:
            if not t.get("deployed"):
                continue
            try:
                bp = self.bp_for(t)
                from deploy_agent import netplan
                n3, subnet = upf_n3(netplan._addressing(bp))
                rc, svc = self.run_for(t)(f"{bp.get('kube') or 'kubectl'} -n {_q(bp.get('namespace') or CORE_NS)} "
                                          f"get svc -o json", 60)
                amf = amf_address(json.loads(svc)) if rc == 0 else ""
                c = core_view(t, n3, subnet, amf)
                if c:
                    out.append(c)
            except Exception as e:  # noqa: BLE001 — that core is said, the others go on
                errors.append(f"TossiCore on {t.get('name')}: not read ({type(e).__name__}: {str(e)[:120]})")
        return out

    def rans(self, bp: dict, errors: list[str]) -> list[dict]:
        if not os.path.exists(RAN_KUBECONFIG):
            return []                                 # the RAN deploy agent is not installed here
        catalog, knobs = self.catalog(bp)
        names = {r for s in catalog for r in str(s.get("rel") or "").split()}
        try:
            agent = self.agent_fn()
            jobs = (agent.call("GET", "/jobs?limit=100") or []) if agent else []
        except Exception as e:  # noqa: BLE001
            jobs = []
            errors.append(f"the RAN deploy agent did not answer ({str(e)[:120]}): stacks named by their releases")
        kc = f"--kubeconfig {RAN_KUBECONFIG}"
        rc, ctxs = self.run_local(f"kubectl {kc} config get-contexts -o name", 30)
        out = []
        self.ctx_err = {}
        for ctx in (ctxs.split() if rc == 0 else []):
            try:
                rc, raw = self.run_local(f"helm {kc} --kube-context {_q(ctx)} list -A -o json", 60)
                if rc != 0:
                    self.ctx_err[ctx] = raw.strip().splitlines()[-1] if raw.strip() else f"exit {rc}"
                    continue
                self.ctx_err[ctx] = ""
                rels = []
                for r in json.loads(raw or "[]"):
                    chart = re.sub(r"-v?\d[\w.+-]*$", "", str(r.get("chart") or ""))
                    if r.get("name") not in names and not OTHER_GNB_CHART.search(chart):
                        continue
                    rc, man = self.run_local(f"helm {kc} --kube-context {_q(ctx)} get manifest {_q(r['name'])} "
                                             f"-n {_q(r.get('namespace') or 'default')}", 60)
                    rels.append({"name": r["name"], "namespace": r.get("namespace"), "chart": r.get("chart"),
                                 "manifest": man if rc == 0 else ""})
                self.manifests[ctx] = {f"{r.get('namespace')}/{r['name']}": r["manifest"] for r in rels}   # as ran_items names them
                out += ran_items(ctx, rels, catalog, knobs, jobs)
            except Exception as e:  # noqa: BLE001
                errors.append(f"RAN on {ctx}: not read ({type(e).__name__})")
        return out

    def access(self, ts: list[dict]) -> list[dict]:
        """Each server as the RAN agents on this server reach it (or why not), after adding any server whose context is
        missing (at most every two minutes per server)."""
        self._added_now = False
        if not os.path.exists(RAN_KUBECONFIG):
            return []
        missing = [t for t in ts if not t.get("host") and t.get("connected") and t.get("name") not in self.ctx_err
                   and self.clock() - self._tried.get(t["name"], 0) > 120]
        if missing and self.contexts_refresh:
            for t in missing:
                self._tried[t["name"]] = self.clock()
            try:
                for line in self.contexts_refresh(missing) or []:
                    self._said[line.split(":", 1)[0]] = line
                    self._added_now |= line.endswith(": added")
            except Exception as e:  # noqa: BLE001 — said as "not added"
                for t in missing:
                    self._said[t["name"]] = f"{t['name']}: not added ({type(e).__name__})"
        try:
            with open(RAN_KUBECONFIG) as fh:
                api = api_addresses(fh.read())
        except (OSError, yaml.YAMLError):
            api = {}
        return access_rows(ts, self.ctx_err, api, self._said)

    def view(self) -> dict:
        errors: list[str] = []
        ts = self.targets_fn()
        host = next((t for t in ts if t.get("host")), {"name": "host"})
        cores = self.cores(ts, errors)
        rans = self.rans(self.bp_for(host), errors)
        access = self.access(ts)
        if self._added_now:                            # a server just added: its stacks and access read now
            rans = self.rans(self.bp_for(host), errors)
            access = self.access(ts)
        return {"offers": offers(cores, rans, host.get("name") or "host"), "access": access,
                "summary": summary(cores, rans, host.get("name") or "host"), "errors": errors, "job": self.job,
                "links": self._links()}

    # -- stopping a running job --
    def _nap(self, seconds: float) -> None:
        if self._stop:
            raise Cancelled("stopped by the operator")
        self._raw_sleep(seconds)
        if self._stop:
            raise Cancelled("stopped by the operator")

    def running(self) -> bool:
        return bool(self.job and self.job.get("state") == "running")

    def busy_note(self) -> str:
        """What the running link job is doing, for the message that holds a deploy back ('' when none runs)."""
        if not self.running():
            return ""
        j = self.job
        since = time.strftime("%H:%M:%S", time.localtime(float(j.get("started") or self.clock())))
        last = (j.get("lines") or ["starting"])[-1]
        last = last.split(" ", 1)[1] if re.match(r"\d\d:\d\d:\d\d ", last) else last
        return f"{j.get('id')}, since {since}, now: {last[:160]}"

    def cancel(self, confirm: str) -> tuple[int, dict]:
        """Stop the running link job at its next pause (confirm: stop). What it already changed stays; a RAN redeploy
        it started in the RAN deploy agent finishes there."""
        if not self.running():
            return 409, {"ok": False, "why": "no RAN link job is running"}
        if confirm != "stop":
            return 400, {"ok": False, "why": "confirm with \"stop\""}
        self._stop = True
        self._say("stop asked by the operator: the job ends at its next pause")
        return 200, {"ok": True, "job": self.job}

    def _ended(self, e: Exception | None) -> None:
        if isinstance(e, Cancelled):
            self._say("stopped by the operator: the steps above stay done, nothing after them was done; a RAN redeploy "
                      "already started finishes in the RAN deploy agent")
            self.job["state"] = "cancelled"
        elif e is not None:
            self._say(f"stopped: {e}")
            self.job["state"] = "failed"
        else:
            self.job["state"] = "ok"
        self.job["ended"] = self.clock()

    # -- connecting one pair --
    def start(self, offer_id: str, threads=None) -> tuple[int, dict]:
        import threading
        if self.job and self.job.get("state") == "running":
            return 409, {"ok": False, "why": "a connection is being made now", "job": self.job}
        self._stop = False
        self.job = {"id": offer_id, "state": "running", "lines": [], "started": self.clock()}
        (threads or threading.Thread)(target=self._run, args=(offer_id,), daemon=True).start()
        return 200, {"ok": True, "job": self.job}

    def _say(self, line: str) -> None:
        self.job["lines"].append(f"{time.strftime('%H:%M:%S')} {line}")

    def _run(self, offer_id: str) -> None:
        try:
            self.apply(offer_id, self._say)
        except Exception as e:  # noqa: BLE001 — said on the page; nothing after the failed step was done
            self._ended(e)
            return
        self._ended(None)

    def apply(self, offer_id: str, say=print) -> None:
        v = self.view()
        o = next((x for x in v["offers"] if x["id"] == offer_id), None)
        if not o:
            raise RuntimeError("that RAN or core is not running any more: the page shows what runs now")
        if not o["can_apply"]:
            raise RuntimeError(o["cannot"] or "they are connected already")
        ts = self.targets_fn()
        ct = next(t for t in ts if t["name"] == o["core"]["server"])
        rt = next((t for t in ts if t.get("host")), None) if o["ran"]["server"] == "host" else next(
            (t for t in ts if t["name"] == o["ran"]["server"]), None)
        if rt is None:
            raise RuntimeError(f"{o['ran']['where']} is not a server TossiANAF reaches (NMS Servers page)")
        errs: list[str] = []
        got = self.cores([ct], errs)
        if not got:
            raise RuntimeError("; ".join(errs) or f"TossiCore on {o['core']['where']} could not be read")
        core = got[0]
        ran_run = self.run_for(rt)
        rw, cw = o["ran"]["where"], o["core"]["where"]
        stack = o["ran"]["stack"]
        if o["ran"].get("ue_only"):
            return self._apply_ues(o, ct, core, say)

        say(f"1. can {rw} reach the AMF at {core['amf']}?")
        rc, out = ran_run(f"ip -o route get {_q(core['amf'])}", 20)
        if rc != 0:
            raise RuntimeError(f"{rw} has no route to {core['amf']}: put both servers on one network (or a router "
                               f"between them) first")
        say(f"   yes ({out.strip()[:120]})")

        if o["changes"]["network"]:
            say(f"2. the phones' data (N3): {rw} sends it to the UPF {core['upf_n3']} through {cw} ({core['address']})")
            rc, mine = ran_run(f"ip -o -4 addr show | grep -w {_q(core['upf_n3'])} || true", 20)
            if mine.strip():
                raise RuntimeError(f"{rw} itself has the address {core['upf_n3']} (an old UPF or core there?): its "
                                   f"gNB would send the phones' data to itself — remove that address first")
            rc, out = ran_run(route_cmds(core["upf_n3"], core["address"]), 30)
            if rc != 0 or f"via {core['address']}" not in out:
                raise RuntimeError(f"the route on {rw} was not set: {out.strip()[-200:]}")
            say(f"   route set and kept at boot ({ROUTE_UNIT}): {out.strip().splitlines()[-1][:120]}")
            o = {**o, "gnb_n3": src_of(out.strip().splitlines()[-1])}
            self._upf_route_back(ct, o["gnb_n3"], say)
        else:
            say(f"2. the phones' data (N3): the RAN and the core are on the same server — nothing to route")

        settings = core_settings(core)
        if o["changes"]["core"]:
            settings.update(self._sims(ct, core, stack, say)[0])
        else:
            say("3. SIMs: this stack runs no simulated UEs — phones use their own SIMs, added on the NMS")

        say(f"4. {stack} on {rw}: core settings AMF {core['amf']}, PLMN {core['plmn']}, TAC {core['tac']}, "
            f"slice {core['sst']}/{core['sd'] or '-'}, then one redeploy (its gNB restarts)")
        agent = self.agent_fn()
        if not agent:
            raise RuntimeError("the TOSSI RAN deploy agent is not installed on this server (the platform installs it)")
        agent.deploy(o["ran"]["server"], stack, {k: v for k, v in settings.items() if v != ""}, say=lambda m: say(f"   {m}"),
                     sleep=self.sleep)

        say(f"5. is the gNB connected to TossiCore's AMF? (up to {GNB_WAIT_S // 60} minutes)")
        rc, addrs = ran_run("hostname -I", 10)
        mine = set(addrs.split()) | {str(rt.get("address") or "")}
        end = self.clock() + GNB_WAIT_S
        while True:
            if self.gnb_fn and connected_from(self.gnb_fn() or {}, mine):
                say(f"   yes: the AMF holds the N2 association from {rw}")
                break
            if self.clock() > end:
                raise RuntimeError(f"the AMF shows no gNB from {rw} after {GNB_WAIT_S // 60} minutes: see the gNB's "
                                   f"log in the TossiRAN tab (NG Setup refused names the setting the core rejects)")
            self.sleep(10)
        self._remember(o)
        say("connected")

    # -- before a RAN stack is deployed (operator 2026-11-14: "when I deploy my gNB it should offer my TossiCore") --
    def prepare_view(self, stack: str, server: str) -> dict:
        """The deployed cores a RAN stack can be set up for before its deploy, each said with the values it gets, and
        whether the stack's saved settings already reach one. Never a key."""
        errors: list[str] = []
        ts = self.targets_fn()
        host = next((t for t in ts if t.get("host")), {"name": "host"})
        cores = self.cores(ts, errors)
        saved: dict = {}
        try:
            agent = self.agent_fn()
            saved = ((agent.call("GET", f"/stacks/{stack}/configs") or {}).get("settings") or {}) if agent else {}
        except Exception as e:  # noqa: BLE001
            errors.append(f"the RAN deploy agent did not answer ({str(e)[:120]})")
        return {"stack": stack, "server": server, "errors": errors, "job": self.job,
                "saved": {k: str(saved[k]) for k in SHOWN if saved.get(k)},
                "cores": [{"server": c["server"], "where": where(c["server"], host.get("name") or "host")
                           if c["server"] == "host" else c["server"],
                           "settings": {k: v for k, v in core_settings(c).items() if k in SHOWN},
                           "same_server": same_server(c, {"server": server}), "matches": matches(saved, c)}
                          for c in cores]}

    def start_prepare(self, core_server: str, server: str, stack: str, threads=None) -> tuple[int, dict]:
        import threading
        if self.job and self.job.get("state") == "running":
            return 409, {"ok": False, "why": "a connection is being made now", "job": self.job}
        self._stop = False
        self.job = {"id": f"prepare:{core_server}:{server}:{stack}", "state": "running", "lines": [],
                    "started": self.clock()}

        def run():
            try:
                self.prepare(core_server, server, stack, self._say)
            except Exception as e:  # noqa: BLE001 — said on the page; nothing after the failed step was done
                self._ended(e)
                return
            self._ended(None)
        (threads or threading.Thread)(target=run, daemon=True).start()
        return 200, {"ok": True, "job": self.job}

    def prepare(self, core_server: str, server: str, stack: str, say=print) -> None:
        """A RAN stack set up for a deployed TossiCore before it is deployed: the same checks and changes as connecting
        a running one (the RAN's route to the AMF, the N3 route through the core's server, SIMs for simulated UEs) and
        its core settings saved in the RAN deploy agent, with no deploy: its first deploy starts the gNB on this core.
        Remembered, so a later change of the core reaches it."""
        ts = self.targets_fn()
        hostt = next((t for t in ts if t.get("host")), None)
        ct = next((t for t in ts if t["name"] == core_server), None)
        rt = next((t for t in ts if t["name"] == server), None) or (hostt if server == "host" else None)
        if ct is None:
            raise RuntimeError(f"no TossiCore server named {core_server}")
        if rt is None:
            raise RuntimeError(f"{server} is not a server TossiANAF reaches (NMS Servers page)")
        errs: list[str] = []
        got = self.cores([ct], errs)
        if not got:
            raise RuntimeError("; ".join(errs) or f"TossiCore on {core_server} is not deployed")
        core = got[0]
        ran_run = self.run_for(rt)
        rw, cw = server, core_server
        say(f"1. can {rw} reach the AMF at {core['amf']}?")
        rc, out = ran_run(f"ip -o route get {_q(core['amf'])}", 20)
        if rc != 0:
            raise RuntimeError(f"{rw} has no route to {core['amf']}: put both servers on one network (or a router "
                               f"between them) first")
        say(f"   yes ({out.strip()[:120]})")
        gnb_n3 = ""                                       # the gNB's N3 address, when the RAN is on another server
        if same_server(core, {"server": server}) or rt is hostt and core.get("host"):
            say("2. the phones' data (N3): the RAN and the core are on the same server — nothing to route")
        else:
            say(f"2. the phones' data (N3): {rw} sends it to the UPF {core['upf_n3']} through {cw} ({core['address']})")
            rc, mine = ran_run(f"ip -o -4 addr show | grep -w {_q(core['upf_n3'])} || true", 20)
            if mine.strip():
                raise RuntimeError(f"{rw} itself has the address {core['upf_n3']} (an old UPF or core there?): its "
                                   f"gNB would send the phones' data to itself — remove that address first")
            rc, out = ran_run(route_cmds(core["upf_n3"], core["address"]), 30)
            if rc != 0 or f"via {core['address']}" not in out:
                raise RuntimeError(f"the route on {rw} was not set: {out.strip()[-200:]}")
            say(f"   route set and kept at boot ({ROUTE_UNIT}): {out.strip().splitlines()[-1][:120]}")
            gnb_n3 = src_of(out.strip().splitlines()[-1])
            self._upf_route_back(ct, gnb_n3, say)
        settings = core_settings(core)
        catalog, knobs = self.catalog(self.bp_for(hostt or ct))
        spec = next((c for c in catalog if c.get("name") == stack), None)
        if spec is None and self.agent_fn():
            # a stack the RAN deploy agent makes itself (its -dapp and AI variants): its own list is the authority
            # (Q9 live test 11-30: rfsim-cu-du-dapp was unknown to the release catalogue)
            try:
                listed = (self.agent_fn().call("GET", "/stacks") or {}).get("stacks") or []
            except RuntimeError:
                listed = []
            spec = next((c for c in listed if isinstance(c, dict) and c.get("name") == stack), None)
        if spec is None:
            raise RuntimeError(f"the RAN deploy agent has no stack named {stack}")
        if has_ues(spec, knobs):
            settings.update(self._sims(ct, core, stack, say)[0])
        else:
            say("3. SIMs: this stack runs no simulated UEs — phones use their own SIMs, added on the NMS")
        agent = self.agent_fn()
        if not agent:
            raise RuntimeError("the TOSSI RAN deploy agent is not installed on this server (the platform installs it)")
        have = (agent.call("GET", f"/stacks/{stack}/configs") or {}).get("settings") or {}
        agent.call("PUT", f"/stacks/{stack}/settings",
                   {"settings": {**have, **{k: v for k, v in settings.items() if v != ""}}})
        say(f"4. {stack}: core settings saved in the RAN deploy agent — AMF {core['amf']}, PLMN {core['plmn']}, "
            f"TAC {core['tac'] or '-'}, slice {core['sst']}/{core['sd'] or '-'}")
        self._remember({"id": f"{core_server}->{server}/{stack}", "core": {"server": core_server},
                        "ran": {"server": server, "stack": stack}, "gnb_n3": gnb_n3})
        say(f"ready: deploy {stack} on {rw} — its gNB starts on TossiCore on {cw}")

    def _upf_route_back(self, ct: dict, gnb: str, say) -> None:
        """The core's UPF reaches a gNB on another server through its access gateway: set in the running UPF now (the
        agents' learned fix, same steps) and kept with the link, so every later core deploy puts it in the UPF's own
        settings (live 2026-11-14: only the RAN's way to the UPF was set; every downlink packet back was dropped)."""
        if not gnb:
            say("   the gNB's N3 address was not read: the UPF's route back to it is left to the agents")
            return
        bp = self.bp_for(ct)
        rc, out = self.run_for(ct)(upf_route_cmds(gnb, bp.get("namespace") or CORE_NS, bp.get("kube") or "kubectl"), 120)
        last = (out.strip().splitlines() or [""])[-1]
        if rc != 0 or not last.startswith(("ALREADY", "PROGRAMMED", "ROUTECTL-RESTARTED")):
            raise RuntimeError(f"the UPF's route back to the gNB {gnb} was not set: {last[:200] or f'exit {rc}'}")
        said = {"ALREADY": "it already had it", "PROGRAMMED": "routectl put it in BESS",
                "ROUTECTL-RESTARTED": "routectl restarted to put it in BESS"}[last.split()[0]]
        if "(eUPF)" in last:                          # the eUPF reads the route itself (Q184: not "in BESS")
            said, last = "set in the eUPF's network", last.replace(" (eUPF)", "")
        say(f"   the UPF's route back to the gNB {gnb} {last.split(' ', 1)[1] if ' ' in last else ''}: {said}; kept for "
            f"every later TossiCore deploy")

    def _apply_ues(self, o: dict, ct: dict, core: dict, say) -> None:
        """Simulated UEs on an rfsim gNB: SIMs in the core and the core's network in their settings; their gNB holds
        the N2 and N3 links (connected on its own)."""
        rw, stack = o["ran"]["where"], o["ran"]["stack"]
        say(f"1-2. {stack} has no gNB of its own: its UEs reach TossiCore through their rfsim gNB (connect that one too)")
        extra, imsis = self._sims(ct, core, stack, say)
        settings = {"PLMN": core["plmn"], "SST": core["sst"], "SD": sd_decimal(core["sd"]), "DNN": core["dnn"],
                    "CORE_PROFILE": "tossicore", **extra}
        say(f"4. {stack} on {rw}: network {core['plmn']}, slice {core['sst']}/{core['sd'] or '-'}, data network "
            f"{core['dnn']}, then one redeploy (the simulated UEs restart)")
        agent = self.agent_fn()
        if not agent:
            raise RuntimeError("the TOSSI RAN deploy agent is not installed on this server (the platform installs it)")
        agent.deploy(o["ran"]["server"], stack, {k: v for k, v in settings.items() if v != ""},
                     say=lambda m: say(f"   {m}"), sleep=self.sleep)
        say(f"5. is a simulated UE served by TossiCore? (up to {UE_WAIT_S // 60} minutes)")
        end = self.clock() + UE_WAIT_S
        while True:
            got = served(self.facts_fn() or {}, imsis) if self.facts_fn else ""
            if got:
                say(f"   yes: TossiCore's agents see UE {got[:5]}...{got[-4:]} registered and served")
                break
            if self.clock() > end:
                raise RuntimeError(f"the SIMs and settings are in place, but no simulated UE was served in "
                                   f"{UE_WAIT_S // 60} minutes: check that their rfsim gNB uses TossiCore (listed on "
                                   f"this page) and see TossiRAN, UE simulator")
            self.sleep(10)
        self._remember(o)
        say("connected")

    def _sims(self, ct: dict, core: dict, stack: str, say) -> tuple[dict, list[str]]:
        """SIMs for the simulated UEs in the core (one key for all of them, as the UE charts take it), unless the stack
        has SIMs from an earlier connection that are all still in the core."""
        from deploy_agent import nms as nmsmod
        bp = self.bp_for(ct)
        catalog, knobs = self.catalog(bp)
        n = sim_count(knobs)
        client = self.nms_for(bp) if self.nms_for else nmsmod.Nms.from_blueprint(bp)
        client.login()
        have = {str(x.get("ueId") or "").removeprefix("imsi-") for x in (client._get("/api/subscriber") or [])}
        agent = self.agent_fn()
        s = next((c for c in catalog if c["name"] == stack), {})
        owner = s.get("sims_from") or stack           # the stack whose SIM settings the UEs take
        saved = (agent.call("GET", f"/stacks/{owner}/configs") or {}).get("settings") or {} if agent else {}
        if saved.get("UE_IMSI_BASE") and saved.get("UE_KEY") and saved.get("PLMN") == core["plmn"]:
            base = int(saved["UE_IMSI_BASE"])
            imsis = [f"{core['plmn']}{base + i:010d}" for i in range(1, n + 1)]
            if set(imsis) <= have:
                say(f"3. SIMs: the {n} SIMs from the last connection ({imsis[0]} to {imsis[-1]}) are in the core — kept")
                return {}, imsis
        base, imsis = sims(core["plmn"], n, have)
        sim = new_sim()
        groups = add_sims(client, core["slice_name"], core["plmn"], [{"imsi": i, **sim} for i in imsis])
        say(f"3. SIMs: {n} added to TossiCore ({imsis[0]} to {imsis[-1]}, in {', '.join(groups)}); their key went to "
            f"the RAN deploy agent only")
        if owner != stack and agent:
            have_o = (agent.call("GET", f"/stacks/{owner}/configs") or {}).get("settings") or {}
            agent.call("PUT", f"/stacks/{owner}/settings",
                       {"settings": {**have_o, "UE_IMSI_BASE": str(base), "UE_KEY": sim["key"], "UE_OPC": sim["opc"],
                                     "PLMN": core["plmn"], "DNN": core["dnn"]}})
            return {}, imsis
        return {"UE_IMSI_BASE": str(base), "UE_KEY": sim["key"], "UE_OPC": sim["opc"]}, imsis

    def _links(self) -> dict:
        try:
            with open(os.path.join(self.dir, "links.json")) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def _remember(self, o: dict) -> None:
        if not self.dir:
            return
        links = self._links()
        links[o["id"]] = {"at": self.clock(), "core": o["core"]["server"], "ran": o["ran"]["server"],
                          "stack": o["ran"]["stack"], **({"gnb_n3": o["gnb_n3"]} if o.get("gnb_n3") else {})}
        tmp = os.path.join(self.dir, ".links.json.tmp")
        with open(tmp, "w") as fh:
            json.dump(links, fh)
        os.replace(tmp, os.path.join(self.dir, "links.json"))
