# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
questions.py — everything a TossiCore deploy asks, as ONE schema the CLI wizard and the NMS both render. Every question
has a recommended answer: pressing Enter through all of them (or "use the recommended settings") deploys a working core.
Only three are asked up front — PLMN, subscribers, UPF mode; the rest sit behind "advanced settings".

answers -> blueprint overrides (apply_answers) and subscriber list (subscribers.expand) — validated, with plain reasons.
"""
from __future__ import annotations

import ipaddress
import re

MAX_SUBSCRIBERS = 5000
MAX_CUSTOM = 5

# 5QI values a default (non-GBR) data bearer can use (TS 23.501 table 5.7.4-1)
FIVE_QI = {5: "IMS signalling", 6: "video, TCP (buffered)", 7: "voice, video (live), gaming", 8: "video, TCP (premium)",
           9: "default internet (best effort)"}

SCHEMA = [
    {"id": "plmn", "group": "basic", "ask": "Network code (PLMN: MCC + MNC)", "default": "00101",
     "help": "5 or 6 digits. 00101 is the test network every lab SIM uses.", "type": "digits", "len": [5, 6]},
    {"id": "subscribers", "group": "basic", "ask": "Subscribers (SIMs allowed on this network)", "type": "subscribers",
     "default": {"blocks": [], "custom": [], "preset": None},
     "help": "A block of SIMs (first IMSI + K + OPc + how many, up to 5000 — the IMSI's last digits count up), up to 5 "
             "SIMs with their own keys, the TossiCore test SIM, or none (add them later in the NMS)."},
    {"id": "upf_type", "group": "basic", "ask": "User plane", "default": "bess", "type": "choice",
     "options": [{"value": "bess", "label": "BESS UPF — four packet-I/O modes"},
                 {"value": "eupf", "label": "eUPF — eBPF/XDP user plane in the kernel"}],
     "help": "Which user-plane function TossiCore runs. The mode below is checked on the server before anything is "
             "installed."},
    {"id": "upf_mode", "group": "basic", "ask": "User-plane mode", "default": "af_packet", "type": "choice",
     "options": [{"value": "af_packet", "label": "AF_PACKET — works on any server (recommended); eUPF: generic XDP"},
                 {"value": "af_xdp", "label": "AF_XDP — faster; needs two spare NICs with native XDP"},
                 {"value": "dpdk", "label": "DPDK — fastest; needs a spare NIC, IOMMU, vfio-pci, hugepages (BESS)"},
                 {"value": "cndp", "label": "CNDP — AF_XDP with hugepages; needs two XDP-capable NICs (BESS)"}],
     "help": "BESS: all four. eUPF: AF_XDP (native XDP) or AF_PACKET (generic XDP, any NIC)."},
    {"id": "ran", "group": "basic", "ask": "Will you connect a RAN (CU / DU) to this core?", "default": "no",
     "type": "choice", "options": [{"value": "no", "label": "No — core only"},
                                   {"value": "yes", "label": "Yes — also install the CU and DU agents that manage it"}]},
    {"id": "core_gateway", "group": "when-needed", "ask": "Router on the core NIC's link (the UPF's N6 next hop)",
     "default": "", "type": "ipv4",
     "help": "Only asked when the UPF takes whole NICs: its core port then sends to a router on that link."},
    {"id": "tac", "group": "advanced", "ask": "Tracking area code (TAC)", "default": 1, "type": "int", "range": [1, 16777215]},
    {"id": "dnn", "group": "advanced", "ask": "Data network (DNN / APN)", "default": "internet", "type": "choice+text",
     "options": [{"value": "internet", "label": "internet — phone data (recommended)"},
                 {"value": "ims", "label": "ims — voice over 5G (needs an IMS core)"}]},
    {"id": "ue_pool", "group": "advanced", "ask": "Address pool for phones", "default": "172.250.0.0/16", "type": "cidr"},
    {"id": "five_qi", "group": "advanced", "ask": "Default QoS class (5QI)", "default": 9, "type": "choice",
     "options": [{"value": k, "label": f"{k} — {v}"} for k, v in FIVE_QI.items()]},
    {"id": "arp", "group": "advanced", "ask": "Priority (ARP, 1 = highest)", "default": 6, "type": "int", "range": [1, 15]},
    {"id": "ambr_dl_mbps", "group": "advanced", "ask": "Maximum download per phone (Mbit/s)", "default": 1000,
     "type": "int", "range": [1, 100000]},
    {"id": "ambr_ul_mbps", "group": "advanced", "ask": "Maximum upload per phone (Mbit/s)", "default": 200,
     "type": "int", "range": [1, 100000]},
    {"id": "dnns", "group": "advanced", "ask": "Data networks (DNNs / APNs)", "default": [], "type": "dnns",
     "help": "Several data networks, each with its own address pool and QoS (dnn, ue_pool, five_qi, arp, ambr_dl_mbps, "
             "ambr_ul_mbps); every SIM gets every one. Empty: the one data network above."},
    {"id": "pcscf", "group": "when-needed", "ask": "P-CSCF address (the IMS core's entry point)", "default": "",
     "type": "ipv4", "help": "Only with the ims data network: phones are told this address for voice. Empty: this "
                            "server (where the core runs)."},
    # Q176 (operator 2026-11-30): our IMS is Kamailio (P/I/S-CSCF) + SETU, the bridge to the core. SETU is the core's SMSF
    # (SMS over NAS): the AMF sends SMS to it on port 29540. It usually runs with the P-CSCF; another server: its address here.
    # Q177: our IMS itself (Kamailio P/I/S-CSCF + SETU + rtpengine), deployed with the core on its server; optional
    {"id": "ims_stack", "group": "when-needed", "ask": "Deploy our IMS (Kamailio + SETU) with the core?", "default": "no",
     "type": "choice", "options": [{"value": "no", "label": "No - another IMS, or none"},
                                   {"value": "yes", "label": "Yes - our IMS on this server (needs the ims data network)"}]},
    # Q241: TossiCore MCX with the core, as the End-to-End deploy offers it; absent = left as it is (the MCX page owns it)
    {"id": "mcx", "group": "when-needed", "ask": "Turn on TossiCore MCX (push-to-talk, messages, video) with the core?",
     "default": "no", "type": "choice", "options": [{"value": "no", "label": "No"}, {"value": "yes", "label": "Yes"}]},
    {"id": "setu", "group": "when-needed", "ask": "SETU address (our IMS bridge: SMS for phones)", "default": "",
     "type": "ipv4", "help": "Only with the ims data network and our IMS (Kamailio + SETU): the core sends SMS to SETU "
                            "here. Empty: the P-CSCF's server."},
]
MAX_DNNS = 5
BY_ID = {q["id"]: q for q in SCHEMA}


def defaults() -> dict:
    return {q["id"]: q["default"] for q in SCHEMA}


def check(qid: str, value) -> str:
    """'' when `value` is a valid answer to question `qid`, else why not (plain words)."""
    q = BY_ID[qid]
    t = q["type"]
    if t == "digits":
        s = str(value)
        return "" if re.fullmatch(r"\d+", s) and len(s) in q["len"] else f"{q['ask']}: {q['help']}"
    if t == "int":
        try:
            v = int(value)
        except (TypeError, ValueError):
            return f"{q['ask']}: a whole number"
        lo, hi = q["range"]
        return "" if lo <= v <= hi else f"{q['ask']}: between {lo} and {hi}"
    if t == "cidr":
        try:
            n = ipaddress.ip_network(str(value), strict=False)
        except ValueError:
            return f"{q['ask']}: a network like 172.250.0.0/16"
        return "" if n.version == 4 and n.prefixlen <= 24 else f"{q['ask']}: an IPv4 network of /24 or larger"
    if t == "ipv4":
        if value in ("", None):
            return ""
        try:
            ipaddress.IPv4Address(str(value))
            return ""
        except ValueError:
            return f"{q['ask']}: an IPv4 address like 10.0.50.1"
    if t == "dnns":
        return _dnns_problem(value)
    if t == "choice":
        return "" if value in [o["value"] for o in q["options"]] else \
            f"{q['ask']}: one of {', '.join(str(o['value']) for o in q['options'])}"
    if t == "choice+text":
        return "" if re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,62}", str(value)) else f"{q['ask']}: letters, digits, dots, dashes"
    return ""


def _dnns_problem(value) -> str:
    """'' when `value` is a valid list of data networks (see the dnns question), else why not."""
    if value in (None, ""):
        return ""
    if not isinstance(value, list) or len(value) > MAX_DNNS:
        return f"Data networks: a list of at most {MAX_DNNS}"
    names, nets = set(), []
    for i, d in enumerate(value, 1):
        if not isinstance(d, dict):
            return f"Data network {i}: {{dnn, ue_pool, five_qi, arp, ambr_dl_mbps, ambr_ul_mbps}}"
        name = str(d.get("dnn") or "")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,62}", name):
            return f"Data network {i}: its name (DNN) is letters, digits, dots and dashes, like internet or ims"
        if name in names:
            return f"Data network {name}: listed twice"
        names.add(name)
        for qid, key in (("ue_pool", "ue_pool"), ("five_qi", "five_qi"), ("arp", "arp"),
                         ("ambr_dl_mbps", "ambr_dl_mbps"), ("ambr_ul_mbps", "ambr_ul_mbps")):
            if key in d and (e := check(qid, d[key])):
                return f"Data network {name}: {e}"
        net = ipaddress.ip_network(str(d.get("ue_pool") or BY_ID["ue_pool"]["default"]), strict=False)
        clash = next((m for m in nets if m[1].overlaps(net)), None)
        if clash:
            return f"Data networks {clash[0]} and {name}: their address pools overlap"
        nets.append((name, net))
    return ""


def dnns_of(a: dict) -> list[dict]:
    """Every data network of these answers: the dnns list, else the one data network of the single questions."""
    one = {"dnn": a["dnn"], "ue_pool": a["ue_pool"], "five_qi": a["five_qi"], "arp": a["arp"],
           "ambr_dl_mbps": a["ambr_dl_mbps"], "ambr_ul_mbps": a["ambr_ul_mbps"]}
    out = []
    for d in a.get("dnns") or [one]:
        x = {**one, **{k: v for k, v in d.items() if v not in (None, "")}} if d is not one else one
        out.append({"dnn": str(x["dnn"]), "ue_pool": str(ipaddress.ip_network(str(x["ue_pool"]), strict=False)),
                    "qos": {"five_qi": int(x["five_qi"]), "arp": int(x["arp"]),
                            "downlink_mbps": int(x["ambr_dl_mbps"]), "uplink_mbps": int(x["ambr_ul_mbps"])}})
    return out


def validate(answers: dict) -> list[str]:
    """Every problem with a full set of answers (subscribers included), in plain words."""
    from deploy_agent import subscribers
    errs = [e for qid in BY_ID if qid != "subscribers" and (e := check(qid, answers.get(qid, BY_ID[qid]["default"])))]
    plmn = str(answers.get("plmn", BY_ID["plmn"]["default"]))
    if not check("plmn", plmn):
        errs += subscribers.problems(answers.get("subscribers") or {}, plmn)
    if answers.get("ims_stack") == "yes" and not any(d["dnn"] == "ims" for d in _dnn_names(answers)):
        errs.append("Our IMS needs the ims data network: add ims to the data networks")
    return errs


def _dnn_names(answers: dict) -> list[dict]:
    """[{dnn}] of the answers (the dnns list, else the one data network), without checking anything else"""
    return [d for d in (answers.get("dnns") or [{"dnn": answers.get("dnn", BY_ID["dnn"]["default"])}]) if isinstance(d, dict)]


def apply_answers(bp: dict, answers: dict) -> dict:
    """The blueprint with the answers in it (defaults where not answered)."""
    a = {**defaults(), **{k: v for k, v in (answers or {}).items() if v not in (None, "")}}
    plmn = str(a["plmn"])
    n = bp.setdefault("network", {})
    n["plmn"] = {"mcc": plmn[:3], "mnc": plmn[3:]}
    n.setdefault("gnb", {})["tac"] = int(a["tac"])
    # every data network (the first is "the" data network of the single-network paths: device group name, report)
    n["dnns"] = dnns_of(a)
    first = n["dnns"][0]
    n["dnn"], n["ue_pool"] = first["dnn"], first["ue_pool"]
    n.setdefault("qos", {}).update(first["qos"])
    # ims: the SMF tells phones where the P-CSCF is — the one named, else this server ("host": the release resolves it)
    n["pcscf"] = str(a.get("pcscf") or ("host" if any(d["dnn"] == "ims" for d in n["dnns"]) else ""))
    n["setu"] = str(a.get("setu") or "") if n["pcscf"] else ""          # SETU's SMSF; "" = with the P-CSCF
    bp.setdefault("ims", {})["enabled"] = a.get("ims_stack") == "yes"   # our IMS on this server (Q177)
    if a.get("mcx") == "yes":                                           # Q241: MCX with the core (never turned off here)
        bp.setdefault("mcx", {})["enabled"] = True
    bp.setdefault("upf", {})["mode"] = str(a["upf_mode"])
    if a.get("upf_type"):
        bp["upf"]["type"] = str(a["upf_type"])
    bp.setdefault("agents", {})["ran"] = a["ran"] == "yes"
    if a.get("upf_nic"):
        bp["upf"]["nic"] = str(a["upf_nic"])
    if a.get("core_gateway"):
        bp["upf"]["core_gateway"] = str(a["core_gateway"])
    return bp
