# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
wizard.py — the one-click deploy's questions, asked in a terminal from the shared schema (questions.SCHEMA). Enter takes
the recommended answer every time. The user-plane mode is checked against this server the moment it is chosen: a mode
the server cannot run is said so, with the reason, and AF_PACKET is offered.
"""
from __future__ import annotations

import getpass

from deploy_agent import blueprint, questions, subscribers, upf_modes


def _ask_one(q: dict, ask, say):
    while True:
        if q["type"] == "choice" or q["type"] == "choice+text":
            say(f"\n{q['ask']}:")
            for i, o in enumerate(q["options"], 1):
                say(f"  {i}) {o['label']}")
            d = next((i for i, o in enumerate(q["options"], 1) if o["value"] == q["default"]), 1)
            raw = ask(f"Choose 1-{len(q['options'])}" + (" or type a name" if q["type"] == "choice+text" else "")
                      + f" [{d}]: ").strip() or str(d)
            val = q["options"][int(raw) - 1]["value"] if raw.isdigit() and 1 <= int(raw) <= len(q["options"]) else raw
        else:
            raw = ask(f"{q['ask']} [{q['default']}]: ").strip()
            val = raw or q["default"]
        err = questions.check(q["id"], val)
        if not err:
            return val
        say(f"  {err}")


def run(run_cmd, say=print, ask=input, secret=getpass.getpass) -> dict:
    """-> answers (the schema's ids, plus 'subscribers' as a spec for subscribers.expand)."""
    a = questions.defaults()
    say("TossiCore — a few questions. Press Enter to take the recommended answer.")
    a["plmn"] = _ask_one(questions.BY_ID["plmn"], ask, say)
    plmn = {"mcc": str(a["plmn"])[:3], "mnc": str(a["plmn"])[3:]}
    a["subscribers"] = subscribers.ask(blueprint.presets(), plmn, ask=ask, secret=secret, say=say)
    host = upf_modes.probe(run_cmd)
    while True:
        a["upf_mode"] = _ask_one(questions.BY_ID["upf_mode"], ask, say)
        r = upf_modes.check_mode(a["upf_mode"], host)
        say(f"  {r['summary']}")
        if r["verdict"] == "incompatible":
            say("  Choose another mode (AF_PACKET works on any server).")
            continue
        if r["ports"] and a["upf_mode"] != "af_packet":
            yes = ask(f"  The user plane will take {', '.join(r['ports'])} away from Linux. Is nothing else meant to use "
                      f"them? [y/N]: ").strip().lower()
            if yes not in ("y", "yes"):
                say("  Then choose the NICs yourself in a site file (upf.nic: name,name) or pick another mode.")
                continue
            a["upf_nic"] = ",".join(sorted({p.split(":")[0] for p in r["ports"]}))
        if "core_gateway" in (r.get("needs") or []):
            say(f"  The UPF takes {', '.join(r['ports'])} whole, so its core side sends to a router on that link.")
            a["core_gateway"] = _ask_one({**questions.BY_ID["core_gateway"], "default": ""}, ask, say)
            if not a["core_gateway"]:
                say("  A router address is needed for this mode — or choose another mode.")
                continue
        break
    a["ran"] = _ask_one(questions.BY_ID["ran"], ask, say)
    adv = ask("\nUse the recommended settings for the rest (TAC 1, DNN internet, pool 172.250.0.0/16, 5QI 9, ARP 6, "
              "1000/200 Mbit/s)? [Y/n]: ").strip().lower()
    if adv in ("n", "no"):
        for q in questions.SCHEMA:
            if q["group"] == "advanced":
                a[q["id"]] = _ask_one(q, ask, say)
    return a


def summary(a: dict) -> list[str]:
    sims = subscribers.expand(a.get("subscribers") or {})
    return [f"  PLMN {a['plmn']}, TAC {a['tac']}, DNN {a['dnn']}, phones get addresses from {a['ue_pool']}",
            f"  QoS 5QI {a['five_qi']}, ARP {a['arp']}, {a['ambr_dl_mbps']}/{a['ambr_ul_mbps']} Mbit/s per phone",
            f"  user plane: {a['upf_mode']}" + (f" on {a['upf_nic']}" if a.get("upf_nic") else ""),
            f"  {len(sims)} subscriber(s)" + (f": {sims[0]['imsi']} … {sims[-1]['imsi']}" if len(sims) > 1 else
                                              f": {sims[0]['imsi']}" if sims else ""),
            f"  RAN agents: {'yes' if a['ran'] == 'yes' else 'no'}"]
