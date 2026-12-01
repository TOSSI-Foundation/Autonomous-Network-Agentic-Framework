# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What a deploy of one RAN needs, found against needed. Changes nothing. A blocker stops the deploy before it touches anything."""
from __future__ import annotations

import json

from . import diagnose as dg
from . import hops
from .config import Config


def _c(id_: str, title: str, state: str, found: str, expected: str, fix: str = "") -> dict:
    return {"id": id_, "title": title, "state": state, "found": found, "expected": expected, "fix": fix}


def run(cfg: Config, w, ran: dict, all_rans: list[dict]) -> dict:
    checks: list[dict] = []

    # the RAN's cluster: reachable, and the account may do its work
    rc, out = w.kubectl(ran, "get deployments -o name", timeout=30)
    if rc != 0:
        checks.append(_c("cluster", "The RAN's cluster", "problem", dg.short(out, 160), f"reachable, namespace {cfg.namespace} usable",
                         "Check the RAN's kubeconfig, the API server's address, and that the namespace exists (the onboarding script makes it)."))
    else:
        checks.append(_c("cluster", "The RAN's cluster", "ok", f"reachable, namespace {cfg.namespace} usable", "reachable"))
        missing = []
        for verb, res in (("create", "deployments.apps"), ("create", "services"), ("get", "pods/proxy"), ("get", "pods/log"), ("delete", "deployments.apps")):
            r2, o2 = w.kubectl(ran, f"auth can-i {verb} {res}", timeout=20)
            if o2.strip().lower().split("\n")[-1] != "yes":
                missing.append(f"{verb} {res}")
        checks.append(_c("rbac", "The agent's permissions on that cluster", "problem" if missing else "ok",
                         ("missing: " + ", ".join(missing)) if missing else "all it needs", "create deployments and services, read pods, their log and proxy",
                         "Onboard the RAN again with the onboarding script: it grants exactly these." if missing else ""))

    # the gNB: this is what "the RAN is running" means
    res = w.gnb(ran["ws_host"], ran["ws_port"])
    where = f"{ran['ws_host']}:{ran['ws_port']}"
    if res["ok"]:
        checks.append(_c("gnb", "The gNB is running", "ok", f"{where} sends metrics", "the gNB answers on its remote-control WebSocket and sends metrics"))
    else:
        d = dg.gnb_ws(res)
        checks.append(_c("gnb", "The gNB is running", "problem", f"{where}: {res.get('reason')}", "the gNB answers on its remote-control WebSocket and sends metrics", d["fix"]))

    # the SMO's side
    st, text = w.http("GET", f"{cfg.sdnc_url}{hops.TOPO}", cfg.sdnc_user, cfg.sdnc_password, timeout=20)
    if st == 200:
        checks.append(_c("sdnc", "SDNC (RESTCONF)", "ok", "answers, the agent's login works", "answers"))
    else:
        d = dg.mount(st, None, text) if st in (0, 401) else {"fix": "Check SDNC (the SMO deploy agent shows it)."}
        checks.append(_c("sdnc", "SDNC (RESTCONF)", "problem", f"{st or 'no answer'} {dg.short(text, 100)}", "answers, the agent's login works", d["fix"]))
    if not (ran.get("ves_host") or cfg.ves_host):
        checks.append(_c("ves", "The VES collector's address", "problem", "not set", "an address of this server that the RAN's cluster can route to",
                         "Set TOSSI_O1_VES_HOST (this server's LAN address) in the agent's environment."))
    else:
        host = ran.get("ves_host") or cfg.ves_host
        s2, t2 = w.http("GET", f"{cfg.ves_scheme}://{host}:{ran.get('ves_port') or cfg.ves_port}/eventListener/v7", timeout=10)
        ok = s2 in (200, 400, 401, 405)
        checks.append(_c("ves", "The VES collector", "ok" if ok else "warn", f"{host}: answers {s2}" if s2 else f"{host}: {dg.short(t2, 100)}",
                         "answers",
                         "" if ok else "Check the collector's NodePort and the scheme; the RAN's cluster must also reach it (the adapter reports that)."))

    # the ports
    clash = [r["name"] for r in all_rans if r["name"] != ran["name"] and r.get("netconf_node_port") == ran["netconf_node_port"]]
    port_ok = 30000 <= ran["netconf_node_port"] <= 32767 and not clash
    checks.append(_c("port", "The NETCONF NodePort", "ok" if port_ok else "problem", str(ran["netconf_node_port"]) + (f" (also used by {', '.join(clash)})" if clash else ""),
                     "30000-32767 and not used by another RAN", "Choose another port." if not port_ok else ""))

    # images: named and pinned (a pull problem is explained by the deploy when it happens)
    checks.append(_c("images", "The images", "ok", f"{cfg.netconf_image.rsplit('/', 1)[-1]}, {cfg.adapter_image.rsplit('/', 1)[-1]}", "pinned by the release"))

    blockers = [c for c in checks if c["state"] == "problem"]
    return {"ok": not blockers, "blockers": [c["id"] for c in blockers], "checks": checks}
