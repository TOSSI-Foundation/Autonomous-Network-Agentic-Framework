# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
report.py — every deploy run goes to the master agent's activity feed, like every other agent's actions: what was
deployed (release, UPF mode and NIC, PLMN, slice, namespace, fingerprint) and how each step ended — the context the
agents diagnose with ("this core was deployed 2 h ago with UPF on eno2, af_packet"). Never a subscriber key.
Best-effort: no master (ACTION_REPORT_URL unset or down) never stops a deploy.
"""
from __future__ import annotations

import json
import os
import urllib.request

AGENT = os.getenv("AGENT_NAME", "deploy-agent")


def _upf_type(u: dict) -> str:
    from deploy_agent import blueprint
    return blueprint.upf_type(u)


def summary(bp: dict, fp: str, where: str) -> dict:
    n, u = bp.get("network") or {}, bp.get("upf") or {}
    return {"server": where, "release": (bp.get("release") or {}).get("version"), "fingerprint": fp,
            "namespace": bp.get("namespace"), "upf_type": _upf_type(u), "upf_mode": u.get("mode"), "upf_nic": u.get("nic"),
            "upf_ports": u.get("ports"), "upf_fallback": u.get("fallback"),     # {wanted, why}: the mode it could not run
            "plmn": f"{n.get('plmn', {}).get('mcc')}/{n.get('plmn', {}).get('mnc')}",
            "slice": {k: (n.get("slice") or {}).get(k) for k in ("name", "sst", "sd")}, "dnn": n.get("dnn"),
            "ue_pool": n.get("ue_pool"),
            # the DNS servers the SMF hands every UE: reachable through any session, the RAN's keep-alive ping target
            "dns": [str(x) for x in n.get("dns") or []],
            # every data network set up end to end: the agents serve only these (an NMS pool alone is not a service)
            "dnns": [{"dnn": d.get("dnn"), "ue_pool": d.get("ue_pool")} for d in n.get("dnns") or []
                     if isinstance(d, dict) and d.get("dnn")]}


def deployed(server: str, stack: str, on: bool, this_host: bool = False) -> str:
    """Tell the master a stack was deployed on (or removed from) a server: it then watches it there and the fleet
    binds that stack's agents (or stops them). this_host: the TossiANAF host itself (the master knows it by its own id,
    not by the deploy agent's "host"). -> "" when the master took it, else why not (the deploy goes on: it is said)."""
    base = os.getenv("TOSSIANAF_MASTER_URL", "http://127.0.0.1:30890").rstrip("/")
    token = os.getenv("AGENT_TOKEN", "")
    body = {"server": "" if this_host else server, "stack": stack, "deployed": on, "self": this_host}
    try:
        req = urllib.request.Request(f"{base}/api/v1/agents/servers/deployed", json.dumps(body).encode(),
                                     {"Content-Type": "application/json",
                                      **({"Authorization": f"Bearer {token}"} if token else {})})
        with urllib.request.urlopen(req, timeout=5) as r:
            out = json.loads(r.read() or b"{}")
        return "" if out.get("ok") else str(out.get("error") or "refused")
    except Exception as e:  # noqa: BLE001
        return f"the agents' master did not answer ({type(e).__name__})"


def post(kind: str, detail: str, extra: dict) -> None:
    url = os.getenv("ACTION_REPORT_URL", "")
    if not url:
        return
    token = os.getenv("AGENT_TOKEN", "")
    try:
        req = urllib.request.Request(url, json.dumps({"kind": kind, "agent": AGENT, "detail": detail, **extra}).encode(),
                                     {"Content-Type": "application/json",
                                      **({"Authorization": f"Bearer {token}"} if token else {})})
        urllib.request.urlopen(req, timeout=5).close()
    except Exception:  # noqa: BLE001 — the master being down never stops a deploy
        pass
