# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
smo_bridge.py — the TOSSI SMO ops agent (the SMO team's host service) as an agent of this TossiANAF, the way ran_layers.py
brings in the RAN team's agents (live 2026-11-20: the ops agent ran, took the master's lease and used the AI Gateway, yet
the MDO, the incidents and the Agent Registry never saw it).

Every EVERY_S the master reads the ops agent's status and open incidents (TOSSI_SMO_OPS_URL, its token
TOSSI_SMO_OPS_TOKEN) and keeps, under the agent name "smo-ops-agent" (the SMO domain):
  - whether the agent answers (not answering is "unknown", never "healthy");
  - with an SMO installed: the SMO deployment's phase (healthy / partial / failing) and one failing fact per open
    incident, named smo:<namespace>/<kind>/<workload> — the same object name its repairs lease from this master;
  - with no SMO installed: one "n/a" fact that says so (nothing to watch is neither healthy nor a fault);
  - its card in the Registry Center (org smo), found by name; asked through its own service, never over A2A-T.
It changes the SMO in its own service, after taking this master's lease. Nothing runs when TOSSI_SMO_OPS_URL is not set.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request

from TossiANAF_core.model import fact

AGENT = "smo-ops-agent"
ORG = "smo"
URL = os.getenv("TOSSI_SMO_OPS_URL", "").rstrip("/")
TOKEN = os.getenv("TOSSI_SMO_OPS_TOKEN", "")
EVERY_S = int(os.getenv("TOSSIANAF_SMO_BRIDGE_EVERY_S", "30"))
SOURCE = "TOSSI SMO ops agent"
# the deployment phases the SMO deploy agent reports (the ops agent's gate shows them): which are a working SMO
_OK_PHASES = ("healthy", "degraded")          # degraded = up with known problems the operator chose to keep
_BAD_PHASES = ("partial", "failing")
STATUS: dict = {"url": bool(URL), "answering": None, "installed": None, "at": 0.0}


def _get(path: str, url: str, token: str, timeout: int) -> object:
    req = urllib.request.Request(url + "/api/smo-ops" + path, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def read(url: str = URL, token: str = TOKEN, timeout: int = 10) -> dict | None:
    """{status, incidents} from the ops agent, or None when it does not answer."""
    if not url:
        return None
    try:
        return {"status": _get("/status", url, token, timeout), "incidents": _get("/incidents", url, token, timeout)}
    except Exception:  # noqa: BLE001 — "does not answer", never a guess
        return None


def object_of(inc: dict) -> str:
    """The incident's object as the ops agent names it when it takes the master's lease."""
    return f"smo:{inc.get('namespace') or ''}/{inc.get('kind') or ''}/{inc.get('workload') or ''}"


def published(view: dict | None, now: float, scope: str = URL) -> dict:
    """The ops agent's facts, in the shape every agent publishes them."""
    scope = scope or "smo-ops-agent"
    if view is None:
        facts = [fact(f"{AGENT}-running", None, ORG, "the SMO ops agent does not answer", source=SOURCE, scope=scope)]
        return {"agent": AGENT, "org": ORG, "ts": now, "health": "unknown", "service_active": None, "facts": facts,
                "kpis": {}}
    st = view.get("status") or {}
    gate = st.get("gate") or {}
    phase = str(gate.get("deploy_phase") or "")
    err = str(st.get("error") or "")
    gov = st.get("governance") or {}
    running = fact(f"{AGENT}-running", not err, ORG,
                   f"autonomy {gov.get('autonomy') or '?'}" + (" · kill switch on" if gov.get("frozen") else "")
                   + (f" · {err[:200]}" if err else ""), source=SOURCE, scope=scope)
    facts = [running]
    if not phase or phase == "idle":
        facts.append(fact("smo-deployment", None, ORG, "", source=SOURCE, scope=scope,
                          na="no SMO is installed: deploy it from the NMS (TOSSI SMO, Deploy)"))
    else:
        ok = True if phase in _OK_PHASES else False if phase in _BAD_PHASES else None
        facts.append(fact("smo-deployment", ok, ORG, f"the SMO deployment is {phase}"
                          + (f" — {gate.get('why')}" if gate.get("why") and ok is not True else ""),
                          source=SOURCE, scope=scope))
        for inc in view.get("incidents") or []:
            if inc.get("status") == "held":
                continue                           # the operator chose to leave it: not a fault to chase
            facts.append(fact(object_of(inc), False, ORG,
                              f"{inc.get('cause') or 'problem'} on {inc.get('kind')} {inc.get('workload')} in "
                              f"{inc.get('namespace')}" + (f": {str(inc.get('detail'))[:200]}" if inc.get("detail") else "")
                              + f" (SMO ops agent incident {inc.get('id')}, {inc.get('status')})",
                              source=SOURCE, scope=f"{inc.get('namespace')}/{inc.get('workload')}"))
    health = "ok" if all(f["status"] in ("ok", "n/a") for f in facts) else "degraded"
    return {"agent": AGENT, "org": ORG, "ts": now, "health": health, "service_active": True, "facts": facts,
            "kpis": {}, "title": "SMO Ops Agent", "role": "watches and fixes the SMO (O-RAN SC Non-RT RIC and ONAP)"}


def card(url: str = URL) -> dict:
    return {"name": AGENT, "version": "1.0.0", "provider": {"organization": ORG},
            "description": "SMO Ops Agent of TOSSI SMO (the SMO team's host service): watches the SMO's namespaces "
                           "(onap, nonrtric, smo), lets the model debug a problem and fixes it as its autonomy level "
                           "allows. Asked through its own service (the NMS SMO Ops page); its changes take the master's "
                           "repair lease and its model calls go through the AI Gateway.",
            "defaultInputModes": ["application/json"], "defaultOutputModes": ["application/json"],
            "capabilities": {"streaming": False, "pushNotifications": False},
            "supportedInterfaces": [{"protocolBinding": "HTTP+JSON", "protocolVersion": "1.0.0", "url": url}],
            "skills": []}


def _round(state: dict) -> None:
    from TossiANAF_core.registry_keep import card_present
    from master_agent import ran_layers, status_api
    view = read()
    now = time.time()
    phase = str(((view or {}).get("status") or {}).get("gate", {}).get("deploy_phase") or "")
    STATUS.update(url=bool(URL), answering=view is not None, installed=bool(phase and phase != "idle") if view else None,
                  at=now)
    if view is None and not state.get("seen"):
        return                                     # never answered yet: nothing to say about an agent never seen
    state["seen"] = True
    body = published(view, now)
    status_api._facts[AGENT] = body
    status_api._kpis[AGENT] = {**(status_api._kpis.get(AGENT) or {}), **ran_layers.snapshot(body)}
    if view is not None:
        last = state.get("card", 0)
        if not last or now - last > 300 and card_present(ORG, AGENT) is False:
            ran_layers._register(card())
            state["card"] = now


def start() -> None:
    """The bridge, when the SMO ops agent is connected (TOSSI_SMO_OPS_URL); otherwise nothing."""
    if not URL:
        return

    def loop() -> None:
        state: dict = {}
        print(f"[master] TOSSI SMO ops agent at {URL}: its state every {EVERY_S}s", flush=True)
        while True:
            try:
                _round(state)
            except Exception as e:  # noqa: BLE001 — a bad round never stops the bridge
                print(f"[master] SMO bridge round failed: {type(e).__name__}: {e}", flush=True)
            time.sleep(EVERY_S)
    threading.Thread(target=loop, name="smo-bridge", daemon=True).start()
