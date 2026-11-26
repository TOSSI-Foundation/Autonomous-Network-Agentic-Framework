# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ran_layers.py — the TOSSI RAN layer agents (the RAN team's ran-agents service: PHY, MAC, RLC, PDCP, RRC, slice, RU,
healer, supervisor) as agents of this TossiANAF. Every EVERY_S the master reads their state from that service
(TOSSI_RAN_AGENTS_URL, with its token TOSSI_RAN_AGENTS_TOKEN) and keeps:
  - each one's facts in its own facts store, as every agent publishes them: the judge, the NMS Agents section and the
    incident registry see them like the CU and DU agents (an agent in error, or the service's kill switch, is a fault;
    the service not answering is "unknown", never "healthy");
  - each one's card in the Registry Center (org ran), so it is found by name. Its card names no skill: it is asked
    through its own service (the NMS RAN agents tab), never over A2A-T.
They change the RAN in their own service, whose gateway takes this master's repair lease before every change
(status_api: /api/v1/agents/lease), so they and the CU/DU agents never change the same thing at once.
Nothing runs when TOSSI_RAN_AGENTS_URL is not set.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request

from TossiANAF_core.model import fact

# where each layer agent sits under this TossiANAF's agents, from its own layer: the DU's layers under the DU agent, the
# CU's under the CU agent, the rest (RU, operations) under the RAN supervisor, which reports to the master and takes
# the CU and DU agents under it. A parent that does not run is skipped (the NMS shows the next one up).
LAYER_PARENT = {"phy": "du-agent", "mac": "du-agent", "rlc": "du-agent",
                "pdcp": "cu-agent", "sdap": "cu-agent", "rrc": "cu-agent"}
SUPERVISOR_LAYER = "all"
MASTER = "master"
URL = os.getenv("TOSSI_RAN_AGENTS_URL", "").rstrip("/")
TOKEN = os.getenv("TOSSI_RAN_AGENTS_TOKEN", "")
EVERY_S = int(os.getenv("TOSSIANAF_RAN_LAYERS_EVERY_S", "30"))
ORG = "ran"
# the bridge as the NMS shows it (its RAN agents tab): whether this master reaches their service and whether a RAN feeds
# them; never assumed: None until the first round
STATUS: dict = {"url": bool(URL), "answering": None, "watching": None, "killed": None, "at": 0.0}


def name_of(a: dict) -> str:
    return f"ran-{a.get('name')}-agent"


def watching(state: dict | None) -> bool:
    """Whether their service has a RAN to read: a cell it reports, or a gNB control link that is up. A gNB pod alone
    sends it nothing, so its agents watch nothing (live 2026-11-13: one test gNB with no link and 0 cells, and the
    Agents page showed nine RAN agents as "ok")."""
    s = state or {}
    return bool(s.get("cells")) or any(isinstance(x, dict) and x.get("up") for x in s.get("links") or [])


def _get(url: str, token: str, path: str, timeout: int) -> dict:
    req = urllib.request.Request(f"{url}{path}", headers={"Authorization": f"Bearer {token}"} if token else {})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def read(url: str = URL, token: str = TOKEN, timeout: int = 10) -> dict | None:
    """Their agents' state (GET /api/agents) and whether they have a RAN to read (GET /api/state, `watching`), or None
    when the service does not answer."""
    if not url:
        return None
    try:
        view = _get(url, token, "/api/agents", timeout)
        view["watching"] = watching(_get(url, token, "/api/state", timeout))
        return view
    except Exception:  # noqa: BLE001 — "unknown" below, never a guess
        return None


def supervisor_of(view: dict | None) -> str:
    return next((name_of(a) for a in (view or {}).get("agents") or [] if a.get("layer") == SUPERVISOR_LAYER), "")


def parents(a: dict, sup: str) -> list[str]:
    """Its parents, nearest first: ["du-agent", "ran-supervisor-agent", "master"]."""
    if a.get("layer") == SUPERVISOR_LAYER:
        return [MASTER]
    up = [x for x in (LAYER_PARENT.get(str(a.get("layer") or "")), sup) if x]
    return up + [MASTER]


def title_of(a: dict) -> str:
    t = str(a.get("title") or a.get("name") or "")
    return "RAN supervisor" if a.get("layer") == SUPERVISOR_LAYER else t


# what a layer agent found in its last run (its detectors' words) is a fault of the CU or DU in the master's picture,
# so TOSSI's agents and these see the same problem as one incident with one owner (operator 2026-11-14); kept while
# its last run is this recent; the numbers in a finding are left out of its id ("5 late UL packets" stays one incident)
FINDING_S = int(os.getenv("TOSSIANAF_RAN_FINDING_S", "900"))
_ELEMENT = {"pdcp": "the CU", "sdap": "the CU", "rrc": "the CU", "phy": "the DU", "mac": "the DU", "rlc": "the DU",
            "ru": "the DU (fronthaul)"}


def findings(a: dict, now: float) -> list[dict]:
    """The failing facts of one layer agent's last run: one per finding, owned by it, on its CU or DU."""
    import hashlib
    import re
    last = float(a.get("last_run") or 0)
    if a.get("layer") == SUPERVISOR_LAYER or not last or now - last > FINDING_S:
        return []
    n, where = name_of(a), _ELEMENT.get(str(a.get("layer") or ""), "the gNB")
    out = []
    for t in dict.fromkeys(str(x).strip() for x in a.get("last_triggers") or [] if str(x).strip()):
        key = hashlib.sha1(re.sub(r"\d+(\.\d+)?", "#", t).encode()).hexdigest()[:10]
        out.append(fact(f"{n}-finding:{key}", False, "ran", t[:300], source=f"{title_of(a)} (TOSSI RAN layer agent)",
                        scope=f"{where}: {str(a.get('layer') or '').upper()} layer"))
    return out[:8]


def published(view: dict | None, known: list[str], now: float) -> dict[str, dict]:
    """What the master keeps for each layer agent, in the shape every agent publishes its facts. With no answer from the
    service, the agents seen before stay listed with an unknown fact (the judge never reads that as healthy)."""
    out: dict[str, dict] = {}
    if view is None:
        for n in known:
            out[n] = {"agent": n, "org": ORG, "ts": now, "health": "unknown", "service_active": None,
                      "facts": [fact(f"{n}-running", None, "ran", "the TOSSI RAN layer agents service does not answer",
                                     source="TOSSI RAN layer agents", scope=URL or "ran-agents")], "kpis": {}}
        return out
    killed = bool(view.get("killed"))
    for a in view.get("agents") or []:
        n = name_of(a)
        status, err = str(a.get("status") or ""), str(a.get("error") or "")
        ok = not killed and status != "error" and not err
        why = ("the operator's kill switch stops every RAN layer agent" if killed else
               f"{a.get('title') or n}: {status or 'unknown'}" + (f" ({err[:200]})" if err else ""))
        out[n] = {"agent": n, "org": ORG, "ts": now, "health": "ok" if ok else "degraded", "service_active": True,
                  "layer": a.get("layer"), "grant": a.get("grant"), "title": title_of(a),
                  "role": str(a.get("description") or "").split(". ")[0][:200],
                  "parents": parents(a, supervisor_of(view)),
                  **({"adopts": ["cu-agent", "du-agent"]} if a.get("layer") == SUPERVISOR_LAYER else {}),
                  "facts": [fact(f"{n}-running", ok, "ran", why, source="TOSSI RAN layer agents",
                                 scope=f"{a.get('layer') or ''} layer of TOSSI RAN"),
                            *(findings(a, now) if ok else [])], "kpis": {}}
    return out


def snapshot(body: dict) -> dict:
    """What the NMS Agents page lists an agent from (status_api._kpis): one reading, whether it runs, with its place in
    the hierarchy and its own title and role."""
    f = (body.get("facts") or [{}])[0]
    ok = f.get("ok")
    return {"kpis": {"running": {"value": None if ok is None else (1.0 if ok else 0.0), "healthy": ok,
                                 "detail": str(f.get("evidence") or "")}},
            "service_active": body.get("service_active"), "ts": body.get("ts"),
            **{k: body[k] for k in ("title", "role", "parents", "adopts", "layer", "org") if k in body}}


def card(a: dict, url: str = URL) -> dict:
    """Its Registry Center card: found by name; no skill, so nothing is routed to it over A2A-T."""
    return {"name": name_of(a), "version": "1.0.0", "provider": {"organization": ORG},
            "description": f"{title_of(a)} of TOSSI RAN (the RAN team's ran-agents service), under "
                           f"{(parents(a, '') + [''])[0]}: "
                           f"{(a.get('description') or '')[:300]} Asked through its own service (the NMS RAN agents "
                           "tab); its changes take the master's repair lease.",
            "defaultInputModes": ["application/json"], "defaultOutputModes": ["application/json"],
            "capabilities": {"streaming": False, "pushNotifications": False},
            "supportedInterfaces": [{"protocolBinding": "HTTP+JSON", "protocolVersion": "1.0.0", "url": url}],
            "skills": []}


def _register(c: dict) -> None:
    from common.registry_client import registry_auth_headers
    from master_agent.watcher import REGISTRY_URL
    req = urllib.request.Request(REGISTRY_URL + "/rest/v1/registry-center/agent-cards",
                                 json.dumps({"agentCards": [c]}).encode(),
                                 {"Content-Type": "application/json", **registry_auth_headers()})
    try:
        urllib.request.urlopen(req, timeout=10).close()
    except Exception:  # noqa: BLE001 — 409: already there; anything else: tried again next round
        pass


def _round(state: dict) -> None:
    from TossiANAF_core.registry_keep import card_present
    from master_agent import status_api
    view = read()
    now = time.time()
    STATUS.update(url=bool(URL), answering=view is not None, watching=(view or {}).get("watching") if view else None,
                  killed=bool((view or {}).get("killed")) if view else None, at=now)
    if view is not None and view.get("watching") is False:      # no RAN feeds them: not shown at all, never "ok"
        for n in state.get("known") or []:
            status_api._facts.pop(n, None)
            status_api._kpis.pop(n, None)
        state["known"] = []
        return
    for n, body in published(view, state.setdefault("known", []), now).items():
        status_api._facts[n] = body
        status_api._kpis[n] = {**(status_api._kpis.get(n) or {}), **snapshot(body)}
        if n not in state["known"]:
            state["known"].append(n)
    if view:
        for a in view.get("agents") or []:
            n = name_of(a)
            last = state.setdefault("cards", {}).get(n, 0)
            if not last or now - last > 300 and card_present(ORG, n) is False:
                _register(card(a))
                state["cards"][n] = now


def start() -> None:
    """The bridge, when the TOSSI RAN layer agents are connected (TOSSI_RAN_AGENTS_URL); otherwise nothing."""
    if not URL:
        return

    def loop() -> None:
        state: dict = {}
        print(f"[master] TOSSI RAN layer agents at {URL}: their state every {EVERY_S}s", flush=True)
        while True:
            try:
                _round(state)
            except Exception as e:  # noqa: BLE001 — the next round tries again
                print(f"[master] TOSSI RAN layer agents: {type(e).__name__}: {e}", flush=True)
            time.sleep(EVERY_S)
    threading.Thread(target=loop, daemon=True, name="ran-layers").start()
