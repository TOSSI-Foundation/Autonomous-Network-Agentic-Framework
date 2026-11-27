# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
domain_agents.py — the agents that run on servers, not in the agents' namespace (the SMO, Near-RT RIC, O1 and RAN deploy
agents, the SMO ops agent ...), in the registry through this master (the MDO). They cannot reach the registry inside the
cluster, so each one introduces itself here about once a minute; the master keeps every live one in the registry as an
agent card, with its domain and role, and puts them back after a registry restart (the registry holds cards in memory).

  announce(body)  an agent introduces itself: {name, domain, role, url, server, skills: [{id, name, description}]}
  listing()       the agents seen, each with how long ago (the NMS Agents page)
  cards()         the A2A cards of the live ones (seen within TTL_S)
  keep_loop()     every KEEP_S: every live card upserted into the registry (create, then full replace)
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.request

from TossiANAF_core.names import NS

TTL_S = int(os.getenv("TOSSIANAF_DOMAIN_AGENT_TTL_S", "180"))
KEEP_S = int(os.getenv("TOSSIANAF_DOMAIN_AGENT_KEEP_S", "60"))
DOMAINS = ("core", "ran", "smo", "ric", "o1", "infra", "platform")
ROLES = ("MAO", "worker")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
_seen: dict[str, dict] = {}
_lock = threading.Lock()


def announce(body: dict, now: float | None = None) -> dict:
    """Keep one agent's self-description. -> {ok} or {ok: False, error} (nothing kept)."""
    name, domain, role = str(body.get("name") or ""), str(body.get("domain") or ""), str(body.get("role") or "worker")
    url, server = str(body.get("url") or ""), str(body.get("server") or "")
    if not NAME.fullmatch(name):
        return {"ok": False, "error": "name: lower-case letters, digits and dashes"}
    if domain not in DOMAINS:
        return {"ok": False, "error": f"domain: one of {', '.join(DOMAINS)}"}
    if role not in ROLES:
        return {"ok": False, "error": f"role: one of {', '.join(ROLES)}"}
    if not re.fullmatch(r"https?://\S{1,200}", url):
        return {"ok": False, "error": "url: the agent's own API address (http or https)"}
    skills = []
    for s in (body.get("skills") or [])[:50]:
        if isinstance(s, dict) and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,62}", str(s.get("id") or "")):
            skills.append({"id": s["id"], "name": str(s.get("name") or s["id"])[:80],
                           "description": str(s.get("description") or "")[:400], "tags": [domain]})
    with _lock:
        _seen[name] = {"name": name, "domain": domain, "role": role, "url": url, "server": server[:120],
                       "description": str(body.get("description") or "")[:400], "skills": skills,
                       "seen": now if now is not None else time.time()}
    return {"ok": True}


def listing(now: float | None = None) -> list[dict]:
    now = now if now is not None else time.time()
    with _lock:
        return [{**{k: v for k, v in a.items() if k != "seen"}, "seen_s": int(now - a["seen"]), "live": now - a["seen"] <= TTL_S}
                for a in sorted(_seen.values(), key=lambda a: (a["domain"], a["name"]))]


def card(a: dict) -> dict:
    """The agent's A2A card, in the shape the master's own card has (watcher._self_card)."""
    role = "domain orchestrator (MAO)" if a["role"] == "MAO" else "agent"
    return {"name": a["name"],
            "description": a["description"] or f"TOSSI {a['domain'].upper()} {role} on {a['server'] or 'a server'}",
            "version": "1.0.0", "provider": {"organization": a["domain"]},
            "defaultInputModes": ["application/json"], "defaultOutputModes": ["application/json"],
            "capabilities": {"streaming": False, "pushNotifications": False},
            "supportedInterfaces": [{"protocolBinding": "HTTP+JSON", "protocolVersion": "1.0.0", "url": a["url"]}],
            "skills": a["skills"] or [{"id": "status", "name": "Status", "description": "What it runs and how it is", "tags": [a["domain"]]}]}


def cards(now: float | None = None) -> list[tuple[str, str, dict]]:
    """(org, name, card) of every live agent: the org is its domain (the registry groups by managed system)."""
    return [(a["domain"], a["name"], card({**a, "description": a.get("description", "")})) for a in listing(now) if a["live"]]


def _upsert(base: str, org: str, name: str, c: dict, headers: dict) -> None:
    body = json.dumps({"agentCards": [c]}).encode()
    for method, url in (("POST", f"{base}/rest/v1/registry-center/agent-cards"),
                        ("PUT", f"{base}/rest/v1/registry-center/agent-cards/{org}/{name}")):
        try:
            urllib.request.urlopen(urllib.request.Request(url, body, {"Content-Type": "application/json", **headers}, method=method),
                                   timeout=10).close()
        except Exception:  # noqa: BLE001 - a 409 on create is the normal case; the PUT then replaces it
            pass


def keep_loop(sleep=time.sleep) -> None:
    try:
        from common.registry_client import registry_auth_headers
    except Exception:  # noqa: BLE001 - its HTTP library missing: the cards still go, without the registry token
        registry_auth_headers = dict
    base = (f"http://{os.getenv('REGISTRY_CENTER_HOST', f'tossi-anaf-registry.{NS}')}"
            f":{os.getenv('REGISTRY_CENTER_PORT', '5000')}")
    while True:
        try:
            for org, name, c in cards():
                _upsert(base, org, name, c, registry_auth_headers())
        except Exception as e:  # noqa: BLE001 - keeping cards never stops the master
            print(f"[domain-agents] {e}")
        sleep(KEEP_S)


def start() -> None:
    threading.Thread(target=keep_loop, name="domain-agents", daemon=True).start()
