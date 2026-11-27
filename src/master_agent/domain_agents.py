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
  resolve(id)     a plan step for one of them ("<agent>.<skill>", sent by the Orchestration Center to this master, the
                  address on their cards): the agent's own REST call - its method and path, the params filled in, its
                  token. A call that changes something (not GET) runs only with the operator's approval.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from TossiANAF_core.names import NS

TTL_S = int(os.getenv("TOSSIANAF_DOMAIN_AGENT_TTL_S", "180"))
KEEP_S = int(os.getenv("TOSSIANAF_DOMAIN_AGENT_KEEP_S", "60"))
DOMAINS = ("core", "ran", "smo", "ric", "o1", "infra", "platform")
ROLES = ("MAO", "worker")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
METHODS = ("GET", "POST", "PUT")
PATH = re.compile(r"/[A-Za-z0-9/_.{}-]{0,200}")
VALUE = re.compile(r"[A-Za-z0-9_.-]{1,100}")              # what a {placeholder} in a path may become
NOT_PARAMS = ("instruction", "intent", "user_intent", "from", "question", "request")   # the plan's words, not the agent's
CALL_TIMEOUT_S = int(os.getenv("TOSSIANAF_DOMAIN_CALL_TIMEOUT_S", "60"))
_seen: dict[str, dict] = {}
_tokens: dict[str, str] = {}                              # each agent's API token: kept here only, never listed or logged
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
            sk = {"id": s["id"], "name": str(s.get("name") or s["id"])[:80],
                  "description": str(s.get("description") or "")[:400], "tags": [domain]}
            c = s.get("call") if isinstance(s.get("call"), dict) else {}
            if str(c.get("method") or "").upper() in METHODS and PATH.fullmatch(str(c.get("path") or "")):
                sk["call"] = {"method": c["method"].upper(), "path": c["path"]}
                sk["params"] = _params(s.get("params"), c["path"])
            skills.append(sk)
    token = body.get("token")
    with _lock:
        if isinstance(token, str) and 0 < len(token) <= 400:
            _tokens[name] = token
        _seen[name] = {"name": name, "domain": domain, "role": role, "url": url, "server": server[:120],
                       "description": str(body.get("description") or "")[:400], "skills": skills,
                       "seen": now if now is not None else time.time()}
    return {"ok": True}


def listing(now: float | None = None) -> list[dict]:
    now = now if now is not None else time.time()
    with _lock:
        return [{**{k: v for k, v in a.items() if k != "seen"}, "seen_s": int(now - a["seen"]), "live": now - a["seen"] <= TTL_S}
                for a in sorted(_seen.values(), key=lambda a: (a["domain"], a["name"]))]


def _params(given, path: str) -> dict:
    """A skill's parameters, as the planner needs them: {name: {description, values}}. Every {placeholder} of its path is one
    (required); the agent may describe them and say the values that exist now (its stacks, its xApps)."""
    out = {}
    names = re.findall(r"\{([a-z_]+)\}", path) + [k for k in (given or {}) if isinstance(given, dict)]
    for k in names[:12]:
        if not re.fullmatch(r"[a-z_]{1,40}", str(k)) or k in out:
            continue
        g = (given or {}).get(k) if isinstance(given, dict) else None
        g = g if isinstance(g, dict) else {}
        vals = [str(v) for v in (g.get("values") or [])[:60] if VALUE.fullmatch(str(v))]
        out[k] = {"description": str(g.get("description") or "")[:160], "values": vals,
                  "required": f"{{{k}}}" in path or bool(g.get("required"))}
    return out


def _needs(params: dict) -> str:
    parts = []
    for k, p in params.items():
        d = f"{k}{'' if p['required'] else ' (optional)'}"
        d += f": {p['description']}" if p["description"] else ""
        d += f"; one of {', '.join(p['values'][:20])}{' ...' if len(p['values']) > 20 else ''}" if p["values"] else ""
        parts.append(d)
    return (" Needs " + " | ".join(parts) + ".") if parts else ""


def a2a_port() -> int:
    """The master's A2A-T port: a number only (Kubernetes sets MASTER_A2A_PORT=tcp://ip:port for a Service of that name)."""
    raw = [v for v in (os.getenv("MASTER_A2A_PORT"), os.getenv("ASSURANCE_A2A_PORT")) if v and v.strip().isdigit()]
    return int(raw[0]) if raw else 8000


def a2a_url() -> str:
    return os.getenv("AGENT_ADVERTISE_URL", f"http://master-a2a.{NS}:{a2a_port()}")


def _skill(a: dict, s: dict) -> dict:
    out = {k: v for k, v in s.items() if k not in ("call", "params")}
    if s.get("call"):           # the plan step comes to this master, which makes the agent's own call
        out["id"] = f"{a['name']}.{s['id']}"
        if s["call"]["method"] != "GET":
            out["tags"] = [*s["tags"], "changes-network"]
        # what the planner must fill in, and what exists now: a step it can run, not a guess
        out["description"] = (out["description"] + _needs(s.get("params") or {})).strip()[:900]
        p = s.get("params") or {}
        if p:
            out["examples"] = [json.dumps({k: (v["values"][0] if v["values"] else f"<{k}>") for k, v in p.items() if v["required"]})]
    return out


def card(a: dict) -> dict:
    """The agent's A2A card, in the shape the master's own card has (watcher._self_card). An agent whose skills say how
    to call them gets this master's A2A-T address (the master relays each step to it); otherwise its own."""
    role = "domain orchestrator (MAO)" if a["role"] == "MAO" else "agent"
    relayed = any(s.get("call") for s in a["skills"])
    return {"name": a["name"],
            "description": a["description"] or f"TOSSI {a['domain'].upper()} {role} on {a['server'] or 'a server'}",
            "version": "1.0.0", "provider": {"organization": a["domain"]},
            "defaultInputModes": ["application/json"], "defaultOutputModes": ["application/json"],
            "capabilities": {"streaming": False, "pushNotifications": False},
            "supportedInterfaces": [{"protocolBinding": "HTTP+JSON", "protocolVersion": "1.0.0",
                                     "url": a2a_url() if relayed else a["url"]}],
            "skills": [_skill(a, s) for s in a["skills"]] or [{"id": "status", "name": "Status", "description": "What it runs and how it is", "tags": [a["domain"]]}]}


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


def _delete(base: str, org: str, name: str, headers: dict) -> bool:
    try:
        urllib.request.urlopen(urllib.request.Request(f"{base}/rest/v1/registry-center/agent-cards/{org}/{name}",
                                                       headers=headers, method="DELETE"), timeout=10).close()
        return True
    except urllib.error.HTTPError as e:
        return e.code == 404                                  # already gone
    except Exception:  # noqa: BLE001 - the registry not answering: tried again next round
        return False


def keep_once(base: str, headers: dict, owned: dict, now: float | None = None, upsert=None, delete=None) -> list[str]:
    """One round: every live agent's card upserted; a card THIS master put there whose agent has been silent past TTL_S
    removed (the Orchestration Center would plan steps on a stopped agent). `owned`: "org/name" -> when its card was last
    upserted, kept across restarts; never a card another part put there (the SMO ops agent and the RAN layer agents share
    the orgs smo and ran). -> the cards removed."""
    now = now if now is not None else time.time()
    upsert, delete = upsert or _upsert, delete or _delete
    live = set()
    for org, name, c in cards(now):
        upsert(base, org, name, c, headers)
        owned[f"{org}/{name}"] = now
        live.add(f"{org}/{name}")
    gone = []
    for key, at in list(owned.items()):
        if key not in live and now - float(at) > TTL_S:
            org, _, name = key.partition("/")
            if delete(base, org, name, headers):
                del owned[key]
                gone.append(key)
    return gone


def keep_loop(sleep=time.sleep) -> None:
    try:
        from common.registry_client import registry_auth_headers
    except Exception:  # noqa: BLE001 - its HTTP library missing: the cards still go, without the registry token
        registry_auth_headers = dict
    try:
        from TossiANAF_core.state import PersistentDict
        owned = PersistentDict("domain-agent-cards")
    except Exception:  # noqa: BLE001 - no state folder: kept in memory (a restart then forgets which cards were ours)
        owned = {}
    base = (f"http://{os.getenv('REGISTRY_CENTER_HOST', f'tossi-anaf-registry.{NS}')}"
            f":{os.getenv('REGISTRY_CENTER_PORT', '5000')}")
    while True:
        try:
            for key in keep_once(base, registry_auth_headers(), owned):
                print(f"[domain-agents] {key}: silent for over {TTL_S} s, its card removed from the registry")
        except Exception as e:  # noqa: BLE001 - keeping cards never stops the master
            print(f"[domain-agents] {e}")
        sleep(KEEP_S)


def _fill(path: str, params: dict) -> tuple[str, set]:
    """The path with its {placeholders} from params (each a plain name: no slash, no query)."""
    used = set()

    def one(m):
        k = m.group(1)
        v = str(params.get(k, ""))
        if not VALUE.fullmatch(v):
            raise ValueError(f"this step needs '{k}' (letters, digits, dots, dashes)")
        used.add(k)
        return v
    return re.sub(r"\{([a-z_]+)\}", one, path), used


def resolve(skill_id: str):
    """The function serving a plan step "<agent>.<skill>" (None: not one of these agents' skills)."""
    name, _, sid = skill_id.partition(".")
    with _lock:
        a = _seen.get(name)
        tok = _tokens.get(name, "")
    s = next((x for x in (a or {}).get("skills", []) if x["id"] == sid and x.get("call")), None)
    if not s:
        return None

    def run(params: dict) -> dict:
        from TossiANAF_core import config
        if time.time() - a["seen"] > TTL_S:
            raise RuntimeError(f"{name} has not introduced itself for {int(time.time() - a['seen'])} s: it may be down")
        method = s["call"]["method"]
        if method != "GET" and not config.current_approval():
            raise PermissionError(f"{name} {sid} changes the network: it runs only with the operator's approval")
        try:
            path, used = _fill(s["call"]["path"], params)
        except ValueError as e:                    # what is missing, and what would be right (the planner asks again)
            k = re.search(r"'([a-z_]+)'", str(e))
            vals = ((s.get("params") or {}).get(k.group(1)) or {}).get("values") if k else None
            raise ValueError(f"{e}{'; one of ' + ', '.join(vals[:20]) if vals else ''}") from None
        rest = {k: v for k, v in params.items() if k not in used and k not in NOT_PARAMS}
        url, data = a["url"].rstrip("/") + path, None
        if method == "GET":
            q = {k: v for k, v in rest.items() if isinstance(v, (str, int, float, bool))}
            url += ("?" + urllib.parse.urlencode(q)) if q else ""
        else:
            data = json.dumps(rest).encode()
        req = urllib.request.Request(url, data, {"Content-Type": "application/json",
                                                 **({"Authorization": f"Bearer {tok}"} if tok else {})}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=CALL_TIMEOUT_S) as r:
                out = json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                why = json.loads(e.read() or b"{}").get("detail") or e.reason
            except Exception:  # noqa: BLE001 - not JSON: its status says enough
                why = e.reason
            raise RuntimeError(f"{name} refused {sid} ({e.code}): {why}") from None
        except OSError as e:
            raise RuntimeError(f"{name} did not answer {sid} ({type(e).__name__})") from None
        return {"ok": True, "agent": name, "skill": sid, "server": a["server"], "result": out,
                "answer": f"{name} on {a['server'] or 'its server'}: {sid} done"}
    return run


def start() -> None:
    threading.Thread(target=keep_loop, name="domain-agents", daemon=True).start()
