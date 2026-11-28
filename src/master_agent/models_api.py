# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
models_api.py — the AI models TOSSI Agents use, set from the NMS (its AI model page).

  GET  /api/v1/agents/models                 what the agents use now (addresses and model names; never a key)
  POST /api/v1/agents/models {op: test, ...} each model server asked from here, over the agents' own network (where the
                                             model servers are, e.g. over Tailscale): does it answer, which models it has
  POST /api/v1/agents/models {op: save, ...} kept in the Secret tossi-anaf-models (every agent reads it after its own
                                             config; the install never writes it, so a reinstall keeps it), then every
                                             agent is restarted to use it

A model is {url, model, key}: url the OpenAI-compatible server (…/v1), model one it serves (empty: the first it lists),
key for an online provider (local servers need none). main = every agent's model; rca = the separate root-cause model
(optional: without it the main model does root cause analysis too).
"""
from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from TossiANAF_core import config

SECRET = "tossi-anaf-models"
# where each model's settings go: the variables the agents read (TossiANAF_core/config.py)
VARS = {"main": ("A2AT_LLM_BASE_URL", "A2AT_LLM_MODEL", "A2AT_LLM_API_KEY"),
        "rca": ("DIAG_LLM_BASE_URL", "DIAG_LLM_MODEL", "DIAG_LLM_API_KEY")}
LOCAL_KEY = "not-needed"          # the agents use a model only with a key set; a local server takes any
# the Orchestration Center plans an operator's change with the main model, through its own variables (live 2026-10-28:
# "PSOP generation failed: LLM capability 'chat' is not configured" — the AI model page never reached it)
PLANNER = ("LLM_CHAT_URL", "LLM_CHAT_MODEL", "LLM_CHAT_API_KEY")
PLANNER_DEPLOY = os.getenv("TOSSIANAF_PLANNER_DEPLOY", "tossi-anaf-orchestration")


def _planner_keys(url: str, model: str, key: str) -> dict:
    """The main model as the Orchestration Center takes it: the chat endpoint and the id the server serves."""
    return {PLANNER[0]: url.rstrip("/") + "/chat/completions",
            PLANNER[1]: config.served_id(url.rstrip("/"), model, key if key != LOCAL_KEY else ""),
            PLANNER[2]: key or LOCAL_KEY}


def _url(u: str) -> str:
    """'100.95.194.6:8084' or 'http://100.95.194.6:8084' -> 'http://100.95.194.6:8084/v1'."""
    u = (u or "").strip().rstrip("/")
    if u and "://" not in u:
        u = "http://" + u
    return u if not u or u.endswith("/v1") else u + "/v1"


def activity() -> dict:
    """What the models are doing now (the master's model-slot pool): the calls in flight on each model server (which
    agent, which lane) and the investigations holding model time (which agent, about what, for how long)."""
    from master_agent import llm_budget
    snap = llm_budget.snapshot()
    return {"calls": {u.rstrip("/"): c for u, c in ((snap.get("model_slots") or {}).get("servers") or {}).items()},
            "investigations": [{"agent": r.get("holder"), "about": r.get("fault") or r.get("root"), "for_s": r.get("for_s")}
                               for r in snap.get("running") or []],
            "waiting": len(snap.get("waiting") or [])}


def kind(url: str) -> str:
    """'local' for a server on the operator's own networks (private, loopback, Tailscale's 100.64/10), else 'online'."""
    host = urllib.parse.urlsplit(_url(url)).hostname or ""
    if host in ("", "localhost") or host.endswith((".local", ".lan", ".ts.net", ".svc", ".cluster.local")):
        return "local"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "online"
    return "local" if ip.is_private or ip.is_loopback or ip in ipaddress.ip_network("100.64.0.0/10") else "online"


_LIVE: dict = {}


def _live(role: str, link: dict) -> dict:
    """Does this model answer right now (its server lists it)? Asked at most every 20 s (live 2026-11-28: the page said
    "connected" for a model whose server was down — it showed the settings, not the model)."""
    k = (role, link.get("url"), link.get("model"))
    hit = _LIVE.get(k)
    if hit and time.time() - hit[0] < 20:
        return hit[1]
    pr = probe(_with_key(role, dict(link)), timeout=3) if link.get("url") else {"ok": False, "why": "no address"}
    v = {"ok": bool(pr.get("ok")), "why": pr.get("why", ""), "ms": pr.get("ms")}
    _LIVE[k] = (time.time(), v)
    return v


def current() -> dict:
    """What the agents use now: the main model and the root-cause one (None when the main one does it too), each with
    whether it answers right now."""
    main = {"url": config.LLM_BASE_URL, "model": config.LLM_MODEL if config.LLM_BASE_URL else ""}
    rca = {"url": config.DIAG_LLM_BASE_URL, "model": config.DIAG_LLM_MODEL} if config.DIAG_LLM_BASE_URL else None
    return {"main": {**main, "kind": kind(main["url"]), "live": _live("main", main)},
            "rca": {**rca, "kind": kind(rca["url"]), "live": _live("rca", rca)} if rca else None}


def probe(link: dict, timeout: float = 8) -> dict:
    """Ask one model server which models it has (GET <url>/models). -> {ok, url, models, model, why, ms}."""
    url = _url(str(link.get("url") or ""))
    if not url:
        return {"ok": False, "url": url, "models": [], "why": "no address"}
    key = str(link.get("key") or "")
    req = urllib.request.Request(f"{url}/models", headers={"Authorization": f"Bearer {key}"} if key else {})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        why = "the server refused the key" if e.code in (401, 403) else f"the server answered HTTP {e.code}"
        return {"ok": False, "url": url, "models": [], "why": why}
    except (urllib.error.URLError, OSError, ValueError) as e:
        reason = getattr(e, "reason", e)
        return {"ok": False, "url": url, "models": [], "why": f"no answer from {url}: {reason}"}
    ids = [str(m.get("id")) for m in data.get("data") or [] if isinstance(m, dict) and m.get("id")]
    # shown and kept by their short names: a server may publish a model by its file path on that machine
    names = [config.model_label(i) for i in ids]
    ms = int((time.time() - t0) * 1000)
    if not ids:
        return {"ok": False, "url": url, "models": [], "why": "the server lists no model"}
    want = str(link.get("model") or "").strip()
    got = config.match_model(want, ids) if want else ids[0]
    if not got:
        return {"ok": False, "url": url, "models": names, "ms": ms, "why": f"the server does not have the model '{want}'"}
    return {"ok": True, "url": url, "models": names, "model": config.model_label(got), "ms": ms}


def _with_key(role: str, link: dict) -> dict:
    """No key typed for the server the agents already use: the key they have (it is never sent to the NMS)."""
    if link.get("key"):
        return link
    url, key = ((config.LLM_BASE_URL, config.LLM_KEY) if role == "main" else (config.DIAG_LLM_BASE_URL, config.DIAG_LLM_KEY))
    same = url and _url(str(link.get("url") or "")) == _url(url)
    return {**link, "key": key if same and key != LOCAL_KEY else ""}


def test(body: dict) -> dict:
    out = {"main": probe(_with_key("main", body.get("main") or {}))}
    if body.get("rca"):
        out["rca"] = probe(_with_key("rca", body["rca"]))
    out["ok"] = all(v["ok"] for v in out.values() if isinstance(v, dict))
    return out


def _kubectl(args: list[str], stdin: str | None = None) -> tuple[int, str]:
    from master_agent import supervisor
    return supervisor._kubectl(args, stdin=stdin)


def save(body: dict, who: str) -> dict:
    """Test, keep, apply: nothing is kept that does not answer."""
    t = test(body)
    if not t["ok"]:
        return {"ok": False, "error": "not saved: " + "; ".join(f"{k} model: {v['why']}" for k, v in t.items()
                                                              if isinstance(v, dict) and not v["ok"]), "test": t}
    data = {}
    for role in ("main", "rca"):
        if role not in t:
            continue
        u, m, k = VARS[role]
        data[u], data[m] = t[role]["url"], t[role]["model"]
        data[k] = str(_with_key(role, body.get(role) or {}).get("key") or "") or LOCAL_KEY
    if "rca" not in t:                      # off: the main model does root cause analysis too
        data.update({v: "" for v in VARS["rca"]})
    data.update(_planner_keys(data[VARS["main"][0]], data[VARS["main"][1]], data[VARS["main"][2]]))
    secret = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
              "metadata": {"name": SECRET, "labels": {"app.kubernetes.io/part-of": "tossi-anaf"},
                           "annotations": {"tossi.org/set-by": who, "tossi.org/set-at": str(int(time.time()))}},
              "stringData": data}
    rc, out = _kubectl(["apply", "-f", "-"], stdin=json.dumps(secret))
    if rc != 0:
        return {"ok": False, "error": f"could not keep the models: {out[-300:]}", "test": t}
    threading.Thread(target=_restart_agents, daemon=True).start()
    return {"ok": True, "test": t, "note": "saved: TOSSI Agents restart to use it (about a minute)"}


def _restart_agents() -> None:
    """Every agent that reads the models restarts on them (this master last, once its answer is out)."""
    time.sleep(1.5)
    rc, out = _kubectl(["get", "deploy", "-o", "jsonpath={range .items[*]}{.metadata.name}{\"\\n\"}{end}"])
    names = [n for n in out.splitlines() if n.strip()] if rc == 0 else []
    for n in sorted(names, key=lambda n: n == os.getenv("TOSSIANAF_MASTER_DEPLOY", "master-agent")):
        if n == "tossi-anaf-registry":
            continue                        # the registry reads no model (the Orchestration Center plans with it)
        _kubectl(["rollout", "restart", f"deploy/{n}"])


def ensure_planner() -> None:
    """A model saved before the Orchestration Center read it (or by an older version): its keys are added to the kept
    models and it restarts once on them — the operator does not have to save again."""
    rc, out = _kubectl(["get", "secret", SECRET, "-o", "json"])
    if rc != 0:
        return
    import base64
    try:
        d = {k: base64.b64decode(v).decode() for k, v in (json.loads(out).get("data") or {}).items()}
    except (ValueError, UnicodeDecodeError):
        return
    url, model, key = (d.get(v, "") for v in VARS["main"])
    if not url or not model:
        return
    want = _planner_keys(url, model, key)
    if all(d.get(k) == v for k, v in want.items()):
        return
    rc, _ = _kubectl(["patch", "secret", SECRET, "--type", "merge", "-p", json.dumps({"stringData": want})])
    if rc == 0:
        _kubectl(["rollout", "restart", f"deploy/{PLANNER_DEPLOY}"])
        config.log("MODELS", f"the Orchestration Center now plans with the main model ({want[PLANNER[1]]})")
