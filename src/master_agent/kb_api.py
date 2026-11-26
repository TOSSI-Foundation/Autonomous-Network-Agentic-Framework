# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
kb_api.py — TossiKB for TOSSI Agents, set from the NMS (its TossiKB page) or by ./tossi install's question.

  GET  /api/v1/agents/kb                             where TossiKB runs for this site, its address, whether a key is
                                                     kept, how the agents' calls went (never the key)
  POST /api/v1/agents/kb {op: test, mode, url, key}  that TossiKB asked from here, over the agents' own network: does
                                                     it answer, does it take the key
  POST /api/v1/agents/kb {op: save, mode, url, key}  tested, then kept in the Secret tossi-anaf-kb (the agents read it
                                                     after their config); the agents that read it restart, never in
                                                     the middle of a repair

mode: off | local (a TossiKB on the operator's own network) | online (one run for them, over the internet). No key typed
for the address the agents already use: the key they have (it is never sent to the NMS). off keeps the address and the
key, so turning TossiKB on again needs neither.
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

from TossiANAF_core import config, knowledge

SECRET = "tossi-anaf-kb"
RESTART_WAIT_S = 600                 # how long a restart waits for a repair in progress to finish
_ADDRESS = re.compile(r"^https?://[A-Za-z0-9._:-]+(/[A-Za-z0-9._/-]*)?$")


def _url(u: str) -> str:
    """'100.64.0.5:16080' or 'http://100.64.0.5:16080/' -> 'http://100.64.0.5:16080'."""
    u = re.sub(r"\s", "", u or "").rstrip("/")
    if u and "://" not in u:
        u = "http://" + u
    return u


def current() -> dict:
    """What the agents use now (this master's own view: every agent reads the same Secret)."""
    s = knowledge.status()
    return {"mode": s["mode"], "url": knowledge.URL, "keySet": bool(knowledge.TOKEN),
            "calls": s["calls"], "errors": s["errors"], "last_error": s["last_error"],
            "last_ok": s["last_ok"], "paused_s": s["breaker_open_s"]}


def probe(url: str, key: str, timeout: float = 8) -> dict:
    """Is a TossiKB at url, and does it take key? -> {ok, url, functions, ms, why}."""
    url = _url(url)
    if not url:
        return {"ok": False, "url": url, "why": "no address"}
    if not _ADDRESS.match(url):
        return {"ok": False, "url": url, "why": f"'{url}' is not an address"}
    t0 = time.time()
    try:
        with urllib.request.urlopen(f"{url}/openapi.json", timeout=timeout) as r:     # its API list: no key needed
            paths = (json.loads(r.read() or b"{}") or {}).get("paths") or {}
    except (urllib.error.HTTPError, ValueError):
        paths = {}                                   # something answers there, but not with a TossiKB's API list
    except (urllib.error.URLError, OSError) as e:
        return {"ok": False, "url": url, "why": f"no answer from {url}: {getattr(e, 'reason', e)}"}
    if "/context_pack" not in paths:
        return {"ok": False, "url": url, "why": f"{url} answers, but it is not a TossiKB"}
    if not key:
        return {"ok": False, "url": url, "why": "no key: paste this site's TossiKB key"}
    req = urllib.request.Request(f"{url}/search?q=TossiKB&limit=1",
                                 headers={"Authorization": f"Bearer {key}", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout):
            pass
    except urllib.error.HTTPError as e:
        why = "TossiKB refused the key" if e.code in (401, 403) else f"TossiKB answered HTTP {e.code}"
        return {"ok": False, "url": url, "why": why}
    except (urllib.error.URLError, OSError) as e:
        return {"ok": False, "url": url, "why": f"no answer from {url}: {getattr(e, 'reason', e)}"}
    return {"ok": True, "url": url, "functions": len(paths), "ms": int((time.time() - t0) * 1000)}


def _key_for(url: str, key: str) -> str:
    """The key typed, or — none typed for the address the agents already use — the key they have."""
    return key or (knowledge.TOKEN if _url(url) == knowledge.URL else "")


def test(body: dict) -> dict:
    mode = str(body.get("mode") or "").lower()
    if mode == "off":
        return {"ok": True, "note": "off: nothing to ask"}
    return probe(str(body.get("url") or ""), _key_for(str(body.get("url") or ""), str(body.get("key") or "")))


def _kubectl(args: list[str], stdin: str | None = None) -> tuple[int, str]:
    from master_agent import supervisor
    return supervisor._kubectl(args, stdin=stdin)


def save(body: dict, who: str) -> dict:
    """Test, keep, apply: an address that does not answer, or a key it refuses, is not kept."""
    mode = str(body.get("mode") or "").lower()
    if mode not in knowledge.MODES:
        return {"ok": False, "error": f"mode must be one of {', '.join(knowledge.MODES)}"}
    url = _url(str(body.get("url") or "")) or (knowledge.URL if mode == "off" else "")
    key = _key_for(url, str(body.get("key") or ""))
    t = test({"mode": mode, "url": url, "key": key})
    if not t["ok"]:
        return {"ok": False, "error": f"not saved: {t['why']}", "test": t}
    data = {"TOSSIANAF_KB_MODE": mode, "TOSSIANAF_KB_URL": url if _ADDRESS.match(url or "") else "", "TOSSIANAF_KB_TOKEN": key}
    if (mode, data["TOSSIANAF_KB_URL"], key) == (knowledge.MODE, knowledge.URL, knowledge.TOKEN):
        return {"ok": True, "test": t, "note": "nothing changed: the agents already use this"}
    secret = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
              "metadata": {"name": SECRET, "labels": {"app.kubernetes.io/part-of": "tossi-anaf"},
                           "annotations": {"tossi.org/set-by": who, "tossi.org/set-at": str(int(time.time()))}},
              "stringData": data}
    rc, out = _kubectl(["apply", "-f", "-"], stdin=json.dumps(secret))
    if rc != 0:
        return {"ok": False, "error": f"could not keep the setting: {out[-300:]}", "test": t}
    threading.Thread(target=_restart_readers, daemon=True).start()
    busy = _repairing()
    return {"ok": True, "test": t,
            "note": "saved: the agents that use TossiKB restart to use it (about a minute"
                    + (f"; after the repair of {', '.join(busy)} ends)" if busy else ")")}


def _repairing() -> list[str]:
    """The incidents an agent is repairing or verifying right now (a restart would cut that work off)."""
    from master_agent import incidents
    with incidents._LOCK:
        return sorted(k for k, v in incidents._STATE["incidents"].items()
                      if v.get("status") in ("repairing", "verifying", "recovering"))


def _readers() -> list[str]:
    """The Deployments whose agents read the Secret (envFrom) — only they restart."""
    rc, out = _kubectl(["get", "deploy", "-o", "json"])
    if rc != 0:
        return []
    try:
        items = json.loads(out).get("items") or []
    except ValueError:
        return []
    names = []
    for d in items:
        cs = ((d.get("spec") or {}).get("template") or {}).get("spec", {}).get("containers") or []
        if any((e.get("secretRef") or {}).get("name") == SECRET for c in cs for e in c.get("envFrom") or []):
            names.append(d["metadata"]["name"])
    return names


def _restart_readers() -> None:
    """Every agent that reads TossiKB restarts on the new setting — after any repair in progress (at most
    RESTART_WAIT_S), and this master last, once its answer is out."""
    time.sleep(1.5)
    until = time.time() + RESTART_WAIT_S
    while _repairing() and time.time() < until:
        time.sleep(10)
    me = os.getenv("TOSSIANAF_MASTER_DEPLOY", "master-agent")
    for n in sorted(_readers(), key=lambda n: n == me):
        _kubectl(["rollout", "restart", f"deploy/{n}"])
    config.log("KB", "TossiKB setting changed: the agents that read it restarted")
