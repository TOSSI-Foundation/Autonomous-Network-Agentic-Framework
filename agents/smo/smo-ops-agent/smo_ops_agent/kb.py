# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""TossiKB for the SMO ops agent (Q168, operator 2026-11-30: "TossiKB is the KB team's; we use it by its URL and port, in
every agent"). The same service and settings as the TOSSI Agents (TossiANAF_core/knowledge.py): the mode, URL and key come from
the environment (TOSSIANAF_KB_MODE / _URL / _TOKEN) or from what ./tossi install saved (/etc/tossi/kb.json: mode, url, key).

Read-only: one question in, a cited briefing out (GET /context_pack). A phone number (IMSI) or a key never leaves: both are
blanked in the question. A URL that names a Kubernetes Service (kb-api.tossi-kb:16080) is reached at the Service's address,
because this agent runs on the host, outside the cluster's DNS.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

ANSWER = os.getenv("TOSSI_KB_ANSWER", "/etc/tossi/kb.json")
TIMEOUT_S = float(os.getenv("TOSSIANAF_KB_TIMEOUT_S", "8"))
_SCRUB = (re.compile(r"\b\d{15}\b"), re.compile(r"\b[0-9A-Fa-f]{32}\b"))
_SVC = re.compile(r"^([a-z0-9-]+)\.([a-z0-9-]+)(?:\.svc(?:\.cluster\.local)?)?$")


def settings() -> dict:
    """{mode, url, key}: the environment first, else the install's saved choice; mode "off" when neither says more."""
    mode, url, key = (os.getenv(k, "").strip() for k in ("TOSSIANAF_KB_MODE", "TOSSIANAF_KB_URL", "TOSSIANAF_KB_TOKEN"))
    if not mode:
        try:
            with open(ANSWER) as f:
                d = json.load(f)
            mode, url, key = str(d.get("mode") or ""), str(d.get("url") or ""), str(d.get("key") or "")
        except (OSError, ValueError):
            pass
    mode = mode.lower() if mode.lower() in ("off", "local", "online") else "off"
    return {"mode": mode, "url": url.rstrip("/"), "key": key}


def scrub(text: str) -> str:
    for r in _SCRUB:
        text = r.sub("<hidden>", text)
    return text


def reachable(url: str, kube=None) -> str:
    """A Service name (svc.ns[.svc[.cluster.local]]) -> its cluster IP, read with kubectl; any other URL as it is."""
    u = urllib.parse.urlsplit(url)
    m = _SVC.match(u.hostname or "")
    if not m or kube is None:
        return url
    try:
        ip = kube.run(["kubectl", "-n", m.group(2), "get", "svc", m.group(1), "-o", "jsonpath={.spec.clusterIP}"], 20).strip()
    except Exception:  # noqa: BLE001 — not a Service here: the URL as it is
        return url
    return url.replace(u.hostname, ip, 1) if ip else url


def context(question: str, kube=None, budget_tokens: int = 1500, opener=urllib.request.urlopen) -> str:
    """A cited Markdown briefing from TossiKB for a question; a sentence that says why not when it cannot answer."""
    s = settings()
    if s["mode"] == "off" or not s["url"]:
        return "TossiKB is off for this site (set it on the NMS Knowledge base page)."
    q = urllib.parse.urlencode({"q": scrub(question)[:2000], "budget_tokens": budget_tokens})
    req = urllib.request.Request(f"{reachable(s['url'], kube)}/context_pack?{q}",
                                 headers={"Authorization": f"Bearer {s['key']}", "Accept": "application/json"})
    try:
        with opener(req, timeout=TIMEOUT_S) as r:
            out = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return "TossiKB refused the key (401): set a valid key on the NMS Knowledge base page." if e.code == 401 else f"TossiKB answered HTTP {e.code}."
    except Exception as e:  # noqa: BLE001 — unreachable, timeout, not JSON
        return f"TossiKB did not answer ({type(e).__name__})."
    text = str(out.get("context") or "") if isinstance(out, dict) else ""
    return text[:6000] or "TossiKB has nothing on this."
