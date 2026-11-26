# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
kubeapi.py — can this agent read the Kubernetes API it watches? One fact, kube-api:<server>, so that "cannot read" is
said once, with the API's own answer, instead of every NF fact turning unknown with no reason or — worse — claiming
something is missing (live 2026-10-22: with rke2 down on three the CU/DU agents reported "no CU config found in the
ConfigMap(s)" — the config was there, the API refused the connection; the DU/CU showed 'unknown' and no root was named).
"""
from __future__ import annotations

import os
import re
import time

from TossiANAF_core import target, tools
from TossiANAF_core.model import fact

TTL_S = float(os.getenv("TOSSIANAF_KUBEAPI_TTL_S", "15"))
_C: dict = {}


def state() -> dict:
    """{ok: True/False/None, error, api} — `/readyz` of the API this agent's kubeconfig points at (cached briefly).
    None: no kubectl here (nothing is claimed)."""
    hit = _C.get("s")
    if hit and time.time() - hit[0] < TTL_S:
        return hit[1]
    out = tools._kubectl(["get", "--raw", "/readyz", "--request-timeout=6s"], timeout=10)
    if out.startswith("[tool-error] no kubectl"):
        s = {"ok": None, "error": "", "api": ""}
    elif out.strip() == "ok":
        s = {"ok": True, "error": "", "api": _api(out)}
    else:
        err = next((ln.replace("[stderr]", "").strip() for ln in reversed(out.splitlines()) if ln.strip()), "") \
            or "no answer"
        s = {"ok": False, "error": err[:240], "api": _api(err)}
    _C["s"] = (time.time(), s)
    return s


def _api(text: str) -> str:
    m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3}:\d+|[A-Za-z0-9.-]+:\d{2,5})\b", text or "")
    return m.group(1) if m else ""


def fact_for(owner: str) -> dict | None:
    """kube-api:<server> as `owner` sees it; None when there is nothing to say (no kubectl)."""
    s = state()
    if s["ok"] is None:
        return None
    srv = target.here() or "this cluster"
    ev = (f"the Kubernetes API of {srv} answers ready" if s["ok"] else
          f"cannot read Kubernetes on {srv}" + (f" ({s['api']})" if s["api"] else "") + f": {s['error']} — nothing "
          "this agent watches there can be read (unknown is not healthy)")
    return fact(f"kube-api:{srv}", s["ok"], owner, ev, source="kubectl get --raw /readyz",
                scope=f"Kubernetes API of {srv}", server=srv, **({"cause_measured": True} if s["ok"] is False else {}))
