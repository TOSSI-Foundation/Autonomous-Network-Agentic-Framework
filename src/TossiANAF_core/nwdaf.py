# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
nwdaf.py — what TossiCore's NWDAF (Tossi_core/nfs/nwdaf) says about the core, read through Nnwdaf_AnalyticsInfo
(TS 29.520 §5.2, GET /analytics):

  NF_LOAD                 every control-plane NF instance's load (from its NRF heart-beat) over the last period;
  LOAD_LEVEL_INFORMATION  every slice's load level (SLICE_LOAD_LEVEL): its PDU sessions against the sessions it is
                          sized for, in percent;
  NSI_LOAD_LEVEL          the same per network slice instance.

and through its own metrics (Prometheus text, port 9089) what it collects: each slice's registered UEs and user plane
(what the UPFs report through Nupf_EventExposure: throughput, sessions), and which data sources (AMF, SMF, UPF event
exposure) report to it.

The agents use them as live facts and KPIs: an NF's load beside its symptoms, a slice filling up before sessions are
refused. A core without an NWDAF (an older release, or switched off) answers None with the reason — never a guess.
"""
from __future__ import annotations

import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from TossiANAF_core import target, tools

URL = os.getenv("TOSSIANAF_NWDAF_URL", f"https://nwdaf.{tools.NS}:29520")
API = "/nnwdaf-analyticsinfo/v1/analytics"
METRICS_URL = os.getenv("TOSSIANAF_NWDAF_METRICS_URL", f"http://nwdaf.{tools.NS}:9089/metrics")
# the data sources the NWDAF subscribes to (event exposure): the AMF's UEs, the SMF's PDU sessions, the UPFs' traffic
SOURCES = {"AMF_EE": "AMF", "SMF_EE": "SMF", "UPF_EE": "UPF"}
CACHE_S = float(os.getenv("TOSSIANAF_NWDAF_CACHE_S", "30"))      # its statistics cover minutes: one read per 30 s
_CACHE: dict = {}


def _tls() -> ssl.SSLContext:
    # the core's SBI certificates are its own (the chart's init container makes them, for the cluster's Service names):
    # no public CA vouches for them
    c = ssl.create_default_context()
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    return c


def analytics(event_id: str, event_filter: dict | None = None) -> tuple[dict | None, str]:
    """(AnalyticsData, '') — {} when the NWDAF has inputs but no entry matches (204) — or (None, why)."""
    key = (event_id, json.dumps(event_filter, sort_keys=True) if event_filter else "")
    hit = _CACHE.get(key)
    if hit and time.time() - hit[0] < CACHE_S:
        return hit[1], hit[2]
    # tgt-ue: whose analytics. NWDAF 2.0 follows TS 29.520 and refuses NF_LOAD without it (live 2026-12-08 three: 400
    # MANDATORY_QUERY_PARAM_MISSING, every NF_LOAD of the core agent refused); the agents ask about the whole network
    q = {"event-id": event_id, "tgt-ue": json.dumps({"anyUe": True}, separators=(",", ":"))}
    if event_filter:
        q["event-filter"] = json.dumps(event_filter, separators=(",", ":"))
    try:
        with urllib.request.urlopen(target.http_url(URL) + API + "?" + urllib.parse.urlencode(q), timeout=10,
                                    context=_tls()) as r:
            body = r.read()
        out = (json.loads(body) if body else {}), ""
    except urllib.error.HTTPError as e:
        try:
            pd = json.loads(e.read() or b"{}")
        except ValueError:
            pd = {}
        # 500 UNAVAILABLE_DATA: no input covers the period yet (an NF not reporting its load, a core just started)
        out = None, f"the NWDAF answered {e.code} {pd.get('cause') or ''} {pd.get('detail') or ''}".strip()
    except Exception as e:  # noqa: BLE001 — no NWDAF in this core, or not reachable from here
        out = None, f"no NWDAF answers at {URL}: {e}"
    _CACHE[key] = (time.time(), *out)
    return out


def nf_load() -> tuple[list[dict] | None, str]:
    """Each NF instance with a load in the period: {nf, instance, avg, peak, cpu, registered (% of the period)}."""
    d, why = analytics("NF_LOAD")
    if d is None:
        return None, why
    out = []
    for x in d.get("nfLoadLevelInfos") or []:
        if x.get("nfLoadLevelAverage") is None:
            continue        # no load sample in the period: an instance that stopped (the NRF lists it until it expires)
        out.append({"nf": x.get("nfType"), "instance": x.get("nfInstanceId"), "avg": x["nfLoadLevelAverage"],
                    "peak": x.get("nfLoadLevelpeak"), "cpu": x.get("nfCpuUsage"),
                    "registered": (x.get("nfStatus") or {}).get("statusRegistered")})
    return out, ""


def _slice(s: dict) -> str:
    return f"{s.get('sst')}-{s.get('sd') or ''}".rstrip("-")


def slice_load() -> tuple[list[dict] | None, str]:
    """Each slice's load level: {slice: 'sst-sd', level (% of the PDU sessions it is sized for)}."""
    d, why = analytics("LOAD_LEVEL_INFORMATION", {"anySlice": True})
    if d is None:
        return None, why
    out = []
    for x in d.get("sliceLoadLevelInfos") or []:
        for s in x.get("snssais") or []:
            out.append({"slice": _slice(s), "level": x.get("loadLevelInformation")})
    return out, ""


def nsi_load() -> tuple[list[dict] | None, str]:
    """Each network slice instance's load level: {slice: 'sst-sd', level (%)}."""
    d, why = analytics("NSI_LOAD_LEVEL", {"anySlice": True})
    if d is None:
        return None, why
    return [{"slice": _slice(x.get("snssai") or {}), "level": x.get("loadLevelInformation")}
            for x in d.get("nsiLoadLevelInfos") or []], ""


_METRIC = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})?\s+(\S+)')
_LABEL = re.compile(r'(\w+)="((?:[^"\\]|\\.)*)"')


def _parse_metrics(text: str) -> dict[str, list[tuple[dict, float]]]:
    """Prometheus text format -> {metric: [(labels, value)]}; comments and unreadable lines are skipped."""
    out: dict[str, list[tuple[dict, float]]] = {}
    for line in text.splitlines():
        if not line or line.startswith("#") or not (m := _METRIC.match(line)):
            continue
        try:
            v = float(m.group(3))
        except ValueError:
            continue
        out.setdefault(m.group(1), []).append((dict(_LABEL.findall(m.group(2) or "")), v))
    return out


def metrics() -> tuple[dict[str, list[tuple[dict, float]]] | None, str]:
    """The NWDAF's own metrics, {metric: [(labels, value)]}, or (None, why)."""
    hit = _CACHE.get("metrics")
    if hit and time.time() - hit[0] < CACHE_S:
        return hit[1], hit[2]
    try:
        with urllib.request.urlopen(target.http_url(METRICS_URL), timeout=10) as r:
            out = _parse_metrics(r.read().decode("utf-8", "replace")), ""
    except Exception as e:  # noqa: BLE001 — no NWDAF in this core, or its metrics port not reachable from here
        out = None, f"no NWDAF metrics at {METRICS_URL}: {e}"
    _CACHE["metrics"] = (time.time(), *out)
    return out


def user_plane() -> tuple[list[dict] | None, str]:
    """Each slice's user plane as the UPFs report it: {slice, dl_bps, ul_bps, sessions}. 'unknown' is the traffic of a
    UPF that does not name its slice (it serves several)."""
    m, why = metrics()
    if m is None:
        return None, why
    by: dict[str, dict] = {}
    for lab, v in m.get("nwdaf_slice_user_plane_throughput_bps", []):
        by.setdefault(lab.get("snssai") or "unknown", {})["dl_bps" if lab.get("direction") == "downlink" else "ul_bps"] = v
    for lab, v in m.get("nwdaf_slice_user_plane_sessions", []):
        by.setdefault(lab.get("snssai") or "unknown", {})["sessions"] = v
    return [{"slice": s, "dl_bps": d.get("dl_bps", 0.0), "ul_bps": d.get("ul_bps", 0.0),
             "sessions": int(d.get("sessions", 0))} for s, d in sorted(by.items())], ""


def registered_ues() -> tuple[list[dict] | None, str]:
    """Each slice's registered UEs, as the AMF reports them to the NWDAF: {slice, ues}."""
    m, why = metrics()
    if m is None:
        return None, why
    return [{"slice": lab.get("snssai") or "unknown", "ues": int(v)}
            for lab, v in m.get("nwdaf_slice_registered_ues", [])], ""


def data_sources() -> tuple[dict[str, bool] | None, str]:
    """Which data sources report to the NWDAF now: {AMF: True, SMF: True, UPF: False} (an ACTIVE subscription)."""
    m, why = metrics()
    if m is None:
        return None, why
    active = {lab.get("kind") for lab, v in m.get("nwdaf_ee_subscriptions", []) if lab.get("state") == "ACTIVE" and v > 0}
    return {name: kind in active for kind, name in SOURCES.items()}, ""
