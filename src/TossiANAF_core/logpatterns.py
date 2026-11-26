# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
logpatterns.py — perceive EVERYTHING an NF logs, without hand-written patterns.

Every line of every NF container is clustered online into a TEMPLATE (the message with its variables — IPs,
UUIDs, IMSIs, TEIDs, numbers — masked): Drain3 (logpai, fixed-depth parse tree) when installed, else masking.
Each NF's own history is its baseline (the agent reads the whole log of the running container at start), and
three kinds of anomaly are flagged, as log-anomaly detection does in production (Datadog Watchdog, IBM/Drain3):

  new      a warning/error template first seen in the last NEW_S, after the NF has WARMUP_S of history
  spike    a warning/error template at >= SPIKE_FACTOR x its own baseline rate (and >= SPIKE_MIN lines)
  silence  a template the NF logged steadily (a heartbeat, a periodic update) that stopped

Nothing here decides what is WRONG: it says what CHANGED in what an NF says. relevance() then keeps for
diagnosis only the anomalies tied to a failing service (same time, or the same IMSI/IP/TEID); the rest stay
visible but are not diagnosed ("perceive everything, diagnose only what matters").
"""
from __future__ import annotations

import re
import time
from collections import deque

from TossiANAF_core import nflog

WARMUP_S = 1800            # history an NF needs before a pattern can be "new"
NEW_S = 600
WIN_S = 300
SPIKE_FACTOR, SPIKE_MIN = 4.0, 5
SILENCE_LOOKBACK_S, SILENCE_GAP_S, SILENCE_COVER = 3600, 600, 0.8
MAX_TEMPLATES = 3000

_MASKS = [
    (re.compile(r"urn:uuid:[0-9a-f-]{36}|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<UUID>"),
    (re.compile(r"\b(imsi|suci|supi)-[\w-]+", re.I), "<UEID>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{12,}\b", re.I), "<HEX>"),
    (re.compile(r"\d{4}-\d\d-\d\dT[\d:.]+Z?|\d{4}/\d\d/\d\d \d\d:\d\d:\d\d"), "<TIME>"),
    (re.compile(r"(?<![\w.])-?\d+(?:\.\d+)?(?![\w])"), "<NUM>"),
]
_ERRWORD = re.compile(r"\b(error|errors|fail|failed|failure|refused|timeout|timed out|unavailable|reject(ed)?|"
                      r"panic|fatal|abort(ed|ing)?|exceeded|not found|no response|mismatch|invalid|expire[sd]?|"
                      r"denied|unreachable|reset by peer|broken pipe|segmentation)\b", re.I)
_ZAP = re.compile(r"^\S+\t(DEBUG|INFO|WARN|ERROR|DPANIC|PANIC|FATAL)\t(\S+)\t(.*?)(\t\{.*)?$")
_GLOG = re.compile(r"^([IWEF])\d{4} \d\d:\d\d:\d\d\.\d+\s+\d+\s+(\S+)\]\s?(.*)$")
_LVL = {"I": "INFO", "W": "WARN", "E": "ERROR", "F": "FATAL", "DPANIC": "FATAL", "PANIC": "FATAL"}
_RANK = {"FATAL": 3, "ERROR": 2, "WARN": 1, "INFO": 0, "DEBUG": 0}


def parse(line: str) -> tuple[str, str]:
    """-> (level, message-with-origin) for TossiCore and zap NF lines, glog, python logging and plain Go/stdlib lines."""
    n = nflog.parse(line)
    if n and n.shape == "tossi":              # origin: the NF's area (TossiCore lines name the code only from WARN up)
        return _LVL.get(n.level, n.level), f"{n.nf}.{n.category} {n.msg}"
    m = _ZAP.match(line)
    if m:
        return _LVL.get(m.group(1), m.group(1)), f"{m.group(2).split(':')[0]} {m.group(3)}"
    m = _GLOG.match(line)
    if m:
        return _LVL[m.group(1)], f"{m.group(2).split(':')[0]} {m.group(3)}"
    s = line.strip()
    if re.match(r"^(panic:|fatal error:|Signal: \d+|\*\*\* Check failure)", s):
        return "FATAL", s
    for word, lvl in (("CRITICAL", "FATAL"), ("ERROR", "ERROR"), ("WARNING", "WARN"), ("WARN", "WARN")):
        if re.search(rf"\b{word}\b", s):
            return lvl, s
    return ("ERROR" if _ERRWORD.search(s) else "INFO"), s


def mask(msg: str) -> str:
    for rx, tok in _MASKS:
        msg = rx.sub(tok, msg)
    return re.sub(r"\s+", " ", msg).strip()[:300]


def _drain():
    try:
        from drain3 import TemplateMiner  # type: ignore
        from drain3.template_miner_config import TemplateMinerConfig  # type: ignore
    except Exception:  # noqa: BLE001
        return None
    cfg = TemplateMinerConfig()
    cfg.drain_sim_th, cfg.drain_depth, cfg.drain_max_clusters = 0.5, 4, MAX_TEMPLATES
    cfg.profiling_enabled = False
    return TemplateMiner(config=cfg)


class Tracker:
    """The templates one NF container logged, with when each occurred."""

    def __init__(self):
        self.t: dict[str, dict] = {}
        self.first_t: float | None = None
        self._miner = _drain()

    def add(self, t: float, line: str) -> None:
        if self._miner is None and len(self.t) >= MAX_TEMPLATES:
            return
        level, msg = parse(line)
        if not msg or msg.startswith(("\t/", "/usr/local/go/", "goroutine ")) or re.match(r"^\s*[\w./]+\(.*\)$", msg):
            return                                # stack-trace frames belong to the panic line before them
        masked = mask(msg)
        key = masked
        if self._miner is not None:
            try:
                key = f"d{self._miner.add_log_message(masked)['cluster_id']}"
            except Exception:  # noqa: BLE001
                key = masked
        self.first_t = self.first_t or t
        e = self.t.get(key)
        if e is None:
            e = self.t[key] = {"id": key, "template": masked, "level": level, "first": t, "count": 0,
                               "times": deque(maxlen=600), "example": line.strip()[:300]}
        if _RANK.get(level, 0) > _RANK.get(e["level"], 0):
            e["level"] = level
        e["count"] += 1
        e["last"], e["example"] = t, line.strip()[:300]
        e["times"].append(t)

    def anomalies(self, now: float | None = None) -> list[dict]:
        now = now or time.time()
        if not self.first_t:
            return []
        hist = now - self.first_t
        out = []
        for e in self.t.values():
            ts = e["times"]
            sev = _RANK.get(e["level"], 0) >= 1 or bool(_ERRWORD.search(e["template"]))
            recent = sum(1 for x in ts if now - x <= WIN_S)
            if sev and now - e["first"] <= NEW_S and recent and (hist >= WARMUP_S or _RANK.get(e["level"], 0) >= 2):
                out.append({**_brief(e), "kind": "new", "recent": recent, "baseline": 0.0,
                            "from": e["first"], "to": e["last"]})
                continue
            older = [x for x in ts if x < now - WIN_S]
            span = max((now - WIN_S) - max(self.first_t, ts[0] if ts else now), WIN_S)
            base = len(older) / (span / WIN_S) if older else 0.0
            if sev and recent >= SPIKE_MIN and older and recent >= SPIKE_FACTOR * max(base, 0.5):
                out.append({**_brief(e), "kind": "spike", "recent": recent, "baseline": round(base, 2),
                            "from": min(x for x in ts if now - x <= WIN_S), "to": e["last"]})
                continue
            if hist >= SILENCE_LOOKBACK_S + SILENCE_GAP_S and now - e["last"] >= SILENCE_GAP_S:
                lo, hi = now - SILENCE_GAP_S - SILENCE_LOOKBACK_S, now - SILENCE_GAP_S
                buckets = {int((x - lo) // WIN_S) for x in ts if lo <= x < hi}
                if len(buckets) >= SILENCE_COVER * (SILENCE_LOOKBACK_S / WIN_S):
                    out.append({**_brief(e), "kind": "silence", "recent": 0, "from": e["last"], "to": now,
                                "baseline": round(sum(1 for x in ts if lo <= x < hi) / (SILENCE_LOOKBACK_S / WIN_S), 2)})
        kind_rank = {"new": 2, "spike": 1, "silence": 1}
        out.sort(key=lambda a: (_RANK.get(a["level"], 0), kind_rank[a["kind"]], a["last"]), reverse=True)
        return out

    def size(self) -> int:
        return len(self.t)


def _brief(e: dict) -> dict:
    return {"template": e["template"], "level": e["level"], "first": e["first"], "last": e.get("last", e["first"]),
            "count": e["count"], "example": e["example"]}


def describe(a: dict) -> str:
    when = time.strftime("%H:%M:%S", time.gmtime(a["first" if a["kind"] == "new" else "last"]))
    if a["kind"] == "new":
        what = f"NEW {a['level']} pattern since {when} ({a['recent']}x in {WIN_S // 60} min)"
    elif a["kind"] == "spike":
        what = f"{a['level']} pattern SPIKING: {a['recent']}x in {WIN_S // 60} min vs ~{a['baseline']} normally"
    else:
        what = f"periodic pattern went SILENT (last {when}; normally ~{a['baseline']} per {WIN_S // 60} min)"
    return f"{what}: '{a['template'][:160]}'"


# ---- relevance: which anomalies belong to a failing service -------------------------------------------
_SERVICE = ("ue:", "ue-journey:", "ue-service:", "pdu:", "hop:", "bess-session:", "bess-uplink:", "bess-downlink:", "ng-setup", "gnb-n2",
            "sbi:", "n4-", "pfcp-", "subscriber:")
_IDS = re.compile(r"\b\d{15}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b|TEID \d+")


def relevance(facts: list[dict], near_s: int = 300) -> None:
    """In place: a log:<nf> fact keeps only the anomalies tied to a failing service fact — overlapping it in
    time or naming the same UE/IP/TEID — or a crash-level (FATAL) one. Anything else: n/a, still visible."""
    now = time.time()
    failing = [f for f in facts if f["status"] == "fail" and f["id"].startswith(_SERVICE)]
    onsets = [float(f.get("since") or f.get("at") or f.get("collected_at") or now) for f in failing]
    ids = set()
    for f in failing:
        ids |= set(_IDS.findall(str(f.get("evidence", ""))))
    for f in facts:
        an = f.get("anomalies")
        if not f["id"].startswith("log:") or f["status"] != "fail" or not an:
            continue
        f["all_anomalies"] = list(an)                # triage sees every one; diagnosis roots only the relevant
        keep, why, tied, by_time_only = [], [], set(), True
        for a in an:
            hit = [i for i in ids if i in a["example"]]
            near_f = [g["id"] for g, o in zip(failing, onsets) if a["from"] <= o + near_s and a["to"] >= o - near_s]
            if a["level"] == "FATAL":
                keep.append(a); why.append("crash-level"); by_time_only = False
            elif failing and (hit or near_f):
                keep.append(a); why.append(f"shares {hit[:2]}" if hit else "at the time a service failed")
                if hit:
                    by_time_only = False
                tied |= set(near_f)
        if keep:
            f["anomalies"], f["relevant"] = keep, sorted(set(why))
            if by_time_only and tied:
                # linked to the failing service only by TIME: churn around that failure, explained by whatever explains
                # it (causality) — not a root of its own that would get model time
                f["tied_to"] = sorted(tied)
            f["evidence"] = (f"{len(keep)} anomalous pattern(s) tied to a failing service ({', '.join(sorted(set(why)))}): "
                             + " | ".join(describe(a) for a in keep[:3]))
        else:
            f.update(ok=None, status="n/a", fix=None, relevant=[],
                     evidence=f"n/a — {len(an)} anomalous pattern(s), none tied to a failing service: "
                              + " | ".join(describe(a) for a in an[:3]))
