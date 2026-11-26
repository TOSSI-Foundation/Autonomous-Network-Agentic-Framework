# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
gnb_state.py — live gNB connectivity tracker, reconstructed from AMF NGAP logs.

The agent needs to know one operational truth before it decides anything: *is a gNB actually
connected to the AMF right now?* A PFCP heartbeat failing (or a throughput ceiling, or a downlink
gap) is URGENT under live traffic but LATENT on an idle core — so before escalating a
service-dependent fault the loop asks this module "is the core serving?".

It is a small NGAP state machine driven by the AMF log stream (TS 38.413):

  * NG Setup Response          -> a gNB completed NG Setup   => mark CONNECTED
  * NG Setup Failure           -> a gNB tried but was rejected (PLMN/TAC/AMF-networking mismatch)
                                  => this is almost always a RAN-side (external) misconfig, NOT a
                                     core fault -> RECORD it so the loop can NOTIFY the operator.
  * SCTP shutdown / NGReset /  -> the association dropped     => mark DISCONNECTED
    RAN removed / context rel.

Multiple gNBs (and repeated connect/disconnect as UEs come and go) are handled by keying on the
best-available RAN identity (GlobalRANNodeID / gNB-id / gNB name / SCTP peer address). "Connected
right now" = at least one RAN key whose LAST transition was an establishment. Overlapping log
windows are safe (dict/set semantics are idempotent), and an entry self-heals via a TTL if we ever
miss its release. Every phrase is env-overridable because AMF builds word NGAP events differently.

State is process-global: the master loop perceives the CP domain (with AMF logs) before the UPF
domain each cycle, so a single shared view serves both.
"""
from __future__ import annotations

import os
import re
import threading
import time
from collections import deque

from TossiANAF_core import config
from TossiANAF_core.names import CORE, NS

# --- NGAP event phrasings (omec / free5gc AMF defaults; override via env) ------------------- #
_RE_ESTAB = re.compile(os.getenv(
    "GNB_ESTAB_RE",
    r"NG.?Setup.?Response|Send\s+NG.?Setup\s+Response|SendNGSetupResponse|"
    r"handle NG Setup request.*(succe|accept)|NGSetup.*success|NG Setup accepted"), re.I)
_RE_FAIL = re.compile(os.getenv(
    "GNB_FAIL_RE",
    r"NG.?Setup.?Failure|Send\s+NG.?Setup\s+Failure|SendNGSetupFailure|NG Setup refused"), re.I)
_RE_DOWN = re.compile(os.getenv(
    "GNB_DOWN_RE",
    r"SCTP.*(SHUTDOWN|COMM_LOST|shutdown|closed|lost)|Remove\s+Ran|Delete\s+RAN|"
    r"RAN.*(closed|removed)|NGReset|handle NG Reset|NG reset (received|acknowledged)|association.*(down|release)"), re.I)
# ONGOING NGAP/NAS exchange with a gNB — LIVENESS proof that an association is up RIGHT NOW even when we
# never saw (or have aged out) the one-time NG Setup Response. Without this, connectivity is lost on every
# agent restart until the gNB happens to re-run NG Setup. NOT a disconnect signal — a keep-alive.
_RE_ACTIVE = re.compile(os.getenv(
    "GNB_ACTIVE_RE",
    r"gnbid match|InitialUEMessage|Handle\s+InitialUEMessage|Handle\s+InitialRegistration|Initial registration started|"
    r"Registration request received|Service request received|Initial UE Message|Initial\s+context\s+setup|"
    r"context set up at the gNB|"
    r"Downlink\s+Nas\s+Transport|Uplink\s+Nas\s+Transport|InitialContextSetup|PDU\s+Session\s+Resource|"
    r"UE\s+Context\s+Release|queuing ngap message"), re.I)
# reasons an NG Setup was rejected (TS 38.413 §9.3.1.2 cause) — surfaced to the operator
_RE_CAUSE = re.compile(r"(NG Setup refused:[^,;]*?(?=  |$)|cause[^,;]*|Unknown\s+PLMN[^,;]*|Served\s+TAI[^,;]*|"
                       r"Supported TAI length: 0|TAC[^,;]*|PLMN[^,;]*)", re.I)
# RAN identity, best-effort, in preference order
# an identity needs an explicit key:value / key=value separator — NOT bare whitespace, otherwise the
# AMF's routine `gnbid match` line yields a phantom gNB literally named "match".
_RE_ID = re.compile(r"(?:GlobalRANNodeID|RanId|gNB[- ]?ID|GNBName|gNBName|NodeName)"
                    r"[\"']?\s*[=:]\s*[\"']?([A-Za-z0-9:._-]+)", re.I)
_RE_ADDR = re.compile(r"(?:Addr|from|peer|RemoteAddr)[\"'=:\s]+(\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?)", re.I)
_RE_PLMN = re.compile(r"(?:PLMN|mcc/?mnc)[\"'=:\s]+(\d{5,6}|\d{3}[/-]\d{2,3})", re.I)
_RE_TAC = re.compile(r"TAC[\"'=:\s]+(\d+)", re.I)

STALE_TTL_S = int(os.getenv("GNB_STALE_TTL_S", "1800"))   # drop a gNB never re-observed for this long
FAIL_WINDOW_S = int(os.getenv("GNB_FAIL_WINDOW_S", "600"))  # NG-Setup-failure is "recent" within this
_MAX_FAILS = 50
_MAX_EVENTS = 200

_lock = threading.Lock()
_connected: dict[str, dict] = {}          # ran_key -> {since, last_seen, name, plmn, tac, addr}
_failures: deque[dict] = deque(maxlen=_MAX_FAILS)   # recent NG Setup failures (RAN-side)
_events: deque[dict] = deque(maxlen=_MAX_EVENTS)    # transition timeline (for the UI)
_seen_lines: deque[str] = deque(maxlen=4000)        # dedup across overlapping log windows
_seen_set: set[str] = set()


def _now() -> float:
    return time.time()


def _ident(line: str) -> tuple[str, dict]:
    """Best-effort RAN identity + metadata parsed from one NGAP log line."""
    meta = {}
    m = _RE_ID.search(line)
    if m:
        meta["name"] = m.group(1)
    a = _RE_ADDR.search(line)
    if a:
        meta["addr"] = a.group(1)
    p = _RE_PLMN.search(line)
    if p:
        meta["plmn"] = p.group(1)
    t = _RE_TAC.search(line)
    if t:
        meta["tac"] = t.group(1)
    key = meta.get("name") or meta.get("addr") or "gnb"   # fallback: single-gNB tracking
    return key, meta


def _dedup(line: str) -> bool:
    """Return True the FIRST time a physical log line is seen (timestamp makes it unique)."""
    sig = line.strip()
    if not sig or sig in _seen_set:
        return False
    _seen_set.add(sig)
    _seen_lines.append(sig)
    if len(_seen_lines) == _seen_lines.maxlen:            # bound the dedup set with the ring
        old = _seen_lines.popleft()
        _seen_set.discard(old)
    return True


def observe(amf_log: str) -> None:
    """Feed the AMF log window through the NGAP state machine (call each perceive cycle)."""
    if not amf_log:
        _expire()
        return
    with _lock:
        for raw in amf_log.splitlines():
            line = raw.rstrip()
            if not _dedup(line):
                continue
            # order matters: FAILURE must win over the word "NGSetup" in the same line
            if _RE_FAIL.search(line):
                key, meta = _ident(line)
                cause = ""
                cm = _RE_CAUSE.search(line)
                if cm:
                    cause = cm.group(1).strip()[:160]
                fail = {"when": _now(), "ran": key, "cause": cause or "unspecified",
                        "plmn": meta.get("plmn", ""), "tac": meta.get("tac", ""),
                        "addr": meta.get("addr", ""), "line": line.strip()[:240]}
                _failures.append(fail)
                _events.append({"when": _now(), "type": "ng-setup-failure", "ran": key,
                                "detail": cause or line.strip()[:120]})
                continue
            if _RE_ESTAB.search(line):
                key, meta = _ident(line)
                cur = _connected.get(key, {})
                _connected[key] = {"since": cur.get("since", _now()), "last_seen": _now(),
                                   "name": meta.get("name", cur.get("name", key)),
                                   "plmn": meta.get("plmn", cur.get("plmn", "")),
                                   "tac": meta.get("tac", cur.get("tac", "")),
                                   "addr": meta.get("addr", cur.get("addr", ""))}
                if not cur:
                    _events.append({"when": _now(), "type": "gnb-connected", "ran": key})
                continue
            if _RE_DOWN.search(line):
                key, _ = _ident(line)
                if key in _connected:
                    _connected.pop(key, None)
                    _events.append({"when": _now(), "type": "gnb-disconnected", "ran": key})
                elif key == "gnb" and _connected:
                    # release line carried no id but we track a single gNB -> drop it
                    gone = next(iter(_connected))
                    _connected.pop(gone, None)
                    _events.append({"when": _now(), "type": "gnb-disconnected", "ran": gone})
                continue
            if _RE_ACTIVE.search(line):
                # liveness: a gNB is exchanging NGAP/NAS => it is connected NOW. Refresh it, or record it
                # as connected if we never observed its NG Setup (e.g. it connected before this process /
                # log window started). This makes connectivity robust to agent restarts.
                key, meta = _ident(line)
                cur = _connected.get(key)
                if cur:
                    cur["last_seen"] = _now()
                else:
                    _connected[key] = {"since": _now(), "last_seen": _now(),
                                       "name": meta.get("name", key), "plmn": meta.get("plmn", ""),
                                       "tac": meta.get("tac", ""), "addr": meta.get("addr", key)}
                    _events.append({"when": _now(), "type": "gnb-connected", "ran": key,
                                    "detail": "inferred from live NGAP/NAS activity"})
                continue
        _expire_locked()


def _expire_locked() -> None:
    cutoff = _now() - STALE_TTL_S
    for k in [k for k, v in _connected.items() if v.get("last_seen", 0) < cutoff]:
        _connected.pop(k, None)
        _events.append({"when": _now(), "type": "gnb-expired", "ran": k})


def _expire() -> None:
    with _lock:
        _expire_locked()


# --- AUTHORITATIVE truth: the AMF kernel's live N2 SCTP associations ---------------------------- #
# The log tracker above is only a fallback: NG Setup is logged once, disconnects are logged as
# `connection[addr: <nil>] closed` (no peer!), and it forgets on every process restart. The AMF's
# gnb_session_profile metric never removes closed associations (every gNB restart adds a stale
# "Connected" series). The only exact source is the kernel SCTP table on the AMF's N2 port:
# ESTABLISHED associations = gNBs connected RIGHT NOW. The metric is used only to LABEL each live
# peer (gNB id / TAC) by its exact ip:port, so stale series fall away. Any agent allowed to exec into
# the AMF reads it and PUBLISHES it to the status API; every other agent (and the portal) consumes
# that one published value — so there is a single truth, not one per process.
N2_PORT = int(os.getenv("AMF_N2_PORT", "38412"))
TRUTH_MAX_AGE_S = int(os.getenv("GNB_TRUTH_MAX_AGE_S", "150"))
STATUS_API_URL = os.getenv("STATUS_API_URL", f"http://master-agent.{NS}:8090").rstrip("/")
_SCTP_ROW = re.compile(r"^\s*\S+\s+\S+\s+\d+\s+\d+\s+(\d+)\s+(?:\S+\s+){6}(\d+)\s+(\d+)\s+(.*?)<->\s*(.*?)\s+\d+\s+\d+\s")
_SCTP_ESTABLISHED = 3          # linux sctp_state_t: 3 = ESTABLISHED
_truth: dict | None = None     # {"ts", "source", "reader", "gnbs": [...]}


def _parse_sctp_assocs(txt: str, port: int = N2_PORT) -> list[str]:
    """/proc/net/sctp/assocs -> ['ip:port', ...] of ESTABLISHED peers on the local N2 port."""
    peers = []
    for ln in txt.splitlines():
        m = _SCTP_ROW.match(ln)
        if not m or int(m.group(1)) != _SCTP_ESTABLISHED or int(m.group(2)) != port:
            continue
        raddrs = m.group(5).split()
        primary = next((a for a in raddrs if a.startswith("*")), raddrs[0] if raddrs else "")
        if primary:
            peers.append(f"{primary.lstrip('*')}:{m.group(3)}")
    return peers


def _listening(txt: str, port: int = N2_PORT) -> bool | None:
    """/proc/net/sctp/eps -> does an endpoint listen on the N2 port (None: no eps table in the text)."""
    if "ENDPT" not in txt:
        return None
    for ln in txt.split("ENDPT", 1)[1].splitlines()[1:]:
        cols = ln.split()
        if len(cols) > 5 and cols[5].isdigit() and int(cols[5]) == port:
            return True
    return False


def _metric_labels() -> dict[str, dict]:
    """AMF gnb_session_profile series keyed by their exact 'ip:port' -> {id, tac}."""
    import json
    import urllib.parse
    import urllib.request

    from TossiANAF_core import config
    try:
        from TossiANAF_core import target
        url = target.http_url(f"{config.PROM_URL}/api/v1/query?query={urllib.parse.quote('gnb_session_profile')}")
        with urllib.request.urlopen(url, timeout=10) as r:
            res = json.loads(r.read())["data"]["result"]
        return {s["metric"].get("ip", ""): s["metric"] for s in res}
    except Exception:  # noqa: BLE001
        return {}


def watches_core(target: str | None = None) -> bool:
    """Whether an agent watching `target` (TOSSIANAF_TARGET, "<server>/<stack>[+<stack>...]") watches a TossiCore core.
    Only such an agent reads the AMF's N2 truth and publishes it: an agent of another server's RAN, or of another 5G core
    there, must not put that AMF's gNBs on TossiCore's count. No target: a single-core install, the one core."""
    t = os.getenv("TOSSIANAF_TARGET", "") if target is None else str(target)
    if not t:
        return True
    return CORE in t.split("/", 1)[-1].split("+")


def accept_truth(body: dict) -> bool:
    """(master) A published N2 truth is TossiCore's only when the agent that read it watches a TossiCore core."""
    return body.get("source") == "amf-kernel-sctp" and watches_core(str(body.get("target") or ""))


def read_kernel_truth(reader: str = "") -> dict | None:
    """Read the AMF's live N2 associations. None if this agent may not exec into the AMF."""
    from TossiANAF_core import tools
    pods = tools.pods_with_container("amf", "amf", running=True)
    if not pods:
        return None
    peers, read, listen = [], 0, []
    for pod in pods:                       # every AMF replica: a gNB holds N2 with ONE of them
        out = tools._pod_exec("amf", ["cat", "/proc/net/sctp/assocs", "/proc/net/sctp/eps"], container="amf", pod=pod)
        if "ASSOC" not in out or "Forbidden" in out:
            continue
        read += 1
        peers += [p for p in _parse_sctp_assocs(out.split(" ENDPT", 1)[0]) if p not in peers]
        listen.append(_listening(out))
    if not read or read < len(pods):       # a replica we could not read: the truth would be partial
        return None
    labels = _metric_labels()
    gnbs = []
    for peer in peers:
        lab = labels.get(peer, {})
        gnbs.append({"ran": lab.get("id") or peer, "name": lab.get("id") or peer, "addr": peer,
                     "tac": lab.get("tac", ""), "plmn": "", "since": None, "last_seen": _now()})
    stale = sorted(k for k, v in labels.items() if v.get("state") == "Connected" and k not in
                   {g["addr"] for g in gnbs})
    # the AMF side of N2: does every replica LISTEN on the N2 port (the kernel's endpoint table)? A gNB without N2
    # while the AMF listens is the gNB's side (or its path); an AMF that does not listen is the AMF's side
    known = [x for x in listen if x is not None]
    return {"ts": _now(), "source": "amf-kernel-sctp", "reader": reader, "target": os.getenv("TOSSIANAF_TARGET", ""),
            "gnbs": gnbs,
            "stale_metric_series": stale, "listening": all(known) if known else None}


def set_truth(t: dict) -> None:
    global _truth
    if t and isinstance(t.get("gnbs"), list):
        with _lock:
            _truth = {**t, "ts": float(t.get("ts") or _now())}


def _truth_fresh() -> dict | None:
    t = _truth
    return t if t and _now() - t["ts"] <= TRUTH_MAX_AGE_S else None


def refresh(reader: str = "") -> str:
    """Once per perceive cycle: read the kernel truth if permitted (then publish it), else adopt the
    truth another agent published. Returns the source now in effect (for the CONTEXT log)."""
    import json
    import urllib.request
    t = read_kernel_truth(reader) if watches_core() else None
    if t:
        set_truth(t)
        try:
            req = urllib.request.Request(f"{STATUS_API_URL}/api/v1/agents/gnb", json.dumps(t).encode(),
                                         config.auth_headers())
            urllib.request.urlopen(req, timeout=5).close()
        except Exception:  # noqa: BLE001
            pass
        return "amf-kernel-sctp (read)"
    try:
        with urllib.request.urlopen(f"{STATUS_API_URL}/api/v1/agents/gnb", timeout=5) as r:
            pub = json.loads(r.read())
        if pub.get("source") == "amf-kernel-sctp" and pub.get("truth_ts"):
            set_truth({"ts": pub["truth_ts"], "source": pub["source"], "reader": pub.get("reader", ""),
                       "gnbs": pub.get("gnbs", []), "listening": pub.get("listening")})
    except Exception:  # noqa: BLE001
        pass
    return "amf-kernel-sctp (published)" if _truth_fresh() else "ngap-log-inferred (fallback)"


# --- read side (perception / status API / UI) -------------------------------------------------- #
def connected() -> bool:
    t = _truth_fresh()
    if t:
        return bool(t["gnbs"])
    with _lock:
        return bool(_connected)


def truth_connected() -> bool | None:
    """Kernel-truth answer only: None when no fresh AMF SCTP read exists (log inference is not truth)."""
    t = _truth_fresh()
    return bool(t["gnbs"]) if t else None


def amf_listening() -> bool | None:
    """Does the AMF listen on N2 (kernel endpoint table, fresh read by this agent)? None: not known."""
    t = _truth_fresh()
    return t.get("listening") if t else None


def connected_gnbs() -> list[dict]:
    t = _truth_fresh()
    if t:
        return list(t["gnbs"])
    with _lock:
        return [{"ran": k, **v} for k, v in _connected.items()]


def recent_failures(window_s: int = FAIL_WINDOW_S) -> list[dict]:
    cutoff = _now() - window_s
    with _lock:
        return [f for f in _failures if f["when"] >= cutoff]


def snapshot() -> dict:
    """Full connectivity view for the status API / TossiANAF portal."""
    t = _truth_fresh()
    with _lock:
        log_gnbs = [{"ran": k, "since": v.get("since"), "last_seen": v.get("last_seen"),
                     "name": v.get("name"), "plmn": v.get("plmn"), "tac": v.get("tac"),
                     "addr": v.get("addr")} for k, v in _connected.items()]
        fails = list(_failures)[-10:]
        events = list(_events)[-30:]
    gnbs = list(t["gnbs"]) if t else log_gnbs
    return {"connected": bool(gnbs), "count": len(gnbs), "gnbs": gnbs,
            "source": t["source"] if t else "ngap-log-inferred",
            "truth_ts": t["ts"] if t else None, "reader": (t or {}).get("reader", ""),
            "stale_metric_series": (t or {}).get("stale_metric_series", []),
            "listening": (t or {}).get("listening"),
            "recent_failures": [f for f in fails if f["when"] >= _now() - FAIL_WINDOW_S],
            "all_failures": fails, "events": events, "ts": _now()}
