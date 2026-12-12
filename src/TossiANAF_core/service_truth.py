# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
service_truth.py — does the network deliver its service RIGHT NOW? One definition for every agent (operator 2026-10-21:
"why can't it perceive correctly ... same for verify and learn").

The service is delivered when at least one UE is registered, holds a PDU session, and its data crosses the user plane
both ways (its uplink reaches the wire toward the UPF, replies come back toward the gNB). That is the ground truth:
  * a config that serves becomes the baseline (never 'the last config without a failing proxy check');
  * while the service works, a failing PROXY check (OFH lateness, a CPU recommendation, a KPI, a config diff) is a
    degradation to report — never a reason to change the running network;
  * the master records the whole stack as known-good once it has served for a while.
Per-NF proxy checks stay as they are: they explain WHY a service fails; they do not decide THAT it fails.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.request
from TossiANAF_core.names import NS

STATUS_API_URL = os.getenv("STATUS_API_URL", f"http://master-agent.{NS}:8090").rstrip("/")
# the facts that ARE the user's service; anything else is a proxy of it
# + a UE pool whose full-size TCP cannot cross N3 (UE MTU + GTP-U > N3 MTU, no clamp): proven structurally, it IS the
# users' service — pages crawl, speed tests stall — not a proxy (live 2026-10-29: "the service is delivered", the clamp
# refused for it while the phone could not run a speed test)
# a UPF that cannot forward is every UE's data path, failing — before any UE check can show it (live 2026-10-29: empty
# BESS access/core routes in AF_XDP mode were parked as "not affecting the service" while the phone had no 5G data)
UPF_FORWARDING = ("bess-pipeline", "bess-access-routes", "bess-core-routes", "upf-next-hops", "upf-gateway-neighbors", "upf-xdp-queues",
                  "upf-ports-receiving")
USER_LEVEL = ("ue:", "pdu:", "hop:", "subscriber:", "gnb-n2", "sbi:", "ue-mss:") + UPF_FORWARDING
# the trace's hops (BESS), and the eUPF's own counters — every user plane must be able to say "data crossed" (live
# 2026-10-31: on the eUPF nothing was ever judged served, so known-good and the boot units still held the BESS layout)
_UP = ("hop:uplink-on-wire", "hop:upf-ingress", "eupf-uplink-arriving")
# downlink counts only once it leaves the UPF toward the gNB: hop:downlink-return is the internet's reply reaching the
# SERVER (live 2026-11-14: it vouched 'data both ways' while the UPF dropped every downlink packet to a gNB on another
# server, and the served-phone gate held back the repair)
_DOWN = ("hop:downlink-to-gnb", "hop:upf-downlink-forward", "eupf-downlink-leaving")
# any of these failing means the phones get no downlink, whatever else crosses
_DL_DEAD = ("hop:upf-downlink-forward", "hop:downlink-to-gnb", "upf-route-to-gnb")


# an IDLE UE is served: registered, in session, and its data crossed the user plane both ways within this window. Only a
# hop that FAILS ends it (live 2026-10-21: the phone idled 12 s, the data hops read 'unknown', 'served' flipped off and
# the portal fell back to 'registration / F1: failing'; 5 min of continuous service never added up)
IDLE_HOLD_S = int(os.getenv("TOSSIANAF_SERVED_IDLE_HOLD_S", "900"))
# a user-plane trace is evidence of NOW only while it is fresh (live 2026-10-21: the LAN between the RAN and the core was
# cut at 08:51:38; a trace from 08:51:16 kept 'data both ways' true for minutes and every incident was hidden as noise)
HOP_FRESH_S = int(os.getenv("TOSSIANAF_SERVED_HOP_FRESH_S", "60"))
_DATA_SEEN: dict = {}
# the layers (TossiANAF_core.layers) that carry a UE's data, plus the host state the stack served with: a MEASURED failure in
# them ends the idle hold — an idle phone is not served by a path that is broken (live 2026-10-22: the UPF refused every
# PFCP association and dropped the phone's uplink; the hold kept 'served', every row was noise, no repair ran)
PATH_LAYERS = ("n4", "host-datapath", "upf-bess", "user-plane")
# a path check counts only while it is FRESH (live 2026-10-22: a reading taken while routectl restarted — routes empty —
# was not refreshed for 150 s and kept 'not served' after the phone's data was back)
PATH_FRESH_S = int(os.getenv("TOSSIANAF_SERVED_PATH_FRESH_S", "120"))
PATH_STATE = ("known-good:",)
_IMSI = re.compile(r"imsi-?(\d{14,15})")


def serving(facts: list[dict], now: float | None = None) -> tuple[bool, str]:
    """(True, evidence) when a registered UE has a PDU session and its data crosses (or recently crossed) the user
    plane both ways."""
    now = now or time.time()
    by = {f["id"]: f for f in facts if isinstance(f, dict) and f.get("id")}
    st = lambda i: (by.get(i) or {}).get("status")                    # noqa: E731
    ues = sorted(i.split(":", 1)[1] for i in by if i.startswith("ue:") and st(i) == "ok")
    # the SMF's session store holds the phone's session (real SIM numbers), or its log's outcome says so: the log hides
    # the SIM (supi=<redacted>), so its outcome alone matched no phone and every service read "no PDU session" (live
    # 12-12, three: the UE browsing, every verified fix refused learning)
    stored = {_imsi(x.get("imsi")) for f in facts if isinstance(f, dict) and f.get("id") == "smf-sessions"
              for x in f.get("list") or [] if isinstance(x, dict) and x.get("ip")}
    with_pdu = [u for u in ues if st(f"pdu:{u}") == "ok" or u in stored]
    fresh = lambda i: now - float((by.get(i) or {}).get("collected_at") or now) <= HOP_FRESH_S   # noqa: E731
    # the trace's hops, or the UPF's own per-UE counters (every cycle; the trace samples 12 s windows and missed a
    # browsing phone for minutes, live 2026-10-22)
    up = next((i for i in _UP if st(i) == "ok" and fresh(i)), None) or \
        next((i for i in sorted(by) if i.startswith("bess-uplink:") and st(i) == "ok" and fresh(i)), None)
    down = next((i for i in _DOWN if st(i) == "ok" and fresh(i)), None) or \
        next((i for i in sorted(by) if i.startswith("bess-downlink:") and st(i) == "ok" and fresh(i)), None)
    broken = [i for i in (*_UP, *_DOWN) if st(i) == "fail"]
    dl_dead = [i for i in _DL_DEAD if st(i) == "fail" and fresh(i)]     # a stale reading never decides (live 10-22)
    if with_pdu and up and down and not dl_dead:
        _DATA_SEEN.update({u: now for u in with_pdu})
        return True, (f"UE {with_pdu[0]} registered with a PDU session; data both ways ({up}, {down})"
                      + (f"; {len(with_pdu)} UE(s) served" if len(with_pdu) > 1 else ""))
    gone = _path_gone(by, {u for u in with_pdu})
    if gone:
        # the idle hold vouches for a path that is still there; a server down or restarting, or the gNB off N2, ends
        # it at once (live 2026-10-21: three rebooted, the core still held the UE registered, 'served' stayed true for
        # 15 min — every incident was shown as 'degraded while the service works' and the restores were held back)
        _DATA_SEEN.clear()
        return False, f"{gone} — idle UEs are not counted as served until data crosses again"
    recent = [u for u in with_pdu if u in _DATA_SEEN and now - _DATA_SEEN[u] <= IDLE_HOLD_S]
    if recent and not broken and not dl_dead:
        ago = int(now - _DATA_SEEN[recent[0]])
        return True, (f"UE {recent[0]} registered with a PDU session; idle now, data both ways {ago}s ago "
                      "(no user-plane hop failing)")
    miss = ("no registered UE" if not ues else "no PDU session" if not with_pdu else
            f"downlink does not reach the gNB: {dl_dead}" if dl_dead else
            f"user plane failing: {broken}" if broken else
            "no uplink on the wire" if not up else "no downlink back to the gNB")
    return False, miss


def _on_path(fid: str) -> bool:
    from TossiANAF_core.layers import LAYERS, layer
    n = layer(fid)
    return fid.startswith(PATH_STATE) or (n < len(LAYERS) and LAYERS[n][0] in PATH_LAYERS)


def _path_broken(by: dict, served: set[str], now: float | None = None) -> str:
    """The first measured, FRESH failure on the data path of the served UEs ('' when none). A fact about ANOTHER UE's
    own path (it names an IMSI that is not served — e.g. a stale session of a SIM that left) does not end their service."""
    now = now or time.time()
    for i, f in sorted(by.items()):
        if f.get("status") != "fail" or not _on_path(i):
            continue
        if now - float(f.get("collected_at") or now) > PATH_FRESH_S:
            continue
        named = set(_IMSI.findall(" ".join(str(f.get(k) or "") for k in ("supi", "imsi", "evidence"))))
        if named and not (named & {str(u).replace("imsi-", "") for u in served}):
            continue
        return f"the user plane is broken: {i} ({str(f.get('evidence') or '')[:80]})"
    return ""


def _path_gone(by: dict, served: set[str] | None = None) -> str:
    """Why the radio path may be gone now ('' when nothing says so): a watched server unreachable or waited for, a
    server still recovering from a restart, the link between two servers broken, a CU or the gNB without N2."""
    for i, f in by.items():
        if i.startswith("site-link:") and f.get("status") == "fail":
            return f"the link {i[10:].replace('~', ' <-> ')} is broken ({str(f.get('evidence') or '')[:80]})"
        if i.startswith("cu-n2:") and f.get("status") == "fail":
            return f"CU {i[6:]} holds no N2 association to the AMF"
        if i.startswith("server:") and (f.get("status") == "fail" or f.get("down_since")):
            return f"server {i[7:]} is down"
        if i.startswith("recovery:") and not ((f.get("recovery") or {}).get("done", True)):
            return f"server {i[9:]} is still recovering from a restart"
        if i.startswith("gnb-n2") and f.get("status") == "fail":
            return "the gNB is not associated with the AMF (N2)"
    # a MEASURED break on the served UEs' data path (live 2026-10-22: a deleted UE-pool route, a UPF refusing PFCP)
    return _path_broken(by, served or set())


_CACHE: dict = {"t": 0.0, "v": None}


def serving_now(ttl: float = 20.0) -> dict | None:
    """The master's current verdict {serving, evidence, since}; None when the master cannot be asked."""
    if time.time() - _CACHE["t"] < ttl:
        return _CACHE["v"]
    v = None
    try:
        with urllib.request.urlopen(f"{STATUS_API_URL}/api/v1/agents/serving", timeout=4) as r:
            v = json.load(r)
    except Exception:  # noqa: BLE001 — unknown is not 'serving': nothing is relaxed without the master's word
        v = None
    _CACHE.update(t=time.time(), v=v)
    return v


def is_user_level(fact_id: str) -> bool:
    return str(fact_id or "").startswith(USER_LEVEL)


# --- one phone at a time: attached? served? which SMF session is stale? -------------------------------------------- #
# Live 2026-10-25: sessions the SMF still held from a crash two days earlier — phones off, or re-attached since with a new
# session — were judged failures; their "repairs" (re-register, pfcp-agent / bessd / SMF restarts) knocked the one phone
# that was being served off the network four times in 35 min.

def attach_state(ue_fact: dict | None) -> str:
    """What the core says of one phone, from the CP agent's ue:<imsi> fact: 'attached' (registered, CONNECTED or IDLE —
    an idle phone still needs its session), 'detached' (not attached, rejected, refused, not registered) or 'unknown'
    (no fact: the AMF log does not reach back that far — absence is not detachment)."""
    if not ue_fact:
        return "unknown"
    if ue_fact.get("attach") in ("attached", "detached"):      # the AMF asked directly (tossicore_cp_agent.live)
        return ue_fact["attach"]
    ev = str(ue_fact.get("evidence") or "")
    if "registered since" in ev and "NOT registered" not in ev:
        return "attached"
    if ue_fact.get("status") == "fail" or "not currently attached" in ev or "rejected" in ev.lower() \
            or "never provisioned" in ev:
        return "detached"
    return "unknown"


def _imsi(x) -> str:
    m = _IMSI.search(str(x or "")) or re.fullmatch(r"(\d{14,15})", str(x or ""))
    return m.group(1) if m else ""


def _pdu_key(v) -> str:
    """A PDU session id as the AMF writes it ("1"), from the SMF store's 1.0 / 1 / "1"."""
    try:
        return str(int(float(v)))
    except (TypeError, ValueError):
        return str(v)


def annotate_sessions(sessions: list[dict], by_id: dict) -> list[dict]:
    """The SMF's sessions, each with `ue_state` (attach_state of its phone) and `superseded` (a NEWER session of the
    same phone with the same PDU session ID exists — one PDU session ID is one session, so the older record is stale;
    a different PDU ID, e.g. internet and ims, is a session of its own)."""
    out = []
    for s in sessions or []:
        if not isinstance(s, dict):
            continue
        im = _imsi(s.get("imsi"))
        others = [x for x in sessions if isinstance(x, dict) and x is not s]
        newer = [x for x in others if _imsi(x.get("imsi")) == im and im and str(x.get("pdu")) == str(s.get("pdu"))
                 and str(x.get("since") or "") > str(s.get("since") or "")]
        # one address is held by ONE session at a time: a newer session of ANOTHER phone on the same address means the
        # SMF gave it out again — this record is left over (live 2026-10-25: 192.168.64.1 listed for two phones)
        reused = [x for x in others if s.get("ip") and x.get("ip") == s.get("ip") and _imsi(x.get("imsi")) != im
                  and str(x.get("since") or "") > str(s.get("since") or "")]
        amf = (by_id.get(f"ue:{im}") or {}).get("amf_pdus") or {} if im else {}
        cur = s.get("amf_ref") or amf.get(_pdu_key(s.get("pdu")))
        replaced = cur if cur and s.get("ref") and cur != str(s.get("ref")) else ""
        if not replaced and s.get("ref") and isinstance(s.get("amf_refs"), list) and str(s["ref"]) not in s["amf_refs"]:
            replaced = "no session of the phone in the AMF"   # attached, and this session is not among its sessions
        out.append({**s, "ue_state": attach_state(by_id.get(f"ue:{im}")) if im else "unknown",
                    **({"replaced_in_amf": replaced} if replaced else {}),
                    **({"superseded_by": newer[0].get("ip")} if newer else {}),
                    **({"address_reused_by": _imsi(reused[0].get("imsi"))} if reused else {})})
    return out


def stale_reason(sess: dict | None) -> str:
    """'' when this SMF session may be a live one (judge it), else why it is a stale record no user depends on."""
    if not sess:
        return ""
    if sess.get("superseded_by"):
        return (f"the same phone has a newer session (PDU {sess.get('pdu')}, address {sess['superseded_by']}) — this "
                f"record from {sess.get('since') or '?'} is left over")
    if sess.get("address_reused_by"):
        return (f"its address {sess.get('ip')} now belongs to a newer session of imsi-{sess['address_reused_by']} — this "
                f"record from {sess.get('since') or '?'} is left over")
    if sess.get("replaced_in_amf"):
        what = ("does not hold this session" if str(sess["replaced_in_amf"]).startswith("no session") else
                f"holds another session for PDU {sess.get('pdu')} ({sess['replaced_in_amf']})")
        return (f"the phone's live context in the AMF {what}; this SMF record ({sess.get('ref')}, address "
                f"{sess.get('ip')}) is no session the phone uses — left over: nothing is restarted or re-registered "
                f"for it")
    if sess.get("ue_state") == "detached":
        return "its phone is not attached to the core — no user is on this session (its next registration replaces it)"
    return ""


def served_imsis(facts: list[dict]) -> set[str]:
    """The phones being served right now: a working session (a programmed / forwarding BESS session of its address, or
    its PDU session established) of a phone not known to be detached. Erring toward 'served': a phone whose state is
    unknown (the AMF log does not reach back) counts, and a working session whose phone cannot be named counts as
    'ip:<address>' — never assume nobody is on it."""
    by = {f["id"]: f for f in facts or []}
    ip_imsi = _ip_imsi(facts)
    working = set()
    for f in facts or []:
        fid = f.get("id", "")
        if fid.startswith("bess-session:") and f.get("status") == "ok":
            ip = fid.split(":", 1)[1]
            working.add(_imsi(f.get("supi")) or ip_imsi.get(ip) or f"ip:{ip}")
        elif fid.startswith("pdu:") and f.get("status") == "ok":
            working.add(_imsi(fid.split(":", 1)[1]))
    return {i for i in working if i and (i.startswith("ip:") or attach_state(by.get(f"ue:{i}")) != "detached")}


def _ip_imsi(facts: list[dict]) -> dict[str, str]:
    """UE address -> IMSI, from the SMF's session list (the CP agent's smf-sessions fact)."""
    out: dict[str, str] = {}
    for f in facts or []:
        if f.get("id") == "smf-sessions":
            out.update({str(x.get("ip")): _imsi(x.get("imsi")) for x in f.get("list") or []
                        if isinstance(x, dict) and x.get("ip")})
    return out


def failing_imsis(facts: list[dict]) -> set[str]:
    """The attached phones whose own service fails now (a stale record of a phone that is not attached is not one)."""
    by = {f["id"]: f for f in facts or []}
    ip_imsi = _ip_imsi(facts)
    out = set()
    for f in facts or []:
        fid = f.get("id", "")
        if f.get("status") != "fail" or not fid.startswith(("bess-session:", "ue-service:", "pdu:", "bess-uplink:",
                                                             "bess-downlink:")):
            continue
        key = fid.split(":", 1)[1]
        im = _imsi(f.get("supi")) or (_imsi(key) if fid.startswith(("ue-service:", "pdu:")) else ip_imsi.get(key, ""))
        if im and attach_state(by.get(f"ue:{im}")) != "detached":
            out.add(im)
    return out
