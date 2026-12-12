# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
live.py — the CP agent's live analysis of ALL its NFs' logs (amf, smf, ausf, udm, udr, pcf, nrf, nssf,
webui, upf-adapter): every NF gets the generic error + SBI facts; lifecycle state comes from each NF's own events.

  AMF   `send Registration Accept` / `send Registration Reject` (cause = the error the AMF logged for the
        same amf_ue_ngap_id just before) / `Handle Deregistration Request`         -> UE state
  SMF   `context state change ... next state[SmStateActive]` / `Release IP[..]` / `next state[SmStateInit]`
                                                                                    -> PDU sessions
  UDR   SBI `GET .../subscription-data/imsi-X/authentication-data/authentication-subscription` 200 | 404,
        `.../provisioned-data/am-data`, `.../sm-data`                              -> subscriber data per UE
  NRF   `nf profile [TYPE] update success`                                          -> NF heartbeat per type
  webui `Received Post Subscriber Data ... imsi-X`                                  -> provisioning events
"""
from __future__ import annotations

import json
import os
import re
import time

from TossiANAF_core import gnb_state, nflog, pfcp, target, tools
from TossiANAF_core.livelog import Group, Source, pods_of
from TossiANAF_core.model import fact

_ADDR = re.compile(r"PDUAddress: \[&\{([\d.]+) ")
_SUCI = re.compile(r"suci-0-(\d{3})-(\d{2,3})-\d+-\d+-\d+-(\d+)")
_STATE = re.compile(r"current state\[(\w*)\] next state\[(\w+)\]")
_RELIP = re.compile(r"Release IP\[([\d.]+)\]")
_CAUSE = re.compile(r"Cause:\s*([A-Z][A-Z_]+)|(MAC verification failed)")
# SMF path dump: gNB N3 IP + DL TEID, on its own line (upstream) or after the "\n" that keeps a TossiCore line one line
_ANTUN = re.compile(r"(?:^|\\n)\] \{(\d{1,3}(?:\.\d{1,3}){3}) (\d+)\}\}\],")
# the SMF refuses the establishment itself, or the UPF side refuses to program it (PFCP cause, TS 29.244: live
# 2026-10-16 eleven "rejected with cause [72]" — no association — were never read as failed sessions)
_PDU_FAIL = re.compile(r"(?:PDUSessionSMContextCreate, |PDU session setup: )(.*error.*)|data path error: (.*)|"
                       r"PFCP Session Establishment rejected with cause \[(\d+)\]")
_UDR = re.compile(r"/subscription-data/imsi-(\d+)/(?:\d+/)?(authentication-data/authentication-subscription|"
                  r"provisioned-data/am-data|provisioned-data/sm-data)")
_NRF_HB = re.compile(r"nf profile \[(\w+)\] update success")
_WEBUI_SUB = re.compile(r"Received Post Subscriber Data.*imsi-(\d+)")
# a Go stack frame of a TossiCore NF: every NF's module is github.com/TOSSI-Foundation/tossi-<nf>
_FRAME = re.compile(r"^\s*github\.com/TOSSI-Foundation/(?:tossi-)?"
                    r"([\w-]+)/(.+?)\((?:0x|\.\.\.|\{|\))")
_HANDLER_PKGS = ("producer", "gmm", "ngap", "nas", "consumer", "communication", "gsm")
REJECT_WINDOW_S = 1800
PANIC_WINDOW_S = 1800
STALE_WINDOW_S = 600
NRF_HB_STALE_S = 300
EXPECTED_NF_TYPES = ("AMF", "SMF", "AUSF", "UDM", "UDR", "PCF", "NSSF")
_DATA = {"authentication-data/authentication-subscription": "auth keys", "provisioned-data/am-data": "AM data",
         "provisioned-data/sm-data": "SM data"}
# where each kind lives in the UDR's database, and what makes a record usable (the UDR looks AM / SM data up
# by IMSI AND serving PLMN: a record without it is as good as none — live 2026-10-21, empty AM-data stubs)
_DB_OF = {"auth keys": ("subscriptionData.authenticationData.authenticationSubscription", ()),
          "AM data": ("subscriptionData.provisionedData.amData", ("servingPlmnId",)),
          "SM data": ("subscriptionData.provisionedData.smData", ("servingPlmnId",))}


def _records_now(imsi: str, kinds: list[str]) -> dict[str, bool]:
    """Whether the UDR's database holds a usable record of each kind for this IMSI right now ({} when unreadable)."""
    try:
        from TossiANAF_core import checks
        out = {}
        for k in kinds:
            coll, need = _DB_OF.get(k, (None, ()))
            if not coll:
                continue
            with checks._mongo("auth" if k == "auth keys" else "data") as c:      # where the UDR reads it from
                names = [d for d in c.list_database_names() if d not in ("admin", "config", "local")]
                db = next((d for d in names if coll in c[d].list_collection_names()), None)
                doc = c[db][coll].find_one({"ueId": f"imsi-{imsi}"}) if db else None
            out[k] = bool(doc) and all(doc.get(f) for f in need)
        return out
    except Exception:  # noqa: BLE001 — unreadable: the log speaks
        return {}


# TS 29.571 values of the ARP pre-emption fields (an empty or other value makes the record unreadable to the UDM)
_ARP_OK = {"preemptCap": ("NOT_PREEMPT", "MAY_PREEMPT"), "preemptVuln": ("NOT_PREEMPTABLE", "PREEMPTABLE")}


def _sm_data_refused(imsi: str, at: float, udr) -> str:
    """Why the SMF got no session data, MEASURED: the UDR served the SIM's session record and the UDM answered the
    SMF an error for it at the same moment — the record is there, in a form the UDM cannot use (live 2026-10-29: the
    NMS wrote ARP preemptCap/preemptVuln empty; every PDU session failed 'SubscriptionError'). '' when not so."""
    st, t = ((SOURCES["udm"].state.get("sdm") or {}).get(imsi) or {}).get("sm-data", (0, 0.0))
    ust, ut = ((udr.state.get("subs") or {}).get(imsi) or {}).get("SM data", (0, 0.0))
    if st < 400 or not 200 <= ust < 300 or abs(t - at) > 10 or abs(ut - t) > 5:
        return ""
    bad = []
    try:
        from TossiANAF_core import checks
        with checks._mongo("data") as c:
            for d in c.list_database_names():
                coll = "subscriptionData.provisionedData.smData"
                if d in ("admin", "config", "local") or coll not in c[d].list_collection_names():
                    continue
                for doc in c[d][coll].find({"ueId": f"imsi-{imsi}"}):
                    for dnn, cfg in (doc.get("dnnConfigurations") or {}).items():
                        arp = ((cfg or {}).get("5gQosProfile") or {}).get("arp") or {}
                        bad += [f"{dnn} arp.{k} = {arp.get(k)!r} (TS 29.571 allows {' / '.join(ok)})"
                                for k, ok in _ARP_OK.items() if arp.get(k) not in ok]
    except Exception:  # noqa: BLE001 — the record unreadable here: the UDR/UDM answers speak alone
        pass
    probe = _udr_sm_probe(imsi, ((SOURCES["udm"].state.get("sdm_q") or {}).get(imsi) or {}).get("sm-data", ""))
    return (f" — MEASURED: the UDR answered this SIM's session-data lookup HTTP {ust} at {_when(ut)} and the UDM "
            f"answered the SMF HTTP {st} for it at {_when(t)}" + (f"; {probe}" if probe else "")
            + (f"; invalid in the record: {'; '.join(bad[:4])}" if bad else ""))


def _udr_sm_probe(imsi: str, udm_query: str) -> str:
    """Repeat the UDM's session-data query to the UDR — with the PLMN and slice the UDM asked for, and without the
    slice — and say what each returns, with the stored record's field names (live 2026-10-29: the UDR answered 200
    'null' for the slice query and the record without it: its slice filter did not match how the record was stored)."""
    from urllib.parse import parse_qs
    q = {k: v[0] for k, v in parse_qs(udm_query).items()}
    mcc, mnc = q.get("plmn-id[mcc]", ""), q.get("plmn-id[mnc]", "")
    sst, sd = q.get("single-nssai[sst]", ""), q.get("single-nssai[sd]", "")
    if not (mcc and mnc and sst):
        return ""
    from TossiANAF_core import remediation
    base = f"/nudr-dr/v2/subscription-data/imsi-{imsi}/{mcc}{mnc}/provisioned-data/sm-data"
    sl = f"single-nssai[sst]={sst}" + (f"&single-nssai[sd]={sd}" if sd else "")

    def body(path: str) -> str:
        r = remediation._sbi_prim({"nf": "udr", "method": "GET", "path": path}, True, False)
        return r.detail.partition("\n")[2].strip() if r.ok else ""
    with_slice, without = body(f"{base}?{sl}"), body(base)
    if not without or with_slice not in ("", "null", "[]"):
        return ""
    keys = ""
    try:
        from TossiANAF_core import checks
        with checks._mongo("data") as c:
            for d in c.list_database_names():
                coll = "subscriptionData.provisionedData.smData"
                if d not in ("admin", "config", "local") and coll in c[d].list_collection_names():
                    doc = c[d][coll].find_one({"ueId": f"imsi-{imsi}"})
                    if doc:
                        keys = f"; the stored record's fields: {sorted(k for k in doc if k != '_id')}"
    except Exception:  # noqa: BLE001
        pass
    return (f"repeating that query to the UDR: with the slice the UDM asked for (sst {sst}, sd {sd or '-'}) it returns "
            f"{with_slice or 'nothing'}, without it the record ({without[:160]}) — the record is stored but the UDR's "
            f"slice query does not match it{keys}")


def _auth_record_shape(imsi: str) -> dict | None:
    """The FIELD NAMES of a SIM's authentication record where the UDR reads it, and the SQN's type — never a value."""
    try:
        from TossiANAF_core import checks
        coll = _DB_OF["auth keys"][0]
        with checks._mongo("auth") as c:
            for d in c.list_database_names():
                if d not in ("admin", "config", "local") and coll in c[d].list_collection_names():
                    doc = c[d][coll].find_one({"ueId": f"imsi-{imsi}"})
                    if doc:
                        sq = doc.get("sequenceNumber")
                        return {"fields": sorted(k for k in doc if k not in ("_id", "ueId")),
                                "sqn": "object" if isinstance(sq, dict) else type(sq).__name__}
    except Exception:  # noqa: BLE001 — unreadable: the UDM's reason speaks alone
        pass
    return None


def _zap(line: str):
    """(time, level, message, fields) of an NF line in either shape (TossiCore or upstream zap); None otherwise."""
    n = nflog.parse(line)
    if not n:
        return None
    return n.ts, n.level, n.msg, n.fields


def _imsi(c: dict) -> str | None:
    s = str(c.get("supi") or "")
    if "imsi-" in s:
        return s.split("imsi-", 1)[1]
    m = _SUCI.search(str(c.get("suci") or ""))
    return "".join(m.groups()) if m else None


# ---- NF lifecycle handlers ---------------------------------------------------------------------------
# ---- UE journey: every AMF/SMF line about one UE, in order (any NF, any message — nothing hand-picked) ----
_JOURNEY: dict[str, list] = {}         # imsi -> [(t, ts, nf, level, msg)]
_NGAP: dict[str, str] = {}             # amf_ue_ngap_id -> imsi
_SMCTX: dict[str, str] = {}            # smf uuid -> imsi
_START = ("Registration Request", "Service Request", "InitialRegistration", "PDUSessionSMContextCreate")
JOURNEY_S = 600


def _journey(nf: str, t: float, ts: str, lvl: str, msg: str, c: dict) -> None:
    imsi = _imsi(c) or (str(c.get("id", "")).replace("imsi-", "") if "imsi-" in str(c.get("id", "")) else None)
    ngap, uuid = c.get("amf_ue_ngap_id"), c.get("uuid")
    if imsi and ngap:
        _NGAP[str(ngap)] = imsi
    if imsi and uuid:
        _SMCTX[str(uuid)] = imsi
    imsi = imsi or _NGAP.get(str(ngap)) or _SMCTX.get(str(uuid))
    if not imsi:
        return
    j = _JOURNEY.setdefault(imsi, [])
    j.append((t, ts, nf, lvl, msg.strip()[:200]))
    del j[:-400]


def judge_journeys(out: list[dict]) -> None:
    """A UE's latest attempt is judged by what the UE ended up with, not by the warnings on the way (live 2026-10-22: a
    phone asking for 'ims' — not offered by this core — logged SMF ERRORs every 16 s and 'ue-journey' failed, the portal
    said 'PDU sessions failing', while its internet session worked). Registered with a session for every offered DNN it
    asked for = served: the warnings are informational."""
    by = {f["id"]: f for f in out}
    for f in out:
        if not f["id"].startswith("ue-journey:") or f.get("status") != "fail":
            continue
        imsi = f["id"].split(":", 1)[1]
        ue, svc = by.get(f"ue:{imsi}") or {}, by.get(f"ue-service:{imsi}") or {}
        if ue.get("status") == "ok" and svc.get("status") == "ok":
            f.update(ok=True, status="ok", fix=None, degraded=True,
                     evidence=f"UE {imsi} is registered and has a session for every offered DNN it asked for — the "
                              f"warnings of its latest attempt did not cost it the service: {f['evidence']}")
            for k in ("since", "first_error", "cause_measured"):
                f.pop(k, None)


def journey_facts(now: float) -> list[dict]:
    """ue-journey:<imsi>: the UE's latest attempt (from its last Registration/Service Request or PDU session
    start) across AMF+SMF, in order. FAIL when that attempt logged a WARN/ERROR: its FIRST one is where a
    diagnosis chain starts."""
    out, known = [], configured_imsis() if _JOURNEY else None
    for imsi, ev in _JOURNEY.items():
        ev = [e for e in ev if now - e[0] <= JOURNEY_S]
        if not ev:
            continue
        start = max((i for i, e in enumerate(ev) if any(k in e[4] for k in _START)), default=None)
        if start is None:
            # no attempt by the UE in the window: its lines are lookups about it (live 2026-11-27: the CP agent's own
            # OAM query "registered-ue-context" for a phone that was off made the AMF warn "Ue with Supi not found",
            # read as the UE failing to attach — an incident the agents had made themselves)
            out.append(fact(f"ue-journey:{imsi}", None, "cp", f"UE {imsi} made no attempt in the last "
                            f"{JOURNEY_S // 60} min (its lines are lookups about it, not an attempt)",
                            source="AMF + SMF logs (by SUPI/SUCI, NGAP id, SM context)", scope=f"UE {imsi}, last attempt",
                            na="no attempt by this UE in the window"))
            continue
        att = ev[max(0, start - 3):]
        bad = [e for e in att if e[3] in ("WARN", "ERROR", "FATAL", "DPANIC", "PANIC")]
        steps = " -> ".join(f"{e[1][11:23]} {e[2]} {e[3]} {e[4][:90]}" for e in (bad or att)[:6])
        out.append(fact(f"ue-journey:{imsi}", not bad, "cp",
                        (f"UE {imsi}'s latest attempt (from {att[0][1][11:19]}) hit {len(bad)} WARN/ERROR line(s) "
                         f"across {sorted({e[2] for e in bad})}; first: {bad[0][2]} {bad[0][3]} '{bad[0][4][:140]}' | "
                         f"{steps}") if bad else
                        f"UE {imsi}'s latest attempt (from {att[0][1][11:19]}) ran without a warning: {steps}",
                        source="AMF + SMF logs (by SUPI/SUCI, NGAP id, SM context)", scope=f"UE {imsi}, last attempt",
                        na=(f"imsi-{imsi} is a SIM the operator never provisioned — its failed attempt is expected"
                            if bad and _unknown_sim(imsi, known) else ""),
                        **({"since": bad[0][0], "first_error": {"nf": bad[0][2], "level": bad[0][3], "msg": bad[0][4]},
                            "steps": [list(e[1:]) for e in bad[:12]]} if bad else {})))
    return out


def _amf(src: Source, t: float, line: str) -> None:
    z = _zap(line)
    pend = src.state.get("panic_pending")
    if not z:
        # the stack lines after a recovered panic: the first application frame names the broken handler
        if pend and t - pend["t"] <= 2:
            fr = _FRAME.match(line)
            if fr and fr.group(1) not in ("util", "openapi", "Tossi-libs") and "logger" not in fr.group(2):
                pend.setdefault("frames", []).append(fr.group(2))
                if fr.group(2).split(".")[0] in _HANDLER_PKGS and "Handle" in fr.group(2):
                    src.state.setdefault("panics", []).append(dict(pend, func=fr.group(2)))
                    del src.state["panics"][:-50]
                    src.state.pop("panic_pending", None)
        return
    ts, lvl, msg, c = z
    _journey("amf", t, ts, lvl, msg, c)
    if "Ran Connection is not Exist" in msg or "RadioNetwork[14]" in msg or "Ue with Guti found in DB" in msg:
        st = src.state.setdefault("stale_ctx", [])
        g = re.search(r"Ue with Guti found in DB\s*:\s*([\w-]+)", msg)       # the GUTI in the sentence (upstream words)
        guti = g.group(1) if g else (str(c.get("guti") or "") if "Ue with Guti found in DB" in msg else "")  # or its field
        st.append((t, "db-guti" if guti else ("radio14" if "RadioNetwork[14]" in msg else "no-ran"), guti))
        del st[:-200]
    if msg.startswith("panic:"):
        src.state["panic_pending"] = {"t": t, "ts": ts, "msg": msg[len("panic:"):].strip()[:120]}
        return
    if "AMFUe Unmarshal failed" in msg:                  # a persisted UE context the AMF cannot read back
        bad = src.state.setdefault("unreadable_ctx", [])
        bad.append({"t": t, "ts": ts, "why": msg.split("AMFUe Unmarshal failed", 1)[1].strip(" :")[:120]})
        del bad[:-50]
    if pend and t - pend["t"] > 2:                       # no handler frame found: name the first app frame
        src.state.setdefault("panics", []).append(dict(pend, func=(pend.get("frames") or ["?"])[0]))
        src.state.pop("panic_pending", None)
    ran = c.get("ran_addr")
    if ran and ("NG Setup" in msg or "NG-Setup" in msg):
        # upstream words ("handle NG Setup request", "send NG-Setup response", "NG-Setup failure: <why>") and TossiCore's
        # ("NG Setup request received", "NG Setup accepted", "NG Setup refused: <why>", "NG Setup failure sent ...")
        ng = src.state.setdefault("ngsetup", {})
        if "handle NG Setup request" in msg or msg.startswith("NG Setup request received"):
            ng[ran] = {"state": "requested", "t": t, "ts": ts, "cause": ""}
        elif "send NG-Setup response" in msg or msg.startswith("NG Setup accepted"):
            ng[ran] = {"state": "accepted", "t": t, "ts": ts, "cause": ""}
        elif "NG-Setup failure" in msg or msg.startswith(("NG Setup refused", "NG Setup failure")):
            said = next((msg.split(w, 1)[1].strip() for w in ("NG-Setup failure:", "NG Setup refused:") if w in msg), "")
            cause = said or (ng.get(ran) or {}).get("cause", "") or str(c.get("cause") or "")
            ng[ran] = {"state": "rejected", "t": (ng.get(ran) or {}).get("t", t) if not cause else t,
                       "ts": ts, "cause": cause or (ng.get(ran) or {}).get("cause", "")}
        return
    ues, errs = src.state.setdefault("ues", {}), src.state.setdefault("err", {})
    ng, imsi = c.get("amf_ue_ngap_id"), _imsi(c)
    if lvl in ("ERROR", "WARN") and ng and ("ail" in msg or "Cause" in msg):
        errs[ng] = msg
    if lvl in ("ERROR", "WARN") and ng and "T3550 Expires" not in msg:
        lw = src.state.setdefault("last_warn", {}).setdefault(str(ng), [])
        lw.append(msg)
        del lw[:-5]
    imsi = imsi or (_NGAP.get(str(ng)) if ng else None)     # lines without a SUPI, by the UE's NGAP id
    if not imsi:
        return
    dm, cm = _DNN_REQ.search(msg), _SMCTX_OK.search(msg)
    # upstream words ("Select SMF [... dnn: X]", "create smContext[pduSessionID: N] Success") or TossiCore's, whose
    # facts are fields ("Choosing an SMF for the PDU session dnn=X", "PDU session context created at the SMF ...")
    asked = dm.group(1) if dm else (str(c.get("dnn") or "") if msg.startswith("Choosing an SMF") else "")
    made = cm.group(1) if cm else \
        (str(c.get("pdu_session_id") or "") if msg.startswith("PDU session context created at the SMF") else "")
    if asked:                                # the UE asked for a session on this DNN (the core never picks the DNN)
        src.state.setdefault("dnn_req", {}).setdefault(imsi, {})[asked] = t
        src.state.setdefault("dnn_pending", {})[imsi] = asked
    elif made:                               # ...and it became this PDU session id
        dnn = (src.state.get("dnn_pending") or {}).pop(imsi, None)
        if dnn:
            pd = src.state.setdefault("pdu_dnn", {})
            pd[f"{imsi}/{made}"] = dnn
            for k in list(pd)[:-500]:
                pd.pop(k, None)
    # upstream words and TossiCore's (TossiCore lines also carry the 5GMM cause themselves: cause=)
    if "send Registration Accept" in msg or "Handle Registration Complete" in msg or \
            msg.startswith(("Registration accepted", "UE registered")):
        ues[imsi] = {"state": "registered", "since": ts, "t": t}
    elif ("T3550 Expires" in msg and "Registration Accept" in msg) or msg.startswith("Registration accept unanswered"):
        # the Accept never reached the UE (live 2026-10-22: the SMF took 30 s to answer the AMF's session update, the
        # Accept went out after the CU had released the phone; TossiANAF kept saying 'registered' while it had no network)
        why = ((src.state.get("last_warn") or {}).pop(str(ng), None) or [""])[-1] if ng else ""
        ues[imsi] = {"state": "registration-lost", "since": ts, "t": t, "detail": why[:200],
                     "cause": why[:160] if why else "not logged"}
    elif "send Registration Reject" in msg or msg.startswith("Registration rejected"):
        err = errs.pop(ng, "") if ng else ""
        cm = _CAUSE.search(err)
        said = str(c.get("cause") or "")
        ues[imsi] = {"state": "rejected", "since": ts, "t": t, "detail": err[:200] or msg[:200],
                     "cause": said or ((cm.group(1) or cm.group(2)) if cm else "not logged")}
    elif "Handle Deregistration Request" in msg or msg.startswith("Deregistration requested by the UE"):
        ues[imsi] = {"state": "deregistered", "since": ts, "t": t}
    elif "send Service Reject" in msg or msg.startswith("Service request rejected"):
        # the AMF refused the UE's Service Request (live 2026-10-22: "no security context" after a radio link failure —
        # the phone gave up and stayed silent 13 min while TossiANAF kept saying 'registered')
        why = ((src.state.get("last_warn") or {}).pop(str(ng), None) or [""])[-1] if ng else ""
        said = str(c.get("cause") or "")
        ues[imsi] = {"state": "service-rejected", "since": ts, "t": t, "detail": why[:200],
                     "cause": said or (why.split(":")[0][:80] if why else "not logged")}


class _Said:
    """A regex match look-alike: the values a TossiCore line carries as fields, read like the upstream line's groups."""

    def __init__(self, *values):
        self.values = values

    def group(self, i=0):
        return " ".join(self.values) if i == 0 else self.values[i - 1]


def _said(msg: str, sentence: str, c: dict, *keys: str) -> _Said | None:
    """The fields `keys` of a TossiCore line whose message is `sentence`; None for any other line."""
    if msg != sentence or any(c.get(k) in (None, "") for k in keys):
        return None
    return _Said(*(str(c[k]) for k in keys))


def _smf(src: Source, t: float, line: str) -> None:
    a = _ADDR.search(line)
    if a:
        src.state["pending_ip"] = a.group(1)
        return
    an = _ANTUN.search(line)
    if an:                                   # the gNB tunnel endpoint the SMF programs into the UPF (downlink)
        src.state.setdefault("gnb_n3", {})[an.group(1)] = t
        return
    z = _zap(line)
    if not z:
        return
    ts, _lvl, msg, c = z
    # TossiCore session lines name their fields sm_context / supi / pdu_session_id (upstream: uuid / id / pduid)
    c = {**c, "uuid": c.get("uuid") or c.get("sm_context"), "id": c.get("id") or c.get("supi"),
         "pduid": c.get("pduid") or c.get("pdu_session_id")}
    _journey("smf", t, ts, _lvl, msg, c)
    al = _ALLOC.search(msg) or _said(msg, "UE address picked", c, "ue_ip")
    sc = _SMFCOUNT.search(msg) or _said(msg, "SMF instance count", c, "smf_count")
    of = _OFFSET.search(msg) or _said(msg, "UE address picked from the pool", c, "offset")
    if al:                                    # every UE address the SMF hands out
        src.state.setdefault("allocs", []).append((t, al.group(1), c.get("id") or ""))
        del src.state["allocs"][:-100]
        src.state["alloc_ip"] = al.group(1)
    if of:
        src.state["alloc_offset"] = int(of.group(1))
    if sc:
        src.state["smf_count"] = int(sc.group(1))
        ip, off = src.state.pop("alloc_ip", None), src.state.pop("alloc_offset", None)
        if ip and off is not None:            # 'ip', 'offset', 'smfCount' of ONE allocation: how the allocator steps
            _SMF_STEPS.append((ip, off, int(sc.group(1))))
            del _SMF_STEPS[:-20]
    uuid = c.get("uuid")
    if not uuid:
        return
    sess, outc = src.state.setdefault("sessions", {}), src.state.setdefault("pdu", {})
    imsi, pduid = str(c.get("id", "")).replace("imsi-", ""), c.get("pduid")
    st = _STATE.search(msg) or _said(msg, "SM context state changed", c, "from", "to")
    rel = _RELIP.search(msg) or _said(msg, "UE address released", c, "ue_ip")
    fail = _PDU_FAIL.search(msg)
    if imsi and ("PDUSessionSMContextCreate" in msg or msg.startswith(("PDU session requested", "PDU session setup:"))):   # one SM context = one establishment attempt by the UE
        att = src.state.setdefault("attempts", {}).setdefault(imsi, {})
        att.setdefault(uuid, t)
    if rel and imsi and uuid in (src.state.get("attempts") or {}).get(imsi, {}):
        src.state.setdefault("attempt_ip", {})[uuid] = rel.group(1)
    if imsi and ("N1N2Transfer failed" in msg or msg.startswith("N1N2 transfer to the AMF failed")):  # the AMF never delivered the session to the UE
        src.state.setdefault("n1n2_failed", {})[uuid] = t
        outc[imsi] = {"ok": False, "t": t, "ts": ts,
                      "cause": f"the SMF could not hand the session to the AMF ({msg.strip()[:100]}) — the UE never "
                               f"received it"}
    elif fail and imsi:                         # establishment refused by the SMF, with its own reason
        why = (fail.group(1) or fail.group(2) or "").strip()
        if fail.group(3):                       # the UPF side refused to program it: its PFCP cause, named
            why = (f"PFCP Session Establishment rejected with cause [{fail.group(3)}] by the UPF side: "
                   f"{pfcp.cause(fail.group(3))} (TS 29.244)")
        outc[imsi] = {"ok": False, "t": t, "ts": ts, "cause": why[:160]}
    elif st and st.group(2) == "SmStateActive" and uuid not in (src.state.get("n1n2_failed") or {}):
        sess[uuid] = {"imsi": imsi, "pduid": pduid, "ip": src.state.get("pending_ip"), "since": ts}
        if imsi:
            outc[imsi] = {"ok": True, "t": t, "ts": ts, "cause": ""}
    elif (st and st.group(2) == "SmStateInit" and st.group(1)) or rel:
        sess.pop(uuid, None)


def _udr(src: Source, t: float, line: str) -> None:
    m = _UDR.search(line)
    s = nflog.sbi(line)
    if m and s:
        src.state.setdefault("subs", {}).setdefault(m.group(1), {})[_DATA[m.group(2)]] = (s.status, t)


# the UDM making a SIM's authentication vectors: its access line names the SIM (SUPI, or a null-scheme SUCI), its own
# ERROR line just before a refusal says why ("Nil PermanentKey", "opcStr length is 30", ...)
_UDM_GEN = re.compile(r"^/nudm-ueau/v\d+/(imsi-(\d+)|suci-0-(\d{3})-(\d{2,3})-[^-/]+-0-[^-/]+-(\d+))"
                      r"/security-information/generate-auth-data")
_UDM_WHY = re.compile(r"\tERROR\tproducer/generate_auth_data\.go:\d+\t([^\t]+)")      # upstream shape
# the UDM answering another NF for a SIM's subscription data (the SMF's session data, the AMF's AM data, ...)
_UDM_SDM = re.compile(r"^/nudm-sdm/v\d+/imsi-(\d+)/(sm-data|am-data|smf-select-data|nssai)(\?[^\s|]*)?")


def _udm_why(line: str) -> str | None:
    """The reason in the UDM's own ERROR line from making authentication vectors, in either log shape."""
    w = _UDM_WHY.search(line)
    if w:
        return w.group(1)
    n = nflog.parse(line)
    if n and n.shape == "tossi" and n.level == "ERROR" and n.caller.startswith("producer/generate_auth_data.go:"):
        return n.msg
    return None


def _udm(src: Source, t: float, line: str) -> None:
    why = _udm_why(line)
    if why:                                   # never a key: any long hex run is masked
        src.state["why"] = (re.sub(r"[0-9A-Fa-f]{8,}", "<hex>", why.strip())[:160], t)
        return
    s = nflog.sbi(line)
    if not s:
        return
    d = _UDM_SDM.match(s.path) if s.method == "GET" else None
    if d:
        src.state.setdefault("sdm", {}).setdefault(d.group(1), {})[d.group(2)] = (s.status, t)
        src.state.setdefault("sdm_q", {}).setdefault(d.group(1), {})[d.group(2)] = (d.group(3) or "").lstrip("?")
        return
    m = _UDM_GEN.match(s.path) if s.method == "POST" else None
    if not m:
        return
    imsi = m.group(2) or f"{m.group(3)}{m.group(4)}{m.group(5)}"
    why, at = src.state.pop("why", ("", 0.0))
    src.state.setdefault("gen", {})[imsi] = {"status": s.status, "t": t, "why": why if t - at <= 2 else ""}


_NRF_PATCH = re.compile(r"^/nnrf-nfm/v1/nf-instances/([0-9a-f-]{36})")


def _nrf(src: Source, t: float, line: str) -> None:
    m = _NRF_HB.search(line)
    nf = m.group(1) if m else ""
    if not nf:                                # TossiCore: "NF profile updated  nf=AMF nf_instance=... status=REGISTERED"
        p = nflog.parse(line)
        nf = str(p.fields.get("nf") or "") if p and p.msg == "NF profile updated" else ""
    if nf:
        src.state.setdefault("hb", {})[nf] = t
    if "Notify fail" in line:                 # a notification to a subscriber failed (the NRF logs no target)
        src.state.setdefault("notify_fail", []).append(t)
        del src.state["notify_fail"][:-500]
    s = nflog.sbi(line)
    p = _NRF_PATCH.match(s.path) if s and s.method == "PATCH" and 200 <= s.status < 300 else None
    if p:                                     # the address an NF instance heartbeats from = where it lives now
        src.state.setdefault("hb_src", {})[p.group(1)] = (s.client, t)


_POOL = re.compile(r"Dnn:(\S+) UeIpPool:(\d{1,3}(?:\.\d{1,3}){3}/\d+)")
_ALLOC = re.compile(r"unique id - ip (\d{1,3}(?:\.\d{1,3}){3})")
_DNN_REQ = re.compile(r"Select SMF \[.*?dnn: ([^\]\s,]+)\]")
_SMCTX_OK = re.compile(r"create smContext\[pduSessionID: (\d+)\] Success")
_SMFCOUNT = re.compile(r"unique id - (?:init )?smfCount (\d+)")
_OFFSET = re.compile(r"unique id - offset (\d+)")


# (ip, offset, smfCount) of recent allocations — kept across SMF restarts (a Source's state is cleared with its pod)
_SMF_STEPS: list = []
_SMF_BLOCK: dict = {}


def _smf_block(pools: dict) -> dict:
    """How many addresses the SMF's allocator skips per instance (its counter smfCount), MEASURED from its own log: an
    address = pool start + offset + (smfCount - 1) x step. Kept across SMF and agent restarts. {} until measured."""
    import ipaddress as _ip
    if not _SMF_BLOCK:
        try:
            from TossiANAF_core.state import PersistentDict
            _SMF_BLOCK["store"] = PersistentDict("smf-ip-step")
        except Exception:  # noqa: BLE001 — no state dir: kept in memory only
            _SMF_BLOCK["store"] = {}
    store = _SMF_BLOCK["store"]
    for ip, off, n in list(_SMF_STEPS):
        if n < 2:
            continue
        for cidrs in pools.values():
            for c in cidrs:
                try:
                    d = int(_ip.ip_address(ip)) - int(_ip.ip_network(c, strict=False).network_address) - off
                except ValueError:
                    continue
                if d > 0 and d % (n - 1) == 0 and store.get("step") != d // (n - 1):
                    store["step"] = d // (n - 1)
                    store["evidence"] = (f"{ip} = {c} start + offset {off} + ({n} - 1) x {d // (n - 1)} "
                                         f"(SMF log, smfCount {n})")
    return dict(store)


def _webui(src: Source, t: float, line: str) -> None:
    m = _WEBUI_SUB.search(line)
    if m:
        src.state.setdefault("provisioned", {})[m.group(1)] = t
    p = _POOL.search(line)
    if p:                                     # the UE pools the operator configured, per DNN — ALL of them: every
        got = src.state.setdefault("pools", {}).setdefault(p.group(1), [])   # device group has its own (a scaled-out
        if p.group(2) not in got:                                               # UPF's group added a 2nd 'internet'
            got.append(p.group(2))                                              # pool; keeping one flagged the 1st)


# an NF's registration at the NRF, in its own log (the NRF's own log no longer names the NF on a heartbeat since the
# TossiCore log restyle, so nrf-heartbeat:* read unknown for every NF; live 12-11: a PCF with a wrong nrfUri failed every
# 40 s and no fact said so). "Registered with the NRF" / "Registration with the NRF failed, retrying  error=..."
_NRF_REG_OK = re.compile(r"Registered with the NRF\b")
_NRF_REG_FAIL = re.compile(r"Registration with the NRF failed[^\n]*?(?:error=(.*))?$")


def _with_nrf_reg(h):
    def handle(src: Source, t: float, line: str) -> None:
        if _NRF_REG_OK.search(line):
            src.state["nrf_reg"] = {"ok": True, "t": t}
        else:
            m = _NRF_REG_FAIL.search(line)
            if m:
                prev = src.state.get("nrf_reg") or {}
                src.state["nrf_reg"] = {"ok": False, "t": t, "error": (m.group(1) or "").strip().strip('"')[:300],
                                        "since": prev.get("since") if prev.get("ok") is False else t,
                                        "tries": (prev.get("tries", 0) if prev.get("ok") is False else 0) + 1}
        if h:
            h(src, t, line)
    return handle


# ERROR-level lines each NF emits during normal operation (checked in the live logs, 2026-09-25)
_NOT_ERRORS = {"amf": r"Creating new AmfUe EventChannel"}
# every replica of every CP NF (one Group each: with one pod it is that pod's Source, unchanged)
SOURCES = {nf: Group(nf, pods_of(nf), handler=_with_nrf_reg(h) if nf.upper() in EXPECTED_NF_TYPES else h,
                     not_errors=_NOT_ERRORS.get(nf, "")) for nf, h in (
    ("amf", _amf), ("smf", _smf), ("ausf", None), ("udm", _udm), ("udr", _udr), ("pcf", None),
    ("nrf", _nrf), ("nssf", None), ("webui", _webui))}
# the SMF's N4 bridge (CP-side); its log has no SBI access lines
SOURCES["upf-adapter"] = Group("upf-adapter", pods_of("upf-adapter"), sbi=False)


def poll() -> None:
    for s in SOURCES.values():
        try:
            s.poll()
        except Exception as e:  # noqa: BLE001 — one NF's log must not blind the others
            s.error = f"{type(e).__name__}: {e}"


def _hms(t: float) -> str:
    return time.strftime("%H:%M:%S", time.gmtime(t))


def _when(t: float) -> str:
    """Date AND time: a lookup from days ago must never read like one from this morning."""
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t))


SUB_WINDOW_S = int(os.getenv("AGENT_SUBSCRIBER_WINDOW_S", str(REJECT_WINDOW_S)))   # older lookups are history
_CONFIGURED: dict = {"t": 0.0, "imsis": None}


def configured_imsis() -> set[str] | None:
    """The SIMs the operator provisioned: the simapp subscriber list + device groups (this core's provisioning
    source) and what the webui log shows it provisioned. None when neither can be read — then an unknown SIM
    cannot be told from a lost record, and a missing record stays a fault."""
    now = time.time()
    if now - _CONFIGURED["t"] < 60:
        return _CONFIGURED["imsis"]
    got: set[str] | None = None
    data = tools.configmap_data("simapp") or {}
    if data.get("simapp.yaml"):
        try:
            import yaml
            c = (yaml.safe_load(data["simapp.yaml"]) or {}).get("configuration") or {}
            got = set()
            for g in c.get("device-groups") or []:
                got |= {str(x) for x in g.get("imsis") or []}
            for sub in c.get("subscribers") or []:
                a, b = str(sub.get("ueId-start") or ""), str(sub.get("ueId-end") or "")
                if a.isdigit() and b.isdigit() and 0 <= int(b) - int(a) <= 100000:
                    got |= {str(i).zfill(len(a)) for i in range(int(a), int(b) + 1)}
        except Exception:  # noqa: BLE001
            got = None
    web = set((SOURCES["webui"].state.get("provisioned") or {}).keys()) if not SOURCES["webui"].error else set()
    groups = _device_group_imsis()
    if groups is not None:
        got = (got or set()) | groups
    if got is not None or web:
        got = (got or set()) | web
    _CONFIGURED.update(t=now, imsis=got)
    return got


_GROUPS_COLL = "webconsoleData.snapshots.devGroupData"


def _device_group_imsis() -> set[str] | None:
    """The IMSIs in the NMS's device groups, in the database the UDR serves from (whichever of its databases holds the
    device group collection). None when it cannot be read — live 2026-10-29: TossiCore has no simapp and no webui
    log, so a never-provisioned SIM was taken for a provisioned one whose record was lost."""
    try:
        from TossiANAF_core import checks
        with checks._mongo("data") as c:
            for d in c.list_database_names():
                if d not in ("admin", "config", "local") and _GROUPS_COLL in c[d].list_collection_names():
                    imsis: set[str] = set()
                    for g in c[d][_GROUPS_COLL].find({}, {"imsis": 1}):
                        imsis |= {str(x).removeprefix("imsi-") for x in g.get("imsis") or []}
                    return imsis
    except Exception:  # noqa: BLE001 — unreadable: the other sources speak
        pass
    return None


def _unknown_sim(imsi: str, known: set[str] | None) -> bool:
    return known is not None and str(imsi) not in known


WEBUI_API = os.getenv("TOSSIANAF_WEBUI_API", f"http://webui.{tools.NS}:5000")
_WEBUI_CFG: dict = {"t": 0.0, "cfg": None}


def _mbps(v, unit: str) -> str:
    """webui stores the MBR in bits/s whatever 'bitrate-unit' says (live: 1000000000 with unit 'Mbps' = 1000 Mbps)."""
    try:
        n = float(v)
    except (TypeError, ValueError):
        return str(v)
    return f"{n / 1e6:g} Mbps" if n >= 1e5 else f"{n:g} {unit or 'Mbps'}"


def qos_text(q: dict) -> str:
    tc = q.get("traffic-class") or {}
    pelr = tc.get("pelr")
    return (f"5QI {tc.get('qci')}" + (f" ('{tc['name']}' traffic class)" if tc.get("name") else "")
            + f", ARP {tc.get('arp')}, packet delay budget {tc.get('pdb')} ms"
            + (f", packet error rate 10^-{pelr}" if pelr is not None else "")
            + f", session AMBR {_mbps(q.get('dnn-mbr-uplink'), q.get('bitrate-unit'))} up / "
              f"{_mbps(q.get('dnn-mbr-downlink'), q.get('bitrate-unit'))} down")


def webui_config() -> dict | None:
    """The operator's LIVE subscriber config (webui REST, GET only): {"pools": {dnn: [cidr]}, "mtu": {dnn: int}}.
    The webui log keeps every device group it ever saw — live 2026-09-30 it still listed upf2's deleted
    192.168.102.0/24 as an 'internet' pool — so the live config wins; None when it cannot be read (60 s cache)."""
    now = time.time()
    if now - _WEBUI_CFG["t"] < 60:
        return _WEBUI_CFG["cfg"]
    cfg = None
    if WEBUI_API:
        import urllib.request
        try:
            get = lambda path: json.loads(urllib.request.urlopen(target.http_url(f"{WEBUI_API}{path}"), timeout=3).read()  # noqa: E731
                                           or b"null")
            pools: dict[str, list[str]] = {}
            mtu: dict[str, int] = {}
            qos: list[dict] = []                 # per device group: its UEs and each DNN's QoS (the operator's config)
            for g in get("/config/v1/device-group") or []:
                d = get(f"/config/v1/device-group/{g}") or {}
                doms = list(d.get("ip-domains") or []) + ([d["ip-domain-expanded"]] if d.get("ip-domain-expanded") else [])
                per_dnn = {}
                for x in doms:
                    if isinstance(x, dict) and x.get("dnn") and x.get("ue-ip-pool"):
                        got = pools.setdefault(str(x["dnn"]), [])
                        if x["ue-ip-pool"] not in got:
                            got.append(str(x["ue-ip-pool"]))
                        if x.get("mtu"):
                            mtu[str(x["dnn"])] = min(int(x["mtu"]), mtu.get(str(x["dnn"]), 1 << 16))
                    if isinstance(x, dict) and x.get("dnn") and isinstance(x.get("ue-dnn-qos"), dict):
                        per_dnn[str(x["dnn"])] = x["ue-dnn-qos"]
                if per_dnn:
                    qos.append({"group": str(g), "imsis": {str(i) for i in d.get("imsis") or []}, "dnns": per_dnn})
            cfg = {"pools": pools, "mtu": mtu, "qos": qos} if pools else None
        except Exception:  # noqa: BLE001 — the log view is the fallback
            cfg = None
    if cfg is None:
        cfg = nfconfig_pools()
    _WEBUI_CFG.update(t=now, cfg=cfg)
    return cfg


def nfconfig_pools() -> dict | None:
    """The UE pools and DNN MTUs from the configuration server the network functions themselves poll (their webuiUri:
    the NMS's /nfconfig/session-management — the SMF's own source). For a core with no Aether webui (TossiCore, TOSSI
    NMS): live 2026-10-29 no pool was known, so the UE-MSS check never ran while speed tests stalled on a 1504-byte N3
    packet. None when unreadable."""
    import urllib.request
    import yaml
    uri = None
    for nf in ("smf", "pcf", "amf", "nssf", "udm", "ausf"):
        for v in (tools.configmap_data(nf) or {}).values():
            try:
                uri = ((yaml.safe_load(v) or {}).get("configuration") or {}).get("webuiUri")
            except Exception:  # noqa: BLE001 — not the config file
                uri = None
            if uri:
                break
        if uri:
            break
    if not uri:
        return None
    try:
        req = urllib.request.Request(target.http_url(f"{str(uri).rstrip('/')}/nfconfig/session-management"),
                                     headers={"Accept": "application/json"})
        sm = json.loads(urllib.request.urlopen(req, timeout=4).read() or b"[]")
    except Exception:  # noqa: BLE001
        return None
    pools: dict[str, list[str]] = {}
    mtu: dict[str, int] = {}
    for s_ in sm or []:
        for d in s_.get("ipDomain") or []:
            dnn, pool = str(d.get("dnnName") or ""), str(d.get("ueSubnet") or "")
            if dnn and pool:
                if pool not in pools.setdefault(dnn, []):
                    pools[dnn].append(pool)
                if d.get("mtu"):
                    mtu[dnn] = min(int(d["mtu"]), mtu.get(dnn, 1 << 16))
    return {"pools": pools, "mtu": mtu, "qos": []} if pools else None


_SERVED: dict = {"t": 0.0, "v": None}


def core_served() -> dict | None:
    """What the core SERVES the RAN, from the operator's live slice config (webui REST, GET only): the PLMNs, the
    tracking areas (TACs, with the gNB names they are configured for) and the slices (SST + SD) the AMF accepts a gNB /
    a UE for. None when it cannot be read (60 s cache)."""
    now = time.time()
    if now - _SERVED["t"] < 60:
        return _SERVED["v"]
    v = None
    if WEBUI_API:
        import urllib.request
        try:
            get = lambda path: json.loads(urllib.request.urlopen(target.http_url(f"{WEBUI_API}{path}"), timeout=3).read()  # noqa: E731
                                           or b"null")
            plmns, tacs, slices, gnbs = set(), set(), set(), []
            for name in get("/config/v1/network-slice") or []:
                ns = get(f"/config/v1/network-slice/{name}") or {}
                sid, site = ns.get("slice-id") or {}, ns.get("site-info") or {}
                p = site.get("plmn") or {}
                if p.get("mcc") and p.get("mnc"):
                    plmns.add(f"{p['mcc']}{p['mnc']}")
                for g in site.get("gNodeBs") or []:
                    if g.get("tac") is not None:
                        tacs.add(int(g["tac"]))
                        gnbs.append({"name": g.get("name"), "tac": int(g["tac"]), "slice": name})
                if sid.get("sst") is not None:
                    sd = str(sid.get("sd") or "").strip()
                    slices.add((int(sid["sst"]), int(sd, 16) if sd else None))
            if plmns or tacs or slices:
                v = {"plmns": sorted(plmns), "tacs": sorted(tacs), "gnbs": gnbs,
                     "slices": [{"sst": a, "sd": b} for a, b in sorted(slices, key=lambda x: (x[0], x[1] or -1))]}
        except Exception:  # noqa: BLE001
            v = None
    _SERVED.update(t=now, v=v)
    return v


def _served_fact() -> dict:
    """The core's side of the RAN <-> core contract, published so a RAN agent can check its own config against it (and
    predict an NG Setup the AMF will refuse) — informational: the core serving what the operator configured is no
    fault; which side drifted is judged where the two meet."""
    v = core_served()
    if v is None:
        return fact("core-ran-config", None, "cp", "cannot read the core's slice configuration (webui)",
                    source="webui REST", scope="what the core serves the RAN")
    sl = [f"sst {x['sst']}" + (f" sd {x['sd']:06x}" if x["sd"] is not None else "") for x in v["slices"]]
    return fact("core-ran-config", True, "cp", f"the core serves PLMN(s) {v['plmns']}, TAC(s) {v['tacs']} "
                f"(gNBs {[(g['name'], g['tac']) for g in v['gnbs']]}), slice(s) {sl}", source="webui REST",
                scope="what the core serves the RAN (network slices)", plmns=v["plmns"], tacs=v["tacs"],
                slices=v["slices"])


def _deployed_dnns() -> set[str] | None:
    """The DNNs the deploy agent set up end to end (device group, UPF pool, host route, NAT — its record), or None when
    no record says (a core deployed another way, or the record cannot be read now): then every NMS pool counts. A pool
    in the NMS alone is not a service (live 2026-10-31: an 'ims' pool was in the NMS, the deploy that routes it never
    ran; a phone asking only for ims had no data and was investigated 421 times in a day as a lost session)."""
    from TossiANAF_core import datapath
    rec = datapath.deploy_record()
    if not rec or "dnns" not in rec:
        # a record from before 2026-10-31 names only the FIRST data network ('dnn'): its silence about the others is not
        # proof they were not deployed (live 2026-10-31: internet + ims were deployed — host route + NAT + the eUPF's
        # rule for 172.251.0.0/16 — the old record said only 'internet', and the phone's lost ims session was hidden)
        return None
    ds = {str(d.get("dnn")) for d in rec.get("dnns") or [] if isinstance(d, dict) and d.get("dnn")}
    return ds or None


def _pools() -> dict[str, list[str]]:
    """The configured UE pools per DNN (a DNN can have several: one per device group) — from the live config when
    it can be read, else from what the webui log showed."""
    cfg = webui_config()
    if cfg:
        return {d: list(v) for d, v in cfg["pools"].items()}
    if SOURCES["webui"].error:
        return {}
    return {d: ([v] if isinstance(v, str) else list(v)) for d, v in (SOURCES["webui"].state.get("pools") or {}).items()}


def _dnn_of(imsi: str, pduid, ip: str | None, pools: dict[str, list[str]]) -> str | None:
    """The DNN of a session: what the UE asked for when it was set up (AMF), else the pool its address is in."""
    d = (SOURCES["amf"].state.get("pdu_dnn") or {}).get(f"{imsi}/{pduid}")
    if d or not ip:
        return d
    import ipaddress as _ip
    for dnn, cidrs in pools.items():
        try:
            if any(_ip.ip_address(ip) in _ip.ip_network(c, strict=False) for c in cidrs):
                return dnn
        except ValueError:
            continue
    return None


_AMF_ASKED: dict[str, tuple[float, str]] = {}     # imsi -> (when, 'attached' | 'detached' | 'unknown')
AMF_ASK_TTL_S = int(os.getenv("TOSSIANAF_AMF_ASK_TTL_S", "60"))
AMF_ASK_MAX = 4
AMF_SBI_PORT = int(os.getenv("TOSSIANAF_AMF_SBI_PORT", "29518"))      # the AMF's SBI server (its OAM API is on it too)


def _amf_oam(path: str):
    """One read of the AMF's OAM API (on its SBI server, TLS normally, plain as a fallback): the JSON, or raises
    urllib.error.HTTPError for an HTTP answer; None when neither scheme answers."""
    import urllib.error
    import urllib.request
    for scheme in ("https", "http"):
        try:
            url = target.http_url(f"{scheme}://amf.{tools.NS}:{AMF_SBI_PORT}/namf-oam/v1/{path}")
            ctx = None
            if scheme == "https":
                import ssl
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "application/json"}),
                                        timeout=3, context=ctx) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError:
            raise
        except Exception:  # noqa: BLE001 — the other scheme
            continue
    return None


_AMF_UES: dict = {"at": 0.0, "rows": None}


def amf_ues(ttl_s: float = 20.0) -> list[dict] | None:
    """Every UE context the AMF holds now (registered-ue-context: Supi, CmState, PduSessions), read at most every
    ttl_s; None when the AMF does not answer."""
    now = time.time()
    if now - _AMF_UES["at"] > ttl_s:
        try:
            rows = _amf_oam("registered-ue-context")
        except Exception:  # noqa: BLE001
            rows = None
        _AMF_UES.update(at=now, rows=rows if isinstance(rows, list) else None)
    return _AMF_UES["rows"]


def _amf_context(imsi: str) -> str:
    """Ask the AMF itself whether it holds one phone's context: 'attached' (its context: CONNECTED or IDLE), 'detached'
    (HTTP 404 — 'not found locally and in DB') or 'unknown' (no answer, an error, an answer that names no such phone)."""
    import urllib.error
    import urllib.request
    supi = f"imsi-{imsi}"
    for scheme in ("https", "http"):                # SBI is normally TLS; fall back as the SBI tool does
        try:
            url = target.http_url(f"{scheme}://amf.{tools.NS}:{AMF_SBI_PORT}/namf-oam/v1/registered-ue-context/{supi}")
            ctx = None
            if scheme == "https":
                import ssl
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "application/json"}),
                                        timeout=3, context=ctx) as r:
                rows = json.loads(r.read() or b"[]")
            mine = next((x for x in rows or [] if isinstance(x, dict) and x.get("Supi") == supi), None)
            if mine is None:
                # a valid answer without the phone: the AMF holds no context for it — not attached (live 12-12, three:
                # the AMF answers [] for a SIM it does not hold; read as unknown, a power-cut leftover of that SIM
                # stayed a live session and was repaired for hours)
                return "detached" if rows is None or isinstance(rows, list) else "unknown"   # null or [] alike
            _AMF_PDUS[imsi] = {str(p.get("PduSessionId")): str(p.get("SmContextRef"))
                               for p in mine.get("PduSessions") or [] if isinstance(p, dict) and p.get("SmContextRef")}
            return "attached"
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return "detached"
            return "unknown"
        except Exception:  # noqa: BLE001 — try the other scheme, else unknown
            continue
    return "unknown"


# the SM contexts the AMF holds for each phone it was asked about (PDU session id -> ref): a session record in the SMF
# whose PDU id the AMF maps to ANOTHER context is left over (live 12-11, three: after a power cut the SMF store kept a
# session of address .34 as active; the phone had re-attached with a new context; the agents re-registered the phone
# every few minutes to "restore" the old record and knocked its working session off each time)
_AMF_PDUS: dict[str, dict[str, str]] = {}


def amf_attached(imsi: str) -> bool:
    """The AMF holds a context for this phone (asked, cached AMF_ASK_TTL_S)."""
    return re.fullmatch(r"\d{14,15}", str(imsi or "")) is not None and _AMF_ASKED.get(imsi, (0.0, ""))[1] == "attached"


def amf_pdus(imsi: str) -> dict[str, str]:
    """The SM contexts the AMF holds for this phone now (PDU session id -> ref), asked of the AMF (cached AMF_ASK_TTL_S);
    {} when it holds none or cannot be asked. Every session record is compared with it, whether the phone's state came
    from the AMF log or from asking (live 12-12, three: once the phone registered again its state came from the log,
    which has no sessions, and a power-cut leftover read as a live session again — its repair held a slot for hours)."""
    if not re.fullmatch(r"\d{14,15}", str(imsi or "")):
        return {}
    now = time.time()
    t, st = _AMF_ASKED.get(imsi, (0.0, ""))
    if now - t > AMF_ASK_TTL_S:
        st = _amf_context(imsi)
        _AMF_ASKED[imsi] = (now, st)
    return dict(_AMF_PDUS.get(imsi) or {}) if st == "attached" else {}


def _amf_asked(imsis: list[str], have: set[str], no_ran: str) -> list[dict]:
    """ue:<imsi> for phones the SMF holds a session of but whose registration the AMF log does not show (it rotated,
    the AMF restarted): asked of the AMF itself, cached AMF_ASK_TTL_S, at most AMF_ASK_MAX a cycle (latency). Live
    2026-10-25: a two-day-old session of a phone that was off stayed 'unknown' — its 'lost session' looked repairable."""
    out, now, asked = [], time.time(), 0
    for imsi in sorted({i for i in imsis if re.fullmatch(r"\d{14,15}", i)}):
        if f"ue:{imsi}" in have:
            continue
        t, st = _AMF_ASKED.get(imsi, (0.0, ""))
        if now - t > AMF_ASK_TTL_S:
            if asked >= AMF_ASK_MAX:
                continue
            asked += 1
            st = _amf_context(imsi)
            if st != _AMF_ASKED.get(imsi, (0.0, ""))[1]:        # said when the answer changes, not every minute
                from TossiANAF_core import config as _cfg
                _cfg.log("AMF-ASK", f"imsi-{imsi} (the SMF holds a session, the AMF log has no event): the AMF says {st}")
            _AMF_ASKED[imsi] = (now, st)
        scope = f"UE imsi-{imsi} (AMF registered-ue-context)"
        if st == "detached":
            out.append(fact(f"ue:{imsi}", None, "cp", "the AMF holds no context for it (not found locally and in DB)",
                            source="AMF OAM registered-ue-context", scope=scope, confidence="high",
                            na="UE not currently attached", attach="detached"))
        elif st == "attached":
            out.append(fact(f"ue:{imsi}", True, "cp", "registered (the AMF holds its context; the AMF log does not show "
                            "since when)", source="AMF OAM registered-ue-context", scope=scope, confidence="high",
                            attach="attached", na=f"{no_ran} — registered (CM-IDLE) but unreachable" if no_ran else "",
                            amf_pdus=dict(_AMF_PDUS.get(imsi) or {})))
    return out


def nrf_register_facts(sources: dict) -> list[dict]:
    """Each NF's registration at the NRF, from its own log: a failing one is a core function out of service discovery."""
    out: list[dict] = []
    for typ in EXPECTED_NF_TYPES:
        src = sources.get(typ.lower())
        reg = (src.state.get("nrf_reg") if src is not None and not src.error else None) or {}
        if not reg:
            out.append(fact(f"nrf-register:{typ}", None, "cp", f"no NRF registration line in the {typ}'s log yet",
                            source=f"{typ} log", scope=f"{typ} registration at the NRF",
                            na=f"the {typ}'s log holds no NRF registration line (its start may be older than the log)"))
            continue
        if reg["ok"]:
            out.append(fact(f"nrf-register:{typ}", True, "cp", f"{typ} registered with the NRF at {_hms(reg['t'])}",
                            source=f"{typ} log", scope=f"{typ} registration at the NRF"))
            continue
        out.append(fact(f"nrf-register:{typ}", False, "cp",
                        f"{typ} CANNOT register with the NRF: {reg.get('tries', 1)} failed attempt(s) since "
                        f"{_hms(reg.get('since') or reg['t'])}, last {_hms(reg['t'])}: {reg.get('error') or 'no error given'} "
                        f"— it is out of service discovery: the other NFs cannot find it",
                        source=f"{typ} log (NRF-REG)", scope=f"{typ} registration at the NRF", confidence="high",
                        nf=typ.lower(), error=reg.get("error") or "", since=reg.get("since") or reg["t"]))
    return out


def facts() -> list[dict]:
    """Every CP NF's generic log/SBI facts + the lifecycle facts, each knowing when it applies."""
    out: list[dict] = []
    for s in SOURCES.values():
        out += s.facts("cp")
    now, gnb = time.time(), gnb_state.truth_connected()
    no_ran = "no gNB connected (AMF kernel SCTP)" if gnb is False else ""
    amf, smf, udr, nrf = SOURCES["amf"], SOURCES["smf"], SOURCES["udr"], SOURCES["nrf"]

    out += journey_facts(now)
    out.append(_served_fact())

    # service from the UE's point of view: a registered UE should have a session for every DNN it is
    # configured for (webui device group); a DNN without a session = that service is simply not there
    pools = _pools()
    deployed = _deployed_dnns() if pools else None    # what was deployed end to end, not only written in the NMS
    if pools and not smf.error and not amf.error:
        import ipaddress as _ipa
        nets = {dnn: [_ipa.ip_network(c, strict=False) for c in cs] for dnn, cs in pools.items()}
        by_ue: dict[str, list[str]] = {}
        for s_ in (smf.state.get("sessions") or {}).values():
            try:
                dnn = next((d for d, ns in nets.items() if s_.get("ip")
                            and any(_ipa.ip_address(s_["ip"]) in n for n in ns)), None)
            except ValueError:
                dnn = None
            if dnn:
                by_ue.setdefault(str(s_.get("imsi")), []).append(dnn)
        req_all = amf.state.get("dnn_req") or {}
        for imsi, u in (amf.state.get("ues") or {}).items():
            if u.get("state") != "registered":
                continue
            have = sorted(set(by_ue.get(imsi, [])))
            reg_t = float(u.get("t") or now)
            asked = sorted(d for d, tt in (req_all.get(imsi) or {}).items() if tt >= reg_t - 30)
            # service is judged against the DNNs the UE actually REQUESTED (its APN / DNN profile), NOT every configured
            # DNN: the core cannot set up a session for a DNN the UE never asks for, and ue-dnns already reports that as
            # the UE's own setting, not a core fault. Judging against every configured DNN hard-failed 'no ims' for a
            # phone that only requested internet and flipped the portal to 'degraded' while internet worked (2026-10-01).
            # a DNN this core does not offer at all (no pool / DNN config: the SMF answers "not matched DNN Config") is a
            # choice — offer it on the core, or switch it off on the UE — never a lost service to repair (live
            # 2026-10-21: a phone asking for 'ims' every 16 s on a core without IMS stayed 'Investigating' for 2 h)
            offered = set(nets) if deployed is None else set(nets) & deployed
            unoffered = sorted(set(asked) - set(nets))
            undeployed = sorted((set(asked) & set(nets)) - offered)
            missing = sorted((set(asked) & offered) - set(have))
            grace = now - reg_t < 120
            note = (f"; it also asks for {unoffered}, which this core does not offer (no DNN pool configured — the SMF "
                    f"rejects it): offer it on the core, or switch it off on the UE (e.g. IMS / VoNR) — not a fault"
                    if unoffered else "")
            note += (f"; it asks for {undeployed}, which the NMS has a pool for but was never deployed on this core (no "
                     f"UPF pool, host route or NAT for it): deploy it (NMS Deploy, with that data network), or switch it "
                     f"off on the UE — not a fault" if undeployed else "")
            out.append(fact(f"ue-service:{imsi}", None if grace else not missing, "cp",
                            (f"UE {imsi} is registered (since {u.get('since')}) but has NO session for the DNN(s) it "
                             f"requested {missing} (active: {have or 'none'}) — that service is unavailable to the user")
                            if missing and not grace else
                            (f"UE {imsi} registered <2 min ago; sessions so far: {have or 'none'}" if grace else
                             f"UE {imsi} has a session for every offered DNN it requested {have or 'none'}") + note,
                            source="AMF registrations + SMF sessions + webui DNN pools + AMF DNN requests", scope=f"UE {imsi}",
                            **({"since": reg_t + 120, "missing": missing} if missing and not grace else {}),
                            **({"unoffered": unoffered} if unoffered else {}),
                            **({"undeployed": undeployed} if undeployed else {})))

    # which DNNs each registered UE ASKED for (the UE picks the DNN; the core can only serve what it is asked for):
    # live 2026-09-30 the phone's APN was 'ims' — it never requested 'internet', and the missing internet session
    # was blamed on the NRF for hours. A DNN the UE never asked for is the UE's side (owner "ue"): told, not repaired
    if pools and not amf.error:
        req_all = amf.state.get("dnn_req") or {}
        for imsi, u in (amf.state.get("ues") or {}).items():
            if u.get("state") != "registered":
                continue
            reg_t = float(u.get("t") or now)
            asked = sorted(d for d, tt in (req_all.get(imsi) or {}).items() if tt >= reg_t - 30)
            missing = sorted((set(pools) if deployed is None else set(pools) & deployed) - set(asked))
            grace = now - reg_t < 120
            # a DNN the UE never requested is NOT a fault — it is the UE's own APN/DNN setting, and the evidence says so.
            # It must be INFORMATIONAL (n/a), not a 'fail' that degrades the system: it hard-failed and flipped overall
            # to 'degraded' for a phone that simply does not use ims, while its internet worked fine (2026-10-01).
            out.append(fact(f"ue-dnns:{imsi}", None if (grace or missing) else True, "ue",
                            (f"UE {imsi} registered <2 min ago; DNNs asked for so far: {asked or 'none'}" if grace else
                             f"UE {imsi} (registered {u.get('since')}) has asked the core for DNN(s) {asked or 'none'} "
                             f"and NEVER for {missing} — the core cannot set up a session the UE does not request: the "
                             f"UE's own settings decide it (APN/DNN profile, mobile data). Not a core fault; change it "
                             f"on the UE" if missing else
                             f"UE {imsi} asked for every DNN the core serves: {asked}"),
                            source="AMF log (Select SMF ... dnn: <DNN>, per SUPI)", scope=f"UE {imsi} since it registered",
                            **({"since": reg_t + 120, "asked": asked, "missing": missing, "ues": [imsi]}
                               if missing and not grace else {"asked": asked})))

    # every UE address the SMF assigned must lie in a configured UE pool (routes and NAT cover only those)
    pools = _pools()
    allocs = list(smf.state.get("allocs") or [])      # since the CURRENT SMF instance started: drift lasts until it restarts
    if pools:
        _smf_block(pools)                     # measure (and keep) the allocator's step while allocations are logged
    if pools and allocs:
        import ipaddress as _ip
        nets = [_ip.ip_network(v, strict=False) for vs in pools.values() for v in vs]
        bad = [a for a in allocs if not any(_ip.ip_address(a[1]) in n for n in nets)]
        cnt = smf.state.get("smf_count")
        # EVERY out-of-pool address, the ones UEs HOLD now (active sessions) first: a fact that named only the first 10
        # (by sort order) left out exactly the live UE's address, so nothing could be linked to that UE (2026-09-30)
        held = {x.get("ip") for x in (smf.state.get("sessions") or {}).values() if x.get("ip")}
        bad_ips = sorted({a[1] for a in bad}, key=lambda ip: (ip not in held, _ip.ip_address(ip)))[:200]
        out.append(fact("ue-ip-pool", not bad, "cp",
                        (f"the SMF assigned {len(bad)} UE address(es) OUTSIDE the configured UE pools {pools}: "
                         f"{bad_ips[:5]}{' (held by active sessions: ' + str(sorted(held & set(bad_ips))) + ')' if held & set(bad_ips) else ''} "
                         f"(SMF instance counter smfCount {cnt}) — the host routes "
                         f"and NAT cover only the pools, so those UEs get no internet")
                        if bad else f"all {len(allocs)} UE address(es) this SMF instance assigned are inside {pools}",
                        source="SMF ip_allocator log + webui UE pools", scope="UE addresses assigned by the running SMF",
                        **({"since": bad[0][0], "smf_count": cnt, "bad_ips": bad_ips,
                            "held_by_sessions": sorted(held & set(bad_ips))}
                           if bad else {})))
    elif pools and (smf.state.get("smf_count") or 0) >= 1:
        # no address handed out yet by this SMF instance: where WILL it put them? (operator 2026-10-21: fix it before
        # the phone attaches — a restart of the core server starts the SMF as the next instance, its addresses leave
        # the pool, the phone gets 5G without internet)
        import ipaddress as _ip
        cnt = int(smf.state["smf_count"])
        blk = _smf_block(pools) if cnt > 1 else {}
        step = blk.get("step")
        first = {c: _ip.ip_network(c, strict=False).network_address + 1 + (cnt - 1) * step
                 for cs in pools.values() for c in cs} if step else {}
        out_of = {c: str(a) for c, a in first.items() if a not in _ip.ip_network(c, strict=False)}
        if cnt == 1:
            out.append(fact("ue-ip-pool", True, "cp", f"the SMF started as instance 1 (smfCount 1): its UE addresses start "
                                                      f"at the beginning of {pools}", source="SMF log (init smfCount)",
                            scope="UE addresses the running SMF will assign", smf_count=cnt))
        elif not step:
            out.append(fact("ue-ip-pool", None, "cp", f"the SMF started as instance {cnt} (smfCount {cnt}); how far that "
                                                      f"shifts its addresses is not measured yet (no allocation logged "
                                                      f"at smfCount > 1)", source="SMF log (init smfCount)",
                            scope="UE addresses the running SMF will assign", smf_count=cnt))
        else:
            out.append(fact("ue-ip-pool", not out_of, "cp",
                            (f"the SMF started as instance {cnt} (smfCount {cnt}); its allocator steps {step} addresses "
                             f"per instance (measured: {blk.get('evidence')}), so the first address it will give a UE is "
                             f"{list(out_of.values())[0]} — OUTSIDE {list(out_of)} (predicted before any UE attached): the "
                             f"host routes and NAT cover only the pools, every UE it serves would get no internet")
                            if out_of else
                            (f"the SMF started as instance {cnt}; with its measured step of {step} addresses per instance "
                             f"its first addresses ({sorted(set(map(str, first.values())))}) are inside {pools}"),
                            source="SMF log (init smfCount + allocation step) + webui UE pools",
                            scope="UE addresses the running SMF will assign", smf_count=cnt,
                            **({"predicted": True, "cause_measured": True, "bad_ips": list(out_of.values())}
                               if out_of else {})))
    elif not pools:
        out.append(fact("ue-ip-pool", None, "cp", "no UE pool configuration seen in the webui log",
                        source="webui log", scope="UE pools"))

    # recovered panics in the AMF: the process stays up (so readiness and restarts look fine) but a handler
    # crashes on every request that reaches it
    if not amf.error:
        pan = [p for p in amf.state.get("panics") or [] if now - p["t"] <= PANIC_WINDOW_S]
        last = pan[-1] if pan else None
        out.append(fact("amf-panics", not pan, "cp",
                        f"{len(pan)} recovered panic(s) in the AMF in {PANIC_WINDOW_S // 60} min; latest at "
                        f"{last['ts']} in {last.get('func') or '?'}: {last['msg']}" if pan else
                        f"no panic in the AMF in {PANIC_WINDOW_S // 60} min (log since {amf.first_rt})",
                        source="AMF log", scope=f"AMF log, last {PANIC_WINDOW_S // 60} min",
                        confidence="high", window_s=PANIC_WINDOW_S,
                        **({"since": pan[0]["t"], "func": last.get("func")} if pan else {})))

    # persisted UE contexts the AMF cannot read back (since THIS AMF process started — the Source resets with it): the
    # context it loads is half-initialised, and that UE's next Service Request crashes the AMF (live 2026-10-21: the AMF
    # stores customFieldsAmfUe.n1n2Msg.Status "" and cannot unmarshal it — loaded at 09:51, panic in HandleServiceRequest
    # at 10:58, the CU's NG Setup refused on restart, no service for hours)
    if not amf.error:
        ur = list(amf.state.get("unreadable_ctx") or [])
        out.append(fact("amf-ue-context-unreadable", not ur, "cp",
                        f"the AMF could not read back {len(ur)} persisted UE context(s) since it started (latest at "
                        f"{ur[-1]['ts']}: {ur[-1]['why']}) — it holds them half-initialised: the next Service Request "
                        f"of that UE crashes the AMF" if ur else
                        "every persisted UE context the AMF loaded since it started was readable",
                        source="AMF log", scope="AMF persisted UE contexts (since the AMF process started)",
                        **({"since": ur[0]["t"], "cause_measured": True, "count": len(ur)} if ur else {})))

    # stale UE contexts: the AMF addresses UEs through a gNB connection that no longer exists (a context kept
    # across a gNB/AMF restart — the AMF persists UE contexts in MongoDB, so a restart alone does not clear it)
    if not amf.error:
        sc = [x for x in amf.state.get("stale_ctx") or [] if now - x[0] <= STALE_WINDOW_S]
        bad = [x for x in sc if x[1] in ("radio14", "no-ran")]
        gutis = sorted({x[2] for x in sc if x[1] == "db-guti"})
        # a stale context matters while it is still being used: once none was used for a minute and a UE registered
        # afresh after the last one, it is history, not a live fault (live 2026-10-22: 5 uses during a phone's failed
        # re-registration kept 'Investigating' open with the LLM for 10 min after the phone was back online)
        fresh_reg = max((float(u.get("t") or 0) for u in (amf.state.get("ues") or {}).values()
                         if u.get("state") == "registered"), default=0.0)
        healed = bool(bad) and now - bad[-1][0] > 60 and fresh_reg > bad[-1][0]
        out.append(fact("amf-stale-ue-context", (not bad or healed) if gnb else None, "cp",
                        (f"recovered: the AMF used stale UE contexts {len(bad)}x between {_when(bad[0][0])} and "
                         f"{_when(bad[-1][0])} (the gNB answered 'unknown UE'); a UE registered afresh at "
                         f"{_when(fresh_reg)} and none has been used since" if healed else
                         f"the AMF used UE contexts bound to a gNB connection that no longer exists "
                         f"{len(bad)}x in {STALE_WINDOW_S // 60} min ({sum(x[1] == 'radio14' for x in bad)}x the gNB "
                         f"answered RadioNetwork[14] unknown-local-UE-NGAP-ID, {sum(x[1] == 'no-ran' for x in bad)}x "
                         f"'Ran Connection is not Exist'); contexts reloaded from the DB by GUTI: {gutis or 'none'}")
                        if bad else f"no stale UE context use in {STALE_WINDOW_S // 60} min",
                        source="AMF log", scope=f"AMF log, last {STALE_WINDOW_S // 60} min", window_s=STALE_WINDOW_S,
                        **({"since": bad[0][0], "last_at": bad[-1][0], "gutis": gutis} if bad else {}),
                        na="" if gnb is not False else no_ran))

    # NG Setup (AMF log) per gNB that holds an SCTP association: SCTP up is NOT in service — a gNB whose
    # NG Setup was rejected keeps its association and serves nobody (UE: "unknown PLMN / SNPN")
    if not amf.error:
        ng = amf.state.get("ngsetup") or {}
        if gnb is False:
            out.append(fact("ng-setup", None, "cp", "", source="AMF log", scope="NG Setup", na=no_ran))
        for g in (gnb_state.connected_gnbs() if gnb else []):
            ra = str(g.get("addr") or g.get("ran") or "")
            ip = ra.rsplit(":", 1)[0]
            rec = ng.get(ra) or ng.get(str(g.get("ran") or "")) or \
                max((v for k, v in ng.items() if k.rsplit(":", 1)[0] == ip), key=lambda v: v["t"], default=None)
            fid, scope = f"ng-setup:{ip}", f"NG Setup of gNB {ra}, AMF log since {amf.first_rt}"
            ran = {"ran": g["ran"]} if g.get("ran") and g.get("ran") != g.get("addr") else {}
            if rec is None:
                out.append(fact(fid, None, "cp", f"gNB {ra} holds an SCTP association but the AMF log (since "
                                f"{amf.first_rt}) shows no NG Setup from it", source="AMF log", scope=scope, **ran))
            elif rec["state"] == "accepted":
                out.append(fact(fid, True, "cp", f"NG Setup of gNB {ra} accepted at {rec['ts']}",
                                source="AMF log", scope=scope, **ran))
            elif rec["state"] == "rejected":
                out.append(fact(fid, False, "cp", f"gNB {ra} is SCTP-connected but the AMF REJECTED its NG Setup at "
                                f"{rec['ts']} ({rec['cause'] or 'cause not logged'}) and it has not set up again — "
                                f"this gNB serves no UE (phones show no network / unknown PLMN-SNPN)",
                                source="AMF log (NGAP) + AMF kernel SCTP", scope=scope, since=rec["t"],
                                cause=rec["cause"], **ran))
            elif now - rec["t"] > 10:
                out.append(fact(fid, False, "cp", f"gNB {ra} sent NG Setup at {rec['ts']} and the AMF never "
                                f"answered it", source="AMF log (NGAP)", scope=scope, since=rec["t"], **ran))

    # UEs (AMF): latest registration outcome per UE
    known = configured_imsis()
    for imsi, u in sorted((amf.state.get("ues") or {}).items(), key=lambda kv: kv[1]["t"], reverse=True)[:10]:
        scope = f"UE imsi-{imsi} (AMF log)"
        if u["state"] == "rejected" and now - u["t"] <= REJECT_WINDOW_S and _unknown_sim(imsi, known):
            out.append(fact(f"ue:{imsi}", None, "cp", f"registration rejected at {_when(u['t'])} — cause {u['cause']}",
                            source="AMF log", scope=scope, confidence="high",
                            na=f"imsi-{imsi} is a SIM the operator never provisioned — rejecting it is correct"))
        elif u["state"] == "rejected" and now - u["t"] <= REJECT_WINDOW_S:
            out.append(fact(f"ue:{imsi}", False, "cp", f"registration REJECTED at {u['since']} — cause {u['cause']}: "
                            f"{u.get('detail', '')}", source="AMF log", scope=scope, confidence="medium"))
        elif u["state"] == "service-rejected" and now - u["t"] <= REJECT_WINDOW_S:
            out.append(fact(f"ue:{imsi}", False, "cp", f"the core REFUSED this phone's service at {u['since']} (Service "
                            f"Reject: {u['cause']}) and it has not registered again since — it has no network service",
                            source="AMF log (Service Reject)", scope=scope, confidence="high", cause_measured=True))
        elif u["state"] == "registration-lost" and now - u["t"] <= REJECT_WINDOW_S:
            out.append(fact(f"ue:{imsi}", False, "cp", f"the phone is NOT registered: the core's Registration Accept never "
                            f"reached it (retransmitted 4x, given up at {u['since']}) — the radio had already released "
                            f"it while the core was still busy; the core's last error for it: {u['cause']}",
                            source="AMF log (T3550 expiry)", scope=scope, confidence="high", cause_measured=True))
        elif u["state"] == "registered":
            out.append(fact(f"ue:{imsi}", True, "cp", f"registered since {u['since']}", source="AMF log",
                            scope=scope, confidence="medium",
                            na=f"{no_ran} — registered (CM-IDLE) but unreachable" if no_ran else ""))
        else:
            out.append(fact(f"ue:{imsi}", None, "cp", f"last event: {u['state']} at {u['since']}", source="AMF log",
                            scope=scope, na="UE not currently attached"))
    out += _amf_asked([str(x.get("imsi") or "") for x in (smf.state.get("sessions") or {}).values()],
                      {f["id"] for f in out if f["id"].startswith("ue:")}, no_ran)

    # subscriber data (UDR): the latest lookup per UE and data kind — independent of the RAN. Only RECENT lookups
    # speak for now (a lookup from days ago is history). A SIM the operator never provisioned is not a network
    # fault: it becomes a question to the operator (provision it?); a provisioned SIM whose record is gone is one.
    for imsi, kinds in sorted((udr.state.get("subs") or {}).items()):
        recent = {k: (st, t) for k, (st, t) in kinds.items() if now - t <= SUB_WINDOW_S}
        if not recent:
            continue
        missing = {k: (st, t) for k, (st, t) in recent.items() if st == 404}
        there = _records_now(imsi, list(missing)) if missing else {}
        if missing and there and all(there.get(k) for k in missing):
            # the log's 404s are from before: the database holds every one of these records NOW (live 2026-10-21:
            # SIM 7489's records were fixed at 05:5x and it stayed 'missing' until the old 404s aged out)
            seen = "; ".join(f"{k}: HTTP {st} at {_when(t)}" for k, (st, t) in recent.items())
            out.append(fact(f"subscriber:{imsi}", True, "cp",
                            f"imsi-{imsi}: {', '.join(missing)} present in the UDR database now (the 404 at "
                            f"{_when(max(t for _, t in missing.values()))} came before they were written). {seen}",
                            source="UDR database (read now) + UDR SBI access log", confidence="high",
                            scope=f"UDR subscription-data imsi-{imsi}"))
            continue
        ev = "; ".join(f"{k}: HTTP {st} at {_when(t)}" for k, (st, t) in recent.items())
        scope = f"UDR subscription-data imsi-{imsi}, last {SUB_WINDOW_S // 60} min"
        gen = (SOURCES["udm"].state.get("gen") or {}).get(imsi) or {}
        if not missing and gen.get("status", 0) >= 400 and now - gen["t"] <= SUB_WINDOW_S:
            # the record is there but the UDM cannot use it (live 2026-10-29: 'Nil PermanentKey' — the NMS wrote the
            # key under a field name this UDM does not read): measured from the UDM's own reason + the record's fields
            shape = _auth_record_shape(imsi)
            out.append(fact(f"subscriber:{imsi}", False, "cp",
                            f"the UDM REFUSED to make authentication vectors for imsi-{imsi} (HTTP {gen['status']} at "
                            f"{_when(gen['t'])})" + (f" — its reason: '{gen['why']}'" if gen.get("why") else "")
                            + f"; the UDR served the record. " + (f"The record's fields: {shape['fields']}; its "
                            f"sequenceNumber is a {shape['sqn']}. " if shape else "") + ev,
                            source="UDM log + UDR SBI access log + UDR database (field names only)", scope=scope,
                            confidence="high", cause_measured=True, udm_refused=gen.get("why") or str(gen["status"])))
            continue
        if not missing:
            out.append(fact(f"subscriber:{imsi}", all(200 <= st < 300 for st, _ in recent.values()), "cp", ev,
                            source="UDR SBI access log", scope=scope, confidence="medium"))
        elif _unknown_sim(imsi, known):
            last = max(t for _, t in missing.values())
            out.append(fact(f"subscriber:{imsi}", None, "cp",
                            f"a SIM that is not provisioned (imsi-{imsi}) tried to register, last at {_when(last)}; "
                            f"the UDR has no {', '.join(missing)} for it. {ev}",
                            source="UDR SBI access log + simapp provisioning", scope=scope, confidence="high",
                            na=f"imsi-{imsi} was never provisioned by the operator — a provisioning question, not a "
                               f"network fault",
                            provision_request={"imsi": str(imsi), "last_at": last}))
        else:
            out.append(fact(f"subscriber:{imsi}", False, "cp",
                            f"UDR has no {', '.join(missing)} for imsi-{imsi}, a SIM the operator provisioned"
                            f"{'' if known is not None else ' (provisioning list unreadable: assumed provisioned)'} — "
                            f"its record is missing (UE registration fails with AV_GENERATION_PROBLEM / "
                            f"USER_UNKNOWN). {ev}",
                            source="UDR SBI access log", scope=scope, confidence="medium"))

    # PDU sessions (SMF), cross-checked against the SMF's own live gauge
    sess = smf.state.get("sessions") or {}
    n, gauge = len(sess), tools.prom_query("sum(smf_pdu_sessions)")
    listing = "; ".join(f"imsi-{x['imsi']} pdu {x['pduid']} ip {x['ip']} since {x['since']}" for x in sess.values())
    scope = f"SMF log since {smf.first_rt} + smf_pdu_sessions"
    # the configured UE pools and DNN MTUs travel with every reading: they are configuration, not session state (live
    # 2026-10-29: the log had rotated, the 'incomplete' branch carried no pools, and the UE-MSS check never ran)
    pl = _pools()
    cfg = webui_config() or {}
    conf = {"pools": pl, "dnn_mtu": cfg.get("mtu") or {}}
    if smf.error:
        out.append(fact("smf-sessions", None, "cp", f"cannot read the SMF log: {smf.error}", source="SMF log",
                        scope=scope, **conf))
    elif gauge is not None and int(gauge) != n:
        out.append(fact("smf-sessions", None, "cp", f"SMF log (from {smf.first_rt}) shows {n} active session(s) but "
                        f"the SMF reports {int(gauge)} — older events rotated out of the log, session state "
                        f"incomplete", source="SMF log + smf_pdu_sessions", scope=scope, **conf))
    else:
        out.append(fact("smf-sessions", True, "cp", f"{n} active PDU session(s): {listing or 'none'}",
                        source="SMF log + smf_pdu_sessions", scope=scope, confidence="medium", sessions=n,
                        ue_ips=sorted({x["ip"] for x in sess.values() if x.get("ip")}),
                        list=[{"imsi": x.get("imsi"), "pdu": x.get("pduid"), "ip": x.get("ip"), "since": x.get("since"),
                               "dnn": _dnn_of(str(x.get("imsi")), x.get("pduid"), x.get("ip"), pl)}
                              for x in sess.values()],
                        **conf))

    # PDU-session outcome per UE (SMF): the latest establishment result, with the SMF's own reason
    ips = smf.state.get("attempt_ip") or {}
    for imsi, o in sorted((smf.state.get("pdu") or {}).items(), key=lambda kv: kv[1]["t"], reverse=True)[:10]:
        if not re.fullmatch(r"\d{5,15}", str(imsi)):
            continue                  # the log hid the SIM (supi=<redacted>): a fact for it matches no phone
        recent = now - o["t"] <= REJECT_WINDOW_S
        tries = {u: t for u, t in ((smf.state.get("attempts") or {}).get(imsi) or {}).items() if now - t <= 300}
        pools = sorted({".".join(ips[u].split(".")[:3]) + ".x" for u in tries
                        if u in ips and ips[u] != "0.0.0.0"})
        retry = (f"; {len(tries)} establishment attempt(s) in the last 5 min"
                 + (f" (UE IPs from {pools})" if pools else "")) if tries else ""
        why = "" if o["ok"] or not recent else _sm_data_refused(imsi, o["t"], udr)
        out.append(fact(f"pdu:{imsi}", o["ok"] if recent else None, "cp",
                        f"PDU session established at {o['ts']}{retry}" if o["ok"] else
                        f"PDU session establishment FAILED at {o['ts']}: {o['cause']}{retry}{why}",
                        source="SMF log" + (" + UDM/UDR SBI access logs + UDR database" if why else ""),
                        scope=f"UE imsi-{imsi} PDU sessions (SMF log)", confidence="high" if why else "medium",
                        na="" if recent else "no PDU-session attempt in the last 30 min",
                        at=o["t"], cause=o["cause"], **({"cause_measured": True} if why else {})))
    # the gNB N3 addresses (downlink tunnel endpoints) the SMF programs into the UPF
    n3 = smf.state.get("gnb_n3") or {}
    if n3:
        out.append(fact("gnb-n3", True, "ran", f"gNB N3 (downlink GTP-U) address(es) from the SMF's datapath: "
                        + ", ".join(f"{ip} (last {_hms(t)})" for ip, t in n3.items()), source="SMF log",
                        scope="SMF datapath AN tunnel endpoints", confidence="medium", addrs=sorted(n3)))

    out += nrf_register_facts(SOURCES)

    # NRF heartbeats per NF type
    hb = nrf.state.get("hb") or {}
    for typ in EXPECTED_NF_TYPES:
        if nrf.error:
            out.append(fact(f"nrf-heartbeat:{typ}", None, "cp", nrf.error, source="NRF log", scope=typ))
            continue
        last = hb.get(typ)
        out.append(fact(f"nrf-heartbeat:{typ}", None if last is None else now - last <= NRF_HB_STALE_S, "cp",
                        f"no profile update from {typ} since the NRF log starts ({nrf.first_rt})" if last is None else
                        f"last {typ} profile update {int(now - last)}s ago", source="NRF log",
                        scope=f"NRF nf profile [{typ}] updates"))
    judge_journeys(out)
    return out
