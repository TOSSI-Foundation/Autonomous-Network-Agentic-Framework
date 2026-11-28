# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
TossiCore NFs log in their own shape from 2026-11-04 ("2026-11-03 10:05:38.362  AMF    NGAP      INFO   message
key=value  (file.go:N)"), TossiCore's zap shape before (tabs + JSON). During an update both run side by side, so every
agent parser must read the same event the same way in both shapes:
  * nflog.parse / nflog.sbi read lines (and a kubectl --timestamps prefix) in both shapes
  * the control-plane agent's UDM, UDR and NRF readers keep the same state from either shape
  * livelog finds error lines and SBI lines, logpatterns and the panic reader name the right message
  * the UPF agent reads a PFCP reject's reason up to the fields, not into them
Run:  python3 -m pytest tests/test_nflog.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"

from TossiANAF_core import logpatterns, nflog, playbooks  # noqa: E402
from TossiANAF_core.livelog import _ERR, Source  # noqa: E402

TOSSI_INFO = "2026-11-03 10:05:38.362  AMF    NGAP      INFO   handle NG Setup request  ran_addr=192.168.1.111:61517"
ZAP_INFO = ('2026-11-03T10:05:38.362Z\tINFO\tngap/handler.go:589\thandle NG Setup request\t'
            '{"component": "AMF", "category": "NGAP", "ran_addr": "192.168.1.111:61517"}')
TOSSI_ERROR = ('2026-11-03 13:42:03.410  UDM    UEAU      ERROR  [ConfirmAuth] context deadline exceeded  '
               'supi=imsi-001010100007499 cause="no route to host"  (producer/generate_auth_data.go:124)')


def test_a_tossicore_line_is_read_into_its_parts():
    p = nflog.parse(TOSSI_INFO)
    assert p == nflog.NfLine("2026-11-03T10:05:38.362Z", "INFO", "AMF", "NGAP", "", "handle NG Setup request",
                             {"component": "AMF", "category": "NGAP", "ran_addr": "192.168.1.111:61517"}, "tossi")
    e = nflog.parse(TOSSI_ERROR)
    assert (e.level, e.caller, e.msg) == ("ERROR", "producer/generate_auth_data.go:124",
                                          "[ConfirmAuth] context deadline exceeded")
    assert e.fields["supi"] == "imsi-001010100007499" and e.fields["cause"] == "no route to host"


def test_both_shapes_give_the_same_event():
    new, old = nflog.parse(TOSSI_INFO), nflog.parse(ZAP_INFO)
    assert (new.ts, new.level, new.nf, new.category, new.msg) == (old.ts, old.level, old.nf, old.category, old.msg)
    assert new.fields["ran_addr"] == old.fields["ran_addr"]


def test_a_kubectl_timestamp_in_front_and_odd_lines():
    assert nflog.parse("2026-11-03T10:05:38.363101Z " + TOSSI_INFO).msg == "handle NG Setup request"
    assert nflog.parse("2026-11-03T10:05:38.363101Z " + ZAP_INFO).msg == "handle NG Setup request"
    bare = nflog.parse("2026-11-03 10:05:38.362  -      -         WARN   line one\\nline two")
    assert (bare.nf, bare.category, bare.level, bare.fields) == ("", "", "WARN", {"component": "", "category": ""})
    assert nflog.parse("goroutine 1 [running]:") is None and nflog.parse("") is None
    spaced = nflog.parse("2026-11-03 10:05:38.362  SMF    PFCP      INFO   a message  with a double space")
    assert spaced.msg == "a message  with a double space" and "with" not in spaced.fields


def test_sbi_lines_in_both_shapes():
    new = nflog.sbi("2026-11-03 13:42:05.118  NRF    SBI       INFO   GET /nnrf-disc/v1/nf-instances?target-nf-type=AUSF"
                    "  status=200 client=10.42.166.182 took=89µs")
    old = nflog.sbi("2026-11-03T13:42:05.118Z\tINFO\tlogger/logger.go:91\t| 200 |   10.42.166.182 | GET     | "
                    "/nnrf-disc/v1/nf-instances?target-nf-type=AUSF | \t{}")
    assert new == old == nflog.SbiLine(200, "GET", "/nnrf-disc/v1/nf-instances?target-nf-type=AUSF", "10.42.166.182")
    assert nflog.sbi(TOSSI_INFO) is None


def test_livelog_finds_error_lines_in_both_shapes():
    for line in (TOSSI_ERROR, "2026-11-03 13:42:03.410  UPF    INIT      FATAL  error reading conf file  (cmd/main.go:26)",
                 "2026-11-03T13:42:03.410Z\tERROR\tx.go:1\tboom\t{}"):
        assert _ERR.search(line), line
    assert not _ERR.search(TOSSI_INFO)
    assert not _ERR.search('2026-11-03 13:42:05.118  NRF    SBI       INFO   GET /x  status=500 client=1.2.3.4 '
                           'took=1ms error="db down"')


def _udm_state(line: str) -> dict:
    from tossicore_cp_agent import live
    src = Source("udm", lambda: None, None, live._udm, sbi=False)
    live._udm(src, 1000.0, line)
    return src.state


def test_the_udm_reader_keeps_the_same_state_from_either_shape():
    from tossicore_cp_agent import live
    pairs = [
        ("2026-10-29T01:55:28.252Z\tERROR\tproducer/generate_auth_data.go:140\tNil PermanentKey\t{}",
         "2026-10-29 01:55:28.252  UDM    UEAU      ERROR  Nil PermanentKey  (producer/generate_auth_data.go:140)"),
        ("x\tINFO\tl\t| 404 |   10.42.166.183 | GET     | /nudm-sdm/v2/imsi-001010100007489/sm-data?dnn=internet | \t{}",
         "2026-10-29 01:55:28.252  UDM    SBI       INFO   GET /nudm-sdm/v2/imsi-001010100007489/sm-data?dnn=internet"
         "  status=404 client=10.42.166.183 took=2ms"),
    ]
    for old, new in pairs:
        assert _udm_state(old) == _udm_state(new) != {}
    src = Source("udm", lambda: None, None, live._udm, sbi=False)
    live._udm(src, 1000.0, pairs[0][1])
    live._udm(src, 1000.5, "2026-10-29 01:55:28.700  UDM    SBI       INFO   POST /nudm-ueau/v1/suci-0-001-01-0-0-0-"
                           "0100007489/security-information/generate-auth-data  status=403 client=10.42.166.177 took=3ms")
    assert src.state["gen"]["001010100007489"] == {"status": 403, "t": 1000.5, "why": "Nil PermanentKey"}


def test_the_nrf_and_udr_readers_keep_the_same_state_from_either_shape():
    from tossicore_cp_agent import live
    uuid = "8c2b1f3e-6a43-4d0e-9a51-2f6c1b7e9d10"
    for handler, name, old, new in (
        (live._nrf, "nrf", f"x\tINFO\tl\t| 204 | 10.42.166.190 | PATCH   | /nnrf-nfm/v1/nf-instances/{uuid} | \t{{}}",
         f"2026-11-03 10:00:00.000  NRF    SBI       INFO   PATCH /nnrf-nfm/v1/nf-instances/{uuid}  status=204 "
         "client=10.42.166.190 took=1ms"),
        (live._udr, "udr", "x\tINFO\tl\t| 200 | 10.42.166.191 | GET     | /nudr-dr/v2/subscription-data/imsi-001010100007489/"
         "authentication-data/authentication-subscription | \t{}",
         "2026-11-03 10:00:00.000  UDR    SBI       INFO   GET /nudr-dr/v2/subscription-data/imsi-001010100007489/"
         "authentication-data/authentication-subscription  status=200 client=10.42.166.191 took=1ms"),
    ):
        a, b = (Source(name, lambda: None, None, handler, sbi=False) for _ in range(2))
        handler(a, 1000.0, old)
        handler(b, 1000.0, new)
        assert a.state == b.state and (a.state.get("hb_src") or a.state.get("subs")), (name, a.state, b.state)


def test_logpatterns_and_the_panic_reader_name_the_message():
    level, msg = logpatterns.parse(TOSSI_ERROR)
    assert level == "ERROR" and msg == "UDM.UEAU [ConfirmAuth] context deadline exceeded"
    block = "\n".join([TOSSI_INFO, TOSSI_ERROR, "panic: runtime error: invalid memory address",
                       "goroutine 1 [running]:", "main.main()", "\t/src/udm/udm.go:35 +0x1d"])
    assert playbooks._go_panic(block)["before"] == "[ConfirmAuth] context deadline exceeded"


def test_the_upf_agent_reads_a_pfcp_reject_reason_without_the_fields():
    from tossicore_upf_agent import live as upf
    line = ("2026-11-03 10:00:00.000  UPF    PFCP      ERROR  error handling PFCP message type Session Establishment "
            "Request, from: 10.42.166.185:8805, error: no free TEID  (pfcpiface/messages.go:112)")
    m = upf._REJECT.search(line + "\t")
    assert m and m.groups() == ("10.42.166.185", "no free TEID")
    old = ("2026-11-03T10:00:00.000Z\tERROR\tpfcpiface/messages.go:112\terror handling PFCP message type Session "
           "Establishment Request, from: 10.42.166.185:8805, error: no free TEID\t{}")
    assert upf._REJECT.search(old + "\t").groups() == m.groups()



def test_coloured_lines_read_like_plain_ones():
    """Live 2026-11-04: TossiCore's charts give the AMF, NRF, SMF, UDM, NWDAF ... pods a terminal (tty: true), so their
    TossiCore lines came coloured and the request pattern did not match: every log read is plain text now."""
    from TossiANAF_core import tools
    grey, orange, green, reset = "\x1b[90m", "\x1b[38;5;208m", "\x1b[32m", "\x1b[0m"
    coloured = (f"{grey}2026-11-04 03:07:35.957{reset}  {orange}NRF  {reset}  SBI       {green}INFO {reset}  "
                f"PATCH /nnrf-nfm/v1/nf-instances/5d8d8edb-a2e1-4141-8366-50db1bf4ad6b  {grey}status={reset}200 "
                f"{grey}client={reset}10.42.166.15 {grey}took={reset}1ms")
    assert nflog.sbi(coloured) == nflog.SbiLine(200, "PATCH", "/nnrf-nfm/v1/nf-instances/5d8d8edb-a2e1-4141-8366-50db1bf4ad6b",
                                                "10.42.166.15")
    assert nflog.parse(coloured).nf == "NRF"
    assert tools.plain(coloured) == ("2026-11-04 03:07:35.957  NRF    SBI       INFO   PATCH /nnrf-nfm/v1/nf-instances/"
                                     "5d8d8edb-a2e1-4141-8366-50db1bf4ad6b  status=200 client=10.42.166.15 took=1ms")


def _amf_state(lines: list[str]) -> dict:
    from tossicore_cp_agent import live
    src = Source("amf", lambda: None, None, live._amf, sbi=False)
    for i, ln in enumerate(lines):
        live._amf(src, 1000.0 + i, ln)
    return {k: {kk: vv for kk, vv in v.items() if kk != "ts"} for k, v in src.state["ngsetup"].items()}


def test_ng_setup_reads_the_same_in_sd_core_and_tossicore_words():
    addr = "192.168.1.111:48637"
    old = [f'2026-11-04T03:05:54.439Z\tINFO\tngap/handler.go:589\thandle NG Setup request\t{{"ran_addr": "{addr}"}}',
           f'2026-11-04T03:05:54.440Z\tINFO\tmessage/send.go:121\tsend NG-Setup response\t{{"ran_addr": "{addr}"}}']
    new = [f"2026-11-04 03:05:54.439  AMF    NGAP      INFO   NG Setup request received  ran_addr={addr} ies=4",
           f"2026-11-04 03:05:54.439  AMF    NGAP      INFO   NG Setup request details  ran_addr={addr} gnb_id=001:01:000066c000 "
           "gnb_name=ocudu-cu plmn=001-01 tac=000001 slices=1-010203 paging_drx=128",
           f"2026-11-04 03:05:54.440  AMF    NGAP      INFO   NG Setup accepted  ran_addr={addr} gnb_id=001:01:000066c000 "
           "gnb_name=ocudu-cu plmn=001-01 tac=000001 slices=1-010203 amf_name=AMF relative_capacity=255"]
    assert _amf_state(old)[addr]["state"] == _amf_state(new)[addr]["state"] == "accepted"
    assert _amf_state(old)[addr]["cause"] == _amf_state(new)[addr]["cause"] == ""
    refused = _amf_state([new[0], f"2026-11-04 03:05:54.440  AMF    NGAP      WARN   NG Setup refused: none of the gNB's "
                                  f"tracking areas is served by this AMF  ran_addr={addr} gnb_tai=999-70/000007 "
                                  "amf_tai=001-01/000001 cause=unknown-PLMN-or-SNPN  (ngap/handler.go:745)",
                          f"2026-11-04 03:05:54.440  AMF    NGAP      WARN   NG Setup failure sent to the gNB  ran_addr={addr} "
                          "cause=misc/unknown-PLMN-or-SNPN  (message/send.go:136)"])
    assert refused[addr]["state"] == "rejected"
    assert refused[addr]["cause"] == "none of the gNB's tracking areas is served by this AMF"


def test_the_gnb_state_reads_tossicore_ng_setup_lines():
    from TossiANAF_core import gnb_state as g
    g._connected.clear(); g._failures.clear(); g._seen_set.clear(); g._seen_lines.clear()
    g.observe("2026-11-04 03:05:54.440  AMF    NGAP      INFO   NG Setup accepted  ran_addr=192.168.1.111:48637 "
              "gnb_id=001:01:000066c000 gnb_name=ocudu-cu plmn=001-01 tac=000001 slices=1 amf_name=AMF relative_capacity=255")
    gnb = g._connected["192.168.1.111:48637"]
    assert (gnb["plmn"], gnb["tac"], gnb["addr"]) == ("001-01", "000001", "192.168.1.111:48637")
    g.observe("2026-11-04 03:06:00.000  AMF    NGAP      WARN   NG Setup refused: none of the gNB's tracking areas is served "
              "by this AMF  ran_addr=192.168.1.112:40000 gnb_tai=999-70/000007 amf_tai=001-01/000001 "
              "cause=unknown-PLMN-or-SNPN  (ngap/handler.go:745)")
    assert g._failures[-1]["cause"].startswith("NG Setup refused: none of the gNB's tracking areas")
    g._connected.clear(); g._failures.clear(); g._seen_set.clear(); g._seen_lines.clear()


def _ues(lines: list[str]) -> dict:
    from tossicore_cp_agent import live
    src = Source("amf", lambda: None, None, live._amf, sbi=False)
    for i, ln in enumerate(lines):
        live._amf(src, 2000.0 + i, ln)
    return {k: (v["state"], v.get("cause", "")) for k, v in (src.state.get("ues") or {}).items()}


def test_the_ue_timeline_reads_the_same_in_both_wordings():
    supi = "imsi-001010100007487"
    zap = lambda lvl, caller, msg: (f'2026-11-04T04:00:00.000Z\t{lvl}\t{caller}\t{msg}\t'
                                    f'{{"component": "AMF", "category": "GMM", "amf_ue_ngap_id": "AMF_UE_NGAP_ID:7", "supi": "{supi}"}}')
    tc = lambda lvl, msg, more="": (f"2026-11-04 04:00:00.000  AMF    GMM       {lvl:5}  {msg}  amf_ue_ngap_id=7 "
                                    f"supi={supi} guti=5g-guti-00101cafe0000000001 tai=001-01/000001{more}")
    pairs = [
        ([zap("INFO", "gmm/handler.go:2621", "Handle Registration Complete")],
         [tc("INFO", "UE registered", " access=3GPP_ACCESS gnb=ocudu-cu allowed_slices=1-010203 took=412ms")], "registered"),
        ([zap("WARN", "message/send.go:464", "T3550 Expires 4 times, abort retransmission of Registration Accept")],
         [tc("WARN", "Registration accept unanswered after every try: procedure aborted", " timer=T3550 tries=4") + "  (message/send.go:470)"],
         "registration-lost"),
        ([zap("INFO", "gmm/handler.go:2730", "Handle Deregistration Request(UE Originating)")],
         [tc("INFO", "Deregistration requested by the UE", " access=3GPP_ACCESS gnb=ocudu-cu")], "deregistered"),
    ]
    for old, new, state in pairs:
        assert _ues(old)[supi[5:]][0] == _ues(new)[supi[5:]][0] == state, state
    rejected = _ues([tc("INFO", "Registration rejected", " cause=\"Illegal UE\"")])
    assert rejected[supi[5:]] == ("rejected", "Illegal UE")
    service = _ues([tc("INFO", "Service request rejected", " cause=\"UE identity cannot be derived by the network\"")])
    assert service[supi[5:]] == ("service-rejected", "UE identity cannot be derived by the network")


def test_the_gnb_state_sees_tossicore_radio_lines_as_alive_and_ng_reset_as_down():
    from TossiANAF_core import gnb_state as g
    for line in ("2026-11-04 04:10:00.000  AMF    NGAP      INFO   UE arrived at the gNB (Initial UE Message)  ran_addr=1.2.3.4:5 gnb_name=cu",
                 "2026-11-04 04:10:00.100  AMF    NGAP      INFO   Initial context setup request sent  ran_addr=1.2.3.4:5 amf_ue_ngap_id=7",
                 "2026-11-04 04:10:00.200  AMF    NGAP      INFO   UE context set up at the gNB (Initial Context Setup)  ran_addr=1.2.3.4:5 gnb_name=cu",
                 "2026-11-04 04:10:00.300  AMF    NGAP      INFO   Uplink NAS transport received  ran_addr=1.2.3.4:5 gnb_name=cu"):
        assert g._RE_ACTIVE.search(line), line
    assert g._RE_DOWN.search("2026-11-04 04:11:00.000  AMF    NGAP      INFO   NG reset received from the gNB  ran_addr=1.2.3.4:5 gnb_name=cu")


def test_the_dnn_a_ue_asked_for_is_read_in_both_wordings():
    from tossicore_cp_agent import live
    supi = "imsi-001010100007487"
    def run(lines):
        src = Source("amf", lambda: None, None, live._amf, sbi=False)
        for i, ln in enumerate(lines):
            live._amf(src, 3000.0 + i, ln)
        return src.state.get("pdu_dnn")
    zap = lambda msg: (f'2026-11-04T05:00:00.000Z\tINFO\tgmm/x.go:1\t{msg}\t'
                       f'{{"component": "AMF", "category": "GMM", "supi": "{supi}"}}')
    old = [zap("Select SMF [snssai: {Sst:1 Sd:010203}, dnn: internet]"), zap("create smContext[pduSessionID: 1] Success")]
    tc = f"2026-11-04 05:00:00.000  AMF    GMM       INFO   {{}}  amf_ue_ngap_id=7 supi={supi} tai=001-01/000001{{}}"
    new = [tc.format("Choosing an SMF for the PDU session", " pdu_session_id=1 dnn=internet slice=1-010203 access=3GPP_ACCESS"),
           tc.format("PDU session context created at the SMF", " pdu_session_id=1 dnn=internet slice=1-010203 smf=smf-1")]
    assert run(old) == run(new) == {f"{supi[5:]}/1": "internet"}


def _smf_state(lines: list[str]) -> dict:
    from tossicore_cp_agent import live
    src = Source("smf", lambda: None, None, live._smf, sbi=False)
    for i, ln in enumerate(lines):
        live._smf(src, 4000.0 + i, ln)
    return src.state


def test_the_smf_reader_keeps_the_same_state_from_either_wording():
    uuid, supi = "urn:uuid:4e1f7c8a-9b1d-4f0e-8c55-6f1b2a3c4d5e", "imsi-001010100007487"
    zf = f'{{"component": "SMF", "category": "CTX", "uuid": "{uuid}", "id": "{supi}", "pduid": 1}}'
    zap = lambda msg: f"2026-11-04T05:10:00.000Z\tINFO\tcontext/x.go:1\t{msg}\t{zf}"
    tc = lambda cat, msg, more="": (f"2026-11-04 05:10:00.000  SMF    {cat:8}  INFO   {msg}  sm_context={uuid} supi={supi} "
                                    f"pdu_session_id=1{more}")
    old = [zap("unique id - ip 192.168.100.2"), zap("unique id - id 1, instance shift 0"),
           zap("unique id - init smfCount 1"), zap("context state change, current state[SmStateInit] next state[SmStateActive]"),
           zap("Release IP[192.168.100.2]")]
    new = [tc("CONTEXT", "UE address picked", " ue_ip=192.168.100.2"),
           tc("CONTEXT", "UE address picked from the pool", " offset=1 instance_shift=0"),
           tc("DB", "SMF instance count", " smf_count=1"),
           tc("CONTEXT", "SM context state changed", " from=SmStateInit to=SmStateActive"),
           tc("PDU-SESS", "UE address released", " ue_ip=192.168.100.2")]
    a, b = _smf_state(old), _smf_state(new)
    for key in ("allocs", "smf_count"):
        assert [x[1:] for x in a.get(key, [])] == [x[1:] for x in b.get(key, [])] if isinstance(a.get(key), list) \
            else a.get(key) == b.get(key), key
    assert b.get("smf_count") == 1 and b["allocs"][-1][1] == "192.168.100.2"


def test_a_pdu_session_attempt_and_the_path_dump_read_in_tossicore_lines():
    uuid, supi = "urn:uuid:4e1f7c8a-9b1d-4f0e-8c55-6f1b2a3c4d5e", "imsi-001010100007487"
    st = _smf_state([f"2026-11-04 05:10:00.000  SMF    PDU-SESS  INFO   PDU session requested  sm_context={uuid} supi={supi} "
                     "pdu_session_id=1 dnn=internet slice=1-010203 access=3GPP_ACCESS rat=NR amf=amf-1"])
    assert uuid in st["attempts"][supi[5:]]
    st = _smf_state(['2026-11-04 05:10:01.000  SMF    CONTEXT   INFO   DataPath: [{\\n] {192.168.252.1 1234}}],\\n  sm_context=x'])
    assert "192.168.252.1" in st.get("gnb_n3", {})


def test_pfcp_association_requests_are_counted_in_both_wordings():
    from tossicore_cp_agent import domain
    out = ("2026-11-04T05:00:00.000Z\tINFO\tmessage/send.go:154\tsent PFCP Association Request to NodeID[10.42.0.9]\t{}\n"
           "2026-11-04 05:00:05.000  SMF    PFCP      INFO   PFCP association request sent to the UPF  upf=10.42.0.9\n"
           "2026-11-04 05:00:06.000  SMF    PFCP      WARN   UPF restarted: its PFCP recovery timestamp changed (heartbeat)  "
           "upf=10.42.0.9 previous=1 new=2  (handler/handler.go:106)\n")
    names = [m.group(1) or m.group(2) for m in domain._N4_TARGET.finditer(out)]
    assert names == ["10.42.0.9", "10.42.0.9"]
    assert out.count("recovery timestamp changed") == 1


def test_nf_heartbeats_at_the_nrf_read_in_both_wordings():
    from tossicore_cp_agent import live
    def hb(line):
        src = Source("nrf", lambda: None, None, live._nrf, sbi=False)
        live._nrf(src, 5000.0, line)
        return src.state.get("hb")
    old = '2026-11-04T05:20:00.000Z\tINFO\tproducer/nf_management.go:645\tnf profile [AMF] update success\t{}'
    new = ("2026-11-04 05:20:00.000  NRF    MGMT      INFO   NF profile updated  nf=AMF "
           "nf_instance=0d1c5b7e-1111-4222-8333-944455556666 status=REGISTERED")
    assert hb(old) == hb(new) == {"AMF": 5000.0}

def test_upf_agent_reads_xdp_attach_in_both_wordings():
    from tossicore_upf_agent.domain import _xdp_attached
    new = ("2026-11-04 06:01:02.333  UPF    MAIN      INFO   XDP program attached  interface=n6 index=4\n"
           "2026-11-04 06:01:02.334  UPF    MAIN      INFO   XDP program attached  interface=n3 index=3")
    old = '{"level":"info","message":"Attached XDP program to iface \\"n3\\" (index 3)"}'
    assert _xdp_attached(new) == ["n6", "n3"]
    assert _xdp_attached(old.replace("\\\"", '"')) == ["n3"]


def test_upf_agent_reads_the_pfcp_agent_in_both_wordings():
    from tossicore_upf_agent import live as upf
    def state(lines):
        src = Source("upf", lambda: None, None, upf._pfcp, sbi=False)
        for i, line in enumerate(lines):
            upf._pfcp(src, 1000.0 + i, line)
        return src.state
    old = ["2026-11-04T05:00:00.000Z\tINFO\tpfcpiface/conn.go:138\tcreated PFCPConn from: 10.0.0.3:8805 to: 10.0.0.9:8805\t{}",
           "2026-11-04T05:00:01.000Z\tINFO\tpfcpiface/messages_conn.go:194\tassociation setup done between nodes local: "
           "10.0.0.3 remote: 10.0.0.9\t{}",
           "2026-11-04T05:00:02.000Z\tERROR\tpfcpiface/messages.go:148\terror handling PFCP message type Session "
           "Establishment Request, from: 10.0.0.9:8805, nodeID: 10.0.0.9, error: no association\t{}",
           "2026-11-04T05:00:03.000Z\tINFO\tpfcpiface/conn.go:177\tremoved connection to 10.0.0.9:8805\t{}"]
    new = ["2026-11-04 05:00:00.000  UPF    PFCP      INFO   PFCP connection created  local=10.0.0.3:8805 remote=10.0.0.9:8805",
           "2026-11-04 05:00:01.000  UPF    PFCP      INFO   PFCP association set up  local_node=10.0.0.3 remote_node=10.0.0.9",
           '2026-11-04 05:00:02.000  UPF    PFCP      ERROR  PFCP message not handled  type="Session Establishment Request" '
           'smf_addr=10.0.0.9:8805 smf_node_id=10.0.0.9 error="no association"  (pfcpiface/messages.go:148)',
           "2026-11-04 05:00:03.000  UPF    PFCP      INFO   PFCP connection removed  smf_addr=10.0.0.9:8805"]
    a, b = state(old), state(new)
    assert a["assoc_ok"][1:] == b["assoc_ok"][1:] == ("10.0.0.3", "10.0.0.9")
    assert [r[1:] for r in a["rejects"]] == [r[1:] for r in b["rejects"]] == [("10.0.0.9", "no association")]
    assert a.get("peers") == b.get("peers") == {}          # created, then removed
    assert [d["peer"] for d in a["drops"]] == [d["peer"] for d in b["drops"]] == ["10.0.0.9"]


def test_stale_guti_and_cache_miss_read_in_both_wordings():
    from tossicore_cp_agent import live, domain
    def stale(line):
        src = Source("amf", lambda: None, None, live._amf, sbi=False)
        live._amf(src, 7000.0, line)
        return src.state.get("stale_ctx")
    old = "2026-11-04T06:00:00.000Z\tINFO\tcontext/context.go:537\tUe with Guti found in DB : 5g-guti-20893cafe0000000001\t{}"
    new = ("2026-11-04 06:00:00.000  AMF    CONTEXT   INFO   Ue with Guti found in DB  "
           "guti=5g-guti-20893cafe0000000001")
    assert stale(old) == stale(new) == [(7000.0, "db-guti", "5g-guti-20893cafe0000000001")]
    old_blob = "2026-11-04T06:00:00.000Z\tWARN\tnrfcache/nrfcache.go:176\tcache miss for nftype AMF\t{}"
    new_blob = "2026-11-04 06:00:00.000  SMF    NRFCACHE  WARN   Cache miss for nftype  target_nf_type=AMF"
    from TossiANAF_core.model import Signals
    for blob in (old_blob, new_blob):
        m = domain._f5(Signals(logs={"amf": blob}))
        assert "log: nrfcache cache-miss (benign warmup hint)" in m.evidence, (blob, m)


def test_upf_agent_reads_route_control_in_both_wordings():
    from tossicore_upf_agent import live as upf
    def state(lines):
        src = Source("routectl", lambda: None, None, upf._routectl, sbi=False)
        for i, line in enumerate(lines):
            upf._routectl(src, 2000.0 + i, line)
        return src.state
    old = ["2026-11-04 06:00:00,123 INFO Route entry 10.250.0.0/16 added to coreRoutes",
           "2026-11-04 06:00:01,123 INFO Missing ARP entries: ['192.168.252.1', '192.168.251.1']"]
    new = ["2026-11-04 06:00:00.123  UPF    ROUTES    INFO   Route added  route=10.250.0.0/16 module=coreRoutes",
           "2026-11-04 06:00:01.123  UPF    ROUTES    INFO   ARP entries missing  next_hops=192.168.252.1,192.168.251.1"]
    a, b = state(old), state(new)
    assert a["routes"] == b["routes"] == {"10.250.0.0/16": ("coreRoutes", 2000.0)}
    assert a["arp_missing"] == b["arp_missing"] == (["192.168.252.1", "192.168.251.1"], 2001.0)
    none = state(["2026-11-04 06:00:02.123  UPF    ROUTES    INFO   ARP entries missing  next_hops="])
    assert none["arp_missing"] == ([], 2000.0)


if __name__ == "__main__":
    fails = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            try:
                fn()
                print("PASS", name)
            except Exception as e:  # noqa: BLE001
                fails += 1
                print("FAIL", name, repr(e))
    print("ALL PASS" if not fails else f"{fails} FAILED")
    sys.exit(1 if fails else 0)
