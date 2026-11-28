# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
TossiKB inside TossiANAF (knowledge.py), offline, against a stand-in KB with the real API's shape and key check:
  * off (the default), or a key without local / online: TossiANAF does not ask it
  * no URL / token / a refused token / the KB down: TossiANAF works as before, and a dead KB is not asked every cycle
  * a RAN agent's FAILING service gets the KB's explanation of its FAPI / L1 log lines as doctrine (not evidence)
  * the diagnosis gets the KB briefing for a RAN root, and an answer citing a reference the KB did not return is rejected
  * the investigation tool "knowledge" is read-only, offered to the core and RAN agents and the master, never in the fast path
  * a core agent's failing service gets its protocol log lines explained, without the RAN mode
  * a core citation (sbi:, pfcp:, ...) the KB returned is accepted; interop asks /interop
Run:  python3 -m pytest tests/test_knowledge.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_SKILLS_RAG"] = "off"            # no Milvus in a test: only the KB part of the seam

from TossiANAF_core import diagnose_llm, remediation, skillrag, knowledge  # noqa: E402
# the switch these modules read once, at import: set on the module (conftest undoes it after this file)
from TossiANAF_core import skillrag as _sw_skillrag  # noqa: E402
_sw_skillrag.ENABLED = False

TOKEN = "t-tossi-anaf"
CALLS: list[str] = []
LINE = "10:15:02.118205 W [SCF.PHY] decode_config_tlvs config request: BEAM_ID (message ID 1023) not supported"
MATCH = {"statement": "log:aerial/aerial-cuda-accelerated-ran/cuPHY-CP/scfl2adapter/lib/scf_5g_fapi/scf_5g_fapi_phy.cpp:3012",
         "code_location": "aerial/aerial-cuda-accelerated-ran:cuPHY-CP/scfl2adapter/lib/scf_5g_fapi/scf_5g_fapi_phy.cpp:3012",
         "function": "phy::decode_config_tlvs", "level": "warning",
         "fapi_refs": [{"urn": "fapi:222.10.00/msg/CONFIG.request"}],
         "quirks": [{"urn": "quirk:aerial/config-tlv-0x1023-value-not-read", "state": "proposed",
                     "observed": "accepts CONFIG TLV 0x1023 (CONFIG_TLV_BEAM_ID) and never reads its value"}]}


class _KB(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        CALLS.append(u.path)
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b'{"error": "missing or invalid bearer token"}')
            return
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/explain_log":
            body = {"matches": [MATCH]} if "BEAM_ID" in q.get("line", "") else {"matches": []}
        elif u.path == "/context_pack":
            body = {"context": "## CONFIG.request\nBEAM_ID TLV (fapi:222.10.00/msg/CONFIG.request) ... "
                               "(quirk:aerial/config-tlv-0x1023-value-not-read, proposed)"}
        elif u.path == "/interop":
            body = {"sender": q.get("sender"), "receiver": q.get("receiver"), "protocol": q.get("protocol"),
                    "ignored_by_receiver": ["pfcp:ie/QER/GBR (sbi:29512/SmPolicyDecision/qosDecs)"]}
        elif u.path == "/lookup":
            body = {"urn": q.get("urn"), "state": "proposed"}
        else:
            body = {"error": f"unknown {u.path}"}
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *_):
        return


_SRV = HTTPServer(("127.0.0.1", 0), _KB)
threading.Thread(target=_SRV.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{_SRV.server_port}"


def _use(url=BASE, token=TOKEN, log_mode="AERIAL_OCUDU", mode="online"):
    knowledge.URL, knowledge.TOKEN, knowledge.LOG_MODE, knowledge.MODE = url, token, log_mode, mode
    knowledge._CACHE.clear()
    knowledge._BREAKER.update(fails=0, until=0.0, why="")
    CALLS.clear()


def test_without_access_tossi_anaf_works_as_before():
    _use(url="", token="")
    assert not knowledge.enabled() and knowledge.context("anything") == ""
    assert "is off" in knowledge.explain_log(LINE)["error"]
    facts = [{"id": "du-cell:1", "status": "fail"}]
    assert knowledge.enrich(facts, {"du": LINE}) == 0 and "doctrine" not in facts[0]
    assert skillrag.context_block("why", domain="ran") == ""


def test_a_refused_token_is_not_retried_every_cycle():
    _use(token="wrong")
    assert "401" in knowledge.explain_log(LINE)["error"]
    n = len(CALLS)
    assert "not asked again" in knowledge.explain_log(LINE)["error"] and len(CALLS) == n     # breaker: no request
    assert "wrong" not in json.dumps(knowledge.status())                                       # never the token itself


def test_answers_are_cited_and_cached():
    _use()
    out = knowledge.explain_log(LINE)
    assert out["matches"][0]["function"] == "phy::decode_config_tlvs"
    knowledge.explain_log(LINE)
    assert CALLS.count("/explain_log") == 1                                       # a snapshot KB: asked once
    b = knowledge.brief(out)
    assert b[0]["quirks"][0] == {"urn": "quirk:aerial/config-tlv-0x1023-value-not-read", "state": "proposed",
                                 "summary": "accepts CONFIG TLV 0x1023 (CONFIG_TLV_BEAM_ID) and never reads its value"}


def test_a_failing_ran_service_gets_its_fapi_lines_explained_as_doctrine():
    _use()
    logs = {"du": "\n".join(["10:15:01.000001 I [MAC] slot 3 ok", LINE,
                             "10:15:03.118205 W [SCF.PHY] decode_config_tlvs config request: BEAM_ID (message ID 1023) not supported"])}
    ok = [{"id": "du-f1:du-1", "status": "ok"}]
    assert knowledge.enrich(ok, logs) == 0 and CALLS == []                # nothing fails: the KB is not asked
    facts = [{"id": "du-cell:1", "status": "fail", "evidence": "cell 1 not on air"}, {"id": "du-f1:du-1", "status": "ok"}]
    assert knowledge.enrich(facts, logs) == 1                             # two occurrences, one format: one question
    d = facts[0]["doctrine"]
    assert "proposed" in d["source"] and d["log_lines"][0]["explained"][0]["code_location"].endswith(":3012")
    assert facts[0]["evidence"] == "cell 1 not on air" and "doctrine" not in facts[1]   # evidence untouched
    txt = knowledge.doctrine_text(facts[0])
    assert "(quirk:aerial/config-tlv-0x1023-value-not-read, proposed)" in txt and "[" not in txt


def test_the_diagnosis_rejects_a_kb_reference_the_kb_did_not_return():
    _use()
    ctx = skillrag.context_block("BEAM_ID not supported", domain="ran", layer="du")
    assert ctx.startswith(knowledge.LABEL) and "quirk:aerial/config-tlv-0x1023-value-not-read" in ctx
    assert skillrag.context_block("N4 association", domain="core").startswith(knowledge.LABEL)   # the core too
    assert skillrag.context_block("disk full", domain="host") == ""                   # not a core / RAN scope
    out = {"why": "the L1 ignores the BEAM_ID TLV [du-cell:1] (quirk:aerial/config-tlv-0x1023-value-not-read, proposed)",
           "hypotheses": [{"cause": "beam ids not applied", "supported_by": ["du-cell:1"], "likelihood": 0.6}],
           "best": 0, "confidence": 0.6}
    assert diagnose_llm._validate(out, {"du-cell:1"}, {"du-cell:1"}, ctx) == ""
    bad = {**out, "why": out["why"] + " (quirk:oai/made-up-quirk)"}
    assert "did not return" in diagnose_llm._validate(bad, {"du-cell:1"}, {"du-cell:1"}, ctx)
    loc = {**out, "why": out["why"] + " see scf_5g_fapi_phy.cpp:3999"}
    assert "scf_5g_fapi_phy.cpp:3999" in diagnose_llm._validate(loc, {"du-cell:1"}, {"du-cell:1"},
                                                                 ctx + json.dumps(MATCH))


def test_the_investigation_tool_is_read_only_and_for_the_core_and_ran_agents():
    _use()
    names = lambda tools: [(t.get("function") or t).get("name") for t in tools]     # noqa: E731
    prims = dict(remediation.PRIMITIVES)
    assert "knowledge" in names(remediation._react_tools(prims, me="du-agent"))
    assert "knowledge" in names(remediation._react_tools(prims, me="master-agent"))
    assert "knowledge" in names(remediation._react_tools(prims, me="tossicore-cp-agent"))
    assert "knowledge" in names(remediation._react_tools(prims, me="tossicore-upf-agent-b"))     # a fleet instance
    assert "knowledge" not in names(remediation._react_tools(prims, me="infra-agent"))
    assert "knowledge" not in names(remediation._react_tools(prims, me="du-agent", change_only=True))   # fast path
    r = remediation._knowledge_prim({"fn": "explain_log", "line": LINE}, None, False)
    assert r.ok and r.detail.startswith("KB DOCTRINE") and "phy::decode_config_tlvs" in r.detail
    assert not remediation._knowledge_prim({"fn": "rm"}, None, False).ok
    step = type("S", (), {"action": "knowledge", "args": {"fn": "context"}})()
    assert remediation._destructive(step) is False                                # a read: never a change


def test_a_key_without_local_or_online_is_not_used():
    _use(mode="off")
    assert not knowledge.enabled() and knowledge.context("anything") == "" and CALLS == []
    assert knowledge.status()["mode"] == "off" and knowledge.status()["configured"] is False
    _use(mode="local")
    assert knowledge.enabled()


def test_a_core_citation_the_kb_returned_is_grounded():
    seen = "SMF sends (pfcp:ie/QER/GBR) built from (sbi:29512/SmPolicyDecision/qosDecs) in pfcp/message.go:88-120"
    ok = "the UPF ignores the GBR (**pfcp:ie/QER/GBR**), set from (sbi:29512/SmPolicyDecision/qosDecs) at pfcp/message.go:95"
    assert knowledge.ungrounded(ok, seen) == []
    assert knowledge.ungrounded("see (ngap:msg/InitialContextSetupRequest)", seen) == ["ngap:msg/InitialContextSetupRequest"]
    assert knowledge.ungrounded("at message.go:95", seen) == ["message.go:95"]          # a path not as printed


def test_interop_asks_both_sides():
    _use()
    out = knowledge.interop("smf", "upf", protocol="pfcp")
    assert CALLS == ["/interop"] and out["sender"] == "smf" and out["receiver"] == "upf" and out["protocol"] == "pfcp"
    assert "interop" in knowledge.FUNCTIONS


def test_no_subscriber_id_or_key_leaves_the_site():
    _use()
    seen = {}
    real = knowledge.urllib.request.urlopen
    knowledge.urllib.request.urlopen = lambda req, timeout=0: (seen.setdefault("url", req.full_url), real(req, timeout=timeout))[1]
    try:
        knowledge.explain_log("W ue imsi-001010000007488 K=465b5ce8b199b49faa5f0a2ee238a6bc rejected, teid 0x1a2b3c4d")
    finally:
        knowledge.urllib.request.urlopen = real
    u = seen["url"]
    assert "001010000007488" not in u and "465b5ce8b199b49faa5f0a2ee238a6bc" not in u
    assert "%3Cimsi%3E" in u and "%3Ckey%3E" in u and "0x1a2b3c4d" in u          # a TEID is not a secret: kept


def test_a_core_service_gets_its_protocol_lines_explained():
    _use()
    asked = []
    real = knowledge.explain_log
    knowledge.explain_log = lambda line, mode=None: asked.append((line, mode)) or {"matches": [
        {"statement": "log:tossicore/smf:pfcp/handler/handler.go:211", "code_location": "tossicore/smf:pfcp/handler/handler.go:211",
         "function": "SetupPfcpAssociation", "level": "error"}]}
    try:
        facts = [{"id": "smf-pfcp", "status": "fail"}]
        logs = {"smf": "2026-11-01T02:00:00Z ERROR PFCP Association Setup Request to 192.168.252.3 failed: timeout\n"
                       "2026-11-01T02:00:02Z INFO started"}
        assert knowledge.enrich(facts, logs, "core") == 1
        assert asked == [("2026-11-01T02:00:00Z ERROR PFCP Association Setup Request to 192.168.252.3 failed: timeout", "")]
        assert "SetupPfcpAssociation" in knowledge.doctrine_text(facts[0])
        assert knowledge.enrich([{"id": "x", "status": "fail"}], logs, "host") == 0           # not a core / RAN domain
    finally:
        knowledge.explain_log = real
