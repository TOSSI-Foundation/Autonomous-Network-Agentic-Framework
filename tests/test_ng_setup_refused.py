# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Live 2026-10-21, twice (09:51 and 10:58): five's AMF restarted; the CU re-connected at once and its NG Setup reached the
AMF 3 s before the AMF loaded its config — "NG-Setup failure: Cannot find Served TAI". OCUDU does not retry NG Setup on
the same association: the CU served no PLMN, refused every DU's F1 Setup ("PLMN not served"), the cell stayed off air
for hours. TossiANAF saw N2 'ok' (the association was up), restarted the DU 4 times (a learned fix for a consequence),
credited "restart-radio fixed it", and the dashboard showed UE registration / PDU / internet green.
"""
from __future__ import annotations

import io
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import causality, model  # noqa: E402

UP = "N2: Connection to AMF on 192.168.1.115:38412 completed"
FAIL = ('2026-10-21T10:58:54.484610 [NGAP    ] [W] "NG Setup Procedure" failed. AMF NGAP cause: '
        '"misc-unknown-PLMN-or-SNPN"')


def test_a_refused_ng_setup_after_the_last_connection_is_a_failed_n2(monkeypatch):
    from cu_agent import domain as cu
    logs = {"v": "\n".join([UP, FAIL])}
    monkeypatch.setattr(cu.tools, "get_logs", lambda pod, **k: logs["v"])
    c = {"pod": "ocudu-cu-abc", "name": "ocudu-cu"}
    assert cu._ng_setup_refused(c) == "misc-unknown-PLMN-or-SNPN"
    logs["v"] = "\n".join([UP, FAIL, UP])                       # re-connected since: a new NG Setup (silent = accepted)
    assert cu._ng_setup_refused(c) == ""
    logs["v"] = FAIL                                            # a failure with no connection seen: no claim
    assert cu._ng_setup_refused(c) == ""
    # with the CU's NGAP at info (chart cu.logLayers, 2026-10-21): the PDUs themselves
    est = "2026-10-21T15:16:56.049439 [CU-CP   ] [I] N2: Connection to AMF on 192.168.1.115:38412 was established"
    logs["v"] = "\n".join([est, "2026-10-21T15:16:56.049523 [NGAP    ] [I] Tx PDU: NGSetupRequest",
                           "2026-10-21T15:16:56.052286 [NGAP    ] [I] Rx PDU: NGSetupFailure"])
    assert cu._ng_setup_refused(c) == "NGSetupFailure"
    logs["v"] = "\n".join([est, "2026-10-21T15:16:56.052286 [NGAP    ] [I] Rx PDU: NGSetupResponse",
                           "2026-10-21T15:16:56.052323 [CU-CP   ] [I] Connected to AMF. Supported PLMNs: 00101"])
    assert cu._ng_setup_refused(c) == ""


def test_the_cus_refused_n2_is_the_root_of_the_f1_refusals_not_the_du():
    n2 = {"id": "cu-n2:ocudu-cu", "status": "fail", "owner": "cu", "cu": "ocudu-cu",
          "evidence": "the AMF REFUSED this CU's NG Setup"}
    cu_f1 = {"id": "cu-f1c:ocudu-cu", "status": "fail", "owner": "cu", "cu": "ocudu-cu",
             "evidence": "this CU REJECTS the F1 Setup of ['ocudu-du']: One or more PLMNs are not served by the GNB CU-CP"}
    du_f1 = {"id": "du-f1c:ocudu-du", "status": "fail", "owner": "du", "du": "ocudu-du",
             "evidence": "the CU-CP REJECTED this DU's F1 Setup (F1AP cause 'plmn-not-served-by-the-gNB-CU')"}
    assert causality._explains(n2, cu_f1) and causality._explains(n2, du_f1)
    roots = [r["fact"]["id"] for r in causality.analyze([n2, cu_f1, du_f1])["roots"]]
    assert roots == ["cu-n2:ocudu-cu"]


def test_a_consequence_gets_no_repair_from_any_lane_memory_included(monkeypatch):
    from TossiANAF_core import remediation
    inc = {"incidents": [{"root": "du-f1c:ocudu-du", "status": "diagnosing", "consequence_of": ["cu-n2:ocudu-cu"]}]}
    monkeypatch.setattr(remediation.urllib.request, "urlopen", lambda url, timeout=5: io.BytesIO(json.dumps(inc).encode()))
    remediation._FOLLOWS.update(t=0.0, by={})
    ran = []
    monkeypatch.setattr(remediation, "_remediate", lambda *a, **k: ran.append(1))
    monkeypatch.setattr(remediation, "exhausted_hold", lambda d, *_: "")
    d = model.Diagnosis("fact:du-f1c:ocudu-du", "rc", 0.95, ["du-f1c:ocudu-du FAILED [x]: plmn not served"], [],
                        "causal-measured", {}, "", {"investigation": {}})
    dom = model.Domain(name="du-agent", org="x", description="", kpis=[], log_foci=None, ready_nfs=[], probes=None,
                       facts=None, ontology=[], runbooks={})
    r = remediation._remediate_gated(d, dom)
    assert not ran and "follows from ['cu-n2:ocudu-cu']" in r.reason


def test_ue_services_are_down_while_the_radio_path_is_down():
    from master_agent import judge
    from TossiANAF_core import service_truth
    service_truth._DATA_SEEN.clear()
    now = 1_000_000.0
    store = {"tossicore-cp-agent": {"ts": now, "facts": [
        {"id": "ue:7489", "status": "ok", "owner": "cp"}, {"id": "pdu:7489", "status": "ok", "owner": "cp"}]},
             "du-agent": {"ts": now, "facts": [{"id": "du-f1c:ocudu-du", "status": "fail", "owner": "du"}]}}
    v = judge.judge(store, now=now)
    for name in ("registration", "pdu-session", "ue-internet"):
        assert v["services"][name]["health"] == "fail", name
        assert v["services"][name]["first_failure"]["id"] == "du-f1c:ocudu-du"


def test_failed_fixes_then_a_clear_is_cleared_not_fixed(monkeypatch):
    from master_agent import incidents
    incidents._STATE.clear()
    incidents._STATE.update({"incidents": {}, "leases": {}, "settle": {}, "lease": None, "last_change": 0.0, "seq": 0})
    monkeypatch.setattr(incidents, "_load", lambda: None)
    monkeypatch.setattr(incidents, "_save", lambda: None)
    inc = incidents._incident("du-f1c:ocudu-du", "du", "du-agent")
    incidents._event(inc, "execute", "du-agent", "restart-radio -> ok=False", {"ok": False, "action": "restart-radio"})
    inc["status"], inc["closed"] = "resolved", inc["opened"] + 120
    row = [r for r in incidents.problems({}) if r["root"] == "du-f1c:ocudu-du"][0]
    assert row["status"] == "cleared"


def test_an_unreadable_amf_ue_context_is_purged_and_the_amf_restarted_behind_its_gate(monkeypatch):
    """Live 2026-10-21: "AMFUe Unmarshal failed : is not a valid N1N2MessageTransferCause" at 09:51 (TossiCore stores
    n1n2Msg.Status ""), then the AMF crashed in HandleServiceRequest at 10:58. Operator: let TossiANAF fix it at once."""
    import time
    from TossiANAF_core import actgate
    from TossiANAF_core.livelog import Source
    from tossicore_cp_agent import live
    from infra_agent import domain as infra
    src = Source("amf", lambda: None, None, live._amf, sbi=False)
    line = ('2026-10-21T14:19:39.169Z\tERROR\tcontext/amf_ue.go:312\tAMFUe Unmarshal failed :   is not a valid '
            'N1N2MessageTransferCause\t{"component": "AMF", "category": "Context"}')
    live._amf(src, time.time(), line)
    assert src.state["unreadable_ctx"] and "N1N2MessageTransferCause" in src.state["unreadable_ctx"][0]["why"]
    f = model.fact("amf-ue-context-unreadable", False, "cp", "could not read back 1", source="AMF log", scope="x",
                   cause_measured=True)
    infra._LAST_PURGE.clear()
    m = infra._amf_ctx_unreadable(model.Signals(facts=[f]))
    assert m.score >= 0.9
    rb = infra.RUNBOOKS["amf-ue-context-unreadable"]
    assert rb.source == "operator-proven" and [s.action for s in rb.steps] == ["restart-amf-fresh"]
    d = model.Diagnosis("amf-ue-context-unreadable", "rc", 0.95, m.evidence, [], "operator-rule", {}, "", {})
    from TossiANAF_core import service_truth
    monkeypatch.setattr(service_truth, "serving_now", lambda ttl=20: {"serving": False})
    assert actgate.check(d, [f]) == ""
    infra._LAST_PURGE["t"] = time.time()                       # just purged + restarted: never in a loop
    assert infra._amf_ctx_unreadable(model.Signals(facts=[f])).score == 0.0
