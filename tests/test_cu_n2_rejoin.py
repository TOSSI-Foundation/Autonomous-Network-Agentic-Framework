# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Operator 2026-10-21: "if the CU doesn't connect, TossiANAF should make them connect."

OCUDU's CU-CP retries the SCTP link to the AMF forever but sends NG Setup only once per reconnect; after a core-server
restart an AMF that answered before it had its PLMN leaves the CU without N2 for good. Once the AMF has been up for a
while and the CU still holds no N2, the operator's rule restarts that CU — no LLM, no extra hold.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import actgate, model  # noqa: E402

actgate._published_actions = lambda: []


def _sig(facts):
    return model.Signals(facts=facts)


def _n2(ok, age=600):
    return model.fact("cu-n2:ocudu-cu", ok, "cu", "the kernel holds NO established N2 SCTP association to the AMF",
                      source="CU kernel SCTP", scope="CU ocudu-cu N2", cu="ocudu-cu", pod_age_s=age)


def test_a_cu_that_never_rejoins_a_running_amf_is_reconnected_by_the_operators_rule(monkeypatch):
    from cu_agent import domain as cu
    t = [1000.0]
    monkeypatch.setattr(cu.time, "time", lambda: t[0])
    amf = ["fail"]
    monkeypatch.setattr(cu, "_core_amf_state", lambda: amf[0])
    cu._AMF_OK["since"] = None
    assert cu._n2_not_rejoined(_sig([_n2(False)])).score == 0.0            # the AMF is down: the core heals it
    amf[0] = "ok"
    assert cu._n2_not_rejoined(_sig([_n2(False)])).score == 0.0            # AMF just back: the CU's own retry first
    t[0] += cu.REJOIN_S + 1
    assert cu._n2_not_rejoined(_sig([_n2(False, age=10)])).score == 0.0    # a CU that just started is still joining
    m = cu._n2_not_rejoined(_sig([_n2(False)]))
    assert m.score >= 0.9 and m.evidence[0].startswith("cu-n2:ocudu-cu FAILED [")
    assert cu._n2_not_rejoined(_sig([_n2(True)])).score == 0.0
    rb = cu.DOMAIN.runbooks["cu-n2-not-reconnected"]
    assert rb.source == "operator-proven" and rb.steps[0].action == "reconnect-cu-n2"
    assert "reconnect-cu-n2" in cu.DOMAIN.extra_primitives


def test_the_gate_lets_the_rule_act_at_once(monkeypatch):
    from TossiANAF_core import service_truth
    monkeypatch.setattr(service_truth, "serving_now", lambda ttl=20: {"serving": False, "evidence": "no UE"})
    d = model.Diagnosis("cu-n2-not-reconnected", "rc", 0.95, ["cu-n2:ocudu-cu FAILED [x]: no N2"], [],
                        "operator-rule", {}, "", {"investigation": {}})
    assert actgate.check(d, [_n2(False)]) == ""


def test_the_action_restarts_only_the_cus_without_n2(monkeypatch):
    from cu_agent import domain as cu
    deleted = []

    class FakeCU:
        def __init__(self, n):
            self.n = n

        def pod(self):
            return (f"{self.n}-abc", "10.42.0.9")
    monkeypatch.setattr(cu, "instance", lambda n: FakeCU(n) if n else None)
    monkeypatch.setattr(cu.tools, "delete_pod", lambda pod, **k: (deleted.append(pod), model.ActionResult(True, "deleted"))[1])
    cu._N2_DOWN.clear()
    assert "no-op" in cu._reconnect_n2({}, True, False).detail and deleted == []
    cu._N2_DOWN.add("ocudu-cu")
    r = cu._reconnect_n2({}, True, False)
    assert r.ok and deleted == ["ocudu-cu-abc"] and "restarted pod ocudu-cu-abc" in r.detail
    cu._N2_DOWN.clear()


def test_a_cut_link_to_the_core_is_never_answered_with_a_cu_restart(monkeypatch):
    """Live 2026-10-21: the LAN between three (RAN) and five (core) was cut — N2 died with it; restarting the CU
    cannot bring a cable back."""
    from cu_agent import domain as cu
    monkeypatch.setattr(cu, "_core_amf_state", lambda: "ok")
    cu._AMF_OK["since"] = cu.time.time() - cu.REJOIN_S - 5
    monkeypatch.setattr(cu, "_links_down", lambda: ["site-link:192-168-1-113~192-168-1-115"])
    assert cu._n2_not_rejoined(_sig([_n2(False)])).score == 0.0
    monkeypatch.setattr(cu, "_links_down", lambda: [])
    assert cu._n2_not_rejoined(_sig([_n2(False)])).score >= 0.9
