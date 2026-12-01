# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""One action = one tool-gateway decision. Live 2026-11-18 05:25: fix-upf-gateway-neighbor was allowed by the
caller's check (which charged infra-agent's blast-radius budget), then checked AGAIN inside the infra primitive as
`node` — that second check found the budget full (6/600 s) and denied the same fix, so the UPF's next hop stayed
unresolved. The caller authorises (authz=True) and reports the outcome; a primitive never asks again."""
from types import SimpleNamespace

# imported inside each test, like the other files: a module-level import here would load toolgateway before a later
# file sets its environment (TOSSIANAF_TOOLGATEWAY_DEV is read once, at import)


def _diag(fault="fact:upf-gateway-neighbors"):
    from TossiANAF_core.model import Diagnosis
    return Diagnosis(fault, "x", 0.95, ["e"], [], "causal", {}, "", None)


def test_typed_host_fix_is_checked_and_reported_once(monkeypatch):
    from TossiANAF_core import datapath, remediation, toolgateway
    from infra_agent import domain as infra
    checks, outcomes = [], []
    monkeypatch.setattr(toolgateway, "check",
                        lambda **k: checks.append(k["tool"]) or SimpleNamespace(allowed=True, decision="allow", reason=""))
    monkeypatch.setattr(toolgateway, "report_outcome", lambda *a, **k: outcomes.append(a))
    monkeypatch.setitem(datapath.FIXERS, "fix-upf-gateway-neighbor",
                        lambda dry=False: (True, "pinned 192.0.2.1 lladdr 02:00:00:00:00:01 on access"))
    dom = SimpleNamespace(name="infra-agent", extra_primitives={})
    prims = {"fix-upf-gateway-neighbor": infra._gated_fix("fix-upf-gateway-neighbor")}
    ok, detail = remediation._apply_action({"tool": "fix-upf-gateway-neighbor", "args": {}}, _diag(), dom, prims, False)
    assert ok, detail
    assert checks == ["fix-upf-gateway-neighbor"]          # the caller's check only — no second `node` check
    assert len(outcomes) == 1                               # and one outcome for the gateway's success rate


def test_primitive_alone_never_asks_the_gateway(monkeypatch):
    from TossiANAF_core import datapath, toolgateway
    from infra_agent import domain as infra

    def no_check(**k):
        raise AssertionError("a primitive must not call the tool-gateway: its caller already did")
    monkeypatch.setattr(toolgateway, "check", no_check)
    monkeypatch.setattr(toolgateway, "report_outcome", no_check)
    monkeypatch.setitem(datapath.FIXERS, "fix-ip-forward", lambda dry=False: (True, "ip_forward already 1 (no-op)"))
    res = infra._gated_fix("fix-ip-forward")({}, True, False)
    assert res.ok and res.noop


def test_unauthorised_primitive_still_blocks():
    from infra_agent import domain as infra
    assert infra._gated_fix("fix-ip-forward")({}, False, False).detail == "BLOCKED (authz)"

