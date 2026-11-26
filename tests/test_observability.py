# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Observability scorecard (offline): Prometheus metrics (format, labels, what is counted), the JSON log copy with the
trace id, the master's state as metrics. Run:  python3 tests/test_observability.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import time
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"
os.environ["AGENT_NAME"] = "infra-agent"
_DIR = tempfile.mkdtemp()
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(_DIR, "skillhub.db"))
os.environ["TOSSIANAF_JSON_LOG"] = os.path.join(_DIR, "logs", "infra-agent.jsonl")

import TossiANAF_core  # noqa: E402

sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=lambda *a, **k: None)
from TossiANAF_core import config, metrics  # noqa: E402
from TossiANAF_core.model import ActionResult, Diagnosis  # noqa: E402


def series(text: str, name: str) -> dict[str, float]:
    return {line.rsplit(" ", 1)[0]: float(line.rsplit(" ", 1)[1]) for line in text.splitlines()
            if line.startswith(name + "{") or line.startswith(name + " ")}


def test_metrics_are_valid_prometheus_text():
    metrics.inc("tossi_anaf_actions_total", tool="set-upf-route", kind="change", outcome="ok")
    metrics.inc("tossi_anaf_actions_total", tool="set-upf-route", kind="change", outcome="ok")
    metrics.observe("tossi_anaf_llm_latency_seconds", 2.5, model="qwen")
    metrics.gauge("tossi_anaf_facts", 3, status="fail")
    text = metrics.render()
    assert text.count("# TYPE tossi_anaf_actions_total counter") == 1
    assert series(text, "tossi_anaf_actions_total")[
        'tossi_anaf_actions_total{agent="infra-agent",kind="change",outcome="ok",tool="set-upf-route"}'] >= 2
    assert 'tossi_anaf_llm_latency_seconds_count{agent="infra-agent",model="qwen"}' in text
    assert "# TYPE tossi_anaf_llm_latency_seconds summary" in text and "tossi_anaf_agent_start_time_seconds" in text
    metrics.inc("tossi_anaf_actions_total", tool='a"b\\c\nd', kind="read", outcome="ok")
    assert 'tool="a\\"b\\\\c\\nd"' in metrics.render()                    # label values escaped


def test_a_gauge_set_replaces_its_old_series():
    metrics.set_gauges("tossi_anaf_facts", [({"status": "ok"}, 10), ({"status": "fail"}, 2)])
    metrics.set_gauges("tossi_anaf_facts", [({"status": "ok"}, 12)])
    assert series(metrics.render(), "tossi_anaf_facts") == {'tossi_anaf_facts{agent="infra-agent",status="ok"}': 12}


def test_every_llm_call_is_counted_with_its_tokens_and_latency():
    config._llm_metrics({"model": "qwen3", "purpose": "investigate", "usage": {"prompt_tokens": 1000,
                         "completion_tokens": 50}, "latency_s": 30.0, "queue_s": 1.0})
    config._llm_metrics({"model": "qwen3", "purpose": "investigate", "error": "timeout", "queue_s": 0.0})
    text = metrics.render()
    s = series(text, "tossi_anaf_llm_requests_total")
    assert s['tossi_anaf_llm_requests_total{agent="infra-agent",model="qwen3",outcome="ok",purpose="investigate"}'] >= 1
    assert s['tossi_anaf_llm_requests_total{agent="infra-agent",model="qwen3",outcome="error",purpose="investigate"}'] >= 1
    assert series(text, "tossi_anaf_llm_tokens_total")['tossi_anaf_llm_tokens_total{agent="infra-agent",kind="prompt",model="qwen3"}'] >= 1000


def test_each_tool_call_is_counted_by_outcome():
    from TossiANAF_core import remediation
    dom = SimpleNamespace(name="infra-agent", extra_primitives={})
    d = Diagnosis(fault_id="f", alarm="", confidence=0.95, evidence=["x"], root_cause="c")
    prims = {"set-upf-route": lambda a, authz, dry: ActionResult(True, "ok")}
    config.ACTIONS_FROZEN = False
    remediation._apply_action({"tool": "set-upf-route", "args": {"dst": "10.0.0.1/32", "dev": "access"}}, d, dom, prims, False)
    remediation._apply_action({"tool": "set-upf-route", "args": {"dev": "access"}}, d, dom, prims, False)   # bad args
    s = series(metrics.render(), "tossi_anaf_actions_total")
    base = 'tossi_anaf_actions_total{agent="infra-agent",dry_run="false",kind="change",outcome="%s",tool="set-upf-route"}'
    assert s[base % "ok"] >= 1 and s[base % "refused"] >= 1


def test_every_log_line_is_also_json_with_the_trace_id():
    config._JLOG.clear()
    with config.correlation("tossicore-upf-agent|fact:upf-route-to-gnb|1790"):
        config.log("ROLLBACK", "set-upf-route harmed -> restore-upf-backup")
    config.log("PERCEIVE", "no trace here")
    lines = [json.loads(x) for x in open(os.environ["TOSSIANAF_JSON_LOG"]).read().splitlines()]
    a, b = lines[-2], lines[-1]
    assert a["trace"] == "tossicore-upf-agent|fact:upf-route-to-gnb|1790" and a["level"] == "warn"
    assert a["agent"] == "infra-agent" and a["tag"] == "ROLLBACK" and a["ts"].endswith("Z")
    assert b["trace"] == "" and b["level"] == "info"


def test_the_master_exports_incidents_lease_and_verdict():
    from master_agent import incidents, status_api
    incidents._STATE.update(incidents={"r1": {"id": "INC-1", "status": "repairing"}, "r2": {"id": "INC-2", "status": "resolved"}},
                            leases={"r1": {"holder": "infra-agent", "root": "r1", "since": time.time()}}, settle={},
                            last_change=0.0, seq=2)
    incidents._LOADED["done"] = True
    status_api.set_verdict({"services": {"ue-internet": {"health": "fail"}, "platform": {"health": "ok"},
                                         "ran-n2": {"health": "unknown"}},
                            "agents": {"tossicore-cp-agent": {"stale": False}, "tossicore-upf-agent": {"stale": True}}})
    got = {(n, tuple(sorted(l.items()))): v for n, l, v in status_api._master_series()}
    assert got[("tossi_anaf_incidents", (("status", "repairing"),))] == 1
    assert got[("tossi_anaf_lease_held", (("holder", "infra-agent"),))] == 1
    assert got[("tossi_anaf_leases_in_flight", ())] == 1
    assert got[("tossi_anaf_service_up", (("service", "ue-internet"),))] == 0
    assert ("tossi_anaf_service_up", (("service", "ran-n2"),)) not in got              # unknown is not a 0
    assert got[("tossi_anaf_agent_reporting", (("peer", "tossicore-upf-agent"),))] == 0
    assert 'tossi_anaf_service_up{agent="infra-agent",service="platform"} 1' in metrics.render()


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted((k, v) for k, v in dict(globals()).items() if k.startswith("test_")):
        try:
            fn()
            print(f"PASS {name}")
        except Exception as e:  # noqa: BLE001
            fails += 1
            print(f"FAIL {name}: {type(e).__name__}: {e}")
    print("ALL PASS" if not fails else f"{fails} FAILED")
    sys.exit(1 if fails else 0)
