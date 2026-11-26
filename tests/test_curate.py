# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Addition #3 — context curation: the facts an investigation shows the model are ranked by causal distance from its
root and capped (TossiANAF_core/curate.py); the chain and the checks are never touched; shadow mode (the default) uses the
old evidence and records what curation would have kept."""
from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")

from TossiANAF_core import causality, curate  # noqa: E402

ROOT = {"id": "ue-service:001010100007488", "status": "fail", "owner": "cp"}


def _f(fid, status="fail", owner="cp"):
    return {"id": fid, "status": status, "owner": owner, "evidence": f"{fid} evidence " * 10}


def _ev(facts, chain=("ue-service:001010100007488",)):
    ev = {}
    for f in facts:
        role = "chain" if f["id"] in chain else ("other" if f["status"] == "fail" else "context")
        ev[f["id"]] = {"kind": "fact", "role": role, "text": f.get("evidence", ""), "label": "fact"}
    ev["check:0"] = {"kind": "check", "role": "check", "text": "kubectl get pods ...", "label": "check pods"}
    return ev


def test_facts_are_ranked_by_causal_distance_from_the_root(monkeypatch):
    monkeypatch.setattr(causality, "_explains", lambda c, e: c["id"] == "nf-ready:smf" and e["id"] == ROOT["id"])
    monkeypatch.setattr(causality, "_same_object", lambda c, e: False)
    facts = [_f("kpi:far", owner="infra"), _f("ue-dnns:001010100007488"), _f("nf-ready:smf"),
             _f("ue-service:001010100007489")]
    order = sorted((f for f in facts), key=lambda f: curate.distance(f, ROOT, "cp"))
    assert [f["id"] for f in order][:2] == ["nf-ready:smf", "ue-dnns:001010100007488"]   # explains, then same UE
    assert curate.distance(_f("kpi:far", owner="infra"), ROOT, "cp")[0] >= 2


def test_the_chain_and_checks_stay_and_failing_facts_cut_for_length_are_named(monkeypatch):
    monkeypatch.setattr(curate, "OTHER_MAX", 2)
    monkeypatch.setattr(curate, "CONTEXT_MAX", 1)
    facts = [ROOT] + [_f(f"nf-ready:nf{i}") for i in range(5)] + [_f(f"ok:{i}", status="ok") for i in range(4)]
    ev = _ev(facts)
    cur = curate.curate(ev, facts, {"fact": ROOT, "explains": []}, "cp")
    assert ROOT["id"] in cur and "check:0" in cur
    assert sum(1 for v in cur.values() if v["role"] == "other" and v["kind"] == "fact") == 3     # 2 + the named list
    assert len([1 for v in cur.values() if v["role"] == "context"]) == 1
    named = cur["also-failing"]["text"]
    assert all(k in named for k in ev if k not in cur and ev[k]["role"] == "other")
    assert curate.size(cur) < curate.size(ev)


def test_shadow_uses_the_old_evidence_and_records_what_curation_would_keep(monkeypatch):
    monkeypatch.setattr(curate, "MODE", "shadow")
    monkeypatch.setattr(curate, "OTHER_MAX", 1)
    facts = [ROOT] + [_f(f"nf-ready:nf{i}") for i in range(4)]
    ev = _ev(facts)
    got = curate.apply("tossicore-cp-agent", {"fact": ROOT, "explains": []}, ev, facts, "cp")
    assert got is ev
    rec = json.loads(open(os.path.join(_DIR, "curate-shadow.jsonl")).read().splitlines()[-1])
    assert rec["chain_kept"] is True and rec["saved_pct"] > 0 and len(rec["dropped"]) == 3


def test_on_uses_it_off_does_nothing_and_an_error_gives_the_evidence_back(monkeypatch):
    facts = [ROOT] + [_f(f"nf-ready:nf{i}") for i in range(30)]
    ev = _ev(facts)
    root = {"fact": ROOT, "explains": []}
    monkeypatch.setattr(curate, "MODE", "on")
    assert curate.size(curate.apply("a", root, ev, facts, "cp")) < curate.size(ev)
    monkeypatch.setattr(curate, "MODE", "off")
    assert curate.apply("a", root, ev, facts, "cp") is ev
    monkeypatch.setattr(curate, "MODE", "on")
    monkeypatch.setattr(curate, "curate", lambda *a: 1 / 0)
    assert curate.apply("a", root, ev, facts, "cp") is ev
