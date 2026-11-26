# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The `deploy` adapter (HelmRelease-<chart>) over a fake host that behaves like helm + kubectl for a small chart: values
read with credentials masked, the chart's own refusals, the NF's own --dryrun, impact from the rendered workloads,
upgrades carrying only what changed (never a credential), restore by helm rollback to the exact revision, and the
whole engine path (plan, approve-free L4 config, execute, verify, roll back) through it.
Run:  python3 -m pytest tests/test_change_helm.py
"""
from __future__ import annotations

import copy
import json
import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")

from TossiANAF_core.change import engine, policy  # noqa: E402
from TossiANAF_core.change.adapters import helm  # noqa: E402
from TossiANAF_core.change.lease import LocalLeases  # noqa: E402
from TossiANAF_core.change.model import Change, Expectation, Op, PatchOp, ResourceRef, TxnState  # noqa: E402
from TossiANAF_core.change.registry import Registry  # noqa: E402
from TossiANAF_core.change.store import TxnStore  # noqa: E402

from helm_fake import CATALOG, KIND, T, VALUES, FakeHost  # noqa: E402,F401


@pytest.fixture
def host():
    return FakeHost()


@pytest.fixture
def ad(host, monkeypatch):
    monkeypatch.setattr(helm, "_host_preconditions", lambda w, k, t, c, **kw: [])
    return helm.HelmAdapter(T, host=host, charts={"ocudu-split": "/charts/ocudu-split"})


REF = ResourceRef(T, "deploy", KIND, "ocudu", "ocudu")


def test_read_masks_credentials_and_versions_by_revision(ad):
    r = ad.read(REF)
    assert r.version == "8" and r.owner == "helm:ocudu"
    assert r.spec["ue"]["k"] == "<secret>" and r.spec["ue"]["opc"] == "<secret>" and r.spec["ue"]["imsi"]
    assert "SECRET" not in json.dumps(ad.summary([KIND]))
    assert KIND in ad.kinds() and "/du/ru" in ad.kinds()[KIND].writable


def test_a_workload_name_leads_to_its_release(ad):
    assert ad.release_of_workload("ocudu-du") == REF


def test_the_charts_own_rules_and_the_nfs_own_validator_refuse_before_any_write(ad, host):
    cur = ad.read(REF)
    bad = copy.deepcopy(cur.spec)
    bad["du"]["ru"]["mode"] = "sdr"                                       # the soft UE is still on: the chart says no
    from TossiANAF_core.change.model import Resource
    errs = ad.validate_system({REF.key(): Resource(REF, bad)}, {REF.key(): cur})
    assert "ue.enabled needs du.ru.mode=zmq" in errs[0]["message"]
    worse = copy.deepcopy(cur.spec)
    worse["du"]["extraConfig"] = {"bad_key": 1}
    errs = ad.validate_system({REF.key(): Resource(REF, worse)}, {REF.key(): cur})
    assert "odu refuses to start on ocudu-du-config/du.yml" in errs[0]["message"] and \
        "Invalid configuration" in errs[0]["message"]
    assert host.rel["revision"] == 8 and not host.pods or all(c[0] != "upgrade" for c in host.calls)
    assert any("delete" in c for c in host.calls)                         # the validator pod is cleaned up


def test_impact_names_what_restarts_and_what_goes(ad):
    cur = ad.read(REF)
    new = copy.deepcopy(cur.spec)
    new["du"]["ru"] = {"mode": "sdr", "sdr": {"deviceArgs": "addr=10.0.0.2"}}
    new["ue"]["enabled"] = False
    from TossiANAF_core.change.model import Resource
    imp = ad.impact(Change(REF, Op.UPDATE), Resource(REF, new), cur)
    assert imp.restarts == ["ocudu-du"] and imp.excused == ["ocudu-ue"] and imp.disruption == "sessions-dropped"
    exps = ad.default_expectations(Change(REF, Op.UPDATE), Resource(REF, new))
    assert {e.subject for e in exps} >= {"nf-ready:ocudu-du", "du-f1c:ocudu-du", "du-cell:1"}   # cells by PCI


def test_an_upgrade_carries_only_the_change_and_never_a_credential(ad, host):
    cur = ad.read(REF)
    new = copy.deepcopy(cur.spec)
    new["du"]["logLevel"] = "info"
    from TossiANAF_core.change.model import Resource
    res = ad.apply(Change(REF, Op.UPDATE, patch=[PatchOp("add", "/du/logLevel", "info")]), Resource(REF, new), "8",
                   "k", False)
    assert res.ok and res.new_version == "9"
    upgrade = [s for a, s in host.stdin_seen if "upgrade" in a]
    assert yaml.safe_load(upgrade[-1]) == {"du": {"logLevel": "info"}}    # the delta only, no credential
    assert host.rel["values"]["ue"]["k"] == "SECRET-K-VALUE"              # untouched in Helm
    # the full values (credentials included) go only to `helm template` on the host, through stdin
    assert all("template" in a for a, s in host.stdin_seen if "SECRET" in s)


def test_restore_is_a_rollback_to_the_exact_revision_and_never_over_someone_else(ad, host):
    snap = ad.snapshot(REF)
    cur = ad.read(REF)
    new = copy.deepcopy(cur.spec)
    new["du"]["logLevel"] = "debug"
    from TossiANAF_core.change.model import Resource
    res = ad.apply(Change(REF, Op.UPDATE), Resource(REF, new), "8", "k", False)
    rb = ad.restore(snap, res.new_version, "rb")
    assert rb.ok and "rollback to revision 8" in rb.detail and host.rel["values"] == VALUES
    res = ad.apply(Change(REF, Op.UPDATE), Resource(REF, new), ad.read(REF).version, "k2", False)
    host.rel["revision"] += 1                                              # someone upgrades after us
    from TossiANAF_core.change.model import VersionConflict
    with pytest.raises(VersionConflict):
        ad.restore(snap, res.new_version, "rb2")


def test_changing_a_credential_is_refused(ad):
    cur = ad.read(REF)
    new = copy.deepcopy(cur.spec)
    new["ue"]["k"] = "NEW"
    from TossiANAF_core.change.model import Resource
    errs = ad.validate_refs({REF.key(): Resource(REF, new)}, {REF.key(): cur})
    assert "credentials" in errs[0]["message"]


def test_the_adapter_passes_the_conformance_rules_that_apply_to_releases(ad, host):
    # releases are not created or deleted by TossiANAF yet: the update / conflict / dry-run / idempotency rules apply
    cur = ad.read(REF)
    upd = Change(REF, Op.UPDATE, patch=[PatchOp("add", "/du/logLevel", "error")])
    new = copy.deepcopy(cur.spec)
    new["du"]["logLevel"] = "error"
    from TossiANAF_core.change.model import Resource, VersionConflict
    with pytest.raises(VersionConflict):
        ad.apply(upd, Resource(REF, new), "7", "x", False)
    dry = ad.apply(upd, Resource(REF, new), "8", "d", True)
    assert dry.ok and host.rel["revision"] == 8                            # dry run writes nothing
    ad.apply(upd, Resource(REF, new), "8", "a", False)
    again = ad.apply(upd, Resource(REF, new), "9", "a", False)
    assert again.noop                                                     # idempotent


def test_the_engine_changes_a_release_end_to_end_and_rolls_back_on_harm(ad, host, tmp_path):
    t = [1_000_000.0]
    reg = Registry()
    reg.register("deploy", lambda target: ad, role="infra-agent")
    facts = {"nf-ready:ocudu-du": {"id": "nf-ready:ocudu-du", "status": "ok"},
             "du-f1c:ocudu-du": {"id": "du-f1c:ocudu-du", "status": "ok"},
             "du-cell:1": {"id": "du-cell:1", "status": "ok", "du": "ocudu-du"},
             "du-ue:ocudu-ue": {"id": "du-ue:ocudu-ue", "status": "ok"},
             "cu-n2:ocudu-cu": {"id": "cu-n2:ocudu-cu", "status": "ok"}}
    eng = engine.Engine(TxnStore(str(tmp_path / "c.db")), reg, leases=LocalLeases(clock=lambda: t[0]),
                        gate=policy.AllowGate(), facts=lambda: {k: dict(v) for k, v in facts.items()},
                        notify=lambda *a: None, clock=lambda: t[0], sleep=lambda s: t.__setitem__(0, t[0] + s),
                        agent="infra-agent", frozen=lambda: False)
    patch = [PatchOp("replace", "/du/ru", {"mode": "sdr", "sdr": {"deviceArgs": "addr=10.0.0.2"}}),
             PatchOp("replace", "/ue/enabled", False)]
    p = eng.plan("switch the DU radio", "nitin", [Change(REF, Op.UPDATE, patch=patch)])
    assert p.verdict == "clarify" and p.questions[0]["id"] == "accept-disruption"    # the cell restarts
    p = eng.answer(p.id, {"accept-disruption": "accept"})
    assert p.verdict == "ok", p.refusal
    assert p.impact.excused == ["ocudu-ue"] and "du-cell:1 is ok" in json.dumps(eng.plan_summary(p))
    facts["du-ue:ocudu-ue"]["status"] = "fail"                             # the soft UE goes: expected, not harm
    txn = eng.execute(p.id)
    assert txn.state is TxnState.COMMITTED, txn.error
    assert host.rel["values"]["du"]["ru"]["mode"] == "sdr" and host.rel["values"]["ue"]["enabled"] is False
    # the next change breaks the CU's N2: harm -> helm rollback to the revision before it
    patch2 = [PatchOp("add", "/du/logLevel", "debug")]
    before = host.rel["revision"]
    p2 = eng.plan("debug logs", "nitin", [Change(REF, Op.UPDATE, patch=patch2)])
    p2 = eng.answer(p2.id, {"accept-disruption": "accept"}) if p2.verdict == "clarify" else p2
    orig = host.run

    def breaking(args, timeout=60, stdin=None):
        out = orig(args, timeout, stdin)
        if "upgrade" in args:
            facts["cu-n2:ocudu-cu"]["status"] = "fail"
        if "rollback" in args:
            facts["cu-n2:ocudu-cu"]["status"] = "ok"
        return out
    host.run = breaking
    txn = eng.execute(p2.id)
    assert txn.state is TxnState.ROLLED_BACK, txn.error
    assert host.rel["values"] == host.rel["history"][before] and "debug" not in json.dumps(host.rel["values"])
    assert any(e["kind"] == "restored" and "rollback" in e["text"].lower() or e["kind"] == "restored"
               for e in eng.store.events(txn.id))


def test_a_helm_stage_asks_the_gateway_for_the_tier_its_writes_really_use(ad):
    from TossiANAF_core import toolgateway_service as gw
    from TossiANAF_core.change.model import Stage
    reg = Registry()
    reg.register("deploy", lambda target: ad, role="infra-agent")
    gate = policy.ToolGatewayGate("infra-agent", reg)
    st = Stage(n=0, changes=[Change(REF, Op.UPDATE)], policy=policy.PolicyClass.RESTART)
    assert gate.tier(st) == "host-privileged"
    from TossiANAF_core.change.model import ChangePlan
    plan = ChangePlan(id="CP-t", intent="x", operator="nitin", changes=st.changes, fingerprint="f")
    req = {"principal": "infra-agent", "tool": "change-stage", "resource": REF.key(),
           "attributes": policy.stage_attrs(plan, st, False, gate.tier(st)),
           "context": {"confidence": 1.0, "has_evidence": True}}
    decision, why = gw.decide(req)
    assert decision == "allow", why                                  # infra-agent holds host-privileged
    decision, why = gw.decide({**req, "principal": "du-agent"})
    assert decision == "deny" and "host-privileged" in why           # an observer never writes through helm
