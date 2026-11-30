# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Change Engine Phase 0 (design approved 2026-10-17): the engine with
the fake adapter — ordering, verification, harm, rollback, quarantine, approvals, disruption, leases, the kill switch,
crash/resume (fault injection, §13.4), the invariants I2-I12 (§9.1), and the adapter conformance suite (§13.2).
Run:  python3 -m pytest tests/test_change_engine.py
"""
from __future__ import annotations

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")

from TossiANAF_core.change import conformance, deps, engine, policy, resolve  # noqa: E402
from TossiANAF_core.change.adapters.fake import FakeAdapter, FakeSystem  # noqa: E402
from TossiANAF_core.change.lease import LocalLeases  # noqa: E402
from TossiANAF_core.change.model import (  # noqa: E402
    Approval, Change, Dependency, Expectation, Impact, Op, PatchOp, PolicyClass, Precondition, ResourceRef, TxnState,
    ValidationFailed, decode, encode)
from TossiANAF_core.change.registry import Registry, instance_name  # noqa: E402
from TossiANAF_core.change.store import TxnStore  # noqa: E402

T = "local/fake"                                    # the TossiANAF host (TOSSIANAF_LOCAL_SERVER)


def ref(kind, name, target=T):
    return ResourceRef(target=target, adapter="fake", kind=kind, name=name)


class Crash(BaseException):
    """An executor dying mid-transaction (not an exception any code path may catch)."""


class H:
    """One engine over the fake system, with a fake clock (sleep advances it) and settable facts."""

    def __init__(self, tmp_path, **kw):
        self.t = [1_000_000.0]
        self.sys = FakeSystem()
        self.reg = Registry()
        self.reg.register("fake", lambda target: FakeAdapter(target, self.sys), role="infra-agent")
        self.facts = {"core:amf": {"id": "core:amf", "status": "ok"}, "svc:ue": {"id": "svc:ue", "status": "ok"}}
        self.facts_hook = None
        self.frozen = False
        self.events: list = []
        self.leases = kw.pop("leases", None) or LocalLeases(ttl_s=10**9, clock=self.clock)
        self.store = TxnStore(str(tmp_path / "change.db"))
        self.eng = self.make()

    def clock(self):
        return self.t[0]

    def sleep(self, s):
        self.t[0] += max(s, 0.001)

    def read_facts(self):
        if self.facts_hook:
            self.facts_hook()
        return {k: dict(v) for k, v in self.facts.items()}

    def make(self, gate=None):
        return engine.Engine(self.store, self.reg, leases=self.leases, gate=gate or policy.AllowGate(),
                             facts=self.read_facts, notify=lambda s, p: self.events.append((s, p)),
                             clock=self.clock, sleep=self.sleep, agent="infra-agent", frozen=lambda: self.frozen)

    def seed(self, kind, name, **spec):
        self.sys.seed(ref(kind, name), {"name": name, **spec})

    def spec(self, kind, name):
        row = self.sys.data.get(ref(kind, name).key())
        return row[0] if row else None


@pytest.fixture
def h(tmp_path):
    return H(tmp_path)


def run(h, changes, approval=None, **kw):
    p = h.eng.plan("test intent", "op", changes, **kw)
    assert p.verdict == "ok", (p.verdict, p.refusal, p.questions)
    return p, h.eng.execute(p.id, approval=approval)


# ---- model, codec, refs -------------------------------------------------------------------------------------------
def test_refs_are_target_qualified_and_round_trip():
    r = ResourceRef(target="192.168.1.113/tossicore", adapter="tossicore", kind="NetworkSlice", name="a:b", scope="ns")
    assert ResourceRef.parse(r.key()) == r
    for bad in ("three", "Three/tossicore", "three/sd core", "/tossicore"):
        with pytest.raises(ValueError):
            ResourceRef(target=bad, adapter="a", kind="k", name="n")
    with pytest.raises(ValueError):
        ResourceRef(target=T, adapter="a:b", kind="k", name="n")


def test_an_executor_refuses_resources_it_does_not_execute(h):
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1", target="one/fake"), Op.CREATE,
                                      spec={"name": "g1", "members": 1})])
    assert p.verdict == "refused" and "infra-agent-one" in p.refusal["message"]


def test_executor_instance_names_follow_the_target():
    assert instance_name("infra-agent", "local/tossicore", "server") == "infra-agent"
    assert instance_name("infra-agent", "one/tossicore", "server") == "infra-agent-one"
    # a stack role has ONE instance, bound to its target by the fleet supervisor, under the role's own name
    assert instance_name("du-agent", "five/ocudu", "target") == "du-agent"


def test_plan_and_txn_survive_the_store(h):
    h.seed("Group", "g1", members=1)
    p, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    again = h.store.plan(p.id)
    assert encode(again) == encode(p)
    assert encode(h.store.txn(txn.id))["state"] == "committed"
    assert decode(type(p), encode(p)) == p


# ---- planning -----------------------------------------------------------------------------------------------------
def test_create_orders_dependencies_first_and_commits(h):
    sl = Change(ref("Slice", "s1"), Op.CREATE, spec={"name": "s1", "group": "g1", "sst": 1, "sd": "ABCDEF"})
    gr = Change(ref("Group", "g1"), Op.CREATE, spec={"name": "g1", "members": 5})
    p, txn = run(h, [sl, gr])
    assert [c.ref.kind for st in p.stages for c in st.changes] == ["Group", "Slice"]
    assert txn.state is TxnState.COMMITTED, txn.error
    assert [w[0] for w in h.sys.writes] == ["create", "create"] and h.sys.writes[0][1].endswith(":g1")
    assert h.spec("Slice", "s1")["sd"] == "abcdef"                       # normalized by the adapter


def test_deletes_run_dependents_first(h):
    h.seed("Group", "g1", members=1)
    h.seed("Slice", "s1", group="g1", sst=1)
    p, txn = run(h, [Change(ref("Group", "g1"), Op.DELETE), Change(ref("Slice", "s1"), Op.DELETE)])
    assert [c.ref.kind for st in p.stages for c in st.changes] == ["Slice", "Group"]
    assert txn.state is TxnState.COMMITTED and not h.sys.data


def test_a_delete_still_used_outside_the_plan_is_refused_I12(h):
    h.seed("Group", "g1", members=1)
    h.seed("Slice", "s1", group="g1", sst=1)
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.DELETE)])
    assert p.verdict == "refused" and "still used" in p.refusal["message"]


@pytest.mark.parametrize("patch,why", [
    ([PatchOp("replace", "/members", -1)], "minimum"),                      # JSON Schema
    ([PatchOp("replace", "/name", "x")], "not writable"),                   # identity is not writable
    ([PatchOp("add", "/key", "plain-value")], "secretRef"),                 # I8: a secret only as a reference
    ([PatchOp("replace", "/nope/x", 1)], "not writable"),
])
def test_invalid_patches_are_refused_and_nothing_is_written(h, patch, why):
    h.seed("Group", "g1", members=1)
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=patch)])
    assert p.verdict == "refused" and why in str(p.refusal), p.refusal
    txn = h.eng.execute(p.id)                                # recorded as refused (audit), nothing written
    assert txn.state is TxnState.REFUSED and txn.error["reason"] == "validation"
    assert not h.sys.writes


def test_immutable_field_needs_delete_and_create(h):
    h.seed("Group", "g1", members=1)
    h.seed("Slice", "s1", group="g1", sst=1)
    p = h.eng.plan("x", "op", [Change(ref("Slice", "s1"), Op.UPDATE, patch=[PatchOp("replace", "/sst", 2)])])
    assert p.verdict == "refused" and "/sst is immutable" in p.refusal["message"], p.refusal


def test_referential_integrity_and_system_validator(h):
    p = h.eng.plan("x", "op", [Change(ref("Slice", "s1"), Op.CREATE, spec={"name": "s1", "group": "nope", "sst": 1})])
    assert p.verdict == "refused" and "does not exist" in p.refusal["message"]
    h.seed("Group", "g1", members=1)
    h.sys.system_reject[ref("Group", "g1").key()] = "the core rejects 7 members"
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 7)])])
    assert p.verdict == "refused" and "the core rejects" in p.refusal["message"]


def test_a_validator_that_cannot_answer_is_a_no(h):
    h.seed("Group", "g1", members=1)
    h.sys.fail["validate"] = ["terminal"]
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    assert p.verdict == "refused" and "could not answer" in p.refusal["message"]


def test_unmeasurable_success_criteria_are_refused(h):
    h.seed("Group", "g1", members=1)
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])
    p = h.eng.plan("x", "op", [ch], expectations=[Expectation("made-up-fact", "ok")])
    assert p.verdict == "refused" and "cannot be checked" in p.refusal["message"]
    p = h.eng.plan("x", "op", [ch], expectations=[Expectation("core:smf", "ok")])     # a known family is fine
    assert p.verdict == "ok"


def test_unknown_adapter_raises_and_unknown_kind_is_refused(h):
    from TossiANAF_core.change.model import NoAdapter
    with pytest.raises(NoAdapter):
        h.eng.plan("x", "op", [Change(ResourceRef(T, "nope", "K", "n"), Op.DELETE)])
    p = h.eng.plan("x", "op", [Change(ref("Nope", "n"), Op.DELETE)])
    assert p.verdict == "refused" and "no kind" in p.refusal["message"]


def test_preconditions_fail_closed_and_fixes_become_stage_0(h):
    h.seed("Group", "g1", members=1)
    h.seed("Host", "node1", vfs=0)
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])
    h.sys.preconditions[ch.ref.key()] = [Precondition("ptp-locked", Expectation("host:ptp", "ok", within_s=0),
                                                      needs_operator="start ptp4l on node1")]
    p = h.eng.plan("x", "op", [ch])                          # host:ptp is not observed at all -> unmeasured -> no
    assert p.verdict == "refused" and "ptp-locked: not measurable" in p.refusal["message"]
    assert "start ptp4l" in p.refusal["message"]
    fix = Change(ref("Host", "node1"), Op.UPDATE, patch=[PatchOp("replace", "/vfs", 4)])
    h.facts["host:vfs"] = {"id": "host:vfs", "status": "fail"}
    h.sys.preconditions[ch.ref.key()] = [Precondition("vfs", Expectation("host:vfs", "ok", within_s=0), fix=fix)]
    p = h.eng.plan("x", "op", [ch])
    assert p.verdict == "ok"
    assert p.stages[0].changes[0].ref.kind == "Host" and any(e.source == "precondition" for e in p.stages[0].verify)
    assert p.policy is PolicyClass.NODE_WIDE                 # the fix is node-wide -> the plan needs approval


def test_a_recommendation_not_met_is_the_operators_risk_to_accept_never_a_refusal(h):
    """Live 2026-10-18: an N310 DU was refused on CPU manager / governor "not measurable" — tuning a real-time DU
    runs without (at the risk of late samples). Advisory preconditions become one question; hard ones still refuse."""
    h.seed("Group", "g1", members=1)
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])
    h.facts["host:cpu-governor:du"] = {"id": "host:cpu-governor:du", "status": "fail"}
    h.sys.preconditions[ch.ref.key()] = [
        Precondition("host:cpu-manager:du", Expectation("host:cpu-manager:du", "ok", within_s=0), met=False,
                     detail="kubelet cpuManagerPolicy=none", advisory=True),
        Precondition("host:cpu-governor:du", Expectation("host:cpu-governor:du", "ok", within_s=0), advisory=True)]
    p = h.eng.plan("x", "op", [ch])
    q = next(q for q in p.questions if q["id"] == "accept-risks")
    assert p.verdict == "clarify" and "cpuManagerPolicy=none" in q["text"] and len(q["risks"]) == 2
    p2 = h.eng.answer(p.id, {"accept-risks": "accept"})
    assert p2.verdict == "ok" and not p2.questions and sorted(p2.accept_risks) == sorted(q["risks"])
    assert p2.fingerprint != p.fingerprint                                  # an approval covers the accepted risks
    h.sys.preconditions[ch.ref.key()].append(Precondition("host:radio-reach:du", Expectation("host:radio", "ok",
                                                                                             within_s=0), met=False))
    assert h.eng.plan("x", "op", [ch]).verdict == "refused"                # a requirement still refuses


def test_an_accepted_risk_does_not_stop_the_run(h, monkeypatch):
    """Live 2026-10-18: the operator accepted the risks, the plan was ok, and the run was refused "preconditions are
    not met" — the run-time check knew nothing of accepted recommendations."""
    h.seed("Group", "g1", members=1)
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])
    h.sys.preconditions[ch.ref.key()] = [Precondition("host:cpu-manager:du", Expectation("host:cpu-manager:du", "ok",
                                                                                         within_s=0), met=False,
                                                      advisory=True)]
    p = h.eng.answer(h.eng.plan("x", "op", [ch]).id, {"accept-risks": "accept"})
    txn = h.eng.execute(p.id)
    assert txn.state is TxnState.COMMITTED, txn.error


def test_one_radio_is_never_given_to_two_dus(h, monkeypatch):
    """Live 2026-10-18: "all of them" planned the one N310 on both DUs (the model ignored the rule). Code refuses it,
    and a radio another running DU already uses."""
    h.seed("Group", "du1", members=1)
    h.seed("Group", "du2", members=1)
    ad = h.reg.adapter("fake", T)
    monkeypatch.setattr(ad, "exclusive", lambda ch, d: [("the radio at 192.0.2.2", ch.ref.name)], raising=False)
    both = [Change(ref("Group", n), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)]) for n in ("du1", "du2")]
    p = h.eng.plan("x", "op", both)
    assert p.verdict == "refused" and "would be used by du1 and du2" in p.refusal["message"]
    monkeypatch.setattr(ad, "exclusive_in_use", lambda claims, ns, mine: {"the radio at 192.0.2.2": ["du-old"]},
                        raising=False)
    p = h.eng.plan("x", "op", both[:1])
    assert p.verdict == "refused" and "already used by du-old" in p.refusal["message"]


def test_a_failing_workloads_own_words_are_kept_before_it_is_put_back(h, monkeypatch):
    """Live 2026-10-18: the N310 DU's reason for not bringing its cell up was lost with its pod."""
    h.seed("Group", "g1", members=1)
    ad = h.reg.adapter("fake", T)
    monkeypatch.setattr(ad, "evidence", lambda ref, names: "ocudu-du-2: [RU] Late: 412 | Underflow: 37",
                        raising=False)
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])
    p = h.eng.plan("x", "op", [ch], expectations=[Expectation("svc:never", "ok", within_s=5, hold_s=1)])
    txn = h.eng.execute(p.id)
    assert txn.state is TxnState.ROLLED_BACK
    ev = [e for e in h.store.events(txn.id) if e["kind"] == "evidence"]
    assert ev and "Underflow: 37" in ev[0]["text"] and "Underflow" in txn.error.get("evidence", "")


def test_a_datapath_check_measured_through_a_restarted_ue_gets_the_grace_not_a_rollback(h, monkeypatch):
    """Live 2026-10-18: stopping the soft UE for the N310 broke hop:nat-out (measured on the newest UE session) and
    the change was rolled back as harm; the rollback's own check then failed fast while the UE re-attached."""
    from TossiANAF_core.change.model import Impact
    h.seed("Group", "g1", members=1)
    ad = h.reg.adapter("fake", T)
    real = ad.impact
    monkeypatch.setattr(ad, "impact", lambda ch, d, c: Impact(**{**real(ch, d, c).__dict__, "disturbed": ["hop:"]}))
    h.facts["hop:nat-out"] = {"id": "hop:nat-out", "status": "ok"}
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])
    p = h.eng.plan("x", "op", [ch])
    assert p.impact.disturbed == ["hop:"]
    orig = h.sys.hooks.get("after_write")
    h.sys.hooks["after_write"] = lambda op, key: h.facts["hop:nat-out"].update(status="fail")
    t_fix = [h.t[0] + 90]                                      # the datapath recovers 90 s later, inside the grace

    def facts_hook():
        if h.t[0] >= t_fix[0]:
            h.facts["hop:nat-out"]["status"] = "ok"
    h.facts_hook = facts_hook
    txn = h.eng.execute(p.id)
    assert txn.state is TxnState.COMMITTED, txn.error
    h.sys.hooks["after_write"] = orig


# ---- policy and approval --------------------------------------------------------------------------------------------
def test_protected_and_node_wide_need_an_approval_bound_to_the_fingerprint_I7(h):
    h.seed("Group", "g1", members=1)
    h.sys.secrets["s/k"] = "RAW-KI-VALUE"
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("add", "/key", {"secretRef": "s/k"})])
    p = h.eng.plan("x", "op", [ch])
    assert p.verdict == "ok" and p.policy is PolicyClass.PROTECTED_DATA and p.validation["approval"]
    txn = h.eng.execute(p.id)
    assert txn.state is TxnState.AWAITING_APPROVAL and not h.sys.writes
    txn = h.eng.execute(p.id, approval=Approval("other-plan", "nitin", h.t[0]), resume_txn=txn.id)
    assert txn.state is TxnState.AWAITING_APPROVAL
    txn = h.eng.execute(p.id, approval=Approval(p.fingerprint, "nitin", h.t[0]), resume_txn=txn.id)
    assert txn.state is TxnState.COMMITTED, txn.error
    assert "RAW-KI-VALUE" not in str(encode(h.store.plan(p.id))) + str(encode(h.store.txn(txn.id)))   # I8


def test_disruption_must_be_accepted_I11(h):
    h.seed("Group", "g1", members=1)
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])
    h.sys.impacts[ch.ref.key()] = Impact(resources=[ch.ref.key()], disruption="sessions-dropped", est_duration_s=20,
                                         notes=["SMF rebuilds all UPF nodes"])
    p = h.eng.plan("x", "op", [ch])
    assert p.verdict == "clarify" and p.questions[0]["id"] == "accept-disruption"
    assert "SMF rebuilds" in p.questions[0]["text"]
    assert h.eng.execute(p.id).state is TxnState.CLARIFYING and not h.sys.writes
    p2 = h.eng.answer(p.id, {"accept-disruption": "accept"})
    assert p2.verdict == "ok" and p2.policy is PolicyClass.DISRUPTIVE
    assert h.eng.execute(p2.id).state is TxnState.COMMITTED


def test_strict_changes_get_a_stage_of_their_own_and_canary_first():
    def c(kind, name):
        return Change(ref(kind, name), Op.UPDATE)
    chs = [c("Group", "a"), c("Group", "b"), c("Group", "c"), c("Host", "n1")]
    cls = {x.ref.key(): PolicyClass.CONFIG for x in chs} | {chs[3].ref.key(): PolicyClass.NODE_WIDE}
    st = deps.stages(chs, [], cls)
    assert [[x.ref.name for x in s.changes] for s in st] == [["a"], ["b", "c"], ["n1"]]
    assert st[0].canary and st[2].policy is PolicyClass.NODE_WIDE


def test_a_dependency_cycle_is_refused_never_guessed():
    a, b = ref("Group", "a").key(), ref("Group", "b").key()
    with pytest.raises(ValidationFailed):
        deps.layers([a, b], {a: {b}, b: {a}})


def test_the_gateway_decides_each_stage(h):
    h.seed("Group", "g1", members=1)
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])

    class Deny(policy.AllowGate):
        def __init__(self, decision):
            self.decision = decision

        def decide(self, plan, stage, approved, dry_run):
            return policy.GateVerdict(dry_run, "allow" if dry_run else self.decision, "test")
    h.eng = h.make(gate=Deny("deny"))
    p = h.eng.plan("x", "op", [ch])
    assert h.eng.execute(p.id).state is TxnState.REFUSED and not h.sys.writes
    h.eng = h.make(gate=Deny("propose"))
    p = h.eng.plan("x", "op", [ch])
    assert h.eng.execute(p.id).state is TxnState.AWAITING_APPROVAL and not h.sys.writes


# ---- execution, verification, rollback ------------------------------------------------------------------------------
def test_conflict_between_plan_and_execute_is_refused_never_overwritten(h):
    h.seed("Group", "g1", members=1)
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    h.sys.bump(ref("Group", "g1"), members=9)
    txn = h.eng.execute(p.id)
    assert txn.state is TxnState.REFUSED and txn.error["reason"] == "version-conflict"
    assert h.spec("Group", "g1")["members"] == 9


def test_a_conflict_anywhere_in_the_plan_is_found_before_the_first_write(h):
    h.seed("Group", "g1", members=1)
    h.seed("Slice", "s1", group="g1", sst=1)
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)]),
                               Change(ref("Slice", "s1"), Op.UPDATE, patch=[PatchOp("add", "/sd", "000001")])])
    assert len(p.stages) == 2
    h.sys.bump(ref("Slice", "s1"), sd="00000f")                  # the LATER stage's resource moves
    txn = h.eng.execute(p.id)
    assert txn.state is TxnState.REFUSED and not h.sys.writes   # not: write stage 1, then roll it back


def test_an_expired_plan_does_not_run_I2(h):
    h.seed("Group", "g1", members=1)
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    h.t[0] += engine.PLAN_TTL_S + 1
    txn = h.eng.execute(p.id)
    assert txn.state is TxnState.REFUSED and txn.error["reason"] == "expired" and not h.sys.writes


def test_transient_write_errors_are_retried_terminal_ones_are_not(h):
    h.seed("Group", "g1", members=1)
    h.sys.fail["write"] = ["transient", "transient"]
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    assert txn.state is TxnState.COMMITTED and h.spec("Group", "g1")["members"] == 2
    h.sys.fail["write"] = ["terminal", "transient"]
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 3)])])
    assert txn.state is TxnState.ROLLED_BACK and h.spec("Group", "g1")["members"] == 2
    assert h.sys.fail["write"] == ["transient"]                   # never retried


def test_a_failed_later_stage_rolls_back_the_earlier_ones_I5(h):
    sl = Change(ref("Slice", "s1"), Op.CREATE, spec={"name": "s1", "group": "g1", "sst": 1})
    gr = Change(ref("Group", "g1"), Op.CREATE, spec={"name": "g1", "members": 5})
    calls = []

    def hook(op, key):
        calls.append(key)
        if key.endswith("Slice::s1"):
            raise RuntimeError("the core refused the slice")
    h.sys.hooks["before_write"] = hook
    _, txn = run(h, [sl, gr])
    assert txn.state is TxnState.ROLLED_BACK, txn.error
    assert not h.sys.data                                       # the group created by stage 1 is gone again
    assert any(e["kind"] == "restored" for e in h.store.events(txn.id))


def test_success_criteria_that_do_not_hold_roll_back_I4(h):
    h.seed("Group", "g1", members=1)
    h.facts["svc:new"] = {"id": "svc:new", "status": "fail"}
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])],
                 expectations=[Expectation("svc:new", "ok", within_s=60, hold_s=10)])
    assert txn.state is TxnState.ROLLED_BACK and h.spec("Group", "g1")["members"] == 1
    assert txn.error["reason"] == "verification" and "svc:new" in str(txn.error["failed"])


def test_one_good_sample_is_not_a_verdict(h):
    h.seed("Group", "g1", members=1)
    h.facts["svc:new"] = {"id": "svc:new", "status": "fail"}
    n = [0]

    def flap():
        n[0] += 1
        h.facts["svc:new"]["status"] = "ok" if n[0] % 2 else "fail"   # true, false, true, ... never held
    h.facts_hook = flap
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])],
                 expectations=[Expectation("svc:new", "ok", within_s=60, hold_s=10)])
    assert txn.state is TxnState.ROLLED_BACK


def test_harm_to_an_unrelated_fact_rolls_back_and_recovery_is_verified(h):
    h.seed("Group", "g1", members=1)

    def after(op, key):
        h.facts["core:amf"]["status"] = "fail" if h.spec("Group", "g1")["members"] == 2 else "ok"
    h.sys.hooks["after_write"] = after
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    assert txn.state is TxnState.ROLLED_BACK, txn.state
    assert txn.error["harm"][0]["fact"] == "core:amf"
    assert h.facts["core:amf"]["status"] == "ok" and h.spec("Group", "g1")["members"] == 1


def test_harm_that_starts_after_the_last_write_is_still_caught(h):
    h.seed("Group", "g1", members=1)
    w = []

    def late_harm():
        if h.spec("Group", "g1")["members"] == 2:
            w.append(h.t[0])
            h.facts["core:amf"]["status"] = "fail" if h.t[0] - w[0] >= 15 else "ok"    # breaks 15 s later
        else:
            h.facts["core:amf"]["status"] = "ok"
    h.facts_hook = late_harm
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    assert txn.state is TxnState.ROLLED_BACK and txn.error["harm"][0]["fact"] == "core:amf"


def test_approval_outside_the_plan_window_is_not_valid():
    from TossiANAF_core.change.model import ChangePlan
    p = ChangePlan(id="CP-1", intent="x", operator="op", changes=[], fingerprint="f", created_at=100, expires_at=200)
    assert policy.approval_valid(Approval("f", "nitin", 150), p)
    assert not policy.approval_valid(Approval("f", "nitin", 250), p)
    assert not policy.approval_valid(Approval("f", "", 150), p)
    assert not policy.approval_valid(Approval("g", "nitin", 150), p)


def test_a_restart_the_change_announces_is_not_harm_during_its_grace(h):
    h.seed("Group", "g1", members=1, qos={"mbr": 10})
    h.facts["nf:fake-nf"] = {"id": "nf:fake-nf", "status": "ok"}
    t0 = []

    def flap():
        if h.spec("Group", "g1")["qos"]["mbr"] == 20:
            t0.append(h.t[0])
            h.facts["nf:fake-nf"]["status"] = "fail" if h.t[0] - t0[0] < 90 else "ok"   # restarting for 90 s
    h.facts_hook = flap
    p, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/qos/mbr", 20)])])
    assert p.policy is PolicyClass.RESTART
    assert txn.state is TxnState.COMMITTED, txn.error


def test_a_rollback_that_cannot_restore_quarantines_I5(h):
    h.seed("Group", "g1", members=1)
    h.facts["svc:new"] = {"id": "svc:new", "status": "fail"}
    n = [0]

    def hook(op, key):
        n[0] += 1
        if n[0] > 1:                                            # the change writes; every restore attempt fails
            raise RuntimeError("backend read-only")
    h.sys.hooks["before_write"] = hook
    ch = Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])
    _, txn = run(h, [ch], expectations=[Expectation("svc:new", "ok", within_s=30, hold_s=10)])
    assert txn.state is TxnState.FAILED and txn.error["rollback"]
    assert ch.ref.key() in h.store.quarantined()
    h.sys.hooks.clear()
    p = h.eng.plan("x", "op", [Change(ch.ref, Op.UPDATE, patch=[PatchOp("replace", "/members", 3)])])
    assert p.verdict == "refused" and p.refusal["reason"] == "quarantined"
    assert h.store.release_quarantine(ch.ref.key())
    assert h.eng.plan("x", "op", [Change(ch.ref, Op.UPDATE, patch=[PatchOp("replace", "/members", 3)])]).verdict == "ok"


def test_a_restore_never_overwrites_a_later_change_by_someone_else(h):
    h.seed("Group", "g1", members=1)
    h.facts["svc:new"] = {"id": "svc:new", "status": "fail"}

    def after(op, key):
        if h.spec("Group", "g1") and h.spec("Group", "g1")["members"] == 2:
            h.sys.bump(ref("Group", "g1"), members=42)           # a person edits it right after our write
    h.sys.hooks["after_write"] = after
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])],
                 expectations=[Expectation("svc:new", "ok", within_s=30, hold_s=10)])
    assert txn.state is TxnState.FAILED and h.spec("Group", "g1")["members"] == 42


def test_parallel_safe_instances_apply_together_after_a_canary(h):
    for n in "abcd":
        h.seed("Group", n, members=1)
    p, txn = run(h, [Change(ref("Group", n), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)]) for n in "abcd"])
    assert [len(s.changes) for s in p.stages] == [1, 3] and p.stages[0].canary
    assert txn.state is TxnState.COMMITTED and all(h.spec("Group", n)["members"] == 2 for n in "abcd")


# ---- leases, kill switch, cancel ------------------------------------------------------------------------------------
def test_a_busy_address_waits_then_gives_up_without_writing_I6(h):
    h.seed("Group", "g1", members=1)
    h.leases.external["repair:INC-1"] = {ref("Group", "g1").key()}
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    txn = h.eng.execute(p.id)
    assert txn.state is TxnState.CANCELLED and "repair:INC-1" in txn.error["message"] and not h.sys.writes
    h.leases.external.clear()
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    assert h.eng.execute(p.id).state is TxnState.COMMITTED and not h.leases.holders()


def test_a_lost_lease_stops_and_rolls_back(h):
    h.seed("Group", "g1", members=1)
    h.leases.renew = lambda holder: False
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])],
                 expectations=[Expectation("svc:ue", "ok", within_s=300, hold_s=200)])
    assert txn.state is TxnState.ROLLED_BACK and txn.error["reason"] == "lease-lost"
    assert h.spec("Group", "g1")["members"] == 1


def test_the_kill_switch_pauses_at_a_stage_boundary_I9(h):
    h.seed("Group", "g1", members=1)
    h.seed("Host", "n1", vfs=0)
    chs = [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)]),
           Change(ref("Host", "n1"), Op.UPDATE, patch=[PatchOp("replace", "/vfs", 4)])]
    p = h.eng.plan("x", "op", chs)
    h.sys.hooks["after_write"] = lambda op, key: setattr(h, "frozen", True)
    txn = h.eng.execute(p.id, approval=Approval(p.fingerprint, "nitin", h.t[0]))
    assert txn.state is TxnState.PAUSED and len(h.sys.writes) == 1        # stopped before the next write
    h.sys.hooks.clear()
    assert h.eng.resume(txn.id).state is TxnState.PAUSED                  # still frozen
    h.frozen = False
    txn = h.eng.resume(txn.id)
    assert txn.state is TxnState.COMMITTED and h.spec("Host", "n1")["vfs"] == 4


def test_cancel_while_running_rolls_back(h):
    h.seed("Group", "g1", members=1)
    n = [0]

    def cancel_once_verifying():
        n[0] += 1
        if n[0] == 4 and h.eng._running:
            h.eng.cancel(next(iter(h.eng._running)), "nitin")
    h.facts_hook = cancel_once_verifying
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])],
                 expectations=[Expectation("svc:ue", "ok", within_s=300, hold_s=120)])
    assert txn.state is TxnState.ROLLED_BACK and "cancelled by nitin" in txn.error["message"]
    assert h.spec("Group", "g1")["members"] == 1


# ---- crash and resume (§7.7, §13.4) ---------------------------------------------------------------------------------
def _crash_in_stage_2(h, when):
    sl = Change(ref("Slice", "s1"), Op.CREATE, spec={"name": "s1", "group": "g1", "sst": 1})
    gr = Change(ref("Group", "g1"), Op.CREATE, spec={"name": "g1", "members": 5})

    def boom(op, key):
        if key.endswith("Slice::s1"):
            raise Crash()
    h.sys.hooks[when] = boom
    p = h.eng.plan("x", "op", [sl, gr])
    with pytest.raises(Crash):
        h.eng.execute(p.id)
    h.sys.hooks.clear()
    (txn,) = h.store.open_txns()
    assert txn.state is TxnState.APPLYING and txn.stage == 1
    return p, txn


@pytest.mark.parametrize("when", ["before_write", "after_write"])
def test_a_crash_mid_change_is_rolled_back_on_restart(h, when):
    _, txn = _crash_in_stage_2(h, when)
    fresh = h.make()                                             # the executor restarted
    (done,) = fresh.resume_all()
    assert done.state is TxnState.ROLLED_BACK, done.error
    assert not h.sys.data


@pytest.mark.parametrize("when", ["before_write", "after_write"])
def test_a_crash_mid_change_continues_when_configured(h, when, monkeypatch):
    monkeypatch.setattr(engine, "RESUME", "continue")
    _crash_in_stage_2(h, when)
    (done,) = h.make().resume_all()
    assert done.state is TxnState.COMMITTED, done.error
    assert h.spec("Slice", "s1") and h.spec("Group", "g1")
    assert [w for w in h.sys.writes if w[0] == "create"].count(("create", ref("Group", "g1").key())) == 1  # once


def test_a_crash_before_the_first_write_cancels_and_frees_the_lease(h):
    h.seed("Group", "g1", members=1)
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    from TossiANAF_core.change.model import Txn
    txn = Txn(id="TX-CRASHED", plan_id=p.id, state=TxnState.LEASED, created_at=h.t[0])
    h.store.save(txn)
    (done,) = h.make().resume_all()
    assert done.state is TxnState.CANCELLED and not h.sys.writes


def test_waiting_transactions_expire_with_their_plan(h):
    h.seed("Group", "g1", members=1)
    h.sys.secrets["s/k"] = "v"
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE,
                                      patch=[PatchOp("add", "/key", {"secretRef": "s/k"})])])
    assert h.eng.execute(p.id).state is TxnState.AWAITING_APPROVAL
    h.t[0] += engine.PLAN_TTL_S + 1
    (done,) = h.make().resume_all()
    assert done.state is TxnState.CANCELLED


def test_one_transaction_runs_once_at_a_time(h):
    h.seed("Group", "g1", members=1)
    p = h.eng.plan("x", "op", [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])],
                   expectations=[Expectation("svc:ue", "ok", within_s=30, hold_s=20)])
    txn = h.eng.execute(p.id)
    assert txn.state is TxnState.COMMITTED
    h.eng._running.add(txn.id)                                   # as if still running in another thread
    assert h.eng.execute(p.id, resume_txn=txn.id).state is TxnState.COMMITTED   # returns, does not re-run
    h.eng._running.discard(txn.id)


def test_master_gets_records_and_journal_entries(h):
    h.seed("Group", "g1", members=1)
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)],
                            reason="more members")])
    skills = [s for s, _ in h.events]
    assert "change-record" in skills and "change-event" in skills
    j = next(p for s, p in h.events if s == "change-event")
    assert j["by"] == "infra-agent" and j["fault"] and j["args"]["txn"] == txn.id and j["detail"] == "more members"


def test_store_prunes_finished_records(h, monkeypatch):
    h.seed("Group", "g1", members=1)
    _, txn = run(h, [Change(ref("Group", "g1"), Op.UPDATE, patch=[PatchOp("replace", "/members", 2)])])
    import TossiANAF_core.change.store as st
    monkeypatch.setattr(st, "KEEP_S", 0)
    import time as _t
    assert h.store.prune(now=_t.time() + 10) == 1
    with pytest.raises(Exception):
        h.store.txn(txn.id)


# ---- pure helpers ---------------------------------------------------------------------------------------------------
def test_json_pointer_and_patch_semantics():
    doc = {"a": [1, 2], "b": {"c~d": 1, "e/f": 2}}
    resolve.apply_op(doc, PatchOp("add", "/a/1", 9))
    resolve.apply_op(doc, PatchOp("add", "/a/-", 7))
    resolve.apply_op(doc, PatchOp("replace", "/b/c~0d", 5))
    resolve.apply_op(doc, PatchOp("remove", "/b/e~1f"))
    assert doc == {"a": [1, 9, 2, 7], "b": {"c~d": 5}}
    with pytest.raises(KeyError):
        resolve.apply_op(doc, PatchOp("replace", "/b/missing", 1))
    assert resolve.covers("/cells/*", "/cells/0/pci") and not resolve.covers("/cells/*/pci", "/cells/0")
    assert resolve.touches("/cells/*/pci", "/cells/0") and resolve.touches("/a", "/a/b")
    assert resolve.changed_pointers({"a": 1, "b": {"c": 1}}, {"a": 1, "b": {"c": 2}, "d": 1}) == ["/b/c", "/d"]


def test_dependency_edges_follow_the_delete_rule():
    a, b = ref("Slice", "s"), ref("Group", "g")
    d = [Dependency(a.key(), b.key())]
    up = deps.edges([Change(a, Op.UPDATE), Change(b, Op.UPDATE)], d)
    assert up[a.key()] == {b.key()}                              # group first
    rm = deps.edges([Change(a, Op.UPDATE), Change(b, Op.DELETE)], d)
    assert rm[b.key()] == {a.key()}                              # slice lets go first


# ---- adapter conformance (§13.2) ------------------------------------------------------------------------------------
def test_fake_adapter_passes_the_conformance_suite():
    sys_ = FakeSystem()
    sys_.secrets["s/k"] = "RAW-SECRET-123"
    g = ref("Group", "conf")

    def timeout(op):
        sys_.fail[op] = ["transient"]
    case = conformance.Case(
        create=Change(g, Op.CREATE, spec={"name": "conf", "members": 1, "key": {"secretRef": "s/k"}}),
        update=[PatchOp("replace", "/members", 3)], secret_values=["RAW-SECRET-123"],
        bump=lambda r: sys_.bump(r, members=77), inject_timeout=timeout)
    assert conformance.run(lambda: FakeAdapter(T, sys_), [case]) == []


def test_the_base_makes_writes_conditional_even_without_backend_support():
    class NoNative(FakeAdapter):
        def _write_locked(self, ref_, spec, expect_version):     # a backend with no etag / resourceVersion
            row = self.sys.data.get(ref_.key())
            return super()._write_locked(ref_, spec, str(row[1]) if row else "")
    sys_ = FakeSystem()
    case = conformance.Case(create=Change(ref("Group", "nn"), Op.CREATE, spec={"name": "nn", "members": 1}),
                            update=[PatchOp("replace", "/members", 3)], bump=lambda r: sys_.bump(r, members=8))
    assert conformance.run(lambda: NoNative(T, sys_), [case]) == []


def test_conformance_catches_an_adapter_that_breaks_the_contract():
    class Leaky(FakeAdapter):
        def apply(self, change, desired, expect_version, idem_key, dry_run):     # no dry run, no version check
            live = self.read(change.ref)
            return self._guarded_write(change.ref, desired.spec if desired else None, live,
                                       live.version if live else "")
    sys_ = FakeSystem()
    g = ref("Group", "bad")
    case = conformance.Case(create=Change(g, Op.CREATE, spec={"name": "bad", "members": 1}),
                            update=[PatchOp("replace", "/members", 3)])
    out = conformance.run(lambda: Leaky(T, sys_), [case])
    assert any("C1" in f for f in out) and any("C2" in f for f in out) and any("C3" in f for f in out)



def test_a_long_ansible_failure_printed_over_several_lines_is_read():
    from deploy_agent import engine as eng
    out = """TASK [no other IMS here] ****
fatal: [node1]: FAILED! => {
    "assertion": "x",
    "changed": false,
    "msg": "Another IMS holds the IMS ports on this server. An IMS started by hand stops with: tossi-ims-up.sh down"
}

PLAY RECAP ****
make: *** [Makefile:94: tossi-ims-install] Error 2"""
    assert eng._reason(out, 2).startswith("Another IMS holds the IMS ports")
