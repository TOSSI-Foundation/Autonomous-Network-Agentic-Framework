# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Rollback scorecard (offline): a change that harms the stack is put back from the undo it recorded (its backup), newest
first, through the same gate as any change; restarts are named as not reversible; the master hears the outcome.
Run:  python3 tests/test_rollback.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

import TossiANAF_core  # noqa: E402

_EVENTS: list = []
_stub = SimpleNamespace(call=lambda agent, skill, params, timeout_s=0: _EVENTS.append((agent, skill, params)) or {"ok": True})
sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = _stub     # the A2A-T wire is not under test

from TossiANAF_core import config, remediation, scaleops  # noqa: E402
from TossiANAF_core.model import ActionResult, Diagnosis  # noqa: E402
from infra_agent import domain as infra  # noqa: E402

config.report_action = lambda *a, **k: None


def _diag():
    return Diagnosis(fault_id="upf-route-to-gnb", alarm="", confidence=0.95, evidence=["x"], root_cause="route via eth0")


def _domain(restored: list):
    def restore(a, authz, dry):
        restored.append(a)
        return ActionResult(True, f"restored {a['backup']}")
    return SimpleNamespace(name="infra-agent", extra_primitives={"restore-upf-backup": restore})


def test_a_harmful_change_is_put_back_and_a_restart_is_named_irreversible():
    _EVENTS.clear()
    restored: list = []
    remediation._harm = lambda fid, dom, steps: ""                       # harm gone after the rollback
    trail = [{"action": {"tool": "set-upf-route", "args": {"dst": "192.168.1.119/32", "dev": "access"}}, "ok": True,
              "undo": {"action": "restore-upf-backup", "args": {"backup": "upf-route-backup-1.json"}}},
             {"action": {"tool": "restart-upf-container", "args": {"container": "routectl"}}, "ok": True},
             {"action": {"tool": "kubectl", "args": {"args": ["get", "pods"]}}, "ok": True}]   # a read: ignored
    out = remediation._rollback(_diag(), _domain(restored), trail, "bess-core-routes broke")
    assert restored == [{"backup": "upf-route-backup-1.json"}]
    assert out["irreversible"] == ["restart-upf-container"] and not out["harm_after"]
    assert "harm cleared" in out["summary"] and "not reversible" in out["summary"]
    agent, skill, params = _EVENTS[-1]
    assert skill == "incident-event" and params["kind"] == "rollback" and params["resolved"] is True


def test_runbook_steps_roll_back_too_and_an_unfixed_harm_is_reported():
    _EVENTS.clear()
    restored: list = []
    remediation._harm = lambda fid, dom, steps: "bess-core-routes still broken"
    steps = [{"action": "set-upf-config", "args": {"key": "measure_flow", "value": False}, "ok": True,
              "undo": {"action": "restore-upf-backup", "args": {"backup": "upf-configmap-backup-2.json"}}}]
    out = remediation._rollback(_diag(), _domain(restored), steps, "bess-core-routes broke")
    assert restored == [{"backup": "upf-configmap-backup-2.json"}]
    assert "still present" in out["summary"] and _EVENTS[-1][2]["resolved"] is False


def test_the_undo_of_the_agents_own_data_write_runs_without_a_card():
    """A tentative fix that did not clear its fault is put back at once — the gateway must not turn that undo into
    an approval card (live 2026-09-30: restore-data-backup is needs_approval, so the rollback would have stalled)."""
    from TossiANAF_core import toolgateway
    seen: list = []
    real = toolgateway.check
    def gate(**kw):
        seen.append(kw["attrs"])
        ok = not kw["attrs"].get("needs_approval")
        return SimpleNamespace(allowed=ok, decision="allow" if ok else "propose", reason="needs approval")
    toolgateway.check = gate
    remediation._harm = lambda fid, dom, steps: ""
    restored: list = []
    dom = SimpleNamespace(name="infra-agent", extra_primitives={
        "restore-data-backup": lambda a, authz, dry: restored.append(a) or ActionResult(True, "restored")})
    try:
        trail = [{"action": {"tool": "reset-smf-ip-allocator", "args": {}}, "ok": True,
                  "undo": {"action": "restore-data-backup", "args": {"backup": "smfcount-backup-1.json"}}}]
        out = remediation._rollback(_diag(), dom, trail, "a tentative fix that did not clear its fault")
        assert restored == [{"backup": "smfcount-backup-1.json"}] and "all ok" in out["summary"]
        assert seen and seen[-1]["needs_approval"] is False
        # outside a rollback the same action still needs the operator
        ok, why = remediation._apply_action({"tool": "restore-data-backup", "args": {"backup": "x.json"}},
                                            _diag(), dom, dom.extra_primitives, False)
        assert not ok and "propose" in why and restored == [{"backup": "smfcount-backup-1.json"}]
    finally:
        toolgateway.check = real


def test_the_undo_of_a_change_reaches_the_caller():
    dom = SimpleNamespace(name="infra-agent", extra_primitives={})
    prims = {"set-upf-route": lambda a, authz, dry: ActionResult(
        True, "ok", undo={"action": "restore-upf-backup", "args": {"backup": "upf-route-backup-3.json"}})}
    meta: dict = {}
    ok, _ = remediation._apply_action({"tool": "set-upf-route", "args": {"dst": "10.0.0.1/32", "dev": "access"}},
                                      _diag(), dom, prims, False, out=meta)
    assert ok and meta["undo"]["args"]["backup"] == "upf-route-backup-3.json"


def test_restore_only_takes_this_agents_upf_backups():
    for bad in ("../../etc/passwd", "amf-ue-context-backup-1.json", "upf-route-backup-x.json", ""):
        r = infra._restore_upf_backup({"backup": bad}, True, False)
        assert not r.ok, bad


def test_a_route_is_put_back_exactly_or_removed_when_there_was_none():
    ran: list = []
    state = {"now": ""}

    def node_exec(cmd):
        ran.append(cmd)
        if " ip route show " in cmd:
            return state["now"]
        return ""
    infra.node_tools.node_exec = node_exec
    infra._upf_netns_pid = lambda: "123"
    d = os.path.dirname(config.MEMORY_PATH)
    with open(os.path.join(d, "upf-route-backup-10.json"), "w") as fh:
        json.dump({"dst": "192.168.1.119/32", "old": "", "new": "ip route replace ..."}, fh)
    r = infra._restore_upf_backup({"backup": "upf-route-backup-10.json"}, True, False)
    assert r.ok and any(c.endswith("ip route del 192.168.1.119/32") for c in ran)
    old = "192.168.1.119 via 192.168.252.1 dev access"
    with open(os.path.join(d, "upf-route-backup-11.json"), "w") as fh:
        json.dump({"dst": "192.168.1.119/32", "old": old, "new": "..."}, fh)
    ran.clear(); state["now"] = old
    r = infra._restore_upf_backup({"backup": "upf-route-backup-11.json"}, True, False)
    assert r.ok and any(c.endswith(f"ip route replace {old}") for c in ran)
    state["now"] = "192.168.1.119 via 10.0.0.1 dev eth0"                  # something else holds it: not restored
    assert not infra._restore_upf_backup({"backup": "upf-route-backup-11.json"}, True, False).ok


def test_a_scale_records_the_opposite_scale_as_its_undo():
    from TossiANAF_core import taskt
    taskt.available = lambda: False                                      # raw typed args (no SDK here)
    scaleops.scale_out_upf = lambda dry: ActionResult(True, "upf-1 up")
    r = scaleops.scale_nf({"nf": "upf", "action": "out", "count": 1}, True, False)
    assert r.undo == {"action": "scale-nf", "args": {"nf": "upf", "action": "in", "count": 1}}


class _FakeCol:
    def __init__(self, docs=()):
        self.docs = {d["_id"]: dict(d) for d in docs}

    def find_one(self, flt, proj=None):
        return self.docs.get(flt.get("_id"))

    def insert_many(self, docs, ordered=True):
        for d in docs:
            self.docs[d["_id"]] = dict(d)

    def replace_one(self, flt, doc):
        self.docs[flt["_id"]] = dict(doc)

    def update_one(self, flt, upd):
        self.docs.setdefault(flt["_id"], {"_id": flt["_id"]}).update(upd["$set"])


class _FakeMongo:
    cols: dict = {}

    def __init__(self, *a, **k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *e):
        return False

    def __getitem__(self, db):
        return _FakeDB(db)


class _FakeDB:
    def __init__(self, db):
        self.db = db

    def __getitem__(self, coll):
        return _FakeMongo.cols.setdefault((self.db, coll), _FakeCol())


def _bson():
    try:
        import bson.json_util  # noqa: F401
        import pymongo
        pymongo.MongoClient = _FakeMongo
        return True
    except ImportError:
        print("  (skipped: pymongo/bson not installed here — the agent image has them)")
        return False


def test_a_data_write_backup_keeps_types_and_is_restored_exactly():
    if not _bson():
        return
    import datetime
    from bson import ObjectId
    oid, when = ObjectId(), datetime.datetime(2026, 9, 26, 9, 31, tzinfo=datetime.timezone.utc)
    doc = {"_id": oid, "supi": "imsi-001010100007488", "updated": when}
    path = infra._data_backup("amf-ue-context", {"db": "old_amf", "coll": "amf.data.amfState", "docs": [doc]})
    assert infra._data_undo(path) == {"action": "restore-data-backup", "args": {"backup": os.path.basename(path)}}
    _FakeMongo.cols.clear()
    r = infra._restore_data_backup({"backup": os.path.basename(path)}, True, False)
    back = _FakeMongo.cols[("old_amf", "amf.data.amfState")].docs[oid]
    assert r.ok and isinstance(back["_id"], ObjectId) and isinstance(back["updated"], datetime.datetime)
    assert back["updated"].replace(tzinfo=datetime.timezone.utc) == when    # real types, not text (UTC, as pymongo)
    r2 = infra._restore_data_backup({"backup": os.path.basename(path)}, True, False)
    assert r2.ok and "0 re-inserted" in r2.detail                                        # never over a record again


def test_old_text_backups_and_foreign_files_are_never_restored():
    if not _bson():
        return
    d = os.path.dirname(config.MEMORY_PATH)
    with open(os.path.join(d, "nrf-profiles-backup-5.json"), "w") as fh:
        json.dump([{"_id": "650f...", "nfType": "AUSF"}], fh)                              # the old default=str form
    r = infra._restore_data_backup({"backup": "nrf-profiles-backup-5.json"}, True, False)
    assert not r.ok and "wrong types" in r.detail
    for bad in ("../skillhub.db", "upf-route-backup-1.json", "nrf-profiles-backup-x.json"):
        assert not infra._restore_data_backup({"backup": bad}, True, False).ok, bad


def test_undoing_a_data_write_needs_the_operator():
    from TossiANAF_core import toolbox
    assert toolbox.entry("restore-data-backup").get("needs_approval") is True
    assert not toolbox.entry("restore-upf-backup").get("needs_approval")                  # route/config: L4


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


def test_set_upf_route_works_on_an_eupf_without_routectl():
    # Q41/Q180 (live 2026-11-30, an eUPF core): no bessd in upf-0; the eupf container is found and the route set in its
    # network namespace; the eUPF reads the kernel table, so the result is the route itself (no routectl wait)
    ran: list = []

    def crictl(args):
        if "--name '^bessd$'" in args:
            return ""
        if "--name '^eupf$'" in args:
            return "cid-eupf"
        return "4242" if args.startswith("inspect") else ""

    def node_exec(cmd):
        ran.append(cmd)
        if "addr show dev access" in cmd:
            return "3: access    inet 192.168.252.3/24 brd 192.168.252.255 scope global access"
        if "route show dev access" in cmd:
            return "172.20.0.0/16 via 192.168.252.1 dev access"
        if "route get" in cmd:
            return "192.168.1.113 via 192.168.252.1 dev access src 192.168.252.3"
        return ""
    infra.node_tools.crictl = crictl
    infra.node_tools.node_exec = node_exec
    r = infra._set_upf_route({"dst": "192.168.1.113", "dev": "access"}, True, False)
    assert r.ok, r.detail
    assert any(c.startswith("nsenter -t 4242 -n ip route replace 192.168.1.113/32 via 192.168.252.1 dev access") for c in ran)
    assert "eUPF" in r.detail
