# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Semantic-memory scorecard (offline): the same incident is counted, not stored again; rows expire; recall returns
distinct past incidents; the one-off compaction merges the old copies (after a backup); a fix that harmed is never
remembered as worked. Run:  python3 tests/test_semantic_memory.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["TOSSIANAF_MASTER_LEASE"] = "off"
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))

import TossiANAF_core  # noqa: E402

sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=lambda *a, **k: None)
from TossiANAF_core import semantic  # noqa: E402


class FakeMilvus:
    """Enough of MilvusClient for semantic.py: cosine search, equality / `<` filters, delete by id or filter."""
    def __init__(self):
        self.rows, self.next_id = {}, int(time.time() * 1000) << 18

    def _match(self, r, flt):
        for field, op, val in re.findall(r'(\w+) (==|<) ("(?:[^"\\]|\\.)*"|true|false|[\d.]+)', flt or ""):
            v = (val[1:-1].replace('\\"', '"').replace("\\\\", "\\") if val.startswith('"')
                 else val == "true" if val in ("true", "false") else float(val))
            have = r.get(field)
            if op == "==" and have != v:
                return False
            if op == "<" and (have is None or not have < v):
                return False
        return True

    def insert(self, _col, rows):
        for r in rows:
            self.next_id += 1 << 18
            self.rows[self.next_id] = {**r, "id": self.next_id}

    def delete(self, _col, ids=None, filter=None):
        for i in list(self.rows):
            if (ids is not None and i in ids) or (filter and self._match(self.rows[i], filter)):
                del self.rows[i]

    def flush(self, _col):
        pass

    def search(self, _col, data, limit, filter="", output_fields=()):
        hits = [{"id": i, "distance": semantic._cos(data[0], r["vector"]), "entity": r}
                for i, r in self.rows.items() if self._match(r, filter)]
        return [sorted(hits, key=lambda h: -h["distance"])[:limit]]

    def query(self, _col, filter="", limit=0, output_fields=()):
        return [dict(r) for r in self.rows.values()]


VEC = {"A": [1.0, 0.0, 0.0], "A'": [0.999, 0.02, 0.0], "B": [0.0, 1.0, 0.0]}


def fresh():
    semantic.ENABLED = True
    semantic._client = FakeMilvus()
    semantic._pruned["t"] = time.time()                      # no prune unless a test asks for one
    return semantic._client


def remember(ev, resolution="escalated-react", worked=False, fault="upf-datapath-pod-down"):
    semantic.embed = lambda text: VEC[ev]
    semantic.remember_incident("tossicore-upf-agent", fault, {}, [ev], resolution, worked)


def test_the_same_incident_is_counted_not_stored_again():
    c = fresh()
    remember("A")
    first = next(iter(c.rows.values()))["first_seen"]
    remember("A'")                                           # near-identical evidence, same outcome
    remember("A")
    assert len(c.rows) == 1
    row = next(iter(c.rows.values()))
    assert row["seen"] == 3 and row["first_seen"] == first


def test_a_different_outcome_or_different_evidence_is_its_own_incident():
    c = fresh()
    remember("A")
    remember("A", resolution="DIAGNOSIS PROVEN: route via eth0")
    remember("A", worked=True, resolution="autonomous-react")
    remember("B")
    assert len(c.rows) == 4


def test_old_incidents_expire_unresolved_sooner_than_verified_fixes():
    c = fresh()
    now = time.time()
    c.insert("x", [{"vector": VEC["A"], "worked": False, "ts": now - 31 * 86400},
                   {"vector": VEC["A"], "worked": True, "ts": now - 40 * 86400},
                   {"vector": VEC["A"], "worked": True, "ts": now - 181 * 86400},
                   {"vector": VEC["A"], "worked": False, "ts": now - 86400}])
    semantic._pruned["t"] = 0
    semantic._prune(c, now)
    assert sorted((r["worked"], round((now - r["ts"]) / 86400)) for r in c.rows.values()) == [(False, 1), (True, 40)]


def test_recall_returns_distinct_incidents_with_how_often_they_were_seen():
    c = fresh()
    c.insert("x", [{"vector": VEC["A"], "agent": "a", "fault_id": "f", "resolution": "r", "worked": False,
                    "text": "t", "seen": 7, "ts": time.time()}] * 1)
    c.insert("x", [{"vector": VEC["A'"], "agent": "a", "fault_id": "f", "resolution": "r", "worked": False,
                    "text": "t", "ts": time.time()}])                         # an old copy of the same incident
    semantic.embed = lambda text: VEC["A"]
    out = semantic.recall_similar("q", k=3)
    assert len(out) == 1 and out[0]["seen"] == 7


def test_compaction_merges_the_old_copies_after_a_backup():
    c = fresh()
    for v in ("A", "A'", "A", "A'", "A"):                    # stored before dedup: no ts, no seen
        c.insert("x", [{"vector": VEC[v], "agent": "a", "fault_id": "f", "resolution": "r", "worked": False, "text": "t"}])
    c.insert("x", [{"vector": VEC["B"], "agent": "a", "fault_id": "f", "resolution": "r", "worked": False, "text": "u"}])
    assert semantic.compact(dry_run=True) == {"rows": 6, "after": 2, "removed": 4, "groups": 1}
    assert len(c.rows) == 6                                   # a dry run changes nothing
    assert "error" in semantic.compact(dry_run=False)         # no backup path, no change
    path = os.path.join(tempfile.mkdtemp(), "backup.jsonl")
    out = semantic.compact(dry_run=False, backup_path=path)
    assert out["after"] == 2 and len(open(path).read().splitlines()) == 6
    rows = sorted(c.rows.values(), key=lambda r: -r["seen"])
    assert [r["seen"] for r in rows] == [5, 1] and all("ts" in r and "first_seen" in r for r in rows)
    assert json.loads(open(path).readline())["vector"]        # the backup holds the vectors (restorable)
    assert semantic.restore_backup(path)["restored"] == 6 and len(c.rows) == 6            # ...and restores exactly


def test_a_fix_that_harmed_is_never_remembered_as_worked():
    from TossiANAF_core import remediation
    stored = []
    saved = (remediation._learn_fix, remediation.memory, remediation.semantic)
    remediation._learn_fix = lambda *a, **k: "bess-core-routes broke"
    remediation.memory = SimpleNamespace(signature_key=lambda *a: "k",
                                         remember=lambda *a, **k: stored.append(("memory", k.get("worked"))))
    remediation.semantic = SimpleNamespace(remember_incident=lambda agent, fid, alarm, ev, res, worked:
                                           stored.append(("semantic", worked, res)))
    try:
        ctx = SimpleNamespace(fault_id="f", evidence=["e"], alarm={})
        harm = remediation._record_outcome(ctx, SimpleNamespace(name="infra-agent"), [])
    finally:
        remediation._learn_fix, remediation.memory, remediation.semantic = saved
    assert harm and stored[0] == ("memory", False) and stored[1][1] is False and stored[1][2].startswith("harmed:")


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
