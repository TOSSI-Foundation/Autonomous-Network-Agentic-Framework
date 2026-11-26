# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The agents' vector memory on SQLite (operator decision 2026-10-28: TEI + SQLite, no Milvus): the Milvus-client subset
semantic.py and skillrag.py use, with Milvus filter expressions, on one shared file."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import vecstore  # noqa: E402


def test_insert_search_query_delete_with_milvus_filters(tmp_path):
    c = vecstore.Client(str(tmp_path / "v.db"))
    c.create_collection("inc", dimension=3)
    assert c.has_collection("inc") and not c.has_collection("other")
    c.insert("inc", [{"vector": [1, 0, 0], "agent": "infra", "fault_id": "ue-mss", "worked": True, "ts": 100.0},
                     {"vector": [0.9, 0.1, 0], "agent": "infra", "fault_id": "n3-route", "worked": False, "ts": 200.0},
                     {"vector": [0, 1, 0], "agent": "cp", "fault_id": "sbi:udm", "worked": True, "ts": 300.0}])
    hit = c.search("inc", data=[[1, 0, 0]], limit=2, filter="worked == true", output_fields=["fault_id"])[0]
    assert [h["entity"]["fault_id"] for h in hit] == ["ue-mss", "sbi:udm"] and hit[0]["distance"] > 0.99
    assert {r["fault_id"] for r in c.query("inc", filter='agent == "infra" and ts < 250')} == {"ue-mss", "n3-route"}
    assert len(c.query("inc", filter='fault_id in ["ue-mss", "sbi:udm"]')) == 2
    assert c.delete("inc", filter="worked == false and ts < 1e9")["delete_count"] == 1
    assert c.count("inc") == 2
    first = c.query("inc", filter="id > 0")[0]["id"]
    c.delete("inc", ids=[first])
    assert c.count("inc") == 1


def test_an_unsafe_filter_is_refused(tmp_path):
    c = vecstore.Client(str(tmp_path / "v.db"))
    c.create_collection("inc")
    for bad in ('__import__("os").system("id")', "open('/etc/passwd')", "a.b == 1"):
        try:
            c.query("inc", filter=bad)
        except ValueError:
            continue
        raise AssertionError(f"filter accepted: {bad}")


def test_semantic_memory_uses_the_sqlite_store(tmp_path, monkeypatch):
    from TossiANAF_core import semantic
    monkeypatch.setattr(vecstore, "_CLIENT", {"c": vecstore.Client(str(tmp_path / "v.db"))})
    monkeypatch.setattr(semantic, "_client", None)
    monkeypatch.setattr(semantic, "_client_tried", False)
    monkeypatch.setattr(semantic, "embed", lambda text: [1.0] + [0.0] * (semantic.DIM - 1))
    semantic.remember_incident("infra-agent", "ue-mss:172.250.0.0/16", {"summary": "1504 > 1500"},
                               ["UE MTU 1460 + 44"], "set-tcp-mss-clamp", True)
    got = semantic.recall_similar("speed test stalls, MSS", k=2)
    assert got and got[0]["fault_id"] == "ue-mss:172.250.0.0/16"
