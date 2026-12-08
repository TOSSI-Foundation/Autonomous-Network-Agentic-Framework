# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The master follows the NMS's list of servers; it never empties its registry before the NMS imported (2026-12-06)."""
from master_agent import servers_api, servers_sync


def _fresh(monkeypatch, start):
    reg = dict(start)
    monkeypatch.setattr(servers_api, "_reg", lambda: reg)
    monkeypatch.setattr(servers_api, "_is_self", lambda rec: rec.get("address") == "192.168.1.111")
    return reg


def test_the_registry_follows_the_nms(monkeypatch):
    reg = _fresh(monkeypatch, {"192-168-1-113": {"address": "192.168.1.113", "user": "three", "port": 22, "connected_at": 5.0},
                               "old": {"address": "10.0.0.9", "user": "x", "port": 22},
                               "192-168-1-111": {"address": "192.168.1.111", "user": "", "port": 22}})
    nms = {"servers": [{"name": "192-168-1-113", "address": "192.168.1.113", "user": "three", "port": 22,
                        "watch_stacks": ["ocudu"], "connected": True},
                       {"name": "192-168-1-114", "address": "192.168.1.114", "user": "four", "port": 22, "connected": True},
                       {"name": "Bad Name", "address": "x", "user": "y"}], "imported": False}
    done = servers_sync.apply(nms)
    assert done == {"added": ["192-168-1-114"], "updated": ["192-168-1-113"], "removed": []}
    assert reg["192-168-1-114"]["connected_at"] and reg["192-168-1-113"]["watch_stacks"] == ["ocudu"]
    assert "old" in reg                                    # not imported yet: nothing removed
    done = servers_sync.apply({**nms, "imported": True})
    assert done["removed"] == ["old"] and "192-168-1-111" in reg   # the TossiANAF host itself stays
    assert servers_sync.apply({**nms, "imported": True}) == {"added": [], "updated": [], "removed": []}


def test_without_the_nms_nothing_changes(monkeypatch):
    monkeypatch.setattr(servers_sync, "NMS_URL", "")
    assert servers_sync.fetch() is None
