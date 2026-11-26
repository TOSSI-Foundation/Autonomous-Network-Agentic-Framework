# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What the core runs and whom it serves, as the agents tell an operator who asks (live 2026-11-13: "how many UEs are
connected and how many NFs run" was answered "3 UEs" (registered, all idle: 0 connected) and "10 NFs" (MongoDB counted,
NEF and NWDAF missed))."""
from __future__ import annotations

import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import TossiANAF_core  # noqa: E402
sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=lambda *a, **k: None)
from TossiANAF_core import tools  # noqa: E402
from tossicore_cp_agent import domain  # noqa: E402

LIVE = ["amf", "ausf", "init-net", "kafka-controller", "mongodb", "mongodb-arbiter", "nef", "nrf", "nssf", "nwdaf",
        "pcf", "smf", "sriov-device-plugin", "udm", "udr", "upf"]          # one's core namespace, 2026-11-13


def test_a_workload_named_after_a_3gpp_nf_is_an_nf_and_nothing_else_is():
    assert [w for w in LIVE if tools.nf_type(w)] == ["amf", "ausf", "nef", "nrf", "nssf", "nwdaf", "pcf", "smf", "udm",
                                                     "udr", "upf"]
    assert tools.nf_type("smf-2") == "smf" and tools.nf_type("lmf") == "lmf"
    assert tools.nf_type("upf-adapter") == tools.nf_type("mongodb") == tools.nf_type("webui") == ""


def test_every_nf_the_namespace_runs_is_checked_not_a_fixed_list(monkeypatch):
    monkeypatch.setattr(tools, "workloads", lambda: LIVE)
    got = domain._ready_nfs()
    assert {"nef", "nwdaf"} <= set(got) and "upf" not in got           # the UPF is the UPF agent's
    assert got[:len(domain._BASE_READY)] == domain._BASE_READY           # the checks made before stay first
    monkeypatch.setattr(tools, "workloads", lambda: None)               # the cluster unreadable: the fixed checks
    assert domain._ready_nfs() == domain._BASE_READY


def test_how_many_nfs_run_counts_nfs_only_and_names_what_supports_them():
    ready = {n: True for n in ("amf", "smf", "nrf", "ausf", "udm", "udr", "pcf", "nssf", "nef", "nwdaf", "mongodb")}
    f = domain.core_nfs_fact(ready, {"mongodb": (3, 3)}, (1, 1), LIVE)
    assert f["ok"] is True and f["nfs"] == 11 and f["ready"] == 11
    ev = f["evidence"]
    assert ev.startswith("11 network functions (NFs) running live") and "NEF" in ev and "NWDAF" in ev and "UPF" in ev
    assert "MONGODB" not in ev and "not NFs themselves: init-net, kafka-controller, mongodb (3/3 pods Ready)" in ev
    down = domain.core_nfs_fact({**ready, "nwdaf": False}, {}, (0, 1), LIVE)
    assert down["ok"] is False and "NOT Ready: NWDAF, UPF" in down["evidence"]


def test_how_many_ues_tells_registered_connected_and_idle_apart_and_names_no_one():
    rows = [{"Supi": "imsi-001010100007489", "CmState": "IDLE", "PduSessions": [{"Dnn": "ims"}]},
            {"Supi": "imsi-001010100007488", "CmState": "IDLE", "PduSessions": [{"Dnn": "ims"}]},
            {"Supi": "imsi-001010000000101", "CmState": "CONNECTED", "PduSessions": [{"Dnn": "internet"}]}]
    f = domain.amf_ues_fact(rows)
    assert f["ues"] == 3 and f["connected"] == 1
    assert "registered with the core (the AMF's own UE contexts, RM-REGISTERED): 3" in f["evidence"]
    assert "connected now (CM-CONNECTED): 1; idle" in f["evidence"] and "ims 2, internet 1" in f["evidence"]
    assert "imsi" not in f["evidence"] and "7489" not in f["evidence"]
    silent = domain.amf_ues_fact(None)
    assert silent["ok"] is None and "did not answer" in silent["evidence"]
