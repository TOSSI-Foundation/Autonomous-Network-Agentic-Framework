# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Service-level truth and the known-good stack record (operator 2026-10-21: "does TossiANAF save our current stack env after
seeing internet working? ... at one time our stack had these things and it worked").
"""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))

from master_agent import known_good as kg  # noqa: E402
from TossiANAF_core import service_truth as st  # noqa: E402

SERVING = [{"id": "ue:001010100007488", "status": "ok"}, {"id": "pdu:001010100007488", "status": "ok"},
           {"id": "hop:uplink-on-wire", "status": "ok"}, {"id": "hop:downlink-to-gnb", "status": "ok"},
           {"id": "du-ofh:1", "status": "fail"}, {"id": "config-change:ocudu-du", "status": "fail"},
           {"id": "ue:001010100007489", "status": "fail"}]


def test_the_service_is_a_served_ue_not_every_check_green():
    ok, ev = st.serving(SERVING)
    assert ok and "001010100007488" in ev                       # 7489 rejected, du-ofh late: still delivered
    st._DATA_SEEN.clear()                                        # never served before: no idle hold
    assert st.serving([f for f in SERVING if not f["id"].startswith("hop:downlink")]) == (False, "no downlink back to the gNB")
    assert st.serving([f for f in SERVING if not f["id"].startswith("pdu:")])[0] is False
    assert st.is_user_level("ue:1") and not st.is_user_level("du-ofh:1") and not st.is_user_level("config-change:x")


def _state(mac):
    return {"three": {"releases": [{"name": "ocudu", "chart": "ocudu-split-0.1.0", "revision": "17",
                                    "values_digest": "abc"}],
                      "vfs": [{"pf": "enp175s0f1", "vfs": [{"mac": mac, "vlan": 564, "driver": "vfio-pci"}]}],
                      "ptp": [{"cmd": "ptp4l -i enp175s0f1"}]},
            "five": {"releases": [{"name": "tossi-core", "chart": "core-chart-4.1.3", "revision": "3", "values_digest": "d"}]}}


def test_a_stack_that_serves_long_enough_is_recorded_and_each_combination_is_its_own():
    kg._store().clear()
    kg._NOW.update(serving=False, since=None, recorded_at=0)
    t = 1_000_000.0
    calls = []

    def collect(mac="00:11:22:33:44:55"):
        calls.append(mac)
        return _state(mac)
    assert kg.observe(SERVING, collect, now=t)["serving"] and not calls          # serving, not yet long enough
    kg.observe(SERVING, collect, now=t + kg.KNOWN_GOOD_AFTER_S + 1)
    for th in __import__("threading").enumerate():
        if th.name == "known-good":
            th.join(5)
    rows = kg.listing()
    assert len(rows) == 1 and rows[0]["times"] == 1 and rows[0]["servers"]["three"]["vfs"][0][1] == ["00:11:22:33:44:55"]
    assert kg.fingerprint(_state("00:11:22:33:44:55")) != kg.fingerprint(_state("00:11:22:33:44:33"))
    assert kg.observe([f for f in SERVING if not f["id"].startswith("ue:")], collect, now=t + 999)["serving"] is False


def test_an_idle_ue_with_its_session_is_still_served_until_a_hop_fails():
    """Live 2026-10-21: the phone idled 12 s, the data hops read 'unknown' and the portal said 'F1 / registration
    failing' while the phone was fine; 5 min of continuous service never added up to a known-good record."""
    st._DATA_SEEN.clear()
    t = 2_000_000.0
    assert st.serving(SERVING, now=t)[0]
    idle = [f if not f["id"].startswith("hop:") else {**f, "status": "unknown"} for f in SERVING]
    ok, ev = st.serving(idle, now=t + 120)
    assert ok and "idle now" in ev
    assert st.serving(idle, now=t + st.IDLE_HOLD_S + 1)[0] is False             # too long without data
    broken = [f if f["id"] != "hop:downlink-to-gnb" else {**f, "status": "fail"} for f in idle]
    ok, ev = st.serving(broken, now=t + 60)
    assert ok is False and "hop:downlink-to-gnb" in ev and "broken" in ev
