# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Log-based checks never call a fault from a missing log line (live 12-11, three: "BESS has no access route to gNB N3
(access routes: [])" while 3.8 M downlink packets went to the gNB; "NO PFCP connection" while the UE was online)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from master_agent import judge  # noqa: E402


def _m(routes, exits):
    return {"gnb-n2": {"status": "ok"}, "smf-sessions": {"status": "ok", "sessions": 1},
            "gnb-n3": {"addrs": ["192.168.252.1"]},
            "bess-access-routes": {"status": "ok", "routes": routes, **({"exits": exits} if exits else {})}}


def test_an_empty_log_list_with_a_live_table_is_unknown_not_no_route():
    f = judge._route_to_gnb(_m([], ["accessDstMAC6CB31120F538"]))[0]
    assert f["ok"] is None and "not readable" in f["evidence"]


def test_a_list_that_misses_the_gnb_is_still_a_failure():
    f = judge._route_to_gnb(_m(["10.0.0.0/24"], None))[0]
    assert f["ok"] is False and f["missing"] == ["192.168.252.1"]


def test_a_covering_list_is_ok():
    assert judge._route_to_gnb(_m(["192.168.252.0/24"], None))[0]["ok"] is True
