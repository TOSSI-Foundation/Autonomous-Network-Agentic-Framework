# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""A UE with a session in the SMF's store is served, whatever the SMF log calls its SIM (live 12-12, three: the log
hides the SIM, every service read "no PDU session", and every verified fix was refused learning)."""
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import service_truth  # noqa: E402
from master_agent import incidents  # noqa: E402


def facts(store_imsi="001019000000001", pdu_id="pdu:<redacted>"):
    now = time.time()
    return [{"id": "ue:001019000000001", "status": "ok"},
            {"id": pdu_id, "status": "ok"},
            {"id": "smf-sessions", "status": "ok", "list": [{"imsi": store_imsi, "pdu": 1.0, "ip": "172.250.0.3"}]},
            {"id": "bess-uplink:172.250.0.3", "status": "ok", "collected_at": now},
            {"id": "bess-downlink:172.250.0.3", "status": "ok", "collected_at": now}]


class ServingStore(unittest.TestCase):
    def test_a_session_in_the_store_is_a_pdu_session(self):
        ok, why = service_truth.serving(facts())
        self.assertTrue(ok, why)

    def test_no_session_anywhere_is_still_no_pdu_session(self):
        ok, why = service_truth.serving(facts(store_imsi="001010100007487"))
        self.assertFalse(ok)
        self.assertIn("no PDU session", why)


class TimelinePerOccurrence(unittest.TestCase):
    def test_each_occurrence_shows_its_detected(self):
        ev = [{"ts": 1, "kind": "detected", "agent": "infra-agent", "detail": "f — a", "method": "causal-measured"},
              {"ts": 2, "kind": "resolved", "agent": "master", "detail": "x"},
              {"ts": 3, "kind": "reopened", "agent": "master", "detail": "again"},
              {"ts": 4, "kind": "detected", "agent": "infra-agent", "detail": "f — b", "method": "causal-measured"}]
        rows = incidents._timeline({"events": ev, "past": [{"closed": 2}]})
        self.assertEqual(sum(1 for r in rows if r.get("title") == "Diagnosed"), 2)


if __name__ == "__main__":
    unittest.main()
