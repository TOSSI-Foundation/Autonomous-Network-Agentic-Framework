# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""An SMF session record the AMF has replaced is stale: nothing re-registers the phone for it (live 12-11, three:
after a power cut the SMF store kept address .34 active; the phone re-attached with a new context; the agents
re-registered it every few minutes and knocked its working session off each time)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import service_truth  # noqa: E402

OLD = {"imsi": "001010100007487", "pdu": 1, "ip": "172.250.0.34", "ref": "urn:uuid:ac6f2910"}


def ue(pdus):
    return {"ue:001010100007487": {"id": "ue:001010100007487", "status": "ok", "attach": "attached", "amf_pdus": pdus}}


class StaleAmfSession(unittest.TestCase):
    def test_a_record_the_amf_replaced_is_stale(self):
        s = service_truth.annotate_sessions([OLD], ue({"1": "urn:uuid:db52eddf"}))[0]
        self.assertEqual(s["replaced_in_amf"], "urn:uuid:db52eddf")
        self.assertIn("left over", service_truth.stale_reason(s))

    def test_the_store_writes_the_pdu_id_as_a_decimal(self):
        s = service_truth.annotate_sessions([{**OLD, "pdu": 1.0}], ue({"1": "urn:uuid:db52eddf"}))[0]
        self.assertEqual(s.get("replaced_in_amf"), "urn:uuid:db52eddf")

    def test_the_amf_ref_on_the_record_works_without_the_ue_fact(self):
        s = service_truth.annotate_sessions([{**OLD, "pdu": 1.0, "amf_ref": "urn:uuid:db52eddf"}], {})[0]
        self.assertEqual(s.get("replaced_in_amf"), "urn:uuid:db52eddf")
        live = service_truth.annotate_sessions([{**OLD, "amf_ref": OLD["ref"]}], {})[0]
        self.assertEqual(service_truth.stale_reason(live), "")

    def test_attached_without_this_session_is_left_over(self):
        s = service_truth.annotate_sessions([{**OLD, "amf_refs": []}], {})[0]
        self.assertIn("does not hold this session", service_truth.stale_reason(s))
        live = service_truth.annotate_sessions([{**OLD, "amf_refs": [OLD["ref"]]}], {})[0]
        self.assertEqual(service_truth.stale_reason(live), "")
        unknown = service_truth.annotate_sessions([dict(OLD)], {})[0]        # the AMF not asked: judged as before
        self.assertEqual(service_truth.stale_reason(unknown), "")

    def test_the_session_the_amf_holds_is_live(self):
        s = service_truth.annotate_sessions([OLD], ue({"1": "urn:uuid:ac6f2910"}))[0]
        self.assertNotIn("replaced_in_amf", s)
        self.assertEqual(service_truth.stale_reason(s), "")

    def test_another_pdu_id_or_no_answer_proves_nothing(self):
        for pdus in ({"2": "urn:uuid:db52eddf"}, {}):
            s = service_truth.annotate_sessions([OLD], ue(pdus))[0]
            self.assertEqual(service_truth.stale_reason(s), "")

    def test_a_record_without_its_ref_is_judged_as_before(self):
        s = service_truth.annotate_sessions([{**OLD, "ref": None}], ue({"1": "urn:uuid:db52eddf"}))[0]
        self.assertEqual(service_truth.stale_reason(s), "")


if __name__ == "__main__":
    unittest.main()
