# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The AMF's answer about one phone: a valid list without it is "not attached" (live 12-12, three: the AMF answered []
for a SIM it did not hold; read as unknown, a power-cut leftover of that SIM was repaired for hours)."""
import io
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from tossicore_cp_agent import live  # noqa: E402


def answer(body):
    class R(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False
    return lambda *a, **k: R(json.dumps(body).encode())


class AmfContextAnswer(unittest.TestCase):
    def test_an_empty_list_is_not_attached(self):
        with mock.patch("urllib.request.urlopen", answer([])):
            self.assertEqual(live._amf_context("001010100007487"), "detached")

    def test_null_is_not_attached(self):            # what the TossiCore AMF answers for a SIM it does not hold
        with mock.patch("urllib.request.urlopen", answer(None)):
            self.assertEqual(live._amf_context("001010100007487"), "detached")

    def test_the_phone_in_the_list_is_attached_with_its_sessions(self):
        rows = [{"Supi": "imsi-001019000000001", "PduSessions": [{"PduSessionId": "1", "SmContextRef": "urn:uuid:e6"}]}]
        with mock.patch("urllib.request.urlopen", answer(rows)):
            self.assertEqual(live._amf_context("001019000000001"), "attached")
        self.assertEqual(live._AMF_PDUS["001019000000001"], {"1": "urn:uuid:e6"})

    def test_a_strange_answer_is_unknown(self):
        with mock.patch("urllib.request.urlopen", answer({"x": 1})):
            self.assertEqual(live._amf_context("001010100007487"), "unknown")


if __name__ == "__main__":
    unittest.main()
