# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""Log timestamps in the node's time zone are read as UTC (live 12-11, three, a node set to India time: every log
line was skipped, the agents read nothing from any core NF)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import livelog, tools  # noqa: E402

IST = ("2026-12-11T17:04:56.664947172+05:30 2026-12-11 11:34:56.664  PCF    NRF-REG   ERROR  Registration with the NRF "
       "failed, retrying  error=\"Put https://nrf:29511/nnrf-nfm/v1/nf-instances/x: connection refused\"")


class UtcStamps(unittest.TestCase):
    def test_an_india_time_stamp_becomes_utc(self):
        self.assertTrue(tools.utc_stamps(IST).startswith("2026-12-11T11:34:56.664947172Z 2026-12-11 11:34:56.664  PCF"))

    def test_a_negative_offset_and_a_day_change(self):
        self.assertEqual(tools.utc_stamps("2026-12-11T22:30:00-05:00 x"), "2026-12-12T03:30:00Z x")

    def test_utc_and_plain_lines_stay_as_they_are(self):
        txt = "2026-12-11T11:34:56.66Z a\nno stamp here 12:00+05:30\n"
        self.assertEqual(tools.utc_stamps(txt), txt)

    def test_every_line_is_rewritten(self):
        out = tools.utc_stamps("2026-12-11T05:30:00+05:30 a\n2026-12-11T05:30:01+05:30 b")
        self.assertEqual(out, "2026-12-11T00:00:00Z a\n2026-12-11T00:00:01Z b")

    def test_the_live_log_reader_now_reads_the_line(self):
        self.assertIsNone(livelog._RT.match(IST))
        self.assertIsNotNone(livelog._RT.match(tools.log_text(IST)))
        self.assertEqual(livelog.epoch(livelog._RT.match(tools.log_text(IST)).group(1)),
                         livelog.epoch("2026-12-11T11:34:56.664947Z"))

    def test_nrf_registration_fact_fails_on_an_india_time_node(self):
        from tossicore_cp_agent import live
        src = livelog.Source("pcf", lambda: "pcf-0")
        handle = live._with_nrf_reg(None)
        m = livelog._RT.match(tools.log_text(IST))
        handle(src, livelog.epoch(m.group(1)), m.group(2))
        f = next(x for x in live.nrf_register_facts({"pcf": src}) if x["id"] == "nrf-register:PCF")
        self.assertEqual(f["status"], "fail")


if __name__ == "__main__":
    unittest.main()
