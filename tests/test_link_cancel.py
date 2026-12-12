# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""A running RAN link job can be stopped, and what holds a deploy back says what runs (live 12-12, three: "Connect UE
sim" waited on a UE that could get no data, every core deploy was refused, and there was no way to stop it)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from deploy_agent import ranlink  # noqa: E402


def linker():
    return ranlink.Linker(lambda: [], lambda t: {}, None, None, sleep=lambda s: None)


class LinkCancel(unittest.TestCase):
    def test_a_stop_ends_the_job_at_its_next_pause(self):
        lk = linker()
        lk.job = {"id": "ues->core", "state": "running", "lines": [], "started": 0}
        self.assertEqual(lk.cancel("stop")[0], 200)
        with self.assertRaises(ranlink.Cancelled):
            lk.sleep(10)
        lk._ended(ranlink.Cancelled("stopped by the operator"))
        self.assertEqual(lk.job["state"], "cancelled")
        self.assertIn("stopped by the operator", lk.job["lines"][-1])

    def test_a_stop_needs_its_word_and_a_running_job(self):
        lk = linker()
        self.assertEqual(lk.cancel("stop")[0], 409)
        lk.job = {"id": "x", "state": "running", "lines": [], "started": 0}
        self.assertEqual(lk.cancel("yes")[0], 400)
        lk.sleep(1)                                    # not stopped: a pause passes

    def test_the_job_runs_through_its_pauses(self):
        lk = linker()
        lk.job = {"id": "x", "state": "running", "lines": [], "started": 0}

        def apply(offer, say):
            lk.sleep(5)
            say("5. is a simulated UE served by TossiCore? (up to 3 minutes)")
            lk._stop = True
            lk.sleep(10)
        lk.apply = apply
        lk._run("x")
        self.assertEqual(lk.job["state"], "cancelled")

    def test_the_block_says_what_runs(self):
        lk = linker()
        lk.job = {"id": "ues->tossicore", "state": "running", "started": 0,
                  "lines": ["07:20:01 5. is a simulated UE served by TossiCore? (up to 3 minutes)"]}
        note = lk.busy_note()
        self.assertIn("ues->tossicore", note)
        self.assertIn("now: 5. is a simulated UE served", note)
        lk.job["state"] = "failed"
        self.assertEqual(lk.busy_note(), "")


if __name__ == "__main__":
    unittest.main()
