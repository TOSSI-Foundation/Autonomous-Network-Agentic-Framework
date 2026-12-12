# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""A repair that changed nothing is not a failed fix: retried soon, not after the long back-off (live 12-12, three: no
repair slot, nothing ran, and a measured one-command repair waited 29 minutes as "its last fix did not clear it")."""
import os
import sys
import time
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import remediation  # noqa: E402


class BackoffNotRun(unittest.TestCase):
    def setUp(self):
        self.dg = types.SimpleNamespace(BACKOFF={}, BACKOFF_S=1800)

    def test_nothing_ran_is_a_short_retry(self):
        remediation._set_backoff(self.dg, "fact:host-neighbor-n3", ran=False)
        left = self.dg.BACKOFF["fact:host-neighbor-n3"] - time.time()
        self.assertLessEqual(left, remediation.NOT_RUN_RETRY_S + 1)
        self.assertIn("fact:host-neighbor-n3", remediation.NOT_RUN)

    def test_a_fix_that_ran_and_failed_waits_long(self):
        remediation._set_backoff(self.dg, "fact:host-neighbor-n3", ran=False)
        remediation._set_backoff(self.dg, "fact:host-neighbor-n3", ran=True)
        self.assertGreater(self.dg.BACKOFF["fact:host-neighbor-n3"] - time.time(), 1700)
        self.assertNotIn("fact:host-neighbor-n3", remediation.NOT_RUN)


if __name__ == "__main__":
    unittest.main()
