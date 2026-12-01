# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SMO ops agent follows the SMO (2026-11-28): started with it on this host's cluster, pointed at that cluster,
stopped when it goes; nothing when its unit is not installed; a remote SMO is said, never guessed at."""
import tempfile
import unittest
from pathlib import Path

from smo_agent import ops_unit


class Follow(unittest.TestCase):
    def setUp(self):
        self.units, self.dropins = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        (self.units / "tossi-smo-ops.service").write_text("[Service]\n")
        self.ran, self.active = [], False

    def run_(self, argv):
        self.ran.append(" ".join(argv))
        if argv[1] == "is-active":
            return (0 if self.active else 3), ""
        if argv[1] in ("start", "restart"):
            self.active = True
        if argv[1] == "stop":
            self.active = False
        return 0, ""

    def follow(self, on, kc=""):
        return ops_unit.follow("tossi-smo-ops", on, kc, run=self.run_, units=self.units, dropins=self.dropins)

    def test_started_with_the_smo_on_its_cluster_then_left_alone_then_stopped(self):
        self.assertEqual(self.follow(True, "/root/.kube/config"), "the SMO ops agent started for this SMO")
        conf = (self.dropins / "tossi-smo-ops.service.d" / "stack.conf").read_text()
        self.assertIn("KUBECONFIG=/root/.kube/config", conf)
        self.ran.clear()
        self.assertEqual(self.follow(True, "/root/.kube/config"), "")            # said again: nothing to do
        self.assertFalse([c for c in self.ran if "start" in c.split()[1:2]])
        self.assertEqual(self.follow(True, "/etc/other.conf"), "the SMO ops agent restarted for this SMO")
        self.assertEqual(self.follow(False), "the SMO ops agent stopped (no SMO here)")
        self.assertEqual(self.follow(False), "")

    def test_not_installed_is_left_alone(self):
        (self.units / "tossi-smo-ops.service").unlink()
        self.assertEqual(self.follow(True), "")
        self.assertEqual(self.ran, [])


if __name__ == "__main__":
    unittest.main()
