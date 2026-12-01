# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A private xApp image's pull secret at install (Q205): made from the kept token through a private file that goes at once;
the token is never in a command line or the job's log."""
import copy
import unittest

from ric_agent import engine
from tests.fakes import World
from tests.test_agent import deployer
from tests.test_xapp_onboard import DESC


class PullSecret(unittest.TestCase):
    def setUp(self):
        self.w = World()
        self.d = deployer(self.w)
        own = copy.deepcopy(DESC)
        own["containers"][0]["image"].update(registry="ghcr.io", name="someone/kpimon")
        self.own = own

    def job(self):
        return engine.Job(self.d.cfg.state_dir / "jobs", "xapp", "kpimon", "host", "admin", self.d.runner())

    def x(self):
        return next(x for x in self.d.onboarded() if x["name"] == "kpimon")

    def test_private_image_gets_its_secret_and_the_token_is_never_shown(self):
        self.d.xapp_onboard(self.own, pull={"private": True, "username": "me", "token": "s3cret-pat"})
        j = self.job()
        self.assertTrue(self.d._xapp_pull_secret(j, self.x()))
        cmds = "\n".join(self.w.calls("kubectl"))
        self.assertIn("create secret generic ghcr-io --type=kubernetes.io/dockerconfigjson", cmds)
        self.assertNotIn("s3cret-pat", cmds)
        self.assertNotIn("s3cret-pat", j.log_path.read_text())
        self.assertFalse(any(p.name.endswith(".json") for p in self.w.remote.rglob(".pull-kpimon/*")))   # removed

    def test_public_image_needs_no_secret(self):
        self.d.xapp_onboard(self.own)
        self.assertTrue(self.d._xapp_pull_secret(self.job(), self.x()))
        self.assertNotIn("create secret", "\n".join(self.w.calls("kubectl")))


if __name__ == "__main__":
    unittest.main()
