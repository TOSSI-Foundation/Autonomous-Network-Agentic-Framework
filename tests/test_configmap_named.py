# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The configmap check finds the component's ConfigMap when the model guesses its name (live 12-11, three: `ausf-config`
asked, `ausf` exists; the wrong nrfUri stayed unseen and the investigation ended on a wrong guess)."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import checks  # noqa: E402

NAMES = "amf ausf kube-root-ca.crt nrf pcf smf udm upf-0-config upf-1-config"
AUSF = {"data": {"ausfcfg.yaml": "configuration:\n  nrfUri: https://nrf:29511\n  sbi: x\n"}}


def kubectl(args, *a, **k):
    if args[:2] == ["get", "configmap"] and args[2].startswith("-o"):
        return NAMES
    if args[:3] == ["get", "configmap", "ausf"]:
        return json.dumps(AUSF)
    return "[stderr] Error from server (NotFound)"


class ConfigmapNamed(unittest.TestCase):
    def setUp(self):
        self.p = mock.patch.object(checks.tools, "_kubectl", side_effect=kubectl)
        self.p.start()

    def tearDown(self):
        self.p.stop()

    def test_a_guessed_name_reads_the_components_configmap(self):
        out = checks.configmap({"name": "ausf-config", "grep": "nrf"})
        self.assertIn("nrfUri: https://nrf:29511", out)
        self.assertIn("this is 'ausf'", out)

    def test_the_real_name_reads_as_before(self):
        out = checks.configmap({"name": "ausf", "grep": "nrf"})
        self.assertIn("nrfUri: https://nrf:29511", out)
        self.assertNotIn("no ConfigMap", out)

    def test_several_matches_name_them(self):
        with self.assertRaises(checks.CheckError) as e:
            checks.configmap({"name": "upf-config"})
        self.assertIn("upf-0-config", str(e.exception))

    def test_nothing_matches_lists_the_real_names(self):
        with self.assertRaises(checks.CheckError) as e:
            checks.configmap({"name": "nssf-config"})
        self.assertIn("'ausf'", str(e.exception))


if __name__ == "__main__":
    unittest.main()
