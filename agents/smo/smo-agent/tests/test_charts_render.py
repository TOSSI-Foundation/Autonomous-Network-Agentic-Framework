# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Every chart the SMO agent ships renders to objects Kubernetes accepts: each one has an apiVersion and a kind
(operator 2026-12-09: a licence header glued "apiVersion: v1" onto a comment; helm said "apiVersion not set")."""
import shutil
import subprocess
import unittest
from pathlib import Path

import yaml

CHARTS = Path(__file__).resolve().parents[1] / "smo_agent" / "charts"
HELM = shutil.which("helm")      # the real one, found before any test puts its fake helm first on PATH (test_agent does)


@unittest.skipUnless(HELM, "helm is not installed here")
class ChartsRender(unittest.TestCase):
    def test_every_object_has_an_api_version_and_a_kind(self):
        charts = sorted(p.parent for p in CHARTS.glob("*/Chart.yaml"))
        self.assertTrue(charts)
        for chart in charts:
            for extra in ([], ["--set", "aif.enabled=true", "--set", "aif.home=/x"]):
                out = subprocess.run([HELM, "template", "t", str(chart), "-n", "t", *extra], capture_output=True, text=True)
                self.assertEqual(out.returncode, 0, f"{chart.name}: {out.stderr}")
                docs = [d for d in yaml.safe_load_all(out.stdout) if d]
                self.assertTrue(docs, chart.name)
                for d in docs:
                    self.assertTrue(d.get("apiVersion") and d.get("kind"), f"{chart.name}: {str(d)[:120]}")


if __name__ == "__main__":
    unittest.main()
