# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Any xApp from its descriptor: the descriptor is checked in plain words, and the chart built from the standard
O-RAN SC template renders the Deployment, the two Services the RIC needs and the xApp's own config (helm lint + template)."""
import copy
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from ric_agent import xapp_onboard as xo

DESC = {
    "xapp_name": "kpimon", "version": "1.2.0",
    "containers": [{"name": "kpimon", "image": {"registry": "docker.io", "name": "tossifoundation/kpimon", "tag": "1.2.0"}}],
    "livenessProbe": {"httpGet": {"path": "/ric/v1/health/alive", "port": 8080}, "initialDelaySeconds": 20, "periodSeconds": 15},
    "readinessProbe": {"httpGet": {"path": "/ric/v1/health/ready", "port": 8080}, "initialDelaySeconds": 10, "periodSeconds": 15},
    "messaging": {"ports": [
        {"name": "http", "container": "kpimon", "port": 8080},
        {"name": "rmrroute", "container": "kpimon", "port": 4561},
        {"name": "rmrdata", "container": "kpimon", "port": 4560, "rxMessages": ["RIC_SUB_RESP", "RIC_INDICATION"],
         "txMessages": ["RIC_SUB_REQ"], "policies": [20100]}]},
    "rmr": {"protPort": "tcp:4560", "maxSize": 2072, "numWorkers": 1, "rxMessages": ["RIC_SUB_RESP", "RIC_INDICATION"],
            "txMessages": ["RIC_SUB_REQ"], "policies": [20100]},
    "appenv": {"LOG_LEVEL": "info"},
    "controls": {"reportPeriodMs": 1000},
}
HELM = shutil.which("helm")


class Descriptor(unittest.TestCase):
    def test_a_good_descriptor_passes(self):
        self.assertEqual(xo.check_descriptor(DESC), [])

    def test_each_problem_is_said_in_words(self):
        bad = copy.deepcopy(DESC)
        bad["xapp_name"] = "KPI Mon"
        bad["version"] = "v1"
        bad["containers"][0]["image"]["registry"] = "localhost"
        bad["messaging"]["ports"] = [{"name": "http", "container": "other", "port": 8080}]
        why = " ".join(xo.check_descriptor(bad))
        for part in ("xapp_name", "semantic version", "dot or an IP", "RMR ports", "must name one of the containers"):
            self.assertIn(part, why)

    def test_the_image_must_come_from_the_allowed_registry(self):
        other = copy.deepcopy(DESC)
        other["containers"][0]["image"].update(registry="ghcr.io", name="someone/kpimon")
        self.assertTrue(any("must come from docker.io/tossifoundation" in w for w in xo.check_descriptor(other)))
        self.assertEqual(xo.check_descriptor(other, registry="ghcr.io/someone"), [])   # another site's own registry

    def test_not_an_object_is_refused(self):
        self.assertTrue(xo.check_descriptor([1, 2]))


@unittest.skipUnless(HELM, "helm is not installed here")
class Chart(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def render(self):
        chart = xo.build_chart(DESC, None, self.tmp)
        lint = subprocess.run([HELM, "lint", str(chart)], capture_output=True, text=True)
        self.assertEqual(lint.returncode, 0, lint.stdout + lint.stderr)
        out = subprocess.run([HELM, "template", "kpimon", str(chart), "-n", "ricxapp"], capture_output=True, text=True, check=True).stdout
        return chart, [d for d in yaml.safe_load_all(out) if d]

    def test_the_chart_has_the_xapps_name_and_version(self):
        chart, _ = self.render()
        meta = yaml.safe_load((chart / "Chart.yaml").read_text())
        self.assertEqual((meta["name"], meta["version"]), ("kpimon", "1.2.0"))

    def test_the_deployment_runs_the_image_with_the_probes(self):
        _, docs = self.render()
        dep = next(d for d in docs if d["kind"] == "Deployment")
        c = dep["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(c["image"], "docker.io/tossifoundation/kpimon:1.2.0")
        self.assertEqual(c["livenessProbe"]["httpGet"]["path"], "/ric/v1/health/alive")
        self.assertEqual(c["readinessProbe"]["httpGet"]["port"], 8080)

    def test_the_two_services_the_ric_reaches_it_by(self):
        _, docs = self.render()
        svcs = {d["metadata"]["name"]: sorted(p["port"] for p in d["spec"]["ports"]) for d in docs if d["kind"] == "Service"}
        self.assertEqual(svcs.get("service-ricxapp-kpimon-rmr"), [4560, 4561])
        self.assertEqual(svcs.get("service-ricxapp-kpimon-http"), [8080])

    def test_the_config_the_xapp_reads_is_its_descriptor(self):
        _, docs = self.render()
        cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-appconfig"))
        self.assertEqual(json.loads(cm["data"]["config-file.json"]), DESC)
        self.assertEqual(json.loads(cm["data"]["schema.json"]), {"type": "object"})
        env = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-appenv"))
        self.assertEqual(env["data"]["LOG_LEVEL"], "info")


if __name__ == "__main__":
    unittest.main()
