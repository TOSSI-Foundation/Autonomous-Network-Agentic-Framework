# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from smo_agent import aif


class Aif(unittest.TestCase):
    def test_the_override_pulls_our_images_and_points_the_gateway_at_unms(self):
        o = yaml.safe_load(aif.override(8181))["services"]
        self.assertEqual({s: o[s]["image"] for s in aif.APP},
                         {s: f"docker.io/tossifoundation/aif-{s}:4200a26" for s in aif.APP})
        self.assertEqual(o["gateway"]["environment"]["DOWNSTREAM_URL"], "https://host.docker.internal:8181")
        self.assertIn("./unms-tool-tls/server.crt:/app/unms-tool-ca/server.crt:ro", o["gateway"]["volumes"])

    def test_no_step_waits_for_a_terminal_or_builds_an_image(self):
        for title, cmd in aif.steps():
            self.assertNotIn("--build ", cmd, title)
            if "bash scripts/" in cmd or "make " in cmd:
                self.assertIn("</dev/null", cmd, title)
        self.assertIn("ARGS=--yes", aif.steps()[-1][1])

    def test_the_agent_definitions_are_the_manifests_but_the_template(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "agents").mkdir()
            for n in ("_template.yaml", "sla-manager.yaml", "reporting.yaml", "README.md"):
                (Path(d) / "agents" / n).write_text("x")
            self.assertEqual(aif.definitions(d), ["reporting.yaml", "sla-manager.yaml"])
            self.assertEqual(aif.definitions(d + "/none"), [])


if __name__ == "__main__":
    unittest.main()


class Compose(unittest.TestCase):
    def test_compose_comes_first_and_does_nothing_when_it_is_there(self):
        import subprocess, tempfile, os
        self.assertEqual(aif.steps()[0][1], aif.COMPOSE)
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "docker"), "w").write('#!/bin/sh\necho "Docker Compose version v2.40.3"\n')
            os.chmod(os.path.join(d, "docker"), 0o755)
            r = subprocess.run(["bash", "-c", aif.COMPOSE], env={"PATH": d + ":/usr/bin:/bin"}, capture_output=True, text=True)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, "Docker Compose version v2.40.3"))


class HubImages(unittest.TestCase):
    FILES = {"docker-compose.yml": "    image: quay.io/keycloak/keycloak:26.6.3\n    image: prom/prometheus:v3.7.2\n    image: grafana/grafana:12.3.1\n",
             "network/docker-compose-net.yml": "    image: hyperledger/fabric-orderer:2.5.16\n    image: hyperledger/fabric-peer:2.5.16\n",
             "network/docker-compose-ca.yml": "    image: hyperledger/fabric-ca:1.5.21\n",
             "network/peercfg/core.yaml": "  builder: $(DOCKER_NS)/fabric-ccenv:$(TWO_DIGIT_VERSION)\n"
                                          "    name: $(DOCKER_NS)/fabric-baseos:$(TWO_DIGIT_VERSION)\n"}

    def _run(self, d):
        return subprocess.run(["bash", "-c", aif.hub_cmd(d, "ourhub")], capture_output=True, text=True)

    def test_every_image_comes_from_our_hub_and_a_second_run_changes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            for f, text in self.FILES.items():
                Path(d, f).parent.mkdir(parents=True, exist_ok=True)
                Path(d, f).write_text(text)
            self.assertEqual(self._run(d).returncode, 0)
            once = {f: Path(d, f).read_text() for f in self.FILES}
            self.assertEqual(self._run(d).returncode, 0)
            self.assertEqual(once, {f: Path(d, f).read_text() for f in self.FILES})
            text = "".join(once.values())
            for ref in ("docker.io/ourhub/keycloak:26.6.3", "docker.io/ourhub/fabric-peer:2.5.16", "docker.io/ourhub/fabric-ca:1.5.21",
                        "docker.io/ourhub/fabric-ccenv:2.5", "docker.io/ourhub/fabric-baseos:2.5"):
                self.assertIn(ref, text)
            self.assertNotIn("quay.io", text)
            self.assertNotIn("DOCKER_NS", text)

    def test_it_runs_before_the_fabric_network(self):
        titles = [t for t, _ in aif.steps("/x", 8181)]
        self.assertLess(titles.index("its images from our Docker Hub"), next(i for i, t in enumerate(titles) if "Fabric network" in t))
