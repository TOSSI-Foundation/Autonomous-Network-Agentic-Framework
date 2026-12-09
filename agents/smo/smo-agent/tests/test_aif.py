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
        self.assertEqual([c for _, c in aif.steps()[:2]], [aif.DOCKER, aif.COMPOSE])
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


class DockerEngine(unittest.TestCase):
    """The Docker step on a fake server: every tool it calls is a small script in a folder of its own (no real apt or Docker)."""

    def run_step(self, have_docker=False, containerd_io=False, removes="", forward_after="ACCEPT"):
        d = tempfile.mkdtemp()
        b = Path(d) / "bin"
        b.mkdir()
        for tool in ("id", "grep", "head", "cat", "sleep", "chmod", "cp"):          # only these real tools: no real docker
            os.symlink(subprocess.run(["bash", "-c", f"command -v {tool}"], capture_output=True, text=True).stdout.strip(), b / tool)
        log = Path(d) / "log"
        fake = {
            "sudo": '[ "$1" = -n ] && shift; exec "$@"',
            "dpkg-query": f'echo "{"install ok installed" if containerd_io else ""}"',
            "apt-get": f"""case " $* " in *" -s "*) echo "Inst $*"; [ -n "{removes}" ] && echo "Remv {removes}";; *) echo "apt-get $*" >> {log}; cp {d}/docker.fake {b}/docker;; esac""",
            "env": 'while case "$1" in *=*) true;; *) false;; esac; do shift; done; exec "$@"',
            "systemctl": f'echo "systemctl $*" >> {log}',
            "iptables": f"""case "$1" in -S) if [ -e {b}/docker ]; then echo "-P FORWARD {forward_after}"; else echo "-P FORWARD ACCEPT"; fi;; *) echo "iptables $*" >> {log};; esac""",
        }
        (Path(d) / "docker.fake").write_text('#!/bin/sh\necho "Docker Engine 29.1.3"\n')
        (Path(d) / "docker.fake").chmod(0o755)
        if have_docker:
            (b / "docker").write_text('#!/bin/sh\necho "Docker Engine 29.1.3"\n')
            (b / "docker").chmod(0o755)
        for name, body in fake.items():
            (b / name).write_text("#!/bin/sh\n" + body + "\n")
            (b / name).chmod(0o755)
        r = subprocess.run(["/bin/bash", "-c", aif.DOCKER], env={"PATH": str(b)}, capture_output=True, text=True)
        return r.returncode, r.stdout, log.read_text() if log.exists() else ""

    def test_docker_already_there_installs_nothing(self):
        rc, out, log = self.run_step(have_docker=True)
        self.assertEqual((rc, out.strip(), log), (0, "Docker Engine 29.1.3", ""))

    def test_ubuntu_containerd_gets_ubuntu_docker(self):
        rc, out, log = self.run_step()
        self.assertEqual(rc, 0, out)
        self.assertIn("install -y -o Dpkg::Options::=--force-confold docker.io", log)
        self.assertIn("systemctl enable --now docker", log)
        self.assertTrue(out.strip().endswith("Docker Engine 29.1.3"))

    def test_dockers_containerd_gets_docker_ce(self):
        rc, out, log = self.run_step(containerd_io=True)
        self.assertEqual(rc, 0, out)
        self.assertIn("docker-ce docker-ce-cli", log)

    def test_nothing_is_installed_when_apt_would_remove_a_package(self):
        rc, out, log = self.run_step(removes="containerd [2.2.1]")
        self.assertEqual(rc, 1)
        self.assertIn("would remove", out)
        self.assertIn("Remv containerd", out)
        self.assertEqual(log, "")

    def test_a_forward_policy_docker_turned_to_drop_is_put_back(self):
        rc, out, log = self.run_step(forward_after="DROP")
        self.assertEqual(rc, 0, out)
        self.assertIn("iptables -P FORWARD ACCEPT", log)
