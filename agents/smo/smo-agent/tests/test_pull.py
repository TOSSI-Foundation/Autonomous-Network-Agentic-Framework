# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Every image on the server before the install scripts run, from Docker Hub, one at a time (smo_agent/pull.py)."""
import os
import unittest

from smo_agent import components, images, pull
from tests.fakes import World
from tests.test_agent import deployer, finish


def refs():
    return [r["target"] for r in images.required(components.selection({}), "tossifoundation")]


class Script(unittest.TestCase):
    def test_only_image_references_reach_the_script(self):
        s = pull.script(["tossifoundation/kafka:0.45.0-kafka-3.9.0", "x/y:1; reboot", "$(id)/z:2"])
        self.assertIn("tossifoundation/kafka:0.45.0-kafka-3.9.0", s)
        self.assertNotIn("reboot", s)
        self.assertNotIn("$(id)", s)

    def test_parse(self):
        out = ("@@HERE a/b:1 (1 of 3)\n@@WAIT a/c:2: Docker Hub asked to slow down, asking again in 30 s\n"
               "@@PULLED a/c:2 (2 of 3, 40 s)\n@@FAILED a/d:3 rpc error: not found\nnoise\n")
        self.assertEqual(pull.parse(out), (["a/c:2"], ["a/b:1"], {"a/d:3": "rpc error: not found"}))


class Step(unittest.TestCase):
    def world(self):
        w = World("ok")
        os.environ.update(w.env)
        return w, deployer(w)

    def test_images_that_are_here_are_not_pulled_again(self):
        w, d = self.world()
        job = finish(d, d.deploy({}))
        log = job.log_path.read_text()
        self.assertEqual(job.state, "ok", log[-500:])
        self.assertIn(f"every image is here: 0 pulled now, {len(refs())} here already", log)
        self.assertFalse([c for c in w.calls("crictl") if c.startswith("crictl pull")])
        self.assertLess(log.index("== Pull the images"), log.index("== Install the prerequisites"))

    def test_missing_ones_are_pulled_and_docker_hubs_slow_down_is_waited_out(self):
        w, d = self.world()
        miss = refs()[:3]
        (w.fake / "crictl-missing").write_text("\n".join(miss) + "\n")
        (w.fake / "crictl-slow").write_text(f"{miss[1]} 2\n")                 # 429 twice, then it answers
        job = finish(d, d.deploy({}))
        log = job.log_path.read_text()
        self.assertEqual(job.state, "ok", log[-800:])
        self.assertIn("every image is here: 3 pulled now", log)
        self.assertEqual(log.count(f"{miss[1]}: Docker Hub asked to slow down"), 2)
        self.assertEqual(len([c for c in w.calls("crictl") if c.startswith("crictl pull")]), 5)

    def test_an_image_that_cannot_be_pulled_stops_the_deploy_before_anything_is_installed(self):
        w, d = self.world()
        bad = refs()[0]
        (w.fake / "crictl-missing").write_text(bad + "\n")
        (w.fake / "crictl-bad").write_text(bad + "\n")
        job = finish(d, d.deploy({}))
        log = job.log_path.read_text()
        self.assertEqual(job.state, "failed")
        self.assertIn(f"NOT pulled: {bad}", log)
        self.assertIn("could not be pulled", log); self.assertIn("is not on Docker Hub", log)
        self.assertNotIn("== Install the prerequisites", log)
        self.assertEqual(w.ran("install"), 0)


if __name__ == "__main__":
    unittest.main()


class NetworkErrors(unittest.TestCase):
    """operator 2026-12-07 on four: one TLS handshake timeout failed the whole SMO deploy."""
    def test_a_tls_timeout_is_asked_again_and_a_missing_image_is_not(self):
        import subprocess, tempfile, os
        from smo_agent import pull
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "crictl"), "w") as fh:
            fh.write("""#!/bin/bash
case "$1" in inspecti) exit 1;; esac
ref=${@: -1}; k=$(echo $ref | tr "/:" "__"); c=$(cat %s/n-$k 2>/dev/null || echo 0); echo $((c+1)) > %s/n-$k
case "$ref" in *gone*) echo "rpc error: $ref: not found"; exit 1;; esac
[ "$c" -lt 1 ] && { echo 'failed to do request: Head "https://registry-1.docker.io/v2/a/b/manifests/1": net/http: TLS handshake timeout'; exit 1; }
echo ok
""" % (d, d))
        os.chmod(os.path.join(d, "crictl"), 0o755)
        env = dict(os.environ, PATH=d + ":" + os.environ["PATH"], TOSSI_PULL_WAITS="0 0")
        out = subprocess.run(["bash", "-c", pull.script(["a/b:1", "a/gone:1"])], capture_output=True, text=True, env=env, timeout=60).stdout
        pulled, here, failed = pull.parse(out)
        self.assertEqual(pulled, ["a/b:1"], out)
        self.assertIn("Docker Hub did not answer (TLS handshake timeout)", out)
        self.assertEqual(list(failed), ["a/gone:1"])
        self.assertEqual(open(os.path.join(d, "n-docker.io_a_gone_1")).read().strip(), "1")      # not found: asked once
        self.assertTrue(pull.missing(failed["a/gone:1"]))
        self.assertFalse(pull.missing("net/http: TLS handshake timeout"))
        self.assertIn("par=${TOSSI_PULL_PARALLEL:-1}", pull.script(["a/b:1"], parallel=1))
