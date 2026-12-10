# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""AIF on Kubernetes (aif.py): AIF's own deploy with the settings that tie it to UNMS, and its pods as the NMS shows them."""
import json
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

from smo_agent import aif


class Aif(unittest.TestCase):
    def test_the_agent_definitions_are_the_manifests_but_the_template(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "agents").mkdir()
            for n in ("_template.yaml", "sla-manager.yaml", "reporting.yaml", "README.md"):
                (Path(d) / "agents" / n).write_text("x")
            self.assertEqual(aif.definitions(d), ["reporting.yaml", "sla-manager.yaml"])
            self.assertEqual(aif.definitions(d + "/none"), [])

    def test_nothing_runs_in_docker_and_nothing_waits_for_a_terminal(self):
        for title, cmd in aif.steps("/x", 8181, "n1") + aif.down_steps("/x") + aif.restart_steps() + aif.start_steps():
            self.assertNotIn("docker ", cmd.replace("host.docker.internal", ""), title)
            if "ansible-playbook -i" in cmd or "make " in cmd:
                self.assertIn("</dev/null", cmd, title)
        titles = [t for t, _ in aif.steps("/x", 8181, "n1")]
        self.assertTrue(titles[0].startswith("Ansible") and titles[-1] == "the UNMS agents' identities", titles)
        self.assertLess(titles.index("UNMS's tool-server certificate"), next(i for i, t in enumerate(titles) if t.startswith("on Kubernetes")))
        self.assertTrue(aif.steps()[-1][1].endswith("chown -R 1000:1000 agents/provisioned"))


class Settings(unittest.TestCase):
    def test_the_gateway_calls_unms_and_trusts_its_certificate_and_every_pod_goes_to_unms_node(self):
        s = json.loads(aif.settings(8181, "node1", "/srv/aif"))
        self.assertEqual(s["node"], "node1")
        self.assertEqual(s["gateway"]["downstream_ca_file"], "/srv/aif/unms-tool-tls/server.crt")
        self.assertEqual(s["gateway"]["env"]["DOWNSTREAM_URL"], "https://host.docker.internal:8181")
        self.assertEqual((s["k8s"]["namespace"], s["k8s"]["release"], s["k8s"]["install"], s["data_dir"]), ("tossi-aif", "tossi-aif", False, aif.DATA))
        self.assertFalse(s["remove"]["data"])
        self.assertTrue(json.loads(aif.settings(8181, "", "/x", remove_data=True))["remove"]["data"])

    def test_the_settings_file_gets_this_servers_kubeconfig(self):
        with tempfile.TemporaryDirectory() as d:
            kc = Path(d) / "kc"
            kc.write_text("x")
            out = Path(d) / "deploy" / "v.yml"
            subprocess.run(["bash", "-c", aif.settings_cmd(aif.settings(8181, "n1"), str(out))], check=True, env={**os.environ, "KUBECONFIG": str(kc)})
            self.assertEqual(json.loads(out.read_text())["k8s"]["kubeconfig"], str(kc))
            self.assertEqual(oct(out.stat().st_mode & 0o777), "0o600")

    def test_go_comes_from_the_version_go_mod_names(self):
        self.assertIn("cmd/provision-agents/go.mod", aif.GO_CMD)
        self.assertIn("https://go.dev/dl/go$v.linux-$a.tar.gz", aif.GO_CMD)
        r = subprocess.run(["bash", "-n", "-c", aif.GO_CMD], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


class Sdk(unittest.TestCase):
    def test_the_sdk_is_built_in_a_pod_of_unms_image_on_its_node(self):
        title, cmd = aif.sdk_step("/srv/aif", "node1", "docker.io/coranlabs/unms:1.0.0")
        self.assertEqual(title, "the SDK UNMS signs with (built in a pod)")
        args = shlex.split(cmd.split(" && kubectl -n tossi-aif run ", 1)[1])
        over = json.loads(next(a.split("=", 1)[1] for a in args if a.startswith("--overrides=")))
        spec = over["spec"]
        self.assertEqual(spec["nodeSelector"], {"kubernetes.io/hostname": "node1"})
        self.assertEqual(spec["volumes"][0]["hostPath"]["path"], "/srv/aif/sdk/typescript")
        self.assertEqual(spec["securityContext"]["runAsUser"], 1000)
        self.assertIn("--image=docker.io/coranlabs/unms:1.0.0", args)
        self.assertNotIn("nodeSelector", json.loads(shlex.split(aif.sdk_step("/x", "", "i:1")[1].split("--overrides=")[1].split(" </dev/null")[0])[0])["spec"])


class Pods(unittest.TestCase):
    def pod(self, app, created, ready=True, reason="", restarts=0, gone=False):
        m = {"name": f"{app}-{created[-9:-1]}", "labels": {"app": app}, "creationTimestamp": created,
             **({"deletionTimestamp": created} if gone else {})}
        st = {"ready": ready, "restartCount": restarts, "state": {"waiting": {"reason": reason}} if reason else {"running": {}}}
        return {"metadata": m, "status": {"phase": "Running", "startTime": "2026-12-10T10:00:00Z", "containerStatuses": [st]}}

    def test_one_row_per_workload_newest_pod_in_fabric_chaincode_service_order(self):
        items = [self.pod("gateway", "2026-12-10T10:00:00Z", False, "CrashLoopBackOff", 4),
                 self.pod("orderer", "2026-12-10T09:00:00Z", False, "Error"), self.pod("orderer", "2026-12-10T10:00:00Z"),
                 self.pod("keycloak", "2026-12-10T11:00:00Z", gone=True), self.pod("cc-agentregistry", "2026-12-10T10:00:00Z"),
                 self.pod("fabric-setup", "2026-12-10T10:00:00Z"), self.pod("tossi-unms", "2026-12-10T10:00:00Z")]
        rows = aif.pods(json.dumps({"items": items}), now=1796896800 + 3 * 3600)
        self.assertEqual([(r["name"], r["group"], r["state"]) for r in rows],
                         [("orderer", "fabric", "running"), ("cc-agentregistry", "chaincode", "running"), ("gateway", "service", "crashloopbackoff")])
        self.assertEqual(rows[0]["status"], "Up 3 hours")
        self.assertEqual(rows[2]["status"], "CrashLoopBackOff, 4 restarts")
        self.assertEqual(aif.pods(""), [])
        self.assertEqual(aif.pods("not json {"), [])

    def test_restart_rolls_every_workload_out_and_waits(self):
        cmds = " ".join(c for _, c in aif.restart_steps())
        for n in aif.FABRIC + aif.CHAINCODE + ("keycloak", "identity-service", "gateway"):
            self.assertIn(f"rollout status deployment/{n} ", cmds)


if __name__ == "__main__":
    unittest.main()


class SdkBuild(unittest.TestCase):
    def test_the_sdk_build_installs_typescript_although_the_image_says_production(self):
        _, cmd = aif.sdk_step(aif.HOME, "node1", "docker.io/example/unms:1@sha256:" + "0" * 64)
        self.assertIn("npm ci --include=dev", cmd)
