# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Every image of the SMO comes from our Docker Hub account, always: the flavour values, the patch of it/dep's install scripts, the Helm
post-renderer, and the check that every image is on the hub before anything is changed. No test turns it off: there is no off."""
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from smo_agent import components, images, preflight
from smo_agent.config import Config
from tests.fakes import World
from tests.test_agent import Base, deployer, finish, without_hub

FIX = Path(__file__).parent / "fixtures"
HUB = images.DEFAULT_HUB
GIT = shutil.which("git", path="/usr/bin:/usr/local/bin:/bin") or "git"
SCRIPTS = "smo-install/scripts/sub-scripts"
REC = components.selection({"common": False, "ranpm": False})   # the SMO the live image list was taken from (no common services)
FULL = dict(components.FULL)
# the images the live SMO pulled (the recommended choice, 2026-11-20): the ground truth the required list is held to
LIVE = [x.strip() for x in (FIX / "live-smo-images.txt").read_text().splitlines() if x.strip()]


def real(*args, cwd=None, inp=None):
    """A real git, whatever the fake world put first on PATH."""
    return subprocess.run([GIT, *args], cwd=cwd, input=inp, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "HOME": tempfile.gettempdir(),
                                                                                              "GIT_CONFIG_GLOBAL": "/dev/null"})


def repo(tmp: Path) -> Path:
    """A git work tree holding the four install scripts of it/dep as they are upstream."""
    d = tmp / "it-dep"
    shutil.copytree(FIX / "it-dep", d)
    real("init", "-q", ".", cwd=d)
    real("-c", "user.name=t", "-c", "user.email=t", "add", "-A", cwd=d)
    real("-c", "user.name=t", "-c", "user.email=t", "commit", "-qm", "upstream", cwd=d)
    return d


class Settings(unittest.TestCase):
    def test_an_empty_setting_is_the_default_never_off(self):
        self.assertEqual(images.hub_of(""), HUB)
        self.assertEqual(images.hub_of(None), HUB)
        self.assertEqual(images.hub_of("   "), HUB)
        self.assertEqual(Config().image_hub, HUB)
        old = os.environ.get("TOSSI_SMO_IMAGE_HUB")
        try:
            os.environ["TOSSI_SMO_IMAGE_HUB"] = ""
            self.assertEqual(Config.from_env().image_hub, HUB)
            os.environ["TOSSI_SMO_IMAGE_HUB"] = "OtherAccount"
            self.assertEqual(Config.from_env().image_hub, "otheraccount")
        finally:
            os.environ.pop("TOSSI_SMO_IMAGE_HUB", None)
            if old is not None:
                os.environ["TOSSI_SMO_IMAGE_HUB"] = old

    def test_a_name_docker_hub_could_not_have_is_refused(self):
        for bad in ("a b", "x;rm -rf /", "../x", "a/b", "-x", "x" * 60, "Ü"):
            with self.assertRaises(ValueError, msg=bad):
                images.hub_of(bad)

    def test_the_names_are_flat_with_the_same_tag(self):
        self.assertEqual(images.target("nexus3.onap.org:10001/onap/sdnc-image:2.6.1", "h"), "h/sdnc-image:2.6.1")
        self.assertEqual(images.target("quay.io/strimzi/kafka:0.45.0-kafka-3.9.0", "h"), "h/kafka:0.45.0-kafka-3.9.0")
        self.assertEqual(images.target("nexus3.onap.org:10001/library/postgres:17.2", "h"), "h/postgres:17.2")
        self.assertEqual(images.target("nexus3.onap.org:10001/dibi/envsubst:latest", "h"), "h/envsubst:latest")
        self.assertEqual(images.target("busybox", "h"), "h/busybox:latest")


class Required(unittest.TestCase):
    def test_every_image_the_live_smo_pulled_is_required_and_only_the_hook_is_more(self):
        need = {r["target"] for r in images.required(REC, HUB)}
        live = {images.target(i, HUB) for i in LIVE}
        self.assertEqual(len(LIVE), 53)
        self.assertEqual(live - need, set(), "an image the live SMO pulls is not covered")
        # OpenEBS's pre-upgrade hook is a pod that is gone when the install ends, so the live pods never showed it
        self.assertEqual(need - live, {f"{HUB}/kubectl:1.25.15"})

    def test_every_live_image_has_a_way_to_reach_the_hub(self):
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
        import hub_overrides as H
        rows = H.coverage(LIVE)
        self.assertEqual(len(rows), 53)
        self.assertEqual([r for r in rows if "NOT COVERED" in r[2]], [])
        self.assertEqual(sorted(r[0] for r in rows if r[2].startswith("post-renderer")),
                         ["nexus3.o-ran-sc.org:10002/o-ran-sc/a1-simulator:2.8.1", "nexus3.onap.org:10001/prom/mysqld-exporter:v0.15.1"])

    def test_a_target_is_flat_unique_and_has_its_sources_tag(self):
        for sel in (REC, FULL):
            req = images.required(sel, HUB)
            self.assertEqual(len({r["target"] for r in req}), len(req))
            for r in req:
                self.assertRegex(r["target"], rf"^{HUB}/[^/:]+:[^/:]+$")
                if not images.replaced(r["source"]):                       # MinIO: another build of the same release
                    self.assertEqual(r["target"].rsplit(":", 1)[1], images.split(r["source"])[1])

    def test_the_full_smo_needs_more_and_a_choice_only_its_own_images(self):
        rec = {r["target"] for r in images.required(REC, HUB)}
        full = {r["target"] for r in images.required(FULL, HUB)}
        self.assertTrue(rec < full)
        self.assertIn(f"{HUB}/keycloak:26.3", full - rec)
        self.assertIn(f"{HUB}/minio:2025.6.13-debian-12-r2", full - rec)                # the removed community image, replaced
        self.assertIn(f"{HUB}/minio-client:2025.7.21-debian-12-r3", full - rec)
        self.assertFalse([t for t in full if "RELEASE.2025" in t])
        no_onap = {r["target"] for r in images.required(components.selection({"onap": False, "dme": False, "ranpm": False, "topology": False, "common": False, "teiv": False}), HUB)}
        self.assertNotIn(f"{HUB}/sdnc-image:2.6.1", no_onap)
        self.assertNotIn(f"{HUB}/operator:0.45.0", no_onap)                         # Strimzi is part of ONAP's Kafka
        self.assertIn(f"{HUB}/provisioner-localpv:4.3.0", no_onap)                   # OpenEBS is always there
        no_pms = {r["target"] for r in images.required(components.selection({"pms": False}), HUB)}
        self.assertNotIn(f"{HUB}/nonrtric-plt-a1policymanagementservice:2.11.0", no_pms)


class Flavour(unittest.TestCase):
    def files(self, sel, hub=HUB):
        w = World()
        name = components.write_flavour(w.dep, sel, hub)
        base = w.dep / "smo-install" / "helm-override" / name
        return (yaml.safe_load((base / "oran-flavour-config.yaml").read_text()), yaml.safe_load((base / "onap-flavour-config.yaml").read_text()),
                (base / "oran-flavour-config.yaml").read_text() + (base / "onap-flavour-config.yaml").read_text())

    def test_the_files_point_every_chart_at_the_hub(self):
        oran, onap, _ = self.files(REC)
        self.assertEqual({k: oran["global"][k] for k in ("nexusProxyRepo", "nexusReleaseRepo", "nexusSnapshotRepo", "nexusStagingRepo")}, {k: f"docker.io/{HUB}" for k in ("nexusProxyRepo", "nexusReleaseRepo", "nexusSnapshotRepo", "nexusStagingRepo")})
        self.assertEqual(oran["nonrtric"]["installRanpm"], False)                                   # the choice is still there
        self.assertEqual(oran["controlpanel"]["image"]["name"], "nonrtric-controlpanel")            # `o-ran-sc/` is a path Docker Hub has not
        self.assertEqual(oran["kong"]["kong"]["image"]["repository"], f"docker.io/{HUB}/kong")
        self.assertEqual(oran["topology-exposure-inventory"]["postgresql"]["image"]["repository"], f"{HUB}/postgresql")
        self.assertEqual(onap["global"]["repository"], "docker.io")
        self.assertEqual(onap["sdnc"]["image"], f"{HUB}/sdnc-image:2.6.1")
        self.assertEqual(onap["policy"]["policy-api"]["image"], f"{HUB}/policy-api:4.2.0")
        self.assertEqual(onap["mariadb-galera"]["mariadbOperator"]["image"], f"{HUB}/mariadb")
        self.assertEqual(onap["policy"]["policy-clamp-ac-k8s-ppnt"]["kafkaUser"]["acls"][1]["name"], '"*"')   # the ACL fix is kept
        self.assertEqual(onap["policy"]["policy-clamp-runtime-acm"]["customTimeout"]["maxStatusWaitMs"], 300000)

    def test_the_full_smo_names_keycloak_with_its_registry_and_lifts_the_kubectl_name(self):
        oran, _, _ = self.files(FULL)
        self.assertEqual(oran["common"]["keycloak"]["image"]["name"], f"docker.io/{HUB}/keycloak")  # this chart's name carries its registry
        self.assertEqual(oran["global"]["image"]["kubectl"]["name"], "kubectl")
        # MinIO: the replacement's own name AND tag (the chart's RELEASE tag does not exist on the hub)
        self.assertEqual(oran["common"]["minio"]["image"]["minio"], {"name": "minio", "tag": "2025.6.13-debian-12-r2"})
        self.assertEqual(oran["common"]["minio"]["image"]["minioclient"], {"name": "minio-client", "tag": "2025.7.21-debian-12-r3"})

    def test_no_source_registry_and_no_placeholder_is_left_in_the_values(self):
        for sel in (REC, FULL):
            _, _, text = self.files(sel)
            for bad in ("nexus3.", "quay.io", "ghcr.io", "@HUB@", "o-ran-sc/", "onap/sdnc"):
                self.assertNotIn(bad, text, bad)

    def test_without_onap_the_onap_values_are_not_written(self):
        _, onap, _ = self.files(components.selection({"onap": False, "dme": False, "ranpm": False, "topology": False, "common": False, "teiv": False}))
        self.assertEqual(onap, {"cps": {"enabled": False}, "strimzi": {"enabled": False}})

    def test_another_account_is_used_everywhere(self):
        oran, onap, text = self.files(REC, "otherhub")
        self.assertEqual(onap["sdnc"]["image"], "otherhub/sdnc-image:2.6.1")
        self.assertEqual(oran["global"]["nexusReleaseRepo"], "docker.io/otherhub")
        self.assertNotIn(HUB, text)


class Patch(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.dep = repo(self.tmp)
        self.p = self.tmp / "hub.patch"
        self.p.write_text(images.patch_text(HUB))

    def apply(self, *flags, patch=None):
        return real("apply", *flags, str(patch or self.p), cwd=self.dep)

    def read(self, name):
        return (self.dep / SCRIPTS / name).read_text()

    def test_it_applies_to_the_scripts_as_they_are_upstream_and_changes_the_flags(self):
        self.assertEqual(self.apply("--check").returncode, 0)
        self.assertEqual(self.apply().returncode, 0)
        pre, onap = self.read("preconfigure-smo.sh"), self.read("install-onap.sh")
        self.assertIn(f'TOSSI_IMAGE_HUB="{HUB}"', pre)
        self.assertIn('NEXUS_PROXY_DOCKER_IO_REPO="docker.io"', pre)
        self.assertNotIn("nexus3.o-ran-sc.org:10001", pre)
        for flag in ("preUpgradeHook.image.repo=$TOSSI_IMAGE_HUB/kubectl", "localpv-provisioner.localpv.image.repository=$TOSSI_IMAGE_HUB/provisioner-localpv",
                     "localpv-provisioner.helperPod.image.repository=$TOSSI_IMAGE_HUB/linux-utils", "image.repository=docker.io/$TOSSI_IMAGE_HUB/mariadb-operator",
                     "webhook.image.repository=docker.io/$TOSSI_IMAGE_HUB/mariadb-operator", "certController.image.repository=docker.io/$TOSSI_IMAGE_HUB/mariadb-operator"):
            self.assertIn(flag, pre)
        self.assertIn(f"--set defaultImageRegistry=docker.io --set defaultImageRepository={HUB}", onap)
        for name in ("install-onap.sh", "install-nonrtric.sh", "install-smo.sh"):
            self.assertIn("--post-renderer", self.read(name), name)
        hook = self.dep / SCRIPTS / "tossi-image-hub.sh"
        self.assertTrue(os.access(hook, os.X_OK))

    def test_it_is_applied_once_the_agent_can_tell_and_it_can_be_taken_off(self):
        original = {n: self.read(n) for n in ("preconfigure-smo.sh", "install-onap.sh", "install-nonrtric.sh", "install-smo.sh")}
        self.assertNotEqual(self.apply("--reverse", "--check").returncode, 0)        # not there yet
        self.apply()
        self.assertEqual(self.apply("--reverse", "--check").returncode, 0)           # there: the agent leaves it alone
        self.assertNotEqual(self.apply("--check").returncode, 0)                     # and a second apply would fail
        self.assertEqual(self.apply("--reverse").returncode, 0)
        self.assertEqual({n: self.read(n) for n in original}, original)              # the upstream bytes, back
        self.assertFalse((self.dep / SCRIPTS / "tossi-image-hub.sh").exists())

    def test_strimzi_is_told_the_kubernetes_version_from_the_file_next_to_the_clone(self):
        p = self.tmp / "v2.patch"
        p.write_text(images.patch_text(HUB, "/var/lib/tossi/smo-agent/it-dep.k8s-version"))
        self.assertEqual(self.apply(patch=p).returncode, 0)
        line = next(x for x in self.read("install-onap.sh").splitlines() if "helm upgrade --install strimzi-kafka-operator" in x)
        self.assertIn("--set 'extraEnvs[0].name=STRIMZI_KUBERNETES_VERSION' --set-file 'extraEnvs[0].value=/var/lib/tossi/smo-agent/it-dep.k8s-version'", line)

    def test_an_earlier_agents_images_only_patch_comes_off_and_the_current_one_goes_on(self):
        old, new = self.tmp / "v1.patch", self.tmp / "v2.patch"
        old.write_text(images.legacy_patch_text(HUB))
        new.write_text(images.patch_text(HUB, "/x.k8s-version"))
        self.assertEqual(self.apply(patch=old).returncode, 0)                         # what an earlier agent left on the clone
        self.assertNotEqual(self.apply("--check", patch=new).returncode, 0)           # the current one does not go on over it
        self.assertEqual(self.apply("--reverse", "--check", patch=old).returncode, 0)
        self.assertEqual(self.apply("--reverse", patch=old).returncode, 0)
        self.assertEqual(self.apply(patch=new).returncode, 0)
        self.assertIn("STRIMZI_KUBERNETES_VERSION", self.read("install-onap.sh"))

    def test_the_version_lines_strimzi_takes(self):
        k136 = json.dumps({"major": "1", "minor": "36", "emulationMajor": "1", "emulationMinor": "36", "minCompatibilityMajor": "1",
                           "minCompatibilityMinor": "35", "gitVersion": "v1.36.5", "gitCommit": "ad950d1c", "gitTreeState": "clean",
                           "buildDate": "2026-09-23T17:07:02Z", "goVersion": "go1.26.8", "compiler": "gc", "platform": "linux/amd64"})
        got = images.strimzi_version(k136)
        self.assertEqual(got.splitlines(), ["major=1", "minor=36", "gitVersion=v1.36.5", "gitCommit=ad950d1c", "gitTreeState=clean",
                                            "buildDate=2026-09-23T17:07:02Z", "goVersion=go1.26.8", "compiler=gc", "platform=linux/amd64"])
        self.assertNotIn("emulation", got)
        self.assertIn("minor=27\n", images.strimzi_version('{"major": "1", "minor": "27+", "gitVersion": "v1.27.3-eks"}'))
        for bad in ("", "not json", "[]", '{"gitVersion": "v1.30.1"}'):
            with self.assertRaises(ValueError):
                images.strimzi_version(bad)

    def test_the_patch_of_another_account_is_a_different_patch(self):
        other = self.tmp / "other.patch"
        other.write_text(images.patch_text("otherhub"))
        self.apply()
        self.assertNotEqual(self.apply("--reverse", "--check", patch=other).returncode, 0)    # the account that is there is not otherhub
        self.assertEqual(self.apply("--reverse", patch=self.p).returncode, 0)
        self.assertEqual(self.apply("--check", patch=other).returncode, 0)
        self.assertEqual(self.apply(patch=other).returncode, 0)
        self.assertIn('TOSSI_IMAGE_HUB="otherhub"', self.read("preconfigure-smo.sh"))

    def test_the_post_renderer_renames_what_a_chart_builds_and_leaves_the_rest(self):
        self.apply()
        sample = "\n".join(['        image: "nexus3.o-ran-sc.org:10002/a1-simulator:2.8.1"', "          image: docker.io/prom/mysqld-exporter:v0.15.1",
                            f"  image: docker.io/{HUB}/kong:3.4", "      - image: quay.io/strimzi/kafka:0.45.0-kafka-3.9.0",
                            "  image: 'nexus3.onap.org:10001/onap/sdnc-image:2.6.1'", "  image: busybox:1.28", '  MARIADB_OPERATOR_IMAGE: "ghcr.io/x/y:1"']) + "\n"
        out = subprocess.run([str(self.dep / SCRIPTS / "tossi-image-hub.sh")], input=sample, capture_output=True, text=True).stdout.splitlines()
        self.assertEqual(out, [f'        image: "docker.io/{HUB}/a1-simulator:2.8.1"', f"          image: docker.io/{HUB}/mysqld-exporter:v0.15.1",
                               f"  image: docker.io/{HUB}/kong:3.4", f"      - image: docker.io/{HUB}/kafka:0.45.0-kafka-3.9.0",
                               f"  image: 'docker.io/{HUB}/sdnc-image:2.6.1'", "  image: busybox:1.28", '  MARIADB_OPERATOR_IMAGE: "ghcr.io/x/y:1"'])

    def test_the_hook_goes_to_the_calls_that_need_it_and_to_no_other(self):
        self.apply()
        self.assertEqual(len(re.findall(r"helm deploy --debug onap .* --post-renderer", self.read("install-onap.sh"))), 1)
        self.assertEqual(len(re.findall(r"helm upgrade --install oran-nonrtric .* --post-renderer", self.read("install-nonrtric.sh"))), 1)
        self.assertEqual(len(re.findall(r"helm upgrade --install oran-smo .* --post-renderer", self.read("install-smo.sh"))), 1)


class Deploy(Base):
    def hub_files(self, w):
        return sorted(p.name for p in (w.dep / "smo-install" / "helm-override").glob("tossi-*"))

    def apply_calls(self, w, kind="plain"):
        lines = [x for x in w.calls("git") if " apply " in f" {x} "]
        if kind == "plain":
            return [x for x in lines if "--check" not in x and "--reverse" not in x]
        return [x for x in lines if "--reverse" in x and "--check" not in x]

    def test_a_deploy_checks_the_hub_then_patches_the_scripts_and_writes_the_flavour(self):
        w, d = self.world("ok")
        job = finish(d, d.deploy({}))
        log = job.log_path.read_text()
        self.assertEqual(job.state, "ok", log)
        self.assertRegex(log, rf"ok  Images on Docker Hub \({HUB}\)")
        self.assertIn("== Use our Docker Hub images", log)
        self.assertIn(f"the install scripts of it/dep now take every image from the Docker Hub account {HUB}", log)
        self.assertLess(log.index("Check the cluster"), log.index("Use our Docker Hub images"))
        self.assertLess(log.index("Use our Docker Hub images"), log.index("Install the prerequisites"))
        self.assertEqual(len(self.apply_calls(w)), 1)
        self.assertEqual(d.state()["hub_patch"], {"hub": HUB, "v": 2})
        name = components.flavour_name(components.selection(None))
        onap = yaml.safe_load((w.dep / "smo-install" / "helm-override" / name / "onap-flavour-config.yaml").read_text())
        self.assertEqual(onap["sdnc"]["image"], f"{HUB}/sdnc-image:2.6.1")
        self.assertEqual(d.status()["image_hub"], HUB)

    def test_a_deploy_on_kubernetes_1_36_hands_strimzi_the_version(self):
        w, d = self.world("ok")
        (w.fake / "version.json").write_text(json.dumps({"major": "1", "minor": "36", "emulationMajor": "1", "gitVersion": "v1.36.5"}))
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertIn("Strimzi is told the cluster's Kubernetes version", job.log_path.read_text())
        self.assertEqual(Path(f"{w.dep}.k8s-version").read_text(), "major=1\nminor=36\ngitVersion=v1.36.5\n")

    def test_a_cluster_whose_version_cannot_be_read_stops_before_anything_is_installed(self):
        w, d = self.world("ok")
        (w.fake / "version.json").write_text("<html>proxy error</html>")
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "failed")
        self.assertIn("Kubernetes version could not be read", job.log_path.read_text())
        self.assertEqual(w.ran("install"), 0)

    def test_a_reinstall_finds_the_patch_there_and_does_not_apply_it_again(self):
        w, d = self.world("ok")
        finish(d, d.deploy({}))
        job = finish(d, d.deploy({}, reinstall=True))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertIn(f"the install scripts already use the Docker Hub account {HUB}", job.log_path.read_text())
        self.assertEqual(len(self.apply_calls(w)), 1)                                   # applied once, ever

    def test_another_account_takes_the_old_patch_off_first(self):
        w, d = self.world("ok")
        finish(d, d.deploy({}))
        os.environ.update(w.env)
        cfg = Config(state_dir=w.state, dep_dir=w.dep, poll_s=0, settle_samples=2, fail_grace_s=0, converge_s=3600, gone_s=5, monitor_s=0,
                     k8s_leftovers=("fake-kubeadm",), k8s_folders=("/nonexistent-smo-test",), kubelet_config=str(w.root / "kubelet-config.yaml"), image_hub="otherhub")
        d2 = __import__("smo_agent.engine", fromlist=["Deployer"]).Deployer(cfg, sleep=lambda s: None)
        job = finish(d2, d2.deploy({}, reinstall=True))
        self.assertEqual(job.state, "ok", job.log_path.read_text())
        self.assertEqual(len(self.apply_calls(w, "reverse")), 1)                       # the first account's patch off ...
        self.assertEqual(len(self.apply_calls(w)), 2)                                   # ... and the new one on
        self.assertEqual(d2.state()["hub_patch"], {"hub": "otherhub", "v": 2})

    # ---- every image must be on the hub, or nothing happens -------------------------------------------------------------------------
    def test_the_check_asks_docker_hub_for_every_image_of_the_choice(self):
        w, d = self.world("ok")
        rep = d.check()
        ck = next(c for c in rep["checks"] if c["name"].startswith("Images on Docker Hub"))
        self.assertTrue(ck["ok"], ck)
        self.assertEqual(rep["verdict"], "ready" if not rep["prepare"] else "prepare")
        heads = [x for x in w.calls("curl") if "/manifests/" in x]
        self.assertEqual(len(heads), len(images.required(components.selection(None), HUB)))   # the default choice
        self.assertTrue(all(f"/v2/{HUB}/" in x for x in heads))
        self.assertIn(f"all {len(heads)} images of this choice on {HUB}", ck["need"])

    def test_a_missing_image_blocks_the_check_by_name_and_says_who_must_push(self):
        w, d = self.world("ok")
        (w.fake / "hub-missing").write_text(f"{HUB}/sdnc-image:2.6.1\n{HUB}/kubectl:1.25.15\n")
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        block = " ".join(p["text"] for p in rep["problems"] if p["level"] == "block")
        self.assertIn(f"{HUB}/sdnc-image:2.6.1", block)
        self.assertIn(f"{HUB}/kubectl:1.25.15", block)
        self.assertIn("2 of 70 are not on", block)
        self.assertIn("the admin team must push the images from /home/four/sushant/images-oci first", block)

    def test_a_repository_that_is_not_there_yet_is_missing_too(self):
        w, d = self.world("ok")
        (w.fake / "hub-private").write_text(f"{HUB}/policy-api:4.2.0\n")               # Docker Hub's 401: not pushed yet, or private
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        self.assertIn(f"{HUB}/policy-api:4.2.0", " ".join(p["text"] for p in rep["problems"]))

    def test_docker_hub_not_answering_blocks_and_says_so(self):
        w, d = self.world("ok")
        (w.fake / "hub-down").write_text("1")
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        text = " ".join(p["text"] for p in rep["problems"])
        self.assertIn("Docker Hub did not answer", text)
        self.assertNotIn("are not on", text)

    def test_a_deploy_with_a_missing_image_stops_at_the_check_and_changes_nothing(self):
        w, d = self.world("ok")
        (w.fake / "hub-missing").write_text(f"{HUB}/mariadb:11.1.2\n")
        before = self.hub_files(w)
        job = finish(d, d.deploy({}))
        self.assertEqual(job.state, "failed")
        st = d.state()
        self.assertEqual(st["phase"], "failing")
        self.assertIn(f"{HUB}/mariadb:11.1.2", st["reason"])
        self.assertIn("the admin team must push the images from /home/four/sushant/images-oci first", st["reason"])
        self.assertEqual(self.hub_files(w), before)                                      # no flavour folder
        self.assertEqual([x for x in w.calls("git") if "clone" in x or " apply " in f" {x} "], [])
        self.assertEqual([x for x in w.calls("helm") if x.split()[0] in ("upgrade", "install", "deploy", "repo", "plugin") and x != "plugin list"], [])   # only reads
        self.assertEqual(w.ran("setup") + w.ran("install "), 0)
        self.assertFalse(st.get("installed"))
        self.assertNotIn("hub_patch", st)

    def test_the_images_of_a_component_that_is_off_are_not_asked_for(self):
        w, d = self.world("ok")
        (w.fake / "hub-missing").write_text(f"{HUB}/nonrtric-plt-a1policymanagementservice:2.11.0\n")
        self.assertEqual(d.check({"pms": False})["verdict"], "ready" if not d.check({"pms": False})["prepare"] else "prepare")
        self.assertEqual(d.check()["verdict"], "incompatible")

    def test_there_is_no_fallback_to_the_original_registries(self):
        w, d = self.world("ok")
        (w.fake / "hub-missing").write_text(f"{HUB}/sdnc-image:2.6.1\n")
        finish(d, d.deploy({}))
        log = "".join(x for x in [(d.jobs[0].log_path.read_text())])
        for bad in ("nexus3.onap.org", "quay.io/strimzi", "ghcr.io/mariadb"):
            self.assertNotIn(bad, " ".join(w.calls("helm")))
        self.assertEqual(d.state()["phase"], "failing")
        self.assertNotIn("fall back", log.lower())


class Render(unittest.TestCase):
    """The real charts, rendered offline (`helm template`: no cluster): every image is a hub image. Skipped, with the reason, where helm or the
    network is not there."""
    @classmethod
    def setUpClass(cls):
        import sys
        # the real helm: other tests put a fake one first on PATH
        real_helm = shutil.which("helm", path="/usr/local/bin:/usr/bin:/bin:/snap/bin")
        if not real_helm:
            raise unittest.SkipTest("helm is not installed: the charts cannot be rendered")
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
        import hub_overrides as H
        cls.H = H
        cls.tmp = Path(os.environ.get("TOSSI_SMO_TEST_HELM_HOME") or tempfile.mkdtemp(prefix="smo-hub-test-"))
        cls.helm = H.Helm(cls.tmp, real_helm)
        try:
            cls.helm.prepare()
        except Exception as e:  # noqa: BLE001
            raise unittest.SkipTest(f"the charts could not be downloaded ({str(e)[:120]}): no network, or the repositories are down")
        dep = cls.tmp / "dep"
        shutil.copytree(FIX / "it-dep", dep, dirs_exist_ok=True)
        # the values exactly as the agent writes them (components.write_flavour -> images.overrides): the raw file plus the
        # replaced images' own names and tags (MinIO, RANPM); the raw file alone left mc:<old tag> (Q173)
        hub_onap, hub_oran = images.overrides(HUB)
        data = {"onap": hub_onap, "oran": hub_oran}
        sub = lambda o: o  # noqa: E731 — overrides() has put the hub in already
        # the post-renderer exactly as the patch ships it
        body = images.patch_text(HUB).split("+++ b/smo-install/scripts/sub-scripts/tossi-image-hub.sh\n")[1]
        cls.post = cls.tmp / "tossi-image-hub.sh"
        cls.post.write_text("\n".join(x[1:] for x in body.splitlines() if x.startswith("+")) + "\n")
        cls.post.chmod(0o755)
        cls.out = {}
        for label, sel in (("recommended", REC), ("full", FULL)):
            onap, oran = H.flavour_overrides(sel, dep)
            cls.out[label] = {"values": H._rendered(cls.helm, onap, oran, sub(data["onap"]), sub(data["oran"])),
                              "post": H._rendered(cls.helm, onap, oran, sub(data["onap"]), sub(data["oran"]), post_renderer=str(cls.post)),
                              "none": H._rendered(cls.helm, onap, oran, {}, {})}

    @classmethod
    def tearDownClass(cls):
        if not os.environ.get("TOSSI_SMO_TEST_HELM_HOME"):
            shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_without_the_values_the_charts_pull_from_the_original_registries(self):
        # (so the next test is not satisfied by accident)
        for label, r in self.out.items():
            self.assertTrue(all(not i.startswith(f"docker.io/{HUB}/") for i in r["none"]), label)
            self.assertTrue(any(i.startswith("nexus3.onap.org") for i in r["none"]))

    def test_the_values_alone_leave_exactly_the_two_images_no_value_reaches(self):
        for label, r in self.out.items():
            left = {i for i in r["values"] if not i.startswith(f"docker.io/{HUB}/")}
            self.assertEqual(left, {"nexus3.o-ran-sc.org:10002/a1-simulator:2.8.1", "docker.io/prom/mysqld-exporter:v0.15.1"}, label)

    def test_every_image_rendered_is_a_hub_image_with_its_sources_tag(self):
        for label, sel in (("recommended", REC), ("full", FULL)):
            got = self.out[label]["post"]
            req = {r["target"] for r in images.required(sel, HUB) if r["via"] == "charts"}
            for im in got:
                self.assertRegex(im, rf"^docker\.io/{HUB}/[^/:]+:[^/:]+$", f"{label}: {im}")        # flat, ours, with a tag
                self.assertIn(im.replace("docker.io/", "", 1), req, f"{label}: {im} is not a target of a source image (a different tag?)")
            self.assertEqual({i.replace("docker.io/", "", 1) for i in got}, req, label)             # and every source image is rendered
            for bad in ("nexus3.", "quay.io", "ghcr.io"):
                self.assertFalse(any(bad in i for i in got), bad)

    def test_the_acl_fix_renders_the_star_group_for_the_five_participants(self):
        H = self.H
        dep = self.tmp / "dep"
        onap, _ = H.flavour_overrides(REC, dep)
        text = H.only(self.helm.template(self.helm.chart("onap"), "onap", "onap", H.deep(onap, {k: {"enabled": False} for k in H._deps(self.helm.chart("onap")) if k not in {"cps", "dcaegen2-services", "mariadb-galera", "policy", "postgres", "sdnc", "strimzi"}})),
                      {"policy"})
        users = [d for d in yaml.safe_load_all(text) if isinstance(d, dict) and d.get("kind") == "KafkaUser" and "ppnt" in d["metadata"]["name"]]
        self.assertEqual(len(users), 5)
        for u in users:
            self.assertIn(("group", "*"), [(a["resource"]["type"], a["resource"]["name"]) for a in u["spec"]["authorization"]["acls"]])

    def test_the_operators_the_scripts_install_use_only_hub_images(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        dep = repo(tmp)
        real("apply", "-", cwd=dep, inp=images.patch_text(HUB))
        pre = (dep / SCRIPTS / "preconfigure-smo.sh").read_text()
        onap = (dep / SCRIPTS / "install-onap.sh").read_text()

        def sets(text, release):
            line = next(x for x in text.splitlines() if f"helm upgrade --install {release} " in x)
            toks = shlex.split(line.replace("&", " ").replace("$TOSSI_IMAGE_HUB", HUB).replace("$NEXUS_PROXY_DOCKER_IO_REPO", "docker.io"))
            return [toks[i + 1] for i, t in enumerate(toks) if t == "--set"]
        out = {
            "openebs": self.helm.template(self.helm.chart("openebs"), "openebs", "openebs", {}, sets(pre, "openebs")),
            "mariadb-operator": self.helm.template(self.helm.chart("mariadb-operator-26"), "mariadb-operator", "mariadb-operator", {}, sets(pre, "mariadb-operator")),
            "strimzi": self.helm.template(self.helm.chart("strimzi-kafka-operator"), "strimzi-kafka-operator", "strimzi-system", {}, sets(onap, "strimzi-kafka-operator"))}
        for name, text in out.items():
            for bad in ("nexus3.", "quay.io", "ghcr.io", "bitnamilegacy", "docker.io/openebs", "docker.io/strimzi"):
                self.assertNotIn(bad, text, f"{name}: {bad}")
        for name, text in out.items():
            ims = {m for m in re.findall(r'(?:image:|value:|MARIADB_OPERATOR_IMAGE:)\s*"?(docker\.io/[^\s"]+)"?', text)}
            self.assertTrue(ims, name)
            self.assertTrue(all(i.startswith(f"docker.io/{HUB}/") for i in ims), f"{name}: {sorted(ims)}")
        # and the images the operators run are the ones the list asks the hub for
        need = {r["target"] for r in images.required(REC, HUB) if r["via"] == "install scripts"}
        seen = {m.replace("docker.io/", "", 1) for t in out.values() for m in re.findall(r"(docker\.io/[^\s\"']+)", t)}
        self.assertTrue(need <= seen, sorted(need - seen))


if __name__ == "__main__":
    unittest.main()
