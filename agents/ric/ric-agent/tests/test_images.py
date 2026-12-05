# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The RIC from our own Docker Hub: the ONLY source of its images. Every image is docker.io/<hub>/<name>:<same tag>; there is no "off" mode and
no fallback to the ONAP, O-RAN SC, quay or GHCR registries.

Three layers: the recipe keys (pure), the proof that `helm template` renders exactly those images for the 11 default components (golden
files made from a REAL offline render; re-rendered here when a pristine m-release checkout and helm are on the machine), and the preflight
check against the hub (the fake world, whose fake Docker Hub holds the 18 images unless a test removes some)."""
import json
import os
import tempfile
import unittest
from pathlib import Path

import yaml

from ric_agent import images, recipe
from ric_agent.config import Config
from tests import render_images as R
from tests.test_agent import Base, finish

GOLD = Path(__file__).parent / "golden"
BASE = yaml.safe_load((GOLD / "example_recipe_oran_m_release.yaml").read_text())
MAP = json.loads((GOLD / "image-map-ric.json").read_text())["images"]
HUB = "tossifoundation"


def on(hub=HUB, **kw):
    c = Config(image_hub=hub, **kw)
    return recipe.build(BASE, c, "192.0.2.10")


UPSTREAM = ("nexus3.", "ghcr.io", "quay.io", "gcr.io", "registry.k8s.io", "onap/")


def dig(d, path):
    for p in path.split("."):
        d = d[p]
    return d


class RecipeKeys(unittest.TestCase):
    def test_our_hub_is_the_default_and_the_recipe_never_names_an_upstream_registry(self):
        self.assertEqual(Config().image_hub, "tossifoundation")
        r = recipe.build(BASE, Config(), "192.0.2.10")
        dump = json.dumps(r)
        self.assertIn("docker.io/tossifoundation", dump)
        self.assertFalse([u for u in UPSTREAM if u in dump], [u for u in UPSTREAM if u in dump])
        self.assertEqual(r["a1mediator"]["image"]["registry"], "docker.io/tossifoundation")

    def test_an_empty_hub_is_the_default_never_off(self):
        self.assertEqual(Config(image_hub="").image_hub, "tossifoundation")
        self.assertEqual(Config(image_hub="  ").image_hub, "tossifoundation")
        self.assertEqual(recipe.build(BASE, Config(image_hub=""), "192.0.2.10"), recipe.build(BASE, Config(), "192.0.2.10"))
        os.environ["TOSSI_RIC_IMAGE_HUB"] = ""
        try:
            self.assertEqual(Config.from_env().image_hub, "tossifoundation")
        finally:
            del os.environ["TOSSI_RIC_IMAGE_HUB"]

    def test_another_hub_account_can_be_named(self):
        r = recipe.build(BASE, Config(image_hub="tossi-images"), "192.0.2.10")
        self.assertEqual(r["kong"]["image"]["repository"], "docker.io/tossi-images/kong")
        self.assertNotIn("tossifoundation", json.dumps(r))

    def test_every_image_is_set_with_the_name_under_the_hub_and_the_same_tag(self):
        r = on()
        for path, shape, source in images.ENTRIES:
            name, tag = images.split(source)
            node = dig(r, path)
            if shape == "rnt":
                self.assertEqual((node["registry"], node["name"], str(node["tag"])), (f"docker.io/{HUB}", name.split("/")[-1], tag), path)
            else:
                self.assertEqual((node["repository"], str(node["tag"])), (f"docker.io/{HUB}/{name.split('/')[-1]}", tag), path)

    def test_the_agents_own_kong_settings_are_still_there(self):
        r = on()
        self.assertEqual((r["kong"]["proxy"]["http"]["nodePort"], r["kong"]["ingressController"]["ingressClass"], r["kong"]["manager"]),
                         (32180, "ric-kong", {"type": "ClusterIP"}))

    def test_the_entries_cover_exactly_the_images_the_ric_pulls_today(self):
        self.assertEqual(images.sources(), sorted(m["source"] for m in MAP))
        self.assertEqual(sorted(images.hub_ref(s, HUB) for s in images.sources()), sorted(m["target"] for m in MAP))

    def test_the_19_value_paths_are_these_and_none_is_dropped(self):
        # found in the pristine m-release charts and proven by the offline render: a path dropped here is an image that still comes from upstream
        want = {"a1mediator.image", "appmgr.image.init", "appmgr.image.appmgr", "dbaas.image", "e2mgr.image", "e2term.alpha.image", "rtmgr.image",
                "submgr.image", "vespamgr.image", "o1mediator.image", "alarmmanager.image", "common.tillers.ricxapp.image.tillerTLSSecrets",
                "common.tillers.ricxapp.image.tiller", "kong.image", "kong.ingressController.image", "prometheus.server.image",
                "prometheus.alertmanager.image", "prometheus.configmapReload.prometheus.image", "prometheus.configmapReload.alertmanager.image"}
        self.assertEqual({p for p, _, _ in images.ENTRIES}, want)
        self.assertEqual(len(images.ENTRIES), 19)

    def test_a_tag_the_recipe_itself_names_wins(self):
        base = yaml.safe_load(yaml.safe_dump(BASE))
        base["a1mediator"]["image"]["tag"] = "9.9.9"
        r = recipe.build(base, Config(image_hub=HUB), "192.0.2.10")
        self.assertEqual(r["a1mediator"]["image"]["tag"], "9.9.9")           # a newer recipe pulls its own tag: the hub must have it

    def test_a_hub_that_is_not_a_namespace_is_a_problem_and_never_a_recipe(self):
        for bad in ("A b", "x/y", "-a", "a" * 70):
            self.assertTrue(any("TOSSI_RIC_IMAGE_HUB" in p for p in Config(image_hub=bad).problems()), bad)
            with self.assertRaises(ValueError):
                images.apply(BASE, bad)
        self.assertEqual([p for p in Config(image_hub=HUB).problems() if "IMAGE_HUB" in p], [])

    def test_only_docker_hub_has_to_be_reachable(self):
        self.assertEqual(Config().registries, ("registry-1.docker.io",))

    def test_the_env_setting_is_read_and_trimmed(self):
        os.environ["TOSSI_RIC_IMAGE_HUB"] = " tossi-images "
        try:
            self.assertEqual(Config.from_env().image_hub, "tossi-images")
        finally:
            del os.environ["TOSSI_RIC_IMAGE_HUB"]
        self.assertEqual(Config.from_env().image_hub, "tossifoundation")


class Rendered(unittest.TestCase):
    """What `helm template` gives for the 11 default components (golden files from a real offline render of the pinned m-release charts).
    `up` is the UNMODIFIED upstream recipe (what the charts pull on their own: the 18 images this work replaces); `hub` is the agent's recipe."""
    up = json.loads((GOLD / "rendered-images-upstream.json").read_text())
    hub = json.loads((GOLD / "rendered-images-hub-on.json").read_text())

    def test_the_upstream_charts_pull_exactly_the_18_images_the_live_ric_pulled(self):
        self.assertEqual(sorted({i for v in self.up.values() for i in v}), sorted(m["source"] for m in MAP))

    def test_every_image_rendered_is_a_hub_image_with_the_sources_tag_and_every_target_is_used(self):
        targets = {m["target"]: m for m in MAP}
        seen = set()
        for comp, lst in self.hub.items():
            for im in lst:
                self.assertTrue(im.startswith(f"docker.io/{HUB}/"), (comp, im))
                t = im[len("docker.io/"):]
                self.assertIn(t, targets, (comp, im))
                self.assertEqual(t.rsplit(":", 1)[1], targets[t]["tag"])
                seen.add(t)
        self.assertEqual(seen, set(targets))

    def test_each_component_renders_the_same_number_of_images_as_upstream(self):
        self.assertEqual({c: len(v) for c, v in self.up.items()}, {c: len(v) for c, v in self.hub.items()})

    @unittest.skipUnless(R.have_helm() and R.find_checkout(Config().sha), "needs helm and a pristine ric-dep checkout at the pinned commit "
                         "(TOSSI_RIC_TEST_DEP=<dir>): the golden files above were made from one")
    def test_a_fresh_offline_render_equals_the_golden_files(self):
        dep = R.find_checkout(Config().sha)
        with tempfile.TemporaryDirectory() as td:
            for name, rec, gold in (("upstream", BASE, self.up), ("hub", recipe.build(BASE, Config(), "192.0.2.10"), self.hub)):
                got = R.render(dep, rec, Path(td) / name)
                self.assertEqual({c: sorted(v) for c, v in got.items()}, gold, name)


class HubCheck(Base):
    def test_the_check_asks_our_hub_and_only_our_hub(self):
        w, d = self.world()
        rep = d.check()
        by = {c["name"]: c for c in rep["checks"]}
        self.assertEqual(rep["verdict"], "ready", rep["problems"])
        self.assertTrue(by["Images exist"]["ok"])
        self.assertIn(HUB, by["Images exist"]["need"])
        urls = w.calls("curl")
        self.assertTrue(any(f"registry-1.docker.io/v2/{HUB}/ric-plt-appmgr/manifests/0.5.10" in u for u in urls), urls[-5:])
        self.assertFalse(any(("nexus3" in u or "ghcr.io" in u or "quay.io" in u) for u in urls), [u for u in urls if "nexus3" in u or "ghcr" in u])
        self.assertEqual([n for n in by if n.startswith("Registry")], ["Registry registry-1.docker.io"])

    def test_every_one_of_the_18_images_is_looked_up_under_the_hub(self):
        w, d = self.world()
        d.check()
        asked = {u.split("/v2/")[1] for u in w.calls("curl") if "/manifests/" in u}
        want = {f"{n}/manifests/{t}" for n, t in images.hub_images(HUB)}
        self.assertEqual(asked, want)
        self.assertEqual(len(want), 18)

    def test_an_image_that_is_not_on_the_hub_yet_blocks_names_it_and_says_who_pushes(self):
        w, d = self.world()
        w.hub_drops(f"{HUB}/ric-plt-appmgr:0.5.10")
        rep = d.check()
        self.assertEqual(rep["verdict"], "incompatible")
        pr = [p for p in rep["problems"] if "Images exist" in p["text"]]
        self.assertTrue(pr and f"docker.io/{HUB}/ric-plt-appmgr:0.5.10" in pr[0]["text"], rep["problems"])
        self.assertIn("The admin team must push the images from /home/four/sushant/images-oci first", pr[0]["fix"])
        self.assertIn("never falls back", pr[0]["fix"])

    def test_a_repository_that_does_not_exist_yet_answers_401_and_is_missing_not_unknown(self):
        # the real Docker Hub answers 401 UNAUTHORIZED, not 404, for a repository nobody has pushed yet (seen 2026-11-20): that is an
        # image the nodes cannot pull, so the check names it as missing and never says "all there"
        w, d = self.world()
        w.hub_holds()
        rep = d.check()
        pr = [p for p in rep["problems"] if "Images exist" in p["text"]]
        self.assertTrue(pr and "are missing" in pr[0]["text"], rep["problems"])
        self.assertFalse([p for p in rep["problems"] if "not looked up" in p["text"]])
        asked = [c for c in w.calls("curl") if "tossifoundation/kong/manifests/3.6" in c]
        self.assertEqual(len(asked), 1, asked)                                  # a 401 is an answer: it is not asked again

    def test_a_missing_tag_in_a_repository_that_is_there_answers_404_and_is_missing(self):
        w, d = self.world()
        w.hub_holds(*[f"{n}:{t}" for n, t in images.hub_images(HUB) if (n, t) != (f"{HUB}/kong", "3.6")], f"{HUB}/kong:3.5")
        pr = [p for p in d.check()["problems"] if "Images exist" in p["text"]][0]
        self.assertIn(f"docker.io/{HUB}/kong:3.6", pr["text"])

    def test_no_token_from_the_auth_server_is_unknown_never_missing(self):
        w, d = self.world()
        w.route("auth.docker.io", 0)                                          # the auth server does not answer at all
        rep = d.check()
        self.assertFalse([p for p in rep["problems"] if "Images exist" in p["text"]], rep["problems"])
        self.assertTrue([p for p in rep["problems"] if "not looked up" in p["text"]], rep["problems"])

    def test_every_missing_image_is_named_not_just_the_first_few(self):
        w, d = self.world()
        w.hub_holds()                                                       # nothing has been pushed yet
        pr = [p for p in d.check()["problems"] if "Images exist" in p["text"]][0]
        for n, t in images.hub_images(HUB):
            self.assertIn(f"docker.io/{n}:{t}", pr["text"])

    def test_nothing_pushed_at_all_means_a_deploy_stops_at_the_check_and_changes_nothing(self):
        w, d = self.world()
        w.hub_holds()
        job = finish(d, d.deploy())
        self.assertEqual((job.state, d.state()["phase"]), ("failed", "failing"))
        self.assertFalse(d.state().get("installed"))
        self.assertIn("admin team must push the images", job.log_path.read_text() + d.state()["reason"])
        self.assertEqual(w.ran("install") + w.ran("namespaces-deleted") + w.ran("patch-applied"), 0)
        self.assertEqual([m for m in w.markers() if m.startswith(("helm-install", "install-recipe"))], [])
        self.assertFalse(any("clone" in c or "checkout" in c for c in w.calls("git")))       # not even fetched

    def test_a_missing_image_never_makes_the_agent_pull_from_an_upstream_registry(self):
        w, d = self.world()
        w.hub_drops(f"{HUB}/ric-plt-a1:3.2.3")
        finish(d, d.deploy())
        self.assertFalse(any(("nexus3" in u or "ghcr.io" in u or "quay.io" in u) for u in w.calls("curl")))
        self.assertEqual(w.ran("install"), 0)

    def test_a_deploy_writes_the_hub_recipe_on_the_server_and_nothing_else(self):
        w, d = self.world()
        job = finish(d, d.deploy())
        self.assertEqual((job.state, d.state()["phase"]), ("ok", "healthy"), job.log_path.read_text()[-1500:])
        text = (w.remote / "recipe.yaml").read_text()
        r = yaml.safe_load(text)
        self.assertEqual(r["a1mediator"]["image"], {"registry": f"docker.io/{HUB}", "name": "ric-plt-a1", "tag": "3.2.3"})
        self.assertEqual(r["kong"]["image"]["repository"], f"docker.io/{HUB}/kong")
        self.assertFalse([u for u in UPSTREAM if u in text], [u for u in UPSTREAM if u in text])

    def test_the_patch_step_stays_idempotent_with_the_hub_recipe(self):
        w, d = self.world()
        job = finish(d, d.deploy())
        self.assertEqual((job.state, w.ran("patch-applied")), ("ok", 1))
        finish(d, d.stop())
        self.assertEqual(d.state()["phase"], "idle")
        job = finish(d, d.deploy())
        self.assertEqual(job.state, "ok")
        self.assertEqual(w.ran("patch-applied"), 1)                 # already applied: not applied twice
        self.assertIn("applied already", job.log_path.read_text())
        r = yaml.safe_load((w.remote / "recipe.yaml").read_text())
        self.assertEqual(r["kong"]["ingressController"]["image"]["repository"], f"docker.io/{HUB}/kubernetes-ingress-controller")

    def test_a_running_ric_is_only_watched_so_missing_images_do_not_touch_it(self):
        w, d = self.world()
        job = finish(d, d.deploy())
        self.assertEqual(d.state()["phase"], "healthy")
        w.hub_holds()                                               # the hub loses its images: an installed RIC is still just watched
        before = (w.ran("install"), w.ran("namespaces-deleted"))
        d.watch_once()
        self.assertEqual((w.ran("install"), w.ran("namespaces-deleted")), before)
        self.assertEqual(d.state()["phase"], "healthy")


if __name__ == "__main__":
    unittest.main()
