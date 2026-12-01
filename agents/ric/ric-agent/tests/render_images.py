# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Offline rendering of the RIC's charts: which images does `helm template` give for a recipe?

No cluster, no network, nothing installed: the charts of a pristine ric-dep checkout (the pinned m-release commit, plus the agent's own
patch) are copied to a work folder, their `@local` dependency (ric-common) is pointed at the checkout's own copy, and `helm template` is run
with a Helm home of its own. Used by the tests (when a checkout and a helm binary are there) to PROVE what a recipe pulls.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import yaml

# The fake world of the other tests puts its own fake git and helm first on PATH for the whole test process: the real ones are found HERE, at
# import, before any test has run, and used by absolute path with the PATH as it was.
ORIG_PATH = os.environ.get("PATH", "")
GIT = shutil.which("git")
HELM = shutil.which("helm")
COMPONENTS = ("infrastructure", "dbaas", "appmgr", "rtmgr", "e2mgr", "e2term", "a1mediator", "submgr", "vespamgr", "o1mediator", "alarmmanager")
KINDS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod", "ReplicaSet")


def find_checkout(sha: str) -> Path | None:
    """A ric-dep checkout at `sha` to render from: TOSSI_RIC_TEST_DEP, else the usual places on this machine."""
    cands = [os.environ.get("TOSSI_RIC_TEST_DEP", "")]
    cands += [str(p) for p in Path("/tmp").glob("claude-*/**/scratchpad/ric-pristine")][:3] + ["/home/four/sushant/ric-dep"]
    for c in cands:
        if c and (Path(c) / "helm" / "infrastructure").is_dir():
            r = subprocess.run([GIT or "git", "-C", c, "rev-parse", "HEAD"], capture_output=True, text=True, env={**os.environ, "PATH": ORIG_PATH})
            if r.returncode == 0 and r.stdout.strip() == sha:
                return Path(c)
    return None


def have_helm() -> bool:
    return HELM is not None and GIT is not None


def _pods(doc: dict):
    spec = doc.get("spec") or {}
    tpl = spec.get("template") or {}
    if doc.get("kind") == "CronJob":
        tpl = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
    return (tpl.get("spec") or spec) if doc.get("kind") != "Pod" else spec


def images_of(manifest: str) -> list[str]:
    out = []
    # a chart or two render a tab after a value (invalid YAML to a strict parser, fine to Kubernetes' lenient one): a tab is a space here
    for doc in yaml.safe_load_all(manifest.replace("\t", " ")):
        if not isinstance(doc, dict) or doc.get("kind") not in KINDS:
            continue
        ps = _pods(doc)
        for key in ("initContainers", "containers"):
            out += [c["image"] for c in ps.get(key) or [] if c.get("image")]
    return out


def render(dep: Path, recipe: dict, work: Path, components=COMPONENTS, kube_version: str = "1.32.0") -> dict[str, list[str]]:
    """-> {component: [image, ...]} as `helm template` renders them with `recipe`."""
    work.mkdir(parents=True, exist_ok=True)
    helm = work / "helm-home"
    env = {**os.environ, "PATH": ORIG_PATH, "HELM_CONFIG_HOME": str(helm / "config"), "HELM_CACHE_HOME": str(helm / "cache"), "HELM_DATA_HOME": str(helm / "data"),
           "HELM_REPOSITORY_CONFIG": str(helm / "config" / "repositories.yaml"), "HELM_REPOSITORY_CACHE": str(helm / "cache" / "repository")}
    common = work / "ric-common"
    if not common.exists():
        shutil.copytree(dep / "ric-common" / "Common-Template" / "helm" / "ric-common", common)
    rfile = work / "recipe.yaml"
    rfile.write_text(yaml.safe_dump(recipe, sort_keys=False))
    out: dict[str, list[str]] = {}
    for c in components:
        cdir = work / "charts" / c
        if not cdir.exists():
            shutil.copytree(dep / "helm" / c, cdir, symlinks=False)
            # what an earlier `helm dependency build` left in the checkout is not an input: the dependencies are built again here
            for stale in ("requirements.lock", "Chart.lock"):
                (cdir / stale).unlink(missing_ok=True)
            shutil.rmtree(cdir / "charts", ignore_errors=True)
            req = cdir / "requirements.yaml"
            if req.exists():
                req.write_text(req.read_text().replace('"@local"', f'"file://{common}"'))
            subprocess.run([HELM, "dependency", "build"], cwd=cdir, env=env, capture_output=True, text=True, check=True)
        r = subprocess.run([HELM, "template", "r4", str(cdir), "-f", str(rfile), "--kube-version", kube_version, "-n", "ricplt"],
                           env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"helm template {c}: {r.stderr.strip()[:300]}")
        out[c] = images_of(r.stdout)
    return out
