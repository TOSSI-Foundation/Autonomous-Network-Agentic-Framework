# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
change.py — structured change requests to the core deploy agent (operator 2026-11-28: "tell it to change this NF's
image instead of changing its logic"), no model needed:
  set-image {nf, image}: the release's pin for that NF (release.yaml) becomes the new image — checked first (the NF is one
                         the release pins, the image exists on Docker Hub), planned (old -> new), written only with apply;
                         the next core deploy rolls out just that NF (its step compares the running image with the pin)
  undo: puts back the pin the last set-image replaced
"""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

_IMAGE = re.compile(r"^(?:docker\.io/)?([a-z0-9][a-z0-9._/-]{0,200}):([A-Za-z0-9._-]{1,128})$")


def _pin_line(nf: str) -> re.Pattern:
    return re.compile(rf"^(\s+{re.escape(nf)}:\s*)(\S+)(.*)$", re.M)


def on_docker_hub(image: str, timeout: float = 10) -> tuple[bool | None, str]:
    """Does this image exist on Docker Hub? (True / False / None when Docker Hub could not be asked)."""
    m = _IMAGE.match(image)
    if not m:
        return False, "not an image name with a tag (repository:tag)"
    repo, tag = m.group(1), m.group(2)
    if "/" not in repo:
        repo = "library/" + repo
    try:
        with urllib.request.urlopen(f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{repo}:pull",
                                    timeout=timeout) as r:
            tok = json.loads(r.read()).get("token", "")
        req = urllib.request.Request(f"https://registry-1.docker.io/v2/{repo}/manifests/{tag}", method="HEAD", headers={
            "Authorization": f"Bearer {tok}",
            "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, "
                      "application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json"})
        with urllib.request.urlopen(req, timeout=timeout):
            return True, ""
    except urllib.error.HTTPError as e:
        return (False, f"{repo}:{tag} is not on Docker Hub") if e.code in (401, 404) else (None, f"Docker Hub answered {e.code}")
    except (urllib.error.URLError, OSError, ValueError) as e:
        return None, f"Docker Hub could not be asked: {getattr(e, 'reason', e)}"


def set_image(release_dir: str, state_dir: str, nf: str, image: str, apply: bool, check=on_docker_hub) -> tuple[int, dict]:
    rel = Path(release_dir) / "release.yaml"
    nf, image = str(nf or "").strip().lower(), str(image or "").strip()
    try:
        text = rel.read_text()
    except OSError as e:
        return 500, {"ok": False, "why": f"the release file cannot be read: {e}"}
    m = _pin_line(nf).search(text)
    if not nf or not m:
        known = sorted(set(re.findall(r"^\s{4}([a-z0-9_-]+):\s*\S*/", text, re.M)))
        return 400, {"ok": False, "why": f"the release pins no image named '{nf}'", "known": known}
    if not image.startswith("docker.io/") and "/" in image.split(":")[0] and not image.split("/")[0].count("."):
        image = "docker.io/" + image
    ok, why = check(image)
    if ok is False:
        return 400, {"ok": False, "why": why}
    plan = {"nf": nf, "from": m.group(2), "to": image, "checked": ok is True, "note": why}
    if m.group(2) == image:
        return 200, {"ok": True, "plan": plan, "done": f"{nf} is already pinned to {image}"}
    if not apply:
        return 200, {"ok": True, "plan": plan,
                     "confirm": f"Pin {nf} to {image} (now {m.group(2)})? The next core deploy rolls out only {nf}."}
    rel.write_text(_pin_line(nf).sub(lambda x: f"{x.group(1)}{image}{x.group(3)}", text, count=1))
    hist = Path(state_dir) / "image-changes.jsonl"
    hist.parent.mkdir(parents=True, exist_ok=True)
    with hist.open("a") as f:
        f.write(json.dumps({"at": time.time(), "nf": nf, "from": m.group(2), "to": image}) + "\n")
    return 200, {"ok": True, "plan": plan, "done": f"{nf} is pinned to {image}: Deploy › TossiCore rolls it out (only {nf} changes)"}


def undo(release_dir: str, state_dir: str) -> tuple[int, dict]:
    hist = Path(state_dir) / "image-changes.jsonl"
    try:
        last = json.loads(hist.read_text().strip().splitlines()[-1])
    except (OSError, IndexError, ValueError):
        return 404, {"ok": False, "why": "no image change to undo"}
    code, out = set_image(release_dir, state_dir, last["nf"], last["from"], True, check=lambda i: (True, ""))
    if code == 200:
        lines = hist.read_text().strip().splitlines()[:-2]           # the change and its own undo record
        hist.write_text("\n".join(lines) + ("\n" if lines else ""))
        out["done"] = f"undone: {last['nf']} is pinned to {last['from']} again"
    return code, out
