# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Every image of the SMO comes from our Docker Hub account: there is no other source and no way to switch that off.

The agent installs the O-RAN SC release charts (onap, nonrtric, smo) and three operators (Strimzi, MariaDB, OpenEBS). Left alone they pull
from nexus3.onap.org, nexus3.o-ran-sc.org, quay.io, ghcr.io and Docker Hub. Three things make them pull from `<hub>/<name>:<same tag>`:

  1 the flavour override files the agent writes (components.write_flavour) carry the values that point each chart's images there
    (hub_overrides.json, found from the real charts by tools/hub_overrides.py);
  2 a patch the agent applies to it/dep after the clone (patches/smo-install-hub.patch): the `--set` flags of the operators' `helm` calls in
    the install scripts, and a Helm post-renderer for the images a chart builds where no value reaches (the A1 simulator's repository is
    resolved inside a `range`, the MariaDB exporter's name is written in a common template);
  3 a check before anything is changed: every image of the choice must exist on the hub. One that does not (the admin team has not pushed
    it yet) blocks the deploy, by name.

Docker Hub names are flat (`<account>/<name>:<tag>`): the last part of the source path and the same tag, so
`nexus3.onap.org:10001/onap/sdnc-image:2.6.1` is `<hub>/sdnc-image:2.6.1`.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

DEFAULT_HUB = "tossifoundation"
HUB_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,40}$")
IMAGES_DIR = "/home/four/sushant/images-oci"
PUSH_HINT = f"the admin team must push the images from {IMAGES_DIR} first"
HERE = Path(__file__).resolve().parent
PLACEHOLDER = "@HUB@"
ACCEPT = ("application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, "
          "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")

# Images the operators and the install scripts pull, that no chart renders (found on the live SMO and in the charts of the operators):
# Strimzi's operator and the Kafka it runs (defaultImageRegistry/defaultImageRepository), the MariaDB operator, OpenEBS's provisioner and
# the helper pod it makes for every volume (cleanup-pvc), and OpenEBS's pre-upgrade hook (a pod that is gone when the install ends).
# (source, needs): needs = the component of the choice that needs it, "" = always
OPERATOR_IMAGES = (
    ("quay.io/strimzi/operator:0.45.0", "onap"),
    ("quay.io/strimzi/kafka:0.45.0-kafka-3.9.0", "onap"),
    ("ghcr.io/mariadb-operator/mariadb-operator:26.10.2", "onap"),
    ("nexus3.o-ran-sc.org:10001/openebs/provisioner-localpv:4.3.0", ""),
    ("nexus3.o-ran-sc.org:10001/openebs/linux-utils:4.2.0", ""),
    ("nexus3.o-ran-sc.org:10001/bitnamilegacy/kubectl:1.25.15", ""),
)


# Images whose source no longer exists: MinIO's community images were removed from Docker Hub (2025; live 2026-11-18 minio-0 and
# minio-client never started). Bitnami's build of the SAME MinIO release (2025-06-13, the one the chart pins) replaces the server; its
# client build replaces mc (the chart's client pod only sleeps). On our hub they keep Bitnami's names and tags: the one exception to
# `<name>:<same tag>`. Proven 2026-11-27: the chart's own args, a root-owned world-writable /data (an emptyDir) with the image's user
# 1001, and an S3 round trip (bucket, put, get).
# source (path after the registry) -> (name, tag) on our hub; `value` = the chart values that make the image
REPLACED = {"minio/minio:RELEASE.2025-06-13T11-33-47Z": ("minio", "2025.6.13-debian-12-r2"),
            "minio/mc:RELEASE.2025-08-13T08-35-41Z": ("minio-client", "2025.7.21-debian-12-r3")}
REPLACED_VALUES = ((("common", "minio", "image", "minio"), REPLACED["minio/minio:RELEASE.2025-06-13T11-33-47Z"]),
                   (("common", "minio", "image", "minioclient"), REPLACED["minio/mc:RELEASE.2025-08-13T08-35-41Z"]))

# RANPM built from the SMO team's own source (TOSSI-SMO/nonrtric-plt-ranpm, operator 2026-11-30, Q120): newer than the release
# images the chart names, so on our hub under their own versions with "-tossi1" (built by tossi-build/ranpm-build.sh).
RANPM = {"o-ran-sc/nonrtric-plt-pmlog:1.1.0": ("nonrtric-plt-pmlog", "1.2.0-tossi1"),
         "o-ran-sc/nonrtric-plt-pmproducer:1.1.0": ("nonrtric-plt-pmproducer", "1.2.0-tossi1"),
         "o-ran-sc/nonrtric-plt-ranpm-datafilecollector:1.2.0": ("nonrtric-plt-ranpm-datafilecollector", "1.2.1-tossi1"),
         "o-ran-sc/nonrtric-plt-ranpm-pm-file-converter:1.2.0": ("nonrtric-plt-ranpm-pm-file-converter", "1.2.1-tossi1")}
REPLACED.update(RANPM)
_PFC = RANPM["o-ran-sc/nonrtric-plt-ranpm-pm-file-converter:1.2.0"]
REPLACED_VALUES += ((("ranpm", "nrt-pm-log", "image", "pmlog"), RANPM["o-ran-sc/nonrtric-plt-pmlog:1.1.0"]),
                    (("ranpm", "nrt-pm-producer-json2kafka", "image", "pmproducer"), RANPM["o-ran-sc/nonrtric-plt-pmproducer:1.1.0"]),
                    (("ranpm", "nrt-dfc", "image", "dfc"), RANPM["o-ran-sc/nonrtric-plt-ranpm-datafilecollector:1.2.0"]),
                    (("ranpm", "nrt-kafka-producer-pm-json2influx", "image"), _PFC),
                    (("ranpm", "nrt-kafka-producer-pm-json2kafka", "image"), _PFC),
                    (("ranpm", "nrt-kafka-producer-pm-xml2json", "image"), _PFC))


def replaced(ref: str) -> tuple[str, str] | None:
    """(name, tag) on our hub for an image whose source is gone, else None."""
    return next((nt for src, nt in REPLACED.items() if ref == src or ref.endswith("/" + src)), None)


def hub_of(value) -> str:
    """The account the images come from: what is set, else ours. An empty setting is the default, never 'off'. A name Docker Hub could not
    have is an error (it would end up in a path and in shell lines)."""
    v = str(value or "").strip().lower() or DEFAULT_HUB
    if not HUB_RE.fullmatch(v):
        raise ValueError(f"TOSSI_SMO_IMAGE_HUB={value!r} is not a Docker Hub account name (lower case letters, digits, - and _)")
    return v


def split(ref: str) -> tuple[str, str]:
    """`nexus3.onap.org:10001/onap/sdnc-image:2.6.1` -> ("sdnc-image", "2.6.1")."""
    name, _, tag = ref.split("/")[-1].partition(":")
    return name, tag or "latest"


def target(ref: str, hub: str) -> str:
    name, tag = replaced(ref) or split(ref)
    return f"{hub}/{name}:{tag}"


@lru_cache(maxsize=1)
def _data() -> dict:
    return json.loads((HERE / "hub_overrides.json").read_text())


def subst(o, hub: str):
    if isinstance(o, dict):
        return {k: subst(v, hub) for k, v in o.items()}
    if isinstance(o, list):
        return [subst(v, hub) for v in o]
    return o.replace(PLACEHOLDER, hub) if isinstance(o, str) else o


def overrides(hub: str) -> tuple[dict, dict]:
    """(onap, oran): the values that point every image of the three charts at the hub, to merge over the flavour's own."""
    d = _data()
    oran = subst(d["oran"], hub)
    for path, (name, tag) in REPLACED_VALUES:      # a replaced image: its own name AND tag (the chart's tag does not exist on the hub)
        node = oran
        for k in path:
            node = node.setdefault(k, {})
        node.update(name=name, tag=tag)
    return subst(d["onap"], hub), oran


def required(sel: dict, hub: str) -> list[dict]:
    """The images the choice pulls, as [{source, target, via}], one per target: the charts' images of its components, and the operators'."""
    seen: dict[str, dict] = {}
    for im in _data()["images"]:
        if not im["when"] or any(sel.get(k) for k in im["when"]):
            seen.setdefault(target(im["source"], hub), {"source": im["source"], "target": target(im["source"], hub), "via": "charts"})
    for src, needs in OPERATOR_IMAGES:
        if not needs or sel.get(needs):
            seen.setdefault(target(src, hub), {"source": src, "target": target(src, hub), "via": "install scripts"})
    return sorted(seen.values(), key=lambda x: x["target"])


K8S_PLACEHOLDER = "@K8SVER@"
# what Strimzi's operator reads from the cluster's /version (Kubernetes 1.33+ adds emulationMajor and more there, and the client in
# Strimzi 0.45 refuses a field it does not know, so the operator never starts): the agent reads /version itself and hands the operator
# these fields through STRIMZI_KUBERNETES_VERSION (a documented setting: Strimzi then skips that call). On 1.32 it is the same data.
VERSION_KEYS = ("major", "minor", "gitVersion", "gitCommit", "gitTreeState", "buildDate", "goVersion", "compiler", "platform")


def patch_text(hub: str, version_file: str = "") -> str:
    """The patch for it/dep: images from `hub`; Strimzi told the Kubernetes version from `version_file` (next to the clone)."""
    return (HERE / "patches" / "smo-install-hub.patch").read_text().replace(PLACEHOLDER, hub).replace(K8S_PLACEHOLDER, version_file)


def legacy_patch_text(hub: str) -> str:
    """The patch as earlier agents applied it (images only): taken off before the current one goes on."""
    return (HERE / "patches" / "smo-install-hub.v1.patch").read_text().replace(PLACEHOLDER, hub)


def strimzi_version(raw: str) -> str:
    """The cluster's /version answer (JSON) as the lines STRIMZI_KUBERNETES_VERSION takes ("major=1" ...): only the fields Strimzi
    knows. ValueError when it is not a version answer."""
    v = json.loads(raw)
    if not isinstance(v, dict) or not str(v.get("major", "")).strip() or not str(v.get("minor", "")).strip():
        raise ValueError("no major/minor in the cluster's /version answer")
    out = []
    for k in VERSION_KEYS:
        val = str(v.get(k, "")).strip()
        if k in ("major", "minor"):
            val = re.sub(r"\D", "", val)                    # "36+" (some distributions) -> "36"
        if val and re.fullmatch(r"[\w.:/+-]{1,80}", val):
            out.append(f"{k}={val}")
    return "\n".join(out) + "\n"


# ---- is every image on the hub? ---------------------------------------------------------------------------------------------------------
def check_script(targets: list[str]) -> str:
    """A shell script (it runs on the server the SMO goes on) that asks Docker Hub for each image's manifest and prints `<image> <code>`.
    Docker Hub answers 200 for an image that is there, 404 for a tag that is not, and 401 for a repository that does not exist yet (or is
    private). Only an answer that is none of those (no answer, a 5xx) is asked again, three times."""
    lines = ["set -u"]
    for i in range(0, len(targets), 20):                   # one token per 20 repositories keeps the URL short
        chunk = targets[i:i + 20]
        scopes = "".join(f"&scope=repository:{t.rsplit(':', 1)[0]}:pull" for t in chunk)
        lines.append(f"tok=$(curl -s -m 20 'https://auth.docker.io/token?service=registry.docker.io{scopes}' | sed -n 's/.*\"token\": *\"\\([^\"]*\\)\".*/\\1/p')")
        lines.append('[ -n "$tok" ] || { echo "TOKEN 000"; exit 0; }')
        lines.append(f"for ref in {' '.join(chunk)}; do (")      # every image asked at the same time: ( ... ) & then wait
        lines.append("  repo=${ref%:*}; tag=${ref##*:}; code=000")
        lines.append("  for try in 1 2 3; do")
        lines.append("    code=$(curl -s -m 20 -I -o /dev/null -w '%{http_code}' -H \"Authorization: Bearer $tok\" "
                     f"-H '{'Accept: ' + ACCEPT}' https://registry-1.docker.io/v2/$repo/manifests/$tag)")
        lines.append("    case $code in 200|401|403|404) break;; esac; sleep ${TOSSI_HUB_RETRY_S:-2}")
        lines.append("  done")
        lines.append('  echo "$ref $code"')
        lines.append(") & done")
        lines.append("wait")
    return "\n".join(lines) + "\n"


def parse_check(out: str, targets: list[str]) -> tuple[list[str], list[str]]:
    """-> (missing: not on the hub, unchecked: Docker Hub did not answer for them)."""
    got = {}
    for ln in (out or "").splitlines():
        p = ln.split()
        if len(p) == 2:
            got[p[0]] = p[1]
    missing = [t for t in targets if got.get(t) in ("401", "403", "404")]
    unchecked = [t for t in targets if got.get(t) not in ("200", "401", "403", "404")]
    return missing, unchecked
