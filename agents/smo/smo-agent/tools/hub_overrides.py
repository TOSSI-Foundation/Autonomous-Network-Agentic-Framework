# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Finds, from the real published charts, where every image of the SMO is set, and writes smo_agent/hub_overrides.json.

The SMO agent installs the release charts of the O-RAN SC Helm repository (onap, nonrtric, smo) and three operators (Strimzi,
MariaDB, OpenEBS). When the agent is told to use our Docker Hub (TOSSI_SMO_IMAGE_HUB) every image has to come from there. This tool
does the finding, OFFLINE except for downloading the charts (`helm pull`) and rendering them (`helm template`: no cluster is
touched, no kubeconfig is read):

  1. it renders the three umbrella charts with the override files the agent writes (the recommended choice and the Full SMO),
  2. it finds, in the merged values of every chart, the leaf that makes each image (the charts compose an image in four different
     ways, see below) and writes the override that points it at `<hub>/<name>:<same tag>`,
  3. it renders again with those overrides and lists what still comes from another registry (a chart that builds an image in a way no
     value reaches), and checks the operators' flags the same way.

How the charts build an image (all four are handled):
  ONAP        `<global.repository>/<value>` where the value is `onap/sdnc-image:2.6.1` (name and tag in one string)   -> `<hub>/sdnc-image:2.6.1`
  O-RAN SC    `<global.nexusXRepo>/<image.name>:<image.tag>`, name `o-ran-sc/x`                                    -> global repos + name `x`
  full name   `<image.name>:<image.tag>` where the name carries its registry (Keycloak: `quay.io/keycloak/keycloak`)  -> `docker.io/<hub>/keycloak`
  Bitnami     `<registry>/<repository>:<tag>` (Kong's and TEIV's PostgreSQL)                                          -> registry + repository

Usage:  python3 tools/hub_overrides.py [--work DIR] [--check]       (--check: render and verify, write nothing)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import yaml
from yaml.composer import Composer

HERE = Path(__file__).resolve().parent
AGENT = HERE.parent
sys.path.insert(0, str(AGENT))
from smo_agent import components  # noqa: E402

HUB_DEFAULT = "tossifoundation"
HUB = "@HUB@"                       # replaced by the agent with the hub's name when it writes the override files
CHARTS = {"onap": "16.0.0", "nonrtric": "1.0.1", "smo": "1.0.0"}     # what the oran-release repository had on 2026-11-20
OPERATORS = {"strimzi-kafka-operator": ("strimzi/strimzi-kafka-operator", "0.45.0"), "openebs": ("openebs/openebs", "4.3.0"),
             "mariadb-operator": ("mariadb-operator/mariadb-operator", "26.10.2")}
REPOS = {"oran-release": "https://nexus3.o-ran-sc.org/repository/helm.release/", "strimzi": "https://strimzi.io/charts/",
         "openebs": "https://openebs.github.io/openebs", "mariadb-operator": "https://helm.mariadb.com/mariadb-operator"}
ONAP_GLOBAL_REPOS = ("repository", "dockerHubRepository", "imageRegistry")
ORAN_GLOBAL_REPOS = ("nexusProxyRepo", "nexusReleaseRepo", "nexusSnapshotRepo", "nexusStagingRepo")
# which component of the agent's choice (components.py) a chart belongs to: an image is needed only when one of its components is chosen
WHEN = {"onap/charts/": "onap",
        "nonrtric/charts/policymanagementservice/": "pms", "nonrtric/charts/informationservice/": "ics", "nonrtric/charts/controlpanel/": "controlpanel",
        "nonrtric/charts/nonrtricgateway/": "gateway", "nonrtric/charts/kong/": "kong", "nonrtric/charts/a1simulator/": "a1sim",
        "nonrtric/charts/a1controller/": "a1controller", "nonrtric/charts/topology/": "topology", "nonrtric/charts/dmaapadapterservice/": "dmaap",
        "nonrtric/charts/dmeparticipant/": "dme", "nonrtric/charts/rappmanager/": "rappmanager", "nonrtric/charts/capifcore/": "capif",
        "nonrtric/charts/servicemanager/": "servicemanager", "smo/charts/topology-exposure-inventory/": "teiv", "smo/charts/common/": "common",
        "smo/charts/ranpm/": "ranpm"}


# ---- PyYAML that reads what Helm reads (a repeated anchor is legal there: the latest one wins) ---------------------------------
def _compose_node(self, parent, index):
    if self.check_event(yaml.events.AliasEvent):
        event = self.get_event()
        if event.anchor not in self.anchors:
            raise yaml.composer.ComposerError(None, None, f"found undefined alias {event.anchor!r}", event.start_mark)
        return self.anchors[event.anchor]
    event = self.peek_event()
    self.descend_resolver(parent, index)
    if self.check_event(yaml.events.ScalarEvent):
        node = self.compose_scalar_node(event.anchor)
    elif self.check_event(yaml.events.SequenceStartEvent):
        node = self.compose_sequence_node(event.anchor)
    else:
        node = self.compose_mapping_node(event.anchor)
    self.ascend_resolver()
    return node


Composer.compose_node = _compose_node


def deep(a: dict, b: dict | None) -> dict:
    out = dict(a)
    for k, v in (b or {}).items():
        out[k] = deep(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def setp(d: dict, path, val) -> None:
    for k in path[:-1]:
        d = d.setdefault(k, {})
    d[path[-1]] = val


def leaves(o, path=()):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from leaves(v, path + (k,))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from leaves(v, path + (i,))
    else:
        yield path, o


def computed(chart_dir: str, overrides: dict | None = None, parent_global: dict | None = None) -> dict:
    """Helm's value coalescing: a chart's values = its defaults + what its parent says under its name; `global` flows down."""
    f = os.path.join(chart_dir, "values.yaml")
    vals = deep(yaml.safe_load(open(f)) or {} if os.path.exists(f) else {}, overrides or {})
    g = deep(vals.get("global") or {}, parent_global or {})
    vals["global"] = g
    cd = os.path.join(chart_dir, "charts")
    if os.path.isdir(cd):
        for sub in sorted(os.listdir(cd)):
            if os.path.isdir(os.path.join(cd, sub)):
                vals[sub] = computed(os.path.join(cd, sub), vals.get(sub) if isinstance(vals.get(sub), dict) else {}, g)
    return vals


# ---- helm, isolated: its own config, cache and data folders; never a kubeconfig --------------------------------------------------
class Helm:
    def __init__(self, work: Path, helm_bin: str = "helm"):
        self.work, self.bin = Path(work), helm_bin
        self.env = {**os.environ, "HELM_CONFIG_HOME": str(self.work / "config"), "HELM_CACHE_HOME": str(self.work / "cache"),
                    "HELM_DATA_HOME": str(self.work / "data"), "HELM_REPOSITORY_CONFIG": str(self.work / "config" / "repositories.yaml"),
                    "HELM_REPOSITORY_CACHE": str(self.work / "cache" / "repository")}
        self.env.pop("KUBECONFIG", None)
        self.charts = self.work / "charts"
        self.charts.mkdir(parents=True, exist_ok=True)

    def run(self, *args, cwd=None) -> str:
        r = subprocess.run([self.bin, *args], capture_output=True, text=True, env=self.env, cwd=cwd)
        if r.returncode:
            raise RuntimeError(f"helm {' '.join(args[:3])}: {r.stderr.strip()[:1500]}")
        return r.stdout

    def prepare(self) -> None:
        """The repositories the install scripts add (0-setup-helm3.sh) and the charts, at the versions this was made with."""
        for name, url in REPOS.items():
            self.run("repo", "add", name, url)
        self.run("repo", "update")
        for name, ver in CHARTS.items():
            if not list(self.charts.glob(f"{name}-{ver}.tgz")):
                self.run("pull", f"oran-release/{name}", "--version", ver, "-d", str(self.charts))
        for name, (ref, ver) in OPERATORS.items():
            if not list(self.charts.glob(f"{name}*-{ver}.tgz")):
                self.run("pull", ref, "--version", ver, "-d", str(self.charts))
        for name in CHARTS:
            d = self.charts / f"x-{name}"
            if not d.exists():
                d.mkdir()
                with tarfile.open(self.charts / f"{name}-{CHARTS[name]}.tgz") as t:
                    t.extractall(d, filter="data")

    def chart(self, name: str) -> Path:
        return next(self.charts.glob(f"{name}*.tgz"))

    def template(self, chart: Path, release: str, ns: str, values: dict, sets: list[str] = (), post_renderer: str = "") -> str:
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as f:
            yaml.safe_dump(values, f)
        try:
            args = ["template", release, str(chart), "-n", ns, "-f", f.name]
            for s in sets:
                args += ["--set", s]
            if post_renderer:
                args += ["--post-renderer", post_renderer]
            return self.run(*args)
        finally:
            os.unlink(f.name)


def images_of(manifest: str) -> dict[str, set]:
    out: dict[str, set] = {}
    for doc in yaml.safe_load_all(manifest):
        if not isinstance(doc, dict):
            continue

        def walk(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    if k == "image" and isinstance(v, str):
                        out.setdefault(v, set()).add(f"{doc.get('kind', '')}/{(doc.get('metadata') or {}).get('name', '')}")
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
        walk(doc)
    return out


def only(text: str, subcharts: set) -> str:
    """What `helm deploy` installs of the ONAP umbrella: the subcharts with an explicit `enabled: true` (the upstream chart's own condition
    for `authentication` has a typo, `authentication:enabled`, so it renders in a template but is never installed)."""
    keep = []
    for blk in text.split("\n---\n"):
        m = re.search(r"# Source: onap/charts/([^/]+)/", blk)
        if m and m.group(1) in subcharts:
            keep.append(blk)
    return "\n---\n".join(keep)


def flavour_overrides(sel: dict, dep: Path) -> tuple[dict, dict]:
    """The merged onap and oran override of the agent's flavour for `sel` (what 2-install-oran.sh builds with yq), without the hub values."""
    _, oran, onap = components.choice_flavour(dep, sel)
    ho = dep / "smo-install" / "helm-override"

    def d(p):
        return yaml.safe_load(open(p)) or {}
    return deep(d(ho / "default" / "onap-override.yaml"), onap), deep(d(ho / "default" / "oran-override.yaml"), oran)


def hub_name(ref: str) -> str:
    """`nexus3.onap.org:10001/onap/sdnc-image:2.6.1` -> `sdnc-image:2.6.1` (the last path part and the same tag)."""
    name, _, tag = ref.split("/")[-1].partition(":")
    return f"{name}:{tag or 'latest'}"


def has_registry(name: str) -> bool:
    first = name.split("/")[0]
    return "/" in name and ("." in first or ":" in first)


# ---- the discovery -------------------------------------------------------------------------------------------------------------------
def derive(helm: Helm, dep: Path) -> dict:
    """-> {"onap": {...}, "oran": {...}, "images": [...]} for the union of the recommended choice and the Full SMO."""
    onap_ov: dict = {"global": {k: "docker.io" for k in ONAP_GLOBAL_REPOS}}
    oran_ov: dict = {"global": {**{k: f"docker.io/{HUB}" for k in ORAN_GLOBAL_REPOS}, "imageRegistry": "docker.io"}}
    sources: dict[str, set] = {}
    for sel in (components.selection(None), dict(components.FULL)):
        onap, oran = flavour_overrides(sel, dep)
        on = {k for k, v in onap.items() if isinstance(v, dict) and v.get("enabled") is True}
        off = {k: {"enabled": False} for k in _deps(helm.chart("onap")) if k not in on}
        base = only(helm.template(helm.chart("onap"), "onap", "onap", deep(onap, off)), on)
        rel = {i.split("/", 1)[1] for i in images_of(base) if i.startswith("nexus3.onap.org:10001/")}
        cv = computed(str(helm.charts / "x-onap" / "onap"), onap)
        for p, v in leaves(cv):
            if isinstance(v, str) and v in rel and "global" not in p[1:] and not (p[0] == "global" and len(p) != 2):
                setp(onap_ov, list(p), f"{HUB}/{hub_name(v)}")
        # the MariaDB chart builds `<repo>/<mariadbOperator.image>:<appVersion>`: the name has no tag of its own, so no leaf equals the image
        setp(onap_ov, ["mariadb-galera", "mariadbOperator", "image"], f"{HUB}/mariadb")
        for chart, release, ns in (("nonrtric", "oran-nonrtric", "nonrtric"), ("smo", "oran-smo", "smo")):
            cv = computed(str(helm.charts / f"x-{chart}" / chart), oran)
            for p, v in leaves(cv):
                sp = [str(x) for x in p]
                if sp[-1] == "name" and "image" in sp[:-1] and isinstance(v, str) and "/" in v:
                    # a name that carries its registry is the whole image name (Keycloak); the others are a path under a global repo
                    val = f"docker.io/{HUB}/{v.split('/')[-1]}" if has_registry(v) else v.split("/")[-1]
                    if "global" in sp[1:]:
                        # a subchart's own `global.image.<x>.name` (the kubectl image of common and ranpm): the parent's global wins over it, so it is set once there
                        setp(oran_ov, ["global"] + list(p[sp.index("global", 1) + 1:]), val)
                    else:
                        setp(oran_ov, list(p), val)
        # Kong (its own repository keys) and the Bitnami PostgreSQL of Kong and TEIV (registry + repository)
        setp(oran_ov, ["kong", "kong", "image", "repository"], f"docker.io/{HUB}/kong")
        setp(oran_ov, ["kong", "kong", "ingressController", "image", "repository"], f"docker.io/{HUB}/kubernetes-ingress-controller")
        for base in (["kong", "kong", "postgresql"], ["topology-exposure-inventory", "postgresql"]):
            for sub, nm in (([], "postgresql"), (["volumePermissions"], "os-shell")):
                setp(oran_ov, base + sub + ["image", "repository"], f"{HUB}/{nm}")
                setp(oran_ov, base + sub + ["image", "registry"], "docker.io")
        for im, w in _rendered(helm, onap, oran, {}, {}).items():
            sources.setdefault(im, set()).update(w)
    return {"onap": onap_ov, "oran": oran_ov, "sources": sources}


def _deps(chart: Path) -> list[str]:
    with tarfile.open(chart) as t:
        n = next(m for m in t.getmembers() if m.name.count("/") == 1 and m.name.endswith("Chart.yaml"))
        return [d["name"] for d in yaml.safe_load(t.extractfile(n))["dependencies"] if d.get("condition")]


def _rendered(helm: Helm, onap: dict, oran: dict, onap_extra: dict, oran_extra: dict, post_renderer: str = "") -> dict[str, set]:
    """Every image the three charts render, as `{image: {where}}`, for override files `onap`/`oran` with the extras merged over."""
    onap = deep(onap, onap_extra)
    oran = deep(oran, oran_extra)
    on = {k for k, v in onap.items() if isinstance(v, dict) and v.get("enabled") is True}
    off = {k: {"enabled": False} for k in _deps(helm.chart("onap")) if k not in on}
    res: dict[str, set] = {}
    for chart, release, ns, vals, prefix in (("onap", "onap", "onap", deep(onap, off), "onap"), ("nonrtric", "oran-nonrtric", "nonrtric", oran, "nonrtric"),
                                             ("smo", "oran-smo", "smo", oran, "smo")):
        text = helm.template(helm.chart(chart), release, ns, vals, post_renderer=post_renderer)
        if chart == "onap":
            text = only(text, on)
        for blk in text.split("\n---\n"):
            m = re.search(r"# Source: (\S+)", blk)
            for im in images_of(blk):
                res.setdefault(im, set()).add(m.group(1) if m else prefix)
    return res


def when_of(srcs: set) -> list[str]:
    """The components that need the image (any one of them); [] when a chart of no known component renders it (always needed)."""
    out = set()
    for s in srcs:
        keys = [c for prefix, c in WHEN.items() if s.startswith(prefix)]
        if not keys:
            return []
        out.add(keys[0])
    return sorted(out)


def coverage(live: list[str]) -> list[tuple[str, str, str]]:
    """For each source image: (source, target, how it is covered) from the data file the agent uses, never from memory."""
    sys.path.insert(0, str(AGENT))
    from smo_agent import images as im
    d = json.loads((AGENT / "smo_agent" / "hub_overrides.json").read_text())
    flat = {"onap": dict(leaves(d["onap"])), "oran": dict(leaves(d["oran"]))}
    residue = {"a1-simulator", "mysqld-exporter"}
    ops = {"operator": "install-onap.sh: strimzi `--set defaultImageRegistry/defaultImageRepository`", "kafka": "install-onap.sh: strimzi `--set defaultImageRegistry/defaultImageRepository` (the Kafka image the operator runs)",
           "mariadb-operator": "preconfigure-smo.sh: `--set image.repository`, `webhook.image.repository`, `certController.image.repository`",
           "provisioner-localpv": "preconfigure-smo.sh: openebs `--set localpv-provisioner.localpv.image.repository`", "linux-utils": "preconfigure-smo.sh: openebs `--set localpv-provisioner.helperPod.image.repository`",
           "kubectl": "preconfigure-smo.sh: openebs `--set preUpgradeHook.image.repo`"}
    rows = []
    for src in live:
        name, tag = im.split(src)
        how = ""
        if name in ops and (not src.startswith("nexus3.o-ran-sc.org:10001/bitnamilegacy/kubectl:1.32") or True) and name in ops and src in {x for x, _ in im.OPERATOR_IMAGES}:
            how = ops[name]
        else:
            for kind in ("onap", "oran"):
                for path, val in flat[kind].items():
                    if kind == "onap" and val == f"{HUB}/{name}:{tag}" and not any(str(x) == "global" for x in path[1:]):
                        how = f"values (onap flavour): `{'.'.join(map(str, path))}`"
                        break
                    if kind == "oran" and (val == name or val == f"docker.io/{HUB}/{name}" or val == f"{HUB}/{name}") and path[-1] in ("name", "repository"):
                        how = f"values (oran flavour): `{'.'.join(map(str, path))}`"
                        break
                if how:
                    break
            if name == "mariadb":
                how = "values (onap flavour): `mariadb-galera.mariadbOperator.image`"
            m = re.match(r"nexus3\.o-ran-sc\.org:(\d+)/[^/]+:[^/]+$", src)           # a name with no path of its own: the global repository is all there is to change
            if not how and m:
                how = "values (oran flavour): `global." + {"10001": "nexusProxyRepo", "10002": "nexusReleaseRepo", "10003": "nexusSnapshotRepo", "10004": "nexusStagingRepo"}[m.group(1)] + "`"
        if name in residue:
            how = "post-renderer `tossi-image-hub.sh` (no value reaches it: " + ("the chart resolves its repository inside a `range`" if name == "a1-simulator" else "the name is written in the common MariaDB template") + ")"
        rows.append((src, im.target(src, HUB), how or "NOT COVERED"))
    return rows


def main() -> int:
    argv = sys.argv[1:]
    if "--coverage" in argv:
        live = [x.strip() for x in Path(argv[argv.index("--coverage") + 1]).read_text().splitlines() if x.strip()]
        for src, tgt, how in coverage(live):
            print(f"| `{src}` | `{tgt.replace('@HUB@', HUB_DEFAULT)}` | {how} |")
        return 0
    work = Path(argv[argv.index("--work") + 1]) if "--work" in argv else Path(tempfile.mkdtemp(prefix="smo-hub-"))
    helm = Helm(work)
    helm.prepare()
    dep = Path(tempfile.mkdtemp(prefix="smo-hub-dep-"))
    src = Path(os.environ.get("IT_DEP", "/home/four/sushant/it-dep")) / "smo-install" / "helm-override"
    shutil.copytree(src, dep / "smo-install" / "helm-override")
    d = derive(helm, dep)
    print(f"onap: {sum(1 for _ in leaves(d['onap']))} values, oran: {sum(1 for _ in leaves(d['oran']))} values, {len(d['sources'])} images rendered")
    if "--check" in argv:
        return 0
    out = {"generated_with": {"charts": CHARTS, "operators": {k: v[1] for k, v in OPERATORS.items()}}, "onap": d["onap"], "oran": d["oran"],
           "images": [{"source": im, "when": when_of(s)} for im, s in sorted(d["sources"].items())]}
    (AGENT / "smo_agent" / "hub_overrides.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print("written", AGENT / "smo_agent" / "hub_overrides.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
