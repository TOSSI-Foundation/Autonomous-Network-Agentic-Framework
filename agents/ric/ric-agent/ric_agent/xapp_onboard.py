# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
xapp_onboard.py — any xApp from its descriptor (operator 2026-11-29, the xApp deploy guide): check the descriptor
(config-file.json + schema.json), and build its Helm chart from the standard O-RAN SC xApp template (xapp_std/, from
ric-plt-appmgr m-release, Apache-2.0). The chart is built the way the O-RAN SC onboarder (xApp_builder.py) builds it,
so `helm install <name> <chart> -n ricxapp` gives what `dms_cli onboard` + `dms_cli install` give — without a chart
server and without downloading the onboarder at install time.
"""
from __future__ import annotations

import copy
import json
import re
import shutil
from pathlib import Path

import yaml

TEMPLATE = Path(__file__).parent / "xapp_std"
NAME = re.compile(r"^[a-z0-9]([-a-z0-9]{0,40}[a-z0-9])?$")
VERSION = re.compile(r"^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$")
TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
DEFAULT_SCHEMA = {"type": "object"}


def check_descriptor(cfg, schema=None, registry: str = "docker.io/tossifoundation") -> list[str]:
    """Why this descriptor cannot be installed, one plain sentence each; [] when it can. `registry`: the only image
    registry (and account) xApps may come from (TOSSI: images only from our Docker Hub; a setting for other sites)."""
    bad: list[str] = []
    if not isinstance(cfg, dict):
        return ["The descriptor (config-file.json) must be a JSON object."]
    if schema is not None and not isinstance(schema, dict):
        bad.append("schema.json must be a JSON object (a JSON schema for 'controls'; {\"type\": \"object\"} is enough).")
    name = cfg.get("xapp_name") or cfg.get("name")
    if not isinstance(name, str) or not NAME.match(name):
        bad.append("xapp_name is needed: lowercase letters, digits and '-', 1-42 characters (it names the pod and services).")
    if not isinstance(cfg.get("version"), str) or not VERSION.match(cfg["version"]):
        bad.append("version is needed, as a semantic version such as 1.0.0.")
    cs = cfg.get("containers")
    if not isinstance(cs, list) or not cs or not all(isinstance(c, dict) for c in cs):
        bad.append("containers is needed: at least one container with a name and an image.")
        cs = []
    names = set()
    for c in cs:
        im = c.get("image") if isinstance(c.get("image"), dict) else {}
        reg, nm, tag = str(im.get("registry") or ""), str(im.get("name") or ""), str(im.get("tag") or "")
        if not isinstance(c.get("name"), str) or not NAME.match(c["name"]):
            bad.append("Every container needs a name (lowercase letters, digits and '-').")
        else:
            names.add(c["name"])
        if not reg or not nm or not TAG.match(tag):
            bad.append(f"Container {c.get('name', '?')}: image needs registry, name and tag.")
            continue
        if reg == "localhost" or ("." not in reg and ":" not in reg):
            bad.append(f"Container {c.get('name', '?')}: the image registry must be a host name with a dot or an IP (not '{reg}').")
        if registry and not f"{reg}/{nm}".startswith(registry.rstrip("/") + "/"):
            bad.append(f"Container {c.get('name', '?')}: the image must come from {registry} (found {reg}/{nm}:{tag}).")
    msg = cfg.get("messaging") if isinstance(cfg.get("messaging"), dict) else {}
    ports = msg.get("ports") if isinstance(msg.get("ports"), list) else []
    if not ports:
        bad.append("messaging.ports is needed (rmrdata 4560, rmrroute 4561 and the xApp's http port).")
    if ports and not any("rmr" in str(p.get("name", "")) for p in ports if isinstance(p, dict)):
        bad.append("messaging.ports needs the RMR ports (rmrdata and rmrroute): the RIC reaches the xApp through them.")
    for p in ports:
        if not isinstance(p, dict) or p.get("container") not in names:
            bad.append(f"messaging.ports: port {p.get('name', '?') if isinstance(p, dict) else p} must name one of the containers.")
        elif not isinstance(p.get("port"), int) or not 1 <= p["port"] <= 65535:
            bad.append(f"messaging.ports: port {p.get('name', '?')} needs a port number.")
    env = cfg.get("appenv", {})
    if not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values()):
        bad.append("appenv must be an object of strings (it becomes the xApp's environment).")
    return bad


def name_and_version(cfg: dict) -> tuple[str, str]:
    return str(cfg.get("xapp_name") or cfg.get("name")), str(cfg["version"])


def _indent(text: str, n: int) -> str:
    return "".join(" " * n + line for line in text.splitlines(True))


def _templated(node: dict, path: list[str]) -> dict:
    """The descriptor with every leaf replaced by the Helm expression that reads it from the chart's values (as the
    onboarder does), so an override file can change any value at install time."""
    out = {}
    for k, v in node.items():
        if isinstance(v, dict):
            out[k] = _templated(v, path + [k])
        else:
            ref = " ".join(f'"{p}"' for p in path + [k])
            out[k] = "{{ index .Values " + ref + " | toJson }}"
    return out


def build_chart(cfg: dict, schema: dict | None, workdir: Path) -> Path:
    """Build the xApp's chart in workdir/<name>/ and return its folder. Raises ValueError when the descriptor is bad."""
    bad = check_descriptor(cfg, schema, registry="")
    if bad:
        raise ValueError(" ".join(bad))
    schema = schema if isinstance(schema, dict) else DEFAULT_SCHEMA
    name, version = name_and_version(cfg)
    chart = Path(workdir) / name
    if chart.exists():
        shutil.rmtree(chart)
    shutil.copytree(TEMPLATE, chart)
    (chart / "descriptors").mkdir()
    (chart / "config").mkdir()
    (chart / "descriptors" / "schema.json").write_text(json.dumps(schema))
    (chart / "config" / "config-file.json").write_text(json.dumps(cfg))
    # the ConfigMap the xApp reads at /opt/ric/config: its descriptor (each value from the chart's values) and schema
    text = json.dumps(_templated(copy.deepcopy(cfg), []), indent=4)
    text = re.sub(r'"\{\{', "{{", text)
    text = re.sub(r'\}\}"', "}}", text).replace("\\", "")
    with open(chart / "templates" / "appconfig.yaml", "a") as f:
        f.write("  config-file.json: |\n" + _indent(text, 4) + "\n  schema.json: |\n" + _indent(json.dumps(schema, indent=4), 4))
    with open(chart / "values.yaml", "a") as f:
        yaml.safe_dump(cfg, f, default_flow_style=False)
    with open(chart / "templates" / "deployment.yaml", "a") as f:
        for probe in ("readinessProbe", "livenessProbe"):
            if cfg.get(probe):
                f.write(f"          {probe}:\n" + _indent(yaml.safe_dump(cfg[probe], width=1000), 12))
    meta = yaml.safe_load((chart / "Chart.yaml").read_text())
    meta.update(name=name, version=version)
    (chart / "Chart.yaml").write_text(yaml.safe_dump(meta, default_flow_style=False))
    return chart


# ---- bring your own xApp (Q205, operator 2026-11-30): an image from any registry, public or private --------------------
DOCKER_HUB = "docker.io"
DOCKER_HUB_AUTH = "https://index.docker.io/v1/"          # the server name Docker Hub's credentials are kept under
IMAGE_REF = re.compile(r"^(?:(?P<reg>[a-z0-9.-]+(?::\d+)?)/)?(?P<name>[a-z0-9]+(?:[._/-][a-z0-9]+)*):(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})$")


def parse_image(ref: str) -> dict:
    """{'registry', 'name', 'tag'} from 'ghcr.io/you/x:1.0', 'you/x:1.0' or 'x:1.0' (both Docker Hub). Raises ValueError."""
    m = IMAGE_REF.match((ref or "").strip())
    if not m:
        raise ValueError(f"the image must be written as registry/name:tag, e.g. ghcr.io/you/my-xapp:1.0.0 (got {ref!r})")
    reg, name, tag = m.group("reg"), m.group("name"), m.group("tag")
    if reg and "." not in reg and ":" not in reg and reg != "localhost":
        name, reg = f"{reg}/{name}", None                  # 'you/x:1.0': the first part is a Docker Hub account
    if not reg:
        reg = DOCKER_HUB
        if "/" not in name:
            name = f"library/{name}"
    return {"registry": reg, "name": name, "tag": tag}


def secret_name(registry: str) -> str:
    """The pull secret the chart template names for a registry (templates/deployment.yaml: . : / -> -, 63 characters)."""
    return re.sub(r"[.:/]", "-", registry)[:63].rstrip("-")


def _msgs(v) -> list[str]:
    if isinstance(v, str):
        v = [x for x in re.split(r"[\s,]+", v) if x]
    return [str(x) for x in (v or []) if str(x).strip()]


def descriptor_from_form(f: dict) -> dict:
    """The standard O-RAN SC descriptor (config-file.json) for an xApp given as a form: name, version, image (one reference),
    the http port, the RMR data/route ports, the RMR messages it receives and sends, its environment. Raises ValueError."""
    name, version = str(f.get("name") or "").strip(), str(f.get("version") or "").strip()
    im = parse_image(str(f.get("image") or ""))
    rx, tx = _msgs(f.get("rx_messages")), _msgs(f.get("tx_messages"))
    data, route = int(f.get("rmr_data_port") or 4560), int(f.get("rmr_route_port") or 4561)
    ports = [{"name": "rmrroute", "container": name, "port": route},
             {"name": "rmrdata", "container": name, "port": data, "rxMessages": rx, "txMessages": tx, "policies": []}]
    if f.get("http_port"):
        ports.insert(0, {"name": "http", "container": name, "port": int(f["http_port"])})
    env = f.get("env") or {}
    if isinstance(env, str):
        env = dict(ln.split("=", 1) for ln in env.splitlines() if "=" in ln)
    # the O-RAN SC xApp frameworks register with the App Manager only after Kubernetes asked their readiness URL (live
    # 2026-12-01: without probes ric-app-hw-go waited forever, "not ready yet"); "name" is the key the frameworks read
    probes = {}
    if f.get("http_port"):
        port = int(f["http_port"])
        probes = {p: {"httpGet": {"path": f"ric/v1/health/{w}", "port": port}, "initialDelaySeconds": 5, "periodSeconds": 15}
                  for p, w in (("readinessProbe", "ready"), ("livenessProbe", "alive"))}
    return {"name": name, "xapp_name": name, "version": version, "containers": [{"name": name, "image": im}], **probes,
            "messaging": {"ports": ports},
            "rmr": {"protPort": f"tcp:{data}", "maxSize": 2072, "numWorkers": 1, "rxMessages": rx, "txMessages": tx, "policies": []},
            "appenv": {str(k).strip(): str(v).strip() for k, v in env.items() if str(k).strip()}}


def check_pull(pull) -> list[str]:
    """Why these image-pull settings cannot be used ([] when they can). {'private': false} or none = a public image."""
    if not pull or not pull.get("private"):
        return []
    bad = []
    if not str(pull.get("username") or "").strip():
        bad.append("A private image needs the registry user name.")
    if not str(pull.get("token") or "").strip():
        bad.append("A private image needs a token or password (for Docker Hub: a personal access token with read access).")
    return bad


def dockerconfig(registry: str, username: str, token: str) -> str:
    """The .dockerconfigjson of a pull secret for one registry."""
    import base64
    server = DOCKER_HUB_AUTH if registry == DOCKER_HUB else registry
    auth = base64.b64encode(f"{username}:{token}".encode()).decode()
    return json.dumps({"auths": {server: {"username": username, "password": token, "auth": auth}}})
