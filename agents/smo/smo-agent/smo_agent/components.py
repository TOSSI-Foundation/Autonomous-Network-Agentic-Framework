# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What the operator can choose to install, and the rules a choice must follow.

The switches are the ones of smo-install's default flavour (helm-override/default/oran-override.yaml, chart conditions in
oran_oom/nonrtric/Chart.yaml and oran_oom/smo/Chart.yaml). A choice becomes a flavour folder of its own:
helm-override/<name>/{onap,oran}-flavour-config.yaml, holding only what differs from the default, as README.md says, plus
the agent's fixes to the ONAP charts (onap_fixes); the Full SMO too gets a folder of its own (tossi-full) for them.
Only rules the source proves are hard; the rest is said as a warning.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shlex
from pathlib import Path

import yaml

from . import images

# key: where the switch lives in oran-override.yaml (a dotted path); default: its value in the default flavour
COMPONENTS = [
    {"key": "pms", "path": "nonrtric.installPms", "name": "Policy Management Service", "default": True},
    {"key": "ics", "path": "nonrtric.installInformationservice", "name": "Information Coordinator Service", "default": True},
    {"key": "controlpanel", "path": "nonrtric.installControlpanel", "name": "Control Panel", "default": True},
    {"key": "gateway", "path": "nonrtric.installNonrtricgateway", "name": "Non-RT RIC Gateway", "default": True},
    {"key": "kong", "path": "nonrtric.installKong", "name": "Kong", "default": True},
    {"key": "a1sim", "path": "nonrtric.installA1simulator", "name": "A1 Simulator", "default": True},
    {"key": "a1controller", "path": "nonrtric.installA1controller", "name": "A1 Controller", "default": False},
    {"key": "topology", "path": "nonrtric.installTopology", "name": "Topology", "default": True},
    {"key": "dmaap", "path": "nonrtric.installDmaapadapterservice", "name": "Dmaap Adapter Service", "default": True},
    {"key": "dme", "path": "nonrtric.installDmeparticipant", "name": "DME Participant", "default": True},
    {"key": "rappmanager", "path": "nonrtric.installrAppmanager", "name": "rApp Manager", "default": True},
    {"key": "capif", "path": "nonrtric.installCapifcore", "name": "CAPIF Core", "default": True},
    {"key": "servicemanager", "path": "nonrtric.installServicemanager", "name": "Service Manager", "default": True},
    {"key": "ranpm", "path": "nonrtric.installRanpm", "name": "RANPM", "default": True},
    {"key": "common", "path": "common.enabled", "name": "Common services (Keycloak, MinIO, InfluxDB, OPA, ...)", "default": True},
    {"key": "teiv", "path": "smo.installTeiv", "name": "TEIV", "default": True},
    # the ONAP charts (onap-override.yaml): one switch for the ones the standalone flavour turns off together
    {"key": "onap", "path": None, "name": "ONAP components (SDNC, Policy, CPS, Strimzi Kafka, MariaDB, ...)", "default": True},
]
BY_KEY = {c["key"]: c for c in COMPONENTS}
FULL = {c["key"]: c["default"] for c in COMPONENTS}                # the Full SMO = smo-install's default flavour
# What the operator is offered first. The common services include MinIO, whose community images were removed from Docker Hub (live
# 2026-11-18: minio-0 and minio-client never started); since 2026-11-27 a build of the same MinIO release replaces them (images.REPLACED).
# They stay off here until a full SMO with them has run (Keycloak/OPA settings of MinIO untested); RANPM's components all use MinIO
# (oran_oom/smo/ranpm/charts/dfc, pm-producer-json2kafka, kafka-producer-pm-*), so it goes with them. The operator may choose both.
# 2026-11-27: the replacement MinIO ran in a full SMO on one (S3 round trip, RANPM's dfc/pmlog/producers up, no Keycloak/OPA
# error): the common services and RANPM are part of the recommended SMO again (they go together: Kafka's Keycloak realm)
RECOMMENDED: dict = {}
PRESELECTED = {**FULL, **RECOMMENDED}


def selection(given: dict | None) -> dict:
    """The choice as a full {key: bool}: what is not named keeps the preselected value (the recommended SMO). Unknown keys are refused."""
    out = dict(PRESELECTED)
    for k, v in (given or {}).items():
        if k not in BY_KEY:
            raise ValueError(f"no such component: {k}")
        out[k] = bool(v)
    return out


def problems(sel: dict) -> tuple[list[str], list[str]]:
    """(what makes the choice impossible, what makes it untested)."""
    bad, warn = [], []
    if not any(sel[c["key"]] for c in COMPONENTS if c["path"] and c["path"].startswith("nonrtric.")):
        bad.append("Choose at least one Non-RT RIC component.")
    # postconfigure-smo.sh stops the install otherwise
    if sel["servicemanager"] and not (sel["kong"] and sel["capif"]):
        bad.append("Service Manager needs Kong and CAPIF Core (the install stops without them).")
    # the shipped standalone-nonrtric flavour turns these off together with the ONAP charts: DME Participant copies a
    # secret from ONAP's namespace and waits for it
    if not sel["onap"]:
        for k in ("dme", "ranpm", "topology", "common", "teiv"):
            if sel[k]:
                bad.append(f"Without the ONAP components, {BY_KEY[k]['name']} must be off too (the standalone flavour turns them off together).")
    # its data collector and producers use MinIO, one of the common services
    if sel["ranpm"] and not sel["common"]:
        bad.append("RANPM needs the common services (its components use MinIO).")
    # the common services switch Kafka to Keycloak logins (patch-strimzi-kafka.sh: an OAuth listener on nonrtric-realm), and
    # only RANPM's install creates that realm: alone they leave Kafka crashing, "Realm does not exist" (live 2026-11-27)
    if sel["common"] and not sel["ranpm"] and sel["onap"]:
        bad.append("The common services need RANPM: RANPM's install creates the Keycloak realm Kafka logs in with (without it the Kafka broker never starts).")
    return bad, warn


# Fixes the agent adds to every flavour that has the ONAP charts (onap-flavour-config.yaml, which 2-install-oran.sh deep-merges
# over onap-override.yaml).
#
# The ACM participants' Kafka users may read only their own consumer group (onap_oom policy-clamp-ac-*-ppnt values.yaml,
# kafkaUser.acls). The participants' SYNC topic source (acm-ppnt-sync, resources/config/*ParticipantParameters.yaml) sets no
# group.id, so the Kafka client uses a random one, and Kafka refuses it: GroupAuthorizationException hundreds of times a minute
# (live 2026-11-19, all five participants). That storm wrote ~150 MB of logs an hour, filled the 500Mi `logs` emptyDir in about
# 3.5 h and Kubernetes evicted the pod, again and again; and the participants never got ACM's sync messages. The fix: a group ACL
# `*` (Read) next to the participant's own (verified live: the errors stopped and the sync topic delivers). The participant's own
# group stays FIRST: the chart uses the first ACL's name as the operation topic's group.id.
PARTICIPANTS = ("policy-clamp-ac-k8s-ppnt", "policy-clamp-ac-pf-ppnt", "policy-clamp-ac-http-ppnt", "policy-clamp-ac-a1pms-ppnt",
                "policy-clamp-ac-kserve-ppnt")


def onap_fixes() -> dict:
    return {"policy": {p: {"kafkaUser": {"authenticationType": "scram-sha-512", "acls": [
        {"name": p, "type": "group", "operations": ["Read"]},
        # the chart writes `name: {{ $acl.name }}` with no quotes (common/_strimzikafka.tpl, kafkauser): a bare * is a YAML alias there and the
        # chart does not render (`helm template` of onap 16.0.0: "did not find expected alphabetic or numeric character"). The quotes are part
        # of the value, so the KafkaUser gets the group `*`.
        {"name": '"*"', "type": "group", "patternType": "literal", "operations": ["Read"]},
        {"name": "policy-acruntime-participant", "type": "topic", "operations": ["Read", "Write"]},
        {"name": "acm-ppnt-sync", "type": "topic", "operations": ["Read", "Write"]}]}} for p in PARTICIPANTS}
        | {"policy-clamp-runtime-acm": {"customTimeout": {"maxStatusWaitMs": 300000}}}}


def is_full(sel: dict) -> bool:
    return all(sel[k] == FULL[k] for k in FULL)


def flavour_name(sel: dict) -> str:
    """The folder a choice gets: the same choice, the same name. The Full SMO (smo-install's default flavour's choice) gets a folder
    of its own too, so that it gets the agent's fixes (onap_fixes)."""
    if is_full(sel):
        return "tossi-full"
    h = hashlib.sha256(json.dumps(sel, sort_keys=True).encode()).hexdigest()[:8]
    return f"tossi-{h}"


def _merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def _set(doc: dict, path: str, value: bool) -> None:
    cur = doc
    *parents, leaf = path.split(".")
    for p in parents:
        cur = cur.setdefault(p, {})
    cur[leaf] = value


class LocalFs:
    """Files of this server."""

    def read(self, path: str) -> str:
        return Path(path).read_text()

    def write(self, path: str, text: str) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text)


class CommandFs:
    """Files of another server, through the commands the agent runs there: sh(cmd, timeout) -> (exit code, output)."""

    def __init__(self, sh):
        self.sh = sh

    def read(self, path: str) -> str:
        rc, out = self.sh(f"cat {shlex.quote(path)}", 30)
        if rc != 0:
            raise ValueError(f"{path} could not be read on the target: {out.strip()[:200]}")
        return out

    def write(self, path: str, text: str) -> None:
        b64 = base64.b64encode(text.encode()).decode()
        rc, out = self.sh(f"mkdir -p {shlex.quote(os.path.dirname(path))} && printf %s {b64} | base64 -d > {shlex.quote(path)}", 30)
        if rc != 0:
            raise ValueError(f"{path} could not be written on the target: {out.strip()[:200]}")


def choice_flavour(dep_dir: Path, sel: dict, fs=None) -> tuple[str, dict, dict]:
    """(name, oran, onap): what a choice changes in smo-install's default flavour, and the agent's fixes: no image values (write_flavour adds those;
    tools/hub_overrides.py needs the choice without them). `fs`: where it/dep is (LocalFs here, CommandFs on another server)."""
    fs = fs or LocalFs()
    name = flavour_name(sel)
    root = f"{dep_dir}/smo-install/helm-override"
    oran: dict = {}
    for c in COMPONENTS:
        if c["path"] and sel[c["key"]] != c["default"]:
            _set(oran, c["path"], sel[c["key"]])
    onap: dict = {}
    if not sel["onap"]:
        # exactly what the shipped standalone flavour switches off
        src = f"{root}/standalone-nonrtric/onap-flavour-config.yaml"
        onap = yaml.safe_load(fs.read(src)) or {}
        if not onap:
            raise ValueError(f"{src} is empty: the ONAP switches cannot be taken from it")
    if sel["onap"]:
        onap = _merge(onap, onap_fixes())
    return name, oran, onap


def write_flavour(dep_dir: Path, sel: dict, hub: str = images.DEFAULT_HUB, fs=None) -> str:
    """Makes the flavour folder of a choice under helm-override/ (nothing for the full SMO: it is the default flavour), on this server or,
    with `fs` (CommandFs), on another one. Every image of the charts is pointed at the Docker Hub account `hub` (images.py).
    -> the flavour name to give 2-install-oran.sh."""
    fs = fs or LocalFs()
    name, oran, onap = choice_flavour(dep_dir, sel, fs)
    out = f"{dep_dir}/smo-install/helm-override/{name}"
    hub_onap, hub_oran = images.overrides(hub)
    oran = _merge(oran, hub_oran)
    if sel["onap"]:
        onap = _merge(onap, hub_onap)
    # 2-install-oran.sh needs both files for a flavour other than default
    fs.write(f"{out}/oran-flavour-config.yaml", "# written by the TOSSI SMO deploy agent\n" + yaml.safe_dump(oran or {}))
    fs.write(f"{out}/onap-flavour-config.yaml", "# written by the TOSSI SMO deploy agent\n" + yaml.safe_dump(onap or {}))
    return name
