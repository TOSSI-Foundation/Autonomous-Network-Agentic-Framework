# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A fake host that behaves like helm + kubectl for a tiny chart with the ocudu-split chart's rules (shared by the
Helm adapter and planner tests)."""
from __future__ import annotations

import copy
import json
import os

import yaml

from TossiANAF_core.change.adapters import helm

T = "local/ocudu"
KIND = "HelmRelease-ocudu-split"
CATALOG = open(os.path.join(os.path.dirname(__file__), "..", "deploy", "ocudu", "ocudu-split", "tossi-anaf.yaml")).read()
DEFAULTS = {"du": {"cell": {"pci": 1, "extra": {}}, "pod": {"privileged": False}, "hal": {}, "logLevel": "warning"},
            "ue": {"enabled": False}}
VALUES = {"du": {"ru": {"mode": "zmq"}, "name": "ocudu-du"}, "ue": {"enabled": True, "imsi": "001010000000001",
                                                                 "k": "SECRET-K-VALUE", "opc": "SECRET-OPC-VALUE"},
          "image": {"repository": "ocudu/ocudu", "tag": "dev"}}


class FakeHost(helm.Host):
    """helm + kubectl for one tiny chart that renders a DU (and a soft UE when enabled), with the real chart's rules."""

    def __init__(self):
        self.rel = {"revision": 8, "values": copy.deepcopy(VALUES), "history": {8: copy.deepcopy(VALUES)}}
        self.stdin_seen: list[str] = []
        self.pods: dict[str, str] = {}
        self.calls: list[list[str]] = []

    def render(self, v: dict) -> tuple[int, str]:
        du, ue = v.get("du") or {}, v.get("ue") or {}
        mode = (du.get("ru") or {}).get("mode", "zmq")
        if ue.get("enabled") and mode != "zmq":
            return 1, "Error: execution error at (ocudu-split/templates/ue.yaml:4:28): ue.enabled needs du.ru.mode=zmq"
        if mode == "sdr" and not ((du.get("ru") or {}).get("sdr") or {}).get("deviceArgs"):
            return 1, "Error: execution error at (du.yaml:44): du.ru.sdr.deviceArgs (how to reach the radio) is required"
        cfg = {"ru_sdr" if mode in ("zmq", "sdr") else "ru_ofh": dict((du.get("ru") or {}).get(mode) or {}),
               "f1ap": {"bind_addrs": "__POD_IP__"}, "cell_cfg": {"pci": (du.get("cell") or {}).get("pci", 1)},
               **(du.get("extraConfig") or {})}
        docs = [{"kind": "ConfigMap", "metadata": {"name": "ocudu-du-config"}, "data": {"du.yml": yaml.safe_dump(cfg)}},
                {"kind": "Deployment", "metadata": {"name": "ocudu-du"}, "spec": {"template": {"spec": {
                    "containers": [{"name": "du", "image": f"{v['image']['repository']}:{v['image']['tag']}"}],
                    "volumes": [{"name": "config", "configMap": {"name": "ocudu-du-config"}}]}}}}]
        if ue.get("enabled"):
            docs.append({"kind": "Deployment", "metadata": {"name": "ocudu-ue"}, "spec": {"template": {"spec": {
                "containers": [{"name": "ue", "image": "srsue:23.11"}]}}}})
        return 0, yaml.safe_dump_all(docs)

    def run(self, args, timeout=60, stdin=None):
        self.calls.append(args)
        if stdin is not None:
            self.stdin_seen.append((args, stdin))
        a = [x for x in args if x not in ("sudo", "-n") and not x.startswith("/") and x != "--kubeconfig"]
        if args[0] == "cat":
            return 0, CATALOG
        if "helm" in args[:3]:
            if "list" in a:
                return 0, json.dumps([{"name": "ocudu", "namespace": "ocudu", "revision": str(self.rel["revision"]),
                                       "chart": "ocudu-split-0.1.0", "status": "deployed", "app_version": "dev"}])
            if "get" in a:
                full = "--all" in a
                return 0, json.dumps(helm.merge(DEFAULTS, self.rel["values"]) if full else self.rel["values"])
            if "template" in a:
                return self.render(yaml.safe_load(stdin))
            if "upgrade" in a:
                d = yaml.safe_load(stdin) or {}
                self.rel["values"] = helm.merge(self.rel["values"], d)
                self.rel["revision"] += 1
                self.rel["history"][self.rel["revision"]] = copy.deepcopy(self.rel["values"])
                return 0, "Release has been upgraded"
            if "rollback" in a:
                to = int(a[a.index("rollback") + 2])
                self.rel["values"] = copy.deepcopy(self.rel["history"][to])
                self.rel["revision"] += 1
                self.rel["history"][self.rel["revision"]] = copy.deepcopy(self.rel["values"])
                return 0, "Rollback was a success"
        if any(str(x).endswith("kubectl") for x in args[:3]):
            if "apply" in a:
                objs = list(yaml.safe_load_all(stdin))
                cm = next(o for o in objs if o["kind"] == "ConfigMap")
                pod = next(o for o in objs if o["kind"] == "Pod")
                text = next(iter(cm["data"].values()))
                self.pods[pod["metadata"]["name"]] = "Failed" if "bad_key" in text else "Succeeded"
                return 0, "created"
            if "get" in a and "pod" in a:
                return 0, self.pods.get(a[a.index("pod") + 1], "")
            if "logs" in a:
                name = a[a.index("logs") + 1]
                return 0, ("unknown key 'bad_key' in du config\nOCUDU ERROR: Invalid configuration detected."
                           if self.pods.get(name) == "Failed" else "ok")
            if "delete" in a:
                return 0, "deleted"
            if "get" in a and ("deployment" in a or "statefulset" in a):
                sel = next((x for x in a if x.startswith("metadata.name=")), "")
                if "deployment" in a and sel == "metadata.name=ocudu-du":
                    return 0, json.dumps({"items": [{"metadata": {"name": "ocudu-du", "annotations": {
                        "meta.helm.sh/release-name": "ocudu", "meta.helm.sh/release-namespace": "ocudu"}}}]})
                return 0, json.dumps({"items": []})
        return 1, f"fake host: unexpected {args}"


