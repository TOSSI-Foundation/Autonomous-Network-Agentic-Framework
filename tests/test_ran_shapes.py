# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Every RAN shape the TossiRAN stacks run is found by what its config runs, never by its labels, and a monolithic gNB
(CU and DU in one process) is watched by both agents with F1 not applicable (operator 2026-11-14: "make our agents
compatible with every stack the RAN can run"; live: the TossiRAN gNB chart sets no component label)."""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import ocudu  # noqa: E402

# the live monolithic gNB on three (split72-gnb, TossiRAN chart): its config's sections, values cut down
GNB = {"cell_cfg": {"pci": 1}, "cu_cp": {"amf": {"addr": "192.168.1.111"}}, "hal": {}, "ru_ofh": {"cells": []},
       "log": {}, "metrics": {}, "remote_control": {}}
CU = {"cu_cp": {"amf": {}}, "cu_up": {"upf": {}}, "f1ap": {}}
DU = {"f1ap": {"cu_cp_addr": "10.0.0.1"}, "cell_cfg": {}, "ru_sdr": {"device_driver": "uhd"}}
DU_HIGH = {"fapi_split_l2": {}, "f1ap": {}, "cell_cfg": {}}
DU_LOW = {"fapi_split_l1": {}, "ru_ofh": {}}
CU_CP_ONLY = {"cu_cp": {"amf": {}}, "e1ap": {}}


def test_each_shape_says_what_it_runs():
    assert ocudu.ran_roles(GNB) == {"cu-cp", "du"} and ocudu.is_monolithic(GNB)
    assert ocudu.ran_roles(CU) == {"cu-cp", "cu-up"} and not ocudu.is_monolithic(CU)
    assert ocudu.ran_roles(DU) == {"du"} and not ocudu.is_monolithic(DU)
    assert ocudu.ran_roles(DU_HIGH) == {"du-high"} and ocudu.ran_roles(DU_LOW) == {"du-low"}
    assert ocudu.ran_roles(CU_CP_ONLY) == {"cu-cp"} and ocudu.ran_roles({"log": {}}) == set()


def _cluster(deploys: dict[str, dict]):
    """deploys: name -> config (one ConfigMap each, plus an entrypoint script that is not YAML)"""
    dj = {"items": [{"metadata": {"name": n, "labels": {"app.kubernetes.io/name": "tossi-ran"}},
                     "spec": {"template": {"spec": {"volumes": [{"configMap": {"name": f"{n}-entrypoint"}},
                                                                {"configMap": {"name": f"{n}-config"}}]}}}}
                    for n in deploys]}
    import yaml
    cm = {"items": [{"metadata": {"name": f"{n}-config"}, "data": {"gnb-config.yml": yaml.safe_dump(c)}}
                    for n, c in deploys.items()] +
          [{"metadata": {"name": f"{n}-entrypoint"}, "data": {"entrypoint.sh": "#!/bin/sh\nexec gnb -c \"$CFG\"\n"}}
           for n in deploys]}
    return lambda args: json.dumps(dj if args[1] == "deploy" else cm)


def test_a_gnb_with_no_component_label_is_found_by_both_agents():
    k = _cluster({"gnb-tossi-ran": GNB, "ocudu-cu": CU, "ocudu-du": DU, "odu-high": DU_HIGH, "nginx": {"server": {}}})
    dus = {n: r for n, _c, r in ocudu.discover_ran(k, ocudu.DU_ROLES)}
    cus = {n: r for n, _c, r in ocudu.discover_ran(k, ocudu.CU_ROLES)}
    assert set(dus) == {"gnb-tossi-ran", "ocudu-du", "odu-high"} and set(cus) == {"gnb-tossi-ran", "ocudu-cu"}
    assert dict((n, c) for n, c, _r in ocudu.discover_ran(k, ocudu.DU_ROLES))["gnb-tossi-ran"] == [
        "gnb-tossi-ran-entrypoint", "gnb-tossi-ran-config"]


def test_an_unreadable_cluster_finds_nothing_and_never_raises():
    assert ocudu.discover_ran(lambda args: "[kubectl error] forbidden", ocudu.DU_ROLES) == []


def test_a_monolithic_gnb_has_no_f1_u_to_judge():
    from du_agent import domain
    c = {"name": "gnb-tossi-ran", "eps": [], "split": {"split": "7.2"}, "mono": True, "gtpu": None, "node": "node1",
         "pod": "gnb-tossi-ran-x"}
    f = domain._gtpu_fact(c)
    assert f["status"] == "n/a" and "monolithic gNB" in f["evidence"]
