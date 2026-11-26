# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SMO and the Near-RT RIC as stacks the master watches: found by their namespaces, told by their deploy agents,
watched read-only by their server's infra agent (their own ops agent repairs them)."""
import json

from TossiANAF_core import fleet, servers


def test_smo_and_ric_workloads_are_found_by_their_namespaces():
    sdnc = {"namespace": "onap", "name": "onap-sdnc-0", "images": ["docker.io/adityagairola23/sdnc-image:2.6.1"], "kind": "other"}
    pms = {"namespace": "nonrtric", "name": "policymanagementservice-0", "images": [], "kind": "other"}
    e2 = {"namespace": "ricplt", "name": "deployment-ricplt-e2term-alpha", "images": [], "kind": "other"}
    assert servers.stack_of(sdnc) == "smo" and servers.stack_of(pms) == "smo"
    assert servers.stack_of(e2) == "ric"


def test_a_tossi_agent_process_with_smo_in_its_name_is_not_an_smo():
    ops = {"namespace": "", "name": "tossi-smo-ops", "images": [], "kind": "other"}
    assert servers.stack_of(ops) != "smo"


def test_the_infra_agent_only_watches_the_smo_but_still_repairs_the_core():
    docs = json.loads(fleet.rbac_manifest({"tossicore": ["tossi-core"], "smo": ["onap", "nonrtric"]}))["items"]
    infra = fleet.sa_name(fleet.INFRA)
    roles = {d["metadata"]["namespace"]: d["rules"] for d in docs if d["kind"] == "Role" and d["metadata"]["name"] == infra}
    verbs = lambda ns: {v for r in roles[ns] for v in r["verbs"]}
    assert {"delete", "patch"} <= verbs("tossi-core")
    for ns in ("onap", "nonrtric"):
        assert verbs(ns) <= {"get", "list", "watch"}, ns
    binds = {d["metadata"]["namespace"] for d in docs if d["kind"] == "RoleBinding" and d["metadata"]["name"] == infra}
    assert {"tossi-core", "onap", "nonrtric"} <= binds


def test_the_smo_and_ric_stacks_bind_no_agent_role():
    assert fleet.roles_for("smo") == [] and fleet.roles_for("ric") == []
    assert (fleet.stack_spec("smo") or {}).get("infra") == "read"
