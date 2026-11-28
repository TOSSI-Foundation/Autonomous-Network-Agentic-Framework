# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""An image the registry cannot give but the node's Docker store holds: the infra agent sees where it is
(image_presence) and copies it into the cluster's runtime (import-image), bounded to what a failing pod wants."""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest  # noqa: E402

from TossiANAF_core import checks, node_tools, toolbox  # noqa: E402

IMG = "ocudu/ocudu:dev-a91a0f8e5"


@pytest.fixture
def node(monkeypatch):
    """A node whose runtime lacks IMG and whose Docker store has it; the import command puts it in the runtime."""
    st = {"runtime": False, "docker": True, "ran": [], "deleted": []}

    def exec_(cmd, timeout=30, stdin=None, local=False):
        st["ran"].append(cmd)
        if "images import" in cmd:
            st["runtime"] = True
            return "import rc=0"
        return "\n".join(["runtime-socket=/run/k3s/containerd/containerd.sock",
                          "runtime=" + ("sha256:9cc8 pinned=true" if st["runtime"] else "absent"),
                          "docker=" + ("sha256:9cc8 2370000000" if st["docker"] else "absent")])
    monkeypatch.setattr(node_tools, "node_exec", exec_)
    monkeypatch.setattr(node_tools, "image_failing_pods", lambda: [
        {"ns": "ocudu", "pod": "ocudu-cu-1", "container": "cu", "image": IMG, "reason": "ImagePullBackOff"}])
    monkeypatch.setattr(node_tools.tools, "_kubectl", lambda args, *a, **k: st["deleted"].append(args) or "")
    return st


def test_the_name_containerd_keeps_an_image_under():
    assert node_tools._full_ref(IMG) == "docker.io/" + IMG
    assert node_tools._full_ref("busybox:1") == "docker.io/library/busybox:1"
    assert node_tools._full_ref("registry.local:5000/x/y:1") == "registry.local:5000/x/y:1"


def test_presence_reads_the_runtime_and_docker(node):
    h = node_tools.image_presence(IMG)
    assert h["in_runtime"] is False and h["in_docker"] is True
    assert "ABSENT" in checks.image_presence({"image": IMG}) and "Docker store: present" in checks.image_presence(
        {"image": IMG})


def test_import_copies_pins_and_recreates_only_the_failing_pods(node):
    r = node_tools.import_image(IMG, authorized=True, dry_run=False)
    assert r.ok and "ocudu/ocudu-cu-1" in r.detail
    cmd = next(c for c in node["ran"] if "images import" in c)
    assert "docker save" in cmd and "docker.io/" + IMG in cmd and node_tools.PINNED in cmd
    assert node["deleted"] == [["-n", "ocudu", "delete", "pod", "ocudu-cu-1", "--wait=false"]]


def test_import_is_refused_for_an_image_no_failing_pod_wants_or_with_no_local_copy(node):
    r = node_tools.import_image("evil/thing:1", authorized=True, dry_run=False)
    assert not r.ok and "no TossiANAF pod is failing" in r.detail
    node["docker"] = False
    r = node_tools.import_image(IMG, authorized=True, dry_run=False)
    assert not r.ok and "not in this node's Docker store" in r.detail
    assert not any("images import" in c for c in node["ran"]) and not node["deleted"]
    assert not node_tools.import_image(IMG, authorized=False, dry_run=False).ok


def test_an_instance_bound_to_a_server_has_its_roles_checks():
    assert "image_presence" in checks.available("infra-agent-192-168-1-113")
    assert "host_datapath" in checks.available("infra-agent-192-168-1-113")
    assert "image_presence" not in checks.available("cu-agent")


def test_a_conclusion_that_describes_the_import_names_the_action():
    rx = toolbox.entry("import-image")["named_by"]
    assert re.search(rx, "the image exists in Docker but is absent from the cluster runtime", re.I)
    assert re.search(rx, "import the image into containerd's k8s.io namespace", re.I)
    assert not re.search(rx, "restart the AMF", re.I)


def _f(fid, owner, ok=False, **kw):
    return {"id": fid, "status": "ok" if ok else "fail", "owner": owner, "evidence": "", "first_failed_at": 0, **kw}


def test_a_pod_failing_on_its_image_explains_its_own_workload_not_being_ready():
    from TossiANAF_core import causality
    img = _f("pods-not-unhealthy", "infra", pods=["ocudu/ocudu-cu-659dffc859-wxhv4"])
    assert causality._explains(img, _f("nf-ready:ocudu-cu", "cu", cu="ocudu-cu"))
    assert not causality._explains(img, _f("nf-ready:ocudu-du", "du", du="ocudu-du"))       # another workload
    assert not causality._explains(img, _f("nf-ready:ocudu", "cu"))                         # not a name prefix match


def test_the_infra_fix_for_another_agents_down_nf_passes_the_gate(monkeypatch):
    """The infra agent's root (its facts) explains the CU agent's nf-ready (the master's facts): acted on."""
    from TossiANAF_core import actgate, service_truth
    mine = [_f("pods-not-unhealthy", "infra", pods=["ocudu/ocudu-cu-659dffc859-wxhv4"])]
    theirs = mine + [_f("nf-ready:ocudu-cu", "cu", cu="ocudu-cu")]
    monkeypatch.setattr(actgate, "_all_facts", lambda: theirs)
    monkeypatch.setattr(service_truth, "serving_now", lambda: {})
    diag = type("D", (), {"root": "pods-not-unhealthy", "fault_id": "resource-pod-unhealthy",
                          "evidence": {"fact:pods-not-unhealthy": {}}})()
    monkeypatch.setattr(actgate, "root_of", lambda d: "pods-not-unhealthy")
    assert actgate.cross_impact("pods-not-unhealthy", mine) == ["nf-ready:ocudu-cu"]
    assert actgate.check(diag, mine) == ""
    monkeypatch.setattr(actgate, "_all_facts", lambda: mine + [_f("nf-ready:ocudu-cu", "cu", ok=True)])
    actgate._XI.update(t=0.0)
    assert "no live service is failing" in actgate.check(diag, mine)        # the CU runs: nothing to act on


def test_perception_measures_where_an_unpullable_image_is_and_marks_the_cause(node, monkeypatch):
    from TossiANAF_core import model
    from infra_agent import domain
    from infra_agent import remote
    monkeypatch.setattr(domain, "_known_good_facts", lambda: [])
    monkeypatch.setattr(domain, "_cp_facts", lambda: [])
    monkeypatch.setattr(domain, "_n4_relay", lambda cp: [])
    monkeypatch.setattr(remote, "facts", lambda: [])
    bad = node_tools.with_image_presence([{"ns": "ocudu", "pod": "ocudu-cu-1", "container": "cu", "image": IMG,
                                           "reason": "ImagePullBackOff"}])
    assert bad[0]["where"] == {"runtime": False, "docker": True}
    f = next(x for x in domain._facts(model.Signals(probes={"unhealthy_pods": bad})) if x["id"] == "pods-not-unhealthy")
    assert f["status"] == "fail" and f.get("cause_measured") and "node Docker store has it" in f["evidence"]
    assert f["images"] == [{"image": IMG, "runtime": False, "docker": True}] and f["pods"] == ["ocudu/ocudu-cu-1"]
    node["docker"] = False                                     # in neither store: measured, but not a local-copy cause
    bad = node_tools.with_image_presence([{"ns": "ocudu", "pod": "ocudu-cu-1", "image": IMG, "reason": "ErrImagePull"}])
    f = next(x for x in domain._facts(model.Signals(probes={"unhealthy_pods": bad})) if x["id"] == "pods-not-unhealthy")
    assert not f.get("cause_measured") and "node Docker store does NOT have it" in f["evidence"]


def test_the_incident_reads_its_own_agents_fact_and_names_that_agent():
    """Two servers' infra agents both report pods-not-unhealthy: three's incident takes three's (failing) fact for its
    title and keeps three's agent — never one's healthy copy and 'this server'."""
    from master_agent import incidents, journal
    incidents._STATE.update(incidents={}, leases={}, settle={}, lease=None, last_change=0.0, seq=0)
    incidents._LOADED["done"] = True
    journal._STATE.update(changes=[], seq=0)
    journal._LOADED["done"] = True
    three = _f("pods-not-unhealthy", "infra", evidence="1 TossiANAF pod(s) failing on image pull / crash: ['ocudu/cu-1']")
    one = {"id": "pods-not-unhealthy", "status": "ok", "owner": "infra", "evidence": "no TossiANAF pod failing"}
    incidents._incident("pods-not-unhealthy", "infra", "infra-agent-192-168-1-113")
    [p] = incidents.problems({"pods-not-unhealthy": one}, by_agent={
        ("infra-agent", "pods-not-unhealthy"): one, ("infra-agent-192-168-1-113", "pods-not-unhealthy"): three})
    assert p["agent"] == "infra-agent-192-168-1-113"
    assert p["title"].startswith("1 TossiANAF pod(s) failing on image pull") and "check failed" not in p["title"]


def test_an_incident_without_a_failure_sentence_is_titled_in_words():
    from master_agent import incidents
    assert incidents._root_words("nf-ready:udr") == "UDR was not running"
    assert incidents._root_words("pods-not-unhealthy").startswith("A pod could not start")
    assert incidents._root_words("restart:ocudu-cu/cu@hn7zf") == "ocudu-cu restarted"
    assert incidents._root_words("host-neighbor-n3") == "Host neighbor n3"


def test_two_servers_reporting_upfs_never_undo_each_other(tmp_path, monkeypatch):
    """Live 2026-10-28: three's infra agent synced an unwatched aether-5gc UPF, one's synced tossi-core's; each sync
    removed the other's — 'added'/'removed' in the journal every minute."""
    from master_agent import inventory
    monkeypatch.setattr(inventory, "_STATE", {"instances": {}})
    monkeypatch.setattr(inventory, "_load", lambda: None)
    monkeypatch.setattr(inventory, "_save", lambda: None)
    changes = []
    monkeypatch.setattr(inventory, "_changed", lambda what, inst, by: changes.append((what, inst["namespace"], by)))
    monkeypatch.setattr(inventory, "_assign", lambda kind, why: "tossicore-upf-agent")
    inventory.event({"op": "sync", "kind": "upf", "by": "infra-agent", "instances": [{"namespace": "tossi-core", "name": "tossi-core"}]})
    inventory.event({"op": "sync", "kind": "upf", "by": "infra-agent-192-168-1-113",
                     "instances": [{"namespace": "aether-5gc", "name": "tossi-core"}]})
    for _ in range(3):
        inventory.event({"op": "sync", "kind": "upf", "by": "infra-agent", "instances": [{"namespace": "tossi-core", "name": "tossi-core"}]})
        inventory.event({"op": "sync", "kind": "upf", "by": "infra-agent-192-168-1-113",
                         "instances": [{"namespace": "aether-5gc", "name": "tossi-core"}]})
    assert not [c for c in changes if c[0] == "removed"]
    assert {v["namespace"] for v in inventory._STATE["instances"].values()} == {"tossi-core", "aether-5gc"}
