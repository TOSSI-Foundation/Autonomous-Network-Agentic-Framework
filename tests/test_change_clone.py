# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The `clone` adapter (HelmClone-<chart>): a workload TossiANAF cloned from a chart-managed one (ocudu-du-2, a clone of the
release's ocudu-du) is changed by rendering what the chart changes on the base for the same values and making that
change on the clone — its own identities kept (PCI, its own ZeroMQ service), its soft-UE peer stopped (replicas 0,
never deleted) when the chart drops the UE, the NF's own --dryrun on the clone's new config, the API's server
dry-run, a conditional `kubectl replace`, and the objects put back exactly on harm.
Live 2026-10-18: "switch our running du to 8 split ... n310 sdr", the operator chose ocudu-du-2, no adapter held it.
Run:  python3 -m pytest tests/test_change_clone.py
"""
from __future__ import annotations

import copy
import json
import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
os.environ.setdefault("TOSSIANAF_TOOLGATEWAY_DEV", "1")

from helm_fake import FakeHost, T  # noqa: E402

from TossiANAF_core.change import engine, planner, policy  # noqa: E402
from TossiANAF_core.change.adapters import clone, helm  # noqa: E402
from TossiANAF_core.change.lease import LocalLeases  # noqa: E402
from TossiANAF_core.change.model import Change, Op, PatchOp, ResourceRef, TxnState  # noqa: E402
from TossiANAF_core.change.registry import Registry  # noqa: E402
from TossiANAF_core.change.store import TxnStore  # noqa: E402

ZMQ_BASE = "tx_port=tcp://*:2000,rx_port=tcp://ocudu-ue-zmq:2001"
ZMQ_CLONE = "tx_port=tcp://*:2000,rx_port=tcp://ocudu-ue-2-zmq:2001"


def _meta(name, rv, ann=None):
    return {"name": name, "namespace": "ocudu", "resourceVersion": str(rv), "annotations": dict(ann or {})}


class CloneHost(FakeHost):
    """The fake chart rendered like the real one (ru_zmq / ru_sdr, a fronthaul network for a real radio), plus the
    live objects of du-agent's clone and its soft UE."""

    def __init__(self):
        super().__init__()
        du2 = {"ru_zmq": {"device_args": ZMQ_CLONE}, "cell_cfg": {"pci": 2, "band": 3}, "gnb_du_id": 2}
        self.objs = {
            ("deployment", "ocudu-du"): {"kind": "Deployment", "metadata": _meta("ocudu-du", 10, {
                "meta.helm.sh/release-name": "ocudu", "meta.helm.sh/release-namespace": "ocudu"}), "spec": {}},
            ("deployment", "ocudu-du-2"): {"kind": "Deployment", "apiVersion": "apps/v1", "metadata": _meta(
                "ocudu-du-2", 20, {clone.CLONE_OF: "ocudu-du", clone.MANAGED: "tossi-anaf", clone.PEERS: "ocudu-ue-2"}),
                "spec": {"replicas": 1, "template": {"metadata": {"labels": {"app": "ocudu-du-2"}}, "spec": {
                    "containers": [{"name": "du", "image": "ocudu/ocudu:dev"}],
                    "volumes": [{"name": "config", "configMap": {"name": "ocudu-du-2-config"}}]}}},
                "status": {"readyReplicas": 1}},
            ("deployment", "ocudu-ue-2"): {"kind": "Deployment", "apiVersion": "apps/v1", "metadata": _meta(
                "ocudu-ue-2", 30, {clone.CLONE_OF: "ocudu-ue", clone.MANAGED: "tossi-anaf"}),
                "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "ue",
                                                                              "image": "srsue:23.11"}]}}}},
            ("configmap", "ocudu-du-2-config"): {"kind": "ConfigMap", "apiVersion": "v1", "metadata": _meta(
                "ocudu-du-2-config", 21, {clone.CLONE_OF: "ocudu-du"}), "data": {"du.yml": yaml.safe_dump(du2)}},
        }
        self.services = [{"metadata": {"name": "ocudu-ue-2-zmq", "annotations": {clone.CLONE_OF: "ocudu-ue"}}},
                         {"metadata": {"name": "ocudu-du-2-zmq", "annotations": {clone.CLONE_OF: "ocudu-du"}}}]
        self.replaced: list[list[dict]] = []
        self.refuse_server_dryrun = ""

    def render(self, v):
        du, ue = v.get("du") or {}, v.get("ue") or {}
        mode = (du.get("ru") or {}).get("mode", "zmq")
        if ue.get("enabled") and mode != "zmq":
            return 1, "Error: execution error at (ue.yaml:4:28): ue.enabled needs du.ru.mode=zmq"
        ru = {"device_args": ZMQ_BASE} if mode == "zmq" else {
            "device_args": ((du.get("ru") or {}).get("sdr") or {}).get("deviceArgs", "")}
        cfg = {f"ru_{mode}": ru, "cell_cfg": {"pci": 1, "band": 3}}
        tpl = {"metadata": {"annotations": {"checksum/config": str(hash(json.dumps(cfg)))}}, "spec": {
            "containers": [{"name": "du", "image": f"{v['image']['repository']}:{v['image']['tag']}"}],
            "volumes": [{"name": "config", "configMap": {"name": "ocudu-du-config"}}]}}
        if mode == "sdr":
            tpl["metadata"]["annotations"]["k8s.v1.cni.cncf.io/networks"] = "ran/fronthaul"
            tpl["spec"]["containers"][0]["resources"] = {"limits": {"cpu": "8"}}
        docs = [{"kind": "ConfigMap", "metadata": {"name": "ocudu-du-config"}, "data": {"du.yml": yaml.safe_dump(cfg)}},
                {"kind": "Deployment", "metadata": {"name": "ocudu-du"}, "spec": {"template": tpl}}]
        if ue.get("enabled"):
            docs.append({"kind": "Deployment", "metadata": {"name": "ocudu-ue"}, "spec": {"template": {"spec": {
                "containers": [{"name": "ue", "image": "srsue:23.11"}]}}}})
        return 0, yaml.safe_dump_all(docs)

    def run(self, args, timeout=60, stdin=None):
        a = [x for x in args if x not in ("sudo", "-n") and not x.startswith("/") and x != "--kubeconfig"]
        if any(str(x).endswith("kubectl") for x in args[:3]):
            self.calls.append(args)
            if "replace" in a:
                objs = [o for o in yaml.safe_load_all(stdin) if o]
                if "--dry-run=server" in a:
                    return (1, self.refuse_server_dryrun) if self.refuse_server_dryrun else (0, "replaced (dry run)")
                for o in objs:
                    key = (o["kind"].lower(), o["metadata"]["name"])
                    live = self.objs.get(key)
                    rv = o["metadata"].get("resourceVersion")
                    if live and rv and rv != live["metadata"]["resourceVersion"]:
                        return 1, f"Operation cannot be fulfilled: the object has been modified ({key})"
                for o in objs:
                    key = (o["kind"].lower(), o["metadata"]["name"])
                    o = copy.deepcopy(o)
                    o["metadata"]["resourceVersion"] = str(int(self.objs[key]["metadata"]["resourceVersion"]) + 1)
                    self.objs[key] = o
                self.replaced.append(objs)
                return 0, "replaced"
            if "get" in a and "-A" in a and "deployment" in a:
                name = next(x for x in a if x.startswith("metadata.name="))[len("metadata.name="):]
                o = self.objs.get(("deployment", name))
                return 0, json.dumps({"items": [o] if o else []})
            if "get" in a and "service" in a:
                return 0, json.dumps({"items": self.services})
            for kind in ("deployment", "configmap"):
                if "get" in a and kind in a and "-o" in a and a[a.index(kind) + 1] != "-A":
                    o = self.objs.get((kind, a[a.index(kind) + 1]))
                    return (0, json.dumps(o)) if o else (1, "NotFound")
        return super().run(args, timeout, stdin)


@pytest.fixture
def host():
    return CloneHost()


@pytest.fixture
def ad(host, monkeypatch, tmp_path):
    monkeypatch.setattr(helm, "_host_preconditions", lambda w, k, t, c, **kw: [])
    monkeypatch.setenv("TOSSIANAF_CHANGE_SNAPSHOTS", str(tmp_path / "snaps"))
    return clone.CloneAdapter(T, host=host, charts={"ocudu-split": "/charts/ocudu-split"})


REF = ResourceRef(T, "clone", "HelmClone-ocudu-split", "ocudu-du-2", "ocudu")
SDR = [PatchOp("replace", "/du/ru", {"mode": "sdr", "sdr": {"deviceArgs": "type=n3xx,addr=192.168.20.2"}}),
       PatchOp("replace", "/ue/enabled", False)]


def _desired(ad):
    from TossiANAF_core.change import resolve
    spec = copy.deepcopy(ad.read(REF).spec)
    for op in SDR:
        resolve.apply_op(spec, op)
    return spec


def test_a_clone_is_found_and_a_release_workload_is_not_a_clone(ad):
    assert ad.resource_of("ocudu-du-2") == REF
    assert ad.resource_of("ocudu-du") is None                        # the release's own: the deploy adapter's
    r = ad.read(REF)
    assert r.spec["du"]["ru"]["mode"] == "zmq" and r.spec["ue"]["k"] == "<secret>"   # never a credential
    assert r.version == ad.read(REF).version and r.status["clone_of"] == "ocudu-du"


def test_the_charts_change_is_made_on_the_clone_keeping_its_identity(ad):
    r = ad.render(REF, _desired(ad))
    assert r["ok"], r["error"]
    du = yaml.safe_load(r["configs"]["ocudu-du-2-config/du.yml"])
    assert "ru_zmq" not in du and du["ru_sdr"] == {"device_args": "type=n3xx,addr=192.168.20.2"}
    assert du["cell_cfg"]["pci"] == 2 and du["gnb_du_id"] == 2              # its own identities stay
    wl = r["workloads"]["ocudu-du-2"]
    assert wl["pod"]["networks"] == "ran/fronthaul" and wl["container"]["resources"]["limits"]["cpu"] == "8"
    assert wl["configmaps"] == ["ocudu-du-2-config"]                       # its own ConfigMap, never the base's
    assert r["removed"] == ["ocudu-ue-2"] and any("ocudu-ue-2 stops" in n for n in r["notes"])
    ue = next(o for o in r["objects"] if o["metadata"]["name"] == "ocudu-ue-2")
    assert ue["spec"]["replicas"] == 0 and ue["metadata"]["annotations"][clone.SCALED_ANN] == "1"


def test_names_in_what_the_chart_adds_are_the_clones():
    names = {"ocudu-du": "ocudu-du-2", "ocudu-ue-zmq": "ocudu-ue-2-zmq", "ocudu-du-config": "ocudu-du-2-config"}
    text = clone.change_text(yaml.safe_dump({"a": 1}), yaml.safe_dump({"a": 1}),
                             yaml.safe_dump({"a": 1, "peer": "tcp://ocudu-ue-zmq:2001", "self": "ocudu-du"}), names)
    assert yaml.safe_load(text) == {"a": 1, "peer": "tcp://ocudu-ue-2-zmq:2001", "self": "ocudu-du-2"}


def test_validation_runs_the_nfs_dryrun_on_the_clones_config_and_the_api_dry_run(ad, host):
    cur, new = ad.read(REF), _desired(ad)
    from TossiANAF_core.change.model import Resource
    assert ad.validate_system({REF.key(): Resource(REF, new)}, {REF.key(): cur}) == []
    seen = [s for args, s in host.stdin_seen if "apply" in args]
    assert seen and "pci: 2" in seen[-1] and "type=n3xx,addr=192.0.2." in seen[-1]   # the CLONE's new du.yml was
    assert "192.168.20.2" not in seen[-1]                     # started, cut off from the real radio
    host.refuse_server_dryrun = "spec.template.spec.containers[0].resources: Invalid value"
    errs = ad.validate_system({REF.key(): Resource(REF, new)}, {REF.key(): cur})
    assert errs and "Kubernetes API refuses" in errs[0]["message"]


def test_the_engine_switches_the_clone_and_puts_it_back_exactly_on_harm(ad, host, tmp_path):
    t = [1_000_000.0]
    reg = Registry()
    reg.register("clone", lambda target: ad, role="infra-agent")
    facts = {"du-cell:2": {"id": "du-cell:2", "status": "ok", "du": "ocudu-du-2"},      # the DU agent's real ids
             "du-f1c:ocudu-du-2": {"id": "du-f1c:ocudu-du-2", "status": "ok"},
             "nf-ready:ocudu-du-2": {"id": "nf-ready:ocudu-du-2", "status": "ok"},
             "cu-n2:ocudu-cu": {"id": "cu-n2:ocudu-cu", "status": "ok"}}
    eng = engine.Engine(TxnStore(str(tmp_path / "c.db")), reg, leases=LocalLeases(clock=lambda: t[0]),
                        gate=policy.AllowGate(), facts=lambda: {k: dict(v) for k, v in facts.items()},
                        notify=lambda *a: None, clock=lambda: t[0], sleep=lambda s: t.__setitem__(0, t[0] + s),
                        agent="infra-agent", frozen=lambda: False)
    before = copy.deepcopy(host.objs)
    p = eng.plan("switch ocudu-du-2 to the N310", "nitin", [Change(REF, Op.UPDATE, patch=SDR)])
    p = eng.answer(p.id, {"accept-disruption": "accept"}) if p.verdict == "clarify" else p
    assert p.verdict == "ok", p.refusal
    assert "ocudu-ue-2" in p.impact.excused and "ocudu-du-2" in p.impact.restarts
    txn = eng.execute(p.id)
    assert txn.state is TxnState.COMMITTED, txn.error
    du = yaml.safe_load(host.objs[("configmap", "ocudu-du-2-config")]["data"]["du.yml"])
    assert du["ru_sdr"]["device_args"].startswith("type=n3xx") and du["cell_cfg"]["pci"] == 2
    assert host.objs[("deployment", "ocudu-ue-2")]["spec"]["replicas"] == 0
    assert ad.read(REF).spec["du"]["ru"]["mode"] == "sdr"                  # what it now runs, read back
    assert host.rel["revision"] == 8                                        # the base release is never touched
    # a change that breaks the CU's N2 is put back: the clone's objects exactly as they were
    mid = copy.deepcopy(host.objs)
    p2 = eng.plan("back to zmq", "nitin", [Change(REF, Op.UPDATE, patch=[
        PatchOp("replace", "/du/ru", {"mode": "zmq"}), PatchOp("replace", "/ue/enabled", True)])])
    p2 = eng.answer(p2.id, {"accept-disruption": "accept"}) if p2.verdict == "clarify" else p2
    orig = host.run

    def breaking(args, timeout=60, stdin=None):
        out = orig(args, timeout, stdin)
        if "replace" in args and "--dry-run=server" not in args:
            facts["cu-n2:ocudu-cu"]["status"] = "fail" if len(host.replaced) == 2 else "ok"
        return out
    host.run = breaking
    txn2 = eng.execute(p2.id)
    assert txn2.state is TxnState.ROLLED_BACK, txn2.error
    after = host.objs[("configmap", "ocudu-du-2-config")]["data"]["du.yml"]
    assert after == mid[("configmap", "ocudu-du-2-config")]["data"]["du.yml"]
    assert host.objs[("deployment", "ocudu-ue-2")]["spec"]["replicas"] == 0
    assert before[("configmap", "ocudu-du-2-config")]["data"]["du.yml"] != after


def test_the_planner_finds_the_clone_through_the_registry(ad):
    reg = Registry()
    reg.register("clone", lambda target: ad, role="infra-agent")
    refs = planner.resources_for({"targets": ["ocudu-du-2"]}, reg, ["ocudu"])
    assert refs["ocudu-du-2"].kind == "HelmClone-ocudu-split"


def test_what_radio_a_du_config_uses():
    assert helm.radio_claims("ru_sdr:\n  device_driver: uhd\n  device_args: type=n3xx,addr=192.168.20.2,"
                             "mgmt_addr=192.168.1.73\n") == ["the radio at 192.168.20.2", "the radio at 192.168.1.73"]
    assert helm.radio_claims("ru_sdr:\n  device_driver: zmq\n  device_args: tx_port=tcp://*:2000,"
                             "rx_port=tcp://ocudu-ue-zmq:2001\n") == []                # a soft radio claims nothing


def test_a_radio_the_base_du_already_uses_is_not_given_to_the_clone(ad, host):
    base = yaml.safe_dump({"ru_sdr": {"device_driver": "uhd", "device_args": "type=n3xx,addr=192.168.20.2"}})
    host.objs[("configmap", "ocudu-du-config")] = {"kind": "ConfigMap", "metadata": _meta("ocudu-du-config", 5),
                                                   "data": {"du.yml": base}}
    host.objs[("deployment", "ocudu-du")]["spec"] = {"replicas": 1, "template": {"spec": {"volumes": [
        {"name": "c", "configMap": {"name": "ocudu-du-config"}}]}}}
    orig = host.run

    def run(args, timeout=60, stdin=None):
        a = [x for x in args if not x.startswith("/")]
        if "get" in a and "-n" in a and a[a.index("get") + 1] in ("deployment", "configmap") and \
                a[a.index("get") + 2] == "-n":
            kind = a[a.index("get") + 1]
            return 0, json.dumps({"items": [o for (k, _), o in host.objs.items() if k == kind]})
        return orig(args, timeout, stdin)
    host.run = run
    busy = ad.exclusive_in_use(["the radio at 192.168.20.2"], "ocudu", {"ocudu-du-2"})
    assert busy == {"the radio at 192.168.20.2": ["ocudu-du"]}


def test_a_validator_never_reaches_anything_real():
    text = yaml.safe_dump({"ru_sdr": {"device_args": "type=n3xx,addr=192.168.20.2,mgmt_addr=192.168.1.73"},
                           "f1ap": {"addrs": "ocudu-cu.ocudu.svc", "bind_addrs": "__POD_IP__"},
                           "ru_zmq": {"device_args": "tx_port=tcp://*:2000,rx_port=tcp://ocudu-ue-2-zmq.ocudu.svc:2001"},
                           "amf": {"addr": "192.168.1.113"}})
    cut = helm.isolate(text)
    for real in ("192.168.20.2", "192.168.1.73", "ocudu-cu.ocudu.svc", "ocudu-ue-2-zmq", "192.168.1.113"):
        assert real not in cut
    assert "__POD_IP__" in cut and "tcp://*:2000" in cut and "tcp://127.0.0.1:2001" in cut


def test_a_preset_is_applied_exactly_and_never_moves_the_identity(ad):
    cur = ad.read(REF).spec
    preset = {"name": "n310-sdr", "replace": ["/du/ru"], "values": {
        "du": {"ru": {"mode": "sdr", "sdr": {"deviceArgs": "type=n3xx,addr=192.168.20.2"}},
               "cell": {"band": 78, "extra": {}}}, "ue": {"enabled": False}}}
    from TossiANAF_core.change import resolve
    want = copy.deepcopy(cur)
    for op in ad.preset_patches(REF, preset, cur):
        resolve.apply_op(want, op)
    assert want["du"]["ru"] == {"mode": "sdr", "sdr": {"deviceArgs": "type=n3xx,addr=192.168.20.2"}}   # replaced whole
    assert want["du"]["cell"]["band"] == 78 and want["du"]["cell"]["pci"] == cur["du"]["cell"]["pci"]    # leaf merge
    assert want["ue"]["enabled"] is False and want["ue"]["k"] == "<secret>"


def test_a_restart_is_not_a_change_of_the_clone(ad, host):
    v = ad.read(REF).version
    host.objs[("deployment", "ocudu-du-2")]["spec"]["template"].setdefault("metadata", {}).setdefault(
        "annotations", {})["kubectl.kubernetes.io/restartedAt"] = "2026-10-18T09:22:25Z"
    assert ad.read(REF).version == v


def test_the_sites_presets_are_listed_from_the_host(monkeypatch):
    """Live 2026-10-18 (1.43 dry run): listing them raised (a reference without a name) — the investigation would have
    silently shown no presets."""
    monkeypatch.setenv("TOSSIANAF_PRESETS", "ocudu-split=/sites/three/presets")

    class H(helm.Host):
        def run(self, args, timeout=60, stdin=None):
            return 0, ("@@FILE /sites/three/presets/n310-sdr.yaml\nname: n310-sdr\ndescription: N310\n"
                       "replace: [/du/ru]\nvalues: {du: {ru: {mode: sdr}}}\n"
                       "@@FILE /sites/three/presets/zmq.yaml\nname: zmq\nvalues: {du: {ru: {mode: zmq}}}\n")
    got = helm.site_presets(host=H())
    assert [p["name"] for p in got["ocudu-split"]] == ["n310-sdr", "zmq"]
    assert got["ocudu-split"][0]["replace"] == ["/du/ru"]


def test_a_section_the_release_does_not_have_is_added_whole(ad):
    """Live 2026-10-18 (1.43 dry run): a missing nested section was added field by field, each add replacing the
    last — tdd_ul_dl_cfg / prach / pucch kept one field each and the DU rejected the config."""
    cur = ad.read(REF).spec
    extra = {"tdd_ul_dl_cfg": {"dl_ul_tx_period": 10, "nof_dl_slots": 7},
             "pucch": {"f2_max_nof_rbs": 2, "nof_cell_csi_res": 0}}
    preset = {"name": "x", "values": {"du": {"cell": {"extra": extra}}}}
    from TossiANAF_core.change import resolve
    want = copy.deepcopy(cur)
    for op in ad.preset_patches(REF, preset, cur):
        resolve.apply_op(want, op)
    assert want["du"]["cell"]["extra"]["tdd_ul_dl_cfg"] == {"dl_ul_tx_period": 10, "nof_dl_slots": 7}
    assert want["du"]["cell"]["extra"]["pucch"] == {"f2_max_nof_rbs": 2, "nof_cell_csi_res": 0}


def test_switching_back_starts_the_clones_soft_ue_again(ad, host):
    """Live 2026-10-18: N310 -> zmq committed but UE-2 stayed at replicas 0 ("the clone gets no counterpart")."""
    from TossiANAF_core.change import resolve
    to_sdr = _desired(ad)
    host.run(["kubectl", "replace", "-f", "-"], stdin=yaml.safe_dump_all(ad.render(REF, to_sdr)["objects"]))
    assert host.objs[("deployment", "ocudu-ue-2")]["spec"]["replicas"] == 0
    back = copy.deepcopy(ad.read(REF).spec)
    for op in [PatchOp("replace", "/du/ru", {"mode": "zmq"}), PatchOp("replace", "/ue/enabled", True)]:
        resolve.apply_op(back, op)
    r = ad.render(REF, back)
    ue = next(o for o in r["objects"] if o["metadata"]["name"] == "ocudu-ue-2")
    assert ue["spec"]["replicas"] == 1 and clone.SCALED_ANN not in ue["metadata"]["annotations"]
    assert any("ocudu-ue-2 starts again" in n for n in r["notes"])


def test_a_soft_ue_is_checked_by_the_fact_its_agent_publishes(ad, host):
    """Live 2026-10-18: switching back to ZeroMQ was rolled back waiting for nf-ready:ocudu-ue-2, which no agent
    publishes — the soft UE is du-ue:<name>."""
    to_sdr = _desired(ad)
    host.run(["kubectl", "replace", "-f", "-"], stdin=yaml.safe_dump_all(ad.render(REF, to_sdr)["objects"]))
    host.objs[("deployment", "ocudu-ue-2")]["metadata"]["labels"] = {          # on the Deployment, as live
        "app": "ocudu-ue-2", "app.kubernetes.io/component": "ue"}
    from TossiANAF_core.change import resolve
    from TossiANAF_core.change.model import Change, Op, Resource
    back = copy.deepcopy(ad.read(REF).spec)
    for op in [PatchOp("replace", "/du/ru", {"mode": "zmq"}), PatchOp("replace", "/ue/enabled", True)]:
        resolve.apply_op(back, op)
    subs = {e.subject for e in ad.default_expectations(Change(REF, Op.UPDATE), Resource(REF, back))}
    assert "du-ue:ocudu-ue-2" in subs and "nf-ready:ocudu-ue-2" not in subs
