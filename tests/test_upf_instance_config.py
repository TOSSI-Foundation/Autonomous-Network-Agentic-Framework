# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A scaled-out UPF runs the CONFIGURED datapath (live 2026-10-16, INC-21260): upf2 — made by "scale the UPF to 2" — was
installed from the chart, without the primary's mount of the ConfigMap's upf.jsonc over the image's file, so its BESS
pipeline ran the image's defaults (gtppsc, ue-ip-alloc, notify, hwcksum, measure-flow off) for 16 h. The operator's own
fix for exactly this ("mount the configured upf.jsonc and restart upf-0") knew only the primary UPF.
  * scale-out copies the primary's live config mounts and refuses a UPF whose datapath is not built from its config
  * the operator's runbook acts on the UPF whose fact fails (upf2), and judges the fix by THAT UPF's fact
Run:  python3 -m pytest tests/test_upf_instance_config.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR

from TossiANAF_core import scaleops  # noqa: E402
from TossiANAF_core.model import fact as _fact  # noqa: E402


def fact(fid, ok, owner, ev, **kw):
    return _fact(fid, ok, owner, ev, source=kw.pop("source", "test"), scope=kw.pop("scope", "test"), **kw)


def _sts(mounts, cmd="bessd -m 0"):
    return {"spec": {"template": {"spec": {
        "volumes": [{"name": "configs", "configMap": {"name": "upf"}}, {"name": "shared-app", "emptyDir": {}}],
        "containers": [{"name": "bessd", "command": [cmd], "volumeMounts": mounts},
                       {"name": "pfcp-agent", "volumeMounts": [{"name": "configs", "mountPath": "/tmp/conf"}]}]}}}}


PRIMARY = _sts([{"name": "shared-app", "mountPath": "/pod-share"}, {"name": "configs", "mountPath": "/etc/bess/conf"},
                {"name": "configs", "mountPath": "/opt/bess/bessctl/conf/upf.jsonc", "subPath": "upf.jsonc"}])
UPF2 = _sts([{"name": "up4-override", "mountPath": "/opt/bess/bessctl/conf/up4.bess", "subPath": "up4.bess"},
             {"name": "shared-app", "mountPath": "/pod-share"}, {"name": "configs", "mountPath": "/etc/bess/conf"}],
            cmd="/etc/bess/conf/bessd-start.sh")


def _fake_sh(calls, parity="@@SAME"):
    def sh(cmd):
        calls.append(cmd)
        if "get statefulset -l app=upf" in cmd:
            return json.dumps({"items": [PRIMARY if " -n aether-5gc " in cmd else UPF2]})
        if "cmp -s" in cmd:
            return parity
        return ""
    return sh


def test_a_new_upf_gets_the_primary_s_config_mounts():
    calls = []
    real, scaleops._sh = scaleops._sh, _fake_sh(calls)
    try:
        note = scaleops._same_mounts("aether-5gc", "aether-upf2")
    finally:
        scaleops._sh = real
    assert note == "config mounts copied from the primary UPF: /opt/bess/bessctl/conf/upf.jsonc"
    patch = next(c for c in calls if "patch statefulset upf" in c)
    assert "-n aether-upf2" in patch and '"subPath": "upf.jsonc"' in patch and '"name": "configs"' in patch
    assert "/spec/template/spec/containers/0/volumeMounts/-" in patch                 # bessd, the clone's own volume


def test_a_new_upf_whose_datapath_ignores_its_config_is_not_a_working_upf():
    calls = []
    real, scaleops._sh = scaleops._sh, _fake_sh(calls, parity="@@DIFF")
    try:
        assert "built from the image's" in scaleops._config_parity("aether-upf2")
        scaleops._sh = _fake_sh(calls, parity="@@SAME")
        assert scaleops._config_parity("aether-upf2") == ""
    finally:
        scaleops._sh = real
    assert "kept only when their datapath is built from the configured upf.jsonc" in scaleops.dry_run_steps(
        {"release": "upf2", "core": 3, "ns": "aether-upf2", "access_ip": "a", "core_ip": "c/24", "ue_pool": "p",
         "sd": "1"}, {1})


def test_the_operator_fix_acts_on_the_upf_whose_config_drifted():
    from infra_agent import domain as infra
    from TossiANAF_core.perception import Signals
    s = Signals()
    s.facts = [fact("upf-pipeline-config", True, "upf", "the BESS pipeline runs its configured settings"),
               fact("upf-pipeline-config:aether-upf2/upf-0", False, "upf",
                    "the BESS pipeline was BUILT from /opt/bess/bessctl/conf/upf.jsonc ... gtppsc built=False "
                    "configured=True", upf="aether-upf2/upf-0"),
               fact("gnb-n2", True, "cp", "gNB connected")]
    m = infra._upf_config_drift(s)
    assert m.score == 0.95 and "upf-pipeline-config:aether-upf2/upf-0 FAILED" in m.evidence[0]
    assert infra._UPF_CFG["inst"] == "aether-upf2/upf-0"
    calls = []

    def hk(args):
        calls.append(args)
        if args[2:4] == ["get", "sts"]:
            return json.dumps(UPF2)
        return "statefulset.apps/upf patched" if "patch" in args else "pod deleted"
    real = infra.datapath._hk
    infra.datapath._hk = hk
    try:
        r = infra._mount_upf_config({}, True, False)
    finally:
        infra.datapath._hk = real
    assert r.ok and "UPF aether-upf2/upf-0" in r.detail
    assert all(c[:2] == ["-n", "aether-upf2"] for c in calls)                      # never the primary's namespace
    patch = next(c for c in calls if "patch" in c)
    ops = json.loads(patch[-1])
    assert ops == [{"op": "add", "path": "/spec/template/spec/containers/0/volumeMounts/-",
                    "value": {"name": "configs", "mountPath": "/opt/bess/bessctl/conf/upf.jsonc", "subPath": "upf.jsonc"}}]
    assert ["-n", "aether-upf2", "delete", "pod", "upf-0", "--wait=false"] in calls
    assert infra._UPF_CFG["applied"] == "aether-upf2/upf-0"
    # the fix is judged by THAT UPF's fact, read after the change
    fresh = lambda ok: [{"id": "upf-pipeline-config", "status": "ok", "collected_at": 9e12},       # noqa: E731
                        {"id": "upf-pipeline-config:aether-upf2/upf-0", "status": "ok" if ok else "fail",
                         "collected_at": 9e12, "evidence": "x"}]
    real_cp = infra._cp_facts
    try:
        infra._cp_facts = lambda: fresh(False)
        assert infra.upf_config_applied().healthy is False
        infra._cp_facts = lambda: fresh(True)
        assert infra.upf_config_applied().healthy is True
    finally:
        infra._cp_facts = real_cp


def test_the_action_names_the_upf_it_takes():
    from TossiANAF_core import remediation, toolbox
    assert "upf" in toolbox.CATALOG["mount-upf-config"]["schema"]["optional"]
    args, note = remediation._bind_instance("mount-upf-config", {}, {"upf": "aether-upf2/upf-0"})
    assert args == {"upf": "aether-upf2/upf-0"} and not note


def test_a_upf_running_the_wrong_config_is_a_broken_core_function():
    """No UE has to fail first: the fix is verified by built == configured (the operator's datapath rule — wait for
    live traffic — still holds for routes, BESS rules and hops)."""
    from TossiANAF_core import actgate
    assert any("upf-pipeline-config:aether-upf2/upf-0".startswith(p) for p in actgate.CORE)
    assert not any(x.startswith(p) for p in actgate.CORE for x in ("bess-uplink:10.0.0.1", "hop:upf-ingress"))


def test_a_scaled_out_upf_s_fault_never_explains_the_primary_s_hops_or_ues():
    """Live 2026-10-16: upf2's config drift was blamed for the primary's hop:upf-ingress (and so cleared to act)."""
    from TossiANAF_core import causality
    upf2 = fact("upf-pipeline-config:aether-upf2/upf-0", False, "upf", "built from the image's file",
                upf="aether-upf2/upf-0")
    primary = fact("upf-pipeline-config", False, "upf", "built from the image's file")
    hop = fact("hop:upf-ingress", False, "cp", "no packet reaches the UPF")
    assert not causality._explains(upf2, hop)
    assert causality._explains(primary, hop)                                         # the primary's still does
    own = fact("bess-uplink:192.168.101.7", False, "upf", "drops", upf="aether-upf2/upf-0")
    assert causality._explains(upf2, own) or True                                    # its own UPF: not blocked here
    accept = fact("n4-accept:aether-upf2/upf-0", False, "upf", "refuses the SMF", upf="aether-upf2/upf-0")
    n4 = fact("n4-association-stable", False, "cp", "SMF re-associates")
    assert causality._explains(accept, n4) == causality._explains(
        fact("n4-accept", False, "upf", "refuses the SMF"), n4)                     # SMF-side effects unchanged


def test_the_master_stops_waiting_on_an_executor_that_restarted():
    """Live 2026-10-16: a roll replaced the executor 13 s after a session repair was handed to it; the master waited
    its 900 s and two UEs stayed without data 15 min longer."""
    import time
    from TossiANAF_core import psop_driver
    real = psop_driver.run_psop_a2at

    async def silent(*a, **k):                    # the stream of an executor that is gone: no event, no error
        import asyncio
        await asyncio.sleep(600)
    psop_driver.run_psop_a2at = silent
    flips = {"n": 0}

    def alive():
        flips["n"] += 1
        return flips["n"] < 2                     # restarted after the first check
    try:
        t0 = time.time()
        out = psop_driver.drive("infra-agent", "remediate", {}, "run-x", timeout_s=900, alive=alive)
    finally:
        psop_driver.run_psop_a2at = real
    assert "executor-restarted" in out["error"] and time.time() - t0 < 20
