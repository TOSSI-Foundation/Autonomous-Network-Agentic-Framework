# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""No agent repair while the deploy agent changes the core. Live 2026-10-30 (CNDP -> eUPF): the deploy put the new
host network in place while the old UPF still ran; an agent "repaired" the host's neighbour for the UPF's address with
the old UPF's MAC — pinned — and the new UPF never got an uplink packet. The deploy agent marks its change window in
the ConfigMap the agents read (tossi-deploy, key `changing`); every new repair (actgate.claim) waits for its end."""
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ.setdefault("AGENT_MEMORY_PATH", os.path.join(tempfile.mkdtemp(), "skillhub.db"))

from TossiANAF_core import actgate, datapath, tools  # noqa: E402
from test_deploy_host_checks import NET, CoreHost, _deployer  # noqa: E402


def _mark(monkeypatch, since):
    data = {"record": "{}", **({"changing": json.dumps({"since": since, "where": "192-168-1-111"})} if since else {})}
    monkeypatch.setattr(tools, "configmap_data", lambda name: data if name == "tossi-deploy" else {})


def test_a_running_deploy_holds_every_new_repair(monkeypatch):
    actgate._inflight.clear()
    monkeypatch.setattr(actgate, "MASTER_LEASE", False)                  # this agent's own gate only
    _mark(monkeypatch, time.time() - 40)
    why = actgate.claim("host-neighbor-n3", addresses=["192.168.252.3"])
    assert "the deploy agent is changing this core" in why and "192-168-1-111" in why
    _mark(monkeypatch, None)                                              # the deploy ended: repairs run
    assert actgate.claim("host-neighbor-n3", addresses=["192.168.252.3"]) == ""
    actgate.release("host-neighbor-n3")


def test_a_mark_left_by_a_deploy_agent_that_died_never_holds_the_agents(monkeypatch):
    _mark(monkeypatch, time.time() - datapath.DEPLOY_WINDOW_MAX_S - 60)
    assert datapath.deploy_changing() == ""
    monkeypatch.setattr(tools, "configmap_data", lambda name: {"changing": "not json"})
    assert datapath.deploy_changing() == ""


def test_the_deploy_marks_its_window_from_preflight_and_clears_it_at_the_end():
    h = CoreHost([NET], fails=0)
    r = _deployer(h, "af_packet").apply([])
    assert r["ok"], r.get("why")
    marks = [c for c in h.cmds if "patch configmap tossi-deploy" in c]
    assert len(marks) == 2
    on, off = (json.loads(json.loads(m.split(" -p '", 1)[1].split("'", 1)[0])["data"]["changing"] or "null")
               for m in marks)
    assert on["by"] == "deploy-agent" and on["since"] > 0 and off is None
    changes = [i for i, c in enumerate(h.cmds) if c.endswith("| base64 -d | sh") or c.startswith("apply core")]
    assert changes and h.cmds.index(marks[0]) < changes[0] and h.cmds.index(marks[1]) > changes[-1]


def test_no_kubeconfig_is_written_without_the_servers_address(monkeypatch):
    """Live 2026-10-30: right after an install the master did not know this host's address yet; the access set up
    then said `server: https://:6443` for a day — every agent blind to the core."""
    from infra_agent import remote
    from TossiANAF_core import node_tools
    ran = []
    monkeypatch.setattr(node_tools, "node_exec", lambda *a, **k: ran.append(a) or "")
    remote._ST["access"].pop("192-168-1-111", None)
    remote._ST["access_busy"].add("192-168-1-111")
    remote._access({"name": "192-168-1-111", "address": "", "self": True}, {"tossicore": ["tossi-core"]})
    a = remote._st = remote._ST["access"]["192-168-1-111"]
    assert not ran and a["at"] == 0.0 and a["retry"] > time.time()            # nothing set up; tried again soon
    assert "192-168-1-111" not in remote._ST["access_busy"]


def test_a_fixer_that_cannot_see_the_upf_never_reports_it_correct(monkeypatch):
    monkeypatch.setattr(datapath, "check_invariants", lambda fresh=False: [
        {"id": "upf-facts", "ok": None, "evidence": "no UPF datapath pod (bessd/pfcp-agent) found"}])
    ok, why = datapath.fix_upf_neighbors()
    assert not ok and "cannot observe the UPF" in why
