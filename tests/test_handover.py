# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""An update never leaves the network unwatched (operator 2026-10-29: "each fix start agent is very bad idea"): the new
copy of an agent runs next to the old one, perceives at once, changes nothing until the old copy hands its act token
over; the master gives the token to one copy at a time; the TossiANAF host keeps its name across master restarts and the
fleet supervisor writes an agent's settings in the order an install writes them (live 2026-10-29: every install
stopped the agents, renamed the host twice and rolled each agent two or three times)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
_DIR = tempfile.mkdtemp()
os.environ["AGENT_MEMORY_PATH"] = os.path.join(_DIR, "skillhub.db")
os.environ["AGENT_STATE_DIR"] = _DIR
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"
os.environ.setdefault("AGENT_NAME", "tossicore-upf-agent")

import pytest  # noqa: E402

from master_agent import incidents  # noqa: E402
from TossiANAF_core import actgate, handover, psop_driver  # noqa: E402


@pytest.fixture
def master(monkeypatch):
    """The real master's act-token / repair-lease handlers behind psop_driver.call, as each copy would reach them."""
    incidents._STATE.update(incidents={}, leases={}, settle={}, lease=None, last_change=0.0, seq=0, act={})
    incidents._LOADED["done"] = True
    monkeypatch.setattr(incidents, "_save", lambda: None)
    up = {"on": True}

    def call(agent, skill, params, timeout_s=60):
        if not up["on"]:
            return None
        if skill == "act-token":
            return incidents.act_token(params)
        if skill == "repair-lease":
            return incidents.lease(params, {})
        return None
    monkeypatch.setattr(psop_driver, "call", call)
    monkeypatch.setattr(actgate, "MASTER_LEASE", True)
    actgate._inflight.clear()
    actgate._settle.clear()
    actgate._loaded["done"] = True
    return up


def _copy(monkeypatch, pod: str, served: bool = True):
    """This process as one copy of the agent (its pod name), with a fresh hand-over state; `served`: its keeper runs
    (TossiANAF_core.server starts it — the tests ask the master themselves)."""
    monkeypatch.setattr(handover, "INSTANCE", pod)
    monkeypatch.setenv("HOSTNAME", pod)
    handover._S.update(holds=False, other="", asked=0.0, started=time.time(), ready_at=0.0, stopping=False,
                       keeper=served, stopped=False)


def test_the_new_copy_waits_while_the_old_one_acts_then_takes_over_when_it_stops(master, monkeypatch):
    _copy(monkeypatch, "upf-agent-old")
    handover._apply(handover._ask("acquire"))
    assert handover.may_act() == ""                                       # the running copy holds the token
    _copy(monkeypatch, "upf-agent-new")
    handover._apply(handover._ask("acquire"))
    why = handover.may_act()
    assert "upf-agent-old" in why and "still acts" in why                 # the new copy perceives, changes nothing
    monkeypatch.setattr(actgate, "CLAIM_WAIT_S", 0.2)                     # (a claim waits this long, then says why)
    assert "upf-agent-old" in actgate.claim("fix-x", root="bess-access-routes", addresses=["upf-0"])
    assert "fix-x" not in actgate._inflight
    # the old copy stops: it hands the token back, the new copy acts on its next ask
    incidents.act_token({"op": "release", "holder": os.environ["AGENT_NAME"], "instance": "upf-agent-old"})
    handover._apply(handover._ask("acquire"))
    assert handover.may_act() == ""


def test_the_master_serves_the_act_token_skill(master):
    """Through the master's skill table, as an agent's call reaches it (live 2026-10-29: the handler named a module it
    never imported — every keeper got no answer and no copy could act)."""
    from master_agent import a2a_skills
    fn = a2a_skills.HANDLERS["act-token"]
    agent = os.environ["AGENT_NAME"]
    assert fn({"op": "acquire", "holder": agent, "instance": "pod-a"})["granted"]
    assert fn({"op": "release", "holder": agent, "instance": "pod-a"})["released"]


def test_a_copy_that_vanished_without_handing_over_is_replaced_after_the_ttl(master, monkeypatch):
    agent = os.environ["AGENT_NAME"]
    assert incidents.act_token({"holder": agent, "instance": "crashed"})["granted"]
    assert not incidents.act_token({"holder": agent, "instance": "new"})["granted"]
    incidents._STATE["act"][agent]["seen"] = time.time() - incidents.ACT_TTL_S - 1
    assert incidents.act_token({"holder": agent, "instance": "new"})["granted"]


def test_a_restarted_master_gives_the_holder_a_full_ttl_to_renew(master, monkeypatch, tmp_path):
    """Every agent and the master roll together during an update: a master that loaded a stale token from disk must
    not hand it to the newcomer while the copy that held it still runs."""
    agent = os.environ["AGENT_NAME"]
    state = {"act": {agent: {"instance": "old", "since": 1.0, "seen": 1.0}}}
    (tmp_path / "incidents.json").write_text(json.dumps(state))
    monkeypatch.setattr(incidents, "_path", lambda: str(tmp_path / "incidents.json"))
    incidents._STATE.pop("act", None)
    incidents._LOADED["done"] = False
    assert not incidents.act_token({"holder": agent, "instance": "new"})["granted"]
    assert incidents.act_token({"holder": agent, "instance": "old"})["granted"]


def test_the_master_refuses_a_repair_lease_to_the_copy_without_the_token(master):
    agent = os.environ["AGENT_NAME"]
    incidents.act_token({"holder": agent, "instance": "old"})
    r = incidents.lease({"op": "acquire", "holder": agent, "instance": "new", "root": "bess-core-routes"}, {})
    assert not r["granted"] and "another copy" in r["reason"]
    assert incidents.lease({"op": "acquire", "holder": agent, "instance": "old", "root": "bess-core-routes"},
                           {})["granted"]
    # an older build sends no instance: exactly today's rule (its own lease renews)
    assert incidents.lease({"op": "acquire", "holder": agent, "root": "bess-core-routes"}, {})["granted"]


def test_without_the_master_the_last_answer_stands(master, monkeypatch):
    _copy(monkeypatch, "holder")
    handover._apply(handover._ask("acquire"))
    master["on"] = False
    handover._apply(handover._ask("acquire"))                              # no answer: still the holder
    assert handover.may_act() == ""
    _copy(monkeypatch, "newcomer")
    handover._apply(handover._ask("acquire"))                              # never got it: waits, never a yes
    assert handover.may_act() != ""


def test_a_stopping_copy_lets_its_repair_finish_then_hands_the_token_back(master, monkeypatch):
    _copy(monkeypatch, "old")
    handover._apply(handover._ask("acquire"))
    assert actgate.claim("fix-a", root="upf-gateway-neighbors", addresses=["upf-0"]) == ""
    released = []
    monkeypatch.setattr(handover, "_ask", lambda op: released.append(op) or {"granted": False})
    import threading
    t = threading.Thread(target=handover.stop, args=(5,))
    t.start()
    time.sleep(0.3)
    assert handover.may_act() and "stopping" in handover.may_act()        # no new repair here
    assert actgate.claim("fix-a", root="upf-gateway-neighbors") == ""      # ...but its own repair's next round runs
    assert released == []                                                  # the token stays while it runs
    actgate.release("fix-a", changed=False)
    t.join(5)
    assert released == ["release"] and not handover.ready()


def test_a_process_that_asks_for_no_token_is_never_held_by_one(master, monkeypatch):
    """The master, the deploy agent, a tool: they run no keeper — a change they claim never waits for a token."""
    _copy(monkeypatch, "master-agent-abc", served=False)
    assert handover.may_act() == ""
    assert actgate.claim("operator intent: x", root="") == ""
    actgate.release("operator intent: x", changed=False)


def test_a_process_that_asks_for_no_token_is_never_held_by_one(master, monkeypatch):
    """The master, the deploy agent, a tool: no keeper runs there — a change they claim never waits for a token."""
    _copy(monkeypatch, "master-agent-abc", served=False)
    assert handover.may_act() == ""
    assert actgate.claim("operator intent: x", root="") == ""
    actgate.release("operator intent: x", changed=False)


def test_ready_after_the_first_cycle_or_the_backstop(monkeypatch):
    _copy(monkeypatch, "p")
    assert not handover.ready()
    handover.mark_ready()
    assert handover.ready()
    _copy(monkeypatch, "q")
    handover._S["started"] = time.time() - handover.READY_MAX_S - 1       # a slow first cycle never stalls a rollout
    assert handover.ready()


def test_the_fleet_writes_its_settings_where_an_install_put_them():
    from master_agent import supervisor
    base = [{"name": "AGENT_NAME", "value": "infra-agent"}, {"name": "KUBECONFIG", "value": "/k"},
            {"name": "TOSSIANAF_NAMESPACES", "value": "a,b"}, {"name": "T", "valueFrom": {"secretKeyRef": {}}}]
    out = supervisor._env_set(base, {"KUBECONFIG": "/k", "AGENT_NAME": "infra-agent", "TOSSIANAF_TARGET": "s/x"},
                              {"TOSSIANAF_NAMESPACES"})
    assert [e["name"] for e in out] == ["AGENT_NAME", "KUBECONFIG", "T", "TOSSIANAF_TARGET"]
    assert supervisor._env_set(out, {"KUBECONFIG": "/k", "AGENT_NAME": "infra-agent", "TOSSIANAF_TARGET": "s/x"},
                               {"TOSSIANAF_NAMESPACES"}) == out              # the same answer twice: no new pod template


def test_the_tossianaf_host_keeps_its_name_across_master_restarts(monkeypatch):
    """Live 2026-10-29: before the first scan the sorted addresses named the host after its WireGuard address (an
    interface named after the server), after the scan after its LAN address — each rename stopped and re-bound the
    core's agents."""
    from master_agent import servers_api, supervisor
    me: dict = {}
    monkeypatch.setattr(servers_api, "_self_rec", lambda: me)
    monkeypatch.setattr(servers_api, "_reg", lambda: {})
    monkeypatch.setattr(supervisor, "_bindings", lambda: {})
    disc = {"addrs": {"one": ["10.8.0.2/24"], "enp179s0f1": ["192.168.1.111/24"]}}
    monkeypatch.setitem(servers_api._SEEN, "self_discovery", disc)
    monkeypatch.setitem(servers_api._SEEN, "scan", {"networks": [{"ip": "192.168.1.111", "kind": "lan"}]})
    assert servers_api.self_name() == "192-168-1-111"                      # named from the scan: kept
    monkeypatch.setitem(servers_api._SEEN, "scan", None)                   # the master restarts: no scan yet
    assert servers_api.self_name() == "192-168-1-111"
    monkeypatch.setitem(servers_api._SEEN, "self_discovery", None)          # ...not even its own discovery
    assert servers_api.self_name() == "192-168-1-111"
    assert servers_api._self_address("192-168-1-111") in ("", "192.168.1.111")


def test_a_running_fleet_names_the_host_before_any_name_was_kept(monkeypatch):
    """The first start of this build: no name kept yet — the name the agents are bound under is the host's."""
    from master_agent import servers_api, supervisor
    me: dict = {}
    monkeypatch.setattr(servers_api, "_self_rec", lambda: me)
    monkeypatch.setattr(servers_api, "_reg", lambda: {"192-168-1-113": {"address": "192.168.1.113"}})
    monkeypatch.setattr(supervisor, "_bindings", lambda: {
        "tossicore-cp-agent": {"server": "192-168-1-111", "stack": "tossicore"},
        "cu-agent": {"server": "192-168-1-113", "stack": "ocudu"}})
    monkeypatch.setitem(servers_api._SEEN, "scan", None)
    monkeypatch.setitem(servers_api._SEEN, "self_discovery", {"addrs": {"one": ["10.8.0.2/24"],
                                                                          "enp179s0f1": ["192.168.1.111/24"]}})
    assert servers_api.self_name() == "192-168-1-111" and me["name"]["id"] == "192-168-1-111"
