# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Addition #1 — the sensor self-check (senses.py). Task 1: classify() reads one helper output."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import senses  # noqa: E402

# real outputs of the read helpers (tools._kubectl, node_tools.node_exec), several from the live 2026-10-30 outage
CASES = [
    ("", None, "an empty output tells nothing"),
    ('{"items": []}', True, "the API answered: an empty list is still an answer"),
    ("pod/eupf-7ddb469587-w4c5s", True, "normal output"),
    ("\n[stderr] The connection to the server :6443 was refused - did you specify the right host or port?", False,
     "the 2026-10-30 outage: the access pointed at no address"),
    ("[tool-error] LocationValueError No host specified.", False, "the Kubernetes client with no address"),
    ("\n[stderr] error: You must be logged in to the server (Unauthorized)", False, "a token the cluster rejects"),
    ("\n[stderr] Unable to connect to the server: dial tcp 10.43.0.1:443: i/o timeout", False, "no route to the API"),
    ("[node-exec-error] [Errno 2] No such file or directory: 'nsenter'", False, "the host cannot be entered"),
    ('\n[stderr] Error from server (NotFound): configmaps "x" not found', True, "it looked: the object is not there"),
    ('\n[stderr] Error from server (Forbidden): configmaps "tossi-deploy" is forbidden: User '
     '"system:serviceaccount:tossi-anaf:infra-agent" cannot get resource "configmaps"', None,
     "reached, but not allowed for this one object"),
    ("\n[stderr] error: unknown flag: --limit-bytez", None, "some other error: cannot tell"),
    # production edge cases: the payload is DATA — words in it are never read as an error of the read itself
    ("2026-10-30T08:15:10Z ERROR smf: dial tcp 10.43.1.5:8805: connection refused (retrying)\n", True,
     "a log line that says 'refused' is data the read returned"),
    ('{"note": "access Forbidden for user x"}', True, "the word Forbidden inside returned data"),
    ("   \n", None, "whitespace only tells nothing"),
]


@pytest.mark.parametrize("out,want,why", CASES, ids=[c[2] for c in CASES])
def test_classify(out, want, why):
    assert senses.classify(out) is want, why


# --- Task 2: note() counts what each read says, per sense, for the current cycle ---------------------------------
REFUSED = "\n[stderr] The connection to the server :6443 was refused - did you specify the right host or port?"


def _fresh(monkeypatch):
    monkeypatch.setattr(senses, "ENABLED", True)
    for state in (senses._cycle, senses._streak, senses._why, senses._last):
        state.clear()                                 # every test starts with an agent that has read nothing yet


def test_note_counts_answered_and_unreachable_reads_per_sense(monkeypatch):
    _fresh(monkeypatch)
    senses.note("cluster", '{"items": []}')
    senses.note("cluster", "pod/amf-1")
    senses.note("cluster", REFUSED)
    senses.note("host", "[node-exec-error] nsenter: Operation not permitted")
    c, h = senses._cycle["cluster"], senses._cycle["host"]
    assert (c["ok"], c["bad"]) == (2, 1) and "was refused" in c["why"]
    assert (h["ok"], h["bad"]) == (0, 1) and "nsenter" in h["why"]


def test_reads_that_tell_nothing_are_not_counted(monkeypatch):
    _fresh(monkeypatch)
    senses.note("cluster", "")
    senses.note("cluster", '\n[stderr] Error from server (Forbidden): configmaps "x" is forbidden')
    assert "cluster" not in senses._cycle            # no entry at all: this cycle says nothing about the sense


def test_the_counts_stay_exact_when_many_threads_note_at_once(monkeypatch):
    import threading
    _fresh(monkeypatch)
    ts = [threading.Thread(target=lambda: [senses.note("cluster", "ok") for _ in range(2000)]) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert senses._cycle["cluster"]["ok"] == 16000   # no lost update


def test_switched_off_it_records_nothing_and_never_raises(monkeypatch):
    _fresh(monkeypatch)
    monkeypatch.setattr(senses, "ENABLED", False)
    senses.note("cluster", REFUSED)
    assert senses._cycle == {}
    monkeypatch.setattr(senses, "ENABLED", True)
    senses.note("cluster", None)                     # a caller passing nothing must never break the read it watches
    assert senses._cycle == {}


# --- Task 3: end_cycle() — working / failing per sense, and the streak ----------------------------------------------
def test_a_working_cycle_resets_the_streak_a_failing_one_adds_to_it(monkeypatch):
    _fresh(monkeypatch)
    senses.note("cluster", REFUSED)
    assert senses.end_cycle() == {"cluster": "failing"} and senses._streak["cluster"] == 1
    senses.note("cluster", REFUSED)
    senses.end_cycle()
    assert senses._streak["cluster"] == 2
    senses.note("cluster", REFUSED)
    senses.note("cluster", "pod/amf-1")               # one answer in the cycle is enough
    assert senses.end_cycle() == {"cluster": "working"} and senses._streak["cluster"] == 0
    assert senses._cycle == {}                        # the next cycle starts empty


def test_a_sense_not_used_in_a_cycle_keeps_its_streak(monkeypatch):
    _fresh(monkeypatch)
    for _ in range(2):
        senses.note("host", "[node-exec-error] nsenter: Operation not permitted")
        senses.end_cycle()
    senses.note("cluster", "pod/amf-1")               # this cycle read only the cluster
    senses.end_cycle()
    assert senses._streak["host"] == 2                # not "recovered" just because it was not tried


# --- Task 4: fact() — the agent's own fault ------------------------------------------------------------------------
def test_blind_only_after_two_failing_cycles_and_told_to_the_operator_without_a_model(monkeypatch):
    _fresh(monkeypatch)
    senses.note("cluster", REFUSED)
    senses.end_cycle()
    one = senses.fact("tossicore-upf-agent")
    assert one["status"] == "unknown" and "less than 2 cycles" in one["evidence"]      # one hiccup is not blindness
    senses.note("cluster", REFUSED)
    senses.end_cycle()
    f = senses.fact("tossicore-upf-agent")
    assert f["status"] == "fail" and f["blind"] == ["cluster"] and "was refused" in f["evidence"]
    assert f["operator_action"] and f["cause_measured"] is True and f["fix"] is None
    senses.note("cluster", "pod/amf-1")
    senses.end_cycle()
    assert senses.fact("tossicore-upf-agent")["status"] == "ok"                        # sees again: recovered


def test_nothing_read_yet_is_unknown_never_healthy(monkeypatch):
    _fresh(monkeypatch)
    senses._last.clear()
    assert senses.fact("du-agent")["status"] == "unknown"


# --- wiring: every read is listened to, and nothing about the read changes -----------------------------------------
def test_the_client_watcher_passes_results_and_errors_through_untouched(monkeypatch):
    from TossiANAF_core import tools
    _fresh(monkeypatch)

    class Api:
        def list_namespaced_pod(self, ns):
            return ["pod-a"]

        def read_namespaced_config_map(self, name, ns):
            raise RuntimeError("HTTPSConnectionPool: Max retries exceeded (Caused by NewConnectionError: "
                               "Failed to establish a new connection: [Errno 111] Connection refused)")

        def connect_get_namespaced_pod_exec(self):
            return "stream"
        api_client = "client-object"
    w = tools._Watched(Api())
    assert w.list_namespaced_pod("ns") == ["pod-a"]
    with pytest.raises(RuntimeError):
        w.read_namespaced_config_map("x", "ns")
    assert senses._cycle["cluster"]["ok"] == 1 and senses._cycle["cluster"]["bad"] == 1
    assert w.api_client == "client-object"
    assert w.connect_get_namespaced_pod_exec.__self__.__class__ is Api   # exec streams get the client's own method


def test_kubectl_and_host_reads_are_noted(monkeypatch):
    import subprocess
    from TossiANAF_core import node_tools, tools
    _fresh(monkeypatch)

    class R:
        returncode, stdout, stderr = 1, "", "The connection to the server :6443 was refused"
    monkeypatch.setattr(tools.shutil, "which", lambda x: "/usr/bin/kubectl")
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: R())
    assert "was refused" in tools._kubectl(["get", "pods"])
    assert "[stderr]" in node_tools.node_exec("ip -o link")
    assert senses._cycle["cluster"]["bad"] == 1 and senses._cycle["host"]["bad"] == 1


# --- Task 5: blind_servers() — which servers' access the infra agent must renew -----------------------------------
def _senses_fact(status, blind=(), server="192-168-1-113"):
    return {"id": "agent-senses", "status": status, "blind": list(blind), "server": server}


def test_a_server_with_an_agent_blind_on_its_cluster_is_named():
    facts = {"cu-agent": {"facts": [{"id": "gnb-n2", "status": "ok"},
                                    _senses_fact("fail", ["cluster"], "192-168-1-113")]},
             "tossicore-upf-agent": {"facts": [_senses_fact("ok", server="192-168-1-111")]}}
    assert senses.blind_servers(facts) == {"192-168-1-113"}


def test_only_cluster_blindness_counts_and_only_with_a_server():
    facts = {"infra-agent": {"facts": [_senses_fact("fail", ["host"], "192-168-1-111")]},   # a host problem: not access
             "du-agent": {"facts": [_senses_fact("fail", ["cluster"], "")]},                  # no server known: nothing
             "cp": {"facts": [_senses_fact("unknown", [], "192-168-1-111")]}}                 # not blind yet
    assert senses.blind_servers(facts) == set()


def test_several_agents_on_one_server_name_it_once_and_bad_records_are_skipped():
    facts = {"a": {"facts": [_senses_fact("fail", ["cluster", "host"], "s1")]},
             "b": {"facts": [_senses_fact("fail", ["cluster"], "s1")]},
             "c": None, "d": {"facts": None}, "e": {"facts": [None, "junk"]}}
    assert senses.blind_servers(facts) == {"s1"}
    assert senses.blind_servers({}) == set() and senses.blind_servers(None) == set()


# --- wiring: the infra agent renews the access of a server whose agent is blind -------------------------------------
def test_the_infra_agent_renews_a_blind_servers_access_at_most_every_ten_minutes(monkeypatch):
    from infra_agent import remote
    blind = {"cu-agent": {"facts": [{"id": "agent-senses", "status": "fail", "blind": ["cluster"],
                                     "server": "192-168-1-113"}]}}
    monkeypatch.setattr(remote, "_master", lambda path, body=None: {"facts": blind})
    monkeypatch.setitem(remote._ST, "access", {"192-168-1-113": {"at": 1000.0}, "192-168-1-111": {"at": 1000.0}})
    monkeypatch.setitem(remote._ST, "renewed", {})
    monkeypatch.setitem(remote._ST, "blind_at", 0.0)
    assert remote._renew_blind(5000.0) == ["192-168-1-113"]
    assert remote._ST["access"]["192-168-1-113"]["at"] == 0.0             # the access loop sets it up again
    assert remote._ST["access"]["192-168-1-111"]["at"] == 1000.0          # the healthy server is left alone
    remote._ST["access"]["192-168-1-113"]["at"] = 5001.0                 # set up again, agent still blind
    assert remote._renew_blind(5020.0) == []                              # not again within 10 minutes
    assert remote._renew_blind(5700.0) == ["192-168-1-113"]               # after 10 minutes: once more
