# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The agents on servers in the registry through the MDO (master_agent/domain_agents.py)."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from master_agent import domain_agents as da  # noqa: E402


def setup_function():
    da._seen.clear()
    da._tokens.clear()


def test_an_agent_that_introduces_itself_gets_a_card_in_its_domain():
    ok = da.announce({"name": "smo-deploy-agent", "domain": "smo", "role": "MAO", "url": "http://192.0.2.1:8097",
                      "server": "192.0.2.1", "skills": [{"id": "deploy", "name": "Deploy the SMO"}, {"id": "a1", "name": "A1 choice"}]},
                     now=1000)
    assert ok == {"ok": True}
    (org, name, c), = da.cards(now=1010)
    assert (org, name) == ("smo", "smo-deploy-agent")
    assert [s["id"] for s in c["skills"]] == ["deploy", "a1"] and c["skills"][0]["tags"] == ["smo"]
    assert c["supportedInterfaces"][0]["url"] == "http://192.0.2.1:8097"
    assert "MAO" in c["description"]


def test_an_agent_that_went_silent_drops_out_of_the_registry_but_stays_listed():
    da.announce({"name": "ric-deploy-agent", "domain": "ric", "url": "http://192.0.2.2:8102"}, now=1000)
    assert da.cards(now=1000 + da.TTL_S + 1) == []
    (a,) = da.listing(now=1000 + da.TTL_S + 1)
    assert a["live"] is False and a["seen_s"] == da.TTL_S + 1


def test_a_bad_self_description_is_refused_and_nothing_kept():
    for bad in ({"name": "X", "domain": "smo", "url": "http://a"}, {"name": "ok-name", "domain": "mars", "url": "http://a"},
                {"name": "ok-name", "domain": "smo", "url": "ftp://a"}, {"name": "ok-name", "domain": "smo", "role": "boss", "url": "http://a"}):
        assert da.announce(bad)["ok"] is False
    assert da.listing() == []


def test_the_registry_keep_loop_upserts_every_live_card():
    calls = []
    da.announce({"name": "o1-agent", "domain": "o1", "url": "http://192.0.2.3:8103"})
    real = da._upsert
    da._upsert = lambda base, org, name, c, h: calls.append((org, name))
    try:
        stop = [0]
        def sleep(_):
            stop[0] += 1
            raise SystemExit
        try:
            da.keep_loop(sleep=sleep)
        except SystemExit:
            pass
    finally:
        da._upsert = real
    assert calls == [("o1", "o1-agent")]


# --- a plan step for one of them: the master makes the agent's own REST call -------------------------------------- #
import json  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from http.server import BaseHTTPRequestHandler, HTTPServer  # noqa: E402

import pytest  # noqa: E402


def _fake_agent(calls):
    class H(BaseHTTPRequestHandler):
        def _go(self, method):
            n = int(self.headers.get("Content-Length") or 0)
            calls.append((method, self.path, self.headers.get("Authorization"), json.loads(self.rfile.read(n) or b"null")))
            code, out = (404, {"detail": "no such stack"}) if "missing" in self.path else (200, {"job": "j1"})
            data = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            self._go("GET")

        def do_POST(self):  # noqa: N802
            self._go("POST")

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _ran(url):
    return da.announce({"name": "ran-deploy-agent", "domain": "ran", "url": url, "server": "192.0.2.9", "token": "t0k",
                        "skills": [{"id": "status", "call": {"method": "GET", "path": "/stacks/{stack}/status"}},
                                   {"id": "deploy", "call": {"method": "POST", "path": "/stacks/{stack}/deploy"}},
                                   {"id": "running"}]})


def test_its_card_points_at_the_master_and_never_carries_its_token():
    _ran("http://192.0.2.9:8096/api/deploy")
    (_, _, c), = da.cards()
    assert c["supportedInterfaces"][0]["url"] == da.a2a_url()
    ids = {s["id"]: s for s in c["skills"]}
    assert set(ids) == {"ran-deploy-agent.status", "ran-deploy-agent.deploy", "running"}
    assert "changes-network" in ids["ran-deploy-agent.deploy"]["tags"] and "changes-network" not in ids["ran-deploy-agent.status"]["tags"]
    assert "t0k" not in json.dumps(c) and "t0k" not in json.dumps(da.listing())


def test_a_read_step_is_the_agents_get_with_its_token_and_the_plan_words_left_out():
    calls = []
    srv = _fake_agent(calls)
    _ran(f"http://127.0.0.1:{srv.server_port}/api/deploy")
    out = da.resolve("ran-deploy-agent.status")({"stack": "isac-live", "instruction": "how is it", "verbose": 1})
    assert out["ok"] and out["result"] == {"job": "j1"} and out["server"] == "192.0.2.9"
    assert calls == [("GET", "/api/deploy/stacks/isac-live/status?verbose=1", "Bearer t0k", None)]
    srv.shutdown()


def test_a_step_that_changes_the_network_needs_the_operators_approval():
    from TossiANAF_core import config
    calls = []
    srv = _fake_agent(calls)
    _ran(f"http://127.0.0.1:{srv.server_port}/api/deploy")
    run = da.resolve("ran-deploy-agent.deploy")
    with pytest.raises(PermissionError):
        run({"stack": "isac-live"})
    assert calls == []
    with config.approval("operator-ok"):
        run({"stack": "isac-live", "components": ["du"]})
    assert calls == [("POST", "/api/deploy/stacks/isac-live/deploy", "Bearer t0k", {"components": ["du"]})]
    srv.shutdown()


def test_a_bad_or_missing_name_never_reaches_the_agent_and_its_refusal_comes_back():
    calls = []
    srv = _fake_agent(calls)
    _ran(f"http://127.0.0.1:{srv.server_port}/api/deploy")
    run = da.resolve("ran-deploy-agent.status")
    for bad in ({}, {"stack": "../../etc"}, {"stack": "a/b"}, {"stack": "x?y=1"}):
        with pytest.raises(ValueError):
            run(bad)
    assert calls == []
    with pytest.raises(RuntimeError, match="no such stack"):
        run({"stack": "missing"})
    srv.shutdown()


def test_unknown_skills_and_skills_without_a_call_are_not_served_and_a_silent_agent_is_refused():
    _ran("http://127.0.0.1:9/api/deploy")
    assert da.resolve("ran-deploy-agent.running") is None
    assert da.resolve("ran-deploy-agent.nope") is None
    assert da.resolve("service-status") is None
    run = da.resolve("ran-deploy-agent.status")
    da._seen["ran-deploy-agent"]["seen"] = time.time() - da.TTL_S - 5
    with pytest.raises(RuntimeError, match="may be down"):
        run({"stack": "s1"})


# --- the registry forgets an agent that stopped ------------------------------------------------------------------- #
def test_a_silent_agents_card_is_removed_only_after_ttl_and_only_if_this_master_put_it_there():
    up, deleted = [], []
    owned: dict = {}                                            # only cards this master upserted are ever in it
    da.announce({"name": "ric-deploy-agent", "domain": "ric", "url": "http://192.0.2.2:8102"}, now=1000)
    kw = dict(upsert=lambda b, o, n, c, h: up.append(f"{o}/{n}"), delete=lambda b, o, n, h: deleted.append(f"{o}/{n}") or True)
    assert da.keep_once("http://reg", {}, owned, now=1010, **kw) == [] and up == ["ric/ric-deploy-agent"]
    assert da.keep_once("http://reg", {}, owned, now=1000 + da.TTL_S + 5, **kw) == []          # silent, but not long enough
    assert da.keep_once("http://reg", {}, owned, now=1010 + da.TTL_S + 5, **kw) == ["ric/ric-deploy-agent"]
    assert deleted == ["ric/ric-deploy-agent"] and owned == {}


def test_a_registry_that_does_not_answer_keeps_the_card_on_the_list_for_the_next_round():
    owned = {"ran/ran-deploy-agent": 1.0}                         # put there before a master restart
    kw = dict(upsert=lambda *a: None, delete=lambda *a: False)
    assert da.keep_once("http://reg", {}, owned, now=10_000, **kw) == [] and "ran/ran-deploy-agent" in owned
    kw["delete"] = lambda *a: True
    assert da.keep_once("http://reg", {}, owned, now=10_060, **kw) == ["ran/ran-deploy-agent"] and owned == {}


def test_a_skill_says_what_the_planner_must_fill_in_and_what_exists_now():
    da.announce({"name": "ran-deploy-agent", "domain": "ran", "url": "http://192.0.2.9:8096/api/deploy",
                 "skills": [{"id": "deploy", "description": "Deploy a RAN stack",
                             "call": {"method": "POST", "path": "/stacks/{stack}/deploy"},
                             "params": {"stack": {"description": "the stack's name", "values": ["split72", "isac-live", "bad/name"]},
                                        "dry_run": {"description": "only check"}}}]})
    (_, _, c), = da.cards()
    sk = c["skills"][0]
    assert "Needs stack: the stack's name; one of split72, isac-live | dry_run (optional): only check." in sk["description"]
    assert "bad/name" not in sk["description"] and sk["examples"] == ['{"stack": "split72"}']
    assert "params" not in sk and "call" not in sk


def test_a_step_without_its_parameter_is_told_the_values_that_exist():
    da.announce({"name": "ran-deploy-agent", "domain": "ran", "url": "http://127.0.0.1:9/api/deploy",
                 "skills": [{"id": "status", "call": {"method": "GET", "path": "/stacks/{stack}/status"},
                             "params": {"stack": {"values": ["split72", "isac-live"]}}}]})
    with pytest.raises(ValueError, match="needs 'stack'.*one of split72, isac-live"):
        da.resolve("ran-deploy-agent.status")({})
