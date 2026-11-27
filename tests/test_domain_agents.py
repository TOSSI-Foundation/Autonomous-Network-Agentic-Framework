"""The agents on servers in the registry through the MDO (master_agent/domain_agents.py)."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from master_agent import domain_agents as da  # noqa: E402


def setup_function():
    da._seen.clear()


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
