# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Master scorecard (offline): the master agent as the coordinator — incidents across agents, THE repair lease (one
repair at a time system-wide, settle, upstream first) and the agents asking for it. Run:  python3 tests/test_master.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["AGENT_MEMORY_PATH"] = os.path.join(tempfile.mkdtemp(), "skillhub.db")
os.environ["TOSSIANAF_TOOLGATEWAY_DEV"] = "1"

from master_agent import incidents  # noqa: E402
from TossiANAF_core import model  # noqa: E402


def F(fid, ok, owner="upf", **kw):
    return model.fact(fid, ok, owner, "e", source="t", scope="s", **kw)


def reset():
    incidents._STATE.update(incidents={}, leases={}, settle={}, lease=None, last_change=0.0, seq=0)
    incidents._LOADED["done"] = True


def merged(*fs):
    return {f["id"]: f for f in fs}


def test_bounded_parallel_repairs_with_a_reserved_slot_and_per_object_settle():
    # operator 2026-10-01: up to MAX_REPAIRS at once on different objects; the last slot is kept for live UE/gNB
    # faults; only a changed object settles
    reset()
    m = merged(F("upf-route-to-gnb", False), F("n4-association-stable", False, "cp"),
               F("du-hung:ocudu-du", False, "du"))
    assert incidents.lease({"op": "acquire", "holder": "infra-agent", "root": "upf-route-to-gnb"}, m)["granted"]
    r = incidents.lease({"op": "acquire", "holder": "infra-agent", "root": "upf-route-to-gnb"}, m)
    assert r["granted"]                                                   # a renewal by the same holder
    r = incidents.lease({"op": "acquire", "holder": "tossicore-cp-agent", "root": "upf-route-to-gnb"}, m)
    assert not r["granted"] and "in flight" in r["reason"]                # the same root: one repair
    r = incidents.lease({"op": "acquire", "holder": "tossicore-cp-agent", "root": "n4-association-stable"}, m)
    assert not r["granted"] and "reserved for live UE/gNB" in r["reason"]  # housekeeping never takes the last slot
    assert incidents.lease({"op": "acquire", "holder": "du-agent", "root": "du-hung:ocudu-du"},
                           m)["granted"]                                   # a live RAN fault does, in parallel
    incidents.lease({"op": "release", "holder": "infra-agent", "root": "upf-route-to-gnb", "changed": True}, m)
    r = incidents.lease({"op": "acquire", "holder": "infra-agent", "root": "upf-route-to-gnb"}, m)
    assert not r["granted"] and "settling" in r["reason"]                 # the changed object settles
    incidents.lease({"op": "release", "holder": "du-agent", "root": "du-hung:ocudu-du"}, m)
    assert incidents.lease({"op": "acquire", "holder": "tossicore-cp-agent", "root": "n4-association-stable"},
                           m)["granted"]                                   # ...nothing else does


def test_upstream_is_fixed_first():
    reset()
    m = merged(F("gnb-n2", False, "ran"), F("bess-downlink:192.168.100.37", False))
    r = incidents.lease({"op": "acquire", "holder": "infra-agent", "root": "bess-downlink:192.168.100.37"}, m)
    assert not r["granted"] and "gnb-n2" in r["reason"]                  # no RAN: a datapath repair cannot help


def test_a_repair_of_the_upstream_cause_itself_is_not_blocked_by_it():
    """Live 2026-09-29: the operator's runbook "restart the upf-adapter" (it verifies n4_association_stable) was refused:
    its fault hangs on the PDU fact, which n4-association-stable explains — the very fault it repairs. The UE had no
    session for as long as it was refused."""
    reset()
    m = merged(F("n4-association-stable", False, "cp"), F("pdu:001010100007488", False, "cp"))
    import TossiANAF_core.causality as ca
    real = ca.analyze
    ca.analyze = lambda facts: {"explained": {"pdu:001010100007488": ["n4-association-stable"]},
                                "failed": ["n4-association-stable", "pdu:001010100007488"], "roots": []}
    try:
        r = incidents.lease({"op": "acquire", "holder": "infra-agent", "root": "pdu:001010100007488"}, m)
        assert not r["granted"] and "n4-association-stable" in r["reason"]           # nothing said: upstream first
        r = incidents.lease({"op": "acquire", "holder": "infra-agent", "root": "pdu:001010100007488",
                             "addresses": ["n4-association-stable"]}, m)
        assert r["granted"]                                                        # it IS the upstream fix
    finally:
        ca.analyze = real


def test_a_past_event_does_not_block_a_repair():
    reset()
    m = merged(F("restart:pfcp-agent", True, finished_at=time.time() - 60), F("n4-association-stable", False, "cp"))
    assert incidents.lease({"op": "acquire", "holder": "infra-agent", "root": "n4-association-stable"}, m)["granted"]


def test_a_vanished_holder_does_not_block_forever():
    reset()
    incidents._STATE["leases"] = {r: {"holder": "gone", "root": r, "since": time.time() - incidents.LEASE_TTL_S - 1}
                                  for r in ("x", "z")}                       # every slot held by a vanished agent
    assert incidents.lease({"op": "acquire", "holder": "infra-agent", "root": "y"}, {})["granted"]


def test_incidents_follow_the_agents_and_close_when_the_root_clears():
    reset()
    diag = {"tossicore-upf-agent": {"roots": [{"fact": "upf-route-to-gnb", "owner": "upf"}],
                                 "explanation": {"investigation": {"key": "tossicore-upf-agent|upf-route-to-gnb|1",
                                                                   "status": "proven", "cause": "via eth0"}}}}
    verdict = {"services": {"ue-internet": {"first_failure": {"id": "upf-route-to-gnb"}}}}
    incidents.update(diag, merged(F("upf-route-to-gnb", False)), verdict)
    inc = incidents.snapshot()["incidents"][0]
    assert inc["status"] == "proven" and inc["services"] == ["ue-internet"] and inc["id"] == "INC-0001"
    incidents.event({"root": "upf-route-to-gnb", "kind": "handoff", "from": "tossicore-upf-agent", "detail": "to infra"})
    assert incidents.snapshot()["incidents"][0]["status"] == "repairing"
    incidents.event({"root": "upf-route-to-gnb", "kind": "handoff-result", "from": "infra-agent", "resolved": True})
    incidents.update(diag, merged(F("upf-route-to-gnb", True)), {"services": {}})
    inc = incidents.snapshot()["incidents"][0]
    assert inc["status"] == "resolved" and [e["kind"] for e in inc["events"]][-3:] == ["handoff", "handoff-result",
                                                                                      "resolved"]


def test_an_agent_asks_the_master_before_changing_anything(monkeypatch):
    import TossiANAF_core
    from TossiANAF_core import actgate
    from types import SimpleNamespace
    asked = []
    stub = SimpleNamespace(call=lambda agent, skill, params, timeout_s=30: asked.append((agent, skill, params))
                           or {"granted": False, "reason": "gnb-n2 failing — upstream first"}, load_run=lambda run_id: None)
    monkeypatch.setitem(sys.modules, "TossiANAF_core.psop_driver", stub)       # put back after this test
    monkeypatch.setattr(TossiANAF_core, "psop_driver", stub, raising=False)
    monkeypatch.setattr(actgate, "MASTER_LEASE", True)
    actgate._inflight.clear()
    actgate._settle.clear()
    actgate._loaded["done"] = True
    why = actgate.claim("fact:bess-drops", root="bess-drops")
    assert "master did not grant" in why and "upstream first" in why and "fact:bess-drops" not in actgate._inflight
    assert asked[0][:2] == ("master-agent", "repair-lease") and asked[0][2]["root"] == "bess-drops"


def test_the_master_drives_a_repair_as_a_recorded_run(monkeypatch):
    import TossiANAF_core
    from types import SimpleNamespace
    from master_agent import a2a_skills
    reset()
    driven = []
    stub = SimpleNamespace(drive=lambda agent, skill, params, run_id, retry=None, timeout_s=0, alive=None: driven.append(
        (agent, skill, run_id, retry)) or {"outputs": {"resolved": True, "reason": "route restored; verified"},
                                          "completed": True, "error": None, "run_id": run_id, "retries": 1, "restored": 0},
                           load_run=lambda run_id: None)
    monkeypatch.setitem(sys.modules, "TossiANAF_core.psop_driver", stub)       # put back after this test
    monkeypatch.setattr(TossiANAF_core, "psop_driver", stub, raising=False)
    out = a2a_skills.drive_incident({"root": "upf-route-to-gnb", "executor": "infra-agent", "from": "tossicore-upf-agent",
                                     "payload": {"diagnosis": {"investigation": {"cause": "gNB N3 routed via eth0"}}}})
    inc = incidents.snapshot()["incidents"][0]
    assert out["resolved"] and out["driven_by"] == "master" and out["run_id"] == f"{inc['id']}-a1"
    assert driven == [("infra-agent", "remediate", out["run_id"], a2a_skills.DRIVE_RETRY)]
    assert inc["status"] == "verifying" and inc["runs"][0]["retries"] == 1 and inc["runs"][0]["resolved"] is True
    assert [e["kind"] for e in inc["events"]][-2:] == ["handoff", "handoff-result"] and out["run_id"] in inc["events"][-1]["detail"]
    assert not a2a_skills.drive_incident({"root": "x"})["resolved"]                  # nothing to drive


def test_a_run_the_master_never_saw_finish_is_resumed_not_repeated():
    reset()
    r1 = incidents.begin_run("bess-drops", "infra-agent", "tossicore-upf-agent", "c")
    r1_again = incidents.begin_run("bess-drops", "infra-agent", "tossicore-upf-agent", "c")   # master restarted mid-run
    assert r1 == r1_again and len(incidents._STATE["incidents"]["bess-drops"]["runs"]) == 1
    incidents.end_run("bess-drops", r1, "infra-agent", False, "not cleared", {"retries": 0})
    r2 = incidents.begin_run("bess-drops", "infra-agent", "tossicore-upf-agent", "c")          # a NEW attempt
    assert r2.endswith("-a2") and r2 != r1


def test_a_data_path_root_is_never_parked_while_no_ue_is_served():
    """Live 2026-11-15 02:33: upf-route-to-gnb (the UPF's route back to the gNB, the host data path) was parked as 'not
    affecting the service' while the phone had no internet: the judge had stopped naming it and the route fact is not
    a UE-level check itself, so no repair came again."""
    reset()
    inc = {"root": "upf-route-to-gnb", "services": []}
    merged = {"upf-route-to-gnb": {"id": "upf-route-to-gnb", "status": "fail", "evidence": "no access route to the gNB"}}
    affecting, why = incidents._impact(inc, merged, {"up": {}}, serving=False)
    assert affecting and "path" in why
    affecting, _ = incidents._impact(inc, merged, {"up": {}}, serving=True)      # a UE has data both ways: not urgent
    assert not affecting


def test_a_reopened_incident_never_replays_an_earlier_occurrences_run(monkeypatch):
    """Live 2026-11-15: upf-route-to-gnb came back (INC-1787, occurrence 7); the reopened incident counted its attempts
    from 0 again, its run took the id INC-1787-a1 of the 11-14 run, and the master 'restored' that run's answer in the
    same second: the executor was never asked, the UE stayed without downlink."""
    from TossiANAF_core import psop_driver
    reset()
    recorded: set[str] = set()
    monkeypatch.setattr(psop_driver, "load_run", lambda rid: {"run_id": rid, "completed": True} if rid in recorded else None)
    r1 = incidents.begin_run("upf-route-to-gnb", "infra-agent", "tossicore-upf-agent", "c")
    recorded.add(r1)
    incidents.end_run("upf-route-to-gnb", r1, "infra-agent", True, "route set", {"retries": 0})
    inc = incidents._STATE["incidents"]["upf-route-to-gnb"]
    inc["status"], inc["closed"] = "resolved", time.time()                       # fixed ... and back again
    r2 = incidents.begin_run("upf-route-to-gnb", "infra-agent", "tossicore-upf-agent", "c")
    assert incidents._STATE["incidents"]["upf-route-to-gnb"]["id"] == inc["id"]  # the same tag (operator 10-29)
    assert r2 != r1 and r2.endswith("-a2")
    # the incident state lost (a fresh state file) while the run records stayed: a recorded id is never handed out again
    reset()
    recorded |= {"INC-0001-a1", "INC-0001-a2", "INC-0001-a3"}
    r3 = incidents.begin_run("upf-route-to-gnb", "infra-agent", "tossicore-upf-agent", "c")
    assert r3 == "INC-0001-a4"
    assert incidents.begin_run("upf-route-to-gnb", "infra-agent", "tossicore-upf-agent", "c") == r3   # its own: resumed


def test_a_root_no_agent_reports_any_more_is_closed():
    reset()
    diag = {"tossicore-upf-agent": {"roots": [{"fact": "bess-drops", "owner": "upf"}], "explanation": {}}}
    incidents.update(diag, merged(F("bess-drops", False)), {"services": {}})
    incidents.update({}, {}, {"services": {}})                           # nobody reports it now
    assert incidents.snapshot()["incidents"][0]["status"] != "resolved"  # not at once (an agent may be restarting)
    incidents._STATE["incidents"]["bess-drops"]["missing_since"] = time.time() - incidents.MISSING_S - 1
    incidents.update({}, {}, {"services": {}})
    assert incidents.snapshot()["incidents"][0]["status"] == "resolved"


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as e:  # noqa: BLE001
                fails += 1
                print(f"FAIL {name}: {type(e).__name__}: {e}")
    print(f"\n{'ALL PASS' if not fails else f'{fails} FAILED'}")
    sys.exit(1 if fails else 0)


def test_a_server_fault_is_placed_on_its_own_server():
    """2026-10-20: three's NIC fault (server-nic:192-168-1-113/enp175s0f0) showed as 'TossiANAF host · 192.168.1.111' —
    the TossiANAF host's infra agent watches every server's NICs."""
    from master_agent import incidents
    w = incidents.where_of("infra-agent", "server-nic:192-168-1-113/enp175s0f0")
    assert w["server"] == "192-168-1-113" and w["address"] == "192.168.1.113"


def test_a_missing_route_to_a_gnb_is_not_called_stale_when_the_downlink_does_not_flow():
    """Live 2026-11-14: bess-drops saw no new accessbad_route drops in its 12 s window only because the phones were
    idle; the judge read 'bessd still routes it' and the handed-over repair stopped. A missing route is excused as a
    stale routectl list only when downlink is seen leaving BESS toward the gNB."""
    from master_agent import judge
    m = {"gnb-n2": {"status": "ok"}, "smf-sessions": {"status": "ok", "sessions": 2},
         "gnb-n3": {"status": "ok", "addrs": ["192.168.1.113"]},
         "bess-access-routes": {"status": "ok", "routes": ["172.20.0.0/16", "192.168.252.1/32"]},
         "bess-drops": {"status": "unknown", "sinks": {"pdrLookup:gate2->pdrLookupFail": 18}}}
    f = judge._route_to_gnb({**m, "hop:upf-downlink-forward": {"status": "fail"}})[0]
    assert f["status"] == "fail" and f["missing"] == ["192.168.1.113"] and f.get("cause_measured")
    assert judge._route_to_gnb(m)[0]["status"] == "fail"                                     # no trace yet: still a fault
    ok = judge._route_to_gnb({**m, "hop:upf-downlink-forward": {"status": "ok"}})[0]
    assert ok["status"] == "ok" and "programmed-route list is stale" in ok["evidence"]       # it flows: the list is stale


def test_unreadable_run_records_never_hang_the_incident_registry(monkeypatch):
    """Every run record unreadable (a broken records folder): the master still hands out a run id, at once."""
    from TossiANAF_core import psop_driver
    reset()

    def broken(run_id):
        raise OSError("records folder unreadable")
    monkeypatch.setattr(psop_driver, "load_run", broken)
    t0 = time.time()
    rid = incidents.begin_run("bess-drops", "infra-agent", "tossicore-upf-agent", "c")
    assert time.time() - t0 < 5 and rid.endswith(f"-a{1 + incidents.RUN_ID_SEARCH}")
