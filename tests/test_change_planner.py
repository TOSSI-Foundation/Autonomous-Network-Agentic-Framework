# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A confirmed reading becomes typed changes (planner.py) — the operator's profile mapped by the chart's own profile_map,
the rest proposed by the model and checked by the chart and the NF's own validator, refusals fed back for repair, and
questions for what only the site knows. Profiles: equipment configurations given once by the operator (operator
2026-10-17: "it can ask user input, maybe a reference file or exact values"); nothing names a vendor.
Run:  python3 -m pytest tests/test_change_planner.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))
_TMP = tempfile.mkdtemp(prefix="tossi-anaf-planner-")
os.environ.update({"TOSSIANAF_TOOLGATEWAY_DEV": "1", "AGENT_MEMORY_PATH": os.path.join(_TMP, "skillhub.db")})

from helm_fake import KIND, FakeHost  # noqa: E402

from master_agent import profiles  # noqa: E402
from TossiANAF_core.change import engine, planner, policy  # noqa: E402
from TossiANAF_core.change.adapters import helm  # noqa: E402
from TossiANAF_core.change.lease import LocalLeases  # noqa: E402
from TossiANAF_core.change.registry import Registry  # noqa: E402
from TossiANAF_core.change.store import TxnStore  # noqa: E402

KEY = f"local/ocudu|deploy:{KIND}:ocudu:ocudu"
LAB = """# a working DU config from the lab (only the radio sections are kept)
gnb_id: 411
ru_sdr:
  device_driver: uhd
  device_args: type=x,addr=10.0.0.9
  srate: 23.04
  clock: external
  lo_offset: 0
cell_cfg:
  band: 3
  dl_arfcn: 368500
"""
READING = {"kind": "change", "reading": "Switch the radio of ocudu-du to the lab radio (profile lab-radio).",
           "targets": ["ocudu-du"], "intent": "put ocudu-du on the lab-radio profile",
           "changes": [{"target": "ocudu-du", "what": "radio", "from": "ZeroMQ", "to": "lab-radio",
                        "words": "lab-radio"}]}


@pytest.fixture
def eng(tmp_path, monkeypatch):
    monkeypatch.setattr(helm, "_host_preconditions", lambda w, k, t, c, **kw: [])
    host = FakeHost()
    ad = helm.HelmAdapter("local/ocudu", host=host, charts={"ocudu-split": "/charts/ocudu-split"})
    reg = Registry()
    reg.register("deploy", lambda target: ad, role="infra-agent")
    t = [1_000_000.0]
    e = engine.Engine(TxnStore(str(tmp_path / "c.db")), reg, leases=LocalLeases(clock=lambda: t[0]),
                      gate=policy.AllowGate(), facts=lambda: {f"{x}:ocudu-du": {"id": f"{x}:ocudu-du", "status": "ok"}
                                                              for x in ("nf-ready", "du-f1c", "du-cell")},
                      notify=lambda *a: None, clock=lambda: t[0], sleep=lambda s: t.__setitem__(0, t[0] + s),
                      agent="infra-agent", frozen=lambda: False)
    e.host = host
    return e


def model(*answers):
    seen = []

    def ask(text):
        seen.append(text)
        return answers[min(len(seen), len(answers)) - 1]
    ask.seen = seen
    return ask


def lab_profile():
    out = profiles.put("lab-radio", LAB, "nitin", source="file:du-lab.yml")
    assert out["ok"], out
    return profiles.get("lab-radio")


def test_profiles_keep_only_the_radio_sections_and_say_what_they_hold():
    p = lab_profile()
    assert p["mode"] == "sdr" and set(p["sections"]) == {"ru_sdr", "cell_cfg"}            # gnb_id is not radio
    assert "sdr radio (ru_sdr: clock, device_args" in p["summary"] and "from file:du-lab.yml" in p["summary"]
    assert not profiles.put("Bad Name", LAB, "x")["ok"]
    assert "no radio section" in profiles.put("x1", "cell_cfg: {band: 3}", "x")["error"]
    assert "more than one radio section" in profiles.put("x2", "ru_sdr: {a: 1}\nru_ofh: {b: 2}", "x")["error"]
    assert "not YAML or JSON" in profiles.put("x3", "ru_sdr: [unclosed", "x")["error"]
    assert [x["name"] for x in profiles.listing()] == ["lab-radio"]


def test_a_profile_is_mapped_by_the_charts_own_map_and_the_model_adds_only_the_rest(eng):
    prof = lab_profile()
    ask = model({"patches": [{"ref": KEY, "op": "replace", "path": "/ue/enabled", "value": False}],
                 "questions": [], "notes": "the soft UE only works with ZeroMQ"})
    p, why = planner.plan(eng, "Switch ocudu-du to profile lab-radio.", READING, {}, "nitin",
                          {"lab-radio": prof}, ["ocudu"], ask=ask)
    assert p is not None and not why
    ops = {(o.path): o.value for c in p.changes for o in c.patch}
    assert ops["/du/ru/mode"] == "sdr" and ops["/ue/enabled"] is False
    assert ops["/du/ru/sdr"] == {"deviceDriver": "uhd", "deviceArgs": "type=x,addr=10.0.0.9", "srate": 23.04,
                                 "clockSource": "external", "extra": {"lo_offset": 0}}
    assert ops["/du/cell/extra"] == {"band": 3, "dl_arfcn": 368500}
    assert "Already decided from the operator's profile" in ask.seen[0] and "type=x,addr=10.0.0.9" in ask.seen[0]
    assert p.verdict == "clarify" and p.questions[0]["id"] == "accept-disruption"       # the cell restarts
    assert p.impact.excused == ["ocudu-ue"]


def test_the_charts_refusal_goes_back_to_the_model_once_and_it_repairs(eng):
    prof = lab_profile()
    ask = model({"patches": [], "questions": []},                                        # forgets the soft UE
                {"patches": [{"ref": KEY, "op": "replace", "path": "/ue/enabled", "value": False}], "questions": []})
    p, _ = planner.plan(eng, "Switch ocudu-du to profile lab-radio.", READING, {}, "nitin", {"lab-radio": prof},
                        ["ocudu"], ask=ask)
    assert len(ask.seen) == 2 and "ue.enabled needs du.ru.mode=zmq" in ask.seen[1]
    assert p.verdict == "clarify" and p.refusal == {}


def test_what_only_the_site_knows_is_asked_not_invented(eng):
    reading = {**READING, "reading": "Switch ocudu-du to an SDR radio", "intent": "switch ocudu-du to an sdr radio"}
    ask = model({"patches": [{"ref": KEY, "op": "replace", "path": "/ue/enabled", "value": False},
                             {"ref": KEY, "op": "replace", "path": "/du/ru/mode", "value": "sdr"}],
                 "questions": [{"id": "device-args", "text": "How is the radio reached (its device arguments)?"}]})
    p, _ = planner.plan(eng, "Switch ocudu-du to an SDR radio.", reading, {}, "nitin", {}, ["ocudu"], ask=ask)
    # the chart itself requires the device arguments, so the plan is refused until the operator gives them,
    # and the planner's question says exactly what is missing
    assert ask.seen and "deviceArgs (how to reach the radio) is required" in ask.seen[-1]


def test_objects_no_adapter_holds_are_not_planned_here(eng):
    p, why = planner.plan(eng, "x", {**READING, "targets": ["upf"]}, {}, "nitin", {}, ["ocudu"],
                          ask=model({"patches": []}))
    assert p is None and "no adapter here holds the configuration of upf" in why


def test_malformed_patches_are_findings_not_crashes(eng):
    ask = model({"patches": [{"ref": "nope", "op": "replace", "path": "/x", "value": 1}]},
                {"patches": [{"ref": KEY, "op": "set", "path": "x"}]},
                {"patches": [{"ref": KEY, "op": "add", "path": "/du/logLevel", "value": "info"}]})
    p, _ = planner.plan(eng, "debug logs on ocudu-du", {**READING, "intent": "x"}, {}, "nitin", {}, ["ocudu"], ask=ask)
    assert "unknown resource 'nope'" in ask.seen[1] and "bad patch" in ask.seen[2]
    assert p is not None and [o.path for c in p.changes for o in c.patch] == ["/du/logLevel"]


def test_the_json_reader_tolerates_think_blocks_and_fences():
    assert planner.parse_json('<think>x { y }</think>\n```json\n{"a": 1}\n```') == {"a": 1}
    assert planner.parse_json("no json here") is None


def test_a_confirmed_change_is_planned_on_the_executor_and_falls_back_when_not_held(monkeypatch):
    from master_agent import status_api as sa
    from master_agent import understand as u
    rec = {"id": "IR-test1", "intent": "switch ocudu-du to lab-radio", "by": "nitin", "context": {},
           "status": "confirmed", "created": 0, "updated": 0, "answers": {},
           "reading": {**READING, "unknowns": [], "keep": []}}
    u._READINGS[rec["id"]] = dict(rec)
    monkeypatch.setattr(sa, "_plan_on_executor", lambda r, text, who: {"handled": True, "plan_id": "CP-9",
                                                                       "executor": "infra-agent", "state": "clarify"})
    out = sa._after_confirm(u._READINGS[rec["id"]], "nitin")
    assert out["status"] == "planning"
    import time
    for _ in range(100):
        if u.get(rec["id"])["status"] == "planned":
            break
        time.sleep(0.02)
    assert u.get(rec["id"])["plan_id"] == "CP-9"
    rec2 = {**rec, "id": "IR-test2"}
    u._READINGS[rec2["id"]] = dict(rec2)
    sent = []
    monkeypatch.setattr(sa, "_plan_on_executor", lambda r, text, who: {"handled": False, "why": "no adapter"})
    monkeypatch.setattr(sa, "_orchestrate", lambda text, who, ctx, name=None, reading=None:
                        sent.append(text) or {"ok": True, "execution_id": "e9"})
    sa._after_confirm(u._READINGS[rec2["id"]], "nitin")
    for _ in range(100):
        if u.get(rec2["id"])["status"] == "running":
            break
        time.sleep(0.02)
    r2 = u.get(rec2["id"])
    assert r2["execution_id"] == "e9" and "no adapter" in r2["note"] and "Change nothing else" in sent[0]
    assert json.dumps(yaml.safe_load("a: 1"))  # noqa: S101 — yaml stays importable for the fakes


def test_targets_no_adapter_holds_are_named_not_silently_dropped_or_improvised(eng):
    prof = lab_profile()
    reading = {**READING, "targets": ["ocudu-du", "ocudu-du-2"]}               # du-2 is a clone, not a release
    ask = model({"patches": [{"ref": KEY, "op": "replace", "path": "/ue/enabled", "value": False}]})
    p, why = planner.plan(eng, "both DUs to lab-radio", reading, {}, "nitin", {"lab-radio": prof}, ["ocudu"], ask=ask)
    assert p is not None and not why
    notes = [r["text"] for r in p.references if r.get("kind") == "note"]
    assert any("not included: ocudu-du-2" in n for n in notes)
    from TossiANAF_core.change import service
    assert "not included: ocudu-du-2" in service.plan_text(p)


def test_a_reference_file_never_sets_the_cells_identity(eng):
    out = profiles.put("ref-radio", "ru_sdr: {device_driver: uhd, device_args: addr=10.0.0.9}\n"
                                    "cell_cfg: {band: 3, dl_arfcn: 368500, plmn: '31501', tac: 7, pci: 9}", "nitin")
    assert out["ok"]
    ad = eng.registry.adapter("deploy", "local/ocudu")
    from TossiANAF_core.change.model import ResourceRef
    pats, _ = ad.profile_patches(ResourceRef.parse(KEY), profiles.get("ref-radio"))
    cell = next(p.value for p in pats if p.path == "/du/cell/extra")
    assert cell == {"band": 3, "dl_arfcn": 368500}                         # plmn / tac / pci stay this site's


def test_the_site_answers_how_a_workload_reaches_the_radio():
    """Three's real layout (2026-10-18): the profile's radio data address is on enp175s0f0, which carries the
    fronthaul network ran/ocudu-l1-fronthaul-net; the management address is on eno1."""
    from TossiANAF_core.change import site
    ip_json = json.dumps([
        {"ifname": "eno1", "mtu": 1500, "flags": ["UP"], "addr_info": [{"family": "inet", "local": "192.168.1.113",
                                                                        "prefixlen": 24, "scope": "global"}]},
        {"ifname": "enp175s0f0", "mtu": 9000, "flags": ["UP"],
         "addr_info": [{"family": "inet", "local": "192.168.20.1", "prefixlen": 24, "scope": "global"}]},
        {"ifname": "cali123", "mtu": 1450, "flags": ["UP"], "addr_info": []}])
    nads = json.dumps({"items": [
        {"metadata": {"namespace": "ran", "name": "ocudu-l1-fronthaul-net"}, "spec": {"config": json.dumps(
            {"type": "macvlan", "master": "enp175s0f0", "mtu": 9000,
             "ipam": {"addresses": [{"address": "192.168.20.10/24"}]}})}},
        {"metadata": {"namespace": "ocudu", "name": "ocudu-cu-ran"}, "spec": {"config": json.dumps(
            {"type": "macvlan", "master": "eno1", "ipam": {"addresses": [{"address": "172.20.0.10/24"}]}})}}]})
    prof = {"ru_sdr": {"device_args": "type=n3xx,addr=192.168.20.2,mgmt_addr=192.168.1.73"}}
    ctx = site.context(site.addresses_in(prof), run=lambda c: ip_json, kubectl=lambda a: nads)
    data, mgmt = ctx["addresses"]
    assert data["host_nic"] == "enp175s0f0" and data["networks"][0]["network"] == "ran/ocudu-l1-fronthaul-net"
    assert mgmt["host_nic"] == "eno1" and mgmt["networks"][0]["network"] == "ocudu/ocudu-cu-ran"
    t = site.text(ctx)
    assert "Address 192.168.20.2" in t and "ran/ocudu-l1-fronthaul-net" in t and "cali" not in t


def test_the_planner_reasons_with_the_site_instead_of_asking(eng):
    prof = lab_profile()
    ask = model({"patches": [{"ref": KEY, "op": "replace", "path": "/ue/enabled", "value": False}]})
    seen = []
    planner.plan(eng, "Switch ocudu-du to profile lab-radio.", READING, {}, "nitin", {"lab-radio": prof}, ["ocudu"],
                 ask=ask, site_ctx=lambda addrs: seen.append(addrs) or {
                     "host_nics": [{"nic": "ens9", "address": "10.0.0.1", "subnet": "10.0.0.0/24", "mtu": 9000}],
                     "networks": [], "addresses": [{"address": "10.0.0.9", "host_nic": "ens9",
                                                    "subnet": "10.0.0.0/24", "networks": []}]})
    assert seen == [["10.0.0.9"]]                                        # the profile's own address
    assert "Address 10.0.0.9 from the operator's configuration: on host NIC ens9" in ask.seen[0]
    assert "never ask what it answers" in ask.seen[0]


def test_the_planner_keeps_trying_with_every_refusal_it_has_seen(eng):
    """Operator 2026-10-18: "why is it not using recursive techniques?" Each round sees every earlier attempt and the
    chart's own words for why it was refused."""
    prof = lab_profile()
    ask = model({"patches": [], "questions": []},                                         # forgets the soft UE
                {"patches": [{"ref": KEY, "op": "replace", "path": "/ue/enabled", "value": False},
                             {"ref": KEY, "op": "replace", "path": "/du/ru/sdr/deviceArgs", "value": ""}],
                 "questions": []},                                                       # breaks the radio address
                {"patches": [{"ref": KEY, "op": "replace", "path": "/ue/enabled", "value": False}], "questions": []})
    p, _ = planner.plan(eng, "Switch ocudu-du to profile lab-radio.", READING, {}, "nitin", {"lab-radio": prof},
                        ["ocudu"], ask=ask)
    assert len(ask.seen) == 3 and p.verdict == "clarify", p.refusal
    last = ask.seen[-1]
    assert "Attempt 1 was checked and REFUSED" in last and "ue.enabled needs du.ru.mode=zmq" in last
    assert "Attempt 2 was checked and REFUSED" in last and "deviceArgs" in last


def test_the_charts_words_on_stderr_reach_the_planner(monkeypatch):
    """Live 2026-10-18: helm writes its refusal to stderr; it was dropped and the planner saw an empty reason."""
    from TossiANAF_core import node_tools
    seen = []
    monkeypatch.setattr(node_tools, "node_exec", lambda cmd, timeout=60, stdin=None: seen.append(cmd) or
                        "Error: execution error at (ue.yaml:4:28): ue.enabled needs du.ru.mode=zmq\n@@RC=1")
    rc, out = helm.Host().helm(["template", "ocudu", "/c"])
    assert "2>&1" in seen[0] and rc == 1 and "ue.enabled needs du.ru.mode=zmq" in out


def test_a_preset_is_planned_exactly_without_asking_the_model(eng, monkeypatch):
    """Operator 2026-10-18: "my config should have 2-3 configs already there ... a user just needs to switch"."""
    ad = eng.registry.adapter("deploy", "local/ocudu")
    preset = {"name": "lab-sdr", "description": "lab radio", "replace": ["/du/ru"], "values": {
        "du": {"ru": {"mode": "sdr", "sdr": {"deviceArgs": "type=x,addr=10.0.0.9"}}}, "ue": {"enabled": False}}}
    monkeypatch.setattr(ad, "presets", lambda ref: [preset])
    asked = []
    reading = {**READING, "changes": [{"target": "ocudu-du", "what": "radio", "to": "preset:lab-sdr"}]}
    p, why = planner.plan(eng, "Switch ocudu-du to preset lab-sdr.", reading, {}, "nitin", {}, ["ocudu"],
                          ask=lambda t: asked.append(t))
    assert p is not None and not asked                                     # no model patches at all
    ops = {o.path: o.value for c in p.changes for o in c.patch}
    assert ops["/du/ru"]["mode"] == "sdr" and ops["/ue/enabled"] is False
    assert any("preset lab-sdr" in (r.get("text") or "") for r in p.references)


def test_the_model_cannot_override_the_profile_or_the_identity(eng):
    prof = lab_profile()
    ask = model({"patches": [{"ref": KEY, "op": "replace", "path": "/du/cell", "value": {"pci": 7, "band": 78}},
                             {"ref": KEY, "op": "replace", "path": "/du/cell/pci", "value": 9},
                             {"ref": KEY, "op": "replace", "path": "/ue/enabled", "value": False}], "questions": []})
    p, _ = planner.plan(eng, "Switch ocudu-du to profile lab-radio.", READING, {}, "nitin", {"lab-radio": prof},
                        ["ocudu"], ask=ask)
    paths = [o.path for c in p.changes for o in c.patch]
    assert "/du/cell" not in paths and "/du/cell/pci" not in paths and "/ue/enabled" in paths
    assert any("not used from the model" in (r.get("text") or "") for r in p.references)


def test_a_plan_that_does_not_set_the_confirmed_new_value_is_never_accepted():
    """Live 2026-10-28: 'point the CU at 192.168.1.111' was planned as replace /amf/address = '192.168.1.115'."""
    from TossiANAF_core.change import planner
    reading = {"changes": [{"what": "cu_cp.amf.addrs", "from": "192.168.1.115", "to": "192.168.1.111"}]}
    assert planner._new_values_missing(reading, [{"op": "replace", "path": "/amf/address", "value": "192.168.1.115"}]) \
        == [("cu_cp.amf.addrs", "192.168.1.111")]
    assert planner._new_values_missing(reading, [{"op": "replace", "path": "/amf/address", "value": "192.168.1.111"}]) == []
    assert planner._new_values_missing({"changes": [{"what": "radio", "to": "preset:n310"}]}, []) == []
