# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ran_layers_agent/actions.py — the layer changes (phase 3, operator 2026-12-07; the RAN team's layer agents' tools).

Each change is a typed action (toolbox.CATALOG "rl-*", the tool gateway decides) that returns its undo, so the shared
harm check and rollback (remediation) can put it back, and that may state an `expected_effect`: then it is measured and
undone when it made things worse (assurance.py). Every change, refusal and outcome goes into the change log (ledger.py).

  cells     rl-cell-bar / rl-cell-unbar, rl-cell-lock / rl-cell-unlock              (DU, OCUDU remote control)
  slices    rl-slice-ratio: a slice's PRB share (min / max / dedicated %)
  PHY       rl-ssb-power, rl-ru-gain (at most 6 dB per step)
  MAC       rl-ue-sched (one UE's PRB floor / cap, HARQ retransmissions),
            rl-la-policy (in-DU link adaptation: off / shadow), rl-la-policy-active
  RRC       rl-handover, rl-mobility-config                                        (CU-CP)
  start-up  rl-gnb-config: one allowed gNB setting in its ConfigMap, then the DU restarts
  dApps     rl-dapp-state (activate / deactivate), rl-dapp-config (only keys the dApp already has)
  phase 5   rl-release-ue (a UE to RRC_IDLE, CU-CP), rl-ru-time-offset (an SDR radio's TX time offset), and the
            operator's own: rl-la-reset (every link adaptation policy off) and rl-console (one remote-control command)
            # ponytail: values pass as dappctl prints them; type them by `config schema` (the layer agents' dapp_set_entry)
            # before letting a model change a dApp on its own

Changes that remove service or restart the gNB need the operator's approval (CATALOG needs_approval); the rest are
small and reversible. A layer whose last change was rolled back needs the operator's approval for every change until its
demotion ends. With TOSSIANAF_FREEZE_ACTIONS none of them runs; the kill switch and the autonomy level (control.py)
hold the agent's own changes, never an admin's.
"""
from __future__ import annotations

import json
import re
import time
import uuid

from ran_layers_agent import assurance, ledger
from TossiANAF_core import config, ocudu, tools
from TossiANAF_core.model import ActionResult
from TossiANAF_core.state import PersistentRecords

META = ("du", "cu", "expected_effect", "reason", "approved_by", "dry_run", "_rollback")
SLICE_DEFAULT = {"min_prb_ratio": 0, "max_prb_ratio": 100, "dedicated_ratio": 0}
GNB_KEYS = {"p0_nominal_with_grant": (-120, -60), **{k: (0, 1000) for k in (
    "t1a_max_cp_dl", "t1a_min_cp_dl", "t1a_max_cp_ul", "t1a_min_cp_ul", "t1a_max_up", "t1a_min_up", "ta4_max", "ta4_min")}}
GAIN_STEP_MAX_DB = 6.0

_APPLIED = PersistentRecords("rl-applied")      # object -> the settings this agent last applied (the next undo's values)
HALVES: dict = {}                               # "cu" / "du" -> the half module, set by domain.py


def _payload(a: dict) -> dict:
    return {k: v for k, v in a.items() if k not in META}


def _cells(du_name: str | None) -> dict:
    """The scheduler reports of the named DU (or every DU): {pci: cell data} — what the change is measured on."""
    du = HALVES["du"]
    out = {}
    for d in du.instances():
        if du_name and d.name != du_name:
            continue
        for pci, c in (d.snap().get("cells") or {}).items():
            out[str(pci)] = c.get("data") or {}
    return out


def _run_undo(undo: dict) -> tuple[bool, str]:
    """An assurance rollback: the change's undo, through the same action, marked as a rollback (it is restoring this
    agent's own change, so it is never demoted or watched itself)."""
    prim = PRIMITIVES.get(undo.get("action"))
    if not prim:
        return False, f"no action {undo.get('action')}"
    r = prim({**(undo.get("args") or {}), "_rollback": True}, True, False)
    return r.ok, r.detail


def _layer_of(tool: str) -> str:
    return TOOLS[tool]["layer"]


def _gate(tool: str, a: dict, dry: bool) -> ActionResult | None:
    """The checks every layer change passes before it is sent; None when it may go."""
    err = TOOLS[tool].get("check", lambda _a: None)(a)
    if not err and a.get("expected_effect") is not None:
        err = assurance.check(a["expected_effect"])
    if err:
        ledger.record("refused", tool=tool, args=_payload(a), why=err)
        return ActionResult(False, err, dry)
    until = assurance.demoted(_layer_of(tool))
    if until and not a.get("_rollback") and not a.get("approved_by") and not config.operator_requested():
        why = (f"the last {_layer_of(tool).upper()} change was rolled back: this layer's changes need the operator's "
               f"approval until {time.strftime('%H:%M UTC', time.gmtime(until))}")
        ledger.record("refused", tool=tool, args=_payload(a), why=why)
        return ActionResult(False, why, dry)
    return None


def _done(tool: str, a: dict, ok: bool, detail: str, undo: dict | None, obj: str | None, dry: bool) -> ActionResult:
    cid = uuid.uuid4().hex[:12]
    ledger.record("rollback" if a.get("_rollback") else "change", id=cid, tool=tool, layer=_layer_of(tool),
                  args=_payload(a), undo=undo, ok=ok, detail=str(detail)[:500], expected_effect=a.get("expected_effect"),
                  approved_by=a.get("approved_by"))
    if ok:
        if obj:
            _APPLIED[obj] = _payload(a)
        if a.get("expected_effect") and not a.get("_rollback"):
            assurance.watch(cid, tool, _layer_of(tool), a["expected_effect"], undo,
                            lambda: _cells(a.get("du")), _run_undo)
    return ActionResult(ok, str(detail)[:500], dry, undo=undo if ok else None)


def _rc(tool: str) -> callable:
    """A change made with one OCUDU remote-control command on the CU or DU the arguments name."""
    t = TOOLS[tool]

    def _prim(a, authz, dry):
        a = dict(a or {})
        refused = _gate(tool, a, dry)
        if refused:
            return refused
        obj = t["obj"](a) if t.get("obj") else None
        undo = t["undo"](a, _APPLIED.get(obj)) if t.get("undo") else None
        payload = t["payload"](a)
        if not authz:
            return ActionResult(False, "BLOCKED (authz)", dry)
        if dry:
            return ActionResult(True, f"[dry-run] {t['cmd']} {payload}", True, undo=undo)
        host, port, why = HALVES[t["half"]]._resolve_for(a)
        if not host:
            return _done(tool, a, False, f"cannot reach the {t['half'].upper()}'s remote control: {why}", None, None, dry)
        ok, resp = ocudu.remote_command(host, port, t["cmd"], payload)
        return _done(tool, a, ok, f"{t['cmd']} {payload} -> {resp}", undo, obj, dry)
    return _prim


# ---- the remote-control changes ----------------------------------------------------------------------------------------

def _cgi(a):
    return {"cgi": {"plmn": a["plmn"], "nci": a["nci"]}}


def _cell(a):
    return f"cell:{a.get('du')}/{a['nci']}"


def _swap(other: str):
    return lambda a, prev: {"action": other, "args": {k: a[k] for k in ("du", "plmn", "nci") if k in a}}


def _ratio(*keys):
    def check(a):
        bad = [k for k in keys if k in a and not (isinstance(a[k], int) and 0 <= a[k] <= 100)]
        if bad:
            return f"{', '.join(bad)}: whole percentages, 0 to 100"
        if a.get("min_prb_ratio", 0) > a.get("max_prb_ratio", 100):
            return "min_prb_ratio is above max_prb_ratio"
        return None
    return check


def _need(*keys):
    return lambda a: (f"missing: {', '.join(k for k in keys if a.get(k) is None)}" if any(a.get(k) is None for k in keys)
                      else None)


def _both(*checks):
    return lambda a: next((e for e in (c(a) for c in checks) if e), None)


def _gain_check(a):
    err = _need("direction", "port", "gain_db")(a)
    if err:
        return err
    if a["direction"] not in ("tx", "rx"):
        return "direction is tx or rx"
    prev = _APPLIED.get(f"rugain:{a.get('du')}/{a['direction']}/{a['port']}")
    if prev and abs(float(a["gain_db"]) - float(prev.get("gain_db", a["gain_db"]))) > GAIN_STEP_MAX_DB:
        return f"at most {GAIN_STEP_MAX_DB:g} dB from the current {prev['gain_db']} dB per step"
    return None


def _ints(**ranges):
    def check(a):
        bad = [k for k, (lo, hi) in ranges.items() if a.get(k) is not None
               and not (isinstance(a[k], int) and not isinstance(a[k], bool) and lo <= a[k] <= hi)]
        return f"{', '.join(f'{k}: a whole number from {ranges[k][0]} to {ranges[k][1]}' for k in bad)}" if bad else None
    return check


def _sdr_only(a):
    """An Open Fronthaul radio's RU controller has no timing control (the layer agents' sdr_only)."""
    d = HALVES["du"].instance(a.get("du"))
    if not d:
        return f"name the DU (du: one of {[x.name for x in HALVES['du'].instances()]})"
    pod = d.pod()[0]
    if pod and ocudu.du_split(d.cfg.get(pod)[0]).get("ru") == "ofh":
        return "not available on an Open Fronthaul radio"
    return None


TOOLS: dict[str, dict] = {
    "rl-cell-bar": {"layer": "rrc", "half": "du", "cmd": "cell_bar", "payload": _cgi, "obj": _cell,
                    "undo": _swap("rl-cell-unbar"), "check": _need("plmn", "nci")},
    "rl-cell-unbar": {"layer": "rrc", "half": "du", "cmd": "cell_unbar", "payload": _cgi, "obj": _cell,
                      "undo": _swap("rl-cell-bar"), "check": _need("plmn", "nci")},
    "rl-cell-lock": {"layer": "rrc", "half": "du", "cmd": "cell_lock", "payload": _cgi, "obj": _cell,
                     "undo": _swap("rl-cell-unlock"), "check": _need("plmn", "nci")},
    "rl-cell-unlock": {"layer": "rrc", "half": "du", "cmd": "cell_unlock", "payload": _cgi, "obj": _cell,
                       "undo": _swap("rl-cell-lock"), "check": _need("plmn", "nci")},
    "rl-slice-ratio": {
        "layer": "slice", "half": "du", "cmd": "rrm_policy_ratio_set",
        "payload": lambda a: {"policies": {"resourceType": "PRB", "rRMPolicyMemberList": [
            {"plmn": a["plmn"], "sst": a["sst"], **({"sd": a["sd"]} if a.get("sd") is not None else {})}],
            "min_prb_policy_ratio": a["min_prb_ratio"], "max_prb_policy_ratio": a["max_prb_ratio"],
            "dedicated_ratio": a["dedicated_ratio"]}},
        "obj": lambda a: f"slice:{a.get('du')}/{a['plmn']}/{a['sst']}/{a.get('sd')}",
        "undo": lambda a, prev: {"action": "rl-slice-ratio", "args": {
            **{k: a[k] for k in ("du", "plmn", "sst", "sd") if a.get(k) is not None},
            **{k: (prev or SLICE_DEFAULT).get(k, SLICE_DEFAULT[k]) for k in SLICE_DEFAULT}}},
        "check": _both(_need("plmn", "sst", "min_prb_ratio", "max_prb_ratio", "dedicated_ratio"),
                       _ratio("min_prb_ratio", "max_prb_ratio", "dedicated_ratio"))},
    "rl-ssb-power": {
        "layer": "phy", "half": "du", "cmd": "ssb_set",
        "payload": lambda a: {"cells": [{"plmn": a["plmn"], "nci": a["nci"], "ssb_block_power_dbm": a["ssb_block_power_dbm"]}]},
        "obj": lambda a: f"ssb:{a.get('du')}/{a['nci']}",
        "undo": lambda a, prev: {"action": "rl-ssb-power", "args": {**prev, "du": a.get("du")}} if prev else None,
        "check": _both(_need("plmn", "nci", "ssb_block_power_dbm"),
                       lambda a: None if -60 <= int(a["ssb_block_power_dbm"]) <= 50 else "ssb_block_power_dbm: -60 to 50")},
    "rl-ru-gain": {
        "layer": "phy", "half": "du", "cmd": "ru_gain_set",
        "payload": lambda a: {k: a[k] for k in ("direction", "port", "gain_db")},
        "obj": lambda a: f"rugain:{a.get('du')}/{a['direction']}/{a['port']}",
        "undo": lambda a, prev: {"action": "rl-ru-gain", "args": {**prev, "du": a.get("du")}} if prev else None,
        "check": _gain_check},
    "rl-ue-sched": {
        "layer": "mac", "half": "du", "cmd": "ue_sched_config_set", "payload": _payload,
        "obj": lambda a: f"ue:{a.get('du')}/{a['ue_index']}",
        "undo": lambda a, prev: {"action": "rl-ue-sched", "args": {**(prev or {
            **{k: a[k] for k in ("ue_index", "plmn", "sst", "sd") if a.get(k) is not None},
            "min_prb_policy_ratio": 0, "max_prb_policy_ratio": 100}), "du": a.get("du")}},
        "check": _both(_need("ue_index", "plmn", "sst"), _ratio("min_prb_policy_ratio", "max_prb_policy_ratio"),
                       lambda a: None if any(a.get(k) is not None for k in ("min_prb_policy_ratio", "max_prb_policy_ratio",
                                                                             "max_harq_retx"))
                       else "give min_prb_policy_ratio, max_prb_policy_ratio or max_harq_retx")},
    "rl-la-policy": {
        "layer": "mac", "half": "du", "cmd": "agent_policy_set", "payload": lambda a: {"layer": "la", **_payload(a)},
        "obj": lambda a: f"la:{a.get('du')}/{a['pci']}",
        "undo": lambda a, prev: {"action": "rl-la-policy" if (prev or {}).get("mode") != "active" else "rl-la-policy-active",
                                 "args": {**(prev or {"pci": a["pci"], "mode": "off"}), "du": a.get("du")}},
        "check": _both(_need("pci", "mode"),
                       lambda a: None if a["mode"] in ("off", "shadow") else "off or shadow here; active is rl-la-policy-active")},
    "rl-la-policy-active": {
        "layer": "mac", "half": "du", "cmd": "agent_policy_set",
        "payload": lambda a: {"layer": "la", **_payload(a), "mode": "active"},
        "obj": lambda a: f"la:{a.get('du')}/{a['pci']}",
        "undo": lambda a, prev: {"action": "rl-la-policy" if (prev or {}).get("mode") != "active" else "rl-la-policy-active",
                                 "args": {**(prev or {"pci": a["pci"], "mode": "off"}), "du": a.get("du")}},
        "check": _need("pci")},
    "rl-handover": {
        "layer": "rrc", "half": "cu", "cmd": "trigger_handover",
        "payload": lambda a: {k: a[k] for k in ("serving_pci", "rnti", "target_pci", "plmn", "tac")},
        "check": _need("serving_pci", "rnti", "target_pci", "plmn", "tac")},
    "rl-mobility-config": {
        "layer": "rrc", "half": "cu", "cmd": "mobility_report_config_set", "payload": _payload,
        "obj": lambda a: f"mob:{a.get('cu')}/{a['report_cfg_id']}",
        "undo": lambda a, prev: {"action": "rl-mobility-config", "args": {**prev, "cu": a.get("cu")}} if prev else None,
        "check": _need("report_cfg_id", "report_type")},
    "rl-release-ue": {
        "layer": "rrc", "half": "cu", "cmd": "ue_release",
        "payload": lambda a: {k: a[k] for k in ("serving_pci", "rnti", "target_arfcn", "ssb_scs") if a.get(k) is not None},
        "check": _both(_need("serving_pci", "rnti"), _ints(serving_pci=(0, 1007), rnti=(0, 65535),
                                                           target_arfcn=(0, 3279165)),
                       lambda a: None if a.get("ssb_scs") in (None, 15, 30, 60, 120, 240) else "ssb_scs: 15, 30, 60, 120 or 240")},
    "rl-ru-time-offset": {
        "layer": "ru", "half": "du", "cmd": "ru_tx_time_offset_set",
        "payload": lambda a: {"sector": a["sector"], "offset_us": a["offset_us"]},
        "obj": lambda a: f"rutime:{a.get('du')}/{a['sector']}",
        "undo": lambda a, prev: {"action": "rl-ru-time-offset", "args": {**prev, "du": a.get("du")}} if prev else None,
        "check": _both(_need("sector", "offset_us"), _ints(sector=(0, 63)),
                       lambda a: None if isinstance(a["offset_us"], (int, float)) and -1000 <= a["offset_us"] <= 1000
                       else "offset_us: -1000 to 1000", _sdr_only)},
    # the operator's own (toolbox.OPERATOR_ONLY): never chosen by a model
    "rl-la-reset": {"layer": "mac", "half": "du", "cmd": "agent_policy_set", "payload": lambda a: {"layer": "la", "reset": True}},
}


# ---- a gNB start-up setting: its ConfigMap, then the DU restarts -------------------------------------------------------

def _gnb_check(a):
    err = _need("key", "value")(a)
    if err:
        return err
    if a["key"] not in GNB_KEYS:
        return f"key is one of {', '.join(sorted(GNB_KEYS))}"
    lo, hi = GNB_KEYS[a["key"]]
    if not isinstance(a["value"], int) or not lo <= a["value"] <= hi:
        return f"{a['key']}: a whole number from {lo} to {hi}"
    if a["key"] == "p0_nominal_with_grant" and a["value"] % 2:
        return "p0_nominal_with_grant: an even number"
    return None


def _gnb_config(a, authz, dry):
    a = dict(a or {})
    tool = "rl-gnb-config"
    refused = _gate(tool, a, dry)
    if refused:
        return refused
    d = HALVES["du"].instance(a.get("du"))
    if not d:
        return ActionResult(False, f"name the DU (du: one of {[x.name for x in HALVES['du'].instances()]})", dry)
    cms = list(getattr(d.cfg, "configmaps", None) or [f"{d.name}-config"])
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    for cm in cms:
        raw = tools._kubectl(["get", "configmap", cm, "-o", "json"])
        try:
            data = (json.loads(raw).get("data") or {})
        except ValueError:
            continue
        pat = re.compile(rf"(?m)^(\s*{re.escape(a['key'])}\s*:\s*)(-?\d+)\b")
        for fname, text in data.items():
            hits = pat.findall(text or "")
            if len(hits) != 1:
                continue
            old = int(hits[0][1])
            undo = {"action": tool, "args": {"du": d.name, "key": a["key"], "value": old}}
            if old == a["value"]:
                return ActionResult(True, f"{a['key']} is already {old}", dry, noop=True)
            if dry:
                return ActionResult(True, f"[dry-run] {cm}/{fname}: {a['key']} {old} -> {a['value']}, then restart {d.name}",
                                    True, undo=undo)
            new = pat.sub(lambda m: f"{m.group(1)}{a['value']}", text, count=1)
            out = tools._kubectl(["patch", "configmap", cm, "--type", "merge", "-p", json.dumps({"data": {fname: new}})])
            if "[stderr]" in out or "[tool-error]" in out:
                return _done(tool, a, False, f"the ConfigMap {cm} was not changed: {out[-300:]}", None, None, dry)
            pod = d.pod()[0]
            restart = tools._kubectl(["delete", "pod", pod, "--wait=false"]) if pod else "no pod to restart"
            return _done(tool, a, True, f"{cm}/{fname}: {a['key']} {old} -> {a['value']}; {d.name} restarted ({restart.strip()[:120]})",
                         undo, f"gnbcfg:{d.name}/{a['key']}", dry)
    return ActionResult(False, f"{a['key']} was not found exactly once in {d.name}'s config ({', '.join(cms)})", dry)


TOOLS["rl-gnb-config"] = {"layer": "ru", "check": _gnb_check}


# ---- dApps: ocudu-dappctl in the dApp DU's main container --------------------------------------------------------------

def _dappctl(d, *args: str) -> tuple[bool, str]:
    pod = d.pod()[0]
    if not pod:
        return False, f"{d.name} has no running pod"
    out = tools._kubectl(["exec", pod, "--", "ocudu-dappctl", *args], timeout=20)
    bad = "[stderr]" in out or "[tool-error]" in out
    return not bad, out


def _dapp_inst(a):
    return None if re.fullmatch(r"[0-9a-fA-F-]{32,40}", str(a.get("instance") or "")) else "instance: the dApp instance id"


def _dapp_state(a, authz, dry):
    a = dict(a or {})
    tool = "rl-dapp-state"
    refused = _gate(tool, a, dry)
    if refused:
        return refused
    d = HALVES["du"].instance(a.get("du"))
    if not d:
        return ActionResult(False, "name the dApp DU (du)", dry)
    undo = {"action": tool, "args": {"du": d.name, "instance": a["instance"],
                                     "state": "deactivate" if a["state"] == "activate" else "activate"}}
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    if dry:
        return ActionResult(True, f"[dry-run] ocudu-dappctl lifecycle {a['state']} --instance {a['instance']}", True, undo=undo)
    ok, out = _dappctl(d, "lifecycle", a["state"], "--instance", a["instance"])
    return _done(tool, a, ok, f"lifecycle {a['state']}: {out.strip()[-300:]}", undo, f"dapp:{d.name}/{a['instance']}", dry)


def _dapp_values(text: str) -> dict:
    """`config <key>=<value>` lines of `config get` (the dApp's current values, for the undo)."""
    out = {}
    for m in re.finditer(r"(?m)^\s*config\s+([a-z0-9_.]{1,64})=(.*)$", text or ""):
        out[m.group(1)] = m.group(2).strip()
    return out


def _dapp_config(a, authz, dry):
    a = dict(a or {})
    tool = "rl-dapp-config"
    refused = _gate(tool, a, dry)
    if refused:
        return refused
    d = HALVES["du"].instance(a.get("du"))
    if not d:
        return ActionResult(False, "name the dApp DU (du)", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    ok, got = _dappctl(d, "config", "get", "--instance", a["instance"])
    if not ok:
        return _done(tool, a, False, f"its config could not be read: {got.strip()[-300:]}", None, None, dry)
    before = _dapp_values(got)
    if not all(k in before for k in a["set"]):
        return ActionResult(False, f"not config keys of this dApp: {[k for k in a['set'] if k not in before]}", dry)
    gen = re.search(r"config-generation=(\d+)", got)
    undo = {"action": tool, "args": {"du": d.name, "instance": a["instance"], "set": {k: before[k] for k in a["set"]}}}
    sets = [x for k, v in a["set"].items() for x in ("--set", f"{k}={str(v).lower() if isinstance(v, bool) else v}")]
    if dry:
        return ActionResult(True, f"[dry-run] ocudu-dappctl config set --instance {a['instance']} {sets}", True, undo=undo)
    ok, out = _dappctl(d, "config", "set", "--instance", a["instance"],
                       *(["--config-generation", gen.group(1)] if gen else []), *sets)
    return _done(tool, a, ok, f"config set {a['set']}: {out.strip()[-300:]}", undo, f"dappcfg:{d.name}/{a['instance']}", dry)


TOOLS["rl-dapp-state"] = {"layer": "mac", "check": _both(_need("instance", "state"), _dapp_inst,
                                                          lambda a: None if a["state"] in ("activate", "deactivate")
                                                          else "state is activate or deactivate")}
TOOLS["rl-dapp-config"] = {"layer": "mac", "check": _both(_need("instance", "set"), _dapp_inst,
                                                           lambda a: None if isinstance(a["set"], dict) and 0 < len(a["set"]) <= 32
                                                           and all(re.fullmatch(r"[a-z0-9_.]{1,64}", k) for k in a["set"])
                                                           else "set: {key: value}, 1 to 32 config keys")}



# ---- the operator's own: every link adaptation policy off; one remote-control command ------------------------------------

def _la_reset(a, authz, dry):
    """agent_policy_set {layer: la, reset}; the policies this agent remembers applying on that DU are forgotten (the next
    policy's undo is "off", as it now is)."""
    r = _rc("rl-la-reset")(a, authz, dry)
    if r.ok and not dry:
        for k in [k for k in _APPLIED if k.startswith(f"la:{a.get('du')}/")]:
            del _APPLIED[k]
    return r


def _console(a, authz, dry):
    """One OCUDU remote-control command on the CU or DU named (du: on a DU), as the RAN console sends it; no undo."""
    a = dict(a or {})
    tool, half = "rl-console", ("du" if a.get("du") else "cu")
    refused = _gate(tool, a, dry)
    if refused:
        return refused
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    if dry:
        return ActionResult(True, f"[dry-run] {a['cmd']} {a.get('args') or {}} on the {half.upper()}", True)
    host, port, why = HALVES[half]._resolve_for(a)
    if not host:
        return _done(tool, a, False, f"cannot reach the {half.upper()}'s remote control: {why}", None, None, dry)
    ok, resp = ocudu.remote_command(host, port, a["cmd"], a.get("args") or {})
    return _done(tool, a, ok, f"{a['cmd']} -> {resp}", None, None, dry)


TOOLS["rl-console"] = {"layer": "console", "check": _both(
    _need("cmd"), lambda a: None if re.fullmatch(r"[a-z0-9_]{1,64}", str(a["cmd"])) else "cmd: a remote-control command name",
    lambda a: None if isinstance(a.get("args") or {}, dict) else "args: an object")}

PRIMITIVES = {**{n: _rc(n) for n, t in TOOLS.items() if "cmd" in t},
              "rl-gnb-config": _gnb_config, "rl-dapp-state": _dapp_state, "rl-dapp-config": _dapp_config,
              "rl-la-reset": _la_reset, "rl-console": _console}
