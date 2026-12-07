# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ran_layers_agent/control.py — the operator's brakes on the RAN layers agent (phase 5, operator 2026-12-07: "add the
safety ones"), as the RAN team's layer agents had them (ran-agents gateway.kill, the principals' grants):

  autonomy  observe    it watches and diagnoses; it changes nothing on its own
            recommend  every change it would make waits for an admin (an approval card on Changes)
            act        it changes what its tools allow (the tools that need approval still ask)
  kill      no change on its own, whatever the autonomy; the autonomy drops to observe and stays there after the
            release (the operator raises it again); every in-DU link adaptation policy goes back off and every active
            dApp instance is deactivated, each in the change log; the master declines its waiting requests

An admin's own action (Approve on Changes, an intent) and the agent's undo of its own change (assurance) still run, as
the operator and "system" did in the layer agents' gateway. One setting for every RAN layers agent: the master writes it
(POST /api/v1/agents/ran-layers) to rl-control.json in the agents' shared state folder; each agent reads it before a
change (toolgateway.hold) and watches it for the kill.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time

from TossiANAF_core import config, target

ROLE = "ran-layers-agent"
LEVELS = ("observe", "recommend", "act")
DEFAULT = {"killed": False, "autonomy": "act"}
WATCH_S = 2.0


def path(state_dir: str | None = None) -> str:
    return os.path.join(state_dir or (os.path.dirname(config.MEMORY_PATH) or "."), "rl-control.json")


def read(state_dir: str | None = None) -> dict:
    """The setting; the default when none was set or the file cannot be read."""
    try:
        with open(path(state_dir)) as fh:
            got = json.load(fh)
    except (OSError, ValueError):
        return dict(DEFAULT)
    out = {**DEFAULT, **{k: v for k, v in got.items() if k in ("killed", "autonomy", "by", "at")}}
    out["killed"] = bool(out["killed"])
    if out["autonomy"] not in LEVELS:
        out["autonomy"] = "observe"          # an unreadable level is the safe one
    return out


def write(change: dict, by: str, state_dir: str | None = None) -> dict:
    """The master's side: {killed: bool} and / or {autonomy: level}. A kill drops the autonomy to observe. Written
    whole and renamed, so an agent never reads half a file."""
    cur = read(state_dir)
    killed = bool(change.get("killed", cur["killed"]))
    if "autonomy" in change:
        if change["autonomy"] not in LEVELS:
            raise ValueError(f"autonomy is one of {', '.join(LEVELS)}")
        if killed and change["autonomy"] != "observe":
            raise ValueError("the kill switch is on: release it first")
        cur["autonomy"] = change["autonomy"]
    if killed and not cur["killed"]:
        cur["autonomy"] = "observe"          # a kill drops it; a release leaves it there
    cur["killed"] = killed
    cur.update(by=str(by or "operator")[:80], at=round(time.time(), 3))
    p = path(state_dir)
    tmp = f"{p}.{os.getpid()}.tmp"
    with open(tmp, "w") as fh:
        json.dump(cur, fh)
    os.replace(tmp, p)
    return cur


def hold(principal: str, tool: str, attrs: dict, approved: bool) -> tuple[str, str] | None:
    """toolgateway.check asks this before every action of this agent: None (the gateway decides), or ("deny" | "propose",
    why). Reading never waits: only a change is held."""
    if approved or not attrs.get("destructive") or target.role_of(str(principal)) != ROLE:
        return None
    c = read()
    if c["killed"]:
        return "deny", "the RAN layers kill switch is on: the agent changes nothing on its own until an admin releases it"
    if c["autonomy"] == "observe":
        return "deny", "the RAN layers agent's autonomy is observe: it watches only (an admin raises it on Agents)"
    if c["autonomy"] == "recommend":
        return "propose", "the RAN layers agent's autonomy is recommend: an admin approves each change"
    from ran_layers_agent import actions, assurance
    layer = (actions.TOOLS.get(tool) or {}).get("layer")
    until = assurance.demoted(layer) if layer else 0
    if until:
        return "propose", (f"the last {layer.upper()} change was rolled back: this layer's changes need an admin's approval "
                           f"until {time.strftime('%H:%M UTC', time.gmtime(until))}")
    return None


# ---- the kill: link adaptation off, dApps deactivated -----------------------------------------------------------------

def active_dapps(inventory: str) -> list[str]:
    """The active instances in `ocudu-dappctl inventory` ("instance <id> ... state=active ...")."""
    return [m.group(1) for m in re.finditer(r"(?m)^instance\s+([0-9a-fA-F-]{32,40})\s(.*)$", inventory or "")
            if re.search(r"(?:^|\s)state=active(?:\s|$)", m.group(2))]


def sweep() -> dict:
    """What a kill puts back on every DU of this stack, through the layer actions (so in the change log, as a rollback:
    never demoted, never watched): every link adaptation policy off, every active dApp instance deactivated. Best effort:
    a DU that cannot be reached is noted and skipped."""
    from ran_layers_agent import actions
    out: dict = {}
    for d in actions.HALVES["du"].instances():
        r = actions.PRIMITIVES["rl-la-reset"]({"du": d.name, "_rollback": True, "reason": "kill switch"}, True, False)
        out[f"{d.name}: link adaptation off"] = r.ok if r.ok else r.detail[:160]
        ok, inv = actions._dappctl(d, "inventory")
        if not ok:
            continue                        # not a dApp DU (no ocudu-dappctl) or not running: nothing to deactivate
        for inst in active_dapps(inv):
            r = actions.PRIMITIVES["rl-dapp-state"]({"du": d.name, "instance": inst, "state": "deactivate",
                                                     "_rollback": True, "reason": "kill switch"}, True, False)
            out[f"{d.name}: dApp {inst} deactivated"] = r.ok if r.ok else r.detail[:160]
    return out


def _watch() -> None:
    """The kill, seen within WATCH_S: swept once per kill (a restart while it is on does not sweep again)."""
    from ran_layers_agent import ledger
    from TossiANAF_core.state import PersistentDict
    seen = PersistentDict("rl-kill-swept")      # the kill's time -> when this agent swept for it
    while True:
        try:
            c = read()
            key = str(c.get("at") or "")
            if c["killed"] and key and key not in seen:
                res = sweep()
                seen[key] = time.time()
                ledger.record("kill-switch", by=c.get("by"), result=res)
                config.report_action("kill-switch", os.getenv("AGENT_NAME", ROLE),
                                     f"kill switch on: changes stopped; {len(res)} put back", {"result": res})
        except Exception as e:  # noqa: BLE001 — the watcher never dies; the hold still stops every change
            config.log("RL-CONTROL", f"kill sweep failed: {type(e).__name__}: {e}")
        time.sleep(WATCH_S)


_started = False


def start() -> None:
    global _started
    if not _started:
        _started = True
        threading.Thread(target=_watch, name="rl-control", daemon=True).start()
