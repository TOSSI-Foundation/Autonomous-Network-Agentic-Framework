# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
episodes.py — an outage and the recovery that ended it, remembered as ONE linked episode (operator 2026-10-22: "if this
problem has occurred before its related context should be saved in memory, so it does not take 3-4 min"; "more linked
based ... it takes only 1-2 min at most, fixes everything, don't try anything unnecessary").

The per-fault memory (memory.py) knows one fix per failing check; an outage breaks several linked checks at once (a
crashed PFCP agent took bessd with it: N4 refused, routes empty, routectl down, sessions dropped) and was cured by a
SEQUENCE of actions, found one root per round, throttled as if the agent were flailing. Here, per agent:
  * an episode OPENS when the service goes down while this agent sees failing checks of the functions / paths an outage
    breaks (layers.LAYERS: nf, n4, host-datapath, upf-bess, platform, ran-transport); its signature is those checks,
    per-UE instance stripped, as the picture forms (the first EPISODE_FORM_S);
  * it CLOSES when the service is delivered again; the actions THIS agent made in between (its change ledger) that
    were repairs of checks of the episode are saved with it, in order — learned from a verified recovery, never written;
  * when a signature like it comes back while the service is down, the whole remembered recovery is REPLAYED at once,
    through the same tool-gateway as every action, and judged by the service coming back: a replay that does not bring
    it back is scored down (a score below 1 is never replayed again) and the per-fault loop carries on.
"""
from __future__ import annotations

import hashlib
import os
import re
import threading
import time

from TossiANAF_core import layers

FN_LAYERS = ("nf", "n4", "host-datapath", "upf-bess", "platform", "ran-transport")
MATCH = float(os.getenv("TOSSIANAF_EPISODE_MATCH", "0.6"))      # share of a remembered signature that must fail again
EPISODE_FORM_S = int(os.getenv("TOSSIANAF_EPISODE_FORM_S", "90"))
REPLAY_GAP_S = int(os.getenv("TOSSIANAF_EPISODE_REPLAY_GAP_S", "300"))
REPLAY_VERIFY_S = int(os.getenv("TOSSIANAF_EPISODE_VERIFY_S", "180"))
HOLD_S = int(os.getenv("TOSSIANAF_EPISODE_HOLD_S", "90"))         # per-fault repairs of its checks wait for the replay
_PER = re.compile(r":(?:imsi-)?(\d{1,3}(?:\.\d{1,3}){3}|\d{14,15})$")
_LOCK = threading.Lock()
_OPEN: dict = {}
_REPLAY: dict = {}            # the replay in flight / last: {key, at, onset, judged}
_ST: dict = {}


def _store():
    if "s" not in _ST:
        from TossiANAF_core.state import PersistentRecords
        _ST["s"] = PersistentRecords("episodes")
    return _ST["s"]


def cls(fid: str) -> str:
    """A check without its per-UE instance: 'bess-session:192.168.64.4' -> 'bess-session:*'."""
    return _PER.sub(":*", str(fid or "").removeprefix("fact:"))


def signature(facts: list[dict]) -> set[str]:
    out = set()
    for f in facts or []:
        if f.get("status") != "fail" or f.get("self_caused"):
            continue
        n = layers.layer(f["id"])
        if n < len(layers.LAYERS) and layers.LAYERS[n][0] in FN_LAYERS:
            out.add(cls(f["id"]))
    return out


def _key(onset: set[str]) -> str:
    return hashlib.sha256("|".join(sorted(onset)).encode()).hexdigest()[:12]


def track(agent: str, facts: list[dict], served: bool | None, now: float | None = None) -> dict | None:
    """One perception cycle. Returns the episode it just saved (on recovery), else None. `served`: the master's
    verdict (None: unknown — nothing opens or closes on it)."""
    now = now or time.time()
    sig = signature(facts)
    with _LOCK:
        if served is False and sig:
            if not _OPEN:
                _OPEN.update(agent=agent, start=now, onset=set(sig), seen=set(sig))
            else:
                _OPEN["seen"] |= sig
                if now - _OPEN["start"] <= EPISODE_FORM_S:
                    _OPEN["onset"] |= sig
            r = _REPLAY
            if r.get("at") and not r.get("judged") and now - r["at"] > REPLAY_VERIFY_S:
                _judge(r, worked=False)
            return None
        if served is True and _OPEN:
            return _close(now)
    return None


def _close(now: float) -> dict | None:
    from TossiANAF_core import actgate
    ep = dict(_OPEN)
    _OPEN.clear()
    r = _REPLAY
    if r.get("at") and not r.get("judged") and r["at"] >= ep["start"]:
        _judge(r, worked=True)
        return None                                    # a replay that worked: credited, its record stays as it was
    acts, seen_steps = [], set()
    for a in actgate.LEDGER:
        if not (ep["start"] <= float(a.get("t") or 0) <= now) or a.get("args") is None:
            continue
        if cls(str(a.get("fault") or "")) not in ep["seen"]:
            continue                                   # not a repair of this outage's checks (e.g. a preventive one)
        step = (a["action"], tuple(sorted((a.get("args") or {}).items())))
        if step in seen_steps:
            continue
        seen_steps.add(step)
        acts.append({"action": a["action"], "args": dict(a.get("args") or {}), "fault": a.get("fault") or ""})
    if not acts:
        return None
    key = _key(ep["onset"])
    st = _store()
    prev = st.get(key) or {}
    rec = {"key": key, "agent": ep.get("agent"), "onset": sorted(ep["onset"]), "actions": acts,
           "took_s": round(now - ep["start"], 1), "score": int(prev.get("score") or 0) + 1,
           "n": int(prev.get("n") or 0) + 1, "first": prev.get("first") or now, "last": now}
    st[key] = rec
    try:
        from TossiANAF_core import config
        config.log("EPISODE", f"remembered recovery {key}: {len(acts)} action(s) {[a['action'] for a in acts]} brought "
                              f"the service back in {rec['took_s']}s after {sorted(ep['onset'])[:6]} failed together")
    except Exception:  # noqa: BLE001
        pass
    return rec


def _judge(r: dict, worked: bool) -> None:
    r["judged"] = True
    st = _store()
    rec = st.get(r["key"])
    if rec is None:
        return
    rec = {**rec, "score": int(rec.get("score") or 0) + (1 if worked else -1), "last": time.time()}
    st[r["key"]] = rec
    try:
        from TossiANAF_core import config
        config.log("EPISODE", f"replay of {r['key']} {'brought the service back' if worked else 'did NOT bring the service back'}"
                              f" — score {rec['score']}")
    except Exception:  # noqa: BLE001
        pass


def match(facts: list[dict], now: float | None = None) -> dict | None:
    """The remembered recovery whose signature fails again now (the best overlap), or None."""
    now = now or time.time()
    sig = signature(facts)
    if not sig:
        return None
    best, score = None, 0.0
    for key in list(_store().keys()):
        rec = _store().get(key) or {}
        onset = set(rec.get("onset") or [])
        if int(rec.get("score") or 0) < 1 or len(onset) < 2 or not rec.get("actions"):
            continue
        hit = len(onset & sig)
        ov = hit / len(onset)
        if hit >= 2 and ov >= MATCH and ov > score:
            best, score = rec, ov
    if best and _REPLAY.get("key") == best["key"] and now - float(_REPLAY.get("at") or 0) < REPLAY_GAP_S:
        return None                                    # replayed just now: the per-fault loop carries on
    return best


def suppressed(fault_id: str, now: float | None = None) -> bool:
    """True while a replay that covers this fault's check is in flight: its per-fault repair waits for it."""
    now = now or time.time()
    r = _REPLAY
    return bool(r.get("at")) and now - r["at"] < HOLD_S and cls(fault_id) in set(r.get("onset") or [])


def replay(rec: dict, domain, now: float | None = None) -> list[dict]:
    """Run the remembered recovery, in order, each action through the tool-gateway like every other action."""
    from TossiANAF_core import actgate, config, remediation, toolbox, toolgateway
    _REPLAY.clear()
    _REPLAY.update(key=rec["key"], at=now or time.time(), onset=list(rec.get("onset") or []), judged=False)
    prims = {**remediation.PRIMITIVES, **getattr(domain, "extra_primitives", {})}
    out = []
    config.log("EPISODE", f"{domain.name}: this outage matches the recovery remembered as {rec['key']} "
                          f"(verified {rec.get('n')}x, took {rec.get('took_s')}s) — replaying "
                          f"{[a['action'] for a in rec['actions']]} at once")
    for a in rec["actions"]:
        tool, args = a["action"], dict(a.get("args") or {})
        if tool not in prims:
            out.append({"action": tool, "ok": False, "detail": "not an action of this agent"})
            continue
        step = remediation.Step(tool, args, "", "")
        destructive = remediation._destructive(step)
        target = remediation._restart_target(tool, args)
        gw = toolgateway.check(principal=domain.name, tool=tool, args=args, resource=target or "",
                               attrs=toolbox.attrs(tool, destructive, remediation._risky(step), proven=True),
                               confidence=0.97, fault_id=f"episode:{rec['key']}")
        if not gw.allowed:
            out.append({"action": tool, "args": args, "ok": False, "detail": f"gateway: {gw.reason}"})
            continue
        res = prims[tool](args, True, False)
        if destructive and res.ok:
            actgate.changed(domain.name, tool, target, a.get("fault") or f"episode:{rec['key']}", args=args,
                            detail=res.detail or "")
        if destructive:
            toolgateway.report_outcome(domain.name, destructive, bool(res.ok), res.detail or "")
        out.append({"action": tool, "args": args, "ok": bool(res.ok), "detail": (res.detail or "")[:200]})
    config.report_action("auto-heal", domain.name,
                         f"episode:{rec['key']}: replayed the remembered recovery — "
                         + "; ".join(f"{o['action']} {'ok' if o['ok'] else 'FAILED'}" for o in out),
                         {"fault_id": f"episode:{rec['key']}", "resolved": None, "episode": rec["key"],
                          "steps": out, "source": "episode"})
    return out
