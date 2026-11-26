# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
inventory.py — the master's INVENTORY of NF instances and which agent owns each (2026-09-29: a scaled-out upf2 ran
for hours while the UPF agent — wired to aether-5gc/upf-0 alone — reported "only one UPF"; the infra agent, which
had created it, told nobody).

  REPORTED    the infra agent reports each instance it adds or removes (at once) and the full list it sees every
              perception cycle (so nothing is missed: a report that got lost is repaired by the next list).
  ASSIGNED    by DECLARED ownership — each agent owns the kinds its role names (the UPF agent owns UPFs) — a lookup,
              not a judgement. Only a kind no agent owns goes to the LLM, and its answer is recorded.
  JOURNALLED  every add / remove is a change in the change journal, so a fault after it can be related to it.
  PULLED      each owner agent asks for its instances every cycle and perceives all of them.
"""
from __future__ import annotations

import json
import os
import threading
import time

# which agent role owns which kind of NF instance (the agents' declared scope, as in their registry cards)
KIND_OWNER = {"upf": "upf", "amf": "cp", "smf": "cp", "nrf": "cp", "ausf": "cp", "udm": "cp", "udr": "cp",
              "pcf": "cp", "nssf": "cp", "webui": "cp", "simapp": "cp", "mongodb": "cp", "node": "infra"}

_LOCK = threading.Lock()
_STATE: dict = {"instances": {}, "llm_assigned": {}}
_LOADED = {"done": False}


def _path() -> str:
    from TossiANAF_core import config
    return os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", "inventory.json")


def _load() -> None:
    if _LOADED["done"]:
        return
    _LOADED["done"] = True
    try:
        with open(_path()) as fh:
            _STATE.update(json.load(fh))
    except (OSError, ValueError):
        pass


def _save() -> None:
    tmp = f"{_path()}.tmp"
    try:
        with open(tmp, "w") as fh:
            json.dump(_STATE, fh, default=str)
        os.replace(tmp, _path())
    except OSError:
        pass


def _key(kind: str, ns: str, name: str) -> str:
    return f"{kind}:{ns}/{name}"


def _llm_owner(kind: str, detail: str) -> str:
    """A kind no agent declares: ask the LLM once, record the answer (never asked again for that kind)."""
    from master_agent import judge
    if kind in _STATE["llm_assigned"]:
        return _STATE["llm_assigned"][kind]
    owner = ""
    try:
        from TossiANAF_core import config
        with config.operator_lane():
            txt = config.chat(config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY,
                              "An autonomous 5G core has three agents: cp (AMF, SMF, NRF, AUSF, UDM, UDR, PCF, NSSF, "
                              "webui, MongoDB, subscribers), upf (the user plane: BESS UPFs, their datapath and N4), "
                              "infra (the node, host networking, kubelet, container runtime). A new NF instance "
                              f"appeared: kind '{kind}', {detail}. Which agent should watch it? Answer with exactly "
                              "one word: cp, upf, infra or none.", timeout=60, purpose="inventory-assign")
        word = (txt or "").strip().lower().split()[0].strip(".,:") if (txt or "").strip() else ""
        owner = word if word in ("cp", "upf", "infra") else ""
    except Exception:  # noqa: BLE001
        owner = ""
    agent = judge.AGENT_OF.get(owner, "unassigned")
    if owner:
        _STATE["llm_assigned"][kind] = agent
    return agent


def _assign(kind: str, detail: str) -> str:
    from master_agent import judge
    role = KIND_OWNER.get(kind)
    return judge.AGENT_OF[role] if role else _llm_owner(kind, detail)


def _changed(what: str, inst: dict, by: str) -> None:
    from master_agent import journal, status_api
    journal.record({"by": by, "action": f"instance-{what}", "target": f"{inst['kind']} {inst['namespace']}/"
                    f"{inst['name']}", "touches": [inst["kind"]] + (["smf"] if inst["kind"] == "upf" else []),
                    "detail": f"{inst['kind']} {inst['namespace']}/{inst['name']} {what} (owner {inst.get('owner')})"})
    status_api.record_activity("inventory", by, f"{inst['kind']} {inst['namespace']}/{inst['name']} {what} — "
                                                f"watched by {inst.get('owner')}")


def event(params: dict) -> dict:
    """add / remove one instance, or sync the full list of one kind as the reporter sees it."""
    op, kind, by = params.get("op"), str(params.get("kind") or "").lower(), str(params.get("by") or "agent")
    if op not in ("add", "remove", "sync") or not kind:
        return {"ok": False, "answer": f"{len(snapshot()['instances'])} NF instances in the inventory"}
    now = time.time()
    rows = params.get("instances") if op == "sync" else [params]
    if op == "sync" and not rows:        # an empty list is a failed look, never "every instance is gone"
        return {"ok": True, "added": [], "removed": [], "note": "empty list ignored"}
    seen, added, removed = set(), [], []
    with _LOCK:
        _load()
        inst = _STATE["instances"]
        # a sync is ONE reporter's view (its own server): it adds and removes only what that reporter reported — two
        # servers' agents never undo each other (live 2026-10-28: three's infra agent saw an unwatched aether-5gc UPF,
        # one's saw tossi-core's; each sync removed the other's, "added"/"removed" every minute)
        mine = lambda v: v.get("by") in (None, by)          # noqa: E731 — an entry from before reporters were kept: any
        bootstrap = op == "sync" and not any(v["kind"] == kind and v.get("by") == by for v in inst.values())
        for r in rows or []:
            ns, name = str(r.get("namespace") or ""), str(r.get("name") or r.get("release") or kind)
            if not ns:
                continue
            k = _key(kind, ns, name)
            seen.add(k)
            if op == "remove":
                if inst.pop(k, None) is not None:
                    removed.append({"kind": kind, "namespace": ns, "name": name})
                continue
            cur = inst.get(k)
            if cur is None:
                cur = inst[k] = {"key": k, "kind": kind, "namespace": ns, "name": name, "added": now,
                                 "owner": _assign(kind, f"namespace {ns}, name {name}"), "source": op}
                added.append(cur)
            cur.update({f: r[f] for f in ("release", "ready", "n4_associated_at") if f in r}, seen=now, by=by)
        if op == "sync":
            for k in [k for k, v in inst.items() if v["kind"] == kind and k not in seen and mine(v)]:
                removed.append(inst.pop(k))
        _save()
    for a in ([] if bootstrap else added):      # what was already running before we looked is not a change
        _changed("added", a, by)
    for r in removed:
        _changed("removed", {**r, "owner": r.get("owner")}, by)
    return {"ok": True, "added": [a["key"] for a in added], "removed": [f"{r['kind']}:{r['namespace']}/{r['name']}"
                                                                         for r in removed]}


def for_owner(agent: str) -> list[dict]:
    with _LOCK:
        _load()
        return [dict(v) for v in _STATE["instances"].values() if v.get("owner") == agent]


def snapshot() -> dict:
    with _LOCK:
        _load()
        return {"instances": sorted((dict(v) for v in _STATE["instances"].values()), key=lambda v: v["key"])}
