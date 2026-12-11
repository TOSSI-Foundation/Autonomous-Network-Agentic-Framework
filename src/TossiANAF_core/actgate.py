# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
actgate.py — the ONE gate every repair passes, whoever chose it (an engineered runbook, a learned one or the LLM).

Live, 2026-09-26 03:36-05:08: the LLM heal restarted bessd, the upf StatefulSet, pfcp-agent and the AMF and purged
UE contexts for a "probable" bess-drops root that explained no failing service, while the rule engine restarted
the upf-adapter and routectl in parallel. Each restart broke something the next one was aimed at (the pfcp-agent
restart at 05:08 dropped the N4 association: every PDU session rejected), and the agents diagnosed their own
restarts as new faults. Nothing here names a fault; it is what ANY repair needs before it may run:

  IMPACT + CAUSE  a live service is failing — a UE that is trying (registration, a PDU session, a configured DNN
                  without a session, its user-plane hops) or the gNB's NG Setup — OR a core function itself is
                  broken and stays broken (an NF's SBI calls fail, NF registration/discovery at the NRF fails, an
                  NF is not ready, the N4 association or the BESS pipeline is down): the core cannot serve anyone
                  even while no phone is trying (operator 2026-09-28). The fault being repaired IS that failure or
                  explains it in perception's causal graph. A fault that explains no failure is perceived and
                  diagnosed, never acted on.
  PROVEN          (diagnosis.awaiting_diagnosis) a fault with no stored fix is acted on only once its
                  investigation PROVED the cause; "probable" is not enough to change a live core.
  ONE AT A TIME   one repair in flight across every path; after any change the stack settles SETTLE_S before the
                  next repair is chosen, so every verification (and harm check) judges exactly one change.
  NOT OUR ECHO    a restart/rollout the agents did themselves is not a fault (mark_own) — what it broke is.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time

from TossiANAF_core.model import prefer as _prefer

SERVICE = ("ue:", "ue-journey:", "ue-service:", "pdu:", "ng-setup", "hop:", "bess-session:", "bess-uplink:",
           "bess-downlink:", "upf-route-to-gnb",
           "host-ue-return:",    # a live UE's internet path back through the host
           "ue-mss:",            # a DNN's UEs cannot carry full-size TCP over N3 (speed tests stall) — judged and verified
           # UEs are trying to register and failing (live 12-11: a crash-looping UE, registration_success_rate failing,
           # read as "no UE is trying and failing")
           "kpi:registration_success_rate")
#                                 structurally (MTU arithmetic + the clamp rules): no live traffic is needed to know
#                                 whether a fix is right (live 2026-09-30: diagnosed, then "no live service is failing")
#                                 the entry above: a live UE's internet path back through the host (live 2026-09-30: missing here, the
#                                 gate refused the fix of the UE's out-of-pool address as "explains no failing service")    # the last: fails only while an ACTIVE session's downlink needs it
# core functions: broken = no one can be served, phone or not. Counted once broken for CORE_PERSIST_S, so the brief
# re-association/re-registration right after a change of our own is never "repaired"
CORE = ("sbi:", "nf-ready:", "nrf-heartbeat:", "nrf-register:", "kpi:nrf_", "mongo-primary", "pfcp-association", "bess-pipeline",
        # a UPF refusing the SMF (its own pfcp-agent's reason) and a subscriber refusing the NRF's notifications: the
        # SMF cannot use that UPF, the NRF refuses registrations (live 2026-10-15: both followed a UPF scale-out)
        "n4-accept", "n4-relay", "nrf-notify",
        # a registered server out of reach, a NIC without carrier, a broken link between sites (operator 2026-10-15:
        # "if some wire issue came, TossiANAF knows instantly, fixes it or tells the user")
        "server:", "server-nic:", "site-link:",
        # NF discovery itself: registrations that never expire hand dead NFs to callers; dead NF-status subscribers
        # make every NF change call addresses nobody has (live 2026-09-30: both diagnosed for 2 days, never acted on:
        # "no live service is failing")
        "nrf-profile-expiry", "nrf-stale-subscriptions",
        # a UPF whose BESS pipeline was built from other settings than configured (gtppsc, ue-ip-alloc, ... off): it
        # cannot serve correctly, phone or not, and the fix is verified STRUCTURALLY — built == configured — without
        # live traffic, like ue-mss (live 2026-10-16: upf2, made by a scale-out, ran the image's defaults for 16 h:
        # "no live service is failing")
        "upf-pipeline-config")
# NOT the user-plane datapath (routes, BESS rules, hops): whether a fix there is right can only be verified with a
# gNB and a UE passing packets — the operator's rule (2026-09-29): with none connected, it is not acted on
# RAN functions (the CU / DU agents): an NF that is meant to run but cannot serve — its radio stream stalled, a cell
# off air, F1 / N2 / E1 down, its GTP-U sockets or bind addresses gone. Like a core function it serves no one, and a
# dead radio means no UE can even TRY (live 2026-10-13: a stalled DU radio was diagnosed for 2 h and never acted on:
# "no live service is failing"). Fixed or not is judged by the NF's own facts, without a UE. Not its metrics feed
# (the agent's view) and not KPIs (symptoms).
RAN = ("du-radio", "du-ofh:", "du-cell:", "du-f1c", "cu-f1c", "cu-n2", "cu-e1", "cu-gtpu", "du-gtpu", "cu-binds",
       "du-binds", "cu-fatal", "du-fatal",
       "du-hung", "cu-hung",    # alive but making no progress: Running and Ready to Kubernetes, serving no one
       "du-ue:")                # a soft UE (the DU's radio peer) released to idle / never attached: no traffic on that DU
CORE_PERSIST_S = int(os.getenv("TOSSIANAF_CORE_PERSIST_S", "120"))
HOST_DATAPATH = ("host-", "l2-adjacency-", "known-good:")      # the host's own settings on the UE datapath (datapath._check_invariants)
SETTLE_S = int(os.getenv("TOSSIANAF_SETTLE_S", "90"))
FRESH_S = 300                # a service failure with a timestamp counts while it is this recent
ECHO_S = 180                 # a restart/rollout this soon after our own change of that target is its echo

_lock = threading.Lock()
# Several repairs may be in flight AT ONCE, as long as they touch DIFFERENT objects (non-overlapping blast radius) —
# the master's repair-lease caps the total and keeps a slot for live UE/gNB faults (operator 2026-10-01: empty slots
# should run in parallel; ue/gnb faults must not wait behind housekeeping like a routectl restart). After a change to
# an object only THAT object settles (SETTLE_S), so a change to one never holds back a repair of another.
INFLIGHT_TTL_S = int(os.getenv("TOSSIANAF_INFLIGHT_TTL_S", "900"))   # a repair whose agent vanished frees its slot
_inflight: dict[str, dict] = {}   # what -> {since, addresses:set, root, lease:bool, lease_t}
_settle: dict[str, float] = {}    # object -> when it was last changed (per-object settle, not system-wide)
LEDGER: list[dict] = []      # this agent's own changes, newest last: {t, agent, action, target, fault}
_peer = {"t": 0.0, "acts": []}


# ---- ledger (on the agent store, so a restarted agent still knows what it did) ---------------------------------
_loaded = {"done": False}


def _path() -> str:
    from TossiANAF_core import config
    return os.path.join(os.path.dirname(config.MEMORY_PATH), "actions.json")


def _load() -> None:
    if _loaded["done"]:
        return
    _loaded["done"] = True
    try:
        with open(_path()) as fh:
            LEDGER[:0] = [a for a in json.load(fh) if isinstance(a, dict) and "t" in a]
    except (OSError, ValueError):
        pass
    for a in LEDGER:                           # the per-object settle windows survive a restart
        tgt = a.get("target") or ""
        if tgt:
            _settle[tgt] = max(_settle.get(tgt, 0.0), float(a.get("t") or 0))


def _credentials(action: str) -> bool:
    try:
        from TossiANAF_core import toolbox
        e = toolbox.entry(action) or {}
        return bool(e.get("credentials") or e.get("security"))
    except Exception:  # noqa: BLE001 — unknown: treated as credentials (its arguments are never kept)
        return True


def changed(agent: str, action: str, target: str | None, fault: str | None, args: dict | None = None,
            detail: str = "", undo: dict | None = None) -> None:
    """Record a change this agent made (starts the settle window) and report it to the master's change journal:
    every change in the system is known to the one agent that can relate a later fault to it."""
    _load()
    now = time.time()
    _report_change(agent, action, target, fault, args, detail, undo, now)
    with _lock:
        if target:
            _settle[target] = now              # only this object settles — a change here never blocks a repair elsewhere
        LEDGER.append({"t": now, "agent": agent, "action": action, "target": target or "", "fault": fault or "",
                       "configmap": str((args or {}).get("configmap") or "") if isinstance(args, dict) else "",
                       # what it ran with, so a verified recovery can be replayed as it was (TossiANAF_core.episodes) —
                       # never for an action that touches credentials
                       **({"args": dict(args)} if isinstance(args, dict) and not _credentials(action) else {})})
        del LEDGER[:-50]
        try:                                   # atomic: a crash never leaves half a ledger
            tmp = f"{_path()}.{os.getpid()}.tmp"
            with open(tmp, "w") as fh:
                json.dump(LEDGER, fh)
            os.replace(tmp, _path())
        except OSError:
            pass


def _report_change(agent, action, target, fault, args, detail, undo, now) -> None:
    if agent == MASTER_AGENT:
        return
    try:
        from TossiANAF_core import checks, toolbox
        body = {"by": agent, "action": action, "target": target or "", "fault": fault or "", "ts": now,
                "args": checks._mask(args or {}), "touches": toolbox.touches(action, args), "detail": str(detail)[:300],
                "undo": undo}
    except Exception:  # noqa: BLE001
        return

    def go():
        try:
            from TossiANAF_core import psop_driver
            psop_driver.call(MASTER_AGENT, "change-event", body, timeout_s=10)
        except Exception:  # noqa: BLE001 — the journal is a help; the change itself already happened
            pass
    threading.Thread(target=go, daemon=True).start()


def own_actions(window_s: int = 3600) -> list[dict]:
    _load()
    return [a for a in LEDGER if time.time() - a["t"] <= window_s]


def _published_actions() -> list[dict]:
    """Every agent's recent changes, as published with its diagnosis (cached 15 s)."""
    if time.time() - _peer["t"] < 15:
        return _peer["acts"]
    import urllib.request
    from TossiANAF_core import datapath
    acts: list[dict] = []
    try:
        with urllib.request.urlopen(f"{datapath.STATUS_API_URL}/api/v1/agents/diagnosis", timeout=5) as r:
            for rec in (json.loads(r.read()).get("diagnoses") or {}).values():
                acts += rec.get("actions") or []
    except Exception:  # noqa: BLE001
        acts = _peer["acts"]
    _peer.update(t=time.time(), acts=acts)
    return acts


def _hits(target: str, f: dict) -> bool:
    """Is fact f (restart:/rollouts:) about the workload `target` (deploy/<name> or <pod>/<container>)?"""
    if not target:
        return False
    kind, _, name = target.partition("/")
    scope = str(f.get("scope", ""))
    if kind == "deploy":
        return f["id"] == f"rollouts:{name}" or scope.startswith(f"{name}-")
    return scope == target


def mark_own(facts: list[dict]) -> None:
    """In place: a restart:/rollouts: fact that is the echo of an agent's own change is not a fault. It stays
    visible (with what caused it) but is n/a, so what that change broke becomes the root, not the change."""
    acts = {(a["t"], a["target"]): a for a in own_actions() + _published_actions()}.values()
    for f in facts:
        if f["id"].startswith("config-change:") and f["status"] == "fail" and not f.get("restart_pending"):
            # (restart pending = OUR repair put the config back and the NF must still restart onto it: not our drift)
            # the config was changed by an agent (a repair, an operator intent): judged by that change's own
            # verification and harm check, not re-diagnosed as drift
            cms = {str(x).split("/")[0] for x in f.get("configmaps") or []}
            a = next((a for a in acts if a.get("configmap") in cms and a["t"] >= float(f.get("since") or 0) - 300), None)
            if a:
                f["self_caused"] = a
                f["evidence"] = (f"our own {a['action']} of {a.get('configmap')} at "
                                 f"{time.strftime('%H:%M:%S', time.gmtime(a['t']))} ({a['agent']}). {f['evidence']}")
                f.update(ok=None, status="n/a", fix=None)
            continue
        if not f["id"].startswith(("restart:", "rollouts:")):
            continue
        t = f.get("finished_at") or f.get("last_at")
        # a change is logged when its primitive RETURNS: the restart it caused finished up to a couple of minutes earlier
        a = next((a for a in acts if t and _hits(a["target"], f) and a["t"] - 120 <= float(t) <= a["t"] + ECHO_S), None)
        if not a:
            continue
        f["self_caused"] = a
        f["evidence"] = (f"our own {a['action']} of {a['target']} at {time.strftime('%H:%M:%S', time.gmtime(a['t']))} "
                         f"({a['agent']}, for {a['fault']}) — its expected effect, not a fault. {f['evidence']}")
        if f["status"] == "fail":
            f.update(ok=None, status="n/a", fix=None)


# ---- parallel repairs on non-overlapping objects -----------------------------------------------------------
# the MASTER agent caps how many repairs run at once system-wide and keeps a slot for live UE/gNB faults (operator
# 2026-09-26 one-at-a-time, relaxed 2026-10-01 to bounded-parallel so empty slots are used and ue/gnb never waits)
MASTER_LEASE = os.getenv("TOSSIANAF_MASTER_LEASE", "on").lower() in ("on", "1", "true", "yes")
MASTER_AGENT = os.getenv("TOSSIANAF_MASTER_AGENT", "master-agent")
CLAIM_WAIT_S = float(os.getenv("TOSSIANAF_ACT_CLAIM_WAIT_S", "30"))   # an operator's change waits out a hand-over


def claim(what: str, root: str = "", addresses: list | tuple = ()) -> str:
    """'' = this repair may run now (and holds its slot until release(what)); else why not. It runs in PARALLEL with
    repairs that touch DIFFERENT objects; it waits only for one whose blast radius OVERLAPS its own, for an object of
    its own that just changed (per-object settle), or for the master's system-wide cap / priority (live UE/gNB faults
    keep a reserved slot). Local checks first, then the master's lease."""
    _load()
    if what not in _inflight:                  # a NEW repair: never while the deploy agent changes this core
        from TossiANAF_core import datapath
        why = datapath.deploy_changing()
        if why:
            return why
    if what not in _inflight:                  # a NEW repair needs this copy's act token (a renewal never waits): during
        from TossiANAF_core import handover      # an update only one copy of the agent changes things
        why = handover.wait_to_act(CLAIM_WAIT_S)
        if why:
            return why
    now = time.time()
    addrs = {str(a) for a in addresses if a} | ({root} if root else set()) | ({what} if what else set())
    with _lock:
        for w in [w for w, l in _inflight.items() if now - float(l.get("since") or 0) > INFLIGHT_TTL_S]:
            _inflight.pop(w, None)
        if what in _inflight:                  # a renewal between rounds of the same repair
            _inflight[what]["since"] = now
            return ""
        hot = sorted(o for o in addrs if now - _settle.get(o, 0.0) < SETTLE_S)
        if hot:
            ago = int(now - max(_settle[o] for o in hot))
            return (f"the stack is settling after a change to {hot[:3]} ({ago}s ago) — its repair is chosen "
                    f"from what it looks like in {int(SETTLE_S - ago)}s")
        for w, l in _inflight.items():         # never two repairs touching the SAME object at once
            clash = addrs & (l.get("addresses") or set())
            if clash:
                return f"another repair touching {sorted(clash)[:3]} is in flight ({w})"
        _inflight[what] = {"since": now, "addresses": addrs, "root": root, "lease": False, "lease_t": 0.0}
    if MASTER_LEASE:
        from TossiANAF_core import psop_driver
        from TossiANAF_core import config as _cfg
        r = psop_driver.call(MASTER_AGENT, "repair-lease", {"op": "acquire", "holder": os.getenv("AGENT_NAME", ""),
                                                             "instance": os.getenv("HOSTNAME", ""),
                                                             "root": root, "fault": what,
                                                             "addresses": list(addresses),
                                                             # the operator's own approved change, not a repair
                                                             "operator": _cfg.operator_requested()}, timeout_s=30)
        if not r or not r.get("granted"):
            with _lock:
                _inflight.pop(what, None)
            return f"the master did not grant the repair lease: {(r or {}).get('reason') or 'master unreachable'}"
        with _lock:
            if what in _inflight:
                _inflight[what].update(lease=True, lease_t=time.time())
    return ""


def in_flight() -> list[str]:
    """The repairs and changes this copy holds a slot for right now."""
    now = time.time()
    with _lock:
        return [w for w, l in _inflight.items() if now - float(l.get("since") or 0) <= INFLIGHT_TTL_S]


def renew(what: str) -> bool:
    """Keep a long holder's slot (a change transaction runs longer than one repair round): refresh the local entry
    and the master's lease. False = the slot is gone (expired and possibly taken): the holder must stop writing."""
    with _lock:
        l = _inflight.get(what)
        if l is None:
            return False
        l["since"] = time.time()
    if not l.get("lease") or not MASTER_LEASE:
        return True
    from TossiANAF_core import psop_driver
    r = psop_driver.call(MASTER_AGENT, "repair-lease", {"op": "acquire", "holder": os.getenv("AGENT_NAME", ""),
                                                         "instance": os.getenv("HOSTNAME", ""),
                                                         "root": l.get("root"), "fault": what,
                                                         "addresses": sorted(l.get("addresses") or ())}, timeout_s=30)
    return r is None or bool(r.get("granted"))         # master unreachable: keep going (its TTL is the backstop)


def release(what: str = "", changed: bool | None = None) -> None:
    """`changed`: whether the holder changed one of its objects; None = work it out from this agent's LEDGER."""
    with _lock:
        l = _inflight.pop(what, None)
    if not l:
        return
    if changed is None:                                # a repair: its writes are in the LEDGER (settled there)
        changed = any(float(a.get("t") or 0) > float(l.get("lease_t") or 0)
                      and (a.get("target") or "") in (l.get("addresses") or set())
                      for a in LEDGER)
    elif changed:                                      # a change transaction: its objects settle here too
        now = time.time()
        for o in l.get("addresses") or ():
            _settle[o] = now
    if not l.get("lease") or not MASTER_LEASE:
        return
    # tell the master whether this repair actually changed one of ITS objects (that starts that object's settle there)
    from TossiANAF_core import psop_driver
    threading.Thread(target=psop_driver.call, daemon=True, args=(MASTER_AGENT, "repair-lease",
                     {"op": "release", "holder": os.getenv("AGENT_NAME", ""), "root": l.get("root"),
                      "changed": changed})).start()


# ---- impact + cause ---------------------------------------------------------------------------------------
def root_of(diag) -> str | None:
    """The fact a diagnosis is built on: fact:<id>, or the '<id> FAILED [..]' its evidence starts with."""
    if diag.fault_id and diag.fault_id.startswith("fact:"):
        return diag.fault_id[5:]
    for e in diag.evidence or []:
        m = re.match(r"^(\S+) FAILED \[", str(e))
        if m:
            return m.group(1)
    return None


def _ts(f: dict) -> float | None:
    t = f.get("last_at") or f.get("at")
    return float(t) if t else None


def service_failures(facts: list[dict]) -> list[dict]:
    now = time.time()
    svc = [f for f in facts if f.get("status") == "fail" and f["id"].startswith(SERVICE)
           and (_ts(f) is None or now - _ts(f) <= FRESH_S)]
    core = [f for f in facts if f.get("status") == "fail" and f["id"].startswith(CORE + RAN) and not f.get("self_caused")
            and now - float(f.get("first_failed_at") or now) >= CORE_PERSIST_S]
    return svc + core


def _effects(ca: dict, fid: str) -> set[str]:
    seen, stack = set(), [fid]
    while stack:
        cur = stack.pop()
        for eff, causes in ca["explained"].items():
            if cur in causes and eff not in seen:
                seen.add(eff)
                stack.append(eff)
    return seen


def impacted(diag, facts: list[dict]) -> list[str]:
    """The failing services this diagnosis' fault IS or explains (all of them if it is not built on a fact)."""
    from TossiANAF_core import causality
    svc = service_failures(facts)
    rid = root_of(diag)
    if rid is None:
        return [f["id"] for f in svc]
    fx = _effects(causality.analyze(facts), rid)
    return [f["id"] for f in svc if f["id"] == rid or f["id"] in fx]


# live service that another agent perceives: what a root in THIS agent's domain can break elsewhere (a CU the AMF refuses
# takes the core's gNB and every UE behind it — facts the CU agent does not own)
# + the RAN functions another agent sees broken: a host clock that explains a DU's failing fronthaul is acted on
# (live 2026-10-23: PTP stopped under the DU, du-ofh failing for hours — "no live service is failing", not acted on)
# + an NF another agent watches that is meant to run and is not (live 2026-10-28: the CU's pod failed on an image only
# the infra agent can bring back — its fix was refused as "no live service is failing" while the CU was down for hours)
LIVE_ACROSS = SERVICE + ("gnb-n2", "du-cell:", "du-ue:", "nf-ready:") + RAN
_XI: dict = {"t": 0.0, "facts": None}
_XI_SAID: dict[str, str] = {}


def drops_pfcp(tool: str, args: dict | None) -> bool:
    """Does this action restart a PFCP endpoint (a UPF's pfcp-agent / bessd / pod, the N4 relay, the SMF) or change the
    SMF's UPF set? Every UPF deletes the sessions of a PFCP connection that goes quiet for its read timeout."""
    a = args or {}
    if tool in ("mount-upf-config", "scale-nf", "finish-scale-in", "add-upf", "remove-upf"):
        return True
    if tool == "restart-upf-container":
        return str(a.get("container") or "") in ("pfcp-agent", "bessd")
    if tool in ("rollout-restart", "restart-nf", "restart-pod"):
        # the AMF too: restarting it drops every phone's signalling and N2 — each phone registers again
        return bool(re.search(r"upf|smf|amf|adapter", str(a.get("deploy") or a.get("nf") or a.get("pod") or ""), re.I))
    return False


def session_collateral(tool: str, args: dict | None) -> str:
    """'' unless running `tool` NOW would take down UEs that are being served fine: it drops PFCP, UEs hold live sessions
    and no UE-facing service is failing (operator 2026-10-16, after TossiANAF's repair of a latent fault on upf2 — serving
    nobody — made the primary UPF delete both UEs' sessions: 26 and 33 min without data). An outage that already exists
    cannot be made worse by its repair: then it is ''. Else why the action waits for the operator's window."""
    if not drops_pfcp(tool, args):
        return ""
    from TossiANAF_core import service_truth
    facts = _all_facts()
    if facts is None:
        return (f"{tool} drops every phone's session, and who is being served right now cannot be read (the master "
                f"does not answer) — so this waits for your approval")
    # per phone, not "is anything failing anywhere": a stale record, or another phone's fault, never licenses dropping
    # the phones being served (live 2026-10-25: one served phone, stale records of others "failing" — pfcp-agent, bessd
    # and SMF restarts went ahead and knocked it off four times). An outage that already covers every served phone
    # cannot be made worse: then it runs.
    hit = service_truth.served_imsis(facts) - service_truth.failing_imsis(facts)
    if not hit:
        return ""
    return (f"{tool} drops every phone's session: {len(hit)} phone(s) are being served right now "
            f"({', '.join(i if i.startswith('ip:') else 'imsi-' + i for i in sorted(hit)[:4])}) and this repair is not "
            f"for them — so it waits for "
            f"your approval (pick a moment when a short data outage is acceptable)")


def _all_facts() -> list[dict] | None:
    """Every agent's fresh facts as the master holds them (the newest per id), cached 10 s; None when unreachable."""
    if time.time() - _XI["t"] < 10:
        return _XI["facts"]
    import urllib.request
    from TossiANAF_core import datapath
    out = None
    try:
        with urllib.request.urlopen(f"{datapath.STATUS_API_URL}/api/v1/agents/facts", timeout=5) as r:
            recs = json.loads(r.read()).get("facts") or {}
        now, merged = time.time(), {}
        for rec in recs.values():
            if now - float(rec.get("ts") or 0) > 180:
                continue
            for f in rec.get("facts") or []:
                if _prefer(f, merged.get(f["id"])):
                    merged[f["id"]] = f
        out = list(merged.values())
    except Exception:  # noqa: BLE001
        out = None
    _XI.update(t=time.time(), facts=out)
    return out


def cross_impact(rid: str | None, facts: list[dict]) -> list[str]:
    """The live services, in OTHER agents' facts, that this root explains (causality over every agent's facts)."""
    allf = _all_facts()
    if not rid or not allf:
        return []
    from TossiANAF_core import causality
    merged = {f["id"]: f for f in allf}
    merged.update({f["id"]: f for f in facts})          # this agent's newest view of its own facts
    mine = {f["id"] for f in facts}
    fx = _effects(causality.analyze([dict(f) for f in merged.values()]), rid)
    return sorted(e for e in fx if e not in mine and e.startswith(LIVE_ACROSS)
                  and (merged.get(e) or {}).get("status") == "fail")


def upstream_elsewhere(rid: str | None, facts: list[dict]) -> list[str]:
    """The failing roots, in OTHER agents' facts, that `rid` is a consequence of (causality over every agent's facts, as
    the master holds them) — [] when it is a root of its own or the master cannot be read."""
    allf = _all_facts()
    if not rid or not allf:
        return []
    from TossiANAF_core import causality
    merged = {f["id"]: f for f in allf}
    merged.update({f["id"]: f for f in facts})
    mine = {f["id"] for f in facts}
    ca = causality.analyze([dict(f) for f in merged.values()])
    return [r["fact"]["id"] for r in ca["roots"] if not r["fact"].get("event") and r["fact"]["id"] not in mine
            and rid in (r.get("explains") or [])]


def check(diag, facts: list[dict]) -> str:
    """'' if a repair of this diagnosis may run (it is the cause of a live service failure — in this agent's facts, or
    in another agent's that this root explains), else why not."""
    svc = service_failures(facts)
    rid = root_of(diag)
    by = {f["id"]: f for f in facts}
    from TossiANAF_core import service_truth
    sv = service_truth.serving_now() or {}
    if sv.get("serving") and rid and not service_truth.is_user_level(rid):
        # the service is delivered: a failing PROXY (OFH lateness, a config diff, a CPU recommendation, a KPI) is a
        # degradation to report, never a reason to change the running network (live 2026-10-21: a config 'revert'
        # crashed a DU that was serving)
        return (f"the service is delivered ({sv.get('evidence', '')[:120]}): {rid} is a degraded check, reported — "
                "the running network is not changed for it")
    if rid and rid in by and by[rid].get("self_caused"):
        return f"{rid} is the echo of our own change ({by[rid]['self_caused']['action']}), not a fault"
    if rid and rid in by and by[rid].get("status") not in ("fail",) and not rid.startswith(("restart:", "rollouts:")):
        return f"{rid} is no longer failing ({by[rid].get('status')})"
    if svc and impacted(diag, facts):
        return ""
    far = cross_impact(rid, facts)
    if far:
        if _XI_SAID.get(rid or "") != ",".join(far):
            _XI_SAID[rid or ""] = ",".join(far)
            from TossiANAF_core import config
            config.log("GATE", f"{rid} breaks live service perceived by other agents: {far[:6]} — acting now")
        return ""
    root = by.get(rid or "") or {}
    # any reading of it — this agent's or another's: the gNB's N2 is the core side's fact, and an instance on the RAN's
    # server never owns it (live 2026-10-29: three's infra agent measured the broken N3 route to the UPF and was held
    # 'no live service is failing' for an hour, the gNB up and every UE's data dead)
    gnb_up = any(f.get("id") == "gnb-n2" and f.get("status") == "ok" for f in facts + (_all_facts() or []))
    if rid and rid.startswith("known-good:") and root.get("cause_measured") and root.get("fix") and \
            not (sv or {}).get("serving"):
        # the stack does not deliver service and this server differs from its known-good state (after a reboot no UE
        # is even trying: no service 'fails', yet nothing works) — restore it (live 2026-10-21)
        return ""
    if getattr(diag, "fault_id", "") == "amf-ue-context-unreadable" and rid == "amf-ue-context-unreadable" and \
            root.get("status") == "fail":
        # the operator's rule (2026-10-21): a half-loaded UE context crashes the AMF on that UE's next Service Request —
        # fixed before it does, phone or not
        return ""
    if getattr(diag, "fault_id", "") == "cu-n2-not-reconnected" and rid and rid.startswith("cu-n2") and \
            root.get("status") == "fail":
        # the operator's rule (2026-10-21): the AMF has been up for a while and the CU never re-joined it — no UE can
        # attach; the signature already waited for the CU's own reconnect (no CORE_PERSIST_S hold on top)
        return ""
    if rid == "ue-ip-pool" and root.get("status") == "fail" and (root.get("smf_count") or 0) > 1:
        # the running SMF instance hands out — or, by its measured per-instance step, WILL hand out — addresses outside
        # every configured pool: no UE it serves can reach the internet, phone or not. Repaired at once, BEFORE a UE
        # attaches (operator 2026-10-21: a core-server restart starts the SMF as the next instance), and verified
        # structurally (the SMF re-initialises as instance 1)
        return ""
    if (svc or gnb_up) and rid and root.get("cause_measured") and (
            root.get("datapath") or (rid.startswith(HOST_DATAPATH) and root.get("fix"))):
        # a host datapath setting every UE packet crosses (a route, the NAT, a sysctl, a MAC, a macvlan) that MEASURED its
        # own break is repaired while live service fails, whichever hop the trace blamed: the trace's capture points are
        # placed by those very settings, and under load its per-hop reading is the weaker witness (live 2026-10-16: the
        # deleted UE-pool route was named right and refused here for 10 min — "explains none of the failing services").
        # Any element that DECLARES it is on every UE packet's path (datapath=True) counts, not only the host's: live
        # 2026-10-23 routectl lost bessd, BESS's route tables stayed empty 2.6 h, and the repair was refused because the
        # only failing services were stale sessions of phones that were off — the attached UE was idle, so nothing had
        # failed YET, though its first packet would die
        return ""
    if rid and rid.startswith("config-change:") and root.get("cause_measured") and root.get("status") == "fail":
        # a MEASURED config drift ("changed since it last ran healthy", the NF runs it and fails) that breaks a RAN
        # function now is not a transient restart: repaired at once, not after CORE_PERSIST_S (operator 2026-10-17 —
        # live, a DU's PLMN drift waited 84 s of a 109 s fix for this hold, the UE could not even try on a dead cell)
        named = {str(x) for x in root.get("failing") or []}
        if any(f.get("status") == "fail" and f["id"] in named and f["id"].startswith(RAN) for f in facts):
            return ""
    if not svc:
        return ("no live service is failing (no UE or gNB is trying and failing) and no core or RAN function has been "
                f"broken for {CORE_PERSIST_S}s — perceived and diagnosed, not acted on")
    return (f"{rid} explains none of the failing services {[f['id'] for f in svc][:4]} — they fail for another "
            f"reason; not acted on")


def instance_up(fid: str, by: dict) -> bool:
    """A fact that is not published at all proves its fault cleared only once the instance it is about is running
    again: '<kind>:<instance>' with an nf-ready:<instance> fact that is not ok means the NF is mid-restart (live
    2026-10-14: du-hung:ocudu-du-2 vanished while its new pod was ContainerCreating and the repair was credited)."""
    inst = fid.split(":", 1)[1] if ":" in fid else ""
    rdy = by.get(f"nf-ready:{inst}") if inst else None
    return rdy is None or rdy.get("status") == "ok"


def cleared(diag, before: list[str], facts: list[dict], since: float) -> bool:
    """After a repair: its root is PROVEN no longer failing — its fact reads ok, or is gone (a fact published only
    while failing) — and none of the services it was repairing failed AGAIN after it (a service the UE has not retried
    yet is not a failure — perception keeps judging it). A root that reads unknown / n/a is not proof yet: mid-restart
    there is nothing to read (live 2026-10-14 a soft UE's fact went unknown while its pod was replaced and the repair
    was credited 30 s before the UE had attached)."""
    by = {f["id"]: f for f in facts}
    rid = root_of(diag)
    if rid and rid in by and by[rid].get("status") != "ok":
        return False
    if rid and rid not in by and not instance_up(rid, by):
        return False                    # gone only because its NF is not back yet (mid-restart): not proof
    for fid in before:
        f = by.get(fid)
        if f and f.get("status") == "fail" and _ts(f) is not None and _ts(f) > since:
            return False
    return True
