# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
remote.py — the infra agent reaching the servers the operator registered (master: /api/v1/agents/servers), over SSH from
its node (TossiANAF_core.servers). A background watch, every WATCH_S:
  * reachable over SSH (and how fast), every NIC's carrier, loss/RTT to every other registered server — a pulled cable
    or a dead link is seen within seconds and logged + reported at once (it then flows through the normal loop as a
    measured fact: repaired by a typed action, or put to the operator);
  * discovery (host, NICs, Kubernetes, workloads by kind) on first sight, every DISCOVER_S, or when the operator asks.
A server added before it is connected (operator 2026-10-16: "server six is not on the LAN yet; we add it now") is
"not connected yet", never a fault: it has no fact and no other server pings it until it first answers SSH.
Results go to the master (the portal's Servers section and topology); facts() hands the infra agent's perception the
latest state: server:<name>, server-nic:<name>/<nic>, site-link:<a>~<b>.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from TossiANAF_core import config, fleet, node_tools, senses, servers
from TossiANAF_core.model import fact
from TossiANAF_core.names import NS

WATCH_S = int(os.getenv("TOSSIANAF_SERVER_WATCH_S", "5"))
DISCOVER_S = int(os.getenv("TOSSIANAF_SERVER_DISCOVER_S", "300"))
REGISTRY_S = int(os.getenv("TOSSIANAF_SERVER_REGISTRY_S", "5"))
SCAN_S = int(os.getenv("TOSSIANAF_SERVER_SCAN_S", "600"))      # the TossiANAF host's networks: which servers it can reach
RENEW_S = int(os.getenv("TOSSIANAF_ACCESS_RENEW_S", str(fleet.TOKEN_S // 2)))   # tokens re-minted at half their life
RETRY_S = int(os.getenv("TOSSIANAF_ACCESS_RETRY_S", "60"))
ADDRESS_RETRY_S = 30                 # an access setup that found no address for the server tries again this soon
BLIND_CHECK_S = 15                   # how often the agents' own "I am blind" facts are read
BLIND_RENEW_S = 600                  # a server's access is renewed for a blind agent at most this often
_ST: dict = {"servers": [], "reg_at": 0.0, "pubkey": "", "disc": {}, "watch": {}, "prev": {}, "started": False,
             "said": {}, "scan_at": 0.0, "scan_now": False, "self": {}, "self_at": 0.0, "self_watch": {}, "self_prev": None,
             "up": set(), "access": {}, "access_busy": set(), "self_rec": None, "down": {},
             "blind_at": 0.0, "renewed": {}}
# a server that answered and then stops is first WAITED for: a restart takes minutes (operator 2026-10-21: "after my
# restart TossiANAF should bring back my stack" — live, the unreachable server was escalated "needs you" after 80 s)
REBOOT_GRACE_S = int(os.getenv("TOSSIANAF_SERVER_REBOOT_GRACE_S", "600"))
_LOCK = threading.Lock()


def _master(path: str, body: dict | None = None) -> dict | None:
    from TossiANAF_core import datapath
    try:
        req = urllib.request.Request(f"{datapath.STATUS_API_URL}{path}",
                                     json.dumps(body).encode() if body is not None else None,
                                     {"Content-Type": "application/json", **config.auth_headers()},
                                     method="POST" if body is not None else "GET")
        with urllib.request.urlopen(req, timeout=8) as r:
            return json.loads(r.read() or b"{}")
    except Exception:  # noqa: BLE001 — the master away: keep the last registry, report next time
        return None


def _discover(srv: dict) -> dict:
    out = node_tools.node_exec(servers.ssh_command(srv, servers.DISCOVER_SCRIPT), timeout=90)
    if "@@HOST" not in out:
        return {"error": out.strip()[-300:] or "no answer", "discovered_at": time.time()}
    return servers.parse_discovery(out)


def _watch(srv: dict, peers: list[str]) -> dict:
    t0 = time.time()
    out = node_tools.node_exec(servers.ssh_command(srv, "echo @@UP; " + servers.watch_script(peers)), timeout=10)
    ms = round((time.time() - t0) * 1000)
    if "@@UP" not in out:
        return {"reachable": False, "error": out.strip()[-240:] or "no answer"}
    return {"reachable": True, "ssh_ms": ms, **servers.parse_watch(out)}


def _say(name: str, key: str, text: str) -> None:
    """A transition is told ONCE, the moment it is seen (the portal's activity feed + the log)."""
    if _ST["said"].get((name, key)) == text:
        return
    _ST["said"][(name, key)] = text
    config.log("SERVER", text)
    try:
        config.report_action("detected", "infra-agent", text, {"server": name})
    except Exception:  # noqa: BLE001
        pass


def _connected(srv: dict) -> bool:
    """Has this server ever answered SSH (the master's record, or this agent's own watch)?"""
    return bool(srv.get("connected_at")) or srv.get("name") in _ST["up"]


def _transitions(name: str, new: dict, old: dict | None) -> None:
    if new.get("reachable") and name not in _ST["up"]:
        _ST["up"].add(name)
        if old is not None:
            _say(name, "first", f"server {name} answered SSH — TossiANAF is watching it now and discovering its workloads")
    if old is not None and old.get("reachable") is not False and new.get("reachable") is False:
        _say(name, "reach", f"server {name} became UNREACHABLE over SSH: {new.get('error', '')[:160]}")
        if old.get("reachable"):
            _ST["down"][name] = {"since": time.time(), "last_up": float(old.get("at") or time.time())}
    elif new.get("reachable"):
        _ST["said"].pop((name, "reach"), None)
        _ST["down"].pop(name, None)
    for nic, cur in (new.get("nics") or {}).items():
        was = ((old or {}).get("nics") or {}).get(nic) or {}
        if was.get("carrier") is True and cur.get("carrier") is False:
            _say(name, f"nic:{nic}", f"server {name} NIC {nic} LOST CARRIER (cable or far-end port down)")
        elif cur.get("carrier"):
            _ST["said"].pop((name, f"nic:{nic}"), None)


def _scan() -> None:
    """Which servers the TossiANAF host can reach on its own networks (LAN sweep, WireGuard + Tailscale peers), one per
    SSH host key — for the portal's Servers tab, where the operator picks the ones TossiANAF manages."""
    t0 = time.time()
    _master("/api/v1/agents/servers/report", {"scan_started_at": t0})
    out = node_tools.node_exec(servers.scan_command(), timeout=120)
    res = servers.parse_scan(out) if "@@SELF" in out else {"error": out.strip()[-300:] or "no answer"}
    res["scanned_at"], res["took_s"] = time.time(), round(time.time() - t0, 1)
    _master("/api/v1/agents/servers/report", {"scan": res})
    config.log("SERVER", f"network scan: {len(res.get('servers') or [])} SSH server(s) reachable from the TossiANAF host"
                         + (f" — {res['error'][:120]}" if res.get("error") else ""))


def _self(now: float) -> None:
    """The server TossiANAF runs on, described like every managed one (run locally — no SSH): its discovery every
    DISCOVER_S, its NICs every cycle. It is a server in the operator's list, not a hub outside it."""
    if now - _ST["self_at"] >= DISCOVER_S:
        out = node_tools.node_exec("bash -c " + __import__("shlex").quote(servers.DISCOVER_SCRIPT), timeout=90)
        if "@@HOST" in out:
            _ST["self"], _ST["self_at"] = servers.parse_discovery(out), now
            _master("/api/v1/agents/servers/report", {"self_discovery": _ST["self"]})
    w = node_tools.node_exec("echo @@UP; " + servers.watch_script([]), timeout=15)
    if "@@UP" in w:
        nw = {"reachable": True, **servers.parse_watch(w), "at": now}
        name = (_ST["self"].get("host") or {}).get("hostname") or "tossi-anaf-host"
        _transitions(name, nw, _ST["self_watch"] or None)
        _ST["self_prev"] = (_ST["self_watch"] or {}).get("nics")
        _ST["self_watch"] = nw
        _master("/api/v1/agents/servers/report", {"self_watch": nw})


def _install(srv: dict, password: str, line: str) -> None:
    """Install TossiANAF's key on a server with the password the operator typed, once; report ok or why not. The password
    goes to the host command on stdin and is dropped with this call — never logged, never stored."""
    name = srv["name"]
    out = node_tools.node_exec(servers.install_key_command(srv, line), timeout=40, stdin=password + "\n")
    ok = "@@KEY-INSTALLED" in out
    err = "" if ok else servers.install_key_error(out, name, srv.get("user") or "")
    config.log("SERVER", f"key install on {name}: " + ("done — connecting" if ok else f"failed — {err}"))
    if ok:
        with _LOCK:
            _ST["disc"].pop(name, None)                  # discover it on the next cycle
    _master("/api/v1/agents/servers/report", {"install": {name: {"ok": ok, "error": err}}})


def _watched(srv: dict) -> dict[str, list[str]] | None:
    """{stack: its namespaces there} for the stacks the operator watches on this server that TossiANAF has agents for;
    None while that cannot be known yet (no discovery) — never a reason to take access away."""
    chosen = [s for s in srv.get("watch_stacks") or [] if fleet.stack_spec(s)]
    if not chosen:
        return {}
    d = (_ST["self"] if srv.get("self") else _ST["disc"].get(srv["name"])) or {}
    if not d or d.get("error"):
        return None
    found = {st["id"]: st["where"] for st in servers.stacks(d)}
    return {s: found[s] for s in chosen if found.get(s)}


def _foreign(srv: dict) -> bool:
    """Another server that runs its own TOSSI Agents (its discovery shows them): not this install's to manage."""
    return not srv.get("self") and servers.own_agents(_ST["disc"].get(srv["name"]))


def _on(srv: dict, script: str) -> str:
    """The TossiANAF-host command that runs `script` on the server: over SSH, or right here for the TossiANAF host itself."""
    return script if srv.get("self") else servers.ssh_command(srv, script)


def _reachable(srv: dict) -> bool:
    return bool(srv.get("self")) or bool((_ST["watch"].get(srv["name"]) or {}).get("reachable"))


def _access(srv: dict, stacks: dict[str, list[str]]) -> None:
    """Set up (or renew) TossiANAF's access to this server's cluster for the watched stacks: over SSH with the server's own
    admin kubectl, a ServiceAccount per role with the catalog's rules, a fresh token each; the kubeconfigs go to the
    master, which keeps them in Secrets for the bound agents. The tokens are never logged."""
    name = srv["name"]
    try:
        if not str(srv.get("address") or "").strip():
            # a kubeconfig without its API address reaches nothing, and holds for the token's whole life (live 2026-10-30:
            # right after an install the master did not know this host's address yet; every agent was blind to the core
            # for hours — no pod, no ConfigMap, the eUPF taken for a missing BESS)
            _say(name, "access", f"access to {name}'s cluster waits: its address is not known yet")
            _ST["access"][name] = {"at": 0.0, "sig": "", "srv": srv, "retry": time.time() + ADDRESS_RETRY_S}
            return
        roles = sorted({r for s in stacks for r in fleet.roles_for(s)} | {fleet.INFRA})
        out = node_tools.node_exec(_on(srv, fleet.bootstrap_script(roles)), timeout=90,
                                   stdin=fleet.rbac_manifest(stacks, (NS,)
                                                             if srv.get("self") else ()), local=True)
        res = fleet.parse_bootstrap(out)
        if res.get("error"):
            _say(name, "access", f"access to {name}'s cluster NOT set up: {res['error'][:200]}")
            _ST["access"][name] = {"at": 0.0, "sig": "", "srv": srv, "retry": time.time() + RETRY_S}
            return
        ns_of = {r: nss[0] for s, nss in stacks.items() for r in fleet.roles_for(s)}
        allns = sorted({ns for nss in stacks.values() for ns in nss})
        configs = {r: fleet.kubeconfig(name, srv["address"], res["port"], res["ca"], tok,
                                       ns_of.get(r) or (allns[0] if allns else "default"))
                   for r, tok in res["tokens"].items() if r in roles}
        reply = _master("/api/v1/agents/fleet/access", {"server": name, "stacks": stacks, "kubeconfigs": configs,
                                                        "expires_in": fleet.TOKEN_S})
        if not reply or not reply.get("ok"):
            _say(name, "access", f"access to {name}'s cluster set up there, but the master did not keep it: "
                                 f"{(reply or {}).get('failed') or 'no answer'}")
            _ST["access"][name] = {"at": 0.0, "sig": "", "srv": srv, "retry": time.time() + RETRY_S}
            return
        _ST["access"][name] = {"at": time.time(), "sig": json.dumps(stacks, sort_keys=True), "srv": srv, "retry": 0}
        _ST["said"].pop((name, "access"), None)
        config.log("SERVER", f"access to {name}'s cluster ready for {', '.join(roles)} ({', '.join(sorted(stacks))})")
    finally:
        _ST["access_busy"].discard(name)


def _revoke(name: str, srv: dict) -> None:
    """The operator stopped watching every stack there (or removed the server): what the access setup created goes."""
    try:
        out = node_tools.node_exec(_on(srv, fleet.revoke_script(foreign=not srv.get("self"))), timeout=60, local=True)
        ok = "@@REVOKED" in out
        config.log("SERVER", f"access to {name}'s cluster " + ("revoked" if ok else f"NOT revoked: {out[-160:]}"))
        if ok:
            _ST["access"].pop(name, None)
    finally:
        _ST["access_busy"].discard(name)


def _renew_blind(now: float) -> list[str]:
    """An agent that can no longer read its server's cluster says so (fact agent-senses, senses.py): that server's
    access is set up again now, not at its next renewal a day away (live 2026-10-30: 25 minutes of blind agents).
    At most once per server per BLIND_RENEW_S. -> the servers marked for renewal."""
    if now - _ST["blind_at"] < BLIND_CHECK_S:
        return []
    _ST["blind_at"] = now
    facts = (_master("/api/v1/agents/facts") or {}).get("facts") or {}
    marked = []
    for name in sorted(senses.blind_servers(facts)):
        a = _ST["access"].get(name)
        if not a or not a.get("at") or now - _ST["renewed"].get(name, 0.0) < BLIND_RENEW_S:
            continue                                  # never set up, already being redone, or renewed just now
        _ST["renewed"][name] = now
        a["at"] = 0.0                                 # not "fresh" any more: the loop below sets it up again
        marked.append(name)
        config.log("SERVER", f"an agent is blind on {name}'s cluster: its access is set up again now")
    return marked


def _access_cycle(srvs: list[dict], now: float) -> None:
    _renew_blind(now)
    srvs = srvs + ([_ST["self_rec"]] if (_ST["self_rec"] or {}).get("name") else [])   # the TossiANAF host's own stacks
    by = {s["name"]: s for s in srvs}
    for name, a in list(_ST["access"].items()):          # removed from the registry, or nothing watched any more
        srv = by.get(name)
        if name in _ST["access_busy"] or (srv is not None and _watched(srv) != {} and not _foreign(srv)):
            continue
        if not a.get("at") or (srv is not None and _foreign(srv)):
            # never set up, or the server runs its own TOSSI Agents: what is there is theirs, never revoked from here
            _ST["access"].pop(name, None)
        elif srv is None or _reachable(srv):             # removed (try with what we knew), or reachable and unwatched
            _ST["access_busy"].add(name)
            threading.Thread(target=_revoke, args=(name, srv or a["srv"]), daemon=True, name="access-revoke").start()
    for srv in srvs:
        name = srv["name"]
        if name in _ST["access_busy"] or not _reachable(srv):
            continue
        if _foreign(srv):
            _say(name, "access", f"{name} runs its own TOSSI Agents: they look after it; no access is set up from here")
            continue
        stacks = _watched(srv)
        a = _ST["access"].get(name) or {}
        if stacks is None and a.get("sig") and not a.get("at"):
            # an agent blind on this cluster cannot discover it either: renew with the stacks it had access for (live
            # 12-11: three's own infra agent stayed blind until a restart, its renewal waiting for a discovery it could not do)
            stacks = json.loads(a["sig"])
        if not stacks:
            continue
        fresh = a.get("at") and now - a["at"] < RENEW_S and a.get("sig") == json.dumps(stacks, sort_keys=True)
        if fresh or now < float(a.get("retry") or 0):
            continue
        _ST["access_busy"].add(name)
        threading.Thread(target=_access, args=(srv, stacks), daemon=True, name="access-setup").start()


def _cycle() -> None:
    now = time.time()
    _self(now)
    if now - _ST["reg_at"] >= REGISTRY_S:
        reg = _master("/api/v1/agents/servers/registry")
        if reg is not None:
            _ST["servers"], _ST["reg_at"] = reg.get("servers") or [], now
            _ST["self_rec"] = reg.get("self")
            for n in reg.get("rediscover") or []:
                _ST["disc"].pop(n, None)
                if n == "@self":                         # the operator asked to look at TossiANAF's own host again
                    _ST["self_at"] = 0.0
            by = {x["name"]: x for x in _ST["servers"]}
            for job in reg.get("install") or []:
                if job.get("name") in by and job.get("password") and job.get("line"):
                    threading.Thread(target=_install, args=(by[job["name"]], job["password"], job["line"]),
                                     daemon=True, name="key-install").start()
            _ST["scan_now"] = _ST["scan_now"] or bool(reg.get("scan"))
    if _ST["scan_now"] or now - _ST["scan_at"] >= SCAN_S:
        _ST["scan_now"], _ST["scan_at"] = False, now
        threading.Thread(target=_scan, daemon=True, name="server-scan").start()   # ~20 s: never blocks the watch
    if not _ST["pubkey"]:
        key = node_tools.node_exec(servers.ensure_key_command(), timeout=20)
        if key.startswith("ssh-ed25519"):
            _ST["pubkey"] = key.splitlines()[-1].strip()
            _master("/api/v1/agents/servers/report", {"pubkey": _ST["pubkey"]})
    srvs = list(_ST["servers"])
    if not srvs:
        _access_cycle([], now)                  # the last server removed: what TossiANAF set up there still goes
        return
    if not _ST["pubkey"]:
        key = node_tools.node_exec(servers.ensure_key_command(), timeout=20)
        if key.startswith("ssh-ed25519"):
            _ST["pubkey"] = key.splitlines()[-1].strip()
    addr_of = {s["name"]: s["address"] for s in srvs}
    live = {s["name"]: s["address"] for s in srvs if _connected(s)}    # links only to servers that ever answered

    def stale(n: str) -> bool:
        d = _ST["disc"].get(n) or {}
        late = now - float(d.get("discovered_at") or 0) >= DISCOVER_S
        return late or bool(d.get("error") and (_ST["watch"].get(n) or {}).get("reachable"))   # it just came up
    todo_disc = [s for s in srvs if stale(s["name"])]
    with ThreadPoolExecutor(max_workers=min(8, len(srvs) * 2)) as ex:
        w = {s["name"]: ex.submit(_watch, s, [a for n, a in live.items() if n != s["name"]]) for s in srvs}
        d = {s["name"]: ex.submit(_discover, s) for s in todo_disc}
        watch = {n: f.result() for n, f in w.items()}
        disc = {n: f.result() for n, f in d.items()}
    with _LOCK:
        for n, r in watch.items():
            _transitions(n, r, _ST["watch"].get(n))
            _ST["prev"][n] = (_ST["watch"].get(n) or {}).get("nics")
            _ST["watch"][n] = {**r, "at": now}
        _ST["disc"].update(disc)
        for n in list(_ST["watch"]):
            if n not in addr_of:                       # removed from the registry: forget it
                _ST["watch"].pop(n, None)
                _ST["disc"].pop(n, None)
    _master("/api/v1/agents/servers/report", {"pubkey": _ST["pubkey"], "discovery": disc, "watch": watch})
    _access_cycle(srvs, now)


def _loop() -> None:
    while True:
        try:
            _cycle()
        except Exception as e:  # noqa: BLE001 — one bad cycle never stops the watch
            config.log("SERVER", f"server watch cycle failed: {type(e).__name__}: {e}")
        time.sleep(WATCH_S)


def start() -> None:
    if not _ST["started"]:
        _ST["started"] = True
        threading.Thread(target=_loop, daemon=True, name="server-watch").start()


def facts() -> list[dict]:
    """The latest state of every registered server as facts (the watch keeps it fresh between cycles)."""
    start()
    out: list[dict] = []
    with _LOCK:
        me = _ST["self"]
        if me and _ST["self_watch"]:            # the TossiANAF server's own NICs: a cable here is a fault like anywhere
            name = (me.get("host") or {}).get("hostname") or "tossi-anaf-host"
            out += servers.nic_watch_facts(name, "tossi-anaf", me.get("nics") or {}, _ST["self_watch"].get("nics") or {},
                                           _ST["self_prev"], fact)
        srvs = {s["name"]: s for s in _ST["servers"]}
        peers = {s["address"]: s["name"] for s in _ST["servers"] if _connected(s)}
        for n, srv in srvs.items():
            site = srv.get("site") or ""
            w = _ST["watch"].get(n)
            if not _connected(srv) and not (w or {}).get("reachable"):
                continue                       # added, never answered yet: the tab shows it; perception has no fault
            if not w:
                out.append(fact(f"server:{n}", None, "infra", f"server {n} ({srv['address']}) not watched yet",
                                source="SSH from the central site", scope=f"server {n}", server=n, site=site))
                continue
            stale = time.time() - float(w.get("at") or 0) > max(60, 6 * WATCH_S)
            ok = None if stale else bool(w.get("reachable"))
            ev = (f"server {n} ({srv['address']}) reachable over SSH in {w.get('ssh_ms')} ms" if w.get("reachable") else
                  f"server {n} ({srv['address']}) is UNREACHABLE over SSH from the central site: {w.get('error', '')[:200]}")
            down = (_ST["down"].get(n) or {}) if ok is False else {}
            gone_s = time.time() - float(down.get("since") or time.time())
            if down and gone_s < REBOOT_GRACE_S:
                # unknown, not failed: no repair, no 'needs you' yet — the master shows it as a server restart
                ok = None
                ev = (f"server {n} ({srv['address']}) stopped answering {int(gone_s)} s ago (it answered at "
                      f"{time.strftime('%H:%M:%S', time.gmtime(down['last_up']))} UTC) — waiting up to "
                      f"{REBOOT_GRACE_S // 60} min for it to come back (a restart takes a few minutes); then its "
                      f"known-good stack is brought back")
            out.append(fact(f"server:{n}", ok, "infra", ev + (" (last watch is stale)" if stale else ""),
                            source="SSH from the central site", scope=f"server {n}", confidence="high", server=n,
                            site=site, **({"cause_measured": True} if ok is False else {}),
                            **({"down_since": down["since"]} if down else {})))
            if not w.get("reachable"):
                continue
            base = (_ST["disc"].get(n) or {}).get("nics") or {}
            out += servers.nic_watch_facts(n, site, base, w.get("nics") or {}, _ST["prev"].get(n), fact)
            out += servers.link_facts(n, site, w.get("pings") or {}, peers, fact)
    return out
