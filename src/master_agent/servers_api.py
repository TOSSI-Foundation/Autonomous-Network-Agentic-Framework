# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
servers_api.py — the master's registry of the servers TossiANAF manages (operator 2026-10-15: "add servers in the dashboard;
TossiANAF finds which workloads to watch there").

The operator adds / removes a server (name, address, SSH user, port, site) from the portal; the infra agent reads the
registry every cycle, reaches each server over SSH from the central site and reports back: TossiANAF's public key (the one
line the operator puts in the server's authorized_keys), what it discovered there (host, NICs, workloads by kind) and the
latest watch (reachable, NIC carrier, links to the other servers). The portal shows all of it, servers to workloads.
"""
from __future__ import annotations

import re
import threading
import time

from TossiANAF_core import servers
from TossiANAF_core.state import PersistentRecords

_LOCK = threading.Lock()
_REG: PersistentRecords | None = None
SELF_REDISCOVER = "@self"          # in the registry's rediscover list: the TossiANAF host itself
_SEEN: dict = {"pubkey": "", "discovery": {}, "watch": {}, "rediscover": set(), "scan": {}, "scan_now": False,
               "self_discovery": {}, "self_watch": {}, "scan_asked_at": 0.0, "scan_started_at": 0.0,
               "install": {}, "installing": {}, "down_since": {}}
SCAN_GIVE_UP_S = 300          # a scan asked for and not back by then is reported as failed, not "scanning" forever
INSTALL_TTL_S = 90            # a password not taken by the infra agent by then is dropped, unused
INSTALL_GIVE_UP_S = 120


def _lan_ips() -> list[str]:
    """The TossiANAF host's addresses its servers see it by: on its default-route LAN and on every LAN with machines on it
    (not its host-only bridges) — the from= of TossiANAF's key."""
    sc = _SEEN["scan"] or {}
    import ipaddress
    found = [a["ip"] for m in sc.get("servers") or [] for a in m.get("addresses") or []]
    out = []
    for n in sc.get("networks") or []:
        if n.get("kind") != "lan":
            continue
        net = ipaddress.ip_network(n["cidr"])
        if n.get("uplink") or any(ipaddress.ip_address(ip) in net for ip in found if servers.is_ip(ip)):
            out.append(n["ip"])
    return sorted(set(out))


def _key_line() -> str:
    return servers.authorized_line(_SEEN["pubkey"], _lan_ips()) if _SEEN["pubkey"] else ""


def _install_state(name: str) -> dict | None:
    """installing | ok | the error, of the last one-time key install with a password (never the password)."""
    st = _SEEN["installing"].get(name)
    if not st:
        return None
    if st["state"] == "installing" and time.time() - st["at"] > INSTALL_GIVE_UP_S:
        return {"state": "error", "error": "the infra agent did not answer — is it running?", "at": st["at"]}
    return {k: v for k, v in st.items() if k in ("state", "error", "at")}


# what the agents last saw, kept across a master restart: the LAN scan, this host's own discovery and each server's
# (live 2026-11-13/14: after every install the Servers page had no host and no available servers for minutes, until
# the first scan; the operator saw a page that looked broken). A newer report replaces it at once.
_KEPT: PersistentRecords | None = None
KEPT_KEYS = ("scan", "self_discovery", "discovery")


def _kept() -> PersistentRecords:
    global _KEPT
    if _KEPT is None:
        _KEPT = PersistentRecords("servers-seen")
        for k in KEPT_KEYS:
            if not _SEEN.get(k) and isinstance(_KEPT.get(k), dict):
                _SEEN[k] = dict(_KEPT[k])
    return _KEPT


def _keep(k: str) -> None:
    try:
        _kept()[k] = _SEEN[k]
    except Exception:  # noqa: BLE001 — a full disk never stops a report
        pass


def _offered(addrs: list[dict]) -> list[dict]:
    """Only the networks the tab offers (TOSSIANAF_SCAN_NETWORKS, default the LAN): a VPN-only machine is not listed."""
    kinds = set(servers.SCAN_NETWORKS.split(","))
    return [a for a in addrs or [] if a.get("kind") in kinds]


def _self_ips() -> set[str]:
    """The TossiANAF host's own addresses (its discovery and its scan)."""
    d = _SEEN["self_discovery"] or {}
    ips = {ip.split("/")[0] for x in (d.get("addrs") or {}).values() for ip in x}
    return ips | {n["ip"] for n in (_SEEN["scan"] or {}).get("networks") or [] if n.get("ip")}


def _is_self(rec: dict) -> bool:
    """A registered server that is the TossiANAF host itself (TossiANAF moved to a server it used to manage): never reached
    over SSH from itself; it is the 'TossiANAF host' entry."""
    return str(rec.get("address") or "") in _self_ips()


_SELF: PersistentRecords | None = None


def _self_rec() -> PersistentRecords:
    """The TossiANAF host's own choice of stacks to watch (it is not in the registry: TossiANAF never SSHes to itself)."""
    global _SELF
    if _SELF is None:
        _SELF = PersistentRecords("servers-self")
    return _SELF


def _self_addrs() -> list[str]:
    sc = _SEEN["scan"] or {}
    offered = [n["ip"] for n in _offered([{"ip": n["ip"], "kind": n["kind"]} for n in sc.get("networks") or []
                                          if n.get("ip")])]
    if offered:
        return offered
    # before the first scan: the host's own addresses on the networks the scan would offer, by the same rule (live
    # 2026-10-28: sorted, the Calico vxlan address 10.42.x came first and named the TossiANAF host for good)
    d = _SEEN["self_discovery"] or {}
    lan = sorted({ip.split("/")[0] for ifn, x in (d.get("addrs") or {}).items() if not servers._VIRTUAL.match(ifn)
                  for ip in x if servers.net_kind(ifn, ip.split("/")[0]) in servers.SCAN_NETWORKS.split(",")})
    return lan or sorted(_self_ips())


def _bound_name() -> str:
    """The name the agents watching the TossiANAF host's stacks are bound under (a binding to no registered server)."""
    from master_agent import supervisor
    names = {str(x.get("server") or "") for x in supervisor._bindings().values()} - set(_reg()) - {""}
    return next(iter(names)) if len(names) == 1 else ""


def self_name() -> str:
    """The TossiANAF host's id among the servers (from its address, like every server): '' until it is known. Once
    given, the name stays while that address is still the host's (live 2026-10-29: before the first scan the sorted
    addresses named it after its WireGuard address, after the scan after its LAN address — every master restart renamed
    the host twice, and each rename stopped and re-bound the agents watching its stacks)."""
    ips = _self_ips()
    kept = str((_self_rec().get("name") or {}).get("id") or "") or _bound_name()
    if kept and (not ips or any(servers.server_id(ip) == kept for ip in ips)):
        if ips and (_self_rec().get("name") or {}).get("id") != kept:
            _self_rec()["name"] = {"id": kept, "at": time.time()}
        return kept
    a = _self_addrs()
    if not a:
        return ""
    name = servers.server_id(a[0])
    if _SEEN["scan"]:                                    # named from the scan's networks: kept from now on
        _self_rec()["name"] = {"id": name, "at": time.time()}
    return name


def _self_address(name: str) -> str:
    """The host's address its name was made from ('' before its discovery)."""
    return next((ip for ip in sorted(_self_ips()) if servers.server_id(ip) == name), "") or \
        next(iter(_self_addrs()), "")


def fleet_view() -> tuple[dict, dict]:
    """(registry incl. the TossiANAF host, discovery) for the fleet supervisor (call under no lock)."""
    _kept()
    with _LOCK:
        reg = {n: dict(r) for n, r in _reg().items() if not _is_self(r)}
        disc = dict(_SEEN["discovery"])
        me, chosen = self_name(), (_self_rec().get("watch") or {}).get("watch_stacks")
        if me and chosen:
            reg[me] = {"address": _self_address(me), "user": "", "port": 22, "connected_at": 1.0,
                       "watch_stacks": chosen, "self": True}
            disc[me] = _SEEN["self_discovery"]
    return reg, disc


def _reg() -> PersistentRecords:
    global _REG
    if _REG is None:
        _REG = PersistentRecords("servers")
    return _REG


_HID: PersistentRecords | None = None


def _hidden() -> PersistentRecords:
    """Machines the operator marked 'not a server' (by host key, else by address): never offered again."""
    global _HID
    if _HID is None:
        _HID = PersistentRecords("servers-hidden")
    return _HID


def _label(name: str) -> str:
    """How the portal names a server: its address (host names are never shown)."""
    return str((_reg().get(name) or {}).get("address") or name)


def _no_names(host: dict | None) -> dict:
    return {k: v for k, v in (host or {}).items() if k != "hostname"}


def listing() -> dict:
    """What the portal shows: every server with its discovery (workloads by kind) and its latest watch."""
    from master_agent import supervisor
    fl = supervisor.snapshot()
    _kept()
    with _LOCK:
        out = []
        for name, rec in sorted(_reg().items()):
            if _is_self(rec):
                continue                             # the TossiANAF host: shown as tossi_anaf_server below
            d = _SEEN["discovery"].get(name) or {}
            w = _SEEN["watch"].get(name) or {}
            chosen = rec.get("watch_stacks")         # None: the operator has not chosen yet -> no workloads shown
            out.append({**rec, "name": name,
                        "host": _no_names(d.get("host")), "k8s": d.get("k8s"), "nics": d.get("nics") or {},
                        "stacks": servers.stacks(d) if d else [], "watch_stacks": chosen,
                        "workloads": servers.summary(d, only=chosen) if d and chosen is not None else {},
                        "discovered_at": d.get("discovered_at"),
                        "discovery_error": d.get("error"),
                        "connected": bool(rec.get("connected_at")), "key_install": _install_state(name),
                        "down_since": _SEEN["down_since"].get(name), "k8s_flavour": d.get("k8s_flavour") or {},
                        "reachable": w.get("reachable"), "watch_error": w.get("error"), "rtt_ms": w.get("ssh_ms"),
                        "watch_nics": w.get("nics") or {}, "links": w.get("pings") or {}, "watched_at": w.get("at"),
                        # §16: per watched stack, whether TossiANAF's agents care for it now (or why not yet)
                        "fleet": {k.split("/", 1)[1]: v for k, v in fl["status"].items() if k.split("/", 1)[0] == name},
                        "agents": sorted(a for a, s in fl["instances"].items() if s["server"] == name)})
        # every machine the TossiANAF host reaches on its own networks, marked when it is one TossiANAF manages
        sc = dict(_SEEN["scan"] or {})
        reg = {n: r for n, r in _reg().items()}
        # LAN machines are offered only when they look like servers (no personal computers, no network gear), and shown
        # by address: their host names never leave the master (operator 2026-10-16)
        found, not_shown, hid = [], {}, _hidden()
        for m in sc.get("servers") or []:
            ips = {a["ip"] for a in m.get("addresses") or []}
            names = {str(x).split(".")[0].lower() for x in m.get("names") or []}
            managed = next((n for n, r in reg.items() if r.get("address") in ips or n in names), None)
            shown = _offered(m.get("addresses"))
            if not (shown or managed):
                continue
            if not managed and not m.get("self"):
                why = ("hidden by you" if (m.get("key") and m["key"] in hid) or any(f"ip:{ip}" in hid for ip in ips)
                       else servers.not_a_server(m))
                if why:
                    not_shown[why] = not_shown.get(why, 0) + 1
                    continue
            addrs = shown or m.get("addresses") or []
            found.append({"key": m.get("key") or "", "self": bool(m.get("self")), "os": m.get("os") or "",
                          "addresses": addrs, "managed": managed, "name": addrs[0]["ip"] if addrs else "?"})
        # the server TossiANAF runs on: a server in the list (first), described like the managed ones
        d, w = _SEEN["self_discovery"] or {}, _SEEN["self_watch"] or {}
        me = None
        if d or sc.get("self"):
            host = d.get("host") or {}
            addrs = _offered([{"ip": n["ip"], "network": n["iface"], "kind": n["kind"], "rtt_ms": 0.0}
                              for n in sc.get("networks") or [] if n.get("ip")])
            name = addrs[0]["ip"] if addrs else "tossi-anaf-host"
            chosen = (_self_rec().get("watch") or {}).get("watch_stacks")
            sid = servers.server_id(name) if addrs else ""
            me = {"name": name, "self": True, "address": addrs[0]["ip"] if addrs else "", "user": "", "site": "",
                  "watch_stacks": chosen, "connected": True,
                  "fleet": {k.split("/", 1)[1]: v for k, v in fl["status"].items() if sid and k.split("/", 1)[0] == sid},
                  "agents": sorted(a for a, s in fl["instances"].items() if sid and s["server"] == sid),
                  "host": _no_names(host), "k8s": d.get("k8s"), "nics": d.get("nics") or {},
                  # TossiANAF's own pods, and only the stacks the operator chose here — like every managed server (2026-10-19:
                  # the host card counted one's own core though nobody ticked it)
                  "workloads": servers.summary(d, only=["tossi-anaf", *(chosen or [])]) if d else {},
                  "stacks": servers.stacks(d) if d else [],
                  "discovered_at": d.get("discovered_at"), "reachable": True, "rtt_ms": 0,
                  "watch_nics": w.get("nics") or {}, "links": {}, "watched_at": w.get("at"), "addresses": addrs}
        asked, done = _SEEN["scan_asked_at"], float(sc.get("scanned_at") or 0)
        waiting = bool(asked) and asked > done
        late = waiting and time.time() - asked > SCAN_GIVE_UP_S
        nets = [n for n in sc.get("networks") or [] if _offered([n])]
        return {"servers": out, "pubkey": _SEEN["pubkey"], "key_line": _key_line(), "tossi_anaf_server": me,
                "scan": {"networks": nets, "machines": found, "not_shown": not_shown,
                         "scanned_at": sc.get("scanned_at"), "took_s": sc.get("took_s"),
                         "error": "the scan did not come back — is the infra agent running?" if late else sc.get("error"),
                         "pending": waiting and not late, "asked_at": asked or None,
                         "started_at": _SEEN["scan_started_at"] if waiting and _SEEN["scan_started_at"] >= asked else None,
                         "offers": servers.SCAN_NETWORKS},
                "howto": ("Add this public key to ~/.ssh/authorized_keys of the SSH user on each server, then add the "
                          "server here. TossiANAF reaches it from the central site, finds its workloads and watches it.")}


def targets() -> dict:
    """Where a deploy can go (the deploy agent asks; read-only, no side effects): this host, and every server the
    operator added that the agents reach over SSH, with how to reach it (address, SSH user, port)."""
    with _LOCK:
        me = self_name() or "host"
        out = [{"name": me, "address": (_self_addrs() or [""])[0], "user": "", "port": 22, "host": True,
                "connected": True, "reachable": True}]
        for n, rec in sorted(_reg().items()):
            if _is_self(rec):
                continue
            w = _SEEN["watch"].get(n) or {}
            out.append({"name": n, "address": rec.get("address"), "user": rec.get("user"), "port": rec.get("port") or 22,
                        "host": False, "connected": bool(rec.get("connected_at")), "reachable": w.get("reachable")})
    return {"targets": out}


def registry() -> dict:
    """For the infra agent: the servers to reach, and which to rediscover now."""
    with _LOCK:
        redo = sorted(_SEEN["rediscover"])
        _SEEN["rediscover"].clear()
        scan, _SEEN["scan_now"] = _SEEN["scan_now"], False
        # no scan at all (a master just started, none kept): ask for one now, never wait for the infra agent's next
        # round (live 2026-11-14: its first scan after an install went to the master being replaced; the new one showed
        # no host and no servers on the LAN for up to 10 min). At most once a minute.
        if not scan and not (_SEEN["scan"] or {}).get("scanned_at") and time.time() - _SEEN.get("scan_auto_at", 0.0) > 60:
            scan, _SEEN["scan_auto_at"] = True, time.time()
        # a one-time key install: the password is handed over ONCE, to the agent token only, then forgotten here
        now = time.time()
        install = [{"name": n, "password": x["password"], "line": x["line"]}
                   for n, x in _SEEN["install"].items() if now - x["at"] <= INSTALL_TTL_S and n in _reg()]
        _SEEN["install"].clear()
        me = self_name()
        mine = (_self_rec().get("watch") or {}).get("watch_stacks") or []
        return {"servers": [{**rec, "name": n} for n, rec in sorted(_reg().items()) if not _is_self(rec)],
                "rediscover": redo, "scan": scan, "install": install,
                # the TossiANAF host's own watched stacks: their access is set up locally, never over SSH
                "self": {"name": me, "address": _self_address(me), "watch_stacks": mine, "self": True} if me else None}


def operator(body: dict) -> dict:
    """op add | remove | rediscover | scan | stacks, from the portal (operator token)."""
    op = str(body.get("op") or "")
    name = str(body.get("name") or "").strip().lower()
    if op == "scan":
        with _LOCK:
            _SEEN["scan_now"], _SEEN["scan_asked_at"] = True, time.time()
        return {"ok": True, "note": "scanning the LAN of TossiANAF's server — about ten seconds"}
    if op == "hide":                                # "not a server": never offered again
        key, addr = str(body.get("key") or "").strip(), str(body.get("address") or "").strip()
        if not (key or servers.is_ip(addr)):
            return {"ok": False, "error": "hide needs the machine's host key or its IP address"}
        with _LOCK:
            _hidden()[key or f"ip:{addr}"] = {"address": addr, "at": time.time()}
        return {"ok": True, "note": f"{addr or 'that machine'} is no longer offered as a server"}
    if op == "unhide":
        with _LOCK:
            n = len(_hidden())
            for k in list(_hidden()):
                del _hidden()[k]
        return {"ok": True, "note": f"{n} hidden machine(s) offered again if they look like servers"}
    if op == "rediscover" and body.get("self"):       # look again at what runs on TossiANAF's own host
        _SEEN["rediscover"].add(SELF_REDISCOVER)
        return {"ok": True, "note": "the TossiANAF host is looked at again within seconds"}
    if op == "stacks" and body.get("self"):           # the stacks TossiANAF watches on its own host
        ids = body.get("stacks")
        if not isinstance(ids, list) or not all(isinstance(i, str) and re.match(r"^[a-z0-9-]{1,32}$", i) for i in ids):
            return {"ok": False, "error": "stacks must be a list of stack ids"}
        with _LOCK:
            _self_rec()["watch"] = {"watch_stacks": sorted(set(ids)), "at": time.time(), "by": body.get("_by") or "operator"}
        names = ", ".join(servers.STACK_LABEL.get(i, i) for i in sorted(set(ids))) or "no stack"
        return {"ok": True, "server": self_name(), "note": f"TossiANAF watches {names} on its own host"}
    if op == "add" and not name:                    # servers are known by their address, not a host name
        name = servers.server_id(str(body.get("address") or ""))
    password = body.pop("password", None)           # used once for the key install, never stored or echoed
    if password is not None and (not isinstance(password, str) or not 0 < len(password) <= 256):
        return {"ok": False, "error": "the password must be 1-256 characters"}
    with _LOCK:
        if op == "add":
            rec = {"name": name, "address": str(body.get("address") or "").strip(),
                   "user": str(body.get("user") or "").strip(), "port": int(body.get("port") or 22),
                   "site": str(body.get("site") or "").strip()[:60]}
            bad = servers.validate(rec)
            if bad:
                return {"ok": False, "error": bad}
            rec.pop("name")
            _reg()[name] = {**rec, "added_at": time.time(), "added_by": body.get("_by") or "operator"}
            _SEEN["rediscover"].add(name)
            if password and _SEEN["pubkey"]:
                _queue_install(name, password)
                return {"ok": True, "server": name, "note": f"{rec['address']} added — installing TossiANAF's key on it now"}
            return {"ok": True, "server": name,
                    "note": f"{rec['address']} added — TossiANAF connects within seconds, or as soon as it comes online"}
        if name not in _reg():
            return {"ok": False, "error": "no such server"}
        if op == "remove":
            del _reg()[name]
            _SEEN["install"].pop(name, None)
            _SEEN["installing"].pop(name, None)
            _SEEN["discovery"].pop(name, None)
            _SEEN["watch"].pop(name, None)
            return {"ok": True, "server": name, "note": "removed — TossiANAF no longer reaches or watches it"}
        if op == "rediscover":
            _SEEN["rediscover"].add(name)
            return {"ok": True, "server": name, "note": "rediscovery on the infra agent's next cycle"}
        if op == "connect":                      # install TossiANAF's key on a server already in the list, with its password
            if not password:
                return {"ok": False, "error": "the server's SSH password is needed once to install TossiANAF's key"}
            if not _SEEN["pubkey"]:
                return {"ok": False, "error": "TossiANAF's key is not ready yet — is the infra agent running?"}
            _queue_install(name, password)
            return {"ok": True, "server": name, "note": f"installing TossiANAF's key on {_label(name)} — a few seconds"}
        if op == "stacks":                       # the stacks TossiANAF watches on this server; the rest is ignored
            ids = body.get("stacks")
            if not isinstance(ids, list) or not all(isinstance(i, str) and re.match(r"^[a-z0-9-]{1,32}$", i) for i in ids):
                return {"ok": False, "error": "stacks must be a list of stack ids"}
            _reg()[name] = {**_reg()[name], "watch_stacks": sorted(set(ids))}
            names = ", ".join(servers.STACK_LABEL.get(i, i) for i in sorted(set(ids))) or "no stack"
            return {"ok": True, "server": name, "note": f"TossiANAF watches {names} on {_label(name)} — everything else there is ignored"}
    return {"ok": False, "error": "op must be add, remove, rediscover, scan, connect, stacks, hide or unhide"}


def deployed(body: dict) -> dict:
    """The deploy agent reports a stack it deployed on a server (or removed): the master then watches it there (the fleet
    binds that stack's agents), or stops watching it. Adds or removes that one stack; the operator's other choices stay."""
    name, stack, on = str(body.get("server") or "").strip().lower(), str(body.get("stack") or ""), bool(body.get("deployed"))
    if not re.match(r"^[a-z0-9-]{1,32}$", stack):
        return {"ok": False, "error": "stack must be a stack id"}
    with _LOCK:
        if body.get("self") or name in ("", "host", self_name()):        # "host": the deploy agent's word for it
            rec = _self_rec().get("watch") or {}
            ids = set(rec.get("watch_stacks") or [])
            ids = ids | {stack} if on else ids - {stack}
            _self_rec()["watch"] = {"watch_stacks": sorted(ids), "at": time.time(), "by": "deploy-agent"}
            return {"ok": True, "server": self_name(), "watch_stacks": sorted(ids)}
        if name not in _reg():
            return {"ok": False, "error": f"{name} is not a server TossiANAF reaches (add it on the Servers page)"}
        ids = set(_reg()[name].get("watch_stacks") or [])
        ids = ids | {stack} if on else ids - {stack}
        _reg()[name] = {**_reg()[name], "watch_stacks": sorted(ids)}
        return {"ok": True, "server": name, "watch_stacks": sorted(ids)}


def _queue_install(name: str, password: str) -> None:
    """(under _LOCK) hand the password to the infra agent's next registry read, in memory only."""
    _SEEN["install"][name] = {"password": password, "line": _key_line(), "at": time.time()}
    _SEEN["installing"][name] = {"state": "installing", "at": time.time()}


def report(body: dict) -> dict:
    """From the infra agent (agent token): its public key, discoveries and watch results."""
    with _LOCK:
        if body.get("pubkey"):
            _SEEN["pubkey"] = str(body["pubkey"]).strip()[:600]
        _kept()
        if isinstance(body.get("scan"), dict):
            _SEEN["scan"] = body["scan"]
            _keep("scan")
        if body.get("scan_started_at"):
            _SEEN["scan_started_at"] = float(body["scan_started_at"])
        for name, r in (body.get("install") or {}).items():
            if name in _reg() and isinstance(r, dict):
                _SEEN["installing"][name] = {"state": "ok" if r.get("ok") else "error",
                                             "error": str(r.get("error") or "")[:200], "at": time.time()}
        if isinstance(body.get("self_discovery"), dict):
            _SEEN["self_discovery"] = body["self_discovery"]
            _keep("self_discovery")
        if isinstance(body.get("self_watch"), dict):
            _SEEN["self_watch"] = body["self_watch"]
        for name, d in (body.get("discovery") or {}).items():
            if name in _reg():
                _SEEN["discovery"][name] = d
        if body.get("discovery"):
            _keep("discovery")
        for name, w in (body.get("watch") or {}).items():
            if name in _reg():
                _SEEN["watch"][name] = {**w, "at": time.time()}
                if w.get("reachable"):
                    _SEEN["down_since"].pop(name, None)
                elif _reg()[name].get("connected_at"):
                    _SEEN["down_since"].setdefault(name, time.time())     # when TossiANAF lost it
                if w.get("reachable") and not _reg()[name].get("connected_at"):
                    _reg()[name] = {**_reg()[name], "connected_at": time.time()}     # first contact: watched from now
    return {"ok": True}
