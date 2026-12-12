# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
datapath.py — deterministic, READ-ONLY user-plane path tracer + host-side datapath invariants.

Why this exists: localising WHERE a packet dies is mechanical — it must not be left to an LLM. This
module follows one live session's packets hop by hop and names the FIRST failing hop and the agent that
OWNS it; the LLM then only reasons about WHY. Every result is a typed fact (model.fact): tri-state,
scoped, sourced, owned.

Two lessons are built in (2026-09-24, UE had 5G but no internet):
  * the host's pinned neighbour entry for the UPF N3 pointed at a stale MAC (host-neighbor-* invariant);
  * the UPF pod's macvlans hung off eno1 while the host's access/core macvlans (gNB route, neighbour
    pins, NAT) hung off enp24s0f0, so GTP-U never reached the pod. The old tracer "proved" ingress from
    the BESS access-port RX counter — which was counting eno1 LAN broadcast noise. Hence: ingress is now
    a TEID-filtered capture INSIDE the UPF pod's network namespace, and the L2 adjacency (same parent
    NIC, bridge-mode macvlans) is an invariant checked every cycle with zero traffic.

Everything here is read-only: `ip ... show`, `iptables -S/-L`, `sysctl -n`, bounded `tcpdump`, and
`bessctl show ...` (never anything on remediation._DATAPATH_CRASHERS). Host commands run on the node
via nsenter (node_tools.node_exec), so only the privileged infra-agent can execute them; other agents
consume the published result (see publish()/fetch_published()).
"""
from __future__ import annotations

import ipaddress
import json
from collections import Counter
import os
import re
import time

from TossiANAF_core import config, node_tools, tools
from TossiANAF_core.model import fact
from TossiANAF_core.names import CP_AGENT, NS, TAG

TRACE_WINDOW_S = int(os.getenv("DATAPATH_TRACE_WINDOW_S", "12"))   # a UE may send only every few seconds
TRACE_MIN_FRAMES = int(os.getenv("DATAPATH_TRACE_MIN_FRAMES", "3"))  # fewer session frames on the wire: no verdict
TRACE_MAX_AGE_S = int(os.getenv("DATAPATH_TRACE_MAX_AGE_S", "150"))
INVARIANT_CACHE_S = int(os.getenv("DATAPATH_INVARIANT_CACHE_S", "20"))
UPF_RESTART_WAIT_S = int(os.getenv("DATAPATH_UPF_RESTART_WAIT_S", "240"))
STATUS_API_URL = os.getenv("STATUS_API_URL", f"http://master-agent.{NS}:8090").rstrip("/")
GTPU_PORT = 2152


# --------------------------------------------------------------------------- helpers
def _node(cmd: str, timeout: int = 25, stdin: str | None = None) -> str:
    return node_tools.node_exec(cmd, timeout=timeout, stdin=stdin)


def _jload(txt: str, default):
    try:
        return json.loads(txt)
    except Exception:  # noqa: BLE001
        return default


def _upf_pod() -> str | None:
    return tools.pod_with_container("bessd", "upf") or tools.pod_with_container("pfcp-agent", "upf")


def upf_type() -> str:
    """The user plane the deploy agent put in (its record): 'bess' or 'eupf'; a core deployed some other way: BESS."""
    return str(deploy_record().get("upf_type") or "bess")


def _pod(pod: str, container: str, cmd: list[str]) -> str:
    return tools._pod_exec("upf", cmd, container=container, pod=pod)


def _failed(out: str) -> bool:
    return any(t in out for t in ("[stderr]", "[tool-error]", "[node-exec-error]"))


# --------------------------------------------------------------------------- UPF identity
def upf_facts() -> dict:
    """The UPF's REAL N3/N6 identity, read from the running pod — never assumed from config files or
    earlier pins (that is what went stale): per interface its IP, MAC, the host ifindex of its parent
    (macvlan link_index) and mode, plus the NAD that attached it."""
    if upf_type() == "eupf":
        return _eupf_identity()
    pod = _upf_pod()
    if not pod:
        return {"error": "no UPF datapath pod (bessd/pfcp-agent) found"}
    conf = _jload(_pod(pod, "pfcp-agent", ["cat", "/tmp/conf/upf.jsonc"]), {})
    f = {"pod": pod, "gtppsc": conf.get("gtppsc"), "mode": conf.get("mode"),
         "dnn": (conf.get("cpiface") or {}).get("dnn"),
         "ue_pool": (conf.get("cpiface") or {}).get("ue_ip_pool")}
    status = _jload((_jload(tools._kubectl(["get", "pod", pod, "-o", "json"]), {}).get("metadata", {})
                     .get("annotations", {}).get("k8s.v1.cni.cncf.io/network-status", "[]")), [])
    nads = {n.get("interface"): n.get("name") for n in status if n.get("interface")}
    for role, key in (("n3", "access"), ("n6", "core")):
        ifname = (conf.get(key) or {}).get("ifname", key)
        info = (_jload(_pod(pod, "bessd", ["ip", "-j", "-d", "-4", "addr", "show", "dev", ifname]), [])
                or [{}])[0]
        ai = (info.get("addr_info") or [{}])[0]
        li = info.get("linkinfo") or {}
        mac = (info.get("address") or "").lower()
        f.update({f"{role}_ifname": ifname, f"{role}_ip": ai.get("local"), f"{role}_prefix": ai.get("prefixlen"),
                  f"{role}_mac": mac if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac) else None,
                  f"{role}_kind": li.get("info_kind"), f"{role}_mode": (li.get("info_data") or {}).get("mode"),
                  f"{role}_parent_index": info.get("link_index"), f"{role}_nad": nads.get(ifname)})
    return f


def _live_ue_ips() -> list[str]:
    """The addresses UEs HOLD now: the SMF's active sessions as the CP agent perceives them (fresh only)."""
    import urllib.request
    try:
        with urllib.request.urlopen(f"{STATUS_API_URL}/api/v1/agents/facts", timeout=5) as r:
            rec = (json.loads(r.read()).get("facts") or {}).get(CP_AGENT) or {}
    except Exception:  # noqa: BLE001
        return []
    if time.time() - float(rec.get("ts") or 0) > 180:
        return []
    f = next((x for x in rec.get("facts") or [] if x.get("id") == "smf-sessions"), {})
    ips = f.get("ue_ips") or []
    return [str(i) for i in ips if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", str(i))] if isinstance(ips, list) else []


def _route_get(ip: str) -> dict:
    r = _jload(_node(f"ip -j route get {ip}"), [])
    return r[0] if r else {}


def _neigh(ip: str) -> list[dict]:
    return _jload(_node(f"ip -j neigh show to {ip}"), [])


def vfs_by_mac(ip_link_json: str) -> dict[str, dict]:
    """Every SR-IOV VF on this host by its MAC: {mac: {pf, vf, link_state, pf_carrier}} (`ip -j link show`)."""
    out: dict[str, dict] = {}
    for link in _jload(ip_link_json, []) or []:
        if not isinstance(link, dict):
            continue
        carrier = "NO-CARRIER" not in (link.get("flags") or []) and link.get("operstate") != "DOWN"
        for v in link.get("vfinfo_list") or []:
            mac = str(v.get("address") or v.get("mac") or "").lower()
            if mac and mac != "00:00:00:00:00:00":
                out[mac] = {"pf": link.get("ifname"), "vf": v.get("vf"), "link_state": v.get("link_state") or "auto",
                            "pf_carrier": carrier}
    return out


def vf_link_fact(role: str, ip: str, vf: dict) -> dict:
    """A UPF port that is a VF, by its link: a VF that follows its port's link (link-state auto) is down while the port
    has no carrier, and the NIC drops its traffic — also to and from this host's own addresses on the port (live 12-11,
    three: after a power cut the UPF's VFs on enp175s0f0, a port with no cable, reported Link DOWN in BESS; routes and
    neighbours read ok, the UE had no data). link-state enable keeps the VF up: the host and the UPF talk through the
    NIC's internal switch whatever the cable does."""
    pf, n, state = vf["pf"], vf["vf"], vf["link_state"]
    scope = f"UPF {role} port: VF {n} of {pf}"
    if vf["pf_carrier"] or state == "enable":
        return fact(f"host-upf-vf-link-{role}", True, "infra",
                    f"UPF {role} {ip} is VF {n} of {pf} (link-state {state}); "
                    + ("the port has a link" if vf["pf_carrier"] else "the VF is kept up without a cable"),
                    source=f"ip -j link show {pf} (vfinfo)", scope=scope, confidence="high")
    return fact(f"host-upf-vf-link-{role}", False, "infra",
                f"UPF {role} {ip} is VF {n} of {pf}, set to follow the port's link (link-state {state}); {pf} has NO "
                f"CARRIER, so the VF is down and the NIC drops its traffic — to and from this host's own addresses on "
                f"{pf} too. Keeping the VF up (link-state enable) lets the host and the UPF talk through the NIC's "
                f"internal switch without a cable", source=f"ip -j link show {pf} (vfinfo, flags)", scope=scope,
                confidence="high", cause_measured=True, datapath=True, fix="fix-upf-vf-link", pf=pf, vf=n)


def nic_link_fact(dev: str, role: str, ip: str, carrier: str) -> dict | None:
    """The host NIC the UPF's N3/N6 traffic crosses, by its carrier: no link = nothing reaches the UPF there, whatever
    the routes and neighbour entries say (live 12-11, three: after a power cut enp175s0f0 had NO-CARRIER, its VFs (the
    UPF's ports, link-state auto) went down with it; every route and pinned neighbour read 'ok', the UE had no data and
    no fact named the dead port — the NIC watch skipped it as 'never used', it was rediscovered after the cut).
    None = the carrier cannot be read."""
    c = (carrier or "").strip()
    if c not in ("0", "1"):
        return None
    if c == "1":
        return fact(f"host:nic-link:{dev}", True, "infra", f"host NIC {dev} (UPF {role} {ip}) has a link (carrier up)",
                    source=f"/sys/class/net/{dev}/carrier", scope=f"host NIC {dev}", confidence="high")
    return fact(f"host:nic-link:{dev}", False, "infra",
                f"host NIC {dev}, the path to the UPF's {role} {ip}, has NO CARRIER (no physical link): nothing reaches "
                f"the UPF there and the UPF's ports on it (VFs that follow the port's link) are down too — a cable, the "
                f"switch port or the device at the other end is down; no software change on this host brings the link "
                f"back", source=f"/sys/class/net/{dev}/carrier", scope=f"host NIC {dev}", confidence="high",
                cause_measured=True, physical=True, nic=dev)


# --------------------------------------------------------------------------- invariants
_inv_cache: dict = {"ts": 0.0, "val": None}


def check_invariants(f: dict | None = None, fresh: bool = False) -> list[dict]:
    """Host-side conditions the user plane depends on, as facts with an OWNER and a FIX. Cached for
    INVARIANT_CACHE_S so the KPIs + probe of one cycle share one read; fixers pass fresh=True."""
    if not fresh and _inv_cache["val"] is not None and time.time() - _inv_cache["ts"] <= INVARIANT_CACHE_S:
        return _inv_cache["val"]
    out = _check_invariants(f or upf_facts())
    _inv_cache.update(ts=time.time(), val=out)
    return out


def _subnet_owner(ip: str | None, prefix: int | None, addrs: list) -> tuple[str | None, str | None]:
    """The host interface (and its address) that holds an address in the UPF's subnet — where the host
    MUST reach the UPF on-link. Independent of the route table, which an operator/agent can break."""
    if not ip or prefix is None:
        return None, None
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    for a in addrs:
        for ai in a.get("addr_info") or []:
            if ai.get("family", "inet") == "inet" and _in_pool(net, ai.get("local")) and ai.get("local") != ip:
                return a.get("ifname"), ai.get("local")
    return None, None


def _subnet_owners(ip: str | None, prefix: int | None, addrs: list) -> list[tuple[str, str]]:
    """EVERY host interface (with its address) holding an address in the UPF's subnet — more than one compete:
    the kernel routes through one of them, whichever it is (live 2026-10-29: a stray 192.168.252.1 on a VF beside
    the access macvlan took the N3 route)."""
    if not ip or prefix is None:
        return []
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return [(a.get("ifname"), ai.get("local")) for a in addrs for ai in a.get("addr_info") or []
            if ai.get("family", "inet") == "inet" and _in_pool(net, ai.get("local")) and ai.get("local") != ip]


def _macvlan_on(links: dict, ifname: str | None) -> str | None:
    """The parent NIC of a bridge-mode macvlan, None for anything else."""
    li = (links.get(ifname) or {}).get("linkinfo") or {}
    if li.get("info_kind") == "macvlan" and (li.get("info_data") or {}).get("mode") == "bridge":
        return (links.get(ifname) or {}).get("link")
    return None


_DECLARED: dict = {"t": 0.0, "v": {}}


def _declared_masters(nads: set) -> dict:
    """The parent NIC each UPF attachment was DEPLOYED with, from its Helm release's manifest — the deploy's desired
    state, never the live object, which an agent or an operator may have changed (live 2026-10-29: an agent repair
    moved the UPF's N3 off the deployed NIC and was killed before it could verify). {} when not Helm-managed."""
    if time.time() - _DECLARED["t"] < 60 and set(_DECLARED["v"]) >= set(nads):
        return _DECLARED["v"]
    import shlex
    try:
        import yaml
    except ImportError:
        return {}
    out = {}
    for nad in nads:
        ns, name = nad.split("/", 1) if "/" in nad else (NS, nad)
        meta = (_jload(_hk(["-n", ns, "get", "network-attachment-definitions", name, "-o", "json"]), {})
                .get("metadata") or {})
        rel = (meta.get("annotations") or {}).get("meta.helm.sh/release-name")
        if not rel:
            continue
        man = _node(f"{node_tools.HELM_SH} get manifest {shlex.quote(rel)} -n {shlex.quote(ns)}", timeout=40)
        try:
            for doc in yaml.safe_load_all(man):
                if (isinstance(doc, dict) and doc.get("kind") == "NetworkAttachmentDefinition"
                        and (doc.get("metadata") or {}).get("name") == name):
                    out[nad] = (_jload((doc.get("spec") or {}).get("config", ""), {}) or {}).get("master")
        except Exception:  # noqa: BLE001 — not readable: no declared state, nothing restored
            continue
    _DECLARED.update(t=time.time(), v=out)
    return out


def _adjacency(f: dict, role: str, links: dict, dev: str | None = None) -> dict | None:
    """The host reaches the UPF's address through a macvlan that must share the pod macvlan's PARENT NIC,
    both in bridge mode — sibling macvlans only hand frames to each other on the same parent. Checked
    from live link state with zero traffic. Not applicable (None) to non-macvlan attachments (DPDK VFs)."""
    ip, ifn = f.get(f"{role}_ip"), f.get(f"{role}_ifname")
    if f.get(f"{role}_kind") != "macvlan":
        return None
    by_idx = {l.get("ifindex"): l for l in links.values()}
    pod_parent = (by_idx.get(f.get(f"{role}_parent_index")) or {}).get("ifname")
    hl = links.get(dev) or {}
    hli = hl.get("linkinfo") or {}
    host_kind, host_mode = hli.get("info_kind"), (hli.get("info_data") or {}).get("mode")
    host_parent = hl.get("link") if host_kind == "macvlan" else dev
    pod_mode = f.get(f"{role}_mode")
    scope = f"UPF pod {ifn} {ip} vs host subnet interface {dev}"
    nad = f.get(f"{role}_nad")
    declared = _declared_masters({nad}).get(nad) if nad else None
    extra = {"nad": nad, "pod": f.get("pod"), "pod_parent": pod_parent, "declared_parent": declared,
             "target_parent": host_parent, "route_dev": dev}
    if not (pod_parent and dev and hl):
        return fact(f"l2-adjacency-{role}", None, "infra",
                    f"cannot resolve pod parent (ifindex {f.get(f'{role}_parent_index')}) or the host interface "
                    f"holding the UPF {role} subnet ({dev})", source="host ip link + pod ip -d addr", scope=scope,
                    **extra)
    if declared and pod_parent and declared != pod_parent:
        ok, why = False, (f"UPF pod {ifn} is a macvlan on {pod_parent}, but its attachment {extra['nad']} was deployed on "
                          f"{declared} (Helm release manifest): the live attachment drifted from the deployed one")
    elif host_kind != "macvlan":
        ok, why = False, (f"the host's UPF {role} subnet is on {dev}, which is not a macvlan — a macvlan child "
                          f"(the pod's, parent {pod_parent}) can never exchange frames with its own parent")
    elif pod_parent != host_parent:
        ok, why = False, (f"UPF pod {ifn} is a macvlan on {pod_parent} (NAD {extra['nad']}) but the host's "
                          f"{ip} subnet is on {dev}, a macvlan on {host_parent} — different NICs, so frames the "
                          f"host sends to the UPF leave on {host_parent}'s wire and never arrive")
    elif not (host_mode == pod_mode == "bridge"):
        ok, why = False, (f"both on {pod_parent} but modes host={host_mode} pod={pod_mode} "
                          f"(sibling delivery needs bridge mode on both)")
    else:
        ok, why = True, f"UPF pod {ifn} and host {dev} are bridge-mode macvlans on the same NIC {pod_parent}"
    return fact(f"l2-adjacency-{role}", ok, "infra", why, source="host ip -d link + pod ip -d addr",
                scope=scope, fix="fix-upf-l2-adjacency", **extra)


def _check_invariants(f: dict) -> list[dict]:
    if f.get("error"):
        return [fact("upf-facts", None, "upf", f["error"], source="kubectl")]
    out: list[dict] = []
    links = {l.get("ifname"): l for l in _jload(_node("ip -j -d link show"), [])}
    addrs = _jload(_node("ip -j -4 addr show"), [])
    owner = {r: _subnet_owner(f.get(f"{r}_ip"), f.get(f"{r}_prefix"), addrs) for r in ("n3", "n6")}
    # the host must reach each UPF address ON-LINK through the interface that owns that subnet. A deleted
    # connected route silently sends GTP-U/N6 to the default gateway (seen: an LLM action deleted them).
    for role in ("n3", "n6"):
        ip, (dev, hip) = f.get(f"{role}_ip"), owner[role]
        if not ip:
            continue
        net = str(ipaddress.ip_network(f"{ip}/{f.get(f'{role}_prefix')}", strict=False))
        rt = _route_get(ip)
        if not dev:
            out.append(fact(f"host-upf-route-{role}", False, "infra",
                            f"no host interface holds an address in the UPF {role} subnet {net} — the host has no "
                            f"L2 path to the UPF (host access/core macvlan missing)", source="host ip addr",
                            scope=net))
            continue
        ok = rt.get("dev") == dev and not rt.get("gateway")
        flags = (links.get(dev) or {}).get("flags")
        down = flags is not None and "UP" not in flags            # only what the kernel says; unread = not down
        out.append(fact(f"host-upf-route-{role}", ok, "infra",
                        (f"host interface {dev} (the host's side of the UPF {role} network, {hip}) is DOWN — the kernel "
                         f"dropped every route over it: the host reaches UPF {role} {ip} via "
                         f"{rt.get('gateway') or 'on-link'} dev {rt.get('dev')}, so the UE traffic it carries is lost")
                        if down else
                        f"host routes UPF {role} {ip} via {rt.get('gateway') or 'on-link'} dev {rt.get('dev')}; "
                        f"its {net} address {hip} is on {dev}" + ("" if ok else " — connected route missing"),
                        source="host ip route get + ip addr + ip link", scope=f"{net} dev {dev}",
                        fix="fix-upf-subnet-route", subnet=net, dev=dev, host_ip=hip, link_down=down,
                        **({"cause_measured": True} if not ok else {})))
    default_dev = _route_get("8.8.8.8").get("dev")
    for role in ("n3", "n6"):
        owners = _subnet_owners(f.get(f"{role}_ip"), f.get(f"{role}_prefix"), addrs)
        nad = f.get(f"{role}_nad")
        declared = _declared_masters({nad}).get(nad) if nad and f.get(f"{role}_kind") == "macvlan" else None
        by_idx = {l.get("ifindex"): l for l in links.values()}
        pod_parent = (by_idx.get(f.get(f"{role}_parent_index")) or {}).get("ifname")
        want = declared or pod_parent
        keep = next((o for o in owners if _macvlan_on(links, o[0]) == want), None)
        adj = _adjacency(f, role, links, (keep or owner[role])[0])
        if adj:
            out.append(adj)
        if len(owners) > 1 and f.get(f"{role}_kind") == "macvlan":
            rt = _route_get(f.get(f"{role}_ip") or "")
            drop = [o for o in owners if o != keep and o[0] != default_dev] if keep else []
            desc = ", ".join(f"{o[0]} {o[1]} ({'macvlan on ' + str(_macvlan_on(links, o[0])) if _macvlan_on(links, o[0]) else 'not a macvlan'})"
                             for o in owners)
            out.append(fact(f"host-subnet-shared-{role}", False, "infra",
                            f"{len(owners)} host interfaces hold an address in the UPF {role} subnet: {desc}; the kernel "
                            f"reaches UPF {role} {f.get(f'{role}_ip')} via {rt.get('dev')}"
                            + (f"; only {keep[0]} shares the UPF's deployed NIC {want} — the others compete for the "
                               f"route" if keep else f"; none is a bridge-mode macvlan on the UPF's NIC {want}"),
                            source="host ip -4 addr + ip -d link + ip route get", scope=f"UPF {role} subnet",
                            fix="fix-upf-l2-adjacency", keep=keep, drop=drop, prefix=f.get(f"{role}_prefix"),
                            cause_measured=True))
    # the host must reach the UPF's N3 and N6 addresses at the UPF's REAL MAC. BESS does not answer ARP,
    # so these are pinned — and a pin goes stale every time the UPF pod gets a new MAC.
    linked: set[str] = set()
    for role in ("n3", "n6"):
        ip, mac = f.get(f"{role}_ip"), f.get(f"{role}_mac")
        if not ip or not mac:
            out.append(fact(f"host-neighbor-{role}", None, "upf",
                            f"UPF {role} interface has no IP/MAC ({ip}/{mac})", source="pod ip -d addr"))
            continue
        dev = owner[role][0] or _route_get(ip).get("dev")
        vf = vfs_by_mac(_node("ip -j link show")).get(mac.lower())
        if vf:
            out.append(vf_link_fact(role, ip, vf))
        elif dev and dev not in linked:
            linked.add(dev)
            link = nic_link_fact(dev, role, ip, _node(f"cat /sys/class/net/{dev}/carrier"))
            if link:
                out.append(link)
        neigh = _neigh(ip)
        stray = [n for n in neigh if n.get("dev") != dev]
        good = [n for n in neigh if n.get("dev") == dev and (n.get("lladdr") or "").lower() == mac
                and not {"FAILED", "INCOMPLETE"} & set(n.get("state") or [])]
        desc = "; ".join(f"{n.get('dev')}:{n.get('lladdr', '-')}({','.join(n.get('state') or [])})"
                         for n in neigh) or "no entry"
        if f.get("answers_arp"):
            # the UPF answers ARP itself: no entry yet is fine. An entry holding ANOTHER MAC is wrong — a pin left by an
            # earlier UPF, or another device on this L2 network answering for the UPF's address — and the fix pins the
            # CURRENT MAC: a pin is what keeps that other device out (live 2026-10-30: a UPF on another LAN server
            # also had 192.168.250.3; its ARP requests kept moving the host's entry to it, the phone's downlink with it)
            wrong = [n for n in neigh if (n.get("lladdr") or "").lower() not in ("", mac)]
            foreign = sorted({(n.get("lladdr") or "").lower() for n in wrong
                              if "PERMANENT" not in (n.get("state") or [])})
            out.append(fact(f"host-neighbor-{role}", not wrong, "infra",
                            f"UPF {role} {ip} is reached on {dev}; host neighbour entries: {desc}; UPF's actual {role} "
                            f"MAC is {mac}"
                            + ((f" — {', '.join(foreign)} answered ARP for {ip}: another device on this L2 network "
                                f"holds the UPF's address, frames for the UPF go to it" if foreign else
                                f" — the entry holds another MAC: frames go to a NIC that is not the UPF")
                               if wrong else " (resolved by ARP)"),
                            source="host ip neigh + UPF pod ip link", scope=f"{ip} dev {dev}", fix="fix-upf-neighbor",
                            route_dev=dev, upf_ip=ip, upf_mac=mac, foreign_macs=foreign,
                            stray_entries=[n.get("dev") for n in neigh if n.get("dev") != dev], cause_measured=True))
            continue
        out.append(fact(f"host-neighbor-{role}", bool(good), "infra",
                        f"UPF {role} {ip} is reached on {dev}; host neighbour entries: {desc}; "
                        f"UPF's actual {role} MAC is {mac}", source="host ip neigh", scope=f"{ip} dev {dev}",
                        fix="fix-upf-neighbor", route_dev=dev, upf_ip=ip, upf_mac=mac,
                        stray_entries=[n.get("dev") for n in stray]))
    # downlink: host must route the UE pool back into the UPF's N6 (core) address
    pool, core_ip = f.get("ue_pool"), f.get("n6_ip")
    if pool and core_ip:
        rts = _jload(_node(f"ip -j route show {pool}"), [])
        out.append(fact("host-ue-pool-route", any(r.get("gateway") == core_ip for r in rts), "infra",
                        f"route {pool} -> {[(r.get('gateway'), r.get('dev')) for r in rts] or 'none'} "
                        f"(expected via UPF N6 {core_ip})", source="host ip route", scope=pool,
                        fix="fix-ue-pool-route"))
        wan = _route_get("8.8.8.8").get("dev")
        nat = _node("iptables -t nat -S POSTROUTING")
        ok = bool(re.search(rf"-s {re.escape(pool)}\b.*-j MASQUERADE", nat))
        out.append(fact("host-ue-pool-nat", ok, "infra",
                        f"MASQUERADE for {pool} {'present' if ok else 'MISSING'} (internet egress dev {wan})",
                        source="host iptables -t nat -S", scope=f"POSTROUTING -s {pool}",
                        fix="fix-ue-pool-nat", wan_dev=wan))
    # every LIVE UE address (the SMF's active sessions), not only the configured pool: a UE given an address outside
    # the pool has no host route / NAT back, while the pool checks above read "ok" (live 2026-09-30: UE 192.168.140.36,
    # pool 192.168.100.0/24 — uplink left the UPF, 0 packets came back, and no fact said so)
    live = _live_ue_ips()
    cp = _cp_view() if core_ip else {}
    pools = cp.get("pools") or {}
    nets = []
    if core_ip and (live or pools):
        rules = _node("iptables -t nat -S POSTROUTING")
        for m in re.findall(r"-s (\d+\.\d+\.\d+\.\d+(?:/\d+)?)\S*.*-j MASQUERADE", rules):
            try:
                nets.append(ipaddress.ip_network(m, strict=False))
            except ValueError:
                pass
    # judged per DNN: what the host must do for a UE depends on what its DNN is wired for (a DNN whose pools have no
    # route/NAT on the host at all is not meant to leave through it); unknown DNN -> route AND NAT, as before
    wired = _dnn_wiring(pools, core_ip, nets) if pools and core_ip else {}
    if live and core_ip:
        dnn_of = {str(x.get("ip")): x.get("dnn") for x in cp.get("list") or [] if isinstance(x, dict) and x.get("ip")}
        for ip in live[:8]:
            dnn = dnn_of.get(ip)
            need_rt, need_nat = wired.get(dnn, (True, True)) if dnn else (True, True)
            if dnn in wired and not (need_rt or need_nat):
                out.append(fact(f"host-ue-return:{ip}", None, "infra", "", source="host ip route + iptables -t nat "
                                "-S POSTROUTING + webui DNN pools", scope=f"UE {ip}", ue_ip=ip, dnn=dnn,
                                na=f"UE {ip} is on DNN {dnn}: the host has no return route and no NAT for any of its "
                                   f"pools {pools.get(dnn)} — that DNN's traffic is not meant to leave through the host"))
                continue
            r = _route_get(ip)
            via_upf = r.get("gateway") == core_ip
            natted = [str(n) for n in nets if _in_pool(n, ip)]
            back = (f"via the UPF N6 {core_ip}" if via_upf else
                    f"via {r.get('gateway') or r.get('dev') or 'none'} (not the UPF N6 {core_ip})")
            ok = (via_upf or not need_rt) and (bool(natted) or not need_nat)
            out.append(fact(f"host-ue-return:{ip}", ok, "infra",
                            f"UE {ip} (active session" + (f", DNN {dnn}" if dnn else "") + f"): host route back {back}; NAT "
                            + (f"by {natted[0]}" if natted else
                               ("not needed" if not need_nat else f"MISSING (MASQUERADE covers {[str(n) for n in nets]})"))
                            + ("" if ok else " — its internet replies cannot come back to it")
                            + (f" (DNN {dnn} is wired for: {'return route' if need_rt else ''}"
                               f"{' + ' if need_rt and need_nat else ''}{'NAT' if need_nat else ''})" if dnn in wired else ""),
                            source="host ip route get + iptables -t nat -S POSTROUTING", scope=f"UE {ip}",
                            ue_ip=ip, **({"dnn": dnn} if dnn else {})))
    n3dev = owner["n3"][0]
    out += _mss_facts(int((links.get(n3dev) or {}).get("mtu") or 0) if n3dev else 0, n3dev, pools, wired,
                      cp.get("dnn_mtu") or {})
    fw = _node("sysctl -n net.ipv4.ip_forward").strip()
    out.append(fact("host-ip-forward", fw == "1" if fw in ("0", "1") else None, "infra",
                    f"net.ipv4.ip_forward={fw or '?'}", source="host sysctl", scope="net.ipv4.ip_forward",
                    fix="fix-ip-forward"))
    # the UPF's next hops, read from its own routes and neighbour table: in AF_XDP / CNDP mode its kernel never sees an
    # ARP reply (BESS takes every packet), so a gateway stays unresolved and routectl adds no route (live 2026-10-29)
    if f.get("pod") and f.get("upf_type") != "eupf":
        gws = upf_gateways(f["pod"])
        bad = gateway_mac_problems(gws, host_macs(), _bess_macs(f["pod"])) if gws else []
        if gws:
            out.append(fact("upf-gateway-neighbors", not bad, "infra",
                            (f"the UPF's next hop(s) are wrong: {'; '.join(bad)} — the UE's packets leave to a MAC that "
                             f"is not the gateway, or not at all") if bad else
                            f"the UPF's next hops are resolved to the gateways' MACs: {[g['gw'] for g in gws]}",
                            source="UPF pod routes + neighbour table + BESS route table + this server's interfaces",
                            scope=f"UPF {f['pod']} next hops", fix="fix-upf-gateway-neighbor", datapath=True,
                            **({"cause_measured": True} if bad else {})))
        out += _xdp_queue_facts(f["pod"])
        out += _upf_ports_receiving(f["pod"])
    # a host invariant reads the ONE setting it reports (a route, a NAT rule, a sysctl, a MAC, a macvlan's parent):
    # failing, it has measured its own cause — nothing deeper to investigate before the fix (live 2026-10-16: the
    # deleted UE-pool return route was perceived and named right, then a model investigation chased a "locked BESS
    # module" for minutes while both UEs had no internet). The fix is still chosen by the model, and verified.
    for x in out:
        if x.get("ok") is False and x.get("fix"):
            x["cause_measured"] = True
    return out


# GTP-U on N3 adds: outer IPv4 20 + UDP 8 + GTP-U 8 + its optional fields 4 + the PDU session container 4 (gtppsc)
GTPU_OVERHEAD = 44
MSS_TAG = f"{TAG}-mss"
_MSS_RULE = re.compile(r"-A (PREROUTING|POSTROUTING|FORWARD|INPUT|OUTPUT)(?=.*-j TCPMSS)"
                       r"(?:.*?-([sd]) (\d+\.\d+\.\d+\.\d+(?:/\d+)?))?.*?(?:--set-mss (\d+)|(--clamp-mss-to-pmtu))")


def _mss_clamps() -> list[tuple[str, str, str, int | None]]:
    """The TCP MSS clamps in the host's mangle table: [(chain, direction s|d|*, network, mss or None=to-pmtu)]."""
    out = []
    for ln in _node("iptables -t mangle -S").splitlines():
        m = _MSS_RULE.search(ln)
        if m:
            out.append((m.group(1), m.group(2) or "*", m.group(3) or "0.0.0.0/0",
                        int(m.group(4)) if m.group(4) else None))
    return out


def _clamped(good: list[tuple[str, str]], way: str) -> set[str]:
    """Which TCP connections of a UE pool one direction of clamps covers ({'forwarded', 'local'}): through the host
    (FORWARD), with the host itself (INPUT from the UEs / OUTPUT to them), or both (PREROUTING / POSTROUTING)."""
    chains = {ch for ch, d in good if d in (way, "*")}
    every, local = ("PREROUTING", "INPUT") if way == "s" else ("POSTROUTING", "OUTPUT")
    out = {"forwarded", "local"} if every in chains else set()
    if "FORWARD" in chains:
        out.add("forwarded")
    if local in chains:
        out.add("local")
    return out


def _covers(net: str, pool: str) -> bool:
    try:
        return ipaddress.ip_network(pool, strict=False).subnet_of(ipaddress.ip_network(net, strict=False))
    except (ValueError, TypeError):
        return False


def _mss_facts(n3_mtu: int, n3dev: str | None, pools: dict, wired: dict, dnn_mtu: dict) -> list[dict]:
    """A UE packet of its DNN's MTU plus the GTP-U encapsulation must fit the N3 link — or TCP must be clamped below
    it in both directions. Live 2026-09-30: UE MTU 1460 + 44 = 1504 > N3 MTU 1500 and no clamp — ping and small
    pages worked, speed tests stalled, and nothing perceived it. Judged for the DNNs whose traffic leaves through the
    host (wired for a return route or NAT); structural: it holds with or without a UE attached."""
    if not n3_mtu or not pools:
        return []
    clamps = _mss_clamps()
    max_mss = n3_mtu - GTPU_OVERHEAD - 40
    out = []
    for dnn, cidrs in pools.items():
        rt, nat = wired.get(dnn, (False, False))
        if not (rt or nat):
            continue
        ue_mtu = int(dnn_mtu.get(dnn) or 1500)
        fits = ue_mtu + GTPU_OVERHEAD <= n3_mtu
        for c in cidrs:
            mine = [(ch, d, net, m) for ch, d, net, m in clamps if _covers(net, c)]
            good = [(ch, d) for ch, d, net, m in mine if m and m <= max_mss]
            up, dn = _clamped(good, "s"), _clamped(good, "d")
            every = {"forwarded", "local"}
            ok = fits or (up == every and dn == every)
            found = [(ch, d, net, m or "to-pmtu") for ch, d, net, m in mine] or "none"
            out.append(fact(
                f"ue-mss:{c}", ok, "infra",
                (f"DNN {dnn}: UE MTU {ue_mtu} + {GTPU_OVERHEAD} B GTP-U = {ue_mtu + GTPU_OVERHEAD} "
                 + ("<=" if fits else ">") + f" N3 MTU {n3_mtu} on {n3dev}"
                 + ("" if fits else
                    (f"; TCP clamped both ways for every connection (through and to this server) within {max_mss}. "
                     f"UDP is not clamped (QUIC video, RTP, SIP over UDP): the DNN MTU should be "
                     f"<= {n3_mtu - GTPU_OVERHEAD}" if ok else
                     (f" — TCP is clamped only for traffic THROUGH this server: a connection to the server itself "
                      f"(the NMS, MCX sign-in and calls, a download from it) still sends full-size packets that cannot "
                      f"cross N3, and stalls. " if "forwarded" in up | dn else
                      f" — a full-size packet cannot cross N3: ping and small pages work, bulk TCP (speed tests, "
                      f"downloads) stalls. ")
                     + f"TCP MSS clamp for {c} needed from the UEs (PREROUTING) and to them (POSTROUTING) at "
                       f"<= {max_mss}; found {found}"))),
                source="host ip link (N3 MTU) + webui DNN MTU + iptables -t mangle -S",
                scope=f"UE pool {c} (DNN {dnn}) over N3 {n3dev}", confidence="high" if dnn in dnn_mtu else "medium",
                fix="set-tcp-mss-clamp", pool=c, dnn=dnn, ue_mtu=ue_mtu, n3_mtu=n3_mtu, overhead=GTPU_OVERHEAD,
                max_mss=max_mss, cause_measured=True))
    return out


def _mss_specs(pool: str, mss: int) -> list[str]:
    """Where every TCP connection of a UE passes, forwarded or with this host itself (see _clamped)."""
    base = f"-p tcp --tcp-flags SYN,RST SYN -m comment --comment {MSS_TAG} -j TCPMSS --set-mss {mss}"
    return [f"PREROUTING -s {pool} {base}", f"POSTROUTING -d {pool} {base}"]


def _legacy_mss_specs(pool: str, mss: int) -> list[str]:
    """The FORWARD-only rules earlier versions added: they missed connections to the host (live 2026-11-12)."""
    base = f"-p tcp --tcp-flags SYN,RST SYN -m comment --comment {MSS_TAG} -j TCPMSS --set-mss {mss}"
    return [f"FORWARD -s {pool} {base}", f"FORWARD -d {pool} {base}"]


def set_tcp_mss_clamp(pool: str, mss: int, dry: bool = False) -> tuple[bool, str, bool]:
    """Clamp TCP MSS for one configured UE pool, both directions, tagged as the agents' own. -> (ok, detail, changed).
    Guarded: the pool must be a configured UE pool of a DNN leaving through the host, and mss <= N3 MTU - 84."""
    cp = _cp_view()
    pools = {c: d for d, cs in (cp.get("pools") or {}).items() for c in cs}
    if pool not in pools:
        return False, f"refused: {pool} is not a configured UE pool ({sorted(pools) or 'pools unknown'})", False
    f = upf_facts()
    n3dev = _route_get(f.get("n3_ip") or "").get("dev") if f.get("n3_ip") else None
    links = {l.get("ifname"): l for l in _jload(_node("ip -j -d link show"), [])}
    n3_mtu = int((links.get(n3dev) or {}).get("mtu") or 0)
    if not n3_mtu:
        return False, "refused: cannot read the N3 link MTU", False
    lim = n3_mtu - GTPU_OVERHEAD - 40
    if not 536 <= int(mss) <= lim:
        return False, f"refused: mss must be 536..{lim} (N3 MTU {n3_mtu} - {GTPU_OVERHEAD} GTP-U - 40 IP/TCP)", False
    todo = [sp for sp in _mss_specs(pool, int(mss))
            if "PRESENT" not in _node(f"iptables -t mangle -C {sp} 2>/dev/null && echo PRESENT || echo ABSENT")]
    if not todo:
        return True, f"TCP MSS for {pool} already clamped to {mss} both ways (no-op)", False
    done = _apply([f"iptables -t mangle -C {sp} 2>/dev/null || iptables -t mangle -A {sp}" for sp in todo]
                  + [f"while iptables -t mangle -C {sp} 2>/dev/null; do iptables -t mangle -D {sp}; done"
                     for sp in _legacy_mss_specs(pool, int(mss))], dry)
    if dry:
        return True, "; ".join(done), False
    ok, re_ = _recheck(f"ue-mss:{pool}")
    return ok, "; ".join(done) + f" | re-check: {re_}", True


def remove_tcp_mss_clamp(pool: str, mss: int, dry: bool = False) -> tuple[bool, str]:
    """The undo of set_tcp_mss_clamp: delete exactly the rules it added (tagged; and its older FORWARD ones)."""
    cmds = [f"while iptables -t mangle -C {sp} 2>/dev/null; do iptables -t mangle -D {sp}; done"
            for sp in _mss_specs(pool, int(mss)) + _legacy_mss_specs(pool, int(mss))]
    done = _apply(cmds, dry)
    return all(" -> ok" in d or d.startswith("[dry-run]") for d in done), "; ".join(done)


# --------------------------------------------------------------------------- path tracer
_PDR_RE = re.compile(r"PDR\(id=(\d+), F-SEID=(\d+), srcIface=(\d+), tunnelIPv4Dst=([\d.]+)/\w+, "
                     r"tunnelTEID=(\d+)/\w+, ueAddress=([\d.]+)")


def latest_session(f: dict) -> dict | None:
    """The most recent UPLINK PDR the pfcp-agent PARSED for the internet UE pool since it started (logged
    before it is sent to BESS — a cross-check for the session seen on the wire, not proof of a rule)."""
    logs = tools._kubectl(["logs", f["pod"], "-c", "pfcp-agent", "--tail=20000"], timeout=30)
    pool = ipaddress.ip_network(f["ue_pool"]) if f.get("ue_pool") else None
    best = None
    for ln in logs.splitlines():
        if "PDRs: [PDR(" not in ln:
            continue
        ts = ln.split()[0] if ln else ""
        for pid, fseid, iface, n3, teid, ue in _PDR_RE.findall(ln):
            if iface != "1" or (pool and ipaddress.ip_address(ue) not in pool):
                continue
            best = {"pdr_id": int(pid), "fseid": fseid, "n3_ip": n3, "teid": int(teid), "ue_ip": ue, "ts": ts}
    return best


def _parse_frames(txt: str) -> list[dict]:
    """tcpdump -xx (ethernet link) -> per-frame dst/src MAC, outer IPs, GTP-U TEID, inner IPs."""
    frames, cur = [], bytearray()
    ipstr = lambda b: ".".join(str(x) for x in b)                                    # noqa: E731
    mac = lambda b: ":".join(f"{x:02x}" for x in b)                                  # noqa: E731

    def flush():
        b = bytes(cur)
        if len(b) < 42:
            return
        fr = {"dst_mac": mac(b[0:6]), "src_mac": mac(b[6:12])}
        ip = 14
        if b[12:14] != b"\x08\x00":
            frames.append(fr)
            return
        ihl = (b[ip] & 0xF) * 4
        fr.update(src=ipstr(b[ip + 12:ip + 16]), dst=ipstr(b[ip + 16:ip + 20]), proto=b[ip + 9])
        if b[ip + 9] == 17 and int.from_bytes(b[ip + ihl + 2:ip + ihl + 4], "big") == GTPU_PORT:
            g = ip + ihl + 8
            if len(b) >= g + 8:
                fr["teid"] = int.from_bytes(b[g + 4:g + 8], "big")
                off = g + 8
                if b[g] & 0x07 and len(b) >= off + 4:
                    nxt, off = b[off + 3], off + 4
                    while nxt and off < len(b):
                        ln = b[off] * 4
                        if not ln:
                            break
                        nxt, off = b[off + ln - 1], off + ln
                if len(b) >= off + 20:
                    fr.update(inner_src=ipstr(b[off + 12:off + 16]), inner_dst=ipstr(b[off + 16:off + 20]),
                              inner_proto=b[off + 9])
        frames.append(fr)

    for ln in txt.splitlines():
        if re.match(r"^\d\d:\d\d:\d\d", ln):
            flush()
            cur = bytearray()
        else:
            m = re.match(r"\s+0x[0-9a-f]+:\s+([0-9a-f ]+)", ln)
            if m:
                cur += bytes.fromhex(m.group(1).replace(" ", "")[:32])
    flush()
    return frames


_PROTO = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6", 132: "sctp"}


def uplink_flows(frames: list[dict], n3_ip: str, sessions: list[dict] | None = None,
                 programmed: dict | None = None, top: int = 6) -> list[dict]:
    """What the uplink GTP-U on the wire IS: per (TEID, inner src -> dst, protocol) with a count, each tunnel named by
    the session it belongs to — the UE address BESS was programmed with for that TEID (pfcp-agent), else the SMF
    session holding the inner source address — and that session's DNN. Live 2026-09-30 the tracer only counted
    "15 other GTP-U frames" and called the UE idle: they were the phone's DNS to 8.8.8.8 on its IMS tunnel."""
    by_teid = {v.get("teid"): ip for ip, v in (programmed or {}).items() if isinstance(v, dict)}
    by_ip = {str(x.get("ip")): x for x in sessions or [] if isinstance(x, dict) and x.get("ip")}
    c = Counter((x.get("teid"), x.get("inner_src"), x.get("inner_dst"), x.get("inner_proto")) for x in frames
                if x.get("dst") == n3_ip and x.get("teid") is not None and x.get("inner_src"))
    out = []
    for (teid, src, dst, proto), n in c.most_common(top):
        ue = by_teid.get(teid) or (src if src in by_ip else None)
        out.append({"teid": teid, "src": src, "dst": dst, "proto": _PROTO.get(proto, proto), "n": n,
                    "session_ue": ue, "dnn": (by_ip.get(ue) or by_ip.get(src) or {}).get("dnn"),
                    "imsi": (by_ip.get(ue) or by_ip.get(src) or {}).get("imsi")})
    return out


def render_flows(flows: list[dict]) -> str:
    parts = []
    for f in flows:
        who = (f"session of {f['session_ue']}" + (f", DNN {f['dnn']}" if f.get("dnn") else "")
               + ("; inner source is NOT this session's address" if f["src"] != f["session_ue"] else "")
               if f.get("session_ue") else "no known session")
        parts.append(f"TEID {f['teid']} ({who}): {f['src']} -> {f['dst']} {f['proto']} x{f['n']}")
    return "; ".join(parts)


def _cp_view() -> dict:
    """The CP agent's smf-sessions fact (fresh only): its session list [{imsi, pdu, ip, dnn, since}], the configured
    UE pools per DNN and each DNN's UE MTU (live webui config)."""
    import urllib.request
    try:
        with urllib.request.urlopen(f"{STATUS_API_URL}/api/v1/agents/facts", timeout=5) as r:
            rec = (json.loads(r.read()).get("facts") or {}).get(CP_AGENT) or {}
    except Exception:  # noqa: BLE001
        return {}
    if time.time() - float(rec.get("ts") or 0) > 180:
        return {}
    return next((x for x in rec.get("facts") or [] if x.get("id") == "smf-sessions"), {})


def _live_sessions() -> list[dict]:
    """The SMF's active sessions as the CP agent perceives them: [{imsi, pdu, ip, dnn, since}] (fresh only)."""
    return [x for x in _cp_view().get("list") or [] if isinstance(x, dict)]


def _dnn_wiring(pools: dict, core_ip: str, masq: list) -> dict[str, tuple[bool, bool]]:
    """What the operator wired on the host for each DNN: (a return route via the UPF N6 for ANY of its pools, a
    MASQUERADE covering ANY of its pools). A DNN with a route or NAT is meant to leave through the host; one with
    neither is not (live 2026-09-30 the IMS DNN, whose peer is in-site, was judged 'NAT MISSING' per address)."""
    out = {}
    for dnn, cidrs in (pools or {}).items():
        nets = []
        for c in cidrs:
            try:
                nets.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                pass
        rt = any(any(r.get("gateway") == core_ip for r in _jload(_node(f"ip -j route show {n}"), [])) for n in nets)
        nt = any(n.overlaps(m) for n in nets for m in masq)
        out[str(dnn)] = (rt, nt)
    return out


def _in_pool(pool, ip) -> bool:
    try:
        return ipaddress.ip_address(ip) in pool
    except (TypeError, ValueError):
        return False


def _pdr_counters(pod: str) -> dict:
    """pdrLookup match/miss gate totals. UNSCOPED (every session plus any stray traffic on the ports), so
    they may only corroborate a hop already localised by scoped captures — never prove one."""
    c: dict = {}
    mod = _pod(pod, "bessd", ["bessctl", "show", "module", "pdrLookup"])
    for g, p, dst in re.findall(r"(\d+): batches \d+\s+packets (\d+)\s+-> \d+:(\S+)", mod):
        key = "pdr_miss" if "Fail" in dst else "pdr_match"
        c[key] = c.get(key, 0) + int(p)
    return c


def _pod_netns_cmd(ifn: str, mac: str) -> str:
    """Find the UPF pod's network namespace by the MAC of its own `ifn` (live identity, never a guessed
    PID). The MAC is read over netlink (`ip link`), which follows the NETWORK namespace — /sys/class/net
    would show the host's interfaces (sysfs belongs to the mount namespace)."""
    return (f"UP=; for p in $(pgrep -x bessd); do "
            f"[ \"$(nsenter -t $p -n ip -br link show dev {ifn} 2>/dev/null | awk '{{print $3}}')\" = \"{mac}\" ] "
            f"&& UP=$p && break; done; ")


def _pod_capture(ifn: str, bpf: str, w: int, out: str, hex_: bool) -> str:
    return (f"if [ -n \"$UP\" ]; then timeout {w} nsenter -t $UP -n tcpdump -ni {ifn} -c 400 "
            f"{'-xx' if hex_ else '-nn'} '{bpf}' > {out} 2>/dev/null & else echo NO-UPF-NETNS > {out}; fi; ")


def trace_uplink(f: dict | None = None) -> dict:
    """Follow the live internet session hop by hop — uplink to the internet and the replies back to the gNB —
    with a capture at every boundary, filtered to the session (TEID / UE IP). The UPF (BESS) is judged as a
    black box by its OWN two interfaces inside the pod: what entered on access vs what left on core, and back.
    A hop can only FAIL when the hop before it was PROVEN ok; otherwise it is unknown (never guessed from
    unscoped counters — they once "proved" a pdrLookup miss from LAN noise while nothing reached BESS)."""
    f = f or upf_facts()
    res = {"ts": time.time(), "hops": [], "first_failure": None, "owner": None, "inconclusive": None}

    def unknown(why: str) -> dict:
        res["inconclusive"] = why
        res["hops"] = [fact("hop:uplink-on-wire", None, "ran", why, source="datapath tracer",
                            hop="uplink-on-wire")]
        return res

    if f.get("error"):
        return unknown(f["error"])
    if f.get("upf_type") == "eupf":
        return unknown("the hop trace reads BESS's own counters; the eUPF's are its packet / XDP counters "
                       "(UPF agent: eupf-uplink-arriving)")
    pool = ipaddress.ip_network(f["ue_pool"]) if f.get("ue_pool") else None
    n3_ip = f.get("n3_ip")
    if not (pool and n3_ip):
        return unknown(f"UPF N3 address ({n3_ip}) or UE pool ({f.get('ue_pool')}) unknown")
    n3dev = _route_get(n3_ip).get("dev")
    # N6 is captured where the host reaches the UPF's OWN N6 address — never where the UE pool's route points: that route
    # is one of the things this trace judges (live 2026-10-16: with it deleted, the capture moved to the WAN NIC, missed
    # the uplink that did leave the UPF, and blamed the UPF; the gate then refused the real fix)
    n6dev = ((_route_get(f["n6_ip"]).get("dev") if f.get("n6_ip") else None)
             or _route_get(str(next(pool.hosts()))).get("dev"))
    w, acc, core = TRACE_WINDOW_S, f["n3_ifname"], f.get("n6_ifname", "core")
    gtp = f"udp port {GTPU_PORT} and host {n3_ip}"
    c0 = _pdr_counters(f["pod"])
    r0 = _bess_rx(f["pod"], "core")        # BESS's own count: its driver takes the port's packets before the kernel
    raw = _node(
        f"iptables -t nat -L POSTROUTING -v -n -x > /tmp/.oan_nat0 2>&1; "
        f"timeout {w} tcpdump -ni {n3dev} -c 400 -xx '{gtp}' > /tmp/.oan_n3 2>/dev/null & "
        f"timeout {w} tcpdump -ni {n6dev} -c 400 -nn 'net {pool}' > /tmp/.oan_n6 2>/dev/null & "
        + _pod_netns_cmd(acc, f["n3_mac"] or "-")
        + _pod_capture(acc, gtp, w, "/tmp/.oan_pacc", True)
        + _pod_capture(core, f"net {pool}", w, "/tmp/.oan_pcore", False) +
        f"wait; iptables -t nat -L POSTROUTING -v -n -x > /tmp/.oan_nat1 2>&1; "
        f"echo ===N3===; cat /tmp/.oan_n3; echo ===PACC===; cat /tmp/.oan_pacc; echo ===PCORE===; "
        f"cat /tmp/.oan_pcore; echo ===N6===; cat /tmp/.oan_n6; "
        f"echo ===NAT0===; cat /tmp/.oan_nat0; echo ===NAT1===; cat /tmp/.oan_nat1", timeout=w + 25)
    c1 = _pdr_counters(f["pod"])
    r1 = _bess_rx(f["pod"], "core")
    part = lambda tag: raw.split(f"==={tag}===")[1].split("===")[0] if f"==={tag}===" in raw else ""  # noqa: E731
    n3_frames = _parse_frames(part("N3"))
    # the session to follow is the one the UE is USING: the busiest (TEID, UE IP) sending uplink from the
    # internet pool right now — live truth, not a log window (a session older than any window is still live)
    ul = [x for x in n3_frames if x.get("dst") == n3_ip and x.get("teid") is not None
          and _in_pool(pool, x.get("inner_src"))]
    logged = latest_session(f)
    if not ul:
        other = sum(1 for x in n3_frames if x.get("dst") == n3_ip)
        flows = uplink_flows(n3_frames, n3_ip, sessions=_live_sessions())
        res["other_flows"] = flows
        return unknown(f"no uplink from a {pool} UE toward N3 {n3_ip} on {n3dev} in {w}s ({other} other GTP-U "
                       f"frames to N3" + (f": {render_flows(flows)}" if flows else "; idle UE or no internet session")
                       + ") — "
                       + (f"latest internet PDR the pfcp-agent logged: TEID {logged['teid']} UE {logged['ue_ip']} "
                          f"at {logged['ts']}" if logged else "the pfcp-agent logged no internet PDR since it started"))
    (teid, ue), _ = Counter((x["teid"], x["inner_src"]) for x in ul).most_common(1)[0]
    res["session"] = {"teid": teid, "ue_ip": ue, "n3_ip": n3_ip, "logged_pdr": logged}
    ue_re = re.escape(ue)
    frm = lambda lines: [ln for ln in lines if re.search(rf"IP {ue_re}\.\d+ >|IP {ue_re} >", ln)]    # noqa: E731
    to = lambda lines: [ln for ln in lines if re.search(rf"> {ue_re}(\.\d+)?:", ln)]                # noqa: E731
    sess = [x for x in ul if x["teid"] == teid and x["inner_src"] == ue]
    pacc_raw, pcore_raw = part("PACC"), part("PCORE")
    no_ns = "NO-UPF-NETNS" in pacc_raw
    pacc = _parse_frames(pacc_raw)
    pin = [x for x in pacc if x.get("dst") == n3_ip and x.get("teid") == teid and x.get("inner_src") == ue]
    pout = [x for x in pacc if x.get("src") == n3_ip and x.get("inner_dst") == ue]
    pcore, n6 = pcore_raw.splitlines(), part("N6").splitlines()
    dl_gnb = [x for x in n3_frames if x.get("src") == n3_ip and x.get("inner_dst") == ue]
    d = lambda k: c1.get(k, 0) - c0.get(k, 0)                                          # noqa: E731

    def nat_pkts(txt):
        for ln in txt.splitlines():
            if "MASQUERADE" in ln and f.get("ue_pool", "~") in ln:
                return int(ln.split()[0])
        return None
    n0, n1 = nat_pkts(part("NAT0")), nat_pkts(part("NAT1"))
    macs = sorted({x["dst_mac"] for x in sess})
    own = {str(l.get("address") or "").lower() for l in _jload(_node("ip -j link show"), [])} - {""}
    scope = f"TEID={teid} N3={n3_ip} UE={ue}"
    xcheck = ("matches the latest internet PDR the pfcp-agent logged" if logged and
              (logged["teid"], logged["ue_ip"]) == (teid, ue) else
              f"differs from the latest internet PDR the pfcp-agent logged (TEID {logged['teid']} UE "
              f"{logged['ue_ip']})" if logged else "no internet PDR logged by the pfcp-agent since it started")
    corr = f"[unscoped corroboration: pdrLookup matched {d('pdr_match')} / missed {d('pdr_miss')}, all traffic]"
    pod = lambda n: None if no_ns else bool(n)                                          # noqa: E731
    nons = f"cannot enter the UPF network namespace (no bessd whose {acc} has MAC {f['n3_mac']})"
    # the UE's packets leaving the UPF (its core side, or the host's N6) prove they ENTERED it: the capture inside the
    # pod starts after the host's and misses frames (live 2026-10-21: "1 of 7 — partial" while the phone browsed made
    # 'served' false and hid the rest of the chain)
    fwd = bool(frm(pcore) or frm(n6))
    grew = r0 is not None and r1 is not None and r1 > r0
    most = len(pin) >= max(1, -(-len(sess) * 4 // 5))
    hops = [
        ("uplink-on-wire", "ran", True, "high", f"host tcpdump {n3dev}",
         f"{len(sess)} GTP-U frames for the session on {n3dev} in {w}s ({xcheck})"),
        ("l2-to-upf", "infra", macs == [f["n3_mac"]] or (f["n3_mac"] in macs and not set(macs) - {f["n3_mac"]} - own),
         "high", f"host tcpdump {n3dev}",
         f"those frames are addressed to MAC {macs}; the UPF's N3 interface MAC is {f['n3_mac']}"
         + (" (this server is their gateway: it takes them on its own MAC and sends them on to the UPF's)"
            if f["n3_mac"] in macs and len(macs) > 1 and not set(macs) - {f["n3_mac"]} - own else "")),
        # most frames must arrive: a switch flooding a stray copy into the pod's NIC is not a working path. Too few
        # frames are no verdict unless every one arrived: the capture inside the pod starts after the host's, and under
        # load it misses a frame (live 2026-10-17: "0 of 1 frames arrived" and "1 of 2 — partial" while both UEs had
        # 0 % loss — ue-internet read FAIL and the LLM investigated a fault that was not there for 123 s)
        ("upf-ingress", "infra", None if no_ns or (len(sess) < TRACE_MIN_FRAMES and len(pin) < len(sess) and not fwd)
         else most or fwd, "high", f"tcpdump in UPF netns {acc} + its forwarding ({core} / host {n6dev})",
         nons if no_ns else f"{len(pin)} of {len(sess)} session frames arrived on the UPF pod's own {acc}"
                            + ("" if most else
                               f" — the UE's packets leave the UPF ({len(frm(pcore))} on its {core}, {len(frm(n6))} on "
                               f"the host {n6dev}), so they entered it (the pod's capture started late)" if fwd else
                               f" — too few frames in {w}s to judge (fewer than {TRACE_MIN_FRAMES})"
                               if len(sess) < TRACE_MIN_FRAMES and len(pin) < len(sess) else
                               "" if not pin else " — partial: the path is not reliable")),
        # BESS's af_packet egress is invisible to a capture INSIDE the pod (live 2026-09-26: "0 left" while the UE
        # browsed); a packet that reached the host on N6 necessarily left BESS — the host capture is the witness
        ("upf-uplink-forward", "upf", pod(frm(pcore) or frm(n6)), "high",
         f"tcpdump in UPF netns {acc}+{core} and host {n6dev}",
         nons if no_ns else f"packets from UE {ue} that left BESS: {len(frm(pcore))} seen on the pod's {core}, "
                            f"{len(frm(n6))} arrived on the host {n6dev} — for {len(pin)} that entered on {acc} {corr}"),
        ("n6-to-host", "infra", bool(frm(n6)), "high", f"host tcpdump {n6dev}",
         f"{len(frm(n6))} packets from UE {ue} reached the host on {n6dev}"),
        # the nat table counts only a flow's FIRST packet: an established flow (a UE's running ping) is translated
        # without moving the counter (live 2026-10-16: 4505->4505 while both UEs browsed — ue-internet flickered to
        # fail). Replies to the UE's own address back on N6 prove the translation works.
        ("nat-out", "infra", n0 is not None and n1 is not None and (n1 > n0 or bool(to(n6))), "medium",
         f"host iptables counters + host tcpdump {n6dev}",
         f"MASQUERADE for {f.get('ue_pool')}: rule {'present' if n0 is not None else 'MISSING'}, packets {n0}->{n1}"
         + (f" (an established flow is translated without counting); {len(to(n6))} replies to UE {ue} came back"
            if n0 is not None and n1 is not None and n1 <= n0 and to(n6) else "")),
        ("downlink-return", "external", bool(to(n6)), "high", f"host tcpdump {n6dev}",
         f"{len(to(n6))} reply packets to UE {ue} came back to the host on {n6dev}"),
        # a port BESS's own driver runs (PMD: AF_XDP, DPDK) is invisible to a capture inside the pod: its receive
        # counter is the witness (live 2026-11-14: "0 reply packets arrived" while BESS's core port counted them, the
        # fault was blamed on the host, and the hop that dropped every downlink packet was never evaluated)
        ("downlink-into-upf", "infra", True if to(pcore) else True if grew and to(n6) else pod(to(pcore)), "high",
         f"tcpdump in UPF netns {core} + BESS {core} port counter",
         nons if no_ns else f"{len(to(pcore))} reply packets to UE {ue} arrived on the UPF pod's {core}" if to(pcore)
         else f"{len(to(n6))} replies to UE {ue} were sent from the host toward the UPF, and BESS's {core} port received "
              f"{r1 - r0} packets meanwhile (the capture inside the pod cannot see the port BESS's own driver takes)"
         if grew and to(n6) else f"{len(to(pcore))} reply packets to UE {ue} arrived on the UPF pod's {core}"),
        ("upf-downlink-forward", "upf", pod(pout or dl_gnb), "high", f"tcpdump in UPF netns {acc} and host {n3dev}",
         nons if no_ns else f"GTP-U frames for UE {ue} that left BESS: {len(pout)} seen on the pod's {acc}, "
                            f"{len(dl_gnb)} arrived on the host {n3dev} toward the gNB"),
        ("downlink-to-gnb", "infra", bool(dl_gnb), "high", f"host tcpdump {n3dev}",
         f"{len(dl_gnb)} of them reached the host on {n3dev} on their way to the gNB"),
    ]
    prev, prev_name = True, None
    for name, owner, ok, conf, src, ev in hops:
        if res["first_failure"]:
            ok, ev = None, "not evaluated (an upstream hop failed)"
        elif ok is False and prev is not True:          # cannot blame this hop: its input was never proven
            ok, ev = None, f"cannot attribute — upstream hop '{prev_name}' not proven. {ev}"
        res["hops"].append(fact(f"hop:{name}", ok, owner, ev, source=src, scope=scope, confidence=conf, hop=name))
        if ok is False and not res["first_failure"]:
            res["first_failure"], res["owner"] = name, owner
        prev, prev_name = ok, name
    return res


def summarize(trace: dict) -> str:
    if trace.get("inconclusive"):
        return f"datapath trace inconclusive: {trace['inconclusive']}"
    if not trace.get("first_failure"):
        return "datapath trace: every hop passed (uplink reaches the internet, replies go back to the gNB)"
    hop = next(h for h in trace["hops"] if h.get("hop") == trace["first_failure"])
    return (f"datapath trace: FIRST FAILURE at '{hop['hop']}' (owner: {hop['owner']}, {hop['confidence']}) "
            f"— {hop['evidence']}")


# --------------------------------------------------------------------------- fixes
# Idempotent: each fixer re-derives the CORRECT values from the live system at execution time (never a
# value remembered from detection, which is exactly what went stale), changes only what is wrong, then
# RE-CHECKS its invariant. The caller (infra-agent primitive) gates it through the tool-gateway first.
def _apply(cmds: list[str], dry: bool) -> list[str]:
    done = []
    for c in cmds:
        if dry:
            done.append(f"[dry-run] {c}")
            continue
        out = _node(c)
        done.append(f"{c} -> {out[-160:] if _failed(out) else 'ok'}")
    return done


def _recheck(prefix: str) -> tuple[bool, str]:
    after = [i for i in check_invariants(fresh=True) if i["id"].startswith(prefix)]
    return (bool(after) and all(i["ok"] for i in after),
            "; ".join(f"{i['id']}={i['status']}" for i in after) or "no such invariant")


def fix_upf_neighbors(dry: bool = False) -> tuple[bool, str]:
    """Re-pin the host neighbour entries for the UPF's N3/N6 addresses to the UPF's CURRENT MACs on the
    interface the host actually routes through, and drop stale duplicates pinned on other interfaces."""
    inv = check_invariants(fresh=True)
    blind = next((i for i in inv if i["id"] == "upf-facts" and i["ok"] is None), None)
    if blind:                                          # cannot see the UPF: never "correct" (that taught the agent the
        return False, f"cannot observe the UPF: {blind['evidence']}"     # right fix was useless, live 2026-10-30)
    bad = [i for i in inv if i["id"].startswith("host-neighbor-") and i["ok"] is False]
    if not bad:
        return True, "UPF neighbour entries already correct (no-op)"
    cmds = []
    for i in bad:
        cmds.append(f"ip neigh replace {i['upf_ip']} lladdr {i['upf_mac']} dev {i['route_dev']} nud permanent")
        cmds += [f"ip neigh del {i['upf_ip']} dev {d}" for d in i.get("stray_entries") or []]
    done = _apply(cmds, dry)
    if dry:
        return True, "; ".join(done)
    ok, re_ = _recheck("host-neighbor-")
    return ok, "; ".join(done) + f" | re-check: {re_}"


def _xdp_queue_facts(pod: str) -> list[dict]:
    """upf-xdp-queues, only for an AF_XDP-family UPF: failing when the NIC's RSS table sends flows to queues BESS does not
    read (the setting itself), or — when that table cannot be read — when packets are measured landing there."""
    x = upf_xdp_ports(pod)
    if not x:
        return []
    bad, seen, unknown = [], [], []
    for side, ifn in x["ports"].items():
        if xdp_receiving(pod, side, ifn, x["queues"]) is False:
            bad.append(f"{side} ({ifn}): the NIC receives but BESS's port counter stands still — its AF_XDP socket "
                       f"receives nothing")
            continue
        r = xdp_queue_spread(pod, ifn, x["queues"])
        wide = [q for q in r["rss"] or [] if q >= x["queues"]]
        if wide:
            bad.append(f"{side} ({ifn}): RSS spreads flows over {len(r['rss'])} queues, BESS reads {x['queues']}"
                       + (f"; packets on unread queues since the last read: {sum(r['stray'].values())}"
                          if r["stray"] else ""))
        elif r["rss"] is None and r["stray"]:
            bad.append(f"{side} ({ifn}): {sum(r['stray'].values())} packet(s) landed where BESS does not read "
                       f"({r['how']})")
        elif r["rss"] is None and r["stray"] is None:
            unknown.append(side)
        else:
            seen.append(side)
    ok = None if unknown and not bad and not seen else not bad
    why = (f"{x['mode']} UPF ({x['source']}): " + ("; ".join(bad) + " — those flows go to the pod's kernel and are "
           "lost, a UE with a session gets no data" if bad else
           f"{', '.join(seen) or 'its ports'} send every flow to the {x['queues']} queue(s) BESS reads"
           + (f"; {unknown} not readable yet" if unknown else "")))
    return [fact("upf-xdp-queues", ok, "infra", why, source="ethtool -x / -S in the UPF pod + the deploy record",
                 scope=f"UPF {pod} AF_XDP queues", fix="fix-upf-xdp-queues", datapath=True,
                 **({"cause_measured": True} if bad else {}))]


_PORTSEEN: dict = {}                                # (pod, port) -> (NIC side rx, BESS rx) at the last read


def _upf_ports_receiving(pod: str) -> list[dict]:
    """upf-ports-receiving: each BESS port keeps receiving while the NIC under it does — in any mode where both are
    readable (af_xdp / cndp: the NIC's own counters; af_packet: the pod interface's; dpdk: BESS owns the NIC, nothing
    to compare). Structural, not traffic: a repair that leaves BESS deaf is harm (live 2026-10-29: a queue change under
    the running UPF stopped BESS receiving; the repair was learned as working and the harm check saw nothing)."""
    conf = _jload("\n".join(l for l in _pod(pod, "bessd", ["cat", UPF_CONF]).splitlines()
                             if not l.strip().startswith("//")), {})
    mode = str(conf.get("mode") or deploy_record().get("upf_mode") or "")
    if mode == "dpdk" or not mode:
        return []
    n = max(1, int(conf.get("workers") or 1))
    deaf, fine = [], []
    for side in ("access", "core"):
        ifn = str((conf.get(side) or {}).get("ifname") or side)
        if mode in XDP_MODES:
            nic = _nic_rx(_pod(pod, "bessd", ["ethtool", "-S", ifn]), n)
        else:
            raw = _pod(pod, "bessd", ["cat", f"/sys/class/net/{ifn}/statistics/rx_packets"]).strip()
            nic = int(raw) if raw.isdigit() else None
        bess = _bess_rx(pod, side)
        prev, _PORTSEEN[(pod, side)] = _PORTSEEN.get((pod, side)), (nic, bess)
        if prev is None or None in (nic, bess, *prev) or nic <= prev[0] or bess < prev[1]:
            continue                                  # first reading, unreadable, an idle NIC, or a new BESS
        (fine if bess > prev[1] else deaf).append(f"{side} ({ifn}): NIC +{nic - prev[0]}, BESS +{bess - prev[1]}")
    if not deaf and not fine:
        return []
    return [fact("upf-ports-receiving", not deaf, "infra",
                 (f"BESS receives nothing while its NIC does — {'; '.join(deaf)}: every UE packet on that side is lost "
                  f"before the UPF's pipeline") if deaf else f"BESS receives on its ports ({'; '.join(fine)})",
                 source=f"BESS port counters + the NIC's ({mode})", scope=f"UPF {pod} ports",
                 fix="fix-upf-xdp-queues" if mode in XDP_MODES and deaf else None, datapath=True,
                 **({"cause_measured": True} if deaf else {}))]


def upf_gateways(pod: str) -> list[dict]:
    """The UPF's next hops, from its own routes: [{gw, dev, resolved, mac}] — resolved = its kernel holds a MAC, mac =
    that MAC."""
    routes = _jload(_pod(pod, "bessd", ["ip", "-j", "-4", "route", "show"]), [])
    neigh = _jload(_pod(pod, "bessd", ["ip", "-j", "-4", "neigh", "show"]), [])
    have = {(n.get("dst"), n.get("dev")): str(n.get("lladdr")).lower() for n in neigh
            if n.get("lladdr") and "FAILED" not in (n.get("state") or [])}
    out: list[dict] = []
    for r in routes:
        gw, dev = r.get("gateway"), r.get("dev")
        if gw and dev and dev != "eth0" and not any(o["gw"] == gw and o["dev"] == dev for o in out):
            out.append({"gw": gw, "dev": dev, "resolved": (gw, dev) in have, "mac": have.get((gw, dev), "")})
    return out


def host_macs() -> dict[str, str]:
    """Every IPv4 address this server holds -> the MAC of the interface that holds it."""
    link_mac = {l.get("ifname"): str(l.get("address") or "").lower() for l in _jload(_node("ip -j link show"), [])}
    return {ai["local"]: link_mac.get(a.get("ifname"), "") for a in _jload(_node("ip -j -4 addr show"), [])
            for ai in a.get("addr_info") or [] if ai.get("local")}


_DSTMAC = re.compile(r"->\s*\d+:(access|core)DstMAC([0-9A-Fa-f]{12})\b")


def bess_next_hop_macs(show: str) -> list[str]:
    """`bessctl show module accessRoutes|coreRoutes` -> the MACs its routes send to (each next hop is a DstMAC module
    named by its MAC)."""
    return [":".join(m.group(2).lower()[i:i + 2] for i in range(0, 12, 2)) for m in _DSTMAC.finditer(show or "")]


def gateway_mac_problems(gws: list[dict], truth: dict[str, str], bess: dict[str, list[str]]) -> list[str]:
    """What is wrong with the UPF's next hops: unresolved, or — for a gateway this server holds, whose real MAC is
    known — a different MAC in the UPF's neighbour table or in BESS's route table (live 12-12, three: BESS sent the
    UE's packets to a duplicate-address device's MAC while the gateway was this server's own interface)."""
    out = []
    for g in gws:
        real = truth.get(g["gw"], "")
        if not g.get("resolved"):
            out.append(f"{g['gw']} on {g['dev']}: unresolved")
            continue
        if real and g.get("mac") and g["mac"] != real:
            out.append(f"{g['gw']} on {g['dev']}: the UPF holds MAC {g['mac']}, the gateway (this server's interface) "
                       f"is {real}")
        side = bess.get(g["dev"]) or []
        if real and side and real not in side:
            out.append(f"{g['gw']} on {g['dev']}: BESS sends to {', '.join(side)}, the gateway is {real}")
    return out


def stale_next_hop_modules(gws: list[dict], truth: dict[str, str], bess: dict[str, list[str]]) -> list[str]:
    """BESS's next-hop modules on a side whose gateway this server holds that send to another MAC: <side>DstMAC<MAC>."""
    out = []
    for g in gws:
        real = truth.get(g["gw"], "")
        for m in bess.get(g["dev"]) or []:
            if real and m != real:
                name = f"{g['dev']}DstMAC{m.replace(':', '').upper()}"
                if name not in out:
                    out.append(name)
    return out


def _bess_macs(pod: str) -> dict[str, list[str]]:
    return {dev: bess_next_hop_macs(_pod(pod, "bessd", ["bessctl", "show", "module", tab]))
            for dev, tab in (("access", "accessRoutes"), ("core", "coreRoutes"))}


def fix_upf_gateway_neighbors(dry: bool = False) -> tuple[bool, str]:
    """The UPF's next hops its kernel cannot resolve: in AF_XDP / CNDP mode every packet on its ports goes to BESS,
    ARP replies too, so the gateways' MACs are never learned and routectl adds no route (live 2026-10-29: access and
    core routes empty, the phone without 5G data). Each gateway's MAC is read where the gateway lives — the interface
    of this server that holds that address — and pinned in the UPF pod; routectl then adds BESS's routes. Re-checked."""
    pod = _upf_pod()
    if not pod:
        return False, "no UPF datapath pod"
    mac_of = host_macs()      # each address this server holds -> its interface's MAC (ip link: an IPv4 `ip addr` has none)
    gws = upf_gateways(pod)
    todo = [g for g in gws if not g["resolved"] or (mac_of.get(g["gw"]) and g["mac"] != mac_of[g["gw"]])]
    if not todo:
        return _bess_follow(pod, gws, mac_of, dry, [])
    cmds, elsewhere = [], []
    for g in todo:
        mac = mac_of.get(g["gw"])
        if not mac:
            elsewhere.append(g["gw"])
            continue
        cmds.append(["ip", "neigh", "replace", g["gw"], "lladdr", mac, "dev", g["dev"], "nud", "permanent"])
    if not cmds:
        return False, f"next hop(s) {elsewhere} are not on this server: their MACs cannot be read here"
    if dry:
        return True, "[dry-run] in the UPF pod: " + "; ".join(" ".join(c) for c in cmds)
    done = [" ".join(c) + (" -> ok" if not _failed(_pod(pod, "bessd", c)) else " -> failed") for c in cmds]
    return _bess_follow(pod, upf_gateways(pod), mac_of, dry, done, elsewhere)


def _bess_follow(pod: str, gws: list[dict], mac_of: dict, dry: bool, done: list[str],
                 elsewhere: list[str] | None = None) -> tuple[bool, str]:
    """After the UPF's neighbour table is right: BESS's route table must send to the same MACs. routectl programs BESS
    from netlink events and can keep an old next hop; when it still does after 20 s, only routectl is restarted (it reads
    the tables again on start; bessd and its sessions are untouched). Re-checked."""
    def wrong():
        return gateway_mac_problems(upf_gateways(pod), mac_of, _bess_macs(pod))
    probs = wrong()
    if probs and not dry and done:
        for _ in range(4):
            time.sleep(5)
            probs = wrong()
            if not probs:
                break
    if probs and any("BESS sends to" in p for p in probs):
        stale = stale_next_hop_modules(upf_gateways(pod), mac_of, _bess_macs(pod))
        if dry:
            return True, "; ".join(done + [f"[dry-run] remove BESS modules {stale}; restart routectl in the UPF pod"])
        # routectl finds the right MAC on start but cannot wire the route to it while the route's gate still feeds the
        # old next hop's module (live 12-12, three: "Connection coreRoutes:0->0:coreDstMACC2DB561E197A failed, EBUSY" —
        # BESS kept sending to five's MAC after every routectl restart): the stale module goes first, then routectl
        for m in stale:
            out = _pod(pod, "bessd", ["bessctl", "delete", "module", m])
            done.append(f"BESS module {m} (a next hop that is not the gateway) removed"
                        + ("" if not _failed(out) else f" -> failed: {out.strip()[:120]}"))
        find = f"ps --name '^routectl$' --label io.kubernetes.pod.name={pod} --state Running -q"
        cid = (node_tools.crictl(find).strip().splitlines() or [""])[0]
        if cid and "[" not in cid:
            node_tools.crictl(f"stop {cid}")
            done.append(f"routectl restarted to re-program BESS ({cid[:12]})")
            for _ in range(12):
                time.sleep(5)
                probs = wrong()
                if not probs:
                    break
    left = [p for p in probs if not any(p.startswith(e + " ") for e in elsewhere or [])]
    if not done:
        return (not left), "every UPF next hop is resolved to its gateway's MAC (no-op)" if not left else "; ".join(left)
    return (not left), "; ".join(done) + f" | re-check: {'; '.join(left) or 'every next hop at its gateway MAC'}"


# AF_XDP-family modes: BESS reads each port through AF_XDP sockets bound to its first `workers` NIC queues; a flow the
# NIC's RSS hashes to any other queue goes to the pod's kernel and is lost (live 2026-10-29: 48 queues, BESS read 1 —
# the phone had a session, its packets never reached BESS, no internet)
XDP_MODES = ("af_xdp", "cndp")
UPF_CONF = "/etc/bess/conf/upf.jsonc"
_QSEEN: dict = {}                                   # (pod, ifname) -> per-queue rx packets at the last read
_RXSEEN: dict = {}                                  # (pod, side) -> (NIC rx packets, BESS rx packets) at the last read


def _kc(args: list[str]) -> str:
    """kubectl in the core namespace: this agent's own, else the node's (the infra-agent reaches the core namespace
    through its host access only — no pod, ConfigMap or NAD grant there)."""
    out = tools._kubectl(args)
    if _failed(out) or not out.strip():
        out = _hk(["-n", tools.NS, *args])
    return out


def _eupf_identity() -> dict:
    """upf_facts() for the eUPF: the same N3/N6 identity, read the eUPF's way — its pod's busybox `ip -o` (no -j / -d
    there), its attachments' kind and mode from their NetworkAttachmentDefinitions, its mode, DNN and UE pool from the
    deploy record (it has no upf.jsonc). The eUPF's kernel answers ARP (XDP passes it up), so the host need not pin
    its MACs: a pin is right only while it holds the CURRENT MAC (live 2026-10-30: a pin to the CNDP UPF's MAC,
    written by an agent repair while the deploy switched user planes, sent every GTP-U frame to a NIC no longer there)."""
    pod = tools.pod_with_container("eupf", "eupf") or _kc(
        ["get", "pods", "-l", "app.kubernetes.io/name=eupf", "--field-selector=status.phase=Running", "-o",
         "jsonpath={.items[0].metadata.name}"]).strip()
    if not pod or _failed(pod) or " " in pod:
        return {"error": "no eUPF pod found (the deploy record's user plane is the eUPF)"}
    rec = deploy_record()
    f = {"pod": pod, "upf_type": "eupf", "answers_arp": True, "gtppsc": None, "mode": rec.get("upf_mode"),
         "dnn": rec.get("dnn"), "ue_pool": rec.get("ue_pool")}
    status = _jload((_jload(_kc(["get", "pod", pod, "-o", "json"]), {}).get("metadata", {})
                     .get("annotations", {}).get("k8s.v1.cni.cncf.io/network-status", "[]")), [])
    nads = {n.get("interface"): n.get("name") for n in status if n.get("interface")}

    def sh(cmd):
        out = _pod(pod, "eupf", cmd)
        return _kc(["exec", pod, "-c", "eupf", "--", *cmd]) if _failed(out) or out.startswith("[no pod") else out
    for role, ifname in (("n3", "access"), ("n6", "core")):
        addr = sh(["ip", "-o", "-4", "addr", "show", "dev", ifname])
        link = sh(["ip", "-o", "link", "show", ifname])
        a = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", addr)
        m = re.search(r"link/ether ([0-9a-fA-F:]{17})", link)
        parent = re.search(rf"{re.escape(ifname)}@if(\d+)", link)
        nad = nads.get(ifname)
        name = str(nad).split("/")[-1] if nad else ""
        raw = _kc(["get", "network-attachment-definitions", name, "-o", "json"]) if name else ""
        cfg = _jload((_jload(raw, {}).get("spec") or {}).get("config", "") if name else "", {})
        kind = cfg.get("type")
        f.update({f"{role}_ifname": ifname, f"{role}_ip": a.group(1) if a else None,
                  f"{role}_prefix": int(a.group(2)) if a else None, f"{role}_mac": m.group(1).lower() if m else None,
                  f"{role}_kind": kind, f"{role}_mode": cfg.get("mode") or ("bridge" if kind == "macvlan" else None),
                  f"{role}_parent_index": int(parent.group(1)) if parent else None, f"{role}_nad": nad})
    return f


DEPLOY_WINDOW_MAX_S = 3600     # a mark older than this is a deploy that died, not one running


def deploy_changing() -> str:
    """'' unless the deploy agent is changing this core right now (its mark `changing` in ConfigMap tossi-deploy, set
    from its preflight to its end); then why no repair may run. A stale mark (a deploy agent that died) never holds."""
    d = _jload((_deploy_cm() or {}).get("changing") or "{}", {})
    try:
        age = time.time() - float(d.get("since") or 0)
    except (TypeError, ValueError):
        return ""
    if not d.get("since") or age > DEPLOY_WINDOW_MAX_S:
        return ""
    return (f"the deploy agent is changing this core ({int(age)} s, {d.get('where') or 'this server'}): no repair runs "
            "on a half-changed environment — its record says what changed when it is done")


def deploy_record() -> dict:
    """What the deploy agent recorded about this deployment (its ConfigMap tossi-deploy in the core namespace): the
    UPF's type, mode, ports, slice, DNNs... {} when there is none (a core deployed some other way)."""
    return _jload((_deploy_cm() or {}).get("record") or "{}", {})


DEPLOYMENT_CACHE_S = 30
CLOCK_SKEW_S = 60
_DEPLOYMENT = {"at": 0.0, "id": None, "since": 0.0}


def _deployment_now() -> dict:
    """The deploy record's view of this deployment, read at most every 30 s; a read that gets nothing keeps the last
    one known (a blind moment is not a new deployment)."""
    now = time.time()
    if _DEPLOYMENT["id"] is not None and now - _DEPLOYMENT["at"] < DEPLOYMENT_CACHE_S:
        return _DEPLOYMENT
    rec = deploy_record()
    if rec or _DEPLOYMENT["id"] is None:
        mode = str(rec.get("upf_mode") or "")
        _DEPLOYMENT["id"] = f"{rec.get('upf_type') or 'bess'}:{mode}" if mode else ""
        try:
            since = float(rec.get("deployed_at") or 0)
        except (TypeError, ValueError):
            since = 0.0
        _DEPLOYMENT["since"] = since if since <= now + CLOCK_SKEW_S else 0.0   # a clock ahead of ours: not known
    _DEPLOYMENT["at"] = now
    return _DEPLOYMENT


def deployment() -> str:
    """Which deployment this core is now — its user plane, 'type:mode' from the deploy agent's record ('eupf:af_xdp',
    'bess:dpdk'); '' for a core deployed some other way. The user plane is what changes how a datapath fault is fixed
    (live 2026-10-30: BESS -> eUPF, the learned neighbour fixes were all proven on BESS)."""
    return _deployment_now()["id"]


def deployed_since() -> float:
    """When the deploy agent last deployed this core (its record's deployed_at, epoch s); 0 when not known. What an
    investigation found before it is about pods and settings that are gone."""
    return _deployment_now()["since"]


def _deploy_cm() -> dict | None:
    """ConfigMap tossi-deploy's data: through this agent's own client, else the node's kubectl — the infra-agent has no
    ConfigMap grant in the core namespace (host access instead, operator decision 2026-09-25; live 2026-10-30 it read
    no record, took the eUPF for BESS and saw no eUPF at all)."""
    d = tools.configmap_data("tossi-deploy")
    if d:
        return d
    got = _jload(_hk(["-n", tools.NS, "get", "configmap", "tossi-deploy", "-o", "json"]), {})
    return dict(got.get("data") or {}) if isinstance(got, dict) else None


def upf_xdp_ports(pod: str) -> dict | None:
    """The UPF's AF_XDP ports {mode, queues, ports: {side: ifname}, source}, or None when the UPF does not read its
    ports through AF_XDP (af_packet, dpdk: no queue binding to check). The mode comes from the deploy agent's record;
    the running UPF's own upf.jsonc confirms it, and decides when there is no record."""
    conf = _jload("\n".join(l for l in _pod(pod, "bessd", ["cat", UPF_CONF]).splitlines()
                             if not l.strip().startswith("//")), {})
    rec = deploy_record()
    mode = str(conf.get("mode") or rec.get("upf_mode") or "")
    if mode not in XDP_MODES:
        return None
    src = ("deploy record + the UPF's upf.jsonc" if rec.get("upf_mode") == mode and conf.get("mode") else
           "the UPF's upf.jsonc" if conf.get("mode") else "deploy record")
    return {"mode": mode, "queues": max(1, int(conf.get("workers") or 1)), "source": src,
            "ports": {side: str((conf.get(side) or {}).get("ifname") or side) for side in ("access", "core")}}


def xdp_queue_spread(pod: str, ifname: str, queues: int) -> dict:
    """One AF_XDP port, two readings: `rss` — the queues the NIC's RSS table sends flows to (ethtool -x); `stray` —
    packets that landed on queues BESS does not read since the last reading (ethtool -S per-queue counters), else
    the pod kernel's UDP NoPorts rising (packets BESS never saw reach the pod's own stack). None = not readable."""
    tab = _pod(pod, "bessd", ["ethtool", "-x", ifname])
    rss = None if _failed(tab) else sorted({int(x) for ln in tab.split("RSS hash key")[0].splitlines()
                                            if re.match(r"^\s*\d+:", ln) for x in ln.split(":", 1)[1].split()
                                            if x.isdigit()}) or None
    st = _pod(pod, "bessd", ["ethtool", "-S", ifname])
    per = {int(m.group(1)): int(m.group(2)) for m in
           re.finditer(r"rx[-_]?(?:queue[-_])?(\d+)[._-]packets:\s*(\d+)", "" if _failed(st) else st)}
    how = "per-queue rx counters"
    if not per:                                      # no per-queue counters: the kernel's view of what BESS missed
        snmp = _pod(pod, "bessd", ["cat", "/proc/net/snmp"]).splitlines()
        udp = [ln.split() for ln in snmp if ln.startswith("Udp:")]
        if len(udp) >= 2 and "NoPorts" in udp[0]:
            per, how = {queues: int(udp[1][udp[0].index("NoPorts")])}, "the pod kernel's UDP NoPorts"
    key = (pod, ifname)
    prev, _QSEEN[key] = _QSEEN.get(key), per
    stray = None if prev is None else {q: n - prev.get(q, n) for q, n in per.items()
                                       if q >= queues and n - prev.get(q, n) > 0}
    return {"rss": rss, "stray": stray, "how": how}


def _bess_rx(pod: str, side: str) -> int | None:
    """Packets BESS has received on one port (bessctl show port <side>Fast), None when unreadable."""
    m = re.search(r"Inc/RX\s+packets:\s*([\d,]+)", _pod(pod, "bessd", ["bessctl", "show", "port", f"{side}Fast"]))
    return int(m.group(1).replace(",", "")) if m else None


def _host_port(pod: str, ifn: str, side: str) -> str:
    """The host's name of a port the UPF took (its alias in the pod, else the deploy record's port list)."""
    alias = next((l.get("ifalias") for l in _jload(_pod(pod, "bessd", ["ip", "-j", "link", "show", ifn]), [])
                  if l.get("ifalias")), "")
    ports = [x.strip() for x in str(deploy_record().get("upf_ports") or "").split(",") if x.strip()]
    return alias or (ports[("access", "core").index(side)] if len(ports) == 2 and side in ("access", "core") else "")


def _nic_rx(stats: str, queues: int) -> int | None:
    """Packets the NIC took in for BESS: on the queues BESS reads when the driver counts per queue, else its unicast +
    multicast + broadcast total, else rx_packets (drivers name them differently — live 2026-10-29 ice has no
    rx_packets)."""
    c = {k: int(v) for k, v in re.findall(r"^\s*([\w.]+):\s*(\d+)\s*$", stats, re.M)}
    per = [n for k, n in c.items() for m in [re.match(r"rx[-_]?(?:queue[-_])?(\d+)[._-]packets$", k)]
           if m and int(m.group(1)) < queues]
    if per:
        return sum(per)
    cast = [c[k] for k in ("rx_unicast", "rx_multicast", "rx_broadcast") if k in c]
    return sum(cast) if cast else c.get("rx_packets")


def xdp_receiving(pod: str, side: str, ifname: str, queues: int = 1) -> bool | None:
    """Does BESS still receive on this AF_XDP port? False when the NIC took in packets for it since the last reading
    and BESS's port counter did not move (its socket is dead — live 2026-10-29 after the queue count was changed under
    it: queue 0 +28 packets in 5 s, BESS +0); None until there are two readings to compare."""
    nic, bess = _nic_rx(_pod(pod, "bessd", ["ethtool", "-S", ifname]), queues), _bess_rx(pod, side)
    prev, _RXSEEN[(pod, side)] = _RXSEEN.get((pod, side)), (nic, bess)
    if prev is None or None in (nic, bess, *prev) or nic <= prev[0]:
        return None
    return bess > prev[1]


def fix_upf_xdp_queues(dry: bool = False) -> tuple[bool, str]:
    """An AF_XDP-family UPF whose NIC sends flows to queues BESS does not read, or whose AF_XDP socket receives nothing.
    In place only through the RSS table (ethtool -X equal N: the rings stay). Otherwise the UPF lets go of its ports:
    stopped, the queue count and table set on this server, started again. Never the queue count under a running UPF —
    live 2026-10-29 the driver rebuilt the rings and BESS received nothing after (the table had been refused:
    "Invalid argument")."""
    pod = _upf_pod()
    if not pod:
        return False, "no UPF datapath pod"
    x = upf_xdp_ports(pod)
    if not x:
        return True, "the UPF does not read its ports through AF_XDP (no-op)"
    n = x["queues"]

    def spreading(p: str, ifn: str) -> bool:
        return any(q >= n for q in (xdp_queue_spread(p, ifn, n)["rss"] or []))

    dead = [side for side, ifn in x["ports"].items() if xdp_receiving(pod, side, ifn, n) is False]
    todo = {side: ifn for side, ifn in x["ports"].items() if side not in dead and spreading(pod, ifn)}
    if not todo and not dead:
        return True, f"every AF_XDP port sends its flows to the {n} queue(s) BESS reads (no-op)"
    if dry:
        return True, (f"[dry-run] in the UPF pod: ethtool -X <port> equal {n}; else restart the UPF with {n} queue(s) "
                      f"set on {sorted(set(todo) | set(dead))}")
    done, restart = [f"{side}: BESS receives nothing on it" for side in dead], list(dead)
    for side, ifn in todo.items():
        c = ["ethtool", "-X", ifn, "equal", str(n)]
        out = _pod(pod, "bessd", c)
        if _failed(out):
            done.append(" ".join(c) + " -> refused: " + " ".join(out.split("[stderr]")[-1].split())[:160])
            restart.append(side)
        elif spreading(pod, ifn):
            done.append(" ".join(c) + " -> ran, still spreading")
            restart.append(side)
        else:
            done.append(" ".join(c) + " -> ok")
    if restart:                                      # the UPF lets go of its ports; the setting is made on this server
        ok, steps = _restart_upf_with_queues(pod, x, n)
        done += steps
        if not ok:
            return False, "; ".join(done)
        pod = _upf_pod() or pod
    left = [ifn for ifn in x["ports"].values() if spreading(pod, ifn)]
    deaf = _deaf_ports(pod, x, n) if restart else []
    return not left and not deaf, "; ".join(done) + (f" | re-check: ports still spreading {left or 'none'}, BESS "
                                                     f"receiving on {'all ports' if not deaf else 'none of ' + str(deaf)}")


def _deaf_ports(pod: str, x: dict, n: int, wait_s: float = 30.0) -> list[str]:
    """The AF_XDP ports BESS still receives nothing on, after up to `wait_s` of readings ([] = all receive)."""
    _RXSEEN.clear()
    for side, ifn in x["ports"].items():
        xdp_receiving(pod, side, ifn, n)
    end, deaf = time.time() + wait_s, list(x["ports"])
    while deaf and time.time() < end:
        time.sleep(5)
        deaf = [side for side in deaf if xdp_receiving(pod, side, x["ports"][side], n) is not True]
    return deaf


def _restart_upf_with_queues(pod: str, x: dict, n: int) -> tuple[bool, list[str]]:
    """Stop the UPF (its StatefulSet to 0 replicas — a patch, what the infra agent's role allows; `kubectl scale` needs
    statefulsets/scale, which it does not have: live 2026-10-29 "UPF stopped: failed"), set the queue count and RSS
    table on this server once its ports are back here, start the UPF again. Every step read back."""
    hosts = {side: _host_port(pod, x["ports"][side], side) for side in x["ports"]}
    if not all(hosts.values()):
        return False, ["cannot name the UPF's ports on this server to set them while it is stopped"]
    owner = tools._kubectl(["get", "pod", pod, "-o", "jsonpath={.metadata.ownerReferences[0].kind}/"
                                                     "{.metadata.ownerReferences[0].name}"]).strip()
    if not owner.startswith("StatefulSet/") or _failed(owner):
        return False, [f"the UPF pod {pod} is not run by a StatefulSet ({owner[:80] or 'unknown'}): not restarted"]
    sts = owner.split("/", 1)[1]
    steps = []

    def replicas(k: int) -> bool:
        out = tools._kubectl(["patch", "statefulset", sts, "--type", "merge", "-p", json.dumps({"spec": {"replicas": k}})])
        steps.append(f"statefulset/{sts} replicas={k}: " + ("ok" if not _failed(out) else
                     "failed: " + " ".join(out.split("[stderr]")[-1].split())[:140]))
        return not _failed(out)

    if not replicas(0):
        return False, steps
    for _ in range(36):                              # the pod gone (its ports come back to this server)
        if "NotFound" in tools._kubectl(["get", "pod", pod, "-o", "name"]) or not tools._kubectl(
                ["get", "pod", pod, "-o", "name"]).strip():
            break
        time.sleep(5)
    for side, port in hosts.items():
        for _ in range(18):
            if _node(f"test -e /sys/class/net/{port} && echo here").strip() == "here":
                break
            time.sleep(5)
        # the old UPF's XDP program stays attached to the NIC when its process dies: a new UPF joins it and its
        # sockets never see a packet (live 2026-10-29: the same program ids before and after a restart, BESS +0)
        out = _node(f"ip link set dev {port} xdp off 2>&1; ethtool -L {port} combined {n} 2>&1; "
                    f"ethtool -X {port} equal {n} 2>&1; ethtool -l {port} 2>&1; ip -d link show {port} 2>&1")
        got = re.search(r"Current hardware settings:.*?Combined:\s*(\d+)", out, re.S)
        xdp = re.search(r"prog/xdp id \d+", out)
        steps.append(f"{port} ({side}) on this server: " + (f"{got.group(1)} queue(s)" if got else
                     "queues not readable: " + " ".join(out.split())[:160]) + ("; an XDP program still attached"
                                                                               if xdp else "; no XDP program left"))
        if not got or int(got.group(1)) != n or xdp:
            replicas(1)                              # never leave the UPF stopped
            return False, steps
    ok = replicas(1)
    for _ in range(60):                              # a StatefulSet pod comes back under its own name
        if tools._kubectl(["get", "pod", pod, "-o", "jsonpath={.status.conditions[?(@.type==\"Ready\")].status}"]
                          ).strip() == "True":
            break
        time.sleep(5)
    else:
        steps.append(f"{pod} not Ready after 300 s")
        return False, steps
    steps.append(f"{pod} Ready")
    return ok, steps


def fix_ue_pool_route(dry: bool = False) -> tuple[bool, str]:
    f = upf_facts()
    if not (f.get("ue_pool") and f.get("n6_ip")):
        return False, "cannot derive UE pool / UPF N6 address"
    dev = _route_get(f["n6_ip"]).get("dev")
    done = _apply([f"ip route replace {f['ue_pool']} via {f['n6_ip']} dev {dev}"], dry)
    ok, re_ = (True, "dry-run") if dry else _recheck("host-ue-pool-route")
    return ok, "; ".join(done) + f" | re-check: {re_}"


def fix_ue_pool_nat(dry: bool = False) -> tuple[bool, str]:
    f = upf_facts()
    wan = _route_get("8.8.8.8").get("dev")
    if not (f.get("ue_pool") and wan):
        return False, "cannot derive UE pool / internet egress interface"
    rule = f"POSTROUTING -s {f['ue_pool']} -o {wan} -j MASQUERADE"
    done = _apply([f"iptables -t nat -C {rule} 2>/dev/null || iptables -t nat -A {rule}"], dry)
    ok, re_ = (True, "dry-run") if dry else _recheck("host-ue-pool-nat")
    return ok, "; ".join(done) + f" | re-check: {re_}"


def fix_upf_vf_link(dry: bool = False) -> tuple[bool, str]:
    """Keep the UPF's own VFs up (link-state enable) where their port has no carrier — the VFs found live by the UPF's
    port MACs, nothing else on the NIC is touched; re-checked after."""
    f = upf_facts()
    vfs = vfs_by_mac(_node("ip -j link show"))
    mine = [vfs[m] for m in {str(f.get("n3_mac") or "").lower(), str(f.get("n6_mac") or "").lower()} if m in vfs]
    if not mine:
        return False, "the UPF's ports are not VFs on this host (or the UPF's MACs cannot be read)"
    todo = [v for v in mine if not v["pf_carrier"] and v["link_state"] != "enable"]
    if not todo:
        return True, "the UPF's VFs are up already (no-op)"
    done = _apply([f"ip link set {v['pf']} vf {int(v['vf'])} state enable" for v in todo], dry)
    ok, re_ = (True, "dry-run") if dry else _recheck("host-upf-vf-link-")
    return ok, "; ".join(done) + f" | re-check: {re_}"


def fix_ip_forward(dry: bool = False) -> tuple[bool, str]:
    done = _apply(["sysctl -w net.ipv4.ip_forward=1"], dry)
    ok, re_ = (True, "dry-run") if dry else _recheck("host-ip-forward")
    return ok, "; ".join(done) + f" | re-check: {re_}"


def fix_upf_subnet_route(dry: bool = False) -> tuple[bool, str]:
    """Restore the connected route to each UPF subnet on the host interface that owns it (re-derived live)."""
    bad = [i for i in check_invariants(fresh=True) if i["id"].startswith("host-upf-route-") and i["ok"] is False]
    if not bad:
        return True, "UPF subnet routes already on-link (no-op)"
    if any(not i.get("dev") for i in bad):
        return False, "; ".join(i["evidence"] for i in bad if not i.get("dev"))
    done = _apply([f"ip route replace {i['subnet']} dev {i['dev']} proto kernel scope link src {i['host_ip']}"
                   for i in bad], dry)
    ok, re_ = (True, "dry-run") if dry else _recheck("host-upf-route-")
    return ok, "; ".join(done) + f" | re-check: {re_}"


HOST_KUBECTL = node_tools.KUBECTL_SH          # the node's own kubectl, found when the command runs


def _hk(args: list[str], timeout: int = 40, stdin: str | None = None) -> str:
    """kubectl on the NODE with the node's own credentials (operator decision 2026-09-25: the infra-agent
    runs these through its host access instead of a new RBAC grant per action). The node may be another server
    (over SSH): a file this pod wrote is not there — pass content on `stdin` (e.g. --patch-file /dev/stdin)."""
    import shlex
    return _node(f"{HOST_KUBECTL} {' '.join(shlex.quote(a) for a in args)}", timeout=timeout, stdin=stdin)


def _nad_users(ns: str, names: set[str]) -> list[str]:
    pods = _jload(_hk(["-n", ns, "get", "pods", "-o", "json"]), {}).get("items", [])
    users = []
    for p in pods:
        st = (p.get("metadata") or {}).get("annotations", {}).get("k8s.v1.cni.cncf.io/network-status", "")
        if any(n in st for n in names):
            users.append(p["metadata"]["name"])
    return users


def _wait_pod_ready(ns: str, pod: str) -> bool:
    deadline = time.time() + UPF_RESTART_WAIT_S
    time.sleep(10)
    while time.time() < deadline:                        # poll, do not blind-sleep
        st = _jload(_hk(["-n", ns, "get", "pod", pod, "-o", "json"]), {}).get("status", {})
        cs = st.get("containerStatuses") or []
        if st.get("phase") == "Running" and cs and all(c.get("ready") for c in cs):
            return True
        time.sleep(6)
    return False


def fix_upf_l2_adjacency(dry: bool = False) -> tuple[bool, str]:
    """The host and the UPF meet on L2 as sibling bridge-mode macvlans of the UPF's DEPLOYED NIC. Repairs, in order:
    (1) an attachment that drifted from the NIC its Helm release declares goes back to it (the pod is recreated: a
    macvlan's parent is fixed at creation); (2) a host address that competes for the UPF's subnet on another
    interface is removed, when a host macvlan sibling on the deployed NIC holds the subnet and the competitor is not
    the default-route interface. The UPF is NEVER moved onto a host interface (live 2026-10-29: that made it a
    macvlan child of the host's own NIC, which by construction can never exchange frames with it). Re-checked;
    everything this run changed is rolled back when it does not verify."""
    inv = check_invariants(fresh=True)
    bad = [i for i in inv if i["id"].startswith(("l2-adjacency-", "host-subnet-shared-")) and i["ok"] is False]
    if not bad:
        return True, "UPF macvlans already share the host's NIC (no-op)"
    pod = next((i.get("pod") for i in inv if i.get("pod")), None)
    plan, old_cfg = [], {}
    for i in inv:
        if not i["id"].startswith("l2-adjacency-"):
            continue
        nad, want, have = i.get("nad"), i.get("declared_parent"), i.get("pod_parent")
        if not (nad and want and have and want != have and pod):
            continue
        ns, name = nad.split("/", 1) if "/" in nad else (NS, nad)
        cfg = _jload((_jload(_hk(["-n", ns, "get", "network-attachment-definitions", name, "-o", "json"]), {})
                      .get("spec") or {}).get("config", ""), None)
        if not isinstance(cfg, dict):
            return False, f"cannot read the attachment {nad}"
        old_cfg[(ns, name)] = json.dumps(cfg)
        plan.append((ns, name, {**cfg, "master": want}, have, want))
    host, undo_host = [], []
    for i in inv:
        if not (i["id"].startswith("host-subnet-shared-") and i["ok"] is False):
            continue
        for ifn, addr in i.get("drop") or []:
            host.append(f"ip addr del {addr}/{i['prefix']} dev {ifn}")
            undo_host.append(f"ip addr add {addr}/{i['prefix']} dev {ifn}")
    if not plan and not host:
        return False, ("no safe repair: " + " | ".join(i["evidence"] for i in bad)[:600]
                       + " — the UPF is not moved onto a host interface; the host side needs the operator")
    if plan:
        users = _nad_users(plan[0][0], {n for _, n, *_ in plan})
        if users and users != [pod]:
            return False, f"precondition: attachments {[n for _, n, *_ in plan]} are also used by {users}"
    desc = "; ".join([f"attachment {n}: master {o} -> {t} (as deployed)" for _, n, _, o, t in plan]
                     + [f"host: {c}" for c in host])
    if dry:
        return True, f"[dry-run] {desc}" + (f"; recreate pod {pod}" if plan else "")

    def put(cfgs: dict) -> list[str]:
        errs = []
        for (ns_, name_), c in cfgs.items():
            out = _hk(["-n", ns_, "patch", "network-attachment-definitions", name_, "--type", "merge",
                       "-p", json.dumps({"spec": {"config": c}})])
            if _failed(out):
                errs.append(f"{name_}: {out.strip()[-160:]}")
        return errs
    done = _apply(host, False) if host else []
    if any(not d.endswith("-> ok") for d in done):
        _apply(undo_host, False)
        return False, f"host change failed ({done}); undone"
    if plan:
        errs = put({(n_, nm): json.dumps(c) for n_, nm, c, _, _ in plan})
        if errs:
            put(old_cfg)
            _apply(undo_host, False)
            return False, f"patch failed ({errs}); attachments and host restored"
        _hk(["-n", plan[0][0], "delete", "pod", pod, "--wait=false"])
        if not _wait_pod_ready(plan[0][0], pod):
            put(old_cfg)
            _apply(undo_host, False)
            _hk(["-n", plan[0][0], "delete", "pod", pod, "--wait=false"])
            return False, f"{desc}: {pod} did not come back Ready; ROLLED BACK"
    ok, re_ = _recheck("l2-adjacency-")
    _, re2 = _recheck("host-subnet-shared-")
    if not ok:
        if plan:
            put(old_cfg)
            _hk(["-n", plan[0][0], "delete", "pod", pod, "--wait=false"])
        _apply(undo_host, False)
        return False, f"{desc} did not verify ({re_}); ROLLED BACK"
    nok, ndetail = fix_upf_neighbors()                    # a recreated pod carries new MACs: re-pin (idempotent)
    return ok and nok, (f"{desc}" + (f"; recreated {pod}" if plan else "") + f" | re-check: {re_}"
                        + (f"; {re2}" if re2 != "no such invariant" else "") + f" | neighbours: {ndetail}")


def fix_n3_route(dry: bool = False) -> tuple[bool, str]:
    from TossiANAF_core import n3path                       # imports this module: resolved at call time
    return n3path.fix_n3_route(dry)


FIXERS = {"fix-upf-subnet-route": fix_upf_subnet_route, "fix-upf-l2-adjacency": fix_upf_l2_adjacency,
          "fix-n3-route": fix_n3_route,
          "fix-upf-neighbor": fix_upf_neighbors,
          "fix-upf-gateway-neighbor": fix_upf_gateway_neighbors,
          "fix-upf-xdp-queues": fix_upf_xdp_queues,
          "fix-ue-pool-route": fix_ue_pool_route, "fix-ue-pool-nat": fix_ue_pool_nat,
          "fix-ip-forward": fix_ip_forward, "fix-upf-vf-link": fix_upf_vf_link}


# --------------------------------------------------------------------------- sharing
def publish(trace: dict, invariants: list[dict]) -> None:
    import urllib.request
    body = json.dumps({"trace": trace, "invariants": invariants, "ts": time.time()}, default=str).encode()
    try:
        req = urllib.request.Request(f"{STATUS_API_URL}/api/v1/agents/datapath", body,
                                     config.auth_headers())
        urllib.request.urlopen(req, timeout=5).close()
    except Exception:  # noqa: BLE001
        pass


def fetch_published() -> dict | None:
    """Latest facts published by the infra-agent (fresh only) — how agents without host access see them."""
    import urllib.request
    try:
        with urllib.request.urlopen(f"{STATUS_API_URL}/api/v1/agents/datapath", timeout=5) as r:
            d = json.loads(r.read())
        return d if d.get("ts") and time.time() - float(d["ts"]) <= TRACE_MAX_AGE_S else None
    except Exception:  # noqa: BLE001
        return None


def published_facts(probes: dict | None = None) -> list[dict]:
    """Every user-plane fact for this cycle: the infra-agent's own probe output, else the fresh published
    copy. Nothing fresh -> ONE unknown fact, so silence can never read as health."""
    p = probes or {}
    inv, tr = p.get("datapath_invariants"), p.get("datapath_trace")
    if inv is None:
        pub = fetch_published() or {}
        inv, tr = pub.get("invariants"), pub.get("trace")
    if inv is None:
        return [fact("datapath-facts", None, "infra", "no fresh user-plane facts published by the infra-agent",
                     source="status-api")]
    return list(inv) + list((tr or {}).get("hops") or [])
