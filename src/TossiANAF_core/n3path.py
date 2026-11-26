# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The N3 (GTP-U) path between servers: the gNB's CU-UP on one server, the UPF on another.

Each infra instance acts on its own server only, so the two ends meet through the facts the master merges:
  - the server that hosts the UPF publishes `upf-n3-at:<UPF N3 address>` with its own host addresses;
  - the server where a gNB N3 address the SMF programmed is LOCAL (routed to a local interface, no gateway — e.g. the
    CU-UP pod) publishes `gnb-n3-at:<address>` with its host addresses.
Then each end checks its own route toward the other: the gNB's server must send the UPF's N3 address to an address
of the UPF's server it reaches on-link, and the UPF's server must send the gNB's N3 address back the same way.

Live 2026-10-29: the CU-UP on three sent GTP-U to 192.168.252.3, three delivered it to an old core's UPF with the same
address on its own network, then (once that was removed) to the LAN router; the UPF on one never saw a packet. No fact
failed: each server's own hops looked fine.
"""
from __future__ import annotations

import ipaddress
import json

from TossiANAF_core import datapath, target
from TossiANAF_core.model import fact

# interfaces that are not a server's own network address: pod, overlay, tunnel and container links
_NOT_HOST = ("lo", "cali", "flannel", "cni", "docker", "vxlan", "tunl", "kube", "veth", "virbr", "br-", "cilium",
             "lxc", "wg", "tailscale", "genev", "nodelocal")


def _host_addrs(exclude_nets: list[str] = ()) -> list[str]:
    """This server's own IPv4 addresses (not pod / overlay / tunnel links, not the UPF's own subnets)."""
    nets = [ipaddress.ip_network(n, strict=False) for n in exclude_nets if n]
    out = []
    for a in datapath._jload(datapath._node("ip -j -4 addr show"), []):
        name = str(a.get("ifname") or "")
        if name.startswith(_NOT_HOST):
            continue
        for ai in a.get("addr_info") or []:
            ip = ai.get("local")
            if ip and ai.get("scope", "global") == "global" and not any(ipaddress.ip_address(ip) in n for n in nets):
                out.append(ip)
    return out


def _local(addr: str) -> bool:
    """`addr` lives on this server: routed to a local interface without a gateway, not out of the default route."""
    rt = datapath._route_get(addr)
    if not rt.get("dev") or rt.get("gateway"):
        return False
    return rt.get("dev") != datapath._route_get("8.8.8.8").get("dev") or rt.get("dev") == "lo"


def _via(peer_addrs: list[str]) -> str | None:
    """The first address of the peer server this server reaches on-link (no gateway on the way)."""
    for a in peer_addrs:
        rt = datapath._route_get(a)
        if rt.get("dev") and not rt.get("gateway"):
            return a
    return None


def _merged() -> dict:
    from TossiANAF_core import actgate
    return {f["id"]: f for f in actgate._all_facts() or []}


def _gnb_n3_addrs(merged: dict) -> list[str]:
    """Every gNB N3 address known: the ones the SMF programmed (gnb-n3) and the CU-UPs' own open N3 GTP-U sockets
    (cu-gtpu, the kernel's truth — known with no session up; live 2026-10-29: right after an agent restart no session
    had been logged, so the SMF's list was empty and the path went unchecked)."""
    out = set()
    for f in merged.values():
        if f["id"] == "gnb-n3":
            out |= {str(a) for a in f.get("addrs") or []}
        elif f["id"].startswith("cu-gtpu:"):
            for b in f.get("bound") or []:
                ip, _, port = str(b).rpartition(":")
                if port == str(datapath.GTPU_PORT) and ip not in ("0.0.0.0", "127.0.0.1", ""):
                    out.add(ip)
    return sorted(out)


def facts() -> list[dict]:
    """This server's end of every N3 path: what it hosts (published for the other end) and its route toward the other
    end. [] when this server takes part in no N3 path."""
    out, merged = [], _merged()
    here = target.here() or "this server"
    upf = datapath.upf_facts()
    upf_ip = None if upf.get("error") else upf.get("n3_ip")
    upf_nets = [f"{upf.get(f'{r}_ip')}/{upf.get(f'{r}_prefix')}" for r in ("n3", "n6") if upf.get(f"{r}_ip")] \
        if upf_ip else []
    mine = _host_addrs(upf_nets)
    if upf_ip:
        out.append(fact(f"upf-n3-at:{upf_ip}", True, "infra", f"UPF N3 {upf_ip} is on {here} (host addresses {mine})",
                        source="UPF pod interfaces + host ip addr", scope=f"N3 endpoint on {here}",
                        upf_n3=upf_ip, server=here, server_addrs=mine))
    gnbs = _gnb_n3_addrs(merged)
    local_gnbs = [a for a in gnbs if _local(a)]
    for a in local_gnbs:
        out.append(fact(f"gnb-n3-at:{a}", True, "infra", f"gNB N3 {a} is on {here} (host addresses {mine})",
                        source="SMF gNB N3 addresses + host ip route get", scope=f"N3 endpoint on {here}",
                        gnb_n3=a, server=here, server_addrs=mine))
    # inside the netns that owns each local gNB N3 address: the UPF must be reached through that N3 interface itself
    for a in local_gnbs:
        for f in merged.values():
            if f["id"].startswith("upf-n3-at:") and not upf_ip:
                pr = _pod_route_fact(a, f["upf_n3"])
                if pr:
                    out.append(pr)
    # the gNB's server -> the UPF on another server
    for f in merged.values():
        if not f["id"].startswith("upf-n3-at:") or not local_gnbs or upf_ip:
            continue
        out.append(_route_fact(f"n3-route:{f['upf_n3']}@{here}", f["upf_n3"], f.get("server_addrs") or [],
                               f"the gNB on {here} sends uplink GTP-U to the UPF N3 {f['upf_n3']} on {f.get('server')}"))
    # the UPF's server -> each gNB on another server
    if upf_ip:
        for f in merged.values():
            if f["id"].startswith("gnb-n3-at:") and f.get("gnb_n3") not in local_gnbs:
                out.append(_route_fact(f"n3-return-route:{f['gnb_n3']}", f["gnb_n3"], f.get("server_addrs") or [],
                                       f"the UPF on {here} sends downlink GTP-U to the gNB N3 {f['gnb_n3']} on "
                                       f"{f.get('server')}"))
    return out


def _netns_holding(addr: str) -> tuple[str, str] | None:
    """(netns name, interface) of the pod network namespace on this server that holds `addr` — the CNI's named
    namespaces (/var/run/netns/cni-*), where containerd puts every pod."""
    out = datapath._node(f"for n in $(ip netns list 2>/dev/null | cut -d' ' -f1); do ip -n $n -o -4 addr 2>/dev/null | "
                         f"awk -v a='{addr}/' -v n=$n 'index($4, a)==1 {{print n, $2; exit}}'; done | head -1")
    parts = out.strip().split()
    return (parts[0], parts[1]) if len(parts) == 2 and not datapath._failed(out) else None


def _pod_route_fact(gnb: str, upf_n3: str) -> dict | None:
    """The pod that owns the gNB N3 address must reach the UPF through that N3 interface: out of another one (its
    cluster interface) the packets carry the N3 source on the wrong link and the host drops them as spoofed (reverse-
    path check). Live 2026-10-29: the CU's N3 network routed an old core's UPF subnet (192.168.152.0/24) only, so
    GTP-U to TossiCore's UPF left eth0 and three dropped every packet."""
    ns = _netns_holding(gnb)
    if not ns:
        return None
    netns, ifn = ns
    rt = datapath._jload(datapath._node(f"ip -n {netns} -j route get {upf_n3} from {gnb}"), [{}])
    rt = rt[0] if isinstance(rt, list) and rt else {}
    gw = None
    for a in datapath._jload(datapath._node("ip -j -4 addr show"), []):
        for ai in a.get("addr_info") or []:
            if ai.get("local") and ai.get("prefixlen") and ai["local"] != gnb and \
                    ipaddress.ip_address(gnb) in ipaddress.ip_network(f"{ai['local']}/{ai['prefixlen']}", strict=False):
                gw = ai["local"]
    ok = rt.get("dev") == ifn
    why = (f"the pod holding gNB N3 {gnb} ({netns}, {ifn}) sends to the UPF N3 {upf_n3} out of {ifn}" if ok else
           f"the pod holding gNB N3 {gnb} ({netns}) sends GTP-U to the UPF N3 {upf_n3} out of "
           f"{rt.get('dev') or 'no route'}, not its N3 interface {ifn}: the packets carry the N3 source on another link "
           f"and this server drops them (reverse-path check)" + (f"; {gw} is this server's side of that N3 network"
                                                                  if gw else ""))
    return fact(f"n3-pod-route:{gnb}", ok, "infra", why, source="ip -n <pod netns> route get + host ip addr",
                scope=f"pod netns {netns}", fix="fix-n3-route" if gw and not ok else None, dst=upf_n3, via=gw,
                netns=netns, dev=ifn, datapath=True, **({} if ok else {"cause_measured": True}))


def _route_fact(fid: str, dst: str, peer_addrs: list[str], what: str) -> dict:
    rt, via = datapath._route_get(dst), _via(peer_addrs)
    ok = bool(rt.get("gateway")) and rt.get("gateway") in peer_addrs
    if ok:
        why = f"{what}: routed via {rt['gateway']}, an address of that server"
    else:
        hop = f"via {rt['gateway']} dev {rt.get('dev')}" if rt.get("gateway") else f"on-link dev {rt.get('dev')}"
        why = (f"{what}, but this server routes {dst} {hop} — not to that server (its addresses {peer_addrs}): "
               f"the packets never reach it" + (f"; it is reachable via {via}" if via else
                                                "; none of its addresses is on-link from here"))
    return fact(fid, ok, "infra", why, source="host ip route get + the other server's published N3 endpoint",
                scope=f"route to {dst}", fix="fix-n3-route" if via else None, dst=dst, via=via,
                datapath=True,            # every UE packet between this gNB and this UPF crosses this route
                **({} if ok else {"cause_measured": True}))


def fix_n3_route(dry: bool = False) -> tuple[bool, str]:
    """Route each N3 peer address this server sends to the wrong place via the peer server's on-link address (a /32:
    nothing else on the way changes). Re-checked; the routes this run added are removed when it does not verify."""
    bad = [f for f in facts() if f["id"].startswith(("n3-route:", "n3-return-route:", "n3-pod-route:"))
           and f["ok"] is False]
    if not bad:
        return True, "N3 routes between servers already correct (no-op)"
    todo = [f for f in bad if f.get("via")]
    if not todo:
        return False, "no on-link address of the other server: " + " | ".join(f["evidence"] for f in bad)[:400]
    def ip(f: dict) -> str:                          # inside the pod's netns for a pod route, else on the host
        return f"ip -n {f['netns']}" if f.get("netns") else "ip"
    cmds = [f"{ip(f)} route replace {f['dst']}/32 via {f['via']}" + (f" dev {f['dev']}" if f.get("netns") else "")
            for f in todo]
    if dry:
        return True, "[dry-run] " + "; ".join(cmds)
    done = datapath._apply(cmds, False)
    again = {f["id"]: f for f in facts()}
    left = [f["id"] for f in todo if (again.get(f["id"]) or {}).get("ok") is not True]
    if left or any(not d.endswith("-> ok") for d in done):
        datapath._apply([f"{ip(f)} route del {f['dst']}/32 via {f['via']}" for f in todo], False)
        return False, f"{done} did not verify ({left}); the routes were removed again"
    return True, "; ".join(done) + " | re-check: " + json.dumps({f["id"]: "ok" for f in todo})
