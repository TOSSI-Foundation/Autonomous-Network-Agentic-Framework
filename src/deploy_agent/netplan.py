# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
netplan.py — the UPF's whole host network, planned by the deploy agent from what the host is (upf_modes.probe) and the
user's few answers: which interfaces the UPF gets for access (N3) and core (N6), the host's gateways, addresses, the
UE-pool route, NAT, forwarding, static neighbours, and a boot unit that puts it all back after a reboot. Pure: the same
facts always give the same plan; nothing is changed here (engine runs the plan's steps after the user's yes).

How the ports are taken, per mode (any server — every rule reads the host):
  af_packet       macvlans on one NIC (the server's network NIC unless named); the host gets macvlan gateways
  dpdk            two VFs (vfio-pci) on an SR-IOV PF with link — that PF may be the server's own network NIC: it keeps the
                  host's networking, only its VFs go to DPDK; the host's gateway addresses sit on the PF (the NIC's
                  internal switch carries PF <-> VF). Else two spare PFs bound to vfio-pci.
  af_xdp / cndp   two spare PFs with native XDP (zero-copy needs PFs), moved into the UPF.
  whole PFs       the UPF owns the ports, so the core side needs a router on that link: asked (core_gateway).
A PF that already hosts VFs is never re-carved (changing its VF count destroys the VFs something uses).
Links: an up NIC's carrier is read; a down NIC is brought up during prepare and checked for carrier, and put back down
if it has none — "no link on X".
"""
from __future__ import annotations

import ipaddress
import os

from deploy_agent import upf_modes

DEFAULT_ADDR = {"access": {"subnet": "192.168.252.0/24", "upf": 3, "gw": 1},
                "core": {"subnet": "192.168.250.0/24", "upf": 3, "gw": 1}}


# the subnets the UPF's sides may use, in order (Q194, live 2026-11-30: every server took 192.168.250.0/24 and
# 192.168.252.0/24; on one LAN, another server's gateway answered for 192.168.250.1 and the UEs' internet went there).
# The first subnet whose gateway address no OTHER machine on this server's network answers for is taken.
# Three candidates a side ran out on a LAN of several TOSSI servers (live 12-12, three: all six gateway addresses were
# other machines', the defaults were kept, and five answered for three's N6 gateway: BESS sent the UEs' internet to five
# and the agents' repair could never verify). The list goes on with pairs that are rarely used; the probe asks for all.
CANDIDATES = {"access": ["192.168.252.0/24", "192.168.242.0/24", "192.168.232.0/24"]
              + [f"192.168.{n}.0/24" for n in range(228, 199, -4)],
              "core": ["192.168.250.0/24", "192.168.240.0/24", "192.168.230.0/24"]
              + [f"192.168.{n}.0/24" for n in range(226, 199, -4)]}


def candidate_ips() -> list[str]:
    """every candidate gateway address (what the host probe asks the network about)"""
    return [str(ipaddress.ip_network(x).network_address + 1) for side in CANDIDATES for x in CANDIDATES[side]]


def choose_addressing(v: dict, bp: dict) -> tuple[dict, str]:
    """(addressing, what was said): the UPF's subnets for this server. An addressing the operator set is kept as it is;
    without the probe's answers, the defaults as before. A gateway address answered by a MAC that is not this server's
    is another machine's: that subnet is skipped."""
    cur = (bp.get("upf") or {}).get("addressing") or {}
    if cur and not cur.get("_chosen"):
        return {}, ""
    claims, mine = v.get("claims"), {m.lower() for m in v.get("my_macs") or []}
    if claims is None:
        return {}, ""
    out, said = {"_chosen": True}, []
    for side, subs in CANDIDATES.items():
        gw = lambda x: str(ipaddress.ip_network(x).network_address + 1)  # noqa: E731
        free = [x for x in subs if not [m for m in claims.get(gw(x), []) if m.lower() not in mine]]
        pick = free[0] if free else subs[0]
        if not free:
            said.append(f"every {side} subnet's gateway is answered by another machine: {subs[0]} kept")
        elif pick != subs[0]:
            said.append(f"{side}: {gw(subs[0])} is another machine's on this network, so {pick}")
        out[side] = {"subnet": pick, "upf": 3, "gw": 1}
    return out, "; ".join(said)


def _ip(subnet: str, host: int) -> str:
    n = ipaddress.ip_network(subnet)
    return f"{n.network_address + host}/{n.prefixlen}"


def link(n: dict) -> str:
    """'up' (carrier), 'down' (admin down: carrier unknown until brought up), 'no-carrier' (up, nothing on the wire)."""
    if n.get("state") == "up":
        return "up" if n.get("carrier") is not False else "no-carrier"
    return "down"


def vf_parent_ok(n: dict) -> str:
    """'' when this PF can be given new VFs for the UPF, else why not. Its own use (the server's network, PTP, addresses)
    does not stop it: the PF keeps all of that; only existing VFs (re-carving destroys them) or no SR-IOV do."""
    if n.get("is_vf"):
        return "it is a VF itself"
    # its own VFs are re-made; a whole port the UPF holds in its pod is not "own VFs": VFs on it count as anyone's
    own_vfs = n.get("own_upf") and not n.get("in_upf")
    if n.get("numvfs") and not ours(n) and not own_vfs and not upf_modes.leftover_vfs(n):
        return f"it already hosts {n['numvfs']} VF(s) — changing that would destroy them"
    if (n.get("vfs") or 0) < 2:
        return "no SR-IOV (it cannot make VFs)"
    if n["driver"] not in upf_modes.LIMITS["dpdk"]["drivers"]:
        return f"its driver {n['driver'] or 'none'} has no DPDK support"
    if link(n) == "no-carrier":
        return "it has no link (no cable, or the other end is down)"
    return ""


# A VF bound to vfio-pci cannot be removed while a program holds it: the kernel asks it to let go ("Relaying device
# request to user") and the write to sriov_numvfs waits for ever — and so does everything that reads the VF count
# (live 2026-10-29: the DPDK UPF held its VFs, the AF_XDP deploy hung at its first step). The UPF is stopped first;
# the core step makes it again in the new mode. ({kube} and {namespace} are the blueprint's, filled in when run.)
STOP_UPF = ("{kube} -n {namespace} scale statefulset -l app=upf --replicas=0 >/dev/null 2>&1; "
            "{kube} -n {namespace} scale deployment -l app.kubernetes.io/name=eupf --replicas=0 >/dev/null 2>&1; "
            "{kube} -n {namespace} wait --for=delete pod -l app=upf --timeout=180s >/dev/null 2>&1; "
            "{kube} -n {namespace} wait --for=delete pod -l app.kubernetes.io/name=eupf --timeout=180s >/dev/null 2>&1 "
            "|| true")


def _upf_type(bp: dict) -> str:
    from deploy_agent import blueprint
    return blueprint.upf_type(bp.get("upf") or {})


def choose_ports(mode: str, v: dict, named: list[str] | None = None) -> dict:
    """{kind: macvlan|vf|pf, parent, ports: [access, core], prepare: [{does, cmds}], why, warn} — the interfaces the
    UPF gets. `why` set = it cannot here (the reason, in words)."""
    default = v.get("default_nic") or ""
    nics = {n["name"]: n for n in v.get("nics") or []}
    named = [x for x in (named or []) if x]
    prep: list[dict] = []

    def up(names):                                     # bring down NICs up, check carrier (engine verifies after)
        held = [x for x in names if nics[x].get("in_upf")]
        upf_type = v.get("upf_type") or "bess"
        # inside the running UPF's pod: it lets go of them only for ANOTHER mode — a redeploy in the mode it runs keeps
        # it running (its ports are in place exactly because this plan is applied)
        if held and v.get("own_mode") and v["own_mode"] == f"{upf_type}:{mode}":
            held = []
        if held:
            prep.append({"auto": True, "does": f"stop the running UPF so {', '.join(held)} come back to this server (the user plane "
                                 f"changes mode)",
                         "cmds": [STOP_UPF] + [c for x in held for c in (
                             f"for i in $(seq 1 30); do [ -e /sys/class/net/{x} ] && exit 0; sleep 2; done; "
                             f"echo '{x} did not come back from the UPF'; exit 1",
                             *_bring_up(x))]})
        for x in names:
            if nics[x].get("in_upf"):
                # it comes back from the UPF's pod with the VFs its PCI device has (read there): an earlier setup's
                # unused ones go after it is back, as on any port (live 2026-11-04 enp101s0f0: 1 VF, read as none)
                if (k := upf_modes.leftover_vfs(nics[x])) and not ours(nics[x]):
                    prep.append(_remove_leftover_vfs(x, k))
                continue
            if nics[x].get("own_upf") and mode != "dpdk" and (nics[x].get("numvfs") or nics[x].get("addrs")):
                # (only while something is left to take back: once done, the port is simply free)
                prep.append({"auto": True, "does": f"stop the DPDK UPF, then take back this deploy agent's own VFs and UPF gateways on "
                                     f"{x} (the user plane changes mode)",
                             "cmds": [STOP_UPF] + [f"ip addr del {a} dev {x} 2>/dev/null || true"
                                                   for a in nics[x].get("addrs") or []]
                             + [f"echo 0 > /sys/class/net/{x}/device/sriov_numvfs"]})
            elif (k := upf_modes.leftover_vfs(nics[x])) and not ours(nics[x]):
                prep.append(_remove_leftover_vfs(x, k))
            if link(nics[x]) == "down":
                prep.append({"auto": True, "does": f"bring {x} up and check it has link", "cmds": _bring_up(x)})

    if mode == "af_packet":
        parent = named[0] if named else default
        # the parent may be a bridge, bond or VLAN (the server's network on a VM host, a bonded or VLAN server)
        logical = {x["name"]: x for x in v.get("ifaces") or []}
        n = nics.get(parent) or logical.get(parent)
        if not n:
            return {"why": f"there is no interface called {parent}" if parent else
                    "this server has no default route and no physical NIC with an IPv4 address and link — name the NIC "
                    "the user plane should use"}
        if link(n) == "no-carrier":
            return {"why": f"{parent} has no link (no cable, or the other end is down)"}
        if parent in nics:
            up([parent])
        return {"kind": "macvlan", "parent": parent, "ports": [f"{parent}:access", f"{parent}:core"], "prepare": prep}

    if mode == "dpdk":
        lim = upf_modes.LIMITS["dpdk"]
        if named:                                      # the user's choice: whole PFs, or 'pf' meaning VFs on it
            if len(named) == 1:
                n = nics.get(named[0])
                why = vf_parent_ok(n) if n else f"there is no NIC called {named[0]}"
                if why:
                    return {"why": f"{named[0]}: {why}"}
                return _vf_plan(n, prep, up)
            bad = [f"{x}: {upf_modes.busy(nics[x], default) or 'no DPDK driver'}" if x in nics else f"no NIC {x}"
                   for x in named if x not in nics or upf_modes.busy(nics[x], default)
                   or nics[x]["driver"] not in lim["drivers"]]
            if bad:
                return {"why": "; ".join(bad)}
            up(named[:2])
            return {"kind": "pf", "ports": named[:2], "prepare": prep, "needs": ["core_gateway"]}
        hosts = [n for n in v.get("nics") or [] if not vf_parent_ok(n)]
        # the PF with our VFs already (repeat deploys keep it), then a spare PF with link, the network NIC last
        proven = set(v.get("proven_ports") or [])       # cabled: an earlier deploy ran the UPF on them
        hosts.sort(key=lambda n: (not (ours(n) or n.get("own_upf")), n["name"] == default, link(n) != "up",
                                  n["name"] not in proven, n["name"]))
        if hosts:
            return _vf_plan(hosts[0], prep, up)
        free = [n for n in upf_modes.spare(v, lim["drivers"]) if link(n) != "no-carrier"]
        if len(free) >= 2:
            up([free[0]["name"], free[1]["name"]])
            return {"kind": "pf", "ports": [free[0]["name"], free[1]["name"]], "prepare": prep, "needs": ["core_gateway"]}
        return {"why": "DPDK needs an access and a core port: two VFs on a NIC with SR-IOV, or two spare NICs — this "
                       "server has neither (" + "; ".join(f"{n['name']}: {vf_parent_ok(n)}" for n in v.get("nics") or []
                                                          if not n.get("is_vf"))[:300] + ")"}

    # af_xdp / cndp: whole PFs with native XDP
    drivers = upf_modes.LIMITS["af_xdp"]["native_drivers"]
    if named:
        bad = [f"{x}: {upf_modes.busy(nics[x], default) or 'no native XDP driver'}" if x in nics else f"no NIC {x}"
               for x in named if x not in nics or upf_modes.busy(nics[x], default) or nics[x]["driver"] not in drivers]
        if bad or len(named) < 2:
            return {"why": "; ".join(bad) or f"{mode} needs two NICs, access and core"}
        up(named[:2])
        return {"kind": "pf", "ports": named[:2], "prepare": prep, "needs": ["core_gateway"]}
    free = [n for n in upf_modes.spare(v, drivers) if link(n) != "no-carrier"]
    if len(free) < 2:
        return {"why": f"{mode} moves the access and core NICs into the UPF, so it needs two spare NICs with native XDP "
                       f"and link; this server has {len(free)} (" + _reasons(v, drivers) + ")"}
    up([free[0]["name"], free[1]["name"]])
    return {"kind": "pf", "ports": [free[0]["name"], free[1]["name"]], "prepare": prep, "needs": ["core_gateway"]}


def _reasons(v: dict, drivers: list[str]) -> str:
    """Why each NIC is not a candidate, in words."""
    default = v.get("default_nic") or ""
    out = []
    for n in v.get("nics") or []:
        why = upf_modes.busy(n, default) or ("" if n["driver"] in drivers else f"driver {n['driver'] or 'none'}") or \
            ("no link (no cable, or the other end is down)" if link(n) == "no-carrier" else "")
        if why:
            out.append(f"{n['name']}: {why}")
    return "; ".join(out)[:400]


def _remove_leftover_vfs(pf: str, k: int) -> dict:
    """An earlier setup's VFs nothing uses, removed before new ones are made (after a yes: they are not this deploy's
    own) — the kernel changes a VF count only from 0."""
    # automatic: the probe proved them unused (no pod, no DPDK, no address, no socket: upf_modes.leftover_vfs), and the
    # mode the operator chose needs the port (operator 2026-11-28: "if VFs are not created and we can create them it
    # will do that" — a deploy never stops on a question the agent can answer; live: it stopped on this one)
    return {"auto": True, "does": f"remove {k} unused VF{'' if k == 1 else 's'} an earlier setup left on {pf} (nothing uses them)",
            "cmds": [f"echo 0 > /sys/class/net/{pf}/device/sriov_numvfs"]}


def _vf_plan(n: dict, prep: list, up) -> dict:
    pf = n["name"]
    up([pf])
    found = ", ".join(n.get("vf_macs") or []) or "none"
    if n.get("own_upf") and not n.get("in_upf") and int(n.get("numvfs") or 0) == 2 and not ours(n):
        # its own two VFs, only their MACs not the fixed ones: the MACs are put back and nothing else is touched — the
        # UPF keeps running on them (live 2026-11-27: an image-only redeploy stopped the UPF, deleted and re-made both
        # VFs and re-bound them, a user-plane outage, for VFs that were whole)
        prep.append({"auto": True, "does": f"put this deploy agent's fixed MACs back on the 2 VFs of {pf} (found: {found}); "
                                            "the UPF keeps running",
                     "cmds": [f"ip link set {pf} vf 0 mac {vf_mac(pf, 0)} spoofchk off trust on",
                              f"ip link set {pf} vf 1 mac {vf_mac(pf, 1)} spoofchk off trust on"]})
        return _vf_result(n, prep)
    if n.get("own_upf") and not n.get("in_upf") and n.get("numvfs") and not ours(n):
        # its own VFs, left half made or half removed (not two of them): the UPF is stopped and they are cleared, then
        # made again (a whole port the UPF holds in its pod is not that: VFs on it are an earlier setup's — up() asks
        # before removing them)
        prep.append({"auto": True, "does": f"stop the UPF and clear this deploy agent's own VFs on {pf} (left half changed: "
                                            f"{n.get('numvfs')} VFs, MACs found: {found})",
                     "cmds": [STOP_UPF, f"echo 0 > /sys/class/net/{pf}/device/sriov_numvfs"]})
    if not ours(n):
        prep.append({"auto": True, "does": f"create 2 VFs on {pf} for the UPF (access, core) with fixed MACs, spoof check off, trust on, "
                             "kept up without a cable (link-state enable), bound to vfio-pci",
                     "cmds": [f"[ \"$(ls -d /sys/class/net/{pf}/device/virtfn* 2>/dev/null | wc -l)\" -ge 2 ] || "
                              f"echo 2 > /sys/class/net/{pf}/device/sriov_numvfs",
                              f"ip link set {pf} vf 0 mac {vf_mac(pf, 0)} spoofchk off trust on state enable",
                              f"ip link set {pf} vf 1 mac {vf_mac(pf, 1)} spoofchk off trust on state enable",
                              *[f"p=$(basename $(readlink /sys/class/net/{pf}/device/virtfn{i})); "
                                f"echo vfio-pci > /sys/bus/pci/devices/$p/driver_override; "
                                f"echo $p > /sys/bus/pci/devices/$p/driver/unbind 2>/dev/null; "
                                f"echo $p > /sys/bus/pci/drivers_probe" for i in (0, 1)]]})
    return _vf_result(n, prep)


def _vf_result(n: dict, prep: list) -> dict:
    pf = n["name"]
    return {"kind": "vf", "parent": pf, "ports": [f"{pf}:vf0", f"{pf}:vf1"], "prepare": prep, "vfs_on": pf,
            **({"warn": f"{pf} is this server's own network NIC: it keeps it — only its new VFs go to the UPF"}
               if n.get("ipv4") and not n.get("own_upf") else {})}


def ours(n: dict) -> bool:
    """These VFs were made by this deploy agent (its fixed MACs on VF 0 and 1): its own, re-used — not someone else's."""
    macs = [m.lower() for m in n.get("vf_macs") or []]
    return len(macs) >= 2 and macs[0] == vf_mac(n["name"], 0) and macs[1] == vf_mac(n["name"], 1)


def vf_mac(pf: str, i: int) -> str:
    """A fixed, locally administered, non-zero MAC per (PF, VF): the same on every deploy (a zero MAC makes the pod's
    CNI fail; a random one breaks static neighbours after a reboot)."""
    import hashlib
    h = hashlib.sha256(f"{pf}/{i}".encode()).digest()
    return "02:" + ":".join(f"{b:02x}" for b in h[:4]) + f":{i:02x}"


def eupf_mac(parent: str, side: str) -> str:
    """The eUPF's fixed MAC on its macvlan of `parent` (access / core): the same on every pod start, so the host pins it
    once. A random one leaves the host to ARP for the UPF's address on the server's LAN, where another UPF with the
    same address may answer first (live 2026-10-30: one's 192.168.250.3 answered by a UPF on another LAN server — the
    phone's downlink went there whenever its ARP won)."""
    return vf_mac(f"{parent}:eupf-{side}", 0 if side == "access" else 1)


def shared_l2_host(v: dict, ports: list[str]) -> str | None:
    """A NIC of this server, with an address, on the same L2 network as every one of `ports` — measured: it has heard
    from a neighbour each of them heard from too. None when that is not shown (then a router on the link is asked)."""
    nics = {n["name"]: n for n in v.get("nics") or []}
    heard = [set(nics.get(x, {}).get("seen") or []) for x in ports]
    if not heard or not all(heard):
        return None
    for n in v.get("nics") or []:
        if n["name"] in ports or n.get("is_vf") or not n.get("ipv4") or n.get("own_upf"):
            continue
        # a common sender heard by both, or n itself answered the port's ARP probe for n's address (its MAC is in
        # what the port heard: the probe in upf_modes._PROBE)
        mine = {n["mac"]} if n.get("mac") else set()
        if all((set(n.get("seen") or []) | mine) & h for h in heard):
            return n["name"]
    return None


def _bring_up(x: str) -> list[str]:
    """Up, then wait for its link (a port just moved back from the UPF needs seconds); none = put back down, named."""
    return [f"ip link set {x} up",
            f"for i in $(seq 1 15); do [ \"$(cat /sys/class/net/{x}/carrier 2>/dev/null)\" = 1 ] && exit 0; sleep 1; "
            f"done; ip link set {x} down; echo 'no link on {x} (no cable, or the other end is down)'; exit 1"]


def _held_l2(v: dict, ports: list[str]) -> str | None:
    """The ports the running UPF holds cannot be listened on from here: the gateway NIC of the plan in place serves them
    (it still holds an address on this server), else a router is asked."""
    nics = {n["name"]: n for n in v.get("nics") or []}
    host, held = v.get("own_l2_host"), set(v.get("own_pf_ports") or [])
    # the record's own ports, in the UPF's pod or back here after it was stopped (a port just brought up has heard no
    # neighbour yet — live 2026-10-29 the CNDP deploy stopped there, asking for a router)
    if host and ports and all(x in held or nics.get(x, {}).get("in_upf") for x in ports) and \
            (nics.get(host) or {}).get("ipv4"):
        return host
    return None


def _addressing(bp: dict) -> dict:
    return {k: {**DEFAULT_ADDR[k], **((bp.get("upf") or {}).get("addressing") or {}).get(k, {})} for k in DEFAULT_ADDR}


def gateway_addresses(bp: dict) -> dict:
    """This deployment's UPF gateway addresses on the host, {access, core} -> 'a.b.c.d/len'."""
    addr = _addressing(bp)
    return {k: _ip(addr[k]["subnet"], addr[k]["gw"]) for k in addr}


def plan(mode: str, v: dict, bp: dict, answers: dict | None = None) -> dict:
    """The whole host network for the UPF: {ok, why, kind, ports, addresses, host, routes, nat, sysctls, neighbours,
    prepare, needs, warn, persist}."""
    a = answers or {}
    named = [x.strip() for x in str((bp.get("upf") or {}).get("nic") or "").split(",") if x.strip() and x != "auto"]
    if v.get("unreadable"):
        return {"ok": False, "why": f"this server could not be read ({v['unreadable']})"}
    ch = choose_ports(mode, {**v, "upf_type": _upf_type(bp)}, named)
    if ch.get("why"):
        return {"ok": False, "why": ch["why"]}
    chosen, chose_said = choose_addressing(v, bp)
    if chosen:
        bp = {**bp, "upf": {**(bp.get("upf") or {}), "addressing": chosen}}
    addr = _addressing(bp)
    upf_ip = {k: _ip(addr[k]["subnet"], addr[k]["upf"]) for k in addr}
    gw_ip = gateway_addresses(bp)
    from deploy_agent import blueprint as _bp
    pools = _bp.ue_pools(bp) or [str((bp.get("network") or {}).get("ue_pool") or "172.250.0.0/16")]
    pool = pools[0]
    wan = v.get("default_nic") or ""
    out = {"ok": True, "kind": ch["kind"], "ports": ch["ports"], "parent": ch.get("parent"), "upf_addresses": upf_ip,
           **({"addressing": chosen, "addressing_said": chose_said} if chosen else {}),
           "drivers": {x: n["driver"] for n in v.get("nics") or [] for x in ch["ports"] if n["name"] == x},
           **({"vfs_on": ch["vfs_on"]} if ch.get("vfs_on") else {}),
           "prepare": list(ch.get("prepare") or []), "warn": ch.get("warn", ""),
           # AF_XDP / CNDP: BESS reads each port on its first `workers` queues only — the NIC's RSS must send every
           # flow there, or those flows reach the pod's kernel and are lost (live 2026-10-29: 48 queues, BESS read 1)
           **({"rss_queues": max(1, int((bp.get("upf") or {}).get("workers") or 1))}
              if mode in ("af_xdp", "cndp") and _upf_type(bp) == "bess" else {}),
           # the eUPF's XDP program runs on every queue: a BESS run before it left the ports on its few
           **({"rss_all": True} if ch["kind"] == "pf" and _upf_type(bp) == "eupf" else {}),
           # several addresses of one subnet on one host: each answers ARP only for its own interface
           "sysctls": {"net.ipv4.ip_forward": 1, "net.ipv4.conf.all.arp_filter": 1, "net.ipv4.conf.all.arp_ignore": 1,
                       "net.ipv4.conf.all.arp_announce": 2, "net.ipv4.conf.all.rp_filter": 2}}
    if ch["kind"] == "macvlan":
        p = ch["parent"]
        out["host"] = {"access": {"dev": "access", "on": p, "ip": gw_ip["access"]},
                       "core": {"dev": "core", "on": p, "ip": gw_ip["core"]}}
        out["routes"] = [{"dst": x, "via": upf_ip["core"].split("/")[0], "dev": "core"} for x in pools]
        out["gro_off"] = [p]                           # AF_PACKET reads whole frames: no receive offload merging
        out["forward"] = [(p, "access"), ("access", p), (p, "core"), ("core", p)]
        if _upf_type(bp) == "eupf":                    # its macvlans carry fixed MACs: pinned, never ARPed on the LAN
            out["neighbours"] = [{"ip": upf_ip[k].split("/")[0], "mac": eupf_mac(p, k), "dev": k}
                                 for k in ("access", "core")]
    elif ch["kind"] == "vf":
        p = ch["parent"]
        out["host"] = {"access": {"dev": p, "ip": gw_ip["access"]}, "core": {"dev": p, "ip": gw_ip["core"]}}
        out["routes"] = [{"dst": x, "via": upf_ip["core"].split("/")[0], "dev": p} for x in pools]
        # DPDK does no ARP: the host learns the UPF's addresses by static neighbours (the VFs' fixed MACs)
        out["neighbours"] = [{"ip": upf_ip["access"].split("/")[0], "mac": vf_mac(p, 0), "dev": p},
                             {"ip": upf_ip["core"].split("/")[0], "mac": vf_mac(p, 1), "dev": p}]
    else:                                              # whole PFs: the UPF owns both ports
        gw = a.get("core_gateway")
        l2 = None if gw else (shared_l2_host(v, ch["ports"]) or _held_l2(v, ch["ports"]))
        if l2:
            # a NIC of this server on the same L2 network as both ports (measured: it hears neighbours they hear) is
            # the UPF's gateway, as the PF is for DPDK — routing, NAT and the MSS clamp stay here, no router to set
            # (live 2026-10-29: the E810 fibre ports and the LAN NIC on one switch)
            macs = {n["name"]: n.get("mac") for n in v.get("nics") or []}
            out["host"] = {"access": {"dev": l2, "ip": gw_ip["access"]}, "core": {"dev": l2, "ip": gw_ip["core"]}}
            out["routes"] = [{"dst": x, "via": upf_ip["core"].split("/")[0], "dev": l2} for x in pools]
            out["neighbours"] = [{"ip": upf_ip[k].split("/")[0], "mac": macs[port], "dev": l2}
                                 for k, port in (("access", ch["ports"][0]), ("core", ch["ports"][1])) if macs.get(port)]
            out["gateway_on"] = l2
            # The UPF takes these ports whole and BESS reads every frame on them, the gateways' ARP replies included:
            # the UPF pod's kernel never learns the gateways' MAC, BESS gets no route and drops all (live 2026-11-11,
            # AF_XDP and CNDP: TX 0, "ARP entries missing"). The gateway is this NIC, so its MAC is known: the UPF pod
            # is given it (release_vars -> gatewayMac -> the chart's arping sidecar pins it).
            if macs.get(l2):
                out["upf_gateway_mac"] = macs[l2]
            out["warn"] = "; ".join(x for x in (out["warn"], f"{l2} shares an L2 network with {', '.join(ch['ports'])}: "
                                                             "this server stays the UPF's gateway on it") if x)
        elif not gw and (down := [x for x in ch["ports"]
                                  if link(next((n for n in v.get("nics") or [] if n["name"] == x), {})) == "down"]):
            # a port that is down hears nothing: whether it shares this server's network is measured once it is up
            # (its prepare step), not asked now (live 2026-10-30: the E810s came back down from the old UPF's pod; the
            # plan asked for a router the server did not need). The deploy plans again with the ports up.
            out.update(pending_l2=True, warn="; ".join(x for x in (
                out["warn"], f"{', '.join(down)} are down: brought up first, then this server stays their gateway if "
                             "it hears them on its own network, else the router on their link is asked") if x))
            return out
        elif not gw:
            out.update(ok=False, needs=["core_gateway"],
                       why=f"the UPF takes {', '.join(ch['ports'])} whole, so N6 leaves through a router on "
                           f"{ch['ports'][1]}'s link — which address is that router? (or choose VFs / AF_PACKET)")
            return out
        else:
            out["upf_core_gateway"] = gw
            out["routes"] = []
    if out.get("routes") and wan:
        out["nat"] = [{"src": x, "out": wan} for x in pools]
        # a UE packet of the DNN's MTU + 44 B of GTP-U is bigger than a 1500-byte N3 link: TCP is clamped both ways, or
        # pages load and speed tests stall (live 2026-10-29 on BESS: 1460 + 44 = 1504, no clamp — the eUPF had one)
        out["mss"] = [{"pool": x, "mss": int(a.get("mss") or UE_MSS)} for x in pools]
    out["persist"] = {"unit": "tossi-upf-net.service", "script": "/var/lib/tossi/deploy/upf-net.sh",
                      "does": "put the UPF's host network back at every boot (VFs, gateways, route, NAT, neighbours)"}
    return out


UE_MSS = int(os.getenv("TOSSI_UE_MSS", "1360"))   # as the eUPF's and the agents' clamp: fits N3 MTU 1500 - 44 - 40
MSS_TAG = "tossi-deploy-mss"


def _mss_base(m: dict) -> str:
    return f"-p tcp --tcp-flags SYN,RST SYN -m comment --comment {MSS_TAG} -j TCPMSS --set-mss {m['mss']}"


def mss_rules(m: dict) -> list[str]:
    """The two TCP MSS clamp rules for a UE pool, tagged as the deploy's, where EVERY connection of a UE passes:
    PREROUTING sees each packet from the UEs before the host decides to forward it or keep it, POSTROUTING each packet
    to the UEs, forwarded or the host's own. A FORWARD rule missed every service on this server (the NMS, MCX, a
    download from it): their full-size packets could not cross N3 (live 2026-11-12)."""
    return [f"PREROUTING -s {m['pool']} {_mss_base(m)}", f"POSTROUTING -d {m['pool']} {_mss_base(m)}"]


def legacy_mss_rules(m: dict) -> list[str]:
    """The FORWARD-only rules earlier deploys wrote: removed once the rules above are in (and on undo)."""
    return [f"FORWARD -s {m['pool']} {_mss_base(m)}", f"FORWARD -d {m['pool']} {_mss_base(m)}"]


# the interfaces other than `dev` that hold address `ip` (with its prefix, as `ip -o addr` prints it)
_HOLDERS = "ip -o -4 addr show | awk '$4 == \"{ip}\" && $2 != \"{dev}\" {{print $2}}'"


def script(p: dict) -> str:
    """The idempotent shell that makes the host match the plan — run now (prepare) and at every boot (the unit)."""
    lines = ["#!/bin/sh", "# TossiCore — the UPF's host network (written by the deploy agent; safe to run again)", "set -e"]
    for k, val in (p.get("sysctls") or {}).items():
        lines.append(f"sysctl -qw {k}={val}")
    pf = p.get("vfs_on")
    if pf:                                             # VFs vanish at reboot: count, fixed MACs, vfio-pci — again
        # the PF is the UPF's: fewer than 2 VFs at boot (one made by something else first) go to 0 before the 2 are
        # made — the kernel changes a VF count only from 0
        lines += [f"ip link set {pf} up",
                  f"[ \"$(ls -d /sys/class/net/{pf}/device/virtfn* 2>/dev/null | wc -l)\" -ge 2 ] || "
                  f"{{ echo 0 > /sys/class/net/{pf}/device/sriov_numvfs; echo 2 > /sys/class/net/{pf}/device/sriov_numvfs; }}"]
        for i in (0, 1):
            # set only when not so already: a VF the running UPF holds is never touched again (a driver may reset a VF
            # whose MAC is set, even to the same value, and the UPF's port with it) — a redeploy is safe on a live UPF
            # link-state enable: the UPF's gateways are this host's addresses on the same port, so host <-> UPF goes
            # through the NIC's internal switch; a VF that follows the port's link (auto) is down without a cable and
            # the NIC drops its traffic (live 12-11, three: after a power cut the UE had no data until it was set)
            lines += [f"ip link show {pf} | grep -Eq 'vf {i} +link/ether {vf_mac(pf, i)} .*spoof checking off.*trust on' || "
                      f"ip link set {pf} vf {i} mac {vf_mac(pf, i)} spoofchk off trust on",
                      f"ip link show {pf} | grep -Eq 'vf {i} .*link-state enable' || ip link set {pf} vf {i} state enable",
                      f"p=$(basename $(readlink /sys/class/net/{pf}/device/virtfn{i}))",
                      f"[ \"$(basename $(readlink /sys/bus/pci/devices/$p/driver 2>/dev/null) 2>/dev/null)\" = vfio-pci ] || "
                      f"{{ echo vfio-pci > /sys/bus/pci/devices/$p/driver_override; "
                      f"echo $p > /sys/bus/pci/devices/$p/driver/unbind 2>/dev/null || true; "
                      f"echo $p > /sys/bus/pci/drivers_probe; }}"]
    # the UPF's gateway addresses on any OTHER interface (a mode switched from, an earlier run) are taken off first, and
    # a shim of ours (a macvlan named like a side) left with no address goes too: two interfaces holding the UPF's
    # network send its traffic to the one without the UPF (live 2026-10-29: DPDK on the E810, AF_PACKET's shims left)
    sides = "|".join(sorted(p.get("host") or {}))
    for side, h in (p.get("host") or {}).items():
        lines.append(f"for d in $({_HOLDERS.format(ip=h['ip'], dev=h['dev'])}); do ip addr del {h['ip']} dev $d; "
                     f"case $d in {sides}) ip -d link show $d | grep -q macvlan && "
                     f"[ -z \"$(ip -o addr show dev $d scope global)\" ] && ip link del $d || true;; esac; done")
    for side, h in (p.get("host") or {}).items():
        if h.get("on"):                                # a macvlan gateway on the parent NIC
            lines.append(f"ip link show {h['dev']} >/dev/null 2>&1 || ip link add {h['dev']} link {h['on']} type macvlan "
                         "mode bridge")
            lines.append(f"ip link set {h['dev']} up")
        lines.append(f"ip addr replace {h['ip']} dev {h['dev']}")
    for r in p.get("routes") or []:
        lines.append(f"ip route replace {r['dst']} via {r['via']} dev {r['dev']}")
    for nb in p.get("neighbours") or []:
        lines.append(f"ip neigh replace {nb['ip']} lladdr {nb['mac']} dev {nb['dev']} nud permanent")
    for n in p.get("nat") or []:
        rule = f"POSTROUTING -s {n['src']} -o {n['out']} -j MASQUERADE"
        lines.append(f"iptables -t nat -C {rule} 2>/dev/null || iptables -t nat -A {rule}")
    for i, o in p.get("forward") or []:
        lines.append(f"iptables -C FORWARD -i {i} -o {o} -j ACCEPT 2>/dev/null || iptables -A FORWARD -i {i} -o {o} -j ACCEPT")
    for m in p.get("mss") or []:
        for r in mss_rules(m):
            lines.append(f"iptables -t mangle -C {r} 2>/dev/null || iptables -t mangle -A {r}")
        for r in legacy_mss_rules(m):   # after the new ones are in: no moment without a clamp
            lines.append(f"while iptables -t mangle -C {r} 2>/dev/null; do iptables -t mangle -D {r}; done")
    whole = p.get("rss_queues") or p.get("rss_all")      # the UPF takes the whole ports: set them up before
    for dev in (p.get("ports") or []) if whole else []:   # they leave this namespace
        # the queue count, not only the RSS table: it holds through the move into the UPF and BESS attaching
        # (live 2026-10-29: the driver refused the table on a port the UPF held)
        # a UPF that died leaves its XDP program on the NIC: the next one joins it and receives nothing (live
        # 2026-10-29, AF_XDP restart) — off first, while the port is on this server
        lines.append(f"[ -e /sys/class/net/{dev} ] && ip link set dev {dev} xdp off 2>/dev/null || true")
        if p.get("rss_queues"):
            lines.append(f"[ -e /sys/class/net/{dev} ] && command -v ethtool >/dev/null && "
                         f"{{ ethtool -L {dev} combined {p['rss_queues']} 2>/dev/null; "
                         f"ethtool -X {dev} equal {p['rss_queues']} 2>/dev/null; }} || true")
        else:                                      # the NIC's own maximum, at most one queue per CPU
            lines.append(f"[ -e /sys/class/net/{dev} ] && command -v ethtool >/dev/null && "
                         f"{{ n=$(ethtool -l {dev} 2>/dev/null | awk '/maximums/{{f=1}} f&&/^Combined/{{print $2; exit}}'); "
                         f"c=$(nproc); [ \"${{n:-0}}\" -gt \"$c\" ] && n=$c; [ \"${{n:-0}}\" -gt 0 ] && "
                         f"ethtool -L {dev} combined $n 2>/dev/null; ethtool -X {dev} default 2>/dev/null; }} || true")
    for dev in p.get("gro_off") or []:
        lines.append(f"ethtool -K {dev} gro off 2>/dev/null || true")
    return "\n".join(lines) + "\n"


UNIT = """[Unit]
Description=TossiCore: the UPF's host network (VFs, gateways, route, NAT)
Wants=network-online.target
After=network-online.target
Before=kubelet.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh {script}

[Install]
WantedBy=multi-user.target
"""


ADDRESS_SCRIPT = "/var/lib/tossi/deploy/nms-address.sh"
ADDRESS_UNIT = "tossi-nms-address.service"


def address_setup(addr: str) -> str:
    """The command that keeps `addr` on this server, now and at every boot: a /32 on the interface it is on (a DHCP
    lease: kept when the lease changes), else the one its route leaves by, else the default route's. An address another
    machine answers for is never taken. The NMS answers on its NodePort at every address of the server, so this is the
    one address everyone opens it at."""
    import base64
    sh = ("#!/bin/sh\n# TossiCore: the NMS's fixed address (written by the deploy agent; safe to run again)\n"
          f"ip -o -4 addr show | grep ' {addr}/' | grep -qv ' dynamic ' && exit 0       # static, or kept already\n"
          f"dev=$(ip -o -4 addr show | awk '$4 ~ \"^{addr}/\" {{print $2; exit}}')\n"
          f"[ -n \"$dev\" ] || dev=$(ip -o -4 route get {addr} 2>/dev/null | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p')\n"
          "{ [ -n \"$dev\" ] && [ \"$dev\" != lo ]; } || dev=$(ip -o -4 route show default | awk '{print $5; exit}')\n"
          f"if ! ip -o -4 addr show | grep -q ' {addr}/'; then        # another machine answers ARP for it: never take it\n"
          f"  ping -c 2 -W 1 {addr} >/dev/null 2>&1\n"
          f"  ip neigh show {addr} | grep -q lladdr && {{ echo '{addr} is in use by another machine' >&2; exit 1; }}\n"
          "fi\n"
          f"ip addr add {addr}/32 dev \"$dev\" && echo 'kept {addr} on '\"$dev\"\n")
    unit = ("[Unit]\nDescription=TossiCore: the NMS's fixed address\nWants=network-online.target\n"
            "After=network-online.target\nBefore=kubelet.service\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
            f"ExecStart=/bin/sh {ADDRESS_SCRIPT}\n\n[Install]\nWantedBy=multi-user.target\n")
    b = lambda s: base64.b64encode(s.encode()).decode()             # noqa: E731
    return (f"mkdir -p {os.path.dirname(ADDRESS_SCRIPT)} && echo {b(sh)} | base64 -d > {ADDRESS_SCRIPT} && "
            f"chmod 700 {ADDRESS_SCRIPT} && echo {b(unit)} | base64 -d > /etc/systemd/system/{ADDRESS_UNIT} && "
            f"systemctl daemon-reload && systemctl enable {ADDRESS_UNIT} >/dev/null 2>&1 && sh {ADDRESS_SCRIPT}")


def address_undo(addr: str) -> str:
    return (f"systemctl disable {ADDRESS_UNIT} >/dev/null 2>&1; rm -f /etc/systemd/system/{ADDRESS_UNIT} "
            f"{ADDRESS_SCRIPT}; systemctl daemon-reload; for d in $(ip -o -4 addr show | awk '/ {addr}\\/32 /{{print $2}}'); "
            f"do ip addr del {addr}/32 dev $d; done; true")


def verify(p: dict) -> list[str]:
    """Shell checks (exit 0 = in place) for what the plan puts on the host."""
    out = [f"ip -o addr show dev {h['dev']} | grep -q ' {h['ip']} '" for h in (p.get("host") or {}).values()]
    out += [f"ip route show {r['dst']} | grep -q 'via {r['via']}'" for r in p.get("routes") or []]
    out += [f"iptables -t nat -C POSTROUTING -s {n['src']} -o {n['out']} -j MASQUERADE" for n in p.get("nat") or []]
    out += [f"ip neigh show {nb['ip']} dev {nb['dev']} | grep -qi {nb['mac']}" for nb in p.get("neighbours") or []]
    # no other interface holds the UPF's gateway addresses (else this network is not in place, and a deploy repairs it)
    out += [f"[ -z \"$({_HOLDERS.format(ip=h['ip'], dev=h['dev'])})\" ]" for h in (p.get("host") or {}).values()]
    out += [f"iptables -C FORWARD -i {i} -o {o} -j ACCEPT" for i, o in p.get("forward") or []]
    out += [f"iptables -t mangle -C {r}" for m in p.get("mss") or [] for r in mss_rules(m)]
    if p.get("vfs_on"):
        out.append(f"[ \"$(ls -d /sys/class/net/{p['vfs_on']}/device/virtfn* 2>/dev/null | wc -l)\" -ge 2 ]")
    return out


def undo_script(p: dict) -> str:
    """Take back what the plan put on the host (destroy): the boot unit, NAT, route, neighbours, gateways, VFs."""
    lines = ["#!/bin/sh", "systemctl disable --now tossi-upf-net.service 2>/dev/null; "
             "rm -f /etc/systemd/system/tossi-upf-net.service; systemctl daemon-reload"]
    for n in p.get("nat") or []:
        lines.append(f"iptables -t nat -D POSTROUTING -s {n['src']} -o {n['out']} -j MASQUERADE 2>/dev/null || true")
    for i, o in p.get("forward") or []:
        lines.append(f"iptables -D FORWARD -i {i} -o {o} -j ACCEPT 2>/dev/null || true")
    for m in p.get("mss") or []:
        for r in mss_rules(m) + legacy_mss_rules(m):
            lines.append(f"iptables -t mangle -D {r} 2>/dev/null || true")
    for r in p.get("routes") or []:
        lines.append(f"ip route del {r['dst']} via {r['via']} dev {r['dev']} 2>/dev/null || true")
    for nb in p.get("neighbours") or []:
        lines.append(f"ip neigh del {nb['ip']} dev {nb['dev']} 2>/dev/null || true")
    for h in (p.get("host") or {}).values():
        lines.append(f"ip link del {h['dev']} 2>/dev/null || true" if h.get("on") else
                     f"ip addr del {h['ip']} dev {h['dev']} 2>/dev/null || true")
    if p.get("vfs_on"):
        lines.append(f"echo 0 > /sys/class/net/{p['vfs_on']}/device/sriov_numvfs")
    return "\n".join(lines) + "\n"
