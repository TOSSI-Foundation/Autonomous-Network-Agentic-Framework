# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
upf_modes.py — can this server run the user-plane mode the user picked? One read of the host, then a verdict per mode:

  ready         — everything is in place
  prepare       — the server can, after safe steps the deploy agent does itself (load vfio-pci, reserve hugepages,
                  bring a NIC up); each step is made persistent, so a reboot keeps it
  incompatible  — it cannot, with the reason in plain words and what to do instead (switch mode, add a NIC, a BIOS /
                  kernel setting the user must make)

Never done by the agent: taking the server's own network NIC (the default route) for DPDK, editing the kernel command
line, rebooting. Those are the user's, and are said so.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

LIMITS = yaml.safe_load((Path(__file__).parent / "defaults" / "upf-modes.yaml").read_text())
MODES = ("af_packet", "af_xdp", "dpdk", "cndp")

# how many of a PF's VFs something uses, given its PCI device directory: bound to vfio-pci (DPDK, a VM), moved out of
# this host's namespace (a pod), or carrying an address, a master / upper, a packet socket or an XDP program; a VF with
# none of these is a leftover. One rule for a NIC on this host and for one the UPF holds in its pod (its PCI device
# stays here)
_VF_USE = r'''
vf_use() {
  vfu=0
  for f in $1/virtfn*; do [ -e $f ] || continue
    fd=$(basename "$(readlink $f/driver 2>/dev/null)" 2>/dev/null); fn=$(ls $f/net 2>/dev/null | head -1)
    [ -z "$fd" ] && continue
    if [ "$fd" = vfio-pci ] || [ -z "$fn" ]; then vfu=$((vfu+1)); continue; fi
    fi_=$(cat /sys/class/net/$fn/ifindex)
    if [ -n "$(ip -o addr show dev $fn scope global)" ] || ls -d /sys/class/net/$fn/upper_* /sys/class/net/$fn/master >/dev/null 2>&1 \
       || awk -v i=$fi_ 'NR>1 && $5==i {f=1} END {exit !f}' /proc/net/packet || ip -d link show $fn | grep -q prog/xdp; then vfu=$((vfu+1)); fi
  done
  echo $vfu
}
'''

_PROBE = _VF_USE + r'''
echo "@@ARCH $(uname -m)"
echo "@@KERNEL $(uname -r)"
echo "@@FLAGS $(grep -m1 '^flags' /proc/cpuinfo | cut -d: -f2)"
echo "@@CMDLINE $(cat /proc/cmdline)"
echo "@@IOMMU $(ls /sys/kernel/iommu_groups 2>/dev/null | wc -l)"
# vfio-pci is there when the PCI bus has the driver: a loaded module or built into the kernel (lsmod never lists a
# built-in one — live 2026-10-29: a 5.15 rt kernel, every DPDK deploy fell back "available, not loaded")
echo "@@VFIO $( { modinfo vfio-pci || [ -d /sys/bus/pci/drivers/vfio-pci ]; } >/dev/null 2>&1 && echo available || echo missing) $([ -d /sys/bus/pci/drivers/vfio-pci ] && echo loaded || echo unloaded)"
for s in /sys/kernel/mm/hugepages/hugepages-*; do echo "@@HP ${s##*hugepages-} $(cat $s/nr_hugepages) $(cat $s/free_hugepages)"; done
echo "@@MEM $(awk '/MemAvailable/{print $2}' /proc/meminfo)"
c=/boot/config-$(uname -r); echo "@@XSK $( (grep -h '^CONFIG_XDP_SOCKETS=' $c 2>/dev/null || zcat /proc/config.gz 2>/dev/null | grep '^CONFIG_XDP_SOCKETS=') | cut -d= -f2)"
echo "@@DEFAULT $(ip -o route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')"
ptp=" $(ps -eo args= | grep -E '(ptp4l|phc2sys)' | grep -v grep | tr '\n' ' ') "
# who each NIC with link hears for 3 s (the senders of broadcast / multicast frames: ARP, DHCP, ...), all at once: two
# NICs that hear the same senders are on one L2 network. A port with no address never fills its neighbour table, so
# that alone could not show it (live 2026-10-30: the UPF's own ports read "not on this server's LAN").
# Listening alone misses a quiet network (live 2026-11-11: in 3 s the E810 ports and the LAN NIC heard no common
# sender, the AF_XDP deploy asked for a router and fell back to AF_PACKET — yet they share one switch). So each NIC
# also asks, by ARP probe (sender 0.0.0.0, RFC 5227: no one's ARP table changes), for this server's addresses on its
# OTHER NICs and for the default gateway; whoever answers to its own MAC is on its L2 network, and is recorded too.
l2=$(mktemp -d)
gw=$(ip -4 route show default | awk '{print $3; exit}')
for n in /sys/class/net/*; do b=${n##*/}; [ -e $n/device ] && [ "$(cat $n/carrier 2>/dev/null)" = 1 ] || continue
  ask=$( { ip -o -4 addr show | awk -v me="$b" '$2!=me && $2!="lo" {split($4,a,"/"); print a[1]}'; echo "$gw"; } | grep . | sort -u | head -8 | tr '\n' ',')
  timeout 6 python3 -c '
import socket, sys, time
iface, ask = sys.argv[1], [x for x in sys.argv[2].split(",") if x]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind((iface, 0)); s.settimeout(0.5)
me = s.getsockname()[4][:6]
for ip in ask:                                     # ARP request: who has ip? from 0.0.0.0, broadcast
    try:
        tpa = socket.inet_aton(ip)
        s.send(b"\xff" * 6 + me + b"\x08\x06" + b"\x00\x01\x08\x00\x06\x04\x00\x01" + me + b"\x00" * 4 + b"\x00" * 6 + tpa + b"\x00" * 18)
    except OSError:
        pass
seen, end = set(), time.time() + 3
while time.time() < end:
    try:
        f, a = s.recvfrom(64)
    except socket.timeout:
        continue
    if a[2] == 4:                                  # PACKET_OUTGOING: our own probe, not something heard
        continue
    if len(f) >= 12 and f[0] & 1:
        seen.add(f[6:12].hex(":"))
    elif len(f) >= 42 and f[12:14] == b"\x08\x06" and f[20:22] == b"\x00\x02" and f[32:38] == me:
        seen.add(f[22:28].hex(":"))                # an ARP reply to our probe: its sender shares this L2 network
print("\n".join(sorted(seen)[:40]))' "$b" "$ask" > "$l2/$b" 2>/dev/null &
done
wait
for n in /sys/class/net/*; do b=${n##*/}; [ -e $n/device ] || continue
  d=$(basename "$(readlink $n/device/driver 2>/dev/null)" 2>/dev/null)
  vf=$([ -e $n/device/physfn ] && echo 1 || echo 0)
  up=$(ls -d $n/upper_* $n/master 2>/dev/null | wc -l)
  case "$ptp" in *" $b "*) p=1;; *) p=0;; esac
  vm=$(ip link show $b 2>/dev/null | awk '$1=="vf"{for(i=1;i<=NF;i++) if($i=="link/ether"){gsub(",","",$(i+1)); printf "%s,", $(i+1)}}')
  vu=$(vf_use $n/device)                             # its VFs something uses (vf_use above)
  echo "@@NIC $b ${d:--} $(cat $n/operstate 2>/dev/null) $(ip -o -4 addr show dev $b | wc -l) $(cat $n/device/sriov_totalvfs 2>/dev/null || echo 0) $(basename "$(readlink -f $n/device)") $(ls -d $n/device/virtfn* 2>/dev/null | wc -l) $vf $up $p $(cat $n/carrier 2>/dev/null || echo -) ${vm:--} $vu $(ip -o -4 addr show dev $b | awk '{printf "%s,", $4}' | grep . || echo -) $(cat $n/address 2>/dev/null || echo -) $( { ip neigh show dev $b 2>/dev/null | grep -o 'lladdr [0-9a-f:]*' | cut -d' ' -f2; cat "$l2/$b" 2>/dev/null; } | sort -u | head -40 | tr '\n' ',' | grep . || echo -)"
done
# the interfaces with no device of their own that carry the server's network: a bridge (VM hosts: Proxmox vmbr0, libvirt),
# a bond, a VLAN. AF_PACKET's macvlan sits on any of them; container, Kubernetes and VPN plumbing is not the server's network
for n in /sys/class/net/*; do b=${n##*/}; [ -e $n/device ] && continue; [ "$b" = lo ] && continue
  case "$b" in docker*|cni*|flannel*|cali*|veth*|vxlan*|tunl*|kube*|cilium*|weave*|virbr*|lxc*|tap*|vnet*|genev*|nodelocaldns*|tun*|wg*|tailscale*|zt*|br-????????????) continue;; esac
  k=virtual; [ -d $n/bridge ] && k=bridge; [ -d $n/bonding ] && k=bond; [ -e /proc/net/vlan/$b ] && k=vlan
  echo "@@IF $b $k $(cat $n/operstate 2>/dev/null) $(ip -o -4 addr show dev $b | wc -l) $(cat $n/carrier 2>/dev/null || echo -) $(ip -o -4 addr show dev $b | awk '{printf "%s,", $4}' | grep . || echo -)"
done
echo "@@DEFAULT6 $(ip -o -6 route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')"
rm -rf "$l2"
'''


def _claim_probe() -> str:
    """Q194: this server's own MACs, and who on its network answers (ARP, from 0.0.0.0: no one's table changes) for each
    candidate gateway address of the UPF's subnets: an address another machine holds is never taken."""
    from deploy_agent import netplan
    return r'''
for n in /sys/class/net/*; do echo "@@MYMAC $(cat $n/address 2>/dev/null)"; done
dn=$(ip -o route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
echo "@@CLAIMS_ASKED"
[ -n "$dn" ] && timeout 8 python3 -c '
import socket, sys, time
iface, ips = sys.argv[1], sys.argv[2].split()
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind((iface, 0)); s.settimeout(0.3)
me = s.getsockname()[4][:6]
for ip in ips:
    s.send(b"\xff" * 6 + me + b"\x08\x06" + b"\x00\x01\x08\x00\x06\x04\x00\x01" + me + b"\x00" * 4 + b"\x00" * 6 + socket.inet_aton(ip) + b"\x00" * 18)
seen, end = set(), time.time() + 3
while time.time() < end:
    try:
        f, a = s.recvfrom(64)
    except socket.timeout:
        continue
    if a[2] != 4 and len(f) >= 42 and f[12:14] == b"\x08\x06" and f[20:22] == b"\x00\x02" and f[32:38] == me and socket.inet_ntoa(f[28:32]) in ips:
        seen.add((socket.inet_ntoa(f[28:32]), f[22:28].hex(":")))
for ip, mac in sorted(seen):
    print("@@CLAIM", ip, mac)' "$dn" "''' + " ".join(netplan.candidate_ips()) + '''"
'''


def probe(run) -> dict:
    rc, out = run(_PROBE + _claim_probe())                 # the runner runs it with bash -c
    v: dict = {"hp": {}, "nics": [], "ifaces": [], "flags": set()}
    if "@@ARCH" not in (out or ""):
        # no answer from the server (SSH refused, sudo asked a password, it is down): said as that, never read as a server
        # with no NICs and no default route (live 2026-11-26: four's key was refused once, the NMS said "no default route")
        last = [x for x in (out or "").strip().splitlines() if x.strip()]
        v["unreadable"] = (last[-1][:200] if last else f"no answer (exit {rc})")
    for ln in (out or "").splitlines():
        tag, _, rest = ln.partition(" ")
        if tag == "@@ARCH":
            v["arch"] = rest.strip()
        elif tag == "@@KERNEL":
            v["kernel"] = rest.strip()
        elif tag == "@@FLAGS":
            v["flags"] = set(rest.split())
        elif tag == "@@CMDLINE":
            v["cmdline"] = rest
        elif tag == "@@IOMMU":
            v["iommu_groups"] = int(rest or 0) if rest.strip().isdigit() else 0
        elif tag == "@@VFIO":
            p = rest.split()
            v["vfio"] = {"available": p[:1] == ["available"], "loaded": p[1:2] == ["loaded"]}
        elif tag == "@@HP":
            p = rest.split()
            m = re.match(r"(\d+)kB", p[0]) if p else None
            if m and len(p) >= 3:
                v["hp"][int(m.group(1))] = (int(p[1]), int(p[2]))
        elif tag == "@@MEM":
            v["mem_avail_kb"] = int(rest) if rest.strip().isdigit() else 0
        elif tag == "@@XSK":
            v["xsk"] = rest.strip() or None              # "y", "m", or None (config not readable)
        elif tag == "@@DEFAULT":
            v["default_nic"] = rest.strip()
        elif tag == "@@DEFAULT6":
            v["default6"] = rest.strip()
        elif tag == "@@MYMAC" and rest.strip():
            v.setdefault("my_macs", []).append(rest.strip().lower())
        elif tag == "@@CLAIMS_ASKED":
            v.setdefault("claims", {})                     # asked: no answer = every candidate is free
        elif tag == "@@CLAIM":
            p = rest.split()
            if len(p) == 2:
                v.setdefault("claims", {}).setdefault(p[0], []).append(p[1].lower())
        elif tag == "@@IF":
            p = rest.split()
            if len(p) >= 5:
                v["ifaces"].append({"name": p[0], "kind": p[1], "state": p[2], "ipv4": int(p[3]) if p[3].isdigit() else 0,
                                    "carrier": {"1": True, "0": False}.get(p[4]), "logical": True,
                                    "addrs": [a for a in (p[5] if len(p) > 5 else "-").split(",") if a and a != "-"]})
        elif tag == "@@NIC":
            p = rest.split()
            if len(p) >= 6:
                num = lambda i: int(p[i]) if len(p) > i and p[i].isdigit() else 0  # noqa: E731
                v["nics"].append({"name": p[0], "driver": "" if p[1] == "-" else p[1], "state": p[2], "ipv4": num(3),
                                  "vfs": num(4), "pci": p[5], "numvfs": num(6), "is_vf": num(7) == 1,
                                  "uppers": num(8), "ptp": num(9) == 1,
                                  "carrier": {"1": True, "0": False}.get(p[10] if len(p) > 10 else "-"),
                                  "vf_macs": [m for m in (p[11] if len(p) > 11 else "-").split(",") if m and m != "-"],
                                  # VFs in use; None = not read (an older probe): all of them count as used
                                  "vf_used": int(p[12]) if len(p) > 12 and p[12].isdigit() else None,
                                  "addrs": [a for a in (p[13] if len(p) > 13 else "-").split(",") if a and a != "-"],
                                  "mac": "" if len(p) <= 14 or p[14] == "-" else p[14].lower(),
                                  # the MACs it has heard from: two NICs that share some are on one L2 network
                                  "seen": [m for m in (p[15] if len(p) > 15 else "-").split(",") if m and m != "-"]})
    if not v.get("default_nic") and not v.get("unreadable"):
        # a server with no default route (a lab LAN, an isolated site): its main NIC is still known from what it has, so
        # the user plane is planned on it instead of the deploy stopping for a name (operator 2026-11-26: any server)
        v["default_nic"], v["default_from"] = main_nic(v["nics"], v["ifaces"], v.get("default6", "")), "address"
    return v


def main_nic(nics: list[dict], ifaces: list[dict] | None = None, default6: str = "") -> str:
    """The server's main interface when it has no IPv4 default route, on any kind of server (operator 2026-11-26):
      1 the IPv6 default route's interface
      2 a physical port (not a VF) with an IPv4 address and link
      3 a bridge, bond or VLAN with an IPv4 address and link (VM hosts, bonded and VLAN servers)
      4 a physical port with link (AF_PACKET's macvlan needs layer 2 only, no address on the parent)
    in each, link seen before link unknown, then the most addresses, then by name. None such: ''."""
    ifaces = ifaces or []
    names = {n["name"] for n in nics} | {n["name"] for n in ifaces}
    if default6 and default6 in names:
        return default6
    phys = [n for n in nics if n.get("pci") not in ("", "-", None) and not n.get("is_vf") and n.get("carrier") is not False]
    logi = [n for n in ifaces if n.get("kind") in ("bridge", "bond", "vlan") and n.get("carrier") is not False]
    key = lambda n: (n.get("carrier") is not True, -n.get("ipv4", 0), n["name"])  # noqa: E731
    for tier in ([n for n in phys if n.get("ipv4", 0) > 0], [n for n in logi if n.get("ipv4", 0) > 0],
                 [n for n in phys if n.get("carrier") is True]):
        if tier:
            return sorted(tier, key=key)[0]["name"]
    return ""


def probe_for(bp: dict, run) -> dict:
    """probe(), with what this deploy already learned about links: a NIC it brought up and found without carrier is
    marked so (no_link) — the planner then picks the next candidate instead of stopping."""
    v = probe(run)
    dead = set((bp.get("upf") or {}).get("no_link") or [])
    from deploy_agent import netplan
    gws = set(netplan.gateway_addresses(bp).values())
    for n in v.get("nics") or []:
        if n["name"] in dead:
            n.update(state="up", carrier=False)
        # this deploy agent's own DPDK port: VFs with its fixed MACs, and no address but this deployment's UPF gateways
        # — what a switch to another mode takes back, so not "in use" for it (live 2026-10-29: refused for AF_XDP)
        # ... or the PF its own record says it made VFs on (vfs_on): recognised in any half state too (live
        # 2026-10-29: a take-back stuck behind the UPF left 1 of its 2 VFs — no longer "its own" by the MACs alone)
        own = (n.get("numvfs") and netplan.ours(n)) or n["name"] == (bp.get("upf") or {}).get("own_vfs_on")
        if own and set(n.get("addrs") or []) <= gws:
            n["own_upf"] = True
    # the whole NICs the running UPF holds (AF_XDP / CNDP: moved into its pod, so this server's own probe does not list
    # them): its record names them, and a switch to another mode takes them back (live 2026-10-29: AF_XDP -> CNDP
    # offered two unused onboard ports and asked for a router, the UPF's own ports were not seen at all)
    u = bp.get("upf") or {}
    have = {n["name"] for n in v.get("nics") or []}
    for port in u.get("own_pf_ports") or []:
        if port in have:
            continue
        numvfs, used = _vfs_of(run, port)
        v.setdefault("nics", []).append({"name": port, "driver": _driver_of(run, port, u), "state": "up", "ipv4": 0,
                                         "vfs": _sriov_total(run, port), "pci": _pci_of(port) or "-", "numvfs": numvfs,
                                         "is_vf": False,
                                         "uppers": 0, "ptp": False, "carrier": True, "vf_macs": [], "vf_used": used,
                                         "addrs": [], "mac": "", "seen": [], "own_upf": True, "in_upf": True})
    if u.get("own_l2_host"):
        v["own_l2_host"] = u["own_l2_host"]
    if u.get("own_pf_ports"):
        v["own_pf_ports"] = list(u["own_pf_ports"])
    if u.get("own_mode"):
        v["own_mode"] = str(u["own_mode"])
    from deploy_agent import blueprint
    v["upf_type"] = blueprint.upf_type(u)
    if u.get("proven_ports"):
        v["proven_ports"] = list(u["proven_ports"])              # what the checks ask depends on the user plane, not the mode alone
    return v


def proven_ports(state: dict) -> list[str]:
    """The whole NICs earlier successful deploys ran the UPF on (newest first): cabled and working, whatever state the
    old UPF left them in."""
    out: list[str] = []
    for r in reversed((state or {}).get("runs") or []):
        um = next((c for c in r.get("preflight") or [] if c.get("name") == "upf-mode"), {})
        if r.get("ok") and um.get("need") in ("af_xdp", "cndp", "dpdk"):      # whole PFs, or the PF of the VFs
            out += [q for q in (p.split(":", 1)[0] for p in um.get("ports") or []
                                if ":" not in p or p.split(":", 1)[1].startswith("vf")) if q not in out]
    return out


def own_from_record(netplan_state: dict, record: dict | None = None) -> dict:
    """What a host probe cannot see but this deploy agent's record knows: the whole NICs the running UPF holds, the
    host NIC that is their gateway (plan kind pf) and the mode that UPF runs."""
    n = netplan_state or {}
    if n.get("kind") != "pf" or not n.get("ports"):
        return {}
    out = {"own_pf_ports": list(n["ports"]), "own_pf_drivers": dict(n.get("drivers") or {})}
    if (record or {}).get("upf_mode"):
        out["own_mode"] = f"{(record or {}).get('upf_type') or 'bess'}:{record['upf_mode']}"
    dev = ((n.get("host") or {}).get("access") or {}).get("dev")
    if dev and dev not in n["ports"]:
        out["own_l2_host"] = dev
    return out


def _pci_of(port: str) -> str:
    """The PCI address in a predictable NIC name (enp101s0f0 -> 0000:65:00.0), '' for other names."""
    m = re.match(r"^en(?:P\d+)?p(\d+)s(\d+)(?:f(\d+))?", port)
    return f"0000:{int(m.group(1)):02x}:{int(m.group(2)):02x}.{int(m.group(3) or 0)}" if m else ""


def _sriov_total(run, port: str) -> int:
    """How many VFs a NIC the UPF holds can host, read from its PCI device (its net device is in the pod, the PCI device
    stays here) — 0 when not readable."""
    pci = _pci_of(port)
    if not pci:
        return 0
    try:
        rc, out = run(f"cat /sys/bus/pci/devices/{pci}/sriov_totalvfs 2>/dev/null", 20)
    except Exception:  # noqa: BLE001
        return 0
    return int(out.strip()) if rc == 0 and out.strip().isdigit() else 0


def _vfs_of(run, port: str) -> tuple[int, int | None]:
    """How many VFs a NIC the UPF holds has, and how many something uses, read from its PCI device with the probe's own
    rule (vf_use) — (0, None) when not readable. Its VFs stay on the PCI device while its net device is in the pod, and
    come back with it (live 2026-11-04: 1 VF an earlier setup left on enp101s0f0, read as none while the eUPF held the
    port; the DPDK step then wrote 2 over the 1, the kernel answered busy, and the deploy fell back to AF_PACKET)."""
    pci = _pci_of(port)
    if not pci:
        return 0, None
    d = f"/sys/bus/pci/devices/{pci}"
    try:
        rc, out = run(_VF_USE + f'echo "@@VFS $(ls -d {d}/virtfn* 2>/dev/null | wc -l) $(vf_use {d})"', 20)
    except Exception:  # noqa: BLE001
        return 0, None
    m = re.search(r"@@VFS (\d+) (\d+)", out or "") if rc == 0 else None
    return (int(m.group(1)), int(m.group(2))) if m else (0, None)


def _driver_of(run, port: str, u: dict) -> str:
    """The driver of a NIC the UPF holds: its record's, else read from its PCI device on this server."""
    rec = (u.get("own_pf_drivers") or {}).get(port)
    if rec:
        return str(rec)
    pci = _pci_of(port)
    if not pci:
        return ""
    try:
        rc, out = run(f"basename $(readlink /sys/bus/pci/devices/{pci}/driver) 2>/dev/null", 20)
    except Exception:  # noqa: BLE001
        return ""
    return out.strip() if rc == 0 else ""


def _kver(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s or "")[:2]) or (0,)


def _free_hp_gb(v: dict) -> float:
    return sum(free * kb for kb, (_, free) in v["hp"].items()) / 1048576


def _hugepages(v: dict, need_gb: float) -> dict:
    """ready / prepare (2 MB pages reserved at runtime + persisted) / incompatible (not enough free memory)."""
    have = _free_hp_gb(v)
    if have >= need_gb:
        return {"name": "hugepages", "ok": True, "found": f"{have:.0f} GB free", "need": f"{need_gb:g} GB"}
    missing_gb = need_gb - have
    pages = int(-(-missing_gb * 512 // 1)) + (v["hp"].get(2048, (0, 0))[0])
    if v.get("mem_avail_kb", 0) / 1048576 >= missing_gb + 2:      # keep 2 GB for everything else
        return {"name": "hugepages", "ok": False, "fixable": True, "found": f"{have:.0f} GB free",
                "need": f"{need_gb:g} GB", "auto": True, "does": f"reserve {pages} x 2 MB hugepages (persistent)",
                "cmds": reserve_2m(pages)}
    return {"name": "hugepages", "ok": False, "fixable": False, "found": f"{have:.0f} GB free",
            "need": f"{need_gb:g} GB",
            "why": f"the server has {v.get('mem_avail_kb', 0) / 1048576:.0f} GB of free memory — not enough to reserve "
                   f"{missing_gb:.0f} GB more for hugepages and keep the rest running"}


# --- the deploy agent's own 2 MB hugepages: reserved for BESS DPDK / CNDP, given back when the user plane no longer uses
# them. Always the 2 MB pool by its own path: vm.nr_hugepages is the DEFAULT size's pool, and that is 1 GB on a server
# booted with hugepagesz=1G (live 2026-10-31, server one: vm.nr_hugepages=40 were its forty 1 GB pages) — the old
# `sysctl -w vm.nr_hugepages=<2 MB pages>` would have asked for that many GB.
HP_2M = "/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages"
HP_UNIT = "tossi-hugepages.service"
HP_LEGACY = "/etc/sysctl.d/90-tossi-hugepages.conf"        # what this agent wrote before (the default size's pool)
HP_READ = (f"[ -f /etc/systemd/system/{HP_UNIT} ] && echo '@@OWN unit'; [ -f {HP_LEGACY} ] && echo '@@OWN legacy'; "
           "echo \"@@DEFAULT_KB $(grep '^Hugepagesize' /proc/meminfo | tr -s ' ' | cut -d' ' -f2)\"; "   # no braces:
           # the deploy agent fills {name} placeholders in every command it runs
           f"echo \"@@HP2M $(cat {HP_2M} 2>/dev/null) "
           "$(cat /sys/kernel/mm/hugepages/hugepages-2048kB/free_hugepages 2>/dev/null)\"")


def reserve_2m(pages: int) -> list[str]:
    """Reserve `pages` 2 MB hugepages now and at every boot (a oneshot unit: a sysctl.d file could only set the default
    size)."""
    import base64
    unit = ("[Unit]\nDescription=TossiCore: 2 MB hugepages for the user plane (written by the deploy agent)\n"
            "Before=kubelet.service\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
            f"ExecStart=/bin/sh -c 'echo {pages} > {HP_2M}'\n\n[Install]\nWantedBy=multi-user.target\n")
    b64 = base64.b64encode(unit.encode()).decode()
    return [f"echo {pages} > {HP_2M}",
            f"echo {b64} | base64 -d > /etc/systemd/system/{HP_UNIT} && systemctl daemon-reload && "
            f"systemctl enable {HP_UNIT} >/dev/null 2>&1"]


def needs_hugepages(upf_type: str, mode: str) -> bool:
    return (upf_type or "bess") == "bess" and float((LIMITS.get(mode) or {}).get("hugepages_gb") or 0) > 0


def hugepage_leftovers(out: str, upf_type: str, mode: str) -> dict:
    """After a deploy whose user plane is healthy: what to do with the hugepages this agent reserved (HP_READ's output).
    -> {"cmds": [...], "says": "..."}. Given back only when the user plane in place does not use them, and only the
    pages this agent reserved (its unit / its former sysctl file) and only when none are in use — another workload's
    hugepages (a DU's) are never touched. 1 GB pages from the kernel command line are not this agent's: never."""
    if needs_hugepages(upf_type, mode):
        return {"cmds": [], "says": ""}
    own = {ln.split()[1] for ln in (out or "").splitlines() if ln.startswith("@@OWN ") and len(ln.split()) > 1}
    if not own:
        return {"cmds": [], "says": ""}
    vals = {ln.split()[0]: ln.split()[1:] for ln in (out or "").splitlines() if ln.startswith("@@")}
    p = vals.get("@@HP2M") or []
    nr, free = (int(p[0]), int(p[1])) if len(p) >= 2 and p[0].isdigit() and p[1].isdigit() else (0, 0)
    default_kb = (vals.get("@@DEFAULT_KB") or ["0"])[0]
    what = f"{upf_type or 'bess'} {mode}"
    if nr and free < nr:
        return {"cmds": [], "says": f"kept the 2 MB hugepages: {nr - free} of {nr} are in use by something else"}
    cmds = []
    if "unit" in own:
        cmds.append(f"systemctl disable {HP_UNIT} >/dev/null 2>&1; rm -f /etc/systemd/system/{HP_UNIT}; "
                    "systemctl daemon-reload")
    if "legacy" in own:
        cmds.append(f"rm -f {HP_LEGACY}")             # it set the DEFAULT size's pool at boot: never applied again
    if nr and ("unit" in own or default_kb == "2048"):   # the former file reserved 2 MB pages only on a 2 MB default
        cmds.append(f"echo 0 > {HP_2M}")
    gb = nr * 2 / 1024
    return {"cmds": cmds, "says": (f"gave back {nr} x 2 MB hugepages ({gb:.1f} GB) reserved for BESS — {what} does not "
                                   "use them" if nr else f"removed the hugepage reservation for BESS — {what} does "
                                   "not use it")}


def busy(n: dict, default: str) -> str:
    """'' when this NIC is spare (a fast mode may take it away from Linux), else what it is used for. Read from the host
    itself — any server: its network (default route), an address, VFs it hosts, PTP on it, a macvlan / VLAN / bond /
    bridge on it, or it is a VF of another NIC."""
    if n["name"] == default:
        return "this server's own network (default route)"
    if n.get("own_upf"):
        return ""                                   # the deploy agent's own UPF port: a mode switch takes it back
    if n["ipv4"]:
        return "it carries IPv4 addresses"
    if n.get("numvfs") and not leftover_vfs(n):
        return f"it hosts {n['numvfs']} VF(s) something uses"
    if n.get("ptp"):
        return "PTP runs on it"
    if n.get("uppers"):
        return "a macvlan / VLAN / bond / bridge sits on it"
    if n.get("is_vf"):
        return "it is a VF of another NIC"
    return ""


def leftover_vfs(n: dict) -> int:
    """How many VFs an earlier setup left on this NIC that nothing uses (no pod, no DPDK, no address, no traffic socket)
    — they may be removed to give the NIC to the UPF (live 2026-10-29: two E810 ports kept an old core's VFs, so the
    one port with link was refused). 0 when any of them is in use, or when that was not read."""
    num = int(n.get("numvfs") or 0)
    return num if num and n.get("vf_used") == 0 else 0


def spare(v: dict, drivers: list[str]) -> list[dict]:
    """The spare physical NICs with one of these drivers, link-up ones first."""
    default = v.get("default_nic") or ""
    out = [n for n in v.get("nics") or [] if not busy(n, default) and n["driver"] in drivers]
    proven = set(v.get("proven_ports") or [])
    # link first; then the ports an earlier deploy ran the UPF on (they are cabled — a down port's carrier is unknown:
    # live 2026-10-30 the E810s came back down from the old UPF and two uncabled onboard ports sorted first by name)
    return sorted(out, key=lambda n: (n.get("carrier") is not True, n["name"] not in proven, n["name"]))


def _ports(nic) -> list[str]:
    """The NIC(s) the user named: 'auto', one name, or two ('access,core')."""
    if isinstance(nic, (list, tuple)):
        return [str(x) for x in nic if x]
    return [] if nic in ("auto", "", None) else [x.strip() for x in str(nic).split(",") if x.strip()]


def check_mode(mode: str, v: dict, nic="auto") -> dict:
    """{mode, verdict: ready|prepare|incompatible, checks, ports, kind, needs, warn, summary} for one mode on this host:
    the mode's own requirements here, the ports and their links from the network planner (netplan.choose_ports)."""
    from deploy_agent import netplan
    if mode not in MODES:
        return {"mode": mode, "verdict": "incompatible", "checks": [], "ports": [],
                "summary": f"unknown user-plane mode '{mode}' — one of {', '.join(MODES)}"}
    if v.get("unreadable"):
        return {"mode": mode, "verdict": "incompatible", "checks": [], "ports": [],
                "summary": f"this server could not be read ({v['unreadable']}): check that the agents can still log in to it "
                           f"(NMS Servers page) and press Check again"}
    checks: list[dict] = []
    kind = v.get("upf_type") or "bess"
    if kind == "eupf" and mode not in ("af_packet", "af_xdp"):
        return {"mode": mode, "verdict": "incompatible", "checks": [], "ports": [],
                "summary": f"the eUPF has no {mode} mode — it runs generic XDP (af_packet) or native XDP (af_xdp)"}

    def add(name, ok, found, need="", why="", fix=None):
        c = {"name": name, "ok": bool(ok), "found": found, "need": need}
        if not ok:
            c.update(fixable=bool(fix), **({"why": why} if why else {}), **(fix or {}))
        checks.append(c)

    if mode in ("af_xdp", "cndp"):
        lim = LIMITS[mode]
        kv = v.get("kernel", "")
        add("kernel", _kver(kv) >= _kver(lim["min_kernel"]), kv, f"{lim['min_kernel']} or newer",
            why=f"kernel {kv} is older than {lim['min_kernel']} (AF_XDP sockets)")
        if kind == "bess":                             # BESS reads the ports through AF_XDP sockets; the eUPF is XDP alone
            add("xdp-sockets", v.get("xsk") in ("y", "m", None),
                {"y": "built in", "m": "module", None: "config not readable — assumed present"}.get(v.get("xsk"),
                                                                                                     str(v.get("xsk"))),
                "AF_XDP sockets in the kernel", why="this kernel was built without AF_XDP sockets (CONFIG_XDP_SOCKETS)")
    if mode == "dpdk":
        lim = LIMITS["dpdk"]
        arch = v.get("arch", "")
        miss = [f for f in (lim["cpu_flags_x86"] if arch == "x86_64" else []) if f not in v.get("flags", set())]
        add("cpu", arch in ("x86_64", "aarch64") and not miss, f"{arch}{' missing ' + ','.join(miss) if miss else ''}",
            "x86_64 with SSE4.2, or aarch64", why=f"this CPU ({arch}) cannot run DPDK")
        virt = bool({"vmx", "svm"} & v.get("flags", set()))
        flag = "intel_iommu=on" if "vmx" in v.get("flags", set()) else "amd_iommu=on"
        add("iommu", v.get("iommu_groups", 0) > 0, f"{v.get('iommu_groups', 0)} IOMMU groups", "IOMMU on",
            why=(f"IOMMU is off. Turn on VT-d / AMD-Vi in the BIOS and add '{flag} iommu=pt' to the kernel command line, "
                 "then reboot — the deploy agent does not change the kernel command line or reboot your server"
                 if virt else "this CPU / platform has no IOMMU (no VT-d / AMD-Vi)"))
        vf = v.get("vfio") or {}
        if vf.get("loaded"):
            add("vfio-pci", True, "loaded", "the vfio-pci driver")
        elif vf.get("available"):
            add("vfio-pci", False, "available, not loaded", "the vfio-pci driver",
                fix={"auto": True, "does": "load vfio-pci (persistent)",
                     "cmds": ["modprobe vfio-pci", "echo vfio-pci > /etc/modules-load.d/tossi-vfio.conf"]})
        else:
            add("vfio-pci", False, "missing", "the vfio-pci driver",
                why="this kernel has no vfio-pci module — install the kernel's extra modules package")
    ch = netplan.choose_ports(mode, v, _ports(nic))
    if ch.get("why"):
        add("ports", False, "", "access + core", why=ch["why"])
    else:
        add("ports", True, f"{', '.join(ch['ports'])} ({ch['kind']})", "access + core")
        for pr in ch.get("prepare") or []:
            add("prepare", False, "", "", fix=pr)
    if mode in ("dpdk", "cndp"):
        checks.append(_hugepages(v, LIMITS[mode]["hugepages_gb"]))
    bad = [c for c in checks if not c["ok"]]
    verdict = "ready" if not bad else ("prepare" if all(c.get("fixable") for c in bad) else "incompatible")
    if verdict == "ready":
        summary = f"this server is ready for {mode}"
    elif verdict == "prepare":
        summary = f"this server can run {mode}; the deploy agent will " + "; ".join(c["does"] for c in bad)
    else:
        summary = (f"this server cannot run {mode}: " + "; ".join(c["why"] for c in bad if not c.get("fixable"))
                   + ("" if mode == "af_packet" else " — AF_PACKET works on this server"))
    if ch.get("warn"):
        summary += f" ({ch['warn']})"
    return {"mode": mode, "verdict": verdict, "checks": checks, "ports": ch.get("ports") or [], "kind": ch.get("kind"),
            "needs": ch.get("needs") or [], "warn": ch.get("warn", ""), "summary": summary}
