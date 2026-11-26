# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
site.py — what this site already has, measured now, so the planner works things out instead of asking (operator
2026-10-18: "why its not using its own intelligence?").

Read-only, on the executor with host access: the host's IPv4 interfaces and their subnets, the Multus networks the
cluster defines (type, host NIC, static address, MTU), and for each address the operator's own configuration names (a
radio's data or management address in a profile) which host NIC carries it and which networks are on that NIC — plus
whether the address answers from the host. Nothing here knows a radio or a vendor; it only relates addresses the
operator gave to the networks the site has.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shlex

_IPV4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
_SKIP_NIC = re.compile(r"^(lo|cali|veth|tunl|flannel|cni|kube|docker|br-|virbr|tailscale|nodelocaldns)")


def addresses_in(obj) -> list[str]:
    """Every IPv4 address in a configuration (e.g. a profile's device arguments), in order, without repeats."""
    return list(dict.fromkeys(_IPV4.findall(json.dumps(obj))))


def host_nics(run) -> list[dict]:
    try:
        rows = json.loads(run("ip -j -4 addr") or "[]")
    except ValueError:
        return []
    out = []
    for r in rows:
        name = r.get("ifname", "")
        if _SKIP_NIC.match(name):
            continue
        for a in r.get("addr_info") or []:
            if a.get("family") == "inet" and a.get("scope") == "global":
                out.append({"nic": name.split("@")[0], "name": name, "address": a["local"],
                            "subnet": str(ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False)),
                            "mtu": r.get("mtu"), "up": "UP" in (r.get("flags") or [])})
    return out


def networks(kubectl) -> list[dict]:
    """The cluster's Multus networks: namespace/name, CNI type, host NIC, static address, MTU."""
    try:
        items = json.loads(kubectl(["get", "network-attachment-definitions", "-A", "-o", "json"]) or "{}").get("items")
    except ValueError:
        return []
    out = []
    for it in items or []:
        md = it.get("metadata") or {}
        try:
            cfg = json.loads((it.get("spec") or {}).get("config") or "{}")
        except ValueError:
            cfg = {}
        addrs = [a.get("address") for a in ((cfg.get("ipam") or {}).get("addresses") or []) if a.get("address")]
        out.append({"network": f"{md.get('namespace')}/{md.get('name')}", "namespace": md.get("namespace"),
                    "type": cfg.get("type"), "master": cfg.get("master"), "addresses": addrs, "mtu": cfg.get("mtu")})
    return out


def relate(addresses: list[str], nics: list[dict], nets: list[dict]) -> list[dict]:
    """For each address: the host NIC whose subnet holds it, and the networks built on that NIC."""
    out = []
    for a in addresses:
        ip = ipaddress.ip_address(a)
        nic = next((n for n in nics if ip in ipaddress.ip_network(n["subnet"])), None)
        on = [x for x in nets if nic and x.get("master") in (nic["nic"], nic["name"])]
        out.append({"address": a, "host_nic": nic["nic"] if nic else None, "subnet": nic["subnet"] if nic else None,
                    "networks": [{"network": x["network"], "addresses": x["addresses"], "mtu": x["mtu"],
                                  "type": x["type"]} for x in on]})
    return out


def reach_from_host(run, addr: str, port: int) -> bool | None:
    """Does addr:port answer from the host (TCP connect, 2 s)? None when it cannot be tried."""
    if not _IPV4.fullmatch(addr or ""):
        return None
    out = run(f"timeout 2 bash -c {shlex.quote(f'</dev/tcp/{addr}/{int(port)}')} >/dev/null 2>&1 && echo OPEN || "
              f"echo CLOSED")
    return True if "OPEN" in out else False if "CLOSED" in out else None


def ping_from_host(run, addr: str) -> bool | None:
    """Does the address answer one ping from the host (1 s)?"""
    if not _IPV4.fullmatch(addr or ""):
        return None
    out = run(f"ping -c1 -W1 {shlex.quote(addr)} >/dev/null 2>&1 && echo UP || echo DOWN")
    return True if "UP" in out else False if "DOWN" in out else None


def context(addresses: list[str], run=None, kubectl=None) -> dict:
    """The site facts the planner reasons with: host NICs, networks, and how each given address relates to them."""
    if run is None:
        from TossiANAF_core import node_tools
        run = lambda cmd: node_tools.node_exec(cmd, timeout=20)          # noqa: E731
    if kubectl is None:
        from TossiANAF_core.change.adapters.helm import Host
        host = Host()
        kubectl = lambda args: host.kubectl(args, timeout=30)[1]        # noqa: E731
    nics, nets = host_nics(run), networks(kubectl)
    return {"host_nics": nics, "networks": nets, "addresses": relate(addresses, nics, nets)}


def text(ctx: dict) -> str:
    """The site context as lines for a prompt."""
    lines = ["Host interfaces: " + "; ".join(f"{n['nic']} {n['address']} ({n['subnet']}, mtu {n['mtu']})"
                                            for n in ctx.get("host_nics") or [])]
    lines.append("Cluster networks (Multus): " + "; ".join(
        f"{x['network']} {x['type']} on {x['master']} {','.join(x['addresses']) or ''} mtu {x['mtu']}"
        for x in ctx.get("networks") or []))
    for a in ctx.get("addresses") or []:
        nets = ", ".join(f"{x['network']} ({','.join(x['addresses'])})" for x in a["networks"]) or "none"
        lines.append(f"Address {a['address']} from the operator's configuration: on host NIC {a['host_nic'] or 'NONE'}"
                     f" ({a['subnet'] or 'no host subnet holds it'}); networks on that NIC: {nets}")
    return "\n".join(lines)
