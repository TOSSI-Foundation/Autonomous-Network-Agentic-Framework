# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
stackdeps.py — what each workload of the stack depends on in its HOST: derived from the workload itself, recorded while
the stack serves, checked every cycle, put back exactly after a loss (operator 2026-10-21: "it should hold our state, and
should know what things it depends on, like which vfs, where ptp is running with what files, which nic we are depended
on ... so whenever we lose that state maybe after restart, we will use that to recover"; "in future if i am running my
du with other split, or in other server, what then").

Derived — never from a site value, a chart's values layout, a split or a vendor:
  * from the workload's own SPEC (the Deployment / StatefulSet / DaemonSet template in the watched namespaces):
    hugepages it requests, its network attachments (multus annotation -> the NetworkAttachmentDefinition: the host NIC
    it hangs off, its addresses, its routes), hostNetwork;
  * from its own CONFIG (the ConfigMaps it mounts, its command and env): PCI addresses, IPv4 addresses and prefixes,
    and — only with hostNetwork, where the pod sees the host's interfaces — interface names;
  * resolved by the KERNEL on the host: an address -> the interface that reaches it directly (`ip route get`), with
    its address, MTU and link type (a macvlan / VLAN and its parent); a PCI device -> its driver, its PF and VF index
    -> the PF's whole VF set (MAC, VLAN, trust, spoof check, driver); the PF's hardware clock -> the ptp4l serving it
    and the phc2sys following it (binary, working dir, arguments, config file and its content, who runs it); a prefix
    the config names -> the host's own route for it; a gateway on the host itself -> IP forwarding.
Recorded per workload and per CONFIGURATION (a fingerprint of what it names) while the stack delivers service and every
dependency works: two splits of the same DU, or the same DU on another server, each keep their own record. Checked every
cycle against the record that matches what is configured NOW; a difference is a `known-good:` item with the one fix
restore-known-good, which puts back exactly the recorded values in boot order. A workload scaled to 0 is stopped on
purpose: nothing is checked or restored for it. PTP lock is perceived for every timing dependency (pmc on ptp4l's own
socket; its journal as the fallback).

The timing daemons running on the host are checked whether or not a workload or a record names them (live 2026-10-22:
after a power cut a server's Kubernetes never came up, no workload could be read, and no PTP check ran at all). What is
measured is said; nothing here decides a repair (operator: "no hardcoded fixes" — diagnosis decides):
  * two copies of one daemon steering one clock;
  * a daemon NOT locked, with its offset in plain time, how long slewing it away would take at the rate it applies, and
    whether its config steps only at start (live: phc2sys kept the system clock at 1970, 56 years from the PTP clock it
    copies, slewing at its maximum rate while reporting s2);
  * the time of day its grandmaster serves (the receive time minus the offset) against TossiANAF's own clock — a
    grandmaster serving the wrong time is a device outside TossiANAF's reach: the operator is told.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import shlex
import time

import yaml

from TossiANAF_core.model import fact
from TossiANAF_core.state import PersistentRecords
from TossiANAF_core.names import TAG

OWNER = "infra"
LEARN_AFTER_S = int(os.getenv("TOSSIANAF_DEPS_LEARN_AFTER_S", "120"))     # served this long before a record is taken
PTP_MAX_NS = int(os.getenv("TOSSIANAF_PTP_MAX_NS", os.getenv("TOSSIANAF_OCUDU_PTP_MAX_NS", "100")))
PTP_CONVERGE_S = int(os.getenv("TOSSIANAF_PTP_CONVERGE_S", "600"))     # a servo slower than this to remove its offset is stuck
CLOCK_TOL_S = float(os.getenv("TOSSIANAF_CLOCK_TOL_S", "10"))          # time of day vs TossiANAF's own clock
_PCI = re.compile(r"(?<![0-9A-Fa-f:])([0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7])(?![0-9])")
_V4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\d.])")
_IFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
_IFKEY = re.compile(r"(^|_)(interface|iface|ifname|netdev|nic|device)s?$", re.I)
# Kubernetes' own networking: an address reached through it is the cluster's, not a host dependency of the workload
_CNI = ("lo", "flannel", "cni", "cali", "tunl", "vxlan", "kube-", "cilium", "lxc", "veth", "weave", "antrea", "genev")
_HP_KB = {"Ki": 1, "Mi": 1024, "Gi": 1024 * 1024}
_MEM: PersistentRecords | None = None
_KCACHE: dict = {}


def _mem() -> PersistentRecords:
    global _MEM
    if _MEM is None:
        _MEM = PersistentRecords("stack-deps")
    return _MEM


# --- the workloads and what they name ---------------------------------------------------------------------------- #
def _json(kube, args) -> dict:
    out = kube(args)
    try:
        return json.loads(out or "{}") if out and not str(out).startswith("[") else {}
    except ValueError:
        return {}


def workloads(namespaces: list[str], kube, ttl: float = 30) -> list[dict] | None:
    """Every Deployment / StatefulSet / DaemonSet in the watched namespaces with its template, the ConfigMaps it mounts,
    its pods and the network attachments it names. `kube(args) -> stdout | None`. None when the cluster cannot be read
    (after a reboot, before Kubernetes is up: the records still name what to put back)."""
    key = ",".join(namespaces)
    hit = _KCACHE.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    nads = {}
    for n in _json(kube, ["get", "network-attachment-definitions", "-A", "-o", "json"]).get("items") or []:
        md = n.get("metadata") or {}
        nads[f"{md.get('namespace')}/{md.get('name')}"] = (n.get("spec") or {}).get("config") or ""
    nodes = {(n.get("metadata") or {}).get("name"): [a.get("address") for a in (n.get("status") or {}).get("addresses") or []
                                                      if a.get("type") == "InternalIP"]
             for n in _json(kube, ["get", "nodes", "-o", "json"]).get("items") or []}
    out, read_any = [], False
    for ns in namespaces:
        doc = _json(kube, ["get", "deployments,statefulsets,daemonsets,configmaps,pods", "-n", ns, "-o", "json"])
        if "items" not in doc:
            continue
        read_any = True
        items = doc["items"]
        cms = {i["metadata"]["name"]: i.get("data") or {} for i in items if i.get("kind") == "ConfigMap"}
        pods = [i for i in items if i.get("kind") == "Pod"]
        for w in items:
            if w.get("kind") not in ("Deployment", "StatefulSet", "DaemonSet"):
                continue
            sp, md = w.get("spec") or {}, w.get("metadata") or {}
            tpl = sp.get("template") or {}
            sel = ((sp.get("selector") or {}).get("matchLabels")) or {}
            mine = [p for p in pods if sel and all(((p.get("metadata") or {}).get("labels") or {}).get(k) == v
                                                   for k, v in sel.items())
                    and not (p.get("metadata") or {}).get("deletionTimestamp")]
            vols = (tpl.get("spec") or {}).get("volumes") or []
            replicas = (sp.get("replicas", 1) if w["kind"] != "DaemonSet"
                        else int((w.get("status") or {}).get("desiredNumberScheduled") or 0))
            out.append({"ns": ns, "name": md.get("name"), "kind": w["kind"], "replicas": int(replicas or 0),
                        "template": tpl, "nads": nads, "nodes": nodes,
                        "configs": {v["configMap"]["name"]: cms.get(v["configMap"]["name"]) or {}
                                    for v in vols if (v.get("configMap") or {}).get("name")},
                        "pods": [{"name": p["metadata"]["name"], "node": (p.get("spec") or {}).get("nodeName"),
                                  "ready": any(c.get("type") == "Ready" and c.get("status") == "True"
                                               for c in (p.get("status") or {}).get("conditions") or [])}
                                 for p in mine]})
    res = out if read_any else None
    _KCACHE[key] = (time.time(), res)
    return res


def _attachments(tpl: dict, ns: str, nads: dict) -> list[dict]:
    """The multus attachments a pod template names, with what their NetworkAttachmentDefinition says."""
    raw = str(((tpl.get("metadata") or {}).get("annotations") or {}).get("k8s.v1.cni.cncf.io/networks") or "").strip()
    refs = []
    if raw.startswith("["):
        try:
            for e in json.loads(raw):
                refs.append({"ns": e.get("namespace") or ns, "name": e.get("name"), "ips": e.get("ips") or []})
        except ValueError:
            pass
    else:
        for part in (p.strip() for p in raw.split(",") if p.strip()):
            ref, _, _ = part.partition("@")
            nsx, _, name = ref.rpartition("/")
            refs.append({"ns": nsx or ns, "name": name, "ips": []})
    out = []
    for r in refs:
        try:
            cfg = json.loads(nads.get(f"{r['ns']}/{r['name']}") or "{}")
        except ValueError:
            cfg = {}
        plug = next((p for p in (cfg.get("plugins") or [cfg]) if p.get("master") or p.get("device") or p.get("bridge")),
                    cfg)
        ipam = plug.get("ipam") or {}
        out.append({"nad": f"{r['ns']}/{r['name']}", "type": plug.get("type"),
                    "master": plug.get("master") or plug.get("device") or plug.get("bridge") or "",
                    "mtu": plug.get("mtu"),
                    "ips": sorted({str(i).split("/")[0] for i in [*r["ips"], *[a.get("address") for a in
                                                                               ipam.get("addresses") or []]] if i}),
                    "routes": [{"dst": x.get("dst"), "gw": x.get("gw")} for x in ipam.get("routes") or []
                               if x.get("dst") and x.get("gw")]})
    return out


def _walk_ifaces(o, out: set) -> None:
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(v, str) and _IFKEY.search(str(k)) and _IFACE.match(v) and not _PCI.search(v) \
                    and not _V4.search(v):
                out.add(v)
            else:
                _walk_ifaces(v, out)
    elif isinstance(o, list):
        for x in o:
            _walk_ifaces(x, out)


def _usable(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_unspecified or a.is_loopback or a.is_multicast or a.is_reserved or str(a).startswith("255."))


def names(w: dict) -> dict:
    """What the workload itself names — nothing inferred: {pcis, addrs, cidrs, ifaces, attach, hugepages}."""
    spec = w["template"].get("spec") or {}
    texts = [str(t) for cm in w["configs"].values() for t in cm.values()]
    for c in spec.get("containers") or []:
        texts.append(" ".join(str(x) for x in [*(c.get("command") or []), *(c.get("args") or [])]))
        texts += [str(e.get("value") or "") for e in c.get("env") or []]
    blob = "\n".join(texts)
    pcis = set(_PCI.findall(blob))
    addrs, cidrs = set(), set()
    for ip, pre in _V4.findall(blob):
        if not _usable(ip):
            continue
        if pre and int(pre) < 32:
            try:
                net = ipaddress.ip_network(f"{ip}/{pre}", strict=False)
            except ValueError:
                continue
            if str(net.network_address) == ip:           # a prefix (a UE pool), not an address with its mask
                cidrs.add(str(net))
                continue
        addrs.add(ip)
    ifaces: set = set()
    if spec.get("hostNetwork"):                          # only then are the names it uses the host's interfaces
        for t in texts:
            try:
                _walk_ifaces(yaml.safe_load(t), ifaces)
            except Exception:  # noqa: BLE001 — not YAML/JSON: no names from it
                pass
    att = _attachments(w["template"], w["ns"], w["nads"])
    for a in att:
        addrs |= {i for i in a["ips"] if _usable(i)} | {r["gw"] for r in a["routes"] if _usable(r["gw"])}
    hp: dict = {}
    for c in spec.get("containers") or []:
        res = c.get("resources") or {}
        for k, v in {**(res.get("requests") or {}), **(res.get("limits") or {})}.items():
            if str(k).startswith("hugepages-"):
                hp[k] = max(hp.get(k, 0), _bytes(v) or 0)
    return {"pcis": sorted(pcis), "addrs": sorted(addrs), "cidrs": sorted(cidrs), "ifaces": sorted(ifaces),
            "attach": att, "hugepages": hp}


def _bytes(q) -> int | None:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGT]i?)?", str(q or "").strip())
    if not m:
        return None
    mult = {"": 1, "K": 10**3, "M": 10**6, "G": 10**9, "T": 10**12, "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40}
    return int(float(m.group(1)) * mult.get(m.group(2) or "", 1))


def fingerprint(nm: dict) -> str:
    """One id per configuration of what a workload names: the same configuration always gives the same id."""
    return hashlib.sha256(json.dumps(nm, sort_keys=True, default=str).encode()).hexdigest()[:12]


# --- what the host has ------------------------------------------------------------------------------------------- #
_PROBE = r'''
echo "@@HOST $(hostname)"
for a in __ADDRS__; do echo "@@ROUTE $a $(ip -j route get "$a" 2>/dev/null)"; done
for c in __CIDRS__; do echo "@@CROUTE $c $(ip -j route show "$c" 2>/dev/null)"; done
echo "@@LINKS $(ip -j -d addr show 2>/dev/null)"
for p in __PCIS__; do d=/sys/bus/pci/devices/$p
  if [ -e $d ]; then drv=$(basename "$(readlink $d/driver 2>/dev/null)" 2>/dev/null); pf=$(ls $d/physfn/net 2>/dev/null | head -1); vf=
    for v in $d/physfn/virtfn*; do [ -e "$v" ] && [ "$(readlink -f $v)" = "$(readlink -f $d)" ] && vf=${v##*virtfn}; done
    echo "@@PCI $p ${drv:--} ${pf:--} ${vf:--}"; else echo "@@PCI $p ABSENT"; fi; done
for n in /sys/class/net/*; do c=$(ls $n/device/ptp 2>/dev/null | head -1); [ -n "$c" ] && echo "@@PHC $(basename $n) $c"; done
for p in $(pgrep -x ptp4l) $(pgrep -x phc2sys); do u=$(grep -oE '[^/]+[.]service' /proc/$p/cgroup | tail -1); k=$(grep -c kubepods /proc/$p/cgroup)
  echo "@@TP $p $(cat /proc/$p/comm) $(readlink /proc/$p/exe) $(readlink /proc/$p/cwd) ${u:--} $k $(tr '\0' '\001' < /proc/$p/cmdline)"
  echo "@@TPA $p $(ps -o etimes= -p $p 2>/dev/null | tr -d ' ')"; done
for s in /sys/kernel/mm/hugepages/hugepages-*; do echo "@@HP $(basename $s) $(cat $s/nr_hugepages) $(cat $s/free_hugepages)"; done
echo "@@FWD $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
for f in __FILES__; do if [ -f "$f" ]; then echo "@@FILE $f $(sha256sum < "$f" | cut -c1-16)"; else echo "@@FILE $f -"; fi; done
for u in __UNITS__; do e=$(systemctl is-enabled $u 2>/dev/null); a=$(systemctl is-active $u 2>/dev/null); echo "@@UNIT $u ${e:--} ${a:--}"; done
for f in /etc/systemd/system/*.service /lib/systemd/system/*.service; do x=$(grep -m1 -E '^ExecStart=.*(ptp4l|phc2sys)' "$f" 2>/dev/null) || continue
  u=${f##*/}; case $u in *@.service) continue;; esac; w=$(grep -m1 -E '^WorkingDirectory=' "$f" | cut -d= -f2-)
  e=$(systemctl is-enabled $u 2>/dev/null); a=$(systemctl is-active $u 2>/dev/null)
  echo "@@TU $u ${e:--} ${a:--} ${w:--} $(printf '%s' "${x#ExecStart=}" | tr ' ' '\001')"; done
'''


def _q(xs) -> str:
    return " ".join(shlex.quote(str(x)) for x in xs)


def probe(nm: dict, run, rec_deps: list[dict] | None = None) -> dict | None:
    """The host's view of what the names and the records point at; None when the host did not answer."""
    rec_deps = rec_deps or []
    addrs = sorted(set(nm.get("addrs") or []))
    cidrs = sorted(set(nm.get("cidrs") or []) | {r["dst"] for a in nm.get("attach") or [] for r in a["routes"]}
                   | {d["dst"] for d in rec_deps if d["kind"] == "route"})
    files = sorted({d["config_path"] for d in rec_deps if d["kind"] == "timing" and d.get("config_path")})
    units = sorted({u for d in rec_deps if d["kind"] == "timing" for u in (d.get("unit"), _own_unit(d)) if u})
    script = (_PROBE.replace("__ADDRS__", _q(addrs)).replace("__CIDRS__", _q(cidrs))
              .replace("__PCIS__", _q(sorted(set(nm.get("pcis") or []) | {d["key"] for d in rec_deps if d["kind"] == "pci"})))
              .replace("__FILES__", _q(files)).replace("__UNITS__", _q(units)))
    raw = run(f"bash -c {shlex.quote(script)}") or ""
    if "@@HOST " not in raw:
        return None
    v: dict = {"host": "", "routes": {}, "croutes": {}, "links": {}, "pcis": {}, "phc": {}, "tp": [], "hp": {},
               "fwd": None, "files": {}, "units": {}, "pfs": {}, "lock": {}, "tunits": []}
    for ln in raw.splitlines():
        tag, _, rest = ln.partition(" ")
        if tag == "@@HOST":
            v["host"] = rest.strip()
        elif tag == "@@ROUTE":
            a, _, js = rest.partition(" ")
            try:
                r = (json.loads(js) or [{}])[0]
            except (ValueError, IndexError):
                r = {}
            v["routes"][a] = {"dev": r.get("dev"), "src": r.get("prefsrc"), "gateway": r.get("gateway"),
                              "type": r.get("type") or ("local" if r.get("dev") == "lo" else "unicast")}
        elif tag == "@@CROUTE":
            c, _, js = rest.partition(" ")
            try:
                v["croutes"][c] = [{"gateway": x.get("gateway"), "dev": x.get("dev")} for x in json.loads(js or "[]")]
            except ValueError:
                v["croutes"][c] = []
        elif tag == "@@LINKS":
            try:
                links = json.loads(rest or "[]")
            except ValueError:
                links = []
            for x in links:
                li = x.get("linkinfo") or {}
                data = li.get("info_data") or {}
                flags = x.get("flags") or []
                v["links"][x.get("ifname")] = {
                    "up": "UP" in flags, "carrier": "LOWER_UP" in flags, "mtu": x.get("mtu"),
                    "addrs": [f"{a['local']}/{a['prefixlen']}" for a in x.get("addr_info") or []
                              if a.get("family") == "inet"],
                    "kind": li.get("info_kind") or "", "parent": x.get("link") or "",
                    "mode": data.get("mode") or "", "vlan": data.get("id")}
        elif tag == "@@PCI":
            p = rest.split()
            if len(p) >= 2 and p[1] == "ABSENT":
                v["pcis"][p[0]] = None
            elif len(p) >= 4:
                v["pcis"][p[0]] = {"driver": "" if p[1] == "-" else p[1], "pf": "" if p[2] == "-" else p[2],
                                   "vf": int(p[3]) if p[3].isdigit() else None}
        elif tag == "@@PHC":
            p = rest.split()
            if len(p) == 2:
                v["phc"][p[0]] = p[1]
        elif tag == "@@TP":
            p = rest.split(" ", 6)
            if len(p) < 7:
                continue
            args = [a for a in p[6].split("\x01") if a]
            v["tp"].append(_proc(int(p[0]), p[1], p[2], p[3], "" if p[4] == "-" else p[4], p[5] not in ("", "0"),
                                 args))
        elif tag == "@@TPA":
            p = rest.split()
            x = next((x for x in v["tp"] if len(p) == 2 and str(x["pid"]) == p[0]), None)
            if x is not None and p[1].isdigit():
                x["age_s"] = int(p[1])                    # seconds it has run (monotonic: a clock step does not move it)
        elif tag == "@@HP":
            p = rest.split()
            m = re.match(r"hugepages-(\d+)kB", p[0]) if p else None
            if m and len(p) >= 3 and p[1].isdigit() and p[2].isdigit():
                v["hp"][int(m.group(1))] = (int(p[1]), int(p[2]))
        elif tag == "@@FWD":
            v["fwd"] = rest.strip()
        elif tag == "@@FILE":
            f, _, sha = rest.rpartition(" ")
            v["files"][f] = None if sha == "-" else sha
        elif tag == "@@UNIT":
            p = rest.split()
            if len(p) == 3:
                v["units"][p[0]] = {"enabled": p[1], "active": p[2]}
        elif tag == "@@TU":                               # a service that runs a timing daemon, running or not
            p = rest.split(" ", 4)
            args = [a for a in (p[4] if len(p) == 5 else "").split("\x01") if a]
            daemon = os.path.basename(args[0]) if args else ""
            if daemon in ("ptp4l", "phc2sys"):
                u = _proc(0, daemon, args[0], "" if p[3] == "-" else p[3], p[0], False, args)
                v["tunits"].append({**u, "enabled": p[1], "active": p[2]})
                v["units"][p[0]] = {"enabled": p[1], "active": p[2]}
    return v


def _proc(pid, comm, exe, cwd, unit, in_pod, args) -> dict:
    flag = "-i" if comm == "ptp4l" else "-s"           # ptp4l's -s is slave-only; phc2sys's -s is its source
    iface = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == flag), "")
    cfg = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-f"), "")
    return {"pid": pid, "daemon": comm, "exe": exe, "cwd": cwd, "unit": unit, "in_pod": in_pod, "args": args[1:],
            "iface": iface, "auto": comm == "phc2sys" and "-a" in args[1:],
            "config_path": (cfg if cfg.startswith("/") else os.path.normpath(os.path.join(cwd or "/", cfg))) if cfg else ""}


_TIMING = r'''
journalctl -q _PID=__PID__ --since -2min -o cat 2>/dev/null | tail -30 | sed 's/^/@@J /'
f=__CFG__; [ -n "$f" ] && [ -f "$f" ] && echo "@@CFG $(head -c 16000 "$f" | base64 -w0)"
'''
_PMC = r'''
P=$(dirname __EXE__ 2>/dev/null)/pmc; [ -x "$P" ] || P=$(command -v pmc)
[ -n "$P" ] && timeout 4 "$P" -u -b 0 -d __DOM__ __UDS__ 'GET PORT_DATA_SET' 'GET TIME_STATUS_NP' \
  'GET TIME_PROPERTIES_DATA_SET' 'GET PARENT_DATA_SET' 2>/dev/null | sed 's/^/@@PMC /'
'''
_PMC_KEYS = ("portState", "master_offset", "gmPresent", "gmIdentity", "ingress_time", "currentUtcOffset", "ptpTimescale",
             "timeSource", "gm.ClockClass", "grandmasterIdentity")


def read_timing(p: dict, run) -> dict:
    """The lock of one running ptp4l / phc2sys in its own words (pmc on ptp4l's socket, on the domain its own config
    sets; its journal), plus its config file's content."""
    q = shlex.quote
    out = run(f"bash -c {q(_TIMING.replace('__PID__', str(int(p['pid']))).replace('__CFG__', q(p.get('config_path') or '')))}") or ""
    cfg_text = ""
    for ln in out.splitlines():
        if ln.startswith("@@CFG "):
            try:
                cfg_text = base64.b64decode(ln[6:].strip()).decode(errors="replace")
            except ValueError:
                cfg_text = ""
    dom = _cfg_value(cfg_text, p["args"], "domainNumber") or "0"
    uds = _cfg_value(cfg_text, p["args"], "uds_address")
    read = None
    if p["daemon"] == "ptp4l" and re.fullmatch(r"\d{1,3}", dom):
        t0 = time.time()
        out += "\n" + (run(f"bash -c {q(_PMC.replace('__EXE__', q(p['exe'] or '/nonexistent')).replace('__DOM__', dom).replace('__UDS__', ('-s ' + q(uds)) if uds else ''))}") or "")
        read = (t0, time.time())                          # TossiANAF's clock around the read: the time-of-day reference
    pmc = {}
    for ln in out.splitlines():
        if ln.startswith("@@PMC "):
            m = re.match(r"\s*(" + "|".join(re.escape(k) for k in _PMC_KEYS) + r")\s+(\S+)", ln[6:])
            if m:
                pmc[m.group(1)] = m.group(2)
    # when it steps the clock by itself: the PTP daemons step only at their first update unless step_threshold (phc2sys -S) is
    # set — a larger offset later is slewed away, however long that takes
    step = _cfg_value(cfg_text, p["args"], "step_threshold") or (
        next((p["args"][i + 1] for i, a in enumerate(p["args"][:-1]) if a == "-S"), "") if p["daemon"] == "phc2sys" else "")
    try:
        step_s = float(step) if step else 0.0
    except ValueError:
        step_s = 0.0
    # ... and the step it makes at the first update after it starts, as its config / arguments set it (phc2sys -F)
    first = _cfg_value(cfg_text, p["args"], "first_step_threshold") or (
        next((p["args"][i + 1] for i, a in enumerate(p["args"][:-1]) if a == "-F"), "") if p["daemon"] == "phc2sys" else "")
    return {"pmc": pmc, "journal": [ln[4:] for ln in out.splitlines() if ln.startswith("@@J ")], "config": cfg_text,
            "domain": dom, "read": read, "step_s": step_s, "first_step": first}


def _cfg_value(text: str, args: list[str], key: str) -> str:
    for i, a in enumerate(args[:-1]):
        if a in (f"--{key}", f"-{key}"):
            return args[i + 1]
    for ln in (text or "").splitlines():
        p = ln.split()
        if len(p) >= 2 and p[0] == key:
            return p[1]
    return ""


def lock_state(daemon: str, t: dict) -> dict:
    """{locked: True/False/None, state, offset_ns, how, converge_s, tod} from pmc (ptp4l) or the journal. converge_s:
    how long its servo needs to slew the offset away at the rate it reports (None: not measurable); tod: the time of
    day a locked ptp4l receives from its grandmaster against TossiANAF's clock (_tod)."""
    pmc = t.get("pmc") or {}
    if daemon == "ptp4l" and pmc.get("portState"):
        st, off = pmc["portState"], pmc.get("master_offset")
        offv = _int(off)
        if st == "MASTER":                              # this port serves time (the host is the grandmaster side)
            return {"locked": True, "state": st, "offset_ns": None, "how": "pmc PORT_DATA_SET"}
        ok = st == "SLAVE" and pmc.get("gmPresent", "true") == "true" and (offv is None or abs(offv) <= PTP_MAX_NS)
        rows = _servo(t.get("journal") or [], r"master offset") or _rms(t.get("journal") or [])
        return {"locked": ok, "state": st, "offset_ns": offv, "how": "pmc PORT_DATA_SET + TIME_STATUS_NP",
                "tod": _tod(pmc, t.get("read")) if st == "SLAVE" else None, **(_converge(rows, t) if rows else {})}
    lines = t.get("journal") or []
    if daemon == "ptp4l":
        st = next((m.group(1) for m in (re.search(r" to ([A-Z_]+) on ", x) for x in reversed(lines)) if m), "")
        mx = [int(m.group(2)) for m in (re.search(r"\brms\s+(\d+)\s+max\s+(\d+)", x) for x in lines[-5:]) if m]
        mo = _servo(lines, r"master offset")
        if mo:
            return {"locked": all(s == 2 for _, s, _ in mo) and max(abs(o) for o, _, _ in mo) <= PTP_MAX_NS,
                    "state": f"s{mo[-1][1]}", "offset_ns": mo[-1][0], "how": "journal (master offset)",
                    **_converge(mo, t)}
        if mx:
            return {"locked": (st in ("", "SLAVE")) and max(mx) <= PTP_MAX_NS, "state": st or "SLAVE",
                    "offset_ns": max(mx), "how": "journal (rms/max)"}
        return {"locked": None, "state": st, "offset_ns": None, "how": "no pmc reply and no offsets in the journal"}
    po = _servo(lines, r"phc offset")
    if po:
        return {"locked": all(s == 2 for _, s, _ in po) and max(abs(o) for o, _, _ in po) <= PTP_MAX_NS,
                "state": f"s{po[-1][1]}", "offset_ns": po[-1][0], "how": "journal (phc offset)", **_converge(po, t)}
    return {"locked": None, "state": "", "offset_ns": None, "how": "no offsets in its journal"}


def _int(x) -> int | None:
    """An integer as pmc prints it — exactly (a 56-year offset in ns does not survive a float)."""
    x = str(x or "")
    if re.fullmatch(r"-?\d+", x):
        return int(x)
    return int(float(x)) if re.fullmatch(r"-?\d+\.\d+", x) else None


def _servo(lines: list[str], what: str) -> list[tuple]:
    """[(offset_ns, servo state, freq_ppb or None)] of the last updates a PTP daemon logged."""
    return [(int(m.group(1)), int(m.group(2)), int(m.group(3)) if m.group(3) else None)
            for m in (re.search(what + r"\s+(-?\d+)\s+s(\d)(?:\s+freq\s+([+-]?\d+))?", x) for x in lines[-5:]) if m]


def _converge(rows: list[tuple], t: dict) -> dict:
    """How long the servo needs to slew its offset away at the frequency it applies (ppb = ns per second): the
    shortest over its last updates (several, so one sample at the start of a ramp does not count), and whether the
    daemon would step instead (its step threshold is set and the offset is past it)."""
    sp = [abs(o) / max(abs(f), 1) for o, _, f in rows if f is not None]
    step_s = float(t.get("step_s") or 0)
    return {"converge_s": min(sp) if len(sp) >= 3 else None, "step_s": step_s, "first_step": t.get("first_step") or "",
            "self_steps": bool(step_s) and abs(rows[-1][0]) > step_s * 1e9, "freq_ppb": rows[-1][2]}


def _rms(lines: list[str]) -> list[tuple]:
    """ptp4l's summary lines (rms <ns> max <ns> freq <ppb>) as [(offset_ns, 2, freq_ppb)]."""
    return [(int(m.group(1)), 2, int(m.group(2)))
            for m in (re.search(r"\brms\s+(\d+)\s+max\s+\d+\s+freq\s+([+-]?\d+)", x) for x in lines[-5:]) if m]


def _tod(pmc: dict, read) -> dict | None:
    """The time of day a locked ptp4l receives from its grandmaster (the receive time of its last Sync, on the PTP
    timescale minus the UTC offset the grandmaster announces) against TossiANAF's own clock around the read. None when it
    cannot be told (no receive time yet)."""
    ing = pmc.get("ingress_time") or ""
    if not (read and ing.isdigit() and int(ing) > 0):
        return None
    ptp = pmc.get("ptpTimescale") == "1"
    off_ns = _int(pmc.get("master_offset")) or 0
    # the receive time is on this host's clock; the grandmaster's own time = that minus the offset (local - master)
    utc = (int(ing) - off_ns) / 1e9 - (int(pmc.get("currentUtcOffset") or 0) if ptp else 0)
    t0, t1 = read
    skew = utc - t0 if utc < t0 else (utc - t1 if utc > t1 else 0.0)
    return {"ok": abs(skew) <= CLOCK_TOL_S + 1, "utc": utc, "skew_s": skew, "ref": t1,
            "timescale": "PTP" if ptp else "ARB (arbitrary, not real time)",
            "gm": pmc.get("grandmasterIdentity") or pmc.get("gmIdentity") or "?", "clock_class": pmc.get("gm.ClockClass"),
            "time_source": pmc.get("timeSource")}


def _ago(s: float) -> str:
    """A duration in words: '56 years', '3 h 10 min', '42 s'."""
    s = abs(s)
    for unit, n in (("years", 365.25 * 86400), ("days", 86400)):
        if s >= n * (2 if unit == "days" else 1):
            return f"{int(s / n)} {unit}" if s / n >= 10 else f"{s / n:.1f} {unit}"
    if s >= 3600:
        return f"{int(s // 3600)} h {int(s % 3600 // 60)} min"
    if s >= 60:
        return f"{int(s // 60)} min {int(s % 60)} s"
    return f"{s:.0f} s"


def _utc(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t)) + " UTC"


def gm_mac(clock_id: str) -> str:
    """A PTP clock identity built from a MAC (EUI-64 with fffe in the middle) as that MAC: the device to look for."""
    h = clock_id.replace(".", "").lower()
    if len(h) == 16 and h[6:10] == "fffe":
        m = h[:6] + h[10:]
        return ":".join(m[i:i + 2] for i in range(0, 12, 2))
    return ""


# --- the dependencies -------------------------------------------------------------------------------------------- #
def _infra(dev: str) -> bool:
    return not dev or dev.startswith(_CNI)


def _carrying(v: dict, ip: str) -> str:
    return next((n for n, ln in v["links"].items() if any(a.split("/")[0] == ip for a in ln["addrs"])), "")


def _nic(deps: dict, v: dict, dev: str, addr: str = "", why: str = "", mtu=None) -> None:
    ln = v["links"].get(dev) or {}
    d = deps.setdefault(("nic", dev), {"kind": "nic", "key": dev, "dev": dev, "addrs": [], "mtu": ln.get("mtu"),
                                       "link": ({"kind": ln["kind"], "parent": ln.get("parent"), "mode": ln.get("mode"),
                                                 "vlan": ln.get("vlan")} if ln.get("kind") in ("macvlan", "vlan", "ipvlan")
                                                else None), "why": []})
    if addr and addr not in d["addrs"]:
        d["addrs"].append(addr)
    if mtu and (d.get("need_mtu") or 0) < int(mtu):
        d["need_mtu"] = int(mtu)
    if why and why not in d["why"]:
        d["why"].append(why)


def resolve(nm: dict, v: dict, probe_pf, timing=None) -> list[dict]:
    """The dependencies as the host resolves them now. `probe_pf(pf) -> host.HostAdapter.probe dict`; `timing(proc) ->
    read_timing(...)` (None: the timing is not read)."""
    deps: dict = {}
    own = {i for a in nm.get("attach") or [] for i in a["ips"]}
    for a in nm.get("attach") or []:
        if a["master"]:
            _nic(deps, v, a["master"], why=f"network attachment {a['nad']} ({a['type']}) hangs off it", mtu=a.get("mtu"))
    for ip in nm.get("addrs") or []:
        r = v["routes"].get(ip) or {}
        dev = r.get("dev") or ""
        if r.get("type") == "local" or dev == "lo":
            dev = _carrying(v, ip)
            if dev and not _infra(dev):
                ln = v["links"][dev]
                _nic(deps, v, dev, next((x for x in ln["addrs"] if x.split("/")[0] == ip), ""),
                     why=f"carries {ip} (the host's own address the workload names)")
            continue
        if r.get("gateway") or _infra(dev) or dev not in v["links"]:
            continue                                     # via a gateway or the cluster's network: not this host's NIC
        src = r.get("src") or ""
        local = next((x for x in v["links"][dev]["addrs"] if src and x.startswith(f"{src}/")), "")
        _nic(deps, v, dev, local, why=f"reaches {ip} directly" + (" (its own attachment)" if ip in own else ""))
    fwd = False
    for a in nm.get("attach") or []:
        for rt in a["routes"]:
            gr = v["routes"].get(rt["gw"]) or {}
            if gr.get("type") == "local" or gr.get("dev") == "lo":
                fwd = True                               # the pod routes through the host: the host must forward
                for x in v["croutes"].get(rt["dst"]) or []:
                    deps[("route", rt["dst"])] = {"kind": "route", "key": rt["dst"], "dst": rt["dst"],
                                                  "gateway": x.get("gateway"), "dev": x.get("dev"),
                                                  "why": [f"{a['nad']} routes {rt['dst']} through the host ({rt['gw']})"]}
    for c in nm.get("cidrs") or []:
        for x in v["croutes"].get(c) or []:
            if _infra(x.get("dev") or ""):
                continue
            deps[("route", c)] = {"kind": "route", "key": c, "dst": c, "gateway": x.get("gateway"), "dev": x.get("dev"),
                                  "why": [f"the host's route for {c} (named in the config)"]}
            if x.get("gateway") in own:
                fwd = True                               # the host forwards that prefix to the workload
    if fwd:
        deps[("sysctl", "net.ipv4.ip_forward")] = {"kind": "sysctl", "key": "net.ipv4.ip_forward", "value": "1",
                                                   "why": ["the host forwards for the workload"]}
    for dev in nm.get("ifaces") or []:
        if dev in v["links"]:
            _nic(deps, v, dev, why="named in the config (hostNetwork)")
    pfs: dict = {}
    for p in nm.get("pcis") or []:
        h = v["pcis"].get(p)
        if not h:
            continue                                     # not on this host now: the record (if any) says what it was
        deps[("pci", p)] = {"kind": "pci", "key": p, "driver": h["driver"], "pf": h["pf"], "vf": h["vf"],
                            "why": ["named in the config"]}
        if h["pf"]:
            pfs.setdefault(h["pf"], []).append(p)
    for pf, pcis in sorted(pfs.items()):
        pr = probe_pf(pf) or {}
        if pr.get("vfs"):
            deps[("vfs", pf)] = {"kind": "vfs", "key": pf, "pf": pf, "mtu": pr.get("mtu"), "link": pr.get("link"),
                                 "vfs": [{k: x.get(k) for k in ("mac", "vlan", "qos", "spoofchk", "trust", "driver")}
                                         for x in pr["vfs"]], "why": [f"the VFs {pcis} the config names are on it"]}
    clocks = {v["phc"].get(pf): pf for pf in pfs if v["phc"].get(pf)}
    clocks.update({v["phc"].get(d): d for d in nm.get("ifaces") or [] if v["phc"].get(d)})
    for (daemon, iface), ps in _groups(v).items():
        p = _keeper(ps)
        phc = _phc_of(p, v)
        if not (phc in clocks or p["iface"] in clocks.values() or (p["auto"] and clocks)):
            continue
        deps[("timing", f"{daemon}-{iface}")] = _timing_dep(
            p, v, timing, f"keeps the clock of {clocks.get(phc) or p['iface']} ({phc or 'auto'}) the workload's devices use")
    for u in v.get("tunits") or []:
        # the boot service that keeps that clock, when its daemon does NOT run: still the workload's dependency (live
        # 2026-10-23: PTP stopped under a fronthaul DU and nothing was perceived — the dependency came only from running
        # daemons, and the DU had never served long enough to have a record)
        key = ("timing", f"{u['daemon']}-{u['iface'] or 'auto'}")
        if key in deps or u.get("enabled") != "enabled" or not u["iface"]:
            continue
        if v["phc"].get(u["iface"]) in clocks or u["iface"] in clocks.values():
            deps[key] = {"kind": "timing", "key": key[1], "daemon": u["daemon"], "iface": u["iface"],
                         "phc": v["phc"].get(u["iface"]), "exe": u["exe"], "cwd": u["cwd"], "args": u["args"],
                         "unit": u["unit"], "managed": "unit", "config_path": u["config_path"], "config": "",
                         "config_sha": "", "lock": {"locked": None},
                         "why": [f"its service {u['unit']} keeps the clock of {u['iface']} the workload's devices use"]}
    for k, b in (nm.get("hugepages") or {}).items():
        m = re.match(r"hugepages-(\d+)([KMG]i)", k)
        if not m or not b:
            continue
        kb = int(m.group(1)) * _HP_KB[m.group(2)]
        have = (v["hp"].get(kb) or (0, 0))[0]
        deps[("hugepages", k)] = {"kind": "hugepages", "key": k, "size_kb": kb, "need": -(-b // (kb * 1024)),
                                  "pages": have, "why": [f"the workload requests {b // 2**20} MiB of {k}"]}
    return list(deps.values())


def own_unit(d: dict) -> str:
    return f"{TAG}-{d['daemon']}-{d['iface']}.service" if d.get("kind") == "timing" and d.get("iface") else ""


_own_unit = own_unit


def _groups(v: dict) -> dict:
    """The timing daemons running on the host, by (daemon, the interface it serves): more than one in a group = copies
    fighting over one clock."""
    g: dict = {}
    for p in v["tp"]:
        g.setdefault((p["daemon"], p["iface"] or "auto"), []).append(p)
    return g


def _keeper(ps: list[dict], unit: str = "") -> dict:
    """Of several copies of one daemon, the one to keep: the one its recorded service runs, else one TossiANAF's boot unit
    runs, else any service's, else the oldest."""
    return min(ps, key=lambda p: (not (unit and p.get("unit") == unit), not p.get("unit", "").startswith(f"{TAG}-"),
                                  not p.get("unit"), -int(p.get("age_s") or 0), p["pid"]))


def _phc_of(p: dict, v: dict) -> str:
    return v["phc"].get(p["iface"]) or (p["iface"].rsplit("/", 1)[-1] if p["iface"].startswith("/dev/ptp") else "")


def _timing_dep(p: dict, v: dict, timing, why: str) -> dict:
    t = timing(p) if timing else {}
    cfg = (t or {}).get("config") or ""
    return {"kind": "timing", "key": f"{p['daemon']}-{p['iface'] or 'auto'}", "daemon": p["daemon"],
            "iface": p["iface"], "phc": _phc_of(p, v), "exe": p["exe"], "cwd": p["cwd"], "args": p["args"],
            "unit": p["unit"], "managed": "pod" if p["in_pod"] else ("unit" if p["unit"] else "process"),
            "config_path": p["config_path"], "config": cfg[:16000],
            "config_sha": hashlib.sha256(cfg.encode()).hexdigest()[:16] if cfg else "",
            "lock": lock_state(p["daemon"], t) if t else {"locked": None}, "why": [why]}


def _running(d: dict, v: dict) -> dict | None:
    ps = _groups(v).get((d["daemon"], d["iface"] or "auto"))
    return _keeper(ps, d.get("unit") or own_unit(d)) if ps else None


def _who(p: dict) -> str:
    age = f", up {_ago(p['age_s'])}" if p.get("age_s") is not None else ""
    return f"pid {p['pid']} ({'run by ' + p['unit'] if p.get('unit') else 'under no service'}{age})"


def _before_upstream(p: dict, d: dict, v: dict) -> str:
    """When phc2sys's run began before the current run of the ptp4l whose hardware clock it copies: its one step came
    before ptp4l set that clock (live 2026-11-03: phc2sys up 13 h, ptp4l restarted 3 h ago and locked; phc2sys 56 years
    behind was read as "a misconfiguration" and "the offset must be reduced before a restart")."""
    if d["daemon"] != "phc2sys" or not d.get("iface") or p.get("age_s") is None:
        return ""
    ptp = _groups(v).get(("ptp4l", d["iface"])) or []
    if not ptp:
        return ""
    a = _keeper(ptp).get("age_s")
    if a is None or int(a) >= int(p["age_s"]):
        return ""
    return (f"; this run began before ptp4l's current run on {d['iface']} (ptp4l up {_ago(a)}, this run up "
            f"{_ago(p['age_s'])}): its one step came before ptp4l set the clock it copies")


def _upstream(d: dict, v: dict) -> bool | None:
    """Is the clock this daemon copies from good? phc2sys copies the hardware clock the ptp4l on its source interface
    keeps: that ptp4l locked with a sane time of day. None when it cannot be told."""
    if d["daemon"] != "phc2sys" or not d.get("iface"):
        return None
    lk = (v.get("locks") or {}).get(("ptp4l", d["iface"]))
    if not lk or lk.get("locked") is None:
        return None
    return bool(lk.get("locked")) and (lk.get("tod") or {}).get("ok") is not False


def check(d: dict, v: dict) -> dict:
    """One dependency against the host now: {ok, why, fixable}. `d` is the recorded (or just derived) dependency."""
    k = d["kind"]
    if k == "nic":
        ln = v["links"].get(d["dev"])
        if not ln:
            par = (d.get("link") or {}).get("parent")
            can = bool(d.get("link")) and par in v["links"]
            return {"ok": False, "fixable": can, "why": f"interface {d['dev']} is gone"
                    + (f" (a {d['link']['kind']} on {par}: it can be recreated)" if can else
                       f" — its parent {par} is missing too" if d.get("link") else " (a physical port: the device or "
                       "its driver is missing)")}
        miss = []
        if not ln["up"]:
            miss.append("link down")
        gone = [a for a in d.get("addrs") or [] if a not in ln["addrs"]]
        if gone:
            miss.append(f"address {', '.join(gone)} missing")
        want = max(int(d.get("mtu") or 0), int(d.get("need_mtu") or 0))
        if want and (ln.get("mtu") or 0) < want:
            miss.append(f"MTU {ln.get('mtu')} < {want}")
        if miss:
            return {"ok": False, "fixable": True, "why": ", ".join(miss)}
        if not ln["carrier"] and not d.get("link"):
            return {"ok": False, "fixable": False, "why": f"no carrier on {d['dev']}: the cable or the far end is down"}
        return {"ok": True, "fixable": False, "why": f"{d['dev']} up, {d.get('addrs') or 'no address needed'}, MTU {ln.get('mtu')}"}
    if k == "route":
        have = v["croutes"].get(d["dst"]) or []
        ok = any(x.get("dev") == d.get("dev") and x.get("gateway") == d.get("gateway") for x in have)
        return {"ok": ok, "fixable": not ok, "why": (f"route {d['dst']} via {d.get('gateway') or 'link'} dev {d.get('dev')}"
                                                     + ("" if ok else f" missing (now: {have or 'none'})"))}
    if k == "sysctl":
        ok = v.get("fwd") == d["value"]
        return {"ok": ok, "fixable": not ok and v.get("fwd") is not None,
                "why": f"{d['key']} = {v.get('fwd')}" + ("" if ok else f" (needs {d['value']})")}
    if k == "pci":
        h = v["pcis"].get(d["key"])
        if h is None:
            return {"ok": False, "fixable": bool(d.get("pf")), "why": f"PCI {d['key']} does not exist"
                    + (f" (a VF of {d['pf']}: the VFs are recreated)" if d.get("pf") else "")}
        ok = h["driver"] == d["driver"]
        return {"ok": ok, "fixable": not ok, "why": f"PCI {d['key']} bound to {h['driver'] or 'no driver'}"
                + ("" if ok else f", needs {d['driver']}")}
    if k == "vfs":
        pr = v["pfs"].get(d["pf"])
        if pr is None:
            return {"ok": False, "fixable": False, "why": f"{d['pf']} is not an SR-IOV port here now"}
        cur = [(x.get("mac"), int(x.get("vlan") or 0), x.get("driver")) for x in pr.get("vfs") or []]
        want = [(x.get("mac"), int(x.get("vlan") or 0), x.get("driver")) for x in d["vfs"]]
        ok = cur == want and pr.get("link") == "up"
        return {"ok": ok, "fixable": not ok, "why": f"{d['pf']} VFs {cur or 'none'}"
                + ("" if cur == want else f" — recorded {want}") + ("" if pr.get("link") == "up" else ", PF link down")}
    if k == "timing":
        p = _running(d, v)
        f = d.get("config_path")
        if f and f in v["files"] and v["files"][f] is None:
            return {"ok": False, "fixable": bool(d.get("config")), "why": f"{d['daemon']}'s config file {f} is gone"}
        if p is None:
            return {"ok": False, "fixable": d.get("managed") != "pod",
                    "why": f"{d['daemon']} on {d['iface'] or 'auto'} is not running"
                    + (f" — its service {d['unit']} is {v['units'][d['unit']]['enabled']} but "
                       f"{v['units'][d['unit']]['active']}" if d.get("unit") in (v.get("units") or {}) else "")}
        name = f"{d['daemon']} on {d['iface'] or 'auto'}"
        # what is measured, nothing decided: how to repair it is diagnosis's (the operator: "no hardcoded fixes")
        ps = _groups(v).get((d["daemon"], d["iface"] or "auto")) or []
        if len(ps) > 1:
            return {"ok": False, "fixable": False,
                    "why": f"{len(ps)} copies of {name} steer the same clock at once — " + "; ".join(_who(x) for x in ps)}
        lk = d.get("now_lock") or {}
        tod = lk.get("tod") or {}
        if tod.get("ok") is False:
            mac = gm_mac(tod["gm"])
            return {"ok": False, "fixable": False, "outside": True,
                    "why": f"the grandmaster {tod['gm']}" + (f" (MAC {mac})" if mac else "") + f" that {name} follows "
                    f"serves {_utc(tod['utc'])} — {_ago(tod['skew_s'])} {'behind' if tod['skew_s'] < 0 else 'ahead of'} "
                    f"TossiANAF's clock ({_utc(tod['ref'])}); timescale {tod['timescale']}, clock class "
                    f"{tod.get('clock_class') or '?'}, time source {tod.get('time_source') or '?'} — every clock that "
                    "follows it is that far off; the grandmaster is a device outside TossiANAF's reach"}
        if lk.get("locked") is False:
            cs, off = lk.get("converge_s"), lk.get("offset_ns")
            far = off is not None and abs(off) >= 1e9
            return {"ok": False, "fixable": False, "why": f"{name} runs but is NOT locked "
                    f"({lk.get('state') or '?'}, offset {off} ns" + (f" = {_ago(off / 1e9)}" if far else "")
                    + f"; {lk.get('how')})"
                    + (f"; slewing that away at the {lk['freq_ppb']} ppb it applies would take {_ago(cs)}"
                       if cs is not None and lk.get("freq_ppb") is not None and cs > PTP_CONVERGE_S else "")
                    # when it steps, in its config's own terms, and when this run began — a missing step_threshold
                    # read as "a broken config" sent the model to ask the operator for a config edit (live 2026-10-22)
                    # (the bare value was misread too: "it only steps on first sync if offset <= 20 us" — so what the
                    # setting does is said in words)
                    + ("; its config steps the clock only once: at the first update after the daemon starts it steps "
                       "whenever the offset is LARGER than its first_step_threshold ("
                       f"{lk.get('first_step') + ' s' if lk.get('first_step') else 'not set — the daemon default'}); "
                       "after that it never steps (no step_threshold) and only slews"
                       + (f"; this run started {_ago(p['age_s'])} ago" if p.get("age_s") else "")
                       + _before_upstream(p, d, v)
                       # what a new run does, in the same terms: its first update steps the clock (live 2026-11-03:
                       # without it the model read "never steps" as a broken config and asked the operator)
                       + (f"; a new run of {d['unit']} takes that one step again at its first update"
                          if d.get("unit") else "")
                       if far and not lk.get("self_steps") and lk.get("step_s") == 0 else "")
                    + (f"; its grandmaster's time {_utc(tod['utc'])} matches TossiANAF's clock" if tod.get("ok") else "")
                    + (f" — the clock it copies is wrong: ptp4l on {d['iface']} is not locked or its grandmaster serves "
                       "the wrong time" if _upstream(d, v) is False else "")}
        return {"ok": True, "fixable": False, "why": f"{name} runs"
                + (f", locked ({lk.get('state')}, offset {lk.get('offset_ns')} ns)" if lk.get("locked") else "")
                + (f"; grandmaster time {_utc(tod['utc'])} matches TossiANAF's clock" if tod.get("ok") else "")}
    if k == "hugepages":
        have = (v["hp"].get(d["size_kb"]) or (0, 0))[0]
        want = max(int(d.get("pages") or 0), int(d.get("need") or 0))
        return {"ok": have >= want, "fixable": have < want, "why": f"{have} pages of {d['key']} reserved"
                + ("" if have >= want else f", {want} needed (as while serving)")}
    return {"ok": None, "fixable": False, "why": "unknown dependency kind"}


# --- memory ------------------------------------------------------------------------------------------------------ #
def _rkey(server: str, w: dict, fp: str) -> str:
    return f"{server}|{w['ns']}/{w['name']}|{fp}"


def learn(server: str, w: dict, fp: str, nm: dict, deps: list[dict], v: dict, healthy: bool) -> bool:
    """Record this configuration's dependencies — only while the stack serves and every one of them works."""
    if not (healthy and deps and all(check(d, v)["ok"] for d in deps)):
        return False
    key, now = _rkey(server, w, fp), time.time()
    prev = _mem().get(key) or {}
    if any(check({**d, "now_lock": None}, v)["ok"] is False for d in prev.get("deps") or []):
        # something the last working state had is broken now — this is not a working state, whatever 'served' says
        # (live 2026-10-22: 'core' went down while an idle phone still counted as served for 30 s, and the record was
        # rewritten without 'core' — the restore then had nothing to put back)
        return False
    _mem()[key] = {"server": server, "workload": f"{w['ns']}/{w['name']}", "fp": fp, "names": nm,
                   "first": prev.get("first") or now, "last": now, "times": int(prev.get("times") or 0) + 1,
                   "deps": [{k: x for k, x in d.items() if k not in ("now_lock",)} for d in deps]}
    return True


def remembered(server: str, w: dict, fp: str) -> dict | None:
    return _mem().get(_rkey(server, w, fp))


def records(server: str) -> list[dict]:
    return [r for k, r in _mem().items() if not k.startswith("_") and (r or {}).get("server") == server]


def _lost(kind: str, key: str) -> None:
    lost = dict(_mem().get("_lost") or {})
    lost[f"{kind}|{key}"] = time.time()
    _mem()["_lost"] = lost


# --- one cycle --------------------------------------------------------------------------------------------------- #
def survey(server: str, namespaces: list[str], kube, run, probe_pf, serving: dict | None) -> dict:
    """{items: [known-good items], facts: [...], rows: [per workload]} — derive, learn while serving, compare with the
    record of the configuration in force. Items: {kind, key, ok, evidence, fixable, dep, workloads, unit}."""
    ws = workloads(namespaces, kube)
    rows, items, facts_out = [], {}, []
    serving_for = (time.time() - float(serving.get("since") or time.time())) if (serving or {}).get("serving") else -1
    if ws is None:                                        # the cluster cannot be read: check what the records name
        ws = [{"ns": r["workload"].split("/")[0], "name": r["workload"].split("/")[1], "kind": "?", "replicas": 1,
               "template": {}, "nads": {}, "configs": {}, "pods": [], "_rec": r} for r in _newest_per_workload(server)]
    v_cache: dict = {}
    plan = []
    for w in ws:
        rec = w.get("_rec")
        nm = rec["names"] if rec else names(w)
        fp = rec["fp"] if rec else fingerprint(nm)
        if any((nm.get(k) for k in ("pcis", "addrs", "cidrs", "ifaces", "attach", "hugepages"))):
            plan.append((w, nm, fp, rec or remembered(server, w, fp)))
    if not plan:
        # nothing names a dependency (no workload readable, no record): the timing daemons running here still are
        return _host_timing(server, probe({}, run), run)
    # ONE host probe for every workload of this server (latency: the perception cycle is 20 s)
    union = {k: sorted({x for _, nm, _, _ in plan for x in nm.get(k) or []}) for k in ("pcis", "addrs", "cidrs", "ifaces")}
    union["attach"] = [a for _, nm, _, _ in plan for a in nm.get("attach") or []]
    v = probe(union, run, [d for *_, rec in plan for d in (rec or {}).get("deps") or []])
    if v is None:
        return {"items": [], "facts": [], "rows": [], "unreachable": True}
    tcache: dict = {}

    def timing(p, _t=tcache):
        return _t.setdefault(p["pid"], read_timing(p, run))
    for w, nm, fp, rec in plan:
        mine = {a.split("/")[0] for ln in v["links"].values() for a in ln["addrs"]}
        here = {n for n, ips in (w.get("nodes") or {}).items() if set(ips) & mine}
        nodes = {p["node"] for p in w["pods"] if p.get("node")}
        if nodes and here and not nodes & here:
            continue                                      # its pods run on another node: not this host's dependency
        for pf in {d["pf"] for d in (rec or {}).get("deps") or [] if d["kind"] == "vfs"}:
            if pf not in v_cache:
                v_cache[pf] = probe_pf(pf)
            v["pfs"][pf] = v_cache[pf]
        live = resolve(nm, v, lambda pf: v_cache[pf] if pf in v_cache else v_cache.setdefault(pf, probe_pf(pf)), timing)
        for d in live:
            if d["kind"] == "vfs":
                v["pfs"][d["pf"]] = v_cache.get(d["pf"])
            if d["kind"] == "timing":
                d["now_lock"] = d.get("lock")
                v.setdefault("locks", {})[(d["daemon"], d["iface"])] = d["now_lock"]
        stopped = w["replicas"] == 0
        ready = bool(w["pods"]) and all(p["ready"] for p in w["pods"])
        learned = (not stopped and ready and serving_for >= LEARN_AFTER_S
                   and learn(server, w, fp, nm, live, v, True))
        rec = remembered(server, w, fp) or rec
        wid = f"{w['ns']}/{w['name']}"
        rows.append({"workload": wid, "fp": fp, "stopped": stopped, "ready": ready, "learned": learned,
                     "recorded": bool(rec), "deps": live})
        for d in live:                                    # the clock is perceived whether or not a record exists
            if d["kind"] == "timing":
                facts_out.append(_lock_fact(server, wid, d, stopped, check(d, v)))
        if stopped:                                       # scaled to 0 on purpose: nothing to check or restore
            facts_out.append(fact(f"deps:{wid}", None, OWNER, _describe((rec or {}).get("deps") or live),
                                  source="workload spec + config resolved on the host", scope=f"{wid} on {server}",
                                  na=f"informational: {wid} is stopped on purpose (scaled to 0); what it needs to start"))
            continue
        now_by = {(d["kind"], d["key"]): d for d in live}
        for d in (rec or {}).get("deps") or []:
            cur = now_by.get((d["kind"], d["key"]))
            d2 = {**d, "now_lock": (cur or {}).get("now_lock")}
            c = check(d2, v)
            it = items.setdefault((d["kind"], d["key"]), {
                "kind": d["kind"], "key": d["key"], "ok": c["ok"], "fixable": c["fixable"], "dep": d,
                "evidence": c["why"], "workloads": [], "unit": _unit_of(d, v), "recorded": rec.get("last"),
                **_acts(c)})
            it["workloads"].append(wid)
            if c["ok"] is False and it["ok"] is not False:
                it.update(ok=False, fixable=c["fixable"], evidence=c["why"], **_acts(c))
        if not rec:
            facts_out.append(fact(f"deps:{wid}", None, OWNER, _describe(live),
                                  source="workload spec + config resolved on the host", scope=f"{wid} on {server}",
                                  na=f"recorded once the stack has served {LEARN_AFTER_S}s with every dependency working"))
        else:
            when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(float(rec.get("last") or 0)))
            facts_out.append(fact(f"deps:{wid}", None, OWNER, f"configuration {fp}, recorded {when} UTC while serving: "
                                  + _describe(rec["deps"]), source="dependency record vs live host",
                                  scope=f"{wid} on {server}", na="informational: what this workload depends on"))
    seen = {d["key"] for r in rows for d in r["deps"] if d["kind"] == "timing"} | {k for kd, k in items if kd == "timing"}
    host = _host_timing(server, v, run, timing, skip=seen)
    return {"items": list(items.values()) + host["items"], "facts": facts_out + host["facts"], "rows": rows}


def _acts(c: dict) -> dict:
    """What the verdict says beyond ok/fixable: `outside` — the cause is a device TossiANAF cannot reach (the operator is
    told)."""
    return {k: c[k] for k in ("outside",) if k in c}


def _host_timing(server: str, v: dict | None, run, timing=None, skip=()) -> dict:
    """The timing daemons running on this host that no workload or record named (Kubernetes down after a restart, or a
    daemon nothing here uses): checked as they run — copies steering one clock, a daemon not locked, a grandmaster
    serving the wrong time. Measured only: with no record there is nothing to put back, the repair is diagnosis's."""
    if not v:
        return {"items": [], "facts": [], "rows": []}
    timing = timing or (lambda p, _c={}: _c.setdefault(p["pid"], read_timing(p, run)))
    deps = [_timing_dep(_keeper(ps), v, timing, "runs on this host")
            for (daemon, iface), ps in sorted(_groups(v).items(), key=lambda kv: kv[0][0] != "ptp4l")
            if f"{daemon}-{iface}" not in skip]
    for d in deps:
        d["now_lock"] = d.get("lock")
        v.setdefault("locks", {})[(d["daemon"], d["iface"])] = d["now_lock"]
    items, facts_out = [], []
    for d in deps:
        c = check(d, v)
        items.append({"kind": "timing", "key": d["key"], "ok": c["ok"], "fixable": c["fixable"], "dep": d,
                      "evidence": c["why"], "workloads": [], "unit": _unit_of(d, v), "recorded": None, **_acts(c)})
        facts_out.append(_lock_fact(server, f"the host {server}", d, False, c))
    return {"items": items, "facts": facts_out, "rows": []}


def _newest_per_workload(server: str) -> list[dict]:
    best: dict = {}
    for r in records(server):
        if float(r.get("last") or 0) > float((best.get(r["workload"]) or {}).get("last") or 0):
            best[r["workload"]] = r
    return list(best.values())


def _unit_of(d: dict, v: dict) -> str:
    if d["kind"] == "vfs":
        return f"{TAG}-vfs-{d['pf']}.service"
    if d["kind"] == "timing":
        return d.get("unit") or own_unit(d)
    return ""


def _describe(deps: list[dict]) -> str:
    parts = []
    for d in deps:
        k = d["kind"]
        if k == "nic":
            parts.append(f"NIC {d['dev']}" + (f" {d['addrs']}" if d.get("addrs") else "")
                         + (f" ({d['link']['kind']} on {d['link']['parent']})" if d.get("link") else ""))
        elif k == "route":
            parts.append(f"route {d['dst']} via {d.get('gateway') or 'link'} dev {d.get('dev')}")
        elif k == "sysctl":
            parts.append(f"{d['key']}={d['value']}")
        elif k == "vfs":
            parts.append(f"{len(d['vfs'])} VF(s) on {d['pf']} (" + ", ".join(
                f"{x.get('mac')} vlan {x.get('vlan')} {x.get('driver')}" for x in d["vfs"]) + ")")
        elif k == "pci":
            parts.append(f"PCI {d['key']} ({d.get('driver')})")
        elif k == "timing":
            parts.append(f"{d['daemon']} on {d['iface'] or 'auto'} ({d['exe']}"
                         + (f" -f {d['config_path']}" if d.get("config_path") else "") + f", run by "
                         + (d.get("unit") or d.get("managed")) + ")")
        elif k == "hugepages":
            parts.append(f"{d['need']} x {d['key']} (host had {d['pages']})")
    return "; ".join(parts) or "no host dependency"


def _lock_fact(server: str, wid: str, d: dict, stopped: bool, verdict: dict | None = None) -> dict:
    """ptp-lock:<daemon>-<iface>: the daemon's lock — and, through `verdict` (check()), what else is wrong with it (copies
    fighting, a servo that cannot lock, a grandmaster serving the wrong time), said first."""
    lk = d.get("now_lock") or {}
    off = f", offset {lk['offset_ns']} ns" if lk.get("offset_ns") is not None else ""
    ev = (f"{d['daemon']} on {d['iface'] or 'auto'} ({d.get('phc') or '?'}) "
          + ("locked" if lk.get("locked") else "NOT locked" if lk.get("locked") is False else "lock not measurable")
          + f" — {lk.get('state') or '?'}{off} (budget {PTP_MAX_NS} ns; {lk.get('how') or '?'}); config "
          + (d.get("config_path") or "-") + f"; run by {d.get('unit') or d.get('managed')}")
    bad = bool(verdict) and verdict.get("ok") is False
    status = False if bad else lk.get("locked")
    if bad:
        ev = verdict["why"] + ". " + ev
    fid = f"ptp-lock:{d['daemon']}-{d['iface'] or 'auto'}"
    if stopped:
        return fact(fid, None, OWNER, ev, source="pmc / journal on the host", scope=f"{wid} on {server}",
                    na=f"informational: {wid} is stopped on purpose")
    return fact(fid, status, OWNER, ev, source="pmc / journal on the host", scope=f"timing of {wid} on {server}",
                server=server, **({"cause_measured": True, "layer_hint": "physical"} if status is False else {}))


# --- the restore --------------------------------------------------------------------------------------------------- #
ORDER = ("nic", "route", "sysctl", "vfs", "pci", "hugepages", "timing")


def restore(items: list[dict], run, apply_vfs, dry: bool = False) -> tuple[bool, list[str], list[tuple]]:
    """Put back exactly what the records hold, in boot order. Returns (all done, what was done, [(kind, key, cmd)])."""
    q = shlex.quote
    done, acted = [], []
    todo = sorted((i for i in items if i["ok"] is False and i.get("fixable")),
                  key=lambda i: (ORDER.index(i["kind"]), (i["dep"].get("daemon") or "") != "ptp4l"))   # the source first
    vfs_pfs = {i["key"] for i in todo if i["kind"] == "vfs"}
    for i in todo:
        d, k = i["dep"], i["kind"]
        cmds: list[str] = []
        if k == "nic":
            dev, ln = d["dev"], d.get("link") or {}
            if "gone" in i["evidence"] and ln:
                if ln["kind"] == "vlan":
                    cmds.append(f"ip link add link {q(ln['parent'])} name {q(dev)} type vlan id {int(ln['vlan'])}")
                else:
                    cmds.append(f"ip link add {q(dev)} link {q(ln['parent'])} type {q(ln['kind'])}"
                                + (f" mode {q(ln['mode'])}" if ln.get("mode") else ""))
            want = max(int(d.get("mtu") or 0), int(d.get("need_mtu") or 0))
            if want:
                cmds.append(f"ip link set dev {q(dev)} mtu {want}")
            cmds.append(f"ip link set dev {q(dev)} up")
            cmds += [f"ip addr replace {q(a)} dev {q(dev)}" for a in d.get("addrs") or []]
        elif k == "route":
            cmds.append(f"ip route replace {q(d['dst'])}" + (f" via {q(d['gateway'])}" if d.get("gateway") else "")
                        + f" dev {q(d['dev'])}")
        elif k == "sysctl":
            cmds.append(f"sysctl -w {q(d['key'])}={q(d['value'])}")
        elif k == "vfs":
            if dry:
                done.append(f"[dry-run] VFs of {d['pf']} set as recorded")
                continue
            ok, msg = apply_vfs(d["pf"], d)
            done.append(msg)
            acted.append((k, d["key"], f"VFs of {d['pf']} set as recorded"))
            continue
        elif k == "pci":
            if d.get("pf") in vfs_pfs:
                continue                                  # the VF restore binds its drivers
            p, drv = d["key"], d["driver"]
            cmds.append(f"d=/sys/bus/pci/devices/{q(p)}; [ -e $d/driver ] && echo {q(p)} > $d/driver/unbind; "
                        f"echo {q(drv)} > $d/driver_override; echo {q(p)} > /sys/bus/pci/drivers_probe")
        elif k == "hugepages":
            cmds.append(f"echo {max(int(d.get('pages') or 0), int(d.get('need') or 0))} > "
                        f"/sys/kernel/mm/hugepages/hugepages-{int(d['size_kb'])}kB/nr_hugepages")
        elif k == "timing":
            f = d.get("config_path")
            if f and d.get("config") and "config file" in i["evidence"]:
                b64 = base64.b64encode(d["config"].encode()).decode()
                cmds.append(f"mkdir -p {q(os.path.dirname(f))} && echo {q(b64)} | base64 -d > {q(f)}")
            unit = d.get("unit") or own_unit(d)
            if "not running" in i["evidence"] or "config file" in i["evidence"]:
                has = "@@U" in (run(f"[ -f /etc/systemd/system/{q(unit)} ] && echo @@U") or "") if unit else False
                if has:
                    cmds.append(f"systemctl start --no-block {q(unit)}")
                else:                                     # exactly as recorded, as a transient unit
                    cmds.append(f"systemd-run --unit={q(own_unit(d)[:-8])} --working-directory={q(d.get('cwd') or '/')} "
                                f"{_q([d['exe'], *d['args']])}")
        if not cmds:
            continue
        line = " && ".join(cmds)
        if dry:
            done.append(f"[dry-run] {k} {d['key']}: {line}")
            continue
        out = run(f"bash -c {shlex.quote(line)}") or ""
        done.append(f"{k} {d['key']}: {i['evidence']} -> put back as recorded" + (f" [{out.strip()[-120:]}]" if out.strip() else ""))
        acted.append((k, d["key"], line))
        _lost(k, d["key"])
    return True, done, acted


# --- boot persistence, from the records ---------------------------------------------------------------------------- #
def persist(server: str, rows: list[dict], run, persist_vfs) -> list[str]:
    """What the records name comes back at boot: the VFs (boot unit from the live VFs, only when they are as
    recorded), the timing daemons as they were run (TossiANAF's units, from the record), the cluster ordered after the
    clock only when a record has a timing dependency, and — once something was found lost — its addresses, routes,
    forwarding and hugepages. TossiANAF's own units no record names any more are disabled (files kept)."""
    from TossiANAF_core import ptp_persist
    out: list[str] = []
    recs = [remembered(server, {"ns": r["workload"].split("/")[0], "name": r["workload"].split("/")[1]}, r["fp"])
            for r in rows]
    recs = [r for r in recs if r]
    if not recs:
        return ["no dependency record yet — nothing made boot-persistent"]
    deps = [d for r in recs for d in r["deps"]]
    for d in deps:
        if d["kind"] == "vfs":
            out.append(persist_vfs(d["pf"]))
    ptp_persist.install_scripts(run)
    after = []
    for d in deps:
        if d["kind"] != "timing" or not d.get("iface"):
            continue
        if d.get("managed") == "pod" or (d.get("unit") and not d["unit"].startswith(f"{TAG}-")):
            out.append(f"{d['daemon']} on {d['iface']}: run by {d.get('unit') or 'its pod'} — left alone")
            if d.get("unit") and d["daemon"] == "phc2sys":
                after.append(d["unit"])
            continue
        out.append(ptp_persist.write_unit(d, run))
        if d["daemon"] == "phc2sys":
            after.append(own_unit(d))
    out += ptp_persist.cluster_at_boot(run, after_ptp=[], after_units=sorted(set(after)))
    named = {f"{TAG}-vfs-{d['pf']}.service" for d in deps if d["kind"] == "vfs"} | \
            {own_unit(d) for d in deps if d["kind"] == "timing"}
    complete = all(r.get("recorded") or r.get("stopped") for r in rows)
    if complete:
        units = [u for u in (run("ls /etc/systemd/system/") or "").split()
                 if re.fullmatch(rf"{TAG}-(ptp4l|phc2sys|vfs)-[A-Za-z0-9_.:-]+[.]service", u) and u not in named]
        for u in units:
            run(f"systemctl disable {shlex.quote(u)} >/dev/null 2>&1")
            out.append(f"{u}: disabled at boot (no recorded dependency names it)")
    out += _persist_lost(deps, run)
    return out


def _persist_lost(deps: list[dict], run) -> list[str]:
    """Net, forwarding and hugepages that were found lost once (a reboot or a wipe took them) come back at boot from a
    unit TossiANAF writes from the records — what the host keeps by itself is never duplicated."""
    lost = _mem().get("_lost") or {}
    if not lost:
        return []
    keep = [d for d in deps if f"{d['kind']}|{d['key']}" in lost and d["kind"] in ("nic", "route", "sysctl", "hugepages")]
    if not keep:
        return []
    q = shlex.quote
    lines = ["#!/bin/bash", f"# {TAG}: recreated from the dependency records (things a restart lost once)"]
    for d in sorted(keep, key=lambda d: ORDER.index(d["kind"])):
        if d["kind"] == "nic":
            ln = d.get("link") or {}
            if ln:
                add = (f"ip link add link {q(ln['parent'])} name {q(d['dev'])} type vlan id {int(ln['vlan'])}"
                       if ln["kind"] == "vlan" else f"ip link add {q(d['dev'])} link {q(ln['parent'])} type "
                       f"{q(ln['kind'])}" + (f" mode {q(ln['mode'])}" if ln.get("mode") else ""))
                lines.append(f"ip link show dev {q(d['dev'])} >/dev/null 2>&1 || {add}")
            want = max(int(d.get("mtu") or 0), int(d.get("need_mtu") or 0))
            if want:
                lines.append(f"ip link set dev {q(d['dev'])} mtu {want}")
            lines.append(f"ip link set dev {q(d['dev'])} up")
            lines += [f"ip addr replace {q(a)} dev {q(d['dev'])}" for a in d.get("addrs") or []]
        elif d["kind"] == "route":
            lines.append(f"ip route replace {q(d['dst'])}" + (f" via {q(d['gateway'])}" if d.get("gateway") else "")
                         + f" dev {q(d['dev'])}")
        elif d["kind"] == "sysctl":
            lines.append(f"sysctl -w {q(d['key'])}={q(d['value'])}")
        elif d["kind"] == "hugepages":
            lines.append(f"echo {max(int(d.get('pages') or 0), int(d.get('need') or 0))} > "
                         f"/sys/kernel/mm/hugepages/hugepages-{int(d['size_kb'])}kB/nr_hugepages")
    body = "\n".join(lines) + "\nexit 0\n"
    unit = (f"# {TAG}: host dependencies a restart lost once\n[Unit]\nDescription=TossiANAF: recorded host dependencies\n"
            "After=network-pre.target systemd-udev-settle.service\n"
            "Before=rke2-server.service rke2-agent.service kubelet.service k3s.service snap.microk8s.daemon-kubelite.service\n\n"
            f"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/local/sbin/{TAG}-host-deps.sh\n\n"
            "[Install]\nWantedBy=multi-user.target\n")
    r = run(f"printf '%s' {q(body)} > /usr/local/sbin/{TAG}-host-deps.sh && chmod 755 /usr/local/sbin/{TAG}-host-deps.sh"
            f" && printf '%s' {q(unit)} > /etc/systemd/system/{TAG}-host-deps.service && systemctl daemon-reload"
            f" && systemctl enable {TAG}-host-deps.service >/dev/null 2>&1 && echo @@OK")
    what = ", ".join(f"{d['kind']} {d['key']}" for d in keep)
    return [f"{TAG}-host-deps.service: brings back at boot what a restart lost once ({what})" if "@@OK" in (r or "")
            else f"{TAG}-host-deps.service: could not be written ({(r or '').strip()[-120:]})"]
