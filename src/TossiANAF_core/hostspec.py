# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
hostspec.py — the HOST a RAN NF runs on, measured every cycle against what that NF needs.

A DU is a real-time workload: it only runs right when the node gives it what its split needs, and after a reboot
the usual breakages are invisible to Kubernetes (the pod still says Running): hugepages not reserved, the DU's
CPUs no longer isolated (the CPU manager handed it others), the CPU-manager policy reset, the governor back to
powersave, the radio NIC's MTU back to 1500, VFs gone or unbound from vfio-pci, UHD socket buffers back to the
defaults, the radio unreachable, PTP unlocked. This module

  1. derives the NF's REQUIREMENTS from its own split + config + pod resources (never a fixed list),
  2. MEASURES the node — from the Kubernetes API (allocatable hugepages, kubelet CPU-manager config: works even
     when the DU pod cannot start) and from inside the NF pod when it runs (/proc, /sys, its cgroup cpuset),
  3. returns one fact per requirement, owned by 'infra' — the host-privileged executor heals what can be healed
     live and escalates what needs a reboot, BIOS or cabling to the operator — plus a can-it-run verdict.

Every check is tri-state: a requirement is OK only when measured, unknown when it cannot be looked at.
"""
from __future__ import annotations

import json
import os
import re
import shlex

from TossiANAF_core import ocudu, tools
from TossiANAF_core.model import fact

OWNER = "infra"
_PCI = r"[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]"
_SIZE = {"hugepages-1Gi": "hugepages-1048576kB", "hugepages-2Mi": "hugepages-2048kB"}


def _qty(q) -> int | None:
    """Kubernetes quantity ('4Gi', '2048Mi', '1G') -> bytes."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)([KMGTP]i?)?", str(q or "").strip())
    if not m:
        return None
    mult = {"": 1, "K": 10**3, "M": 10**6, "G": 10**9, "T": 10**12,
            "Ki": 2**10, "Mi": 2**20, "Gi": 2**30, "Ti": 2**40}.get(m.group(2) or "", 1)
    return int(float(m.group(1)) * mult)


def _fmt(cpus: set[int]) -> str:
    """{0,1,2,3,8} -> '0-3,8'."""
    out, run = [], []
    for c in sorted(cpus):
        if run and c == run[-1] + 1:
            run.append(c)
        else:
            if run:
                out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
            run = [c]
    if run:
        out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
    return ",".join(out) or "none"


def pinned_cpus(cfg: dict) -> set[int]:
    """CPUs the NF config pins its threads to: hal.eal_args '--lcores (a-b)@(x-y)' and every *_cpus / *_cpu value
    under expert_execution (affinities per cell, RU timing, ...)."""
    out: set[int] = set()
    for m in re.finditer(r"@\(?([\d,\-]+)\)?", str((cfg.get("hal") or {}).get("eal_args") or "")):
        out |= ocudu.cpu_list(m.group(1))

    def scan(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if str(k).endswith(("cpus", "cpu")) and isinstance(v, (str, int)):
                    out.update(ocudu.cpu_list(v))
                else:
                    scan(v)
        elif isinstance(o, list):
            for x in o:
                scan(x)
    scan(cfg.get("expert_execution") or {})
    return out


# --- what the NF needs ----------------------------------------------------------------------------- #
def _isa() -> list[dict]:
    flags = [f.strip() for f in os.getenv("TOSSIANAF_OCUDU_CPU_FLAGS", "").split(",") if f.strip()]
    return [{"id": "cpu-isa", "flags": flags}] if flags else []


def cu_requirements(cfg: dict, container: dict | None) -> list[dict]:
    """A CU is not real-time: it needs the CPU the image was built for, and nothing host-specific beyond that."""
    return _isa()


def du_requirements(split: dict, cfg: dict, container: dict | None) -> list[dict]:
    """What THIS DU needs from its node, from its split, its config and its pod resources."""
    reqs = _isa()
    res = (container or {}).get("resources") or {}
    hp = {k: v for k, v in {**(res.get("requests") or {}), **(res.get("limits") or {})}.items()
          if str(k).startswith("hugepages-")}
    eal = str((cfg.get("hal") or {}).get("eal_args") or "")
    dpdk = bool(eal)                                   # a DPDK HAL (OFH, xSM, ...) needs hugepages
    if hp or dpdk:
        reqs.append({"id": "hugepages", "requested": hp, "dpdk": dpdk})
    sp, ru = split.get("split"), split.get("ru")
    if sp in ("7.2", "6") or split.get("fapi") or (sp == "8" and ru == "uhd"):   # real-time: pinned, isolated, full clock
        reqs += [{"id": "cpu-manager"}, {"id": "cpu-isolation", "pinned": sorted(pinned_cpus(cfg))},
                 {"id": "cpu-governor"}]
    if sp == "8" and ru == "uhd":
        args = split.get("device_args") or {}
        target = str(args.get("mgmt_addr") or args.get("addr") or "")
        if re.fullmatch(r"[A-Za-z0-9.:-]+", target):  # a networked USRP (N3xx/X3xx), not a USB B2xx or a placeholder
            reqs.append({"id": "uhd-sockbuf", "min": int(os.getenv("TOSSIANAF_OCUDU_UHD_SOCKBUF", "24912805"))})
            reqs.append({"id": "radio-reach", "addr": target, "port": int(os.getenv("TOSSIANAF_OCUDU_RADIO_PORT", "49601"))})
    iface = os.getenv("TOSSIANAF_OCUDU_RADIO_IFACE", "").strip()
    if iface and sp in ("8", "7.2"):
        reqs.append({"id": "radio-nic", "iface": iface, "min_mtu": int(os.getenv("TOSSIANAF_OCUDU_RADIO_MTU", "9000"))})
    if sp == "7.2":
        pcis = set(re.findall(rf"(?:-a|--allow|-w|--pci-whitelist)\s+({_PCI})", eal))
        pcis |= {c["iface"] for c in split.get("ofh_cells") or [] if re.fullmatch(_PCI, str(c.get("iface") or ""))}
        if pcis:
            reqs.append({"id": "vfio", "pcis": sorted(pcis)})
        reqs.append({"id": "ptp", "ns": os.getenv("TOSSIANAF_OCUDU_PTP_NS", "").strip(),
                     "pod": os.getenv("TOSSIANAF_OCUDU_PTP_POD", "").strip(),
                     "container": os.getenv("TOSSIANAF_OCUDU_PTP_CONTAINER", "ptp4l").strip(),
                     "max_ns": int(os.getenv("TOSSIANAF_OCUDU_PTP_MAX_NS", "100"))})
    return reqs


# --- what the node has --------------------------------------------------------------------------- #
def target_node(pj: dict, env_name: str) -> str | None:
    """The node the NF runs on; before it runs, the declared one; on a single-node cluster, that node."""
    n = (pj.get("spec") or {}).get("nodeName") or os.getenv(env_name, "").strip()
    if n:
        return n
    names = tools._kubectl(["get", "nodes", "-o", "jsonpath={.items[*].metadata.name}"]).split()
    return names[0] if len(names) == 1 and not names[0].startswith("[") else None


def node_view(node: str | None) -> dict:
    """From the Kubernetes API (no pod needed): allocatable/capacity, kernel, and the kubelet's own config."""
    if not node:
        return {}
    try:
        nj = json.loads(tools._kubectl(["get", "node", node, "-o", "json"]) or "{}")
    except ValueError:
        nj = {}
    st = nj.get("status") or {}
    raw = tools._kubectl(["get", "--raw", f"/api/v1/nodes/{node}/proxy/configz"])
    try:
        kc = json.loads(raw).get("kubeletconfig")
    except ValueError:
        kc = None
    return {"node": node, "allocatable": st.get("allocatable") or {}, "capacity": st.get("capacity") or {},
            "kernel": (st.get("nodeInfo") or {}).get("kernelVersion"), "kubelet": kc,
            "kubelet_error": None if kc is not None else raw.strip()[:160]}


_PROBE = r'''
echo "##flags"; grep -m1 -oE "avx512[a-z_0-9]*|avx2|sse4_2" /proc/cpuinfo | sort -u | tr "\n" " "; echo
echo "##isolated"; cat /sys/devices/system/cpu/isolated 2>/dev/null; echo
echo "##cpuset"; cat /sys/fs/cgroup/cpuset.cpus.effective 2>/dev/null || cat /sys/fs/cgroup/cpuset/cpuset.effective_cpus 2>/dev/null || cat /sys/fs/cgroup/cpuset/cpuset.cpus 2>/dev/null; echo
echo "##hugepages"; for d in /sys/kernel/mm/hugepages/hugepages-*; do echo "$(basename $d) $(cat $d/nr_hugepages) $(cat $d/free_hugepages)"; done
echo "##governor"; cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null | sort | uniq -c
echo "##sysctl"; echo "rmem_max $(cat /proc/sys/net/core/rmem_max 2>/dev/null)"; echo "wmem_max $(cat /proc/sys/net/core/wmem_max 2>/dev/null)"
echo "##netdev"; for i in /sys/class/net/*; do echo "$(basename $i) $(cat $i/mtu 2>/dev/null) $(cat $i/operstate 2>/dev/null)"; done
echo "##vfio"; ls /dev/vfio 2>/dev/null | tr "\n" " "; echo
echo "##pcidrv"; for p in __PCIS__; do if [ -e /sys/bus/pci/devices/$p ]; then echo "$p $(basename "$(readlink /sys/bus/pci/devices/$p/driver 2>/dev/null)" 2>/dev/null)"; else echo "$p ABSENT"; fi; done
echo "##reach"; for t in __REACH__; do h=${t%:*}; p=${t##*:}; if timeout 2 bash -c "</dev/tcp/$h/$p" >/dev/null 2>&1; then echo "$t open"; else echo "$t closed"; fi; done
echo "##end"
'''


# recommendations, not requirements: a real-time DU runs without them, at the risk of late / lost samples. A planned
# change asks the operator to accept them instead of refusing (knob: the ids that are advisory at this site)
ADVISORY = {x.strip() for x in os.getenv("TOSSIANAF_HOST_ADVISORY", "cpu-manager,cpu-isolation,cpu-governor")
            .split(",") if x.strip()}


def pod_view(pod: str | None, container: str | None, pcis: list[str], reach: list[str]) -> dict | None:
    """The host as the NF pod sees it (read-only, one exec). None when the pod does not run / exec is denied."""
    if not pod:
        return None
    script = _PROBE.replace("__PCIS__", " ".join(pcis)).replace("__REACH__", " ".join(reach))
    return _parse_probe(tools._pod_exec(pod, ["sh", "-c", script], container=container, pod=pod))


def host_view(pcis: list[str], reach: list[str], run=None) -> dict | None:
    """The host itself, read by the executor's host access: for a pod that does not run yet (a planned change),
    what counts is the node it will run on. The container cpuset is unknown here ('')."""
    if run is None:
        from TossiANAF_core import node_tools
        run = lambda c: node_tools.node_exec(c, timeout=30)        # noqa: E731
    script = _PROBE.replace("__PCIS__", " ".join(pcis)).replace("__REACH__", " ".join(reach)) \
        .replace('echo "##end"', _PTP_HOST + 'echo "##end"')
    v = _parse_probe(run(f"bash -c {shlex.quote(script)}"))
    if v is not None:
        v["cpuset"] = ""
        v["where"] = "host"
    return v


# PTP read on the host itself (no linuxptp pod declared): the running ptp4l / phc2sys and their own words in the
# journal (linuxptp logs there with use_syslog 1) — the operator may run them by hand, TossiANAF only reads them
_PTP_HOST = r'''echo "##ptp"; for p in $(pgrep -x ptp4l) $(pgrep -x phc2sys); do echo "proc $(tr '\0' ' ' < /proc/$p/cmdline)"; done
for p in $(pgrep -x ptp4l); do s=$(journalctl -q _PID=$p -o cat 2>/dev/null | grep -E " to [A-Z_]+ on " | tail -1); [ -n "$s" ] && echo "state $s"; done
journalctl -q -t ptp4l -t phc2sys --since "-2min" -o cat 2>/dev/null | tail -80 | sed 's/^/log /'
'''


def kubelet_from_host(run=None) -> dict | None:
    """The kubelet's CPU settings from the host (its flags, its --config file and --config-dir drop-ins), when the
    API's configz is not readable. A setting given nowhere is the kubelet's default (cpuManagerPolicy none)."""
    import yaml
    if run is None:
        from TossiANAF_core import node_tools
        run = lambda c: node_tools.node_exec(c, timeout=20)        # noqa: E731
    args = run("ps -o args= -C kubelet | head -1").strip()
    if not args or args.startswith("[node-exec-error]"):
        return None
    flags = dict(re.findall(r"--([a-z][a-z-]*)=(\S+)", args))
    files = [flags["config"]] if flags.get("config") else []
    if flags.get("config-dir"):
        files += [f for f in run(f"ls -1 {shlex.quote(flags['config-dir'])}/*.conf 2>/dev/null").split() if f]
    kc: dict = {}
    for f in files[:8]:
        try:
            doc = yaml.safe_load(run(f"cat {shlex.quote(f)}")) or {}
        except Exception:  # noqa: BLE001
            doc = {}
        if isinstance(doc, dict):
            kc.update(doc)
    for flag, key in (("cpu-manager-policy", "cpuManagerPolicy"), ("reserved-cpus", "reservedSystemCPUs"),
                      ("topology-manager-policy", "topologyManagerPolicy")):
        if flags.get(flag):
            kc[key] = flags[flag]
    kc.setdefault("cpuManagerPolicy", "none")
    kc["_source"] = "the kubelet's flags and config files on the host"
    return kc


def qos_of(containers: list[dict]) -> str:
    """The QoS class Kubernetes gives a pod with these containers' resources."""
    any_set, guaranteed = False, True
    for c in containers:
        res = c.get("resources") or {}
        req, lim = res.get("requests") or {}, res.get("limits") or {}
        any_set = any_set or bool(req or lim)
        for k in ("cpu", "memory"):
            if not lim.get(k) or (req.get(k) and _qty(req[k]) != _qty(lim[k])):
                guaranteed = False
    return "Guaranteed" if any_set and guaranteed else "Burstable" if any_set else "BestEffort"


def _parse_probe(out: str) -> dict | None:
    if "##end" not in (out or ""):
        return None
    sec: dict[str, list[str]] = {}
    cur = None
    for ln in out.splitlines():
        if ln.startswith("##"):
            cur = ln[2:].strip()
            sec[cur] = []
        elif cur and ln.strip():
            sec[cur].append(ln.strip())
    first = lambda k: (sec.get(k) or [""])[0]          # noqa: E731
    return {"flags": first("flags"), "isolated": first("isolated"), "cpuset": first("cpuset"),
            "hugepages": {p[0]: (int(p[1]), int(p[2])) for p in (l.split() for l in sec.get("hugepages", []))
                          if len(p) == 3 and p[1].isdigit() and p[2].isdigit()},
            "governor": {p[1]: int(p[0]) for p in (l.split() for l in sec.get("governor", []))
                         if len(p) == 2 and p[0].isdigit()},
            "sysctl": {p[0]: int(p[1]) for p in (l.split() for l in sec.get("sysctl", [])) if len(p) == 2 and p[1].isdigit()},
            "netdev": {p[0]: {"mtu": int(p[1]) if p[1].isdigit() else None, "state": p[2] if len(p) > 2 else "?"}
                       for p in (l.split() for l in sec.get("netdev", [])) if len(p) >= 2},
            "vfio": first("vfio").split(),
            "pcidrv": {p[0]: (p[1] if len(p) > 1 else "") for p in (l.split() for l in sec.get("pcidrv", [])) if p},
            "reach": {p[0]: p[1] == "open" for p in (l.split() for l in sec.get("reach", [])) if len(p) == 2},
            "ptp": sec.get("ptp") if "ptp" in sec else None}


def _host_ptp(lines: list[str]) -> dict:
    """The probe's ##ptp section -> {ptp4l: [{iface, cmd}], phc2sys: [cmd], offsets: [(ns, state)], phc: [(ns, state)]}."""
    out = {"ptp4l": [], "phc2sys": [], "offsets": [], "phc": [], "port": ""}
    for ln in lines or []:
        if ln.startswith("proc "):
            args = ln[5:].split()
            prog = os.path.basename(args[0]) if args else ""
            if prog == "ptp4l":
                ifs = [args[i + 1] for i, a in enumerate(args[:-1]) if a == "-i"]
                out["ptp4l"].append({"iface": ",".join(ifs) or "?", "cmd": " ".join(args)[:160]})
            elif prog == "phc2sys":
                out["phc2sys"].append(" ".join(args)[:160])
        elif ln.startswith("state "):          # ptp4l's last port transition: "port 1: UNCALIBRATED to SLAVE on ..."
            m = re.search(r" to ([A-Z_]+) on ", ln)
            if m:
                out["port"] = m.group(1)
        elif ln.startswith("log "):
            m = re.search(r"master offset\s+(-?\d+)\s+s(\d)", ln)
            if m:
                out["offsets"].append((int(m.group(1)), int(m.group(2))))
            # with sync faster than once a second ptp4l logs a summary instead: "rms 2 max 5 freq ..." — the worst
            # offset of the interval, its servo state is the port state (live 2026-10-21, three)
            m = re.search(r"\brms\s+(\d+)\s+max\s+(\d+)", ln)
            if m:
                out["offsets"].append((int(m.group(2)), -1))
            m = re.search(r"phc offset\s+(-?\d+)\s+s(\d)", ln)
            if m:
                out["phc"].append((int(m.group(1)), int(m.group(2))))
    return out


def _ptp_view(req: dict) -> dict | None:
    """PTP from the linuxptp pod's own words: 'master offset <ns> s2' (s2 = locked)."""
    if not (req.get("ns") and req.get("pod")):
        return None
    pods, err = tools.pods_in(req["ns"])
    pod = next((p["name"] for p in pods if req["pod"] in p["name"]), None)
    if not pod:
        return {"error": err or f"no pod matching '{req['pod']}' in namespace {req['ns']}"}
    log = tools.logs_in(req["ns"], pod, req.get("container") or "ptp4l", tail=200)
    hits = re.findall(r"master offset\s+(-?\d+)\s+s(\d)", log or "")[-20:]
    return {"pod": pod, "samples": [(int(o), int(s)) for o, s in hits], "error": "" if hits else
            (log.strip()[:160] if "[tool-error]" in (log or "") else "no 'master offset' line in the ptp4l log")}


# --- requirement vs reality -> facts --------------------------------------------------------------- #
def evaluate(nf: str, reqs: list[dict], nv: dict, pv: dict | None, pj: dict) -> list[dict]:
    """One fact per requirement (id 'host:<req>:<nf>', owner infra), each with the measured evidence."""
    node = nv.get("node") or "?"
    no_pod = "the NF pod is not running (or exec is denied), so this cannot be looked at from inside it"
    out = []

    def F(rid, ok, ev, scope, conf="high", na="", **kw):
        out.append(fact(f"host:{rid}:{nf}", ok, OWNER, ev, source=f"node {node} (k8s API + {nf} pod)",
                        scope=f"{scope} on {node}", confidence=conf, na=na, layer="host", nf=nf, node=node,
                        **({"cause_measured": True} if ok is False else {}), **kw))

    for r in reqs:
        rid = r["id"]
        if rid == "cpu-isa":
            if pv is None:
                F(rid, None, no_pod, "CPU instruction set")
                continue
            have = set(pv["flags"].split())
            miss = [f for f in r["flags"] if f not in have]
            F(rid, not miss, f"the CPU offers {sorted(have) or 'none of the checked flags'}; the NF image needs "
              f"{r['flags']}" + (f" — missing {miss}: its binaries would crash with SIGILL" if miss else ""),
              "CPU instruction set")
        elif rid == "hugepages":
            probs, notes = [], []
            for key, qty in (r["requested"] or {}).items():
                need, alloc = _qty(qty), _qty((nv.get("allocatable") or {}).get(key))
                notes.append(f"{key}: pod requests {qty}, node allocatable {(nv.get('allocatable') or {}).get(key, '0')}")
                if need and (alloc or 0) < need:
                    probs.append(f"the node offers {(nv.get('allocatable') or {}).get(key, '0')} of {key} but the "
                                 f"NF requests {qty} — the pod cannot be scheduled / started")
            if r["dpdk"] and not r["requested"]:
                probs.append("the NF uses a DPDK HAL (hal.eal_args) but its pod requests no hugepages")
            if pv is not None:
                hp = pv["hugepages"]
                notes.append("host pages: " + ", ".join(f"{k} {t} total / {f} free" for k, (t, f) in hp.items()))
                for key in r["requested"] or {}:
                    total = hp.get(_SIZE.get(key, ""), (None, None))[0]
                    if total == 0:
                        probs.append(f"the host has 0 {key} pages reserved (lost after a reboot?)")
                if r["dpdk"] and hp and not any(t for t, _ in hp.values()):
                    probs.append("the host has no hugepages reserved at all (lost after a reboot?)")
            if not nv and pv is None:
                F(rid, None, "cannot read the node or the NF pod", "hugepages")
            else:
                F(rid, not probs, "; ".join(probs + notes), "hugepages")
        elif rid == "cpu-manager":
            kc = nv.get("kubelet")
            if kc is None:
                F(rid, None, f"cannot read the kubelet config (nodes/proxy configz): {nv.get('kubelet_error')}",
                  "kubelet CPU manager")
                continue
            pol = kc.get("cpuManagerPolicy") or "none"
            F(rid, pol == "static", f"kubelet cpuManagerPolicy={pol}, reservedSystemCPUs="
              f"{kc.get('reservedSystemCPUs') or '-'}, topologyManagerPolicy={kc.get('topologyManagerPolicy') or '-'}"
              + ("" if pol == "static" else " — the NF's real-time threads get no exclusive CPUs"), "kubelet CPU manager")
        elif rid == "cpu-isolation":
            if pv is None:
                F(rid, None, no_pod, "CPU isolation / pinning")
                continue
            iso, cs, pinned = ocudu.cpu_list(pv["isolated"]), ocudu.cpu_list(pv["cpuset"]), set(r["pinned"])
            qos = (pj.get("status") or {}).get("qosClass") or "?"
            probs = []
            if qos != "Guaranteed":
                probs.append(f"pod QoS is {qos} — only a Guaranteed pod gets exclusive CPUs")
            if not iso:
                probs.append("the kernel isolates no CPUs (isolcpus is empty)")
            elif cs and not cs <= iso:
                probs.append(f"the NF container runs on CPUs {_fmt(cs)}, of which {_fmt(cs - iso)} are NOT isolated")
            if pinned and cs and not pinned <= cs:
                probs.append(f"the NF config pins threads to CPUs {_fmt(pinned - cs)} outside its container cpuset {_fmt(cs)}")
            F(rid, not probs, "; ".join(probs) or f"container cpuset {_fmt(cs)} is inside the isolated CPUs "
              f"{_fmt(iso)}; config pins {_fmt(pinned)} are inside the cpuset; QoS {qos}",
              f"CPUs {_fmt(cs)} (isolated {_fmt(iso)})")
        elif rid == "cpu-governor":
            if pv is None:
                F(rid, None, no_pod, "CPU frequency governor")
                continue
            gov = pv["governor"]
            if not gov:
                F(rid, None, "", "CPU frequency governor", na="no cpufreq governor is exposed (fixed frequency / VM)")
                continue
            F(rid, set(gov) == {"performance"}, "governors: " + ", ".join(f"{n} CPU(s) {g}" for g, n in gov.items())
              + ("" if set(gov) == {"performance"} else " — real-time slots miss deadlines while CPUs scale down"),
              "CPU frequency governor")
        elif rid == "uhd-sockbuf":
            if pv is None:
                F(rid, None, no_pod, "UHD socket buffers")
                continue
            rm, wm = pv["sysctl"].get("rmem_max"), pv["sysctl"].get("wmem_max")
            ok = bool(rm and wm and rm >= r["min"] and wm >= r["min"])
            F(rid, ok, f"net.core.rmem_max={rm}, wmem_max={wm} (UHD needs >= {r['min']} for a networked USRP)"
              + ("" if ok else " — expect overflows / underflows at full sample rate"), "kernel socket buffers")
        elif rid == "radio-reach":
            t = f"{r['addr']}:{r['port']}"
            if pv is None or t not in pv["reach"]:
                F(rid, None, no_pod, f"radio {t}")
                continue
            up = pv["reach"][t]
            F(rid, up, f"the USRP management endpoint {t} is {'reachable' if up else 'NOT reachable'} from the DU pod"
              + ("" if up else " — the radio is powered off, unplugged, or on another address"), f"radio {t}",
              layer_hint="physical")
        elif rid == "radio-nic":
            if pv is None:
                F(rid, None, no_pod, f"radio NIC {r['iface']}")
                continue
            nd = pv["netdev"].get(r["iface"])
            if not nd:
                F(rid, False, f"interface {r['iface']} is not present in the DU pod (interfaces: {sorted(pv['netdev'])})",
                  f"radio NIC {r['iface']}")
                continue
            ok = (nd["mtu"] or 0) >= r["min_mtu"] and nd["state"] in ("up", "unknown")
            F(rid, ok, f"{r['iface']}: MTU {nd['mtu']} (needs >= {r['min_mtu']}), link {nd['state']}",
              f"radio NIC {r['iface']}")
        elif rid == "vfio":
            if pv is None:
                F(rid, None, no_pod, "fronthaul VFs")
                continue
            bad = {p: d or "no driver" for p, d in pv["pcidrv"].items() if d != "vfio-pci"}
            probs = ([] if pv["vfio"] else ["/dev/vfio is not available in the DU pod"]) + \
                    [f"PCI device {p} does not exist on this host — a wrong VF address in hal.eal_args / the OFH "
                     f"network_interface, or the VFs were not created (sriov_numvfs)" if d == "ABSENT" else
                     f"{p} is bound to {d}, not vfio-pci — DPDK cannot use it (bind it to vfio-pci)"
                     for p, d in bad.items()]
            F(rid, not probs, "; ".join(probs) or f"{sorted(pv['pcidrv'])} bound to vfio-pci", "fronthaul VFs")
        elif rid == "ptp":
            v = _ptp_view(r)
            if v is None and pv is not None and pv.get("where") == "host" and pv.get("ptp") is not None:
                h = _host_ptp(pv["ptp"])
                on = ", ".join(x["iface"] for x in h["ptp4l"])
                if not h["ptp4l"]:
                    F(rid, False, "ptp4l is not running on this host: nothing ties the DU's clock to the fronthaul "
                      "(PTP is run by the operator: ptp4l + phc2sys on the fronthaul port)", "PTP")
                elif not h["offsets"]:
                    F(rid, None, f"ptp4l runs on {on} but none of its offsets are in the journal of the last 2 min "
                      f"(use_syslog off, or it has not locked yet): the lock cannot be measured", "PTP")
                else:
                    last = h["offsets"][-5:]
                    worst = max(abs(o) for o, _ in last)
                    # s2 on 'master offset' lines; for summary lines (-1) the port must be SLAVE
                    locked = all(st == 2 or (st == -1 and h["port"] == "SLAVE") for _, st in last)
                    probs = ([] if locked else ["NOT locked"]) + \
                            ([f"|offset| {worst} ns over the {r['max_ns']} ns budget"] if worst > r["max_ns"] else []) + \
                            ([] if h["phc2sys"] else ["phc2sys is not running: the system clock the DU uses is not "
                                                      "steered by PTP"])
                    F(rid, not probs, f"ptp4l on {on}: last offsets {[o for o, _ in last]} ns, "
                      f"{'locked' if locked else 'not locked'}{' (port ' + h['port'] + ')' if h['port'] else ''}; "
                      f"phc2sys "
                      f"{'runs' if h['phc2sys'] else 'NOT running'}"
                      + (f" (last {[o for o, _ in h['phc'][-3:]]} ns)" if h["phc"] else "")
                      + (" — " + "; ".join(probs) if probs else ""), "PTP")
            elif v is None:
                F(rid, None, "", "PTP", na="PTP runs on the host, not in a pod: the server's executor measures its "
                  "lock from the daemons the DU's devices depend on (ptp-lock:<daemon>-<interface>)")
            elif not v.get("samples"):
                F(rid, None, f"cannot read PTP state: {v.get('error')}", "PTP")
            else:
                last = v["samples"][-5:]
                worst = max(abs(o) for o, _ in last)
                locked = all(s == 2 for _, s in last)
                ok = locked and worst <= r["max_ns"]
                F(rid, ok, f"ptp4l ({v['pod']}): last offsets {[o for o, _ in last]} ns, state "
                  f"{'s2 locked' if locked else 'NOT locked'} (budget |offset| <= {r['max_ns']} ns)"
                  + ("" if ok else " — the fronthaul loses timing"), "PTP")
    return out


def as_perceived(host_facts: list[dict]) -> list[dict]:
    """In the agents' perception a recommendation that is not met (ADVISORY: CPU manager, isolation, governor) is a
    risk, not a fault: it is shown with what was measured but opens no incident (live 2026-10-21: the 7.2 switch the
    operator accepted these risks for opened three 'Host network fault' incidents nothing could fix). A planned
    change still asks the operator to accept them (the helm adapter's preconditions read evaluate() directly)."""
    out = []
    for f in host_facts:
        kind = f["id"].split(":")[1] if f["id"].count(":") >= 2 else ""
        if kind in ADVISORY and f.get("status") == "fail":
            f = {k: v for k, v in f.items() if k != "cause_measured"}
            f.update(ok=None, status="n/a", fix=None, advisory=True,
                     evidence=f"n/a — a real-time recommendation, not met: a risk, not a fault. {f.get('evidence', '')}")
        out.append(f)
    return out


def preflight(host_facts: list[dict], why: str) -> list[dict]:
    """The host checks of an NF that is stopped ON PURPOSE: still measured, but as a pre-flight report ('if you start
    it now, this blocks it'), never an alarm or a repair while nothing is meant to run."""
    word = {"ok": "OK", "fail": "WOULD BLOCK A START", "unknown": "NOT MEASURABLE NOW"}
    return [fact(f["id"], None, f["owner"], f"{word.get(f['status'], f['status'])}: {f['evidence']}",
                 source=f["source"], scope=f["scope"], na=why, layer="host") for f in host_facts]


def verdict(nf: str, host_facts: list[dict], owner: str, node: str | None) -> dict:
    """'Can this NF run on this node?' — informational, the per-requirement facts carry the health."""
    fails = [f for f in host_facts if f["status"] == "fail"]
    unknown = [f for f in host_facts if f["status"] == "unknown"]
    if fails:
        text = f"CANNOT RUN WELL on {node}: " + " | ".join(f"{f['id']}: {f['evidence'][:140]}" for f in fails)
    elif unknown:
        text = f"NOT YET VERIFIED on {node}: cannot measure {[f['id'] for f in unknown]}"
    elif host_facts:
        text = f"CAN RUN on {node}: every host requirement of its split is met ({[f['id'] for f in host_facts]})"
    else:
        text = f"no host requirements derived for {nf} (no real-time split)"
    return fact(f"host-fit:{nf}", None, owner, text, source="hostspec", scope=f"{nf} on {node}",
                na="informational: the can-it-run verdict; each host:* fact carries its own health")
