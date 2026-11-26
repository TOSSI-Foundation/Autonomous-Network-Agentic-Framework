# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
host.py — the `host` adapter: what a RAN workload needs from its server that Kubernetes does not manage (design §5,
operator 2026-10-20: "for 7.2 it should set up the VFs if they are not there already").

Kind `SriovVfs`, name = the physical function (PF) interface. Spec:
  {name, link: up|down, mtu, persist, vfs: [{mac, vlan, qos, spoofchk, trust, driver}]}
VF k is the k-th entry. The values come from the operator (a preset's recipe, the DU config's MACs) — never from here.

  read      sysfs (sriov_numvfs, each VF's driver) + `ip -j -d link show <pf>` (each VF's MAC, VLAN, QoS, spoof check,
            trust) + TossiANAF's systemd unit for this PF (persist = it is installed, enabled and holds this exact spec)
  validate  the PF exists, carries none of the host's own networking (no address, nothing stacked on it), has room for
            the VFs; VFs already there that TossiANAF did not create are never renumbered or reconfigured
  apply     create the VFs (0 first when the count changes), set each VF through the PF, bind each to its driver
            (driver_override + drivers_probe), and write a systemd unit that does the same at every boot
  restore   the snapshot's spec; a PF that had no VFs gets its VFs removed and the unit deleted
Runs on the executor with host access, through node_tools.node_exec (as root on the server it is bound to).
"""
from __future__ import annotations

import json
import re
import shlex
from typing import Mapping

from TossiANAF_core.change.adapters.base import BaseAdapter
from TossiANAF_core.change.model import (
    JSON,
    ApplyFailed,
    ApplyResult,
    Change,
    Impact,
    KindSchema,
    PolicyClass,
    Resource,
    ResourceRef,
    canonical,
    digest,
)
from TossiANAF_core.names import TAG

KIND = "SriovVfs"
_IF = r"^[A-Za-z0-9_.-]{1,15}$"
_MAC = r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$"
UNIT_DIR = "/etc/systemd/system"
SCRIPT_DIR = "/usr/local/sbin"

SCHEMA = KindSchema(
    kind=KIND, version="1",
    json_schema={
        "type": "object", "required": ["name", "link", "mtu", "vfs", "persist"], "additionalProperties": False,
        "properties": {
            "name": {"type": "string", "pattern": _IF},
            "link": {"enum": ["up", "down"]},
            "mtu": {"type": "integer", "minimum": 68, "maximum": 9702},
            "persist": {"type": "boolean"},
            "vfs": {"type": "array", "minItems": 1, "maxItems": 256, "items": {
                "type": "object", "required": ["mac", "driver"], "additionalProperties": False,
                "properties": {"mac": {"type": "string", "pattern": _MAC},
                               "vlan": {"type": "integer", "minimum": 0, "maximum": 4094},
                               "qos": {"type": "integer", "minimum": 0, "maximum": 7},
                               "spoofchk": {"type": "boolean"}, "trust": {"type": "boolean"},
                               "driver": {"type": "string", "pattern": r"^[a-z0-9_-]{1,32}$"}}}}}},
    writable=["/vfs", "/mtu", "/link", "/persist"],
    docs={"/vfs": "the PF's VFs in order (VF k = entry k): mac, port VLAN (0 = none) + qos, spoofchk, trust, driver "
                  "(vfio-pci for DPDK)",
          "/mtu": "the PF's MTU", "/link": "the PF's admin state (VFs pass traffic only while it is up)",
          "/persist": "a systemd unit recreates exactly this at every boot"},
    # a dedicated fronthaul port: its VFs restart, nothing else on the server is touched (validate refuses a PF that
    # carries the host's own networking or VFs TossiANAF did not create)
    policy={"create": PolicyClass.RESTART, "delete": PolicyClass.RESTART, "/vfs": PolicyClass.RESTART})

_READ = r'''
pf=__PF__; n=/sys/class/net/$pf
[ -e "$n/device/sriov_totalvfs" ] || { echo "@@ABSENT"; exit 0; }
echo "@@PF $(basename "$(readlink -f "$n/device")") $(ls -d "$n"/device/virtfn* 2>/dev/null | wc -l) $(cat "$n/device/sriov_totalvfs") $(cat "$n/mtu") $(ip -o link show dev "$pf" | grep -q "[<,]UP[,>]" && echo up || echo down) $(ip -o addr show dev "$pf" scope global | wc -l) $(ls -d "$n"/upper_* "$n"/master 2>/dev/null | wc -l)"
for v in "$n"/device/virtfn*; do [ -e "$v" ] || continue; echo "@@VF ${v##*virtfn} $(basename "$(readlink -f "$v")") $(basename "$(readlink "$v/driver" 2>/dev/null)" 2>/dev/null)"; done
echo "@@IP $(ip -j -d link show dev "$pf" 2>/dev/null)"
u=__UNIT__; if [ -f "$u" ]; then echo "@@UNIT $(systemctl is-enabled "$(basename "$u")" 2>/dev/null) $(grep -m1 -o '__TAG__-spec [0-9a-f]*' "$u" | cut -d' ' -f2)"; fi
[ -e /sys/kernel/iommu_groups ] && echo "@@IOMMU $(ls /sys/kernel/iommu_groups | wc -l)"
'''


def unit_name(pf: str) -> str:
    return f"{TAG}-vfs-{pf}.service"


def spec_digest(spec: JSON) -> str:
    return digest({k: v for k, v in spec.items() if k != "persist"})[:16]


def setup_script(spec: JSON) -> str:
    """The commands that make the PF look like `spec` — idempotent, the same at apply time and at every boot."""
    pf, vfs = spec["name"], spec["vfs"]
    q = shlex.quote
    lines = ["set -e", f"pf={q(pf)}; dev=/sys/class/net/$pf/device",
             'for i in $(seq 30); do [ -e "$dev/sriov_numvfs" ] && break; sleep 1; done',
             f"ip link set dev \"$pf\" mtu {int(spec['mtu'])}"]
    if spec.get("link", "up") == "up":
        lines.append('ip link set dev "$pf" up')
    if any(v.get("driver") == "vfio-pci" for v in vfs):
        lines.append("modprobe vfio-pci")
    lines += [f'if [ "$(ls -d $dev/virtfn* 2>/dev/null | wc -l)" != {len(vfs)} ]; then',
              '  [ "$(ls -d $dev/virtfn* 2>/dev/null | wc -l)" = 0 ] || echo 0 > $dev/sriov_numvfs',
              f"  echo {len(vfs)} > $dev/sriov_numvfs", "fi"]
    for k, v in enumerate(vfs):
        lines.append(f'ip link set dev "$pf" vf {k} mac {q(v["mac"])} vlan {int(v.get("vlan") or 0)}'
                     + (f' qos {int(v.get("qos") or 0)}' if v.get("vlan") else "")
                     + f' spoofchk {"on" if v.get("spoofchk", True) else "off"}'
                     + f' trust {"on" if v.get("trust", False) else "off"}')
    for k, v in enumerate(vfs):
        drv = q(v["driver"])
        lines += [f'p=$(basename "$(readlink -f $dev/virtfn{k})")',
                  f'cur=$(basename "$(readlink /sys/bus/pci/devices/$p/driver 2>/dev/null)" 2>/dev/null || true)',
                  f'if [ "$cur" != {drv} ]; then',
                  '  [ -n "$cur" ] && echo "$p" > /sys/bus/pci/devices/$p/driver/unbind',
                  f"  echo {drv} > /sys/bus/pci/devices/$p/driver_override",
                  '  echo "$p" > /sys/bus/pci/drivers_probe', "fi"]
    return "\n".join(lines) + "\n"


def _unit(spec: JSON) -> str:
    pf = spec["name"]
    return (f"# {TAG}-spec {spec_digest(spec)}\n[Unit]\nDescription=TossiANAF: SR-IOV VFs on {pf} (fronthaul)\n"
            "After=network-pre.target systemd-udev-settle.service\n"
            "Before=rke2-server.service rke2-agent.service kubelet.service k3s.service\n\n"
            f"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={SCRIPT_DIR}/{TAG}-vfs-{pf}.sh\n\n"
            "[Install]\nWantedBy=multi-user.target\n")


class HostAdapter(BaseAdapter):
    name = "host"
    gateway_tier = "host-privileged"

    def __init__(self, target: str, run=None):
        super().__init__(target)
        self._run = run                                   # run(script) -> output; None = node_exec as root

    def run(self, script: str, timeout: int = 60) -> str:
        if self._run is not None:
            return self._run(script)
        from TossiANAF_core import node_tools
        out = node_tools.node_exec(f"bash -c {shlex.quote(script)}", timeout=timeout)
        if "[node-exec-error]" in out and "timed out" in out.lower():
            raise TimeoutError(out[-300:])
        return out

    def kinds(self) -> Mapping[str, KindSchema]:
        return {KIND: SCHEMA}

    def normalize(self, kind: str, spec: JSON) -> JSON:
        out = {**spec, "vfs": [{"mac": str(v.get("mac", "")).lower(), "vlan": int(v.get("vlan") or 0),
                                "qos": int(v.get("qos") or 0) if v.get("vlan") else 0,
                                "spoofchk": bool(v.get("spoofchk", True)), "trust": bool(v.get("trust", False)),
                                "driver": str(v.get("driver") or "")} for v in spec.get("vfs") or []]}
        return out

    # ---- reading ----
    def probe(self, pf: str) -> dict | None:
        """The PF as the host has it: {pci, numvfs, totalvfs, mtu, link, ips, uppers, vfs: [{pci, driver, ...}],
        unit: (enabled, digest) | None, iommu}; None when it is not an SR-IOV PF here."""
        if not re.match(_IF, pf):
            return None
        out = self.run(_READ.replace("__PF__", shlex.quote(pf))
                       .replace("__UNIT__", shlex.quote(f"{UNIT_DIR}/{unit_name(pf)}")).replace("__TAG__", TAG))
        if "@@ABSENT" in out or "@@PF " not in out:
            return None
        res: dict = {"vfs": {}, "unit": None, "iommu": 0}
        for ln in out.splitlines():
            p = ln.split()
            if ln.startswith("@@PF ") and len(p) >= 8:
                res.update(pci=p[1], numvfs=int(p[2]), totalvfs=int(p[3]), mtu=int(p[4]), link=p[5],
                           ips=int(p[6]), uppers=int(p[7]))
            elif ln.startswith("@@VF ") and len(p) >= 3:
                res["vfs"][int(p[1])] = {"pci": p[2], "driver": p[3] if len(p) > 3 else ""}
            elif ln.startswith("@@IP "):
                try:
                    info = (json.loads(ln[5:]) or [{}])[0].get("vfinfo_list") or []
                except ValueError:
                    info = []
                for vi in info:
                    k = int(vi.get("vf", -1))
                    vl = (vi.get("vlan_list") or [{}])[0] if vi.get("vlan_list") else vi
                    res["vfs"].setdefault(k, {}).update(
                        mac=str(vi.get("address") or vi.get("mac") or "").lower(), vlan=int(vl.get("vlan") or 0),
                        qos=int(vl.get("qos") or 0), spoofchk=bool(vi.get("spoofchk", True)),
                        trust=bool(vi.get("trust", False)))
            elif ln.startswith("@@UNIT "):
                res["unit"] = (p[1] if len(p) > 1 else "", p[2] if len(p) > 2 else "")
            elif ln.startswith("@@IOMMU ") and len(p) > 1 and p[1].isdigit():
                res["iommu"] = int(p[1])
        res["vfs"] = [res["vfs"][k] for k in sorted(res["vfs"]) if k < res.get("numvfs", 0)]
        return res

    def _spec_of(self, pf: str, h: dict) -> JSON:
        vfs = [{"mac": v.get("mac", ""), "vlan": v.get("vlan", 0), "qos": v.get("qos", 0) if v.get("vlan") else 0,
                "spoofchk": v.get("spoofchk", True), "trust": v.get("trust", False), "driver": v.get("driver", "")}
               for v in h["vfs"]]
        spec = {"name": pf, "link": h["link"], "mtu": h["mtu"], "vfs": vfs, "persist": False}
        u = h.get("unit")
        spec["persist"] = bool(u and u[0] == "enabled" and u[1] == spec_digest(spec))
        return spec

    def read(self, ref: ResourceRef) -> Resource | None:
        h = self.probe(ref.name)
        if h is None or (not h["numvfs"] and not h.get("unit")):
            return None
        spec = self._spec_of(ref.name, h)
        return Resource(ref=ref, spec=spec, version=digest(canonical(spec))[:12], owner="host",
                        status={"pci": h.get("pci"), "vf_pcis": [v.get("pci") for v in h["vfs"]],
                                "tossi_anaf_unit": bool(h.get("unit"))})

    def list(self, kind: str, scope: str = "") -> list[Resource]:
        return []

    # ---- planning ----
    def validate_system(self, desired, current) -> list[JSON]:
        errs = []
        for key, res in desired.items():
            if res is None:
                continue
            pf, spec = res.ref.name, res.spec
            h = self.probe(pf)
            if h is None:
                errs.append({"ref": key, "message": f"{pf} is not an SR-IOV port on this server", "source": "system"})
                continue
            if h["ips"] or h["uppers"]:
                errs.append({"ref": key, "source": "system", "message": f"{pf} carries the server's own networking "
                             f"({h['ips']} address(es), {h['uppers']} device(s) on top): its VFs are not changed by "
                             "TossiANAF"})
            if len(spec["vfs"]) > h["totalvfs"]:
                errs.append({"ref": key, "source": "system",
                             "message": f"{pf} supports {h['totalvfs']} VFs, not {len(spec['vfs'])}"})
            if h["numvfs"] and not h.get("unit"):
                live = self._spec_of(pf, h)
                if canonical(live["vfs"]) != canonical(spec["vfs"]):
                    errs.append({"ref": key, "source": "system", "message": (
                        f"{pf} already has {h['numvfs']} VFs that TossiANAF did not create (another setup owns them): "
                        "renumbering or reconfiguring them could break what uses them — the operator decides")})
            if any(v["driver"] == "vfio-pci" for v in spec["vfs"]) and not h.get("iommu"):
                errs.append({"ref": key, "source": "system", "message": "vfio-pci needs the IOMMU, and this server "
                             "has no IOMMU groups (intel_iommu=on / amd_iommu=on on the kernel command line, reboot)"})
        return errs

    def validator_name(self) -> str:
        return "json-schema+sysfs"

    def impact(self, change: Change, desired, current) -> Impact:
        n = len((desired.spec if desired else current.spec if current else {}).get("vfs") or [])
        return Impact(resources=[change.ref.key()], est_duration_s=20, disruption="none",
                      notes=[f"{change.ref.name}: {n} VF(s) {'set up' if desired else 'removed'}"
                             + (", recreated at every boot" if desired and desired.spec.get("persist") else "")])

    # ---- writing ----
    def _write(self, ref: ResourceRef, spec: JSON | None, live: Resource | None, expect_version: str) -> ApplyResult:
        pf = ref.name
        q = shlex.quote
        unit, script = f"{UNIT_DIR}/{unit_name(pf)}", f"{SCRIPT_DIR}/{TAG}-vfs-{pf}.sh"
        if spec is None:                                  # back to no VFs (only ever TossiANAF's own: validate)
            out = self.run(f"set -e; echo 0 > /sys/class/net/{q(pf)}/device/sriov_numvfs; "
                           f"systemctl disable {q(unit_name(pf))} >/dev/null 2>&1 || true; rm -f {q(unit)} {q(script)}; "
                           "systemctl daemon-reload; echo @@DONE", timeout=60)
            if "@@DONE" not in out:
                raise ApplyFailed(ref, f"{pf}: removing the VFs failed: {out[-300:]}", transient=False)
            return ApplyResult(ok=True, new_version="", detail=f"{pf}: VFs removed, boot unit deleted")
        body = setup_script(spec)
        cmd = f"bash -c {q(body)} 2>&1 && echo @@SET"
        if spec.get("persist"):
            cmd += (f" && printf '%s' {q('#!/bin/bash' + chr(10) + body)} > {q(script)} && chmod 755 {q(script)}"
                    f" && printf '%s' {q(_unit(spec))} > {q(unit)} && systemctl daemon-reload"
                    f" && systemctl enable {q(unit_name(pf))} >/dev/null 2>&1 && echo @@PERSIST")
        else:
            cmd += (f"; systemctl disable {q(unit_name(pf))} >/dev/null 2>&1; rm -f {q(unit)} {q(script)}; "
                    "systemctl daemon-reload")
        out = self.run(cmd, timeout=120)
        if "@@SET" not in out or (spec.get("persist") and "@@PERSIST" not in out):
            raise ApplyFailed(ref, f"{pf}: setting up the VFs failed: {out.strip()[-400:]}", transient=False)
        now = self.read(ref)
        want = self.normalize(KIND, spec)
        if now is None or canonical(now.spec) != canonical(want):
            raise ApplyFailed(ref, f"{pf}: after the setup the VFs read back as {now.spec if now else 'absent'}, "
                                   f"not as planned", transient=False)
        return ApplyResult(ok=True, new_version=now.version,
                           detail=f"{pf}: {len(spec['vfs'])} VF(s) {now.status.get('vf_pcis')} as planned"
                                  + (", recreated at every boot" if spec.get("persist") else ""))


def persist_only(pf: str, run) -> str:
    """Make the PF's LIVE VFs boot-persistent (script + unit) without touching them now: setting a VF's MAC through
    the PF resets that VF, which a running DPDK DU would feel. Written only when the unit does not already hold this
    exact spec. Returns what was done."""
    q = shlex.quote
    ad = HostAdapter("local/host", run=run)
    h = ad.probe(pf)
    if not h or not h.get("vfs"):
        return f"{pf}: no VFs — nothing to persist"
    live = ad._spec_of(pf, h)
    spec = {**live, "persist": True}
    if h.get("unit") and h["unit"][1] == spec_digest(spec) and h["unit"][0] == "enabled":
        return f"{pf}: boot unit already holds the live VFs"
    body = setup_script(spec)
    unit, script = f"{UNIT_DIR}/{unit_name(pf)}", f"{SCRIPT_DIR}/{TAG}-vfs-{pf}.sh"
    out = run(f"printf '%s' {q('#!/bin/bash' + chr(10) + body)} > {q(script)} && chmod 755 {q(script)}"
              f" && printf '%s' {q(_unit(spec))} > {q(unit)} && systemctl daemon-reload"
              f" && systemctl enable {q(unit_name(pf))} >/dev/null 2>&1 && echo @@OK")
    if "@@OK" not in (out or ""):
        return f"{pf}: could not write the boot unit ({(out or '').strip()[-160:]})"
    return f"{pf}: boot unit now recreates the live VFs ({', '.join(str(v.get('mac')) for v in live['vfs'])})"
