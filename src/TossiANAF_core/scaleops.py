# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
scaleops.py — the deterministic NF SCALE/DEPLOY operator (the "tested tool" the LLM invokes).

The research + the two-UPF datapath saga taught the rule: the LLM must NOT hand-type the precise,
correctness-critical mechanics of a scale-out (distinct IPs, NET_ADMIN, dedicated CPU core, SMF
wiring). It expresses the INTENT; this module does the mechanics deterministically, verifies against
live 3GPP state, and ROLLS BACK on failure. Exposed as the infra-agent primitive `scale-nf`
(infra-privileged: helm + cross-namespace + host), so a domain agent hands the goal to infra over
A2A-T and infra invokes this — no free-form command composition.

It encodes exactly the fixes proven on server three (see Aditya/two-upfs-pfcp-problem.md):
  * a 2nd UPF is a SEPARATE helm release in its OWN namespace (chart hardcodes resource names)
  * DISTINCT N3/N4 IPs + UE pool (derived from what's free), cpiface.hostname stays 'upf'
  * bessd needs privileged/NET_ADMIN (af_packet promiscuous) or the pipeline never builds
  * DEDICATED CPU core via an up4.bess override (two BESS busy-poll workers can't share a core)
  * SMF is wired by adding a network-slice -> the new UPF in the simapp configmap
  * VERIFY the PFCP association actually forms; ROLL BACK (uninstall + unwire) if it doesn't

Everything runs through node_tools.node_exec (host shell: helm + rke2 kubectl) — the same privileged
path the infra agent already uses; no new access surface. Idempotent and dry-run aware.
"""
from __future__ import annotations

import json
import os
import re

from TossiANAF_core import config, node_tools
from TossiANAF_core.model import ActionResult
from TossiANAF_core.names import CORE, NS, TAG

# --- environment knobs (overridable; defaults match the aether-5gc core on three) --------------- #
# the bess-upf chart a new UPF is installed from: the site's own (the folder of the chart its core's UPF came from);
# nothing is assumed about the server, so a scale-out without it is refused before anything is changed
CHART = os.getenv("TOSSIANAF_UPF_CHART", "")
CORE_NS = os.getenv("TOSSIANAF_CORE_NS", "aether-5gc")
KC = node_tools.KUBECTL_SH                   # the host's kubectl / helm, found when the command runs (any distro)
HELM = node_tools.HELM_SH


OBSERVER_SA = os.getenv("TOSSIANAF_UPF_OBSERVER_SA", f"{NS}:{CORE}-agent")   # the UPF agent's service account


def _inventory(op: str, plan: dict) -> None:
    """Tell the master at once (the next inventory list would, a minute later): it assigns the new UPF to the
    agent that owns UPFs, journals the change, and relates later faults to it."""
    try:
        from TossiANAF_core import actgate, psop_driver
        psop_driver.call(actgate.MASTER_AGENT, "inventory-event",
                         {"op": op, "kind": "upf", "namespace": plan["ns"], "name": plan["release"],
                          "release": plan["release"], "by": "infra-agent"}, timeout_s=10)
    except Exception:  # noqa: BLE001
        pass


def _sh(cmd: str) -> str:
    """Run a command on the host (helm/kubectl) via the infra agent's nsenter path."""
    return node_tools.node_exec(cmd, timeout=120)


def _existing_upf_releases() -> list[dict]:
    """Every UPF cluster-wide: [{name, namespace}] (the primary + any scaled-out), found by what runs — the
    bess-upf statefulset (label app=upf) and the helm release that owns it. Found by chart name before, which
    missed a primary deployed inside the sd-core umbrella release (chart sd-core, UPF under omec-user-plane)."""
    out = _sh(f"{KC} get statefulset -A -l app=upf -o json 2>/dev/null")
    try:
        items = json.loads(out).get("items") or []
    except Exception:  # noqa: BLE001
        return []
    ups = []
    for it in items:
        md = it.get("metadata") or {}
        ups.append({"name": (md.get("annotations") or {}).get("meta.helm.sh/release-name") or md.get("name", "upf"),
                    "namespace": md.get("namespace", "")})
    return ups


def _base_values_cmd(primary: dict) -> str:
    """Host command that writes the primary UPF's helm values as a bess-upf values file: the release's own
    values, or its omec-user-plane subtree when the UPF is part of the sd-core umbrella chart."""
    py = ("import json,sys; d=json.load(sys.stdin); d=d.get('omec-user-plane',d); d.pop('enable',None); "
          "print(json.dumps(d))")
    return (f"{HELM} -n {primary['namespace']} get values {primary['name']} --all -o json 2>/dev/null "
            f"| python3 -c \"{py}\" > /tmp/upf_base_values.yaml")


def _images_of(ns: str) -> dict[str, dict[str, str]]:
    """What the UPF of namespace `ns` RUNS: {"containers"|"initContainers": {name: image}} from its StatefulSet."""
    try:
        items = json.loads(_sh(f"{KC} -n {ns} get statefulset -l app=upf -o json 2>/dev/null") or "{}").get("items") or []
    except ValueError:
        return {}
    spec = ((items[0].get("spec") or {}).get("template") or {}).get("spec") or {} if items else {}
    return {k: {c["name"]: c.get("image") for c in spec.get(k) or [] if c.get("image")}
            for k in ("containers", "initContainers")}


def _same_images(primary_ns: str, ns: str) -> str:
    """Give the new UPF exactly the images the primary runs, container by container. The chart's own defaults are NOT
    the primary's (live 2026-10-15: upf2 got pfcp-agent upf-pfcp:rel-2.4.1 while the primary runs upf-pfcpiface:
    rel-2.2.0; that build's link to bessd went idle after 30 min without sessions and it refused every association
    with 'datapath down')."""
    want, have = _images_of(primary_ns), _images_of(ns)
    patch = {k: [{"name": n, "image": img} for n, img in (want.get(k) or {}).items()
                 if n in (have.get(k) or {}) and have[k][n] != img] for k in ("containers", "initContainers")}
    patch = {k: v for k, v in patch.items() if v}
    if not patch:
        return "images: same as the primary UPF"
    body = json.dumps({"spec": {"template": {"spec": patch}}})
    _sh(f"{KC} -n {ns} patch statefulset upf --type=strategic -p '{body}' 2>&1")
    return "images set to the primary UPF's: " + ", ".join(
        f"{x['name']} {have[k][x['name']]} -> {x['image']}" for k, v in patch.items() for x in v)


def _read_timeout(ns: str) -> int | None:
    """The PFCP read timeout the UPF of namespace `ns` is configured with (its ConfigMap upf), None = the default. A UPF
    deletes every session of a PFCP connection quiet that long (2026-10-16: raised on the primary from the default 15 s
    — a scaled-out UPF must not bring the 15 s back)."""
    out = _sh(f"{KC} -n {ns} get cm upf -o jsonpath='{{.data.upf\\.jsonc}}' 2>/dev/null")
    m = re.search(r'"read_timeout"\s*:\s*(\d+)', out or "")
    return int(m.group(1)) if m else None


def _sts(ns: str) -> dict:
    try:
        items = json.loads(_sh(f"{KC} -n {ns} get statefulset -l app=upf -o json 2>/dev/null") or "{}").get("items") or []
    except ValueError:
        return {}
    return items[0] if items else {}


def _cm_mounts(sts: dict, container: str = "bessd") -> tuple[dict[str, dict], str | None, int | None]:
    """The container's mounts of single keys of ConfigMap upf (subPath), by mount path; that ConfigMap's volume name;
    the container's index."""
    spec = ((sts.get("spec") or {}).get("template") or {}).get("spec") or {}
    vol = next((v["name"] for v in spec.get("volumes") or [] if (v.get("configMap") or {}).get("name") == "upf"), None)
    ci = next((i for i, c in enumerate(spec.get("containers") or []) if c.get("name") == container), None)
    mounts = {m["mountPath"]: m for m in (spec["containers"][ci].get("volumeMounts") or [] if ci is not None else [])
              if m.get("name") == vol and m.get("subPath")}
    return mounts, vol, ci


def _same_mounts(primary_ns: str, ns: str) -> str:
    """Give the new UPF's bessd the primary's LIVE configuration mounts, not only its helm values. The primary mounts
    the ConfigMap's upf.jsonc over the image's file (an operator fix applied outside the chart); a UPF installed from
    the chart does not, and its up4.bess builds the pipeline from the image's defaults (live 2026-10-16: upf2 ran with
    gtppsc, ue-ip-alloc, notify, hwcksum and measure-flow OFF for 16 h)."""
    want, _, _ = _cm_mounts(_sts(primary_ns))
    have, vol, ci = _cm_mounts(_sts(ns))
    if vol is None or ci is None:
        return f"config mounts: the new UPF in {ns} has no ConfigMap-upf volume or no bessd container — not copied"
    ops = [{"op": "add", "path": f"/spec/template/spec/containers/{ci}/volumeMounts/-",
            "value": {"name": vol, "mountPath": path, "subPath": m["subPath"]}}
           for path, m in sorted(want.items()) if path not in have]
    if not ops:
        return "config mounts: same as the primary UPF"
    _sh(f"{KC} -n {ns} patch statefulset upf --type=json -p '{json.dumps(ops)}' 2>&1")
    return "config mounts copied from the primary UPF: " + ", ".join(o["value"]["mountPath"] for o in ops)


def _config_parity(ns: str) -> str:
    """'' when the UPF's datapath is built from its CONFIGURED upf.jsonc, else why not (the file bessd's up4.bess reads
    differs from the ConfigMap's)."""
    out = _sh(f"{KC} -n {ns} exec upf-0 -c bessd -- sh -c 'cmp -s /opt/bess/bessctl/conf/upf.jsonc "
              f"/etc/bess/conf/upf.jsonc && echo @@SAME || echo @@DIFF' 2>&1")
    if "@@SAME" in out:
        return ""
    return ("its datapath is built from the image's /opt/bess/bessctl/conf/upf.jsonc, not the configured "
            "/etc/bess/conf/upf.jsonc" if "@@DIFF" in out else f"could not compare its config files: {out.strip()[-120:]}")


_RULES = re.compile(r"pdrLookup::\w+\([^)]*?(\d+) rules")
_DROP = re.compile(r"^(\S+)\s.*?(?:read timeout for connection|shutdown complete for|removed connection to)", re.M)


def _n4_state(rel: dict) -> dict:
    """An existing UPF's N4 view for the harm check: its PDR rule count (one per live session direction)."""
    out = _sh(f"{KC} -n {rel['namespace']} exec upf-0 -c bessd -- bessctl show module pdrLookup 2>/dev/null")
    m = _RULES.search(out or "")
    return {"rules": int(m.group(1)) if m else None}


def _disturbed(existing: list[dict], before: dict, since: float) -> list[str]:
    """Did wiring the SMF disturb an EXISTING UPF? Its pfcp-agent dropping its PFCP connection after `since` deletes
    every session of that connection (its store is per connection; the SMF is not told). Measured from that UPF's own
    log and its PDR rule count before and after — the SMF re-provisions EVERY UPF when its slices change (live
    2026-10-15: no message reached the primary for its 15 s read timeout; it deleted the sessions of both UEs)."""
    import time
    out = []
    for rel in existing:
        log = _sh(f"{KC} -n {rel['namespace']} logs upf-0 -c pfcp-agent --since={int(time.time() - since) + 5}s 2>/dev/null")
        drops = _DROP.findall(log or "")
        after = _n4_state(rel).get("rules")
        was = (before.get(rel["namespace"]) or {}).get("rules")
        if drops or (was and after is not None and after < was):
            out.append(f"{rel['name']} ({rel['namespace']})"
                       + (f" dropped its PFCP connection at {drops[0][11:19]} and deleted the sessions on it" if drops else "")
                       + (f" (pdrLookup rules {was} -> {after})" if was is not None and after is not None else ""))
    return out


def _cores_in_use() -> set[int]:
    """CPU cores already pinned by existing UPF BESS workers (so we never double-book one)."""
    cores: set[int] = set()
    for rel in _existing_upf_releases():
        out = _sh(f"{KC} -n {rel['namespace']} exec upf-0 -c bessd -- bessctl show worker 2>/dev/null")
        for m in re.finditer(r"RUNNING\s+(\d+)", out):
            cores.add(int(m.group(1)))
    return cores


def _plan_next(index: int, used_cores: set[int]) -> dict:
    """Derive the DISTINCT identity for the Nth UPF (deterministic, no collisions). Core is
    index-based (primary upf-0=16, upf2=17, upf3=18 …) — robust even if live core-detection is
    incomplete; only if that base core is somehow taken do we fall to the next free one."""
    base = 16 + (index - 1)
    free_core = base if base not in used_cores else next(
        (c for c in range(17, 40) if c not in used_cores and c != base), base)
    return {
        "ns": f"aether-upf{index}", "release": f"upf{index}",
        "access_ip": f"192.168.252.{2 + index}/24",   # upf-0=252.3 -> upf2=252.4, upf3=252.5 ...
        "core_ip":   f"192.168.250.{2 + index}/24",
        "ue_pool":   f"192.168.10{index}.0/24",        # upf2 -> 192.168.102.0/24
        "sd":        f"1122{index:02d}",
        "core":      free_core,
    }


def _verify_pfcp(ns: str, tries: int = 30) -> bool:
    """Ground-truth verify: did the SMF actually associate with the new UPF? Polls the new pod's
    pfcp-agent. Window must cover pod startup + pipeline build + the simapp->webconsole->SMF
    re-provision + the association exchange, which can take 1-2 min — hence ~180s, not seconds."""
    import time
    for _ in range(tries):
        time.sleep(6)
        out = _sh(f"{KC} -n {ns} logs upf-0 -c pfcp-agent --since=200s 2>/dev/null")
        if "association setup done" in out:
            return True
    return False


def _rollback(plan: dict) -> None:
    config.log("SCALEOPS", f"rollback: uninstalling {plan['release']} + unwiring SMF")
    _sh(f"{HELM} uninstall {plan['release']} -n {plan['ns']} 2>/dev/null")
    _sh(f"{KC} delete ns {plan['ns']} --wait=false 2>/dev/null")
    _wire_smf(plan, remove=True)
    config.log("SCALEOPS", _unwire_webconsole(plan["release"]))


# --- the webconsole: where the SMF really takes its slices from ---------------------------------- #
# simapp only ADDS / updates slices in the webconsole; removing one from simapp's configmap leaves it there, and the
# webconsole keeps pushing it to the SMF — which kept looking up the removed UPF every few seconds (live 2026-09-29:
# 'slice-upf2' and 'dg-upf2' still in the webconsole hours after the scale-in "removed" upf2). A scale-in deletes both.
_SCALE_LOCK = __import__("threading").Lock()        # a scale op in flight: the leftover sweep keeps out of its way


def _webui() -> str:
    ip = _sh(f"{KC} -n {CORE_NS} get svc webui -o jsonpath='{{.spec.clusterIP}}' 2>/dev/null").strip().strip("'")
    return f"http://{ip}:5000/config/v1" if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip) else ""


def _webconsole_names(kind: str) -> list[str] | None:
    """The names the webconsole holds of one kind (network-slice / device-group); None = could not read them."""
    base = _webui()
    if not base:
        return None
    try:
        names = json.loads(_sh(f"curl -s -m 8 {base}/{kind}") or "null")
    except ValueError:
        return None
    return [str(n) for n in names] if isinstance(names, list) else None


def _unwire_webconsole(release: str) -> str:
    base = _webui()
    if not base:
        return f"webconsole unreachable: slice-{release} / dg-{release} not deleted there"
    out = []
    for kind, name in (("network-slice", f"slice-{release}"), ("device-group", f"dg-{release}")):   # slice first
        code = _sh(f"curl -s -m 8 -o /dev/null -w '%{{http_code}}' -X DELETE {base}/{kind}/{name}").strip()
        out.append(f"webconsole {kind} {name} deleted (HTTP {code})")
    return "; ".join(out)


def leftover_upf_slices() -> list[str]:
    """Releases (upf2, upf3, ...) whose slice is still in the webconsole though no such UPF runs any more."""
    slices = _webconsole_names("network-slice")
    if not slices:
        return []
    live = {r["name"] for r in _existing_upf_releases()}
    return [s[len("slice-"):] for s in slices if re.match(r"^slice-upf\d+$", s) and s[len("slice-"):] not in live]


def finish_scale_in(dry_run: bool = False) -> ActionResult:
    """Finish a scale-in that left its UPF's slice behind: delete it (and its device group) where the SMF reads it,
    then make sure the SMF has let go of that UPF. Only what OUR scale-out created (slice-upfN / dg-upfN, whose UPF is
    gone) is touched; nothing else in the core's config."""
    if not _SCALE_LOCK.acquire(blocking=False):
        return ActionResult(True, "a scale operation is running — the sweep waits for it", dry_run)
    try:
        left = leftover_upf_slices()
        if not left:
            return ActionResult(True, "no UPF slice left over", dry_run)
        if dry_run:
            return ActionResult(True, f"[dry-run] would delete the leftover slices {['slice-' + r for r in left]}", True)
        done = []
        for rel in left:
            plan = {"ns": f"aether-{rel}", "release": rel, "sd": "", "ue_pool": "", "core": 0}
            if f"slice-{rel}" in _sh(f"{KC} -n {CORE_NS} get cm simapp -o jsonpath='{{.data.simapp\\.yaml}}' 2>/dev/null"):
                _wire_smf(plan, remove=True)                 # simapp still has it too: take it out there as well
            done.append(_unwire_webconsole(rel))
        import time as _t
        _t.sleep(45)                                         # the webconsole pushes to the SMF; its heartbeat is 10 s
        still = [r for r in left if smf_still_uses(f"aether-{r}")]
        if still:
            # the SMF keeps a UPF it knew until it reloads: one restart, now that the config no longer has it
            _sh(f"{KC} -n {CORE_NS} rollout restart deploy/smf 2>/dev/null")
            _sh(f"{KC} -n {CORE_NS} rollout status deploy/smf --timeout=120s 2>/dev/null")
            _t.sleep(60)                                     # the new SMF re-syncs the upf-adapter: judge only after
            still = [r for r in still if smf_still_uses(f"aether-{r}", window_s=30)]
            done.append(f"the SMF still used {left} after the config change: restarted it once")
        ok = not still
        return ActionResult(ok, ("finished the scale-in: " if ok else "scale-in NOT finished: ") + " | ".join(done)
                            + (f" — the SMF STILL talks to {still}" if still else " — the SMF no longer uses them"))
    finally:
        _SCALE_LOCK.release()


def _wire_smf(plan: dict, remove: bool = False) -> str:
    """Add (or remove) a network-slice -> this UPF in the simapp configmap, then restart simapp so the
    SMF learns/forgets the UPF. Uses a small python transform on the live configmap (no hand-editing)."""
    verb = "remove" if remove else "add"
    py = (
        "import json,yaml,copy,sys\n"
        f"ns={plan['ns']!r}; rel={plan['release']!r}; sd={plan['sd']!r}; pool={plan['ue_pool']!r}\n"
        "cm=json.load(sys.stdin); d=yaml.safe_load(cm['data']['simapp.yaml']); c=d['configuration']\n"
        f"remove={remove!r}\n"
        "sl_name='slice-'+rel; dg_name='dg-'+rel\n"
        "if remove:\n"
        "  c['network-slices']=[s for s in c['network-slices'] if s.get('name')!=sl_name]\n"
        "  c['device-groups']=[g for g in c['device-groups'] if g.get('name')!=dg_name]\n"
        "else:\n"
        "  dg=copy.deepcopy(c['device-groups'][0]); dg['name']=dg_name\n"
        "  dg['imsis']=['0010101000075%02d'%(90+i) for i in range(2)]; dg['msisdns']=['msisdn-90000075%02d'%90]\n"
        "  [ipd.__setitem__('ue-ip-pool',pool) for ipd in dg.get('ip-domains',[]) if ipd.get('dnn')=='internet']\n"
        "  sl=copy.deepcopy(c['network-slices'][0]); sl['name']=sl_name; sl['site-device-group']=[dg_name]\n"
        "  sl['site-info']['upf']={'upf-name':'upf.%s.svc.cluster.local'%ns,'upf-port':8805}\n"
        "  sl['slice-id']={'sd':sd,'sst':1}\n"
        "  if not any(g.get('name')==dg_name for g in c['device-groups']): c['device-groups'].append(dg)\n"
        "  if not any(s.get('name')==sl_name for s in c['network-slices']): c['network-slices'].append(sl)\n"
        "cm['data']['simapp.yaml']=yaml.safe_dump(d,default_flow_style=False,sort_keys=False)\n"
        "[cm['metadata'].pop(k,None) for k in ['resourceVersion','uid','creationTimestamp','managedFields']]\n"
        "cm.pop('status',None); print(json.dumps(cm))\n")
    _sh(f"{KC} -n {CORE_NS} get cm simapp -o json | python3 -c \"{py}\" > /tmp/simapp_scale.json")
    r = _sh(f"{KC} apply -f /tmp/simapp_scale.json 2>&1")
    _sh(f"{KC} -n {CORE_NS} rollout restart deploy/simapp 2>/dev/null")
    return f"simapp {verb} slice-{plan['release']}: {r[-80:]}"


def dry_run_steps(plan: dict, used: set) -> str:
    """What a scale-out WOULD do, step by step with its real values, and what it does NOT do — the parts a phone
    needs before it can use the new slice. A question ("can we add another slice?") is answered from this, so it
    must be the whole procedure, not a one-liner."""
    n6 = str(plan["core_ip"]).split("/")[0]
    return (f"[dry-run] scale-out of one UPF ({plan['release']}) would, in order: "
            f"1) take the primary UPF's helm values as the base; "
            f"2) give the new BESS its own CPU core {plan['core']} (cores in use now: {sorted(used)}) via an up4.bess "
            f"override; "
            f"3) create namespace {plan['ns']} (+ the UPF agent's read-only role there) and install helm release "
            f"{plan['release']}: N3 {plan['access_ip']}, N6 {plan['core_ip']}, UE pool {plan['ue_pool']}, privileged "
            f"with NET_ADMIN; "
            f"4) recreate its upf-0 pod with the override mounted; "
            f"5) add network slice slice-{plan['release']} (SST 1, SD {plan['sd']}) pointing at upf.{plan['ns']}, and "
            f"device group dg-{plan['release']} (UE pool {plan['ue_pool']}, placeholder IMSIs 001010100007590/91) to "
            f"simapp, then restart simapp so the webconsole pushes the slice to the SMF; "
            f"6) verify the SMF's PFCP association with the new UPF (about 3 min) — if it does not form, everything "
            f"is rolled back — and check that the UPFs already serving kept their sessions. "
            f"SIDE EFFECT (measured on the core 2026-10-15): the SMF re-provisions EVERY UPF when its slices change; an "
            f"existing UPF that hears nothing from it for its PFCP read timeout drops the connection and deletes its "
            f"sessions — the UEs attached then lose data until their sessions are established again (TossiANAF detects "
            f"each one). New UPFs run the primary's exact images and configuration mounts, and are kept only when their datapath "
            f"is built from the configured upf.jsonc. "
            f"NOT part of this action — needed before a phone can use the new slice: "
            f"(a) the gNB must advertise S-NSSAI SST 1 / SD {plan['sd']} in its cell configuration; "
            f"(b) the phones' SIMs must be in device group dg-{plan['release']} (it starts with placeholder IMSIs) and "
            f"request that slice; "
            f"(c) the host must route {plan['ue_pool']} back via the new UPF's N6 {n6}, NAT it to the internet and "
            f"clamp its TCP MSS, like the primary pool.")


def scale_out_upf(dry_run: bool = False) -> ActionResult:
    with _SCALE_LOCK:                               # the leftover sweep never runs in the middle of a scale-out
        return _scale_out_upf(dry_run)


def _scale_out_upf(dry_run: bool = False) -> ActionResult:
    """Deploy ONE additional UPF, correctly and verifiably. Discover -> derive distinct identity ->
    deploy (privileged + dedicated core) -> wire SMF -> verify PFCP -> rollback on failure."""
    if not CHART or not os.path.isdir(CHART):
        return ActionResult(False, "scale-out needs the bess-upf chart this site's UPF was installed from: set "
                                   "TOSSIANAF_UPF_CHART to its folder (" + (f"{CHART!r} is not one" if CHART else "not set")
                            + ") — nothing was changed", dry_run)
    existing = _existing_upf_releases()
    index = len(existing) + 1                      # upf-0 is #1 -> next is upf2 (#2)
    if index < 2:
        return ActionResult(False, "no primary UPF found to scale from", dry_run)
    used = _cores_in_use()
    plan = _plan_next(index, used)
    config.log("SCALEOPS", f"scale-out #{index}: ns={plan['ns']} ips={plan['access_ip']}/{plan['core_ip']} "
                           f"pool={plan['ue_pool']} core={plan['core']} (cores in use: {sorted(used)})")
    if dry_run:
        return ActionResult(True, dry_run_steps(plan, used), True)

    # 1) primary's helm values as the base
    primary = next((r for r in existing if r["namespace"] == CORE_NS), existing[0])
    _sh(_base_values_cmd(primary))
    # 2) patched up4.bess that keeps only cores >= this UPF's dedicated core, so sorted()[0] == it
    up4_patch = (f"{KC} -n {CORE_NS} exec upf-0 -c bessd -- cat /opt/bess/bessctl/conf/up4.bess "
                 f"> /tmp/up4_{index}.bess && python3 - <<'PY'\n"
                 f"s=open('/tmp/up4_{index}.bess').read(); n='cores = get_process_affinity()'\n"
                 f"p=n+'\\ncores = sorted([c for c in cores if c >= {plan['core']}]) or sorted(cores)  # TossiANAF dedicate core'\n"
                 f"open('/tmp/up4_{index}.bess','w').write(s.replace(n,p,1) if 'TossiANAF dedicate' not in s else s)\nPY")
    _sh(up4_patch)
    # 3) namespace (+ the UPF agent may watch it: a read-only role bound in this namespace only) + up4 override
    _sh(f"{KC} create namespace {plan['ns']} 2>/dev/null; "
        f"{KC} -n {plan['ns']} create rolebinding {TAG}-upf-observer --clusterrole={TAG}-upf-observer "
        f"--serviceaccount={OBSERVER_SA} 2>/dev/null; "
        f"{KC} -n {plan['ns']} create configmap up4-override --from-file=up4.bess=/tmp/up4_{index}.bess 2>/dev/null")
    rt = _read_timeout(primary["namespace"])      # the primary's LIVE PFCP read timeout, not the chart's 15 s
    override = (f"config:\\n  upf:\\n    name: {plan['release']}\\n    privileged: true\\n"
                f"    access: {{ip: {plan['access_ip']}}}\\n    core: {{ip: {plan['core_ip']}}}\\n"
                f"    cfgFiles:\\n      upf.jsonc:\\n        cpiface: {{hostname: upf, ue_ip_pool: {plan['ue_pool']}}}\\n"
                + (f"        read_timeout: {rt}\\n" if rt else ""))
    _sh(f"printf '{override}' > /tmp/override_{index}.yaml")
    inst = _sh(f"{HELM} install {plan['release']} {CHART} -n {plan['ns']} "
               f"-f /tmp/upf_base_values.yaml -f /tmp/override_{index}.yaml 2>&1 | tail -2")
    # 4) mount the up4 override + ensure NET_ADMIN, then recreate the pod
    _sh(f"{KC} -n {plan['ns']} patch statefulset upf --type=json -p "
        f"'[{{\"op\":\"add\",\"path\":\"/spec/template/spec/volumes/-\",\"value\":"
        f"{{\"name\":\"up4-override\",\"configMap\":{{\"name\":\"up4-override\"}}}}}}]' 2>/dev/null")
    _sh(f"{KC} -n {plan['ns']} patch statefulset upf --type=strategic -p "
        f"'{{\"spec\":{{\"template\":{{\"spec\":{{\"containers\":[{{\"name\":\"bessd\","
        f"\"securityContext\":{{\"privileged\":true,\"capabilities\":{{\"add\":[\"IPC_LOCK\",\"SYS_NICE\",\"NET_ADMIN\",\"NET_RAW\"]}}}},"
        f"\"volumeMounts\":[{{\"name\":\"up4-override\",\"mountPath\":\"/opt/bess/bessctl/conf/up4.bess\",\"subPath\":\"up4.bess\"}}]}}]}}}}}}}}' 2>/dev/null")
    config.log("SCALEOPS", _same_images(primary["namespace"], plan["ns"]))     # the primary's software, not the chart's
    config.log("SCALEOPS", _same_mounts(primary["namespace"], plan["ns"]))     # ... and its live config mounts
    _sh(f"{KC} -n {plan['ns']} delete pod upf-0 --grace-period=0 --force 2>/dev/null")
    # 5) wire the SMF to the new UPF — measuring what that does to the UPFs already serving
    import time
    before, t_wire = {r["namespace"]: _n4_state(r) for r in existing}, time.time()
    smf = _wire_smf(plan)
    config.log("SCALEOPS", smf)
    # 6) VERIFY the PFCP association actually formed; roll back if not
    if _verify_pfcp(plan["ns"]):
        config.log("SCALEOPS", f"VERIFIED: {plan['release']} PFCP-associated on core {plan['core']}")
        wrong = _config_parity(plan["ns"])
        if wrong:                                   # associated, but would mis-forward: not a working UPF
            _rollback(plan)
            return ActionResult(False, f"scale-out {plan['release']} FAILED: PFCP associated, but {wrong} — a UPF that "
                                       f"would drop the UEs' traffic; rolled back (core clean)")
        _inventory("add", plan)
        harm = _disturbed(existing, before, t_wire)
        if harm:
            config.log("SCALEOPS", f"the SMF re-provisioning disturbed {harm}")
        return ActionResult(True, f"scaled out {plan['release']} in {plan['ns']} (core {plan['core']}, "
                                  f"{plan['access_ip']}/{plan['core_ip']}) — PFCP association VERIFIED"
                            + (f". BUT wiring the SMF disturbed the UPF(s) already serving: {'; '.join(harm)} — the "
                               f"UEs attached then keep their address and have no data until their sessions are "
                               f"established again" if harm else
                               ". The UPFs already serving kept their PFCP connection and sessions"))
    _rollback(plan)
    return ActionResult(False, f"scale-out {plan['release']} FAILED PFCP verification — rolled back "
                               f"(core clean). helm: {inst[-120:]}")


def smf_still_uses(ns: str, window_s: int = 60) -> bool:
    """Does the SMF — or the upf-adapter, its PFCP relay — still talk to the UPF of namespace `ns`? Both log that UPF
    by hostname, or by the hostname's raw bytes ('UPF[{[117 112 102 46 ...'). A UPF removed from the config stays in
    their memory until they reload it (live 2026-09-29: heartbeats to the removed upf2 every 10 s through the
    upf-adapter; it let go once the restarted SMF re-synced it)."""
    host = f"upf.{ns}"
    as_bytes = " ".join(str(b) for b in host.encode())
    out = "".join(_sh(f"{KC} -n {CORE_NS} logs deploy/{d} --since={int(window_s)}s 2>/dev/null")
                  for d in ("smf", "upf-adapter"))
    return host in out or as_bytes in out


def revert_last_upf(dry_run: bool = False) -> ActionResult:
    """Scale IN: remove the most-recently-added UPF (highest index) + unwire it from the SMF."""
    extra = sorted((r for r in _existing_upf_releases() if r["namespace"] != CORE_NS),
                   key=lambda r: r["name"])
    if not extra:                                    # nothing runs any more — but a slice may still be left behind
        left = finish_scale_in(dry_run)
        return ActionResult(left.ok, f"no scaled-out UPF runs (only the primary); {left.detail}", dry_run)
    tgt = extra[-1]
    plan = {"ns": tgt["namespace"], "release": tgt["name"], "sd": "", "ue_pool": "", "core": 0}
    if dry_run:
        return ActionResult(True, f"[dry-run] would remove {tgt['name']} in {tgt['namespace']} + unwire SMF", True)
    with _SCALE_LOCK:
        _rollback(plan)
        _inventory("remove", plan)
    import time as _t
    _t.sleep(45)                                     # the SMF's heartbeat period is 10 s: a minute of log is enough
    if smf_still_uses(tgt["namespace"]):
        return ActionResult(False, f"removed {tgt['name']} (helm release, namespace) and unwired its SMF slice, but the "
                                   f"SMF STILL talks to upf.{tgt['namespace']} (heartbeats in its log): it keeps a UPF "
                                   f"it knew until it reloads — the SMF must drop it before this is done")
    return ActionResult(True, f"reverted: removed {tgt['name']} + unwired its SMF slice; the SMF no longer talks to it")


# --- the primitive the LLM invokes (infra-agent extra_primitive) -------------------------------- #
def scale_nf(a: dict, authz: bool, dry: bool) -> ActionResult:
    """scale-nf — deterministic, verified NF scale. Accepts EITHER typed args
    {"nf","action","count"} OR a structured A2A-T Task-T via {"task_prompt": <text>}, which is
    validated against the slot schema (first-class A2A-T) and extracted to typed slots; a missing
    slot yields a Negotiation-T INPUT_REQUIRED instead of a guess."""
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    if a.get("target") is None and not a.get("action") and not a.get("task_prompt"):
        return ActionResult(False, "scale-nf: say the total wanted (target) or the direction (action out/in) — "
                                   "never guessed", dry)
    if a.get("target") is not None:                 # "scale the UPF to N": N is the TOTAL, not how many to add
        try:
            want = int(a["target"])
        except (TypeError, ValueError):
            return ActionResult(False, f"scale-nf: target must be a whole number, got {a.get('target')!r}", dry)
        if want < 1:
            return ActionResult(False, "scale-nf: target must be at least 1 (the primary UPF stays)", dry)
        have = len(_existing_upf_releases())
        if have == 0:
            return ActionResult(False, "scale-nf: no UPF found running — nothing to scale from", dry)
        if want == have:
            return ActionResult(True, f"already {have} UPF(s) running — nothing to do", dry, noop=not dry)
        a = {"nf": a.get("nf") or "upf", "action": "out" if want > have else "in", "count": abs(want - have)}
        config.log("SCALEOPS", f"target {want} UPF(s), {have} running -> scale {a['action']} by {a['count']}")
    count = 1
    from TossiANAF_core import taskt
    # FIRST-CLASS A2A-T: normalize EVERY scale request into a structured, slot-validated Task-T —
    # whether it arrived as a real cross-agent Task-T ({"task_prompt": ...}) or as an in-agent ReAct
    # action ({"nf","action","count"}). This runs the same template + slot schema + validation +
    # Negotiation-T on both paths, so an under-specified request yields INPUT_REQUIRED, never a guess.
    tp = a.get("task_prompt")
    if not tp and taskt.available():
        tp = taskt.build_scale_taskt(a.get("nf") or "UPF", a.get("action"), a.get("count"))
    if tp:
        v = taskt.validate_scale_taskt(tp)
        if not v.get("ok"):
            neg = taskt.scale_negotiation_items(v.get("missing"))
            return ActionResult(False, f"[Task-T INPUT_REQUIRED] {neg['message']} "
                                       f"(reason: {v.get('reason')})", dry)
        s = v["slots"]
        a = {"nf": s.get("nf"), "action": s.get("action")}
        count = int(s.get("count") or 1)
        config.log("SCALEOPS", f"validated Task-T slots -> nf={a['nf']} action={a['action']} count={count}")
    else:
        # a2a-t SDK unavailable in this runtime — degrade to raw args (still NF-guarded below).
        count = int(a.get("count") or 1)
    nf = (a.get("nf") or "upf").lower()
    action = (a.get("action") or "out").lower()
    if nf != "upf":
        return ActionResult(False, f"scale-nf: NF '{nf}' not yet supported (only 'upf'); "
                                   f"do NOT improvise — extend scaleops.py first", dry)
    op = revert_last_upf if action in ("in", "down", "revert") else scale_out_upf
    last = ActionResult(False, "no-op", dry)
    done = 0
    for _ in range(max(1, count)):          # `count` instances, one verified step at a time
        last = op(dry)
        if not last.ok:
            break
        done += 1
    if done and not dry:                    # what puts it back: the opposite scale, as many as were done
        last.undo = {"action": "scale-nf", "args": {"nf": nf, "action": "out" if op is revert_last_upf else "in",
                                                    "count": done}}
    return last
