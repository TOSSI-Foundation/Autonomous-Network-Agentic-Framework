# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
infra_agent/domain.py — the TossiANAF INFRASTRUCTURE (resource-layer) agent.

Per the TM Forum AN reference architecture this is the resource-layer 'NMS' agent that sits BELOW
the namespace-scoped CP/UPF 'NE' agents. Those agents heal what's in their domain (the aether-5gc
namespace); when they conclude a fault is a NODE-layer problem (a wedged kubelet pod-worker, a stuck
containerd sandbox, node pressure) they DELEGATE it here over A2A-T with their evidence + RCA.

This agent then, using the same shared engines: (1) VERIFIES the delegated fault itself from live
node state (it never acts on hearsay), (2) INVESTIGATES the node (crictl / kubelet / journalctl) via
the ReAct loop, (3) applies TARGETED fixes autonomously (recreate one wedged pod), and (4) PROPOSES
node-WIDE actions (kubelet restart) for operator approval — because its blast radius is the whole
node. Governance is deliberately STRICTER here (set via the deployment env: L3 autonomy, higher
confidence floor, small blast-radius budget) and it is scoped to TossiANAF's namespaces only.
"""
from __future__ import annotations

import os
import re
import time

from TossiANAF_core import config, datapath, gnb_state, node_tools, pfcp, scaleops, target, toolbox, tools
from TossiANAF_core.model import ActionResult, Domain, FaultSignature, Kpi, Match, Runbook, Signals, Step, fact
from TossiANAF_core.names import CORE, CP_AGENT, TAG, UPF_AGENT

_ME = os.getenv("AGENT_NAME", "infra-agent")       # this instance: infra-agent, or infra-agent@<server> (§16)
# the stacks this instance executes for (§16: set by the fleet supervisor): the core's user plane is traced only by the
# executor on the core's own server; unset = everything (one cluster, the original deployment)
_SCOPE = (None if os.getenv("TOSSIANAF_INFRA_SCOPE") is None
          else {x.strip() for x in os.getenv("TOSSIANAF_INFRA_SCOPE", "").split(",") if x.strip()})


def _serves(stack: str) -> bool:
    return _SCOPE is None or stack in _SCOPE


# --- node primitives (the infra agent's actuation; the LLM composes them, the gateway gates them) - #
def _node(a, authz, dry):          # {"cmd": "<host command>"} — general node exec (nsenter to host)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    if dry:
        return ActionResult(True, f"[dry-run] node: {a.get('cmd', '')}", True)
    out = node_tools.node_exec(a.get("cmd", ""))
    return ActionResult("[node-exec-error]" not in out and "[stderr]" not in out, out)


def _restart_sandbox(a, authz, dry):   # {"ns","pod"} — targeted: force-recreate ONE wedged pod
    return node_tools.restart_sandbox(a.get("ns", "aether-5gc"), a.get("pod", ""),
                                      authorized=authz, dry_run=dry)


def _import_image(a, authz, dry):      # {"image"} — the node's Docker copy into the cluster runtime, pinned
    return node_tools.import_image(str(a.get("image") or "").strip(), authorized=authz, dry_run=dry)


def _image_presence(a, authz, dry):    # {"image"} — READ: where an image is on the node (runtime / Docker)
    h = node_tools.image_presence(str(a.get("image") or "").strip())
    if h.get("error"):
        return ActionResult(False, h["error"])
    yn = {True: "present", False: "ABSENT", None: "unknown"}
    return ActionResult(True, f"{h['image']}: cluster runtime {yn[h['in_runtime']]} ({h['runtime']}); node Docker "
                              f"store {yn[h['in_docker']]} ({h['docker']})")


def _restart_kubelet(a, authz, dry):   # {} — NODE-WIDE (requires approval via the gateway)
    return node_tools.restart_kubelet(authorized=authz, dry_run=dry)


# never through restart-host-service: the cluster has its own path (restore-known-good), remote access is how TossiANAF
# reaches the server at all, and the system's own plumbing is not a dependency's daemon
_HOST_SERVICE_NEVER = re.compile(r"^(rke2-server|rke2-agent|k3s|k3s-agent|snap\.microk8s\..*|kubelet|containerd|docker|"
                                 r"ssh|sshd|systemd-.*|dbus|NetworkManager|networking|wg-quick@.*|tailscaled)\.service$")


def _named_services() -> dict[str, str]:
    """{unit: the failing check that names it} — the services this server's own failing checks name now (a
    dependency's daemon, 'run by <unit>'): the only ones restart-host-service may touch."""
    _DEPS.clear()                                          # what the host has now, not a cycle-old view
    sv = _deps_survey()
    out: dict[str, str] = {}
    for i in sv.get("items") or []:
        if i.get("ok") is False and i.get("unit"):
            out.setdefault(i["unit"], f"{i['kind']}:{i['key']}")
    for f in sv.get("facts") or []:
        if f.get("status") == "fail":
            for u in re.findall(r"[A-Za-z0-9@._-]+\.service", str(f.get("evidence") or "")):
                out.setdefault(u, f["id"])
    return out


def _restart_host_service(a, authz, dry):   # {"unit": "<name>.service"} — ONE service a failing check names
    """A general primitive (the model decides when): restart one systemd service of this server, only one that a
    failing check of this server names, never the cluster service or remote access; verified running afterwards.
    Live 2026-10-22: ptp4l on three stayed 56 years behind its grandmaster (it steps only at start) and the infra
    agent had no typed action that could act on a host daemon — it could only ask the operator."""
    import shlex as _sh
    import time as _t
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    unit = str(a.get("unit") or "").strip()
    if unit and not unit.endswith(".service"):
        unit += ".service"
    if not re.fullmatch(r"[A-Za-z0-9@._-]{1,120}\.service", unit or ""):
        return ActionResult(False, f"REFUSED: '{a.get('unit')}' is not a service name", dry)
    if _HOST_SERVICE_NEVER.match(unit):
        return ActionResult(False, f"REFUSED: {unit} is not restarted this way (the cluster, remote access and the "
                                   "system's own services have their own path)", dry)
    named = _named_services()
    if unit not in named:
        return ActionResult(False, f"REFUSED: no failing check of this server names {unit} — the services they name: "
                                   f"{sorted(named) or 'none'}", dry)
    run = lambda c: node_tools.node_exec(c, timeout=40)                                 # noqa: E731
    q = _sh.quote(unit)
    if "LoadState=loaded" not in (run(f"systemctl show -p LoadState {q}") or ""):
        return ActionResult(False, f"{unit} does not exist on this server", dry)
    # the caller authorised this restart with the tool-gateway (authz=True) and reports its outcome: no second check
    if dry:
        return ActionResult(True, f"[dry-run] systemctl restart {unit} (named by {named[unit]})", True)
    before = (run(f"systemctl show -p MainPID --value {q}") or "").strip()
    run(f"systemctl restart --no-block {q}")
    state, pid = "", before
    for _ in range(10):                                   # the restart itself: a new main process, running
        _t.sleep(2)
        state = (run(f"systemctl is-active {q}") or "").strip()
        pid = (run(f"systemctl show -p MainPID --value {q}") or "").strip()
        if state in ("active", "activating") and pid not in ("", "0", before):
            break
    ok = state in ("active", "activating") and pid not in ("", "0", before)
    detail = (f"restarted {unit} (named by {named[unit]}): {state}, main pid {before} -> {pid}" if ok else
              f"{unit} did not come back after a restart: {state or 'unknown'}, main pid {before} -> {pid or '?'}")
    return ActionResult(ok, detail, dry)


# --- datapath fix primitives (host side of the user plane) ------------------ #
# Deterministic + idempotent (datapath.FIXERS re-derive the correct values live). Like every other action, the
# CALLER authorises it with the tool-gateway (authz=True) and reports its outcome and the portal entry — once. A
# second check here charged the blast-radius budget twice per fix (live 2026-11-18 05:25: the caller's allow took
# the 6th slot and this check denied the same fix-upf-gateway-neighbor). The fixer's invariant re-check verifies it.
def _gated_fix(name: str):
    def prim(a, authz, dry):
        if not authz:
            return ActionResult(False, "BLOCKED (authz)", dry)
        ok, detail = datapath.FIXERS[name](dry=dry)
        # the fixers re-derive the correct state live and say "(no-op)" when it already was
        return ActionResult(ok, detail, dry, noop=ok and not dry and "(no-op)" in detail)
    prim.__name__ = name.replace("-", "_")
    return prim


_DATAPATH_PRIMS = {n: _gated_fix(n) for n in datapath.FIXERS}


def _mss_args(a) -> tuple[str, int] | None:
    try:
        return str(a.get("pool") or ""), int(a.get("mss"))
    except (TypeError, ValueError):
        return None


def _set_tcp_mss_clamp(a, authz, dry):
    """{pool, mss} — clamp TCP MSS for one configured UE pool, both directions, so encapsulated TCP fits the N3 MTU.
    The rules are tagged as the agents' own; the undo removes exactly them (nothing else in the chain is touched)."""
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    pm = _mss_args(a)
    if not pm:
        return ActionResult(False, "refused: need pool (a configured UE pool, e.g. 192.168.100.0/24) and mss (integer)", dry)
    ok, detail, changed = datapath.set_tcp_mss_clamp(pm[0], pm[1], dry)
    return ActionResult(ok, detail, dry, undo={"action": "remove-tcp-mss-clamp", "args": {"pool": pm[0], "mss": pm[1]}}
                        if changed else None, noop=ok and not changed and not dry)


def _remove_tcp_mss_clamp(a, authz, dry):
    """{pool, mss} — the rollback of set-tcp-mss-clamp: delete the two tagged rules it added."""
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    pm = _mss_args(a)
    if not pm:
        return ActionResult(False, "refused: need pool and mss", dry)
    ok, detail = datapath.remove_tcp_mss_clamp(pm[0], pm[1], dry)
    return ActionResult(ok, detail, dry)


def _inv_kpi(kpi: str, prefix: str, what: str):
    """A group of datapath invariants as a KPI — also the runbook's verify step (each fixer's own fresh
    re-check refreshes the shared invariant cache first, so verification never reads a stale value)."""
    def fn() -> Kpi:
        inv = [i for i in datapath.check_invariants() if i["id"].startswith(prefix)]
        if not inv or any(i["ok"] is None for i in inv):
            return Kpi(kpi, None, None, f"{what}: cannot evaluate")
        bad = [i["id"] for i in inv if not i["ok"]]
        return Kpi(kpi, 0.0 if bad else 1.0, not bad, f"{what}: {bad or 'ok'}")
    fn.__name__ = kpi
    return fn


upf_subnet_route_ok = _inv_kpi("upf_subnet_route_ok", "host-upf-route-", "host reaches UPF subnets on-link")
upf_l2_adjacency_ok = _inv_kpi("upf_l2_adjacency_ok", "l2-adjacency-", "UPF macvlans share the host's NIC")
upf_l2_neighbors_ok = _inv_kpi("upf_l2_neighbors_ok", "host-neighbor-", "host neighbour MACs for UPF N3/N6")
ue_pool_route_ok = _inv_kpi("ue_pool_route_ok", "host-ue-pool-route", "host route UE pool -> UPF N6")
ue_pool_nat_ok = _inv_kpi("ue_pool_nat_ok", "host-ue-pool-nat", "NAT for the UE pool")
ip_forward_ok = _inv_kpi("ip_forward_ok", "host-ip-forward", "host IP forwarding")


# --- node perception -------------------------------------------------------- #
def node_ready() -> Kpi:
    conds = node_tools.node_conditions()
    ready = all(c.get("Ready") == "True" for c in conds.values()) if conds else None
    return Kpi("node_ready", (1.0 if ready else 0.0) if ready is not None else None,
               ready, f"{len(conds)} node(s) Ready")


def _upf_instances() -> list[dict]:
    """Every UPF running — the primary and the scaled-out ones: namespace, helm release, ready, and when its
    pfcp-agent last completed an N4 association with the SMF. An intent like 'scale the UPF to 2' is judged on
    all of them, not on upf-0 alone (2026-09-28 a plan step reported "only 1 UPF" with upf2 up and associated)."""
    import json as _j
    try:
        items = _j.loads(datapath._hk(["get", "statefulset", "-A", "-l", "app=upf", "-o", "json"]) or "{}").get("items")
    except ValueError:
        return []
    out = []
    for it in items or []:
        md, st = it.get("metadata") or {}, it.get("status") or {}
        ns = md.get("namespace", "")
        log = datapath._hk(["-n", ns, "logs", "upf-0", "-c", "pfcp-agent", "--tail=400"]) or ""
        assoc = [ln for ln in log.splitlines() if "association setup done" in ln]
        out.append({"namespace": ns, "release": (md.get("annotations") or {}).get("meta.helm.sh/release-name"),
                    "ready": f"{st.get('readyReplicas', 0)}/{st.get('replicas', 0)}",
                    "n4_associated_at": assoc[-1][:24] if assoc else None})
    return out


_INV = {"t": 0.0}


def report_inventory(ups: list[dict]) -> None:
    """Tell the master which UPFs run (every cycle, at most once a minute): it keeps the inventory and assigns each
    instance to the agent that owns its kind; a lost add/remove report is repaired by the next list."""
    if not ups or time.time() - _INV["t"] < 60:
        return
    _INV["t"] = time.time()
    rows = [{"namespace": u["namespace"], "name": u.get("release") or "upf", "release": u.get("release"),
             "ready": u.get("ready"), "n4_associated_at": u.get("n4_associated_at")} for u in ups]

    def go():
        try:
            from TossiANAF_core import actgate, psop_driver
            psop_driver.call(actgate.MASTER_AGENT, "inventory-event",
                             {"op": "sync", "kind": "upf", "instances": rows, "by": DOMAIN.name}, timeout_s=10)
        except Exception:  # noqa: BLE001
            pass
    import threading as _t
    _t.Thread(target=go, daemon=True).start()


SWEEP_S = int(os.getenv("TOSSIANAF_SCALE_SWEEP_S", "300"))
_SWEEP = {"t": 0.0, "running": False, "last": ""}


def sweep_scale_leftovers() -> None:
    """Finish OUR OWN unfinished scale-in (at most every SWEEP_S, in the background): a UPF this agent removed whose
    slice is still in the webconsole keeps the SMF looking for it (live 2026-09-29: slice-upf2 left behind, the SMF
    logging 'no such host' for upf2 every few seconds for hours, the scale-in's own check saying 'not done' and nobody
    finishing it). Not a fault rule: it completes the inverse of a change this agent made, and reports it."""
    if _SWEEP["running"] or time.time() - _SWEEP["t"] < SWEEP_S:
        return
    _SWEEP.update(t=time.time(), running=True)

    def go():
        try:
            if not scaleops.leftover_upf_slices():
                return
            r = scaleops.finish_scale_in()
            _SWEEP["last"] = r.detail
            config.log("SCALEOPS", f"sweep: {r.detail}")
            from TossiANAF_core import actgate
            actgate.changed(DOMAIN.name, "finish-scale-in", "webconsole slices", None, detail=r.detail[:400])
        except Exception as e:  # noqa: BLE001 — the sweep never breaks perception
            config.log("SCALEOPS", f"sweep failed: {type(e).__name__}: {e}")
        finally:
            _SWEEP["running"] = False
    import threading as _t
    _t.Thread(target=go, daemon=True, name="scale-sweep").start()


TRACE_REUSE_S = int(os.getenv("TOSSIANAF_TRACE_REUSE_S", "120"))
_TRACE: dict = {"t": 0.0, "tr": None}


def _probe() -> dict:
    # RAW node facts only (sensing, not classification): node conditions, pods the kubelet has wedged,
    # and pods whose containers are unhealthy (image/crash). The LLM reasons over these — there is no
    # per-fault if/else here; unhealthy_pods is evidence, not a verdict.
    # the UPFs are the core's: only the executor bound to the core lists, reports and sweeps them (live 2026-10-28:
    # three's executor, bound to the RAN, reported an unwatched old core's UPF)
    ups = _upf_instances() if _serves(CORE) else []
    if _serves(CORE):
        report_inventory(ups)
        sweep_scale_leftovers()
    out = {"upf_instances": ups,
           "nodes": node_tools.node_conditions(), "wedged_pods": node_tools.wedged_pods(),
           "unhealthy_pods": node_tools.with_image_presence(node_tools.image_failing_pods())}
    try:                                     # the headroom a new workload needs (a second UPF for a new slice)
        out["node_capacity"] = node_tools.node_capacity()
        out["upf_requests"] = datapath._hk(["-n", TOSSICORE_NS, "get", "statefulset", "upf", "-o",
                                            "jsonpath={range .spec.template.spec.containers[*]}{.name}="
                                            "{.resources.requests} {end}"]).strip()[:300]
    except Exception as e:  # noqa: BLE001 — capacity is context, never a reason to lose the other facts
        out["node_capacity_error"] = f"{type(e).__name__}: {e}"
    # USER-PLANE PATH: host-side invariants every cycle; the hop-by-hop trace unless the kernel truth says
    # no gNB is connected (no gNB -> no user traffic -> nothing to trace; unknown -> look anyway). Published
    # so the CP/UPF agents (no host access) share the same facts and don't claim a fault outside their box.
    try:
        if not _serves(CORE):
            return out
        f = datapath.upf_facts()
        inv = datapath.check_invariants(f)
        from TossiANAF_core import perception as _perc
        if _perc.shallow() and _TRACE["tr"] is not None and time.time() - _TRACE["t"] <= TRACE_REUSE_S:
            tr = _TRACE["tr"]          # a quick look (a repair's gate) reuses the last capture: ~12 s+ saved under load
        else:
            tr = (datapath.trace_uplink(f) if gnb_state.truth_connected() is not False
                  else {"inconclusive": "no gNB connected (AMF N2 SCTP truth) - no user traffic to trace", "hops": []})
            _TRACE.update(t=time.time(), tr=tr)
        datapath.publish(tr, inv)
        out.update(datapath_invariants=inv, datapath_trace=tr, datapath_summary=datapath.summarize(tr))
    except Exception as e:  # noqa: BLE001
        out["datapath_error"] = f"{type(e).__name__}: {e}"
    return out


# CP faults whose fix needs the privilege only this agent holds: their facts are read (not re-perceived)
# from the CP agent's publication so the executor acts on the same evidence the CP agent diagnosed.
_CP_FACTS = ("pdu:", "log:smf", "n4-association-stable", "amf-panics", "ng-setup", "sbi:amf", "log:amf",
             "amf-ue-context-unreadable",
             "amf-stale-ue-context", "nrf-stale-profiles", "sbi-dead-peer", "ue-ip-pool",
             # the NRF's measured faults: ensure-ttl-index takes its target + safety checks from nrf-profile-expiry
             # (live 2026-09-30: missing here, it refused "fact not available" for 2 h)
             "nrf-profile-expiry", "nrf-stale-subscriptions",
             # a live subscriber refusing the NRF's notifications: delete-records takes its filter + count from it (live
             # 2026-10-15: missing here, the executor could not see the fault it was handed and searched the web)
             "nrf-notify",
             # what the action gate needs: is a UE really trying and failing, and which restarts were ours
             "ue:", "ue-journey:", "ue-service:", "restart:", "rollouts:")


# UPF faults whose fix needs the node (a container restart via the runtime): their facts, read the same way
_UPF_FACTS = ("routectl-connected", "bess-access-routes", "bess-core-routes", "restart:", "bessd-crash-loop", "n4-accept",
              "bess-session:", "bess-uplink:", "bess-downlink:", "bess-drops", "upf-route-to-gnb", "upf-pipeline-config",
              "gnb-n2")


def _kg_parts():
    import shlex as _sh

    from TossiANAF_core import target
    from TossiANAF_core.change.adapters import helm as _helm
    from TossiANAF_core.change.adapters import host as hostad
    run = lambda c: node_tools.node_exec(c, timeout=60)                                 # noqa: E731
    brun = lambda c: node_tools.node_exec(f"bash -c {_sh.quote(c)}", timeout=90)       # noqa: E731

    def kube(args):
        rc, out = _helm.Host().kubectl(args, timeout=40)
        return out if rc == 0 else None

    def probe(pf):
        return hostad.HostAdapter("local/host", run=brun).probe(pf)

    def apply_vfs(pf, want):
        ad = hostad.HostAdapter("local/host", run=brun)
        h = ad.probe(pf) or {}
        spec = ad.normalize(hostad.KIND, {"name": pf, "link": "up", "mtu": int(h.get("mtu") or 1500), "persist": True,
                                          "vfs": [{k: v.get(k) for k in ("mac", "vlan", "spoofchk", "trust", "driver")
                                                   if v.get(k) is not None} | {"qos": 0} for v in want.get("vfs") or []]})
        from TossiANAF_core.change.model import ResourceRef
        try:
            r = ad._write(ResourceRef(target.here() + "/host" if "/" not in target.here() else target.here(), "host",
                                      hostad.KIND, pf), spec, ad.read(ResourceRef("local/host", "host", hostad.KIND, pf)), "")
            return True, f"{pf}: {r.detail}"
        except Exception as e:  # noqa: BLE001
            return False, f"{pf}: VFs not restored ({e})"
    return run, probe, apply_vfs, kube


_DEPS: dict = {}                        # the last dependency survey of this server (the persist skill reads it)


def _deps_survey() -> dict:
    """What every workload meant to run on this server depends on in its host, compared with the record taken while
    the stack served (TossiANAF_core.stackdeps). Cached for this cycle."""
    import time as _t

    from TossiANAF_core import service_truth, stackdeps, target
    if _DEPS.get("at") and _t.time() - _DEPS["at"] < 15:
        return _DEPS["res"]
    run, probe, _, kube = _kg_parts()
    nss = [n.strip() for n in os.getenv("TOSSIANAF_NAMESPACES", "").split(",") if n.strip()]
    res = stackdeps.survey(target.here(), nss, kube, run, probe, service_truth.serving_now())
    _DEPS.update(at=_t.time(), res=res)
    return res


def _apply_deps(items, dry):
    from TossiANAF_core import stackdeps
    run, _, apply_vfs, _ = _kg_parts()
    return stackdeps.restore(items, run, lambda pf, d: apply_vfs(pf, d), dry)


def _stack_pods() -> list[dict] | None:
    """The pods of this executor's stack namespaces (TOSSIANAF_NAMESPACES) on its server: ready (since when), waiting
    reason, restarts, when the last crash finished. None when unreadable."""
    import json as _j
    from datetime import datetime

    from TossiANAF_core.change.adapters import helm as _helm

    def ts(s):
        try:
            return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp() if s else None
        except ValueError:
            return None
    out = []
    for ns in [n.strip() for n in os.getenv("TOSSIANAF_NAMESPACES", "").split(",") if n.strip()]:
        rc, txt = _helm.Host().kubectl(["get", "pods", "-n", ns, "-o", "json"], timeout=30)
        if rc != 0:
            return None
        try:
            items = (_j.loads(txt or "{}") or {}).get("items") or []
        except ValueError:
            return None
        for p in items:
            st, md = p.get("status") or {}, p.get("metadata") or {}
            if st.get("phase") == "Succeeded" or md.get("deletionTimestamp"):
                continue
            if st.get("phase") == "Failed" and md.get("ownerReferences"):
                # a controller's pod that ENDED (evicted, killed by a node shutdown) is a record, not the stack: its
                # controller runs the replacement, and that one is judged (live 2026-10-31: five CU pods evicted for
                # DiskPressure days earlier held the reboot recovery of 192-168-1-113 open while the CU ran fine)
                continue
            rd = next((c for c in st.get("conditions") or [] if c.get("type") == "Ready"), {})
            cs = st.get("containerStatuses") or []
            waiting = next((((c.get("state") or {}).get("waiting") or {}).get("reason") for c in cs
                            if (c.get("state") or {}).get("waiting")), None)
            last = max((ts(((c.get("lastState") or {}).get("terminated") or {}).get("finishedAt")) or 0 for c in cs),
                       default=0) or None
            out.append({"ns": ns, "name": md.get("name"), "phase": st.get("phase"), "ready": rd.get("status") == "True",
                        "ready_at": ts(rd.get("lastTransitionTime")) if rd.get("status") == "True" else None,
                        "waiting": waiting, "restarts": sum(int(c.get("restartCount") or 0) for c in cs),
                        "last_finished": last})
    return out


def _known_good_facts() -> list[dict]:
    """This server against the state its stack served with: the cluster service, every host dependency of every
    workload meant to run here (TossiANAF_core.stackdeps — whatever its spec and config name, any split, any server), and
    after a restart the stack pods waiting out a crash back-off they no longer need. A difference is a measured fault
    with one fix: restore-known-good. Also published: what each workload depends on (deps:<workload>) and the PTP lock
    of every clock a workload depends on (ptp-lock:<daemon>-<iface>). While the boot is recent, the restart's steps are
    published as recovery:<server> (informational; the master shows them as one incident)."""
    from TossiANAF_core import known_good_restore as kgr
    from TossiANAF_core import service_truth, stackdeps, target
    out: list[dict] = []
    try:
        sv = _deps_survey()
    except Exception as e:  # noqa: BLE001 — a survey that fails claims nothing
        sv = {"items": [], "facts": [fact("deps:probe", None, "infra", f"dependency survey failed: {e}",
                                          source="stackdeps")]}
    out += sv.get("facts") or []
    rec = kgr.record(target.here())
    if not rec and not stackdeps.records(target.here()):
        return out                                        # this server never served: nothing to hold it to
    run, _, _, _ = _kg_parts()
    try:
        items = kgr.drift(run, pods=_stack_pods, deps=lambda: sv.get("items") or [])
    except Exception as e:  # noqa: BLE001
        return out + [fact("known-good:probe", None, "infra", f"known-good comparison failed: {e}", source="known-good")]
    rv = kgr.recovery(service_truth.serving_now())
    if rv:
        done = [s for s in rv["steps"] if s["ok"]]
        left = [s for s in rv["steps"] if not s["ok"]]
        out.append(fact(f"recovery:{target.here()}", True, "infra",
                        (f"restarted at {kgr._hm(rv['booted_at'])} UTC — " +
                         (f"back in {int(rv['done_at'] - rv['booted_at'])} s after boot" if rv["done"] else
                          f"{len(done)}/{len(rv['steps'])} back; waiting: {left[0]['title']} ({left[0]['waiting'][:120]})")),
                        source="boot steps vs dependency records", scope=f"server {target.here()}",
                        server=target.here(), recovery=rv, known_good=(rec or {}).get("fingerprint")))
    for d in items:
        fixable = d.get("fixable", True)
        rec_at = (f" (recorded {time.strftime('%m-%d %H:%M', time.gmtime(d['recorded']))} UTC while serving"
                  + (f", needed by {', '.join(d['workloads'])}" if d.get("workloads") else "") + ")"
                  if d.get("recorded") else "")
        out.append(fact(f"known-good:{d['kind']}:{d['key']}", d["ok"], "infra",
                        d["evidence"] + ("" if d["ok"] else rec_at),
                        source=("dependency record vs live host" if d.get("recorded") else "the daemon on the host")
                        if d.get("dep") else ("system clock vs TossiANAF's clock" if d["kind"] == "clock"
                                              else "cluster service / pods"),
                        scope=f"{d['kind']} {d['key']} on {target.here()}", server=target.here(),
                        fix="restore-known-good" if not d["ok"] and fixable else None,
                        **({"cause_measured": True} if not d["ok"] else {}),
                        # the operator is told only what TossiANAF cannot reach (a cable, a grandmaster); a daemon on this
                        # host that is not right goes to diagnosis, never to the operator
                        **({"operator_action": f"{d['key']}: {d['evidence']}"} if d["ok"] is False and not fixable
                           and d.get("dep") and (d["kind"] != "timing" or d.get("outside")) else {}),
                        # what the recorded dependency is (its device, the addresses recorded on it): causality ties
                        # what runs over it to it
                        **({k: (d.get("dep") or {}).get(k) for k in ("dev", "addrs", "gateway", "dst")
                            if (d.get("dep") or {}).get(k)} if d.get("dep") else {})))
    return out


def _restore_known_good(a, authz, dry):
    """Put back exactly what this server's stack served with — the cluster service, every recorded host dependency of
    the workloads meant to run here, pods in a back-off they no longer need — from the records, never from the
    arguments; then check again."""
    from TossiANAF_core import known_good_restore as kgr
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    _DEPS.clear()                                          # act on what the host has now, not a cycle-old view
    run, _, _, _ = _kg_parts()
    ok, msg = kgr.restore(run, _apply_deps, dry, pods=_stack_pods, deps=lambda: _deps_survey().get("items") or [])
    _DEPS.clear()
    return ActionResult(ok, f"restore-known-good: {msg}", dry)


def _restore_host_net(a, authz, dry):
    """The former RAN-only network restore (learned fixes may still name it): now the dependency restore."""
    return _restore_known_good(a, authz, dry)


def _cp_facts() -> list[dict]:
    """The facts of the agents this executor acts for (CP + UPF, and the OCUDU agents' host:* prerequisites — the
    node a CU/DU needs: hugepages, CPU pinning, governor, NIC, VFs, PTP), as they published them (fresh only)."""
    import json
    import urllib.request
    try:
        with urllib.request.urlopen(f"{datapath.STATUS_API_URL}/api/v1/agents/facts", timeout=5) as r:
            recs = json.loads(r.read()).get("facts") or {}
    except Exception:  # noqa: BLE001
        return []
    import time as _t
    out: dict[str, dict] = {}
    for agent, pre, stack in ((CP_AGENT, _CP_FACTS, CORE), (UPF_AGENT, _UPF_FACTS, CORE),
                              ("cu-agent", ("host:",), "ocudu"), ("du-agent", ("host:",), "ocudu")):
        if not _serves(stack):
            continue
        rec = recs.get(agent) or {}
        if _t.time() - float(rec.get("ts") or 0) <= 180:
            for f in rec.get("facts") or []:
                if f["id"].startswith(pre) and f["id"] not in out:      # one fact per id
                    out[f["id"]] = {**f, "source": f"{f['source']} (via {agent})"}
    return list(out.values())


ADAPTER_SETTLE_S, ADAPTER_MIN_AGE_S, PDU_FRESH_S = 60, 600, 120
_NOT_ASSOC = pfcp.NOT_ASSOCIATED        # the SMF's own words for "I cannot see the UPF" (PFCP cause 72 too)


def _adapter_started() -> float | None:
    from TossiANAF_core.restarts import _epoch
    pod = tools.pod_name("upf-adapter")
    return _epoch(tools._kubectl(["get", "pod", pod, "-o", "jsonpath={.status.startTime}"]).strip()) if pod else None


def _not_associated_failure(s: Signals) -> tuple[dict | None, float | None]:
    """Operator rule (2026-09-25): only while a gNB is connected AND a UE is trying to establish a PDU session
    AND the SMF refuses it because it cannot see the UPF in its datapath. The failure must be fresh and must
    have happened AFTER the current upf-adapter started (plus settle) — never from old log lines."""
    gnb = next((f for f in s.facts if f["id"] == "gnb-n2"), None)
    if not gnb or gnb["status"] != "ok":
        return None, None
    now = time.time()
    fails = [f for f in s.facts if f["id"].startswith("pdu:") and f["status"] == "fail" and f.get("at")
             and now - f["at"] <= PDU_FRESH_S and _NOT_ASSOC.search(f"{f.get('cause') or ''} {f['evidence']}")]
    started = _adapter_started()
    if not fails or started is None:
        return None, started
    f = max(fails, key=lambda x: x["at"])
    return (f if f["at"] >= started + ADAPTER_SETTLE_S else None), started


def _upf_not_associated(s: Signals) -> Match:
    f, started = _not_associated_failure(s)
    if not f or time.time() - started < ADAPTER_MIN_AGE_S:
        return Match(0.0, [])
    return Match(0.95, [f"{f['id']} FAILED [{f['source']}]: {f['evidence'][:260]}",
                        f"upf-adapter running since {time.strftime('%H:%M:%S', time.gmtime(started))} "
                        f"({int(time.time() - started)}s) — the failure is newer than the adapter"])


def _upf_not_associated_persists(s: Signals) -> Match:
    """Same failure, but the adapter was (re)started less than 10 min ago: a restart did not fix it — needs
    reasoning, not another restart."""
    f, started = _not_associated_failure(s)
    if not f or time.time() - started >= ADAPTER_MIN_AGE_S:
        return Match(0.0, [])
    return Match(0.9, [f"{f['id']} FAILED [{f['source']}]: {f['evidence'][:260]}",
                       f"the upf-adapter was (re)started {int(time.time() - started)}s ago and sessions still fail"])


# ---- AMF: a handler that panics on a UE's corrupt context (the AMF stays up; that UE never gets a session) ----
TOSSICORE_NS = os.getenv("TOSSICORE_NS", "aether-5gc")
AMF_MIN_AGE_S = 600
AMF_GATE_S = 15                  # the AMF polls its served PLMN/TAC ~6 s after start: never take N2 before that


def _amf_started() -> float | None:
    from TossiANAF_core.restarts import _epoch
    out = datapath._hk(["-n", TOSSICORE_NS, "get", "pod", "-l", "app=amf", "-o",
                        "jsonpath={.items[0].status.startTime}"]).strip()
    return _epoch(out) if out and "[" not in out else None


def _amf_handler_failure(s: Signals) -> tuple[dict | None, list[dict], float | None]:
    """A UE's PDU session fails because the SMF cannot hand it to the AMF, AND the AMF recovers from panics in
    a request handler — with a gNB connected. Both are CP facts (the CP agent's evidence), read here."""
    gnb = next((f for f in s.facts if f["id"] == "gnb-n2"), None)
    if not gnb or gnb["status"] != "ok":
        return None, [], None
    pan = next((f for f in s.facts if f["id"] == "amf-panics" and f["status"] == "fail"
                and "Handle" in str(f.get("func") or f["evidence"])), None)
    pdus = [f for f in s.facts if f["id"].startswith("pdu:") and f["status"] == "fail"
            and "hand the session to the AMF" in str(f.get("cause") or f["evidence"])]
    return (pan, pdus, _amf_started()) if pan and pdus else (None, [], None)


def _amf_ue_context_corrupt(s: Signals) -> Match:
    pan, pdus, started = _amf_handler_failure(s)
    if not pan or started is None or time.time() - started < AMF_MIN_AGE_S:
        return Match(0.0, [])
    return Match(0.95, [f"amf-panics FAILED [{pan['source']}]: {pan['evidence'][:260]}",
                        f"{pdus[0]['id']} FAILED [{pdus[0]['source']}]: {pdus[0]['evidence'][:220]}",
                        f"AMF running since {time.strftime('%H:%M:%S', time.gmtime(started))}"])


def _amf_ctx_unreadable(s: Signals) -> Match:
    """The AMF could not read back persisted UE contexts since it started: it holds them half-initialised and the next
    Service Request of such a UE crashes it. Once per AMF_MIN_AGE_S (the purge + gated restart is the fix; no loop)."""
    f = next((x for x in s.facts if x["id"] == "amf-ue-context-unreadable" and x["status"] == "fail"), None)
    if not f or time.time() - _LAST_PURGE.get("t", 0) < AMF_MIN_AGE_S:
        return Match(0.0, [])
    return Match(0.95, [f"amf-ue-context-unreadable FAILED [{f['source']}]: {f['evidence'][:300]}"])


def _amf_ue_context_persists(s: Signals) -> Match:
    """Same failure, but the AMF was (re)started less than 10 min ago: a restart did not fix it — no second one."""
    pan, pdus, started = _amf_handler_failure(s)
    if not pan or started is None or time.time() - started >= AMF_MIN_AGE_S:
        return Match(0.0, [])
    return Match(0.9, [f"amf-panics FAILED [{pan['source']}]: {pan['evidence'][:260]}",
                       f"the AMF was (re)started {int(time.time() - started)}s ago and still panics"])


# ---- N4: the SMF keeps re-associating ('recovery timestamp changed') — the adapter holds a stale association ----
def _n4_reassociation_loop(s: Signals) -> Match:
    gnb = next((f for f in s.facts if f["id"] == "gnb-n2"), None)
    n4 = next((f for f in s.facts if f["id"] == "n4-association-stable" and f["status"] == "fail"
               and "recovery timestamp changed" in f["evidence"]), None)
    started = _adapter_started() if n4 and gnb and gnb["status"] == "ok" else None
    if not n4 or started is None or time.time() - started < ADAPTER_MIN_AGE_S:
        return Match(0.0, [])
    return Match(0.95, [f"n4-association-stable FAILED [{n4['source']}]: {n4['evidence'][:240]}",
                        f"upf-adapter running since {time.strftime('%H:%M:%S', time.gmtime(started))} — older than "
                        f"the UPF restart that changed the recovery timestamp"])


# ---- UPF: routectl lost bessd (bessd restarted) and never re-added the routes: every session has no user plane ----
ROUTECTL_MIN_AGE_S = 600


def _upf_container_started(name: str) -> float | None:
    from TossiANAF_core.restarts import _epoch
    out = datapath._hk(["-n", TOSSICORE_NS, "get", "pod", "upf-0", "-o",
                        f'jsonpath={{.status.containerStatuses[?(@.name=="{name}")].state.running.startedAt}}']).strip()
    return _epoch(out) if out and "[" not in out else None


def _routectl_started() -> float | None:
    return _upf_container_started("routectl")


# ---- UPF root fix: bessd keeps crashing in its FlowMeasure stats read -> stop the reads (measure_flow off) ----
_UPF_FLAGS = {"measure_flow": bool, "measure_upf": bool}      # the only UPF settings an agent may change


def _upf_flag(key: str) -> bool | None:
    raw = datapath._hk(["-n", TOSSICORE_NS, "get", "configmap", "upf", "-o", "jsonpath={.data.upf\\.jsonc}"])
    m = re.search(rf'"{key}"\s*:\s*(true|false)', raw or "")
    return (m.group(1) == "true") if m else None


def _bessd_flowmeasure_loop(s: Signals) -> Match:
    loop = next((f for f in s.facts if f["id"] == "bessd-crash-loop" and f["status"] == "fail"), None)
    if not loop or int(loop.get("flow_read") or 0) * 2 < int(loop.get("losses") or 0):
        return Match(0.0, [])                            # most crashes not in the FlowMeasure read: not this cause
    if _upf_flag("measure_flow") is not True:
        return Match(0.0, [])                            # already off: nothing this fix can change
    crash = next((f for f in s.facts if f["id"] == "restart:bessd"), None)
    return Match(0.95, [f"bessd-crash-loop FAILED [{loop['source']}]: {loop['evidence'][:260]}",
                        f"restart:bessd [{(crash or {}).get('source', '?')}]: {(crash or {}).get('evidence', '')[:220]}",
                        "upf configmap: measure_flow = true (the pfcp-agent reads FlowMeasure stats from bessd)"])


def _set_upf_config(a, authz, dry):
    """Set ONE allow-listed UPF flag in the upf ConfigMap (a copy of the old value is kept for rollback) and wait
    until the containers see the new file (ConfigMap volume, no subPath: the kubelet syncs it in ~1 min)."""
    import json as _j
    import os as _o
    from TossiANAF_core.model import ActionResult
    key, val = str(a.get("key") or ""), a.get("value")
    if key not in _UPF_FLAGS or not isinstance(val, _UPF_FLAGS[key]):
        return ActionResult(False, f"refused: {key!r}={val!r} is not an allowed UPF setting", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    cm = _j.loads(datapath._hk(["-n", TOSSICORE_NS, "get", "configmap", "upf", "-o", "json"]) or "{}")
    text = (cm.get("data") or {}).get("upf.jsonc", "")
    new = re.sub(rf'("{key}"\s*:\s*)(true|false)', rf"\g<1>{str(val).lower()}", text, count=1)
    if not text or new == text:
        return ActionResult(new == text and bool(text), f"{key} already {val}" if text else "no upf.jsonc", dry,
                            noop=bool(text) and not dry)
    if dry:
        return ActionResult(True, f"[dry-run] upf.jsonc: {key} -> {val}", True)
    path = _o.path.join(_o.path.dirname(config.MEMORY_PATH) or ".", f"upf-configmap-backup-{int(time.time())}.json")
    with open(path, "w") as fh:
        _j.dump(cm, fh)
    patch = {"data": {"upf.jsonc": new}}
    out = datapath._hk(["-n", TOSSICORE_NS, "patch", "configmap", "upf", "--type=merge", "-p", _j.dumps(patch)])
    want = f'"{key}": {str(val).lower()}'
    for _ in range(36):                                 # until the pfcp-agent's mounted file shows it
        seen = datapath._hk(["-n", TOSSICORE_NS, "exec", "upf-0", "-c", "pfcp-agent", "--", "cat", "/tmp/conf/upf.jsonc"])
        if re.search(rf'"{key}"\s*:\s*{str(val).lower()}', seen or ""):
            return ActionResult(True, f"upf.jsonc {key} -> {val}; visible in the pod (backup {path})",
                                undo=_undo(path))
        time.sleep(5)
    return ActionResult(False, f"patched ({out.strip()[:80]}) but the pod did not see {want} within 3 min",
                        undo=_undo(path))


UPF_FLAG_RECENT_S = int(os.getenv("TOSSIANAF_UPF_FLAG_RECENT_S", "1800"))


def upf_stable() -> Kpi:
    """After the UPF root fix: bessd up >= 60 s since its restart, routes back, and the flag really off."""
    st = _upf_container_started("bessd")
    fs = {f["id"]: f for f in _cp_facts()}
    if not st or time.time() - st < 60:
        return Kpi("upf_stable", None, None, "bessd restarted < 60 s ago")
    need = [fs.get(k) for k in ("routectl-connected", "bess-access-routes", "bess-core-routes")]
    if any(f is None or f.get("collected_at", 0) < st + 15 for f in need):
        return Kpi("upf_stable", None, None, "no UPF facts since bessd restarted yet")
    # measure_flow on is the old FlowMeasure crash's precondition, not a fault: it counts only while bessd restarted
    # recently (live 2026-10-29: TossiCore's UPF runs measure_flow on by design — up for hours, routes ok — and the KPI
    # read 0 'unstable' on that flag alone)
    recent = time.time() - st < UPF_FLAG_RECENT_S
    bad = [f["id"] for f in need if f["status"] != "ok"] + \
        (["measure_flow (bessd restarted %d s ago)" % (time.time() - st)] if recent and _upf_flag("measure_flow") is True else [])
    return Kpi("upf_stable", 0.0 if bad else 1.0, not bad, f"failing: {bad or 'none'}")


# ---- a UE session BESS lost (bessd restarted after it was programmed): make it be re-established ----
PFCP_MIN_AGE_S = 600


def _lost_sessions(s: Signals) -> list[dict]:
    gnb = next((f for f in s.facts if f["id"] == "gnb-n2"), None)
    if not gnb or gnb["status"] != "ok":
        return []
    lost = [f for f in s.facts if f["id"].startswith("bess-session:") and f["status"] == "fail"
            and "BESS lost this session" in f["evidence"]]
    live_ = {f["id"].split(":", 1)[1] for f in s.facts if f["id"].startswith("bess-uplink:") and f["status"] == "fail"}
    return [f for f in lost if f["id"].split(":", 1)[1] in live_]      # the UE is still sending into it


def _bess_session_lost(s: Signals) -> Match:
    lost = _lost_sessions(s)
    st = _upf_container_started("pfcp-agent") if lost else None
    if not lost or st is None or time.time() - st < PFCP_MIN_AGE_S:
        return Match(0.0, [])
    return Match(0.95, [f"{lost[0]['id']} FAILED [{lost[0]['source']}]: {lost[0]['evidence'][:240]}",
                        f"{len(lost)} live session(s) BESS no longer knows; the pfcp-agent has run since "
                        f"{time.strftime('%H:%M:%S', time.gmtime(st))} and did not re-program them"])


def _sessions_lost_measured(s: Signals) -> Match:
    """Operator rule (2026-10-17): sessions the SMF still holds and BESS lost — MEASURED (deleted when a PFCP connection
    dropped, never programmed since a pfcp-agent restart, or wiped by a bessd restart) — are re-established by making
    those UEs register again; nothing else brings them back."""
    on = {f["id"].split(":", 1)[1] for f in s.facts if f["id"].startswith("ue:") and f["status"] == "ok"}
    lost = [f for f in s.facts if f["id"].startswith("bess-session:") and f["status"] == "fail"
            and f.get("cause_measured") and (f.get("flushed_at") or f.get("smf_only"))
            # a session of a SIM that is not on the network has no phone to re-register (live 2026-10-22: tried for a
            # SIM gone since the day before — "the AMF holds no context ... nothing to re-register")
            and (not on or not f.get("supi") or str(f["supi"]).replace("imsi-", "") in on)]
    if not lost:
        return Match(0.0, [])
    return Match(0.97, [f"{lost[0]['id']} FAILED [{lost[0].get('confidence')}, {lost[0]['source']}]: "
                        f"{lost[0]['evidence'][:240]}",
                        f"{len(lost)} session(s) the SMF holds and BESS lost: {[f['id'] for f in lost][:6]}"])


def _bess_session_lost_persists(s: Signals) -> Match:
    """The pfcp-agent was restarted < 10 min ago and the session is still lost: make the UE register again."""
    lost = _lost_sessions(s)
    st = _upf_container_started("pfcp-agent") if lost else None
    if not lost or st is None or time.time() - st >= PFCP_MIN_AGE_S or time.time() - st < 180:
        return Match(0.0, [])
    return Match(0.9, [f"{lost[0]['id']} FAILED [{lost[0]['source']}]: {lost[0]['evidence'][:240]}",
                       f"the pfcp-agent was restarted {int(time.time() - st)}s ago and the session is still lost"])


def ue_sessions_ok() -> Kpi:
    fs = [f for f in _cp_facts() if f["id"].startswith("bess-session:")]
    st = _upf_container_started("pfcp-agent") or 0
    fresh = [f for f in fs if f.get("collected_at", 0) > time.time() - 90]
    if not fresh:
        return Kpi("ue_sessions_ok", None, None, "no fresh per-session BESS facts")
    bad = [f["id"] for f in fresh if f["status"] == "fail"]
    return Kpi("ue_sessions_ok", 0.0 if bad else 1.0, not bad, f"lost: {bad or 'none'} (pfcp-agent since {int(st)})")


def _upf_routes_lost(s: Signals) -> Match:
    rc = next((f for f in s.facts if f["id"] == "routectl-connected" and f["status"] == "fail"), None)
    empty = [f for f in s.facts if f["id"] in ("bess-access-routes", "bess-core-routes") and f["status"] == "fail"]
    started = _routectl_started() if rc and empty else None
    if not rc or not empty or started is None or time.time() - started < ROUTECTL_MIN_AGE_S:
        return Match(0.0, [])
    return Match(0.95, [f"routectl-connected FAILED [{rc['source']}]: {rc['evidence'][:220]}",
                        *[f"{f['id']} FAILED: {f['evidence'][:160]}" for f in empty]])


def _upf_target(a: dict) -> tuple[str, str] | None:
    """(namespace, pod) of the UPF an action names: `upf` = '<namespace>/<pod>' as its facts name it, a bare pod name in
    the core's namespace, or nothing = the primary UPF. Every UPF's datapath pod is called upf-0, each in its own
    namespace: the pod name alone matches all of them (and a restart could hit the wrong UPF)."""
    u = str(a.get("upf") or "").strip()
    ns, pod = (u.split("/", 1) if "/" in u else (TOSSICORE_NS, u or "upf-0"))
    if not re.match(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$", ns) or not re.match(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$", pod):
        return None
    return ns, pod


def _restart_upf_container(a, authz, dry):
    """Restart ONE container of ONE UPF pod through the node's runtime (the kubelet starts it again); the other
    containers — bessd and its rules — are untouched."""
    from TossiANAF_core.model import ActionResult
    name = str(a.get("container") or "")
    if name not in ("routectl", "bessd", "pfcp-agent"):
        return ActionResult(False, f"refused: {name!r} is not a UPF container an agent may restart", dry)
    tgt = _upf_target(a)
    if not tgt:
        return ActionResult(False, f"refused: {a.get('upf')!r} is not a UPF instance ('<namespace>/<pod>')", dry)
    ns, pod = tgt
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    find = (f"ps --name '^{name}$' --label io.kubernetes.pod.name={pod} --label io.kubernetes.pod.namespace={ns} "
            f"--state Running -q")
    if dry:
        return ActionResult(True, f"[dry-run] crictl stop $(crictl {find})", True)
    cid = (node_tools.crictl(find).strip().splitlines() or [""])[0]
    if not cid or "[" in cid:
        return ActionResult(False, f"no running {name} container in {ns}/{pod}: {cid[:120]}")
    out = node_tools.crictl(f"stop {cid}")
    for _ in range(12):                                  # the kubelet restarts it; wait until it runs again
        time.sleep(5)
        now = (node_tools.crictl(find).strip().splitlines() or [""])[0]
        if now and now != cid and "[" not in now:
            return ActionResult(True, f"{name} of {ns}/{pod} restarted: {cid[:12]} -> {now[:12]}")
    return ActionResult(False, f"{name} of {ns}/{pod} did not come back after stop ({out.strip()[:120]})")


def _upf_netns() -> tuple[str, str]:
    """(a PID inside the UPF pod's network namespace, "bess" | "eupf"), ("", "") when no UPF runs. No UPF container
    holds NET_ADMIN, so routes are set from the node, in that namespace. The eUPF (Q41/Q180, 2026-11-30): its XDP
    program looks routes up in that namespace's own table."""
    for name, extra, kind in (("bessd", "--label io.kubernetes.pod.name=upf-0 ", "bess"), ("eupf", "", "eupf")):
        cid = (node_tools.crictl(f"ps --name '^{name}$' {extra}--label io.kubernetes.pod.namespace={TOSSICORE_NS} "
                                 f"--state Running -q").strip().splitlines() or [""])[0]
        if cid and "[" not in cid:
            pid = node_tools.crictl(f"inspect --output go-template --template '{{{{.info.pid}}}}' {cid}").strip()
            if pid.isdigit():
                return pid, kind
    return "", ""


def _upf_netns_pid() -> str:
    """A PID inside the UPF pod's network namespace (BESS's upf-0 or the eUPF)."""
    return _upf_netns()[0]


def _set_upf_route(a, authz, dry):
    """Point ONE destination of the UPF pod at its access or core interface (`ip route replace`), so routectl
    programs it into BESS accessRoutes/coreRoutes. Refuses a default route, a gateway outside that interface's
    subnet, or any other interface; keeps the old route for rollback; done only when routectl logged the add."""
    import ipaddress
    import json as _j
    import os as _o
    from TossiANAF_core.model import ActionResult
    dst, via, dev = str(a.get("dst") or ""), str(a.get("via") or ""), str(a.get("dev") or "")
    try:
        net = ipaddress.ip_network(dst, strict=False)
    except ValueError as e:
        return ActionResult(False, f"refused: {e}", dry)
    if dev not in ("access", "core") or net.prefixlen < 8:
        return ActionResult(False, f"refused: dev must be access|core and dst a host/subnet (got {dev!r}, {dst!r})", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    pid, kind = _upf_netns()
    if not pid:
        return ActionResult(False, "no running UPF (bessd in upf-0, or the eUPF) to reach its network namespace", dry)
    ns = f"nsenter -t {pid} -n"
    addr = node_tools.node_exec(f"{ns} ip -4 -o addr show dev {dev}")
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+/\d+)", addr)
    if not m:
        return ActionResult(False, f"refused: {dev} has no IPv4 address in upf-0 ({addr[:80]})", dry)
    subnet = ipaddress.ip_network(m.group(1), strict=False)
    # the gateway(s) the pod already sends through on this interface: the default when none is given
    known = sorted({g for g in re.findall(r"via (\d+\.\d+\.\d+\.\d+)", node_tools.node_exec(f"{ns} ip -4 route show dev {dev}"))
                    if ipaddress.ip_address(g) in subnet})
    if not via and len(known) == 1:
        via = known[0]
    try:
        gw = ipaddress.ip_address(via)
    except ValueError:
        return ActionResult(False, f"refused: give via = the gateway on {dev} (the pod already uses {known or 'none'} "
                                   f"on {dev}, subnet {subnet})", dry)
    if gw not in subnet:
        return ActionResult(False, f"refused: gateway {via} is not on {dev}'s subnet ({subnet}); the pod already uses "
                                   f"{known or 'no gateway'} on {dev} — omit via to use it", dry)
    old = node_tools.node_exec(f"{ns} ip route show {net}").strip()
    cmd = f"ip route replace {net} via {gw} dev {dev}"
    if dry:
        return ActionResult(True, f"[dry-run] in upf-0: {cmd} (was: {old or 'none'})", True)
    path = _o.path.join(_o.path.dirname(config.MEMORY_PATH) or ".", f"upf-route-backup-{int(time.time())}.json")
    with open(path, "w") as fh:
        _j.dump({"dst": str(net), "old": old, "new": cmd}, fh)
    t0 = time.time()
    out = node_tools.node_exec(f"{ns} {cmd}")
    if "[stderr]" in out or "[node-exec-error]" in out:
        return ActionResult(False, f"{cmd} failed: {out[:160]}")
    if kind == "eupf":                                   # the eUPF reads the kernel table itself: nothing to program
        now = node_tools.node_exec(f"{ns} ip -4 route get {net.network_address}")
        ok = f"dev {dev}" in now
        return ActionResult(ok, f"eUPF: {cmd} (was: {old or 'none'}); the route now: {now.strip()[:120]} (backup {path})",
                            undo=_undo(path))
    table = "accessRoutes" if dev == "access" else "coreRoutes"
    for _ in range(12):                                  # routectl sees the netlink event and programs BESS
        time.sleep(5)
        log = datapath._hk(["-n", TOSSICORE_NS, "logs", "upf-0", "-c", "routectl", f"--since={int(time.time() - t0) + 5}s"])
        if re.search(rf"Route entry {re.escape(str(net))} added to {table}", log or ""):
            return ActionResult(True, f"upf-0: {cmd} (was: {old or 'none'}); routectl programmed {net} into BESS "
                                      f"{table} (backup {path})", undo=_undo(path))
    return ActionResult(False, f"upf-0: {cmd} applied (was: {old or 'none'}) but routectl did not program {net} into "
                               f"{table} within 60 s — the route IS in the pod's table now; routectl reads the route "
                               f"table on startup, so restart it (restart-upf-container container=routectl) to make it "
                               f"program {net} into BESS {table} (backup {path})", undo=_undo(path))


# ---- Mongo / NRF data writes: type-faithful backups (MongoDB Extended JSON keeps ObjectIds and dates) + restore ----
_DATA_RE = re.compile(r"^(amf-ue-context|nrf-profiles|smf-counter|records|nrf-expired-profiles)-backup-\d+\.json$")


_IMSI = re.compile(r"^\d{5,15}$")
_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
_HEX12 = re.compile(r"^[0-9a-fA-F]{12}$")
DEFAULT_SQN = "16f3b3f70fc2"                 # the sequence number this core's other SIMs were provisioned with
PROVISION_VERIFY_S = int(os.getenv("AGENT_PROVISION_VERIFY_S", "180"))


def _in_range(imsi: str, sub: dict) -> bool:
    a, b = str(sub.get("ueId-start") or ""), str(sub.get("ueId-end") or "")
    return a.isdigit() and b.isdigit() and len(a) == len(imsi) and int(a) <= int(imsi) <= int(b)


def _auth_record(imsi: str) -> bool | None:
    """Does the UDR's database hold this SIM's authentication record? None when Mongo cannot be read."""
    from TossiANAF_core import checks
    try:
        with checks._mongo("auth") as c:
            for db in c.list_database_names():
                if db in ("admin", "config", "local"):
                    continue
                coll = "subscriptionData.authenticationData.authenticationSubscription"
                if coll in c[db].list_collection_names() and c[db][coll].find_one({"ueId": f"imsi-{imsi}"}):
                    return True
        return False
    except Exception:  # noqa: BLE001
        return None


def _provision_subscriber(a, authz, dry):
    """DATA WRITE (operator-approved): provision ONE SIM the way this core provisions every SIM — a subscriber
    entry (IMSI, K, OPc, SQN; op empty) and the IMSI in a device group of the simapp config, which simapp pushes to
    the webui and on into the UDR — then verify the UDR's database holds its auth record. The config is backed up
    first. K and OPc come from the operator (the SIM card data): never guessed, never logged."""
    import json as _j
    import yaml
    imsi = str(a.get("imsi") or "").strip()
    key, opc = str(a.get("key") or "").strip().lower(), str(a.get("opc") or "").strip().lower()
    sqn = str(a.get("sqn") or DEFAULT_SQN).strip().lower()
    if not _IMSI.match(imsi):
        return ActionResult(False, f"refused: {imsi!r} is not an IMSI", dry)
    if not _HEX32.match(key) or not _HEX32.match(opc):
        return ActionResult(False, "refused: K and OPc must each be 32 hex characters (from the SIM card data)", dry)
    if not _HEX12.match(sqn):
        return ActionResult(False, "refused: SQN must be 12 hex characters", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    cm = _j.loads(datapath._hk(["-n", TOSSICORE_NS, "get", "configmap", "simapp", "-o", "json"]) or "{}")
    text = (cm.get("data") or {}).get("simapp.yaml", "")
    if not text:
        return ActionResult(False, "cannot read the simapp provisioning config — nothing changed", dry)
    d = yaml.safe_load(text) or {}
    c = d.setdefault("configuration", {})
    subs, groups = c.setdefault("subscribers", []), c.get("device-groups") or []
    if any(_in_range(imsi, x) for x in subs) or any(imsi in [str(i) for i in g.get("imsis") or []] for g in groups):
        return ActionResult(False, f"imsi-{imsi} is already in the provisioning config — a missing record for it is a "
                                   f"fault, not a new SIM; nothing changed", dry)
    slices = c.get("network-slices") or []
    name = str(a.get("device_group") or next((g for s in slices for g in s.get("site-device-group") or []), "")
               or (groups[0].get("name") if groups else ""))
    grp = next((g for g in groups if g.get("name") == name), None)
    if grp is None:
        return ActionResult(False, f"no device group {name!r} in the simapp config — nothing changed", dry)
    plmn = next((str(x["plmnId"]) for x in subs if x.get("plmnId") and imsi.startswith(str(x["plmnId"]))), imsi[:5])
    if dry:
        return ActionResult(True, f"[dry-run] would add imsi-{imsi} (PLMN {plmn}) to the subscribers and device group "
                                  f"{name}, then restart simapp", True)
    state = os.path.dirname(config.MEMORY_PATH) or "."
    backup = os.path.join(state, f"simapp-configmap-backup-{int(time.time())}.json")
    with open(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as fh:
        _j.dump(cm, fh)                                  # holds the other SIMs' keys too: owner-only
    subs.append({"ueId-start": imsi, "ueId-end": imsi, "plmnId": plmn, "opc": opc, "op": "", "key": key,
                 "sequenceNumber": sqn})
    grp.setdefault("imsis", []).append(imsi)
    # the patch goes on stdin, so K/OPc never sit on a command line — and it reaches the core's own server when this
    # executor acts on another one over SSH (2026-10-19: a patch FILE written in this pod was not on five's host)
    patch = _j.dumps({"data": {"simapp.yaml": yaml.safe_dump(d, default_flow_style=False, sort_keys=False)}})
    out = datapath._hk(["-n", TOSSICORE_NS, "patch", "configmap", "simapp", "--type=merge", "--patch-file", "/dev/stdin"],
                       stdin=patch)
    if "patched" not in out:
        return ActionResult(False, f"the simapp config was not changed ({out.strip()[:120]}); backup {backup}", dry)
    datapath._hk(["-n", TOSSICORE_NS, "rollout", "restart", "deploy/simapp"])
    for _ in range(max(1, PROVISION_VERIFY_S // 6)):     # simapp -> webui -> UDR database
        time.sleep(6)
        if _auth_record(imsi):
            return ActionResult(True, f"imsi-{imsi} provisioned (device group {name}): the UDR's database holds its "
                                      f"auth record — the SIM can register now (config backup {os.path.basename(backup)})")
    return ActionResult(False, f"imsi-{imsi} added to the simapp config and simapp restarted, but the UDR's database "
                               f"shows no auth record for it after {PROVISION_VERIFY_S}s (config backup "
                               f"{os.path.basename(backup)})")


def _data_backup(kind: str, body: dict) -> str:
    from bson import json_util  # type: ignore
    path = os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", f"{kind}-backup-{int(time.time())}.json")
    with open(path, "w") as fh:
        fh.write(json_util.dumps({"format": "extjson-v1", "kind": kind, **body}))
    return path


def _data_undo(path: str) -> dict:
    return {"action": "restore-data-backup", "args": {"backup": os.path.basename(path)}}


# never removed by an agent, approval or not: a SIM's keys, and the database's own internals
_NEVER_DELETE = re.compile(r"(?i)(authenticationSubscription|authenticationData|^admin\.|^config\.|^local\.|\.system\.)")
DELETE_MAX = int(os.getenv("AGENT_DELETE_MAX", "500"))


def _delete_records(a, authz, dry):
    """DATA WRITE (operator-approved): remove the database records a diagnosis PROVED stale — e.g. NRF subscriptions
    whose callback address no pod or service has. Generic on purpose (any collection a new fault leaves bad data in),
    guarded on purpose: the model states the filter AND how many records it expects, and a different count refuses
    (the data is not what was diagnosed); a SIM's keys are never removable; everything removed is backed up
    type-faithfully first and restore-data-backup puts it back."""
    import json as _j
    from pymongo import MongoClient  # type: ignore
    from TossiANAF_core import checks
    from TossiANAF_core.model import ActionResult
    db, coll = str(a.get("db") or ""), str(a.get("collection") or "")
    flt = a.get("filter")
    if isinstance(flt, str):
        try:
            flt = _j.loads(flt)
        except ValueError:
            return ActionResult(False, "refused: filter must be a JSON object", dry)
    if not re.match(r"^[\w-]{1,64}$", db) or not re.match(r"^[\w.-]{1,120}$", coll):
        return ActionResult(False, "refused: db/collection must be plain names", dry)
    if not isinstance(flt, dict) or not flt or any(op in _j.dumps(flt) for op in checks._JS_OPS):
        return ActionResult(False, "refused: a non-empty JSON filter without code operators is required "
                                   "(an empty filter would remove everything)", dry)
    if _NEVER_DELETE.search(f"{db}.{coll}"):
        return ActionResult(False, f"refused: {db}.{coll} is never removed by an agent", dry)
    try:
        expect = int(a.get("expect_count"))
    except (TypeError, ValueError):
        return ActionResult(False, "refused: say how many records you expect to remove (expect_count)", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    uri = os.getenv("TOSSICORE_MONGO_WRITE_URI", f"mongodb://mongodb-headless.{TOSSICORE_NS}:27017/?replicaSet=rs0")
    with MongoClient(target.mongo_uri(uri), serverSelectionTimeoutMS=5000) as c:
        if coll not in c[db].list_collection_names():
            # a wrong target is not "already clean" (live 2026-09-30: nrf.subscriptions was reported clean 10x while
            # the dead subscriptions sat in aether.Subscriptions) — say where collections of that name really are
            like = [f"{d}.{n}" for d in c.list_database_names() if d not in ("admin", "config", "local")
                    for n in c[d].list_collection_names() if n.lower() == coll.lower() or coll.lower() in n.lower()]
            return ActionResult(False, f"refused: there is no collection {db}.{coll} — collections with that name: "
                                       f"{like[:6] or 'none'}", dry)
        col = c[db][coll]
        absent = [k for k in flt if not str(k).startswith("$") and not col.count_documents({k: {"$exists": True}})]
        if absent:
            # a field no record has is a wrong filter, not "already clean" (live 2026-09-30: callbackUri instead of
            # nfStatusNotificationUri) — say which fields the records do have
            sample = col.find_one({}) or {}
            return ActionResult(False, f"refused: no record in {db}.{coll} has the field(s) {absent} — its records have "
                                       f"the fields {sorted(k for k in sample if k != '_id')[:12]}", dry)
        docs = list(col.find(flt).limit(DELETE_MAX + 1))
        if not docs:
            return ActionResult(True, f"{db}.{coll}: nothing matches {_j.dumps(flt)[:160]} — already clean", dry,
                                noop=not dry)
        if len(docs) > DELETE_MAX:
            return ActionResult(False, f"refused: more than {DELETE_MAX} records match — narrow the filter", dry)
        if len(docs) != expect:
            return ActionResult(False, f"refused: {len(docs)} records match but {expect} were expected — the data is "
                                       f"not what was diagnosed; re-check before removing anything", dry)
        if dry:
            return ActionResult(True, f"[dry-run] would remove {len(docs)} record(s) from {db}.{coll}", True)
        path = _data_backup("records", {"db": db, "coll": coll, "filter": _j.dumps(flt), "removed": docs})
        r = col.delete_many({"_id": {"$in": [d["_id"] for d in docs]}})
        left = col.count_documents(flt)
    return ActionResult(r.deleted_count == len(docs) and left == 0,
                        f"{db}.{coll}: removed {r.deleted_count} record(s) matching {_j.dumps(flt)[:160]} "
                        f"({left} still match; backup {os.path.basename(path)})", undo=_data_undo(path))


def _restore_data_backup(a, authz, dry):
    """Put back what a Mongo/NRF data write removed or changed, from its type-faithful backup: AMF UE contexts and
    removed NRF registrations are re-inserted (never over a record that exists again), re-pointed NRF
    registrations get their old document back, the SMF counter its old value (then one SMF restart). A DATA
    WRITE: it needs the operator's approval like the write it undoes."""
    from bson import json_util  # type: ignore
    from pymongo import MongoClient  # type: ignore
    from TossiANAF_core.model import ActionResult
    name = os.path.basename(str(a.get("backup") or ""))
    if not _DATA_RE.match(name):
        return ActionResult(False, f"refused: {name!r} is not a data backup of this agent", dry)
    try:
        with open(os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", name)) as fh:
            bk = json_util.loads(fh.read())
    except (OSError, ValueError) as e:
        return ActionResult(False, f"backup {name} unreadable: {e}", dry)
    if not isinstance(bk, dict) or bk.get("format") != "extjson-v1":
        return ActionResult(False, f"refused: {name} was written before type-faithful backups (ids/dates are text) — "
                                   f"restoring it would write wrong types; restore by hand if needed", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    kind, db, coll = bk["kind"], bk["db"], bk["coll"]
    uri = os.getenv("TOSSICORE_MONGO_WRITE_URI", f"mongodb://mongodb-headless.{TOSSICORE_NS}:27017/?replicaSet=rs0")
    with MongoClient(target.mongo_uri(uri), serverSelectionTimeoutMS=5000) as c:
        col = c[db][coll]
        if kind == "smf-counter":
            if dry:
                return ActionResult(True, f"[dry-run] smfCount -> {bk['doc'].get('count')}, then one SMF restart", True)
            col.update_one({"_id": "smfCount"}, {"$set": {"count": bk["doc"].get("count")}})
        else:
            back = bk.get("docs") or bk.get("removed") or []
            absent = [d for d in back if not col.find_one({"_id": d["_id"]}, {"_id": 1})]
            old = bk.get("repointed") or []
            if dry:
                return ActionResult(True, f"[dry-run] re-insert {len(absent)} of {len(back)}, put back {len(old)} in "
                                          f"{db}.{coll}", True)
            if absent:
                col.insert_many(absent, ordered=False)
            for d in old:
                col.replace_one({"_id": d["_id"]}, d)
            here = sum(1 for d in back if col.find_one({"_id": d["_id"]}, {"_id": 1}))
            return ActionResult(here == len(back), f"{db}.{coll}: {len(absent)} re-inserted, {len(old)} put back "
                                                   f"({here}/{len(back)} present) from {name}")
    out = datapath._hk(["-n", TOSSICORE_NS, "rollout", "restart", "deploy/smf"])
    st = datapath._hk(["-n", TOSSICORE_NS, "rollout", "status", "deploy/smf", "--timeout=180s"], timeout=200)
    _CACHE_RESTART["smf"] = time.time()
    return ActionResult("successfully rolled out" in st, f"smfCount -> {bk['doc'].get('count')} from {name}; "
                                                          f"{out.strip()[-60:]} | {st.strip()[-60:]}")


TTL_INDEX = f"{TAG.replace('-', '_')}_ttl_expireAt"


def _ensure_ttl_index(a, authz, dry):
    """{} — DATA (guarded): create the TTL index the NRF's registration expiry needs (NfProfile.expireAt,
    expireAfterSeconds 0), so MongoDB removes a registration once its NF stops heart-beating. Target and preconditions
    come from the CP agent's measured nrf-profile-expiry fact, never from the model: refused when the fact is not
    failing, when an expired registration still heartbeats (a live NF would lose its registration) or for any other
    target. The expired registrations are backed up first; the undo drops the index and puts them back."""
    import datetime as _dt
    from pymongo import MongoClient  # type: ignore
    from TossiANAF_core.model import ActionResult
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    f = next((x for x in _cp_facts() if x.get("id") == "nrf-profile-expiry"), None)
    if not f:
        return ActionResult(False, "refused: the CP agent's nrf-profile-expiry fact is not available", dry)
    if f.get("status") != "fail":
        return ActionResult(True, f"nothing to do — {str(f.get('evidence') or '')[:160]}", dry, noop=not dry)
    if f.get("live_expired"):
        return ActionResult(False, f"refused: expired registration(s) {f['live_expired']} still heartbeat — a TTL index "
                                   f"would remove a live NF's registration", dry)
    db, coll, field = str(f.get("db") or ""), f.get("collection"), f.get("field")
    if not db or (coll, field) != ("NfProfile", "expireAt"):
        return ActionResult(False, f"refused: unexpected target {db}.{coll}.{field}", dry)
    uri = os.getenv("TOSSICORE_MONGO_WRITE_URI", f"mongodb://mongodb-headless.{TOSSICORE_NS}:27017/?replicaSet=rs0")
    with MongoClient(target.mongo_uri(uri), serverSelectionTimeoutMS=5000) as c:
        col = c[db][coll]
        if any(list(dict(i.get("key") or {})) == [field] and i.get("expireAfterSeconds") is not None
               for i in col.list_indexes()):
            return ActionResult(True, f"{db}.{coll} already has a TTL index on {field} (no-op)", dry, noop=not dry)
        docs = list(col.find({field: {"$lt": _dt.datetime.now(_dt.timezone.utc)}}))
        if dry:
            return ActionResult(True, f"[dry-run] would back up the {len(docs)} expired registration(s) and create TTL "
                                      f"index {TTL_INDEX} on {db}.{coll}.{field} (expireAfterSeconds 0) — MongoDB then "
                                      f"removes them within about a minute", True)
        path = _data_backup("nrf-expired-profiles", {"db": db, "coll": coll, "docs": docs, "index": TTL_INDEX})
        col.create_index([(field, 1)], expireAfterSeconds=0, name=TTL_INDEX)
    return ActionResult(True, f"created TTL index {TTL_INDEX} on {db}.{coll}.{field} (expireAfterSeconds 0): MongoDB "
                              f"removes the {len(docs)} expired registration(s) within about a minute, and from now on "
                              f"any NF that stops heart-beating (backup {os.path.basename(path)})",
                        undo={"action": "drop-ttl-index", "args": {"backup": os.path.basename(path)}})


def _drop_ttl_index(a, authz, dry):
    """{backup} — the undo of ensure-ttl-index: drop the index it created and put back the registrations it removed."""
    from bson import json_util  # type: ignore
    from pymongo import MongoClient  # type: ignore
    from TossiANAF_core.model import ActionResult
    name = os.path.basename(str(a.get("backup") or ""))
    if not name.startswith("nrf-expired-profiles-backup-") or not _DATA_RE.match(name):
        return ActionResult(False, f"refused: {name!r} is not an ensure-ttl-index backup", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    try:
        with open(os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", name)) as fh:
            bk = json_util.loads(fh.read())
    except (OSError, ValueError) as e:
        return ActionResult(False, f"backup {name} unreadable: {e}", dry)
    db, coll, index, docs = bk.get("db"), bk.get("coll"), bk.get("index") or TTL_INDEX, bk.get("docs") or []
    if dry:
        return ActionResult(True, f"[dry-run] would drop {index} on {db}.{coll} and put back {len(docs)} registration(s)",
                            True)
    uri = os.getenv("TOSSICORE_MONGO_WRITE_URI", f"mongodb://mongodb-headless.{TOSSICORE_NS}:27017/?replicaSet=rs0")
    with MongoClient(target.mongo_uri(uri), serverSelectionTimeoutMS=5000) as c:
        col = c[db][coll]
        if index in [i.get("name") for i in col.list_indexes()]:
            col.drop_index(index)
        absent = [d for d in docs if not col.find_one({"_id": d["_id"]}, {"_id": 1})]
        if absent:
            col.insert_many(absent, ordered=False)
    return ActionResult(True, f"dropped {index} on {db}.{coll}; put back {len(absent)} registration(s) from {name}")


def _undo(path: str) -> dict:
    return {"action": "restore-upf-backup", "args": {"backup": os.path.basename(path)}}


_BACKUP_RE = re.compile(r"^upf-(route|configmap)-backup-\d+\.json$")


_UPF_CFG = {"t": 0.0, "inst": None, "applied": None}   # when / which UPF the last pipeline-config fix touched
UPF_CONF_TARGET = "/opt/bess/bessctl/conf/upf.jsonc"


def _mount_upf_config(a, authz, dry):
    """Make the UPF pipeline build from its CONFIGURED upf.jsonc: mount the ConfigMap's key over the image's default file
    (subPath, exactly ONCE — a duplicate mount makes the pod invalid and upf-0 is never created), then restart upf-0 so
    the pipeline rebuilds from it. The operator's own fix (aether-ims 2026-08-19; same trap on this core). The
    StatefulSet is backed up first; a restart of upf-0 clears the BESS routes — routectl re-adds them (a learned fix)."""
    import json as _j
    import os as _o
    from TossiANAF_core.model import ActionResult
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    # WHICH UPF (live 2026-10-16: upf2 — made by a scale-out — ran its image's upf.jsonc for 16 h; this fix knew only
    # the primary): the instance given, else the one the detector matched, else the primary
    inst = str(a.get("upf") or _UPF_CFG.get("inst") or "").strip()
    tgt = _upf_target({"upf": inst})
    if not tgt:
        return ActionResult(False, f"refused: {inst!r} is not a UPF instance ('<namespace>/<pod>')", dry)
    ns, pod = tgt
    raw = datapath._hk(["-n", ns, "get", "sts", "upf", "-o", "json"]) or "{}"
    try:
        sts = _j.loads(raw)
        spec = sts["spec"]["template"]["spec"]
    except (ValueError, KeyError):
        return ActionResult(False, f"cannot read StatefulSet upf in {ns}: {raw[:160]}", dry)
    vol = next((v["name"] for v in spec.get("volumes") or [] if (v.get("configMap") or {}).get("name") == "upf"), None)
    ci = next((i for i, c in enumerate(spec.get("containers") or []) if c.get("name") == "bessd"), None)
    if vol is None or ci is None:
        return ActionResult(False, f"StatefulSet upf in {ns} has no ConfigMap-upf volume ({vol}) or no bessd container", dry)
    mounts = spec["containers"][ci].get("volumeMounts") or []
    have = [i for i, m in enumerate(mounts) if m.get("mountPath") == UPF_CONF_TARGET]
    ops = []
    if not have:
        ops.append({"op": "add", "path": f"/spec/template/spec/containers/{ci}/volumeMounts/-",
                    "value": {"name": vol, "mountPath": UPF_CONF_TARGET, "subPath": "upf.jsonc"}})
    for i in sorted(have[1:], reverse=True):                     # duplicates: keep one (highest index first)
        ops.append({"op": "remove", "path": f"/spec/template/spec/containers/{ci}/volumeMounts/{i}"})
    if dry:
        return ActionResult(True, f"[dry-run] would patch StatefulSet upf in {ns} ({len(ops)} op(s)) and restart {pod}", True)
    backup = _o.path.join(_o.path.dirname(config.MEMORY_PATH) or ".", f"upf-sts-backup-{ns}-{int(time.time())}.json")
    _o.makedirs(_o.path.dirname(backup), exist_ok=True)          # a fresh server has no state folder yet
    with open(backup, "w") as fh:
        fh.write(raw)
    if ops:
        out = datapath._hk(["-n", ns, "patch", "sts", "upf", "--type=json", "-p", _j.dumps(ops)])
        if "patched" not in out:
            return ActionResult(False, f"StatefulSet patch refused in {ns}: {out[:200]} (backup {backup})")
    _UPF_CFG["t"], _UPF_CFG["applied"] = time.time(), (None if ns == TOSSICORE_NS and pod == "upf-0" else f"{ns}/{pod}")
    out = datapath._hk(["-n", ns, "delete", "pod", pod, "--wait=false"])
    return ActionResult(True, f"upf.jsonc from ConfigMap upf mounted over {UPF_CONF_TARGET} in UPF {ns}/{pod} "
                              f"({len(ops)} change(s)); {pod} restarting so the pipeline rebuilds from it: "
                              f"{out.strip()[:120]} (StatefulSet backup {backup})")


def upf_config_applied() -> Kpi:
    """Healthy once the UPF agent reports the pipeline runs its configured settings — read AFTER the last change."""
    inst = _UPF_CFG.get("applied")
    fid = f"upf-pipeline-config:{inst}" if inst else "upf-pipeline-config"
    f = next((x for x in _cp_facts() if x["id"] == fid), None)
    if not f or float(f.get("collected_at") or 0) < _UPF_CFG["t"] + 20:
        return Kpi("upf_config_applied", None, None, "no fresh UPF pipeline-config fact since the change")
    ok = f.get("status") == "ok"
    return Kpi("upf_config_applied", 1.0 if ok else 0.0, ok, str(f.get("evidence"))[:160])


def _upf_config_drift(s: Signals) -> Match:
    """The UPF runs a pipeline built from other settings than configured — acted on only while a gNB is connected
    (the operator's rule: datapath faults wait for live traffic)."""
    fs = {f["id"]: f for f in s.facts}
    g = fs.get("gnb-n2")
    # EVERY UPF, the primary first: a scaled-out one has its own fact (upf-pipeline-config:<namespace>/<pod>)
    bad = sorted((f for f in s.facts if (f["id"] == "upf-pipeline-config" or f["id"].startswith("upf-pipeline-config:"))
                  and f.get("status") == "fail"), key=lambda f: f["id"] != "upf-pipeline-config")
    if not bad or not g or g.get("status") != "ok":
        return Match(0.0, [])
    f = bad[0]
    _UPF_CFG["inst"] = f.get("upf")                     # the fix acts on THIS UPF (None: the primary)
    return Match(0.95, [f"{f['id']} FAILED [{f.get('source')}]: {str(f.get('evidence'))[:300]}",
                        f"gnb-n2: {str(g.get('evidence'))[:120]}"])


def _restore_upf_backup(a, authz, dry):
    """Put back what set-upf-route / set-upf-config changed, from the backup that change wrote (the rollback when
    a change harmed the stack). Only this agent's own UPF route/ConfigMap backups; the restore is verified."""
    import json as _j
    import os as _o
    from TossiANAF_core.model import ActionResult
    name = _o.path.basename(str(a.get("backup") or ""))
    m = _BACKUP_RE.match(name)
    if not m:
        return ActionResult(False, f"refused: {name!r} is not a UPF route/ConfigMap backup of this agent", dry)
    path = _o.path.join(_o.path.dirname(config.MEMORY_PATH) or ".", name)
    try:
        with open(path) as fh:
            bk = _j.load(fh)
    except (OSError, ValueError) as e:
        return ActionResult(False, f"backup {name} unreadable: {e}", dry)
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    if m.group(1) == "route":
        dst, old = str(bk.get("dst") or ""), str(bk.get("old") or "").strip()
        if not dst:
            return ActionResult(False, f"backup {name} names no destination", dry)
        cmds = [f"ip route replace {line.strip()}" for line in old.splitlines() if line.strip()] or [f"ip route del {dst}"]
        if dry:
            return ActionResult(True, f"[dry-run] in upf-0: {' ; '.join(cmds)}", True)
        pid = _upf_netns_pid()
        if not pid:
            return ActionResult(False, "no running UPF (bessd in upf-0, or the eUPF) to reach its network namespace", dry)
        ns = f"nsenter -t {pid} -n"
        outs = [node_tools.node_exec(f"{ns} {c}") for c in cmds]
        now = node_tools.node_exec(f"{ns} ip route show {dst}").strip()
        ok = now == old
        return ActionResult(ok, f"upf-0: {' ; '.join(cmds)} -> route for {dst} is now {now or 'none'} "
                                f"({'restored' if ok else 'NOT what it was: ' + (old or 'none')}) "
                                f"{' '.join(o for o in outs if o.strip())[:120]}")
    text = ((bk.get("data") or {}).get("upf.jsonc") or "")
    if not text:
        return ActionResult(False, f"backup {name} holds no upf.jsonc", dry)
    if dry:
        return ActionResult(True, f"[dry-run] put back upf.jsonc from {name}", True)
    datapath._hk(["-n", TOSSICORE_NS, "patch", "configmap", "upf", "--type=merge", "-p", _j.dumps({"data": {"upf.jsonc": text}})])
    for _ in range(36):                                 # until the pod's mounted file is the old one again
        seen = datapath._hk(["-n", TOSSICORE_NS, "exec", "upf-0", "-c", "pfcp-agent", "--", "cat", "/tmp/conf/upf.jsonc"])
        if (seen or "").strip() == text.strip():
            return ActionResult(True, f"upf.jsonc restored from {name}; visible in the pod")
        time.sleep(5)
    return ActionResult(False, f"upf.jsonc restored from {name} in the ConfigMap, but the pod did not see it within 3 min")


def upf_routes_ok() -> Kpi:
    started = _routectl_started()
    fs = {f["id"]: f for f in _cp_facts()}
    need = [fs.get(k) for k in ("routectl-connected", "bess-access-routes", "bess-core-routes")]
    if not started or any(f is None or f.get("collected_at", 0) < started + 15 for f in need):
        return Kpi("upf_routes_ok", None, None, "no UPF facts since routectl restarted yet")
    bad = [f["id"] for f in need if f["status"] != "ok"]
    return Kpi("upf_routes_ok", 0.0 if bad else 1.0, not bad, f"failing: {bad or 'none'}")


# plain-TCP metrics port: probing the TLS SBI port logged 'TLS handshake error' every 5 s
_AMF_PROBE = {"tcpSocket": {"port": 9089}, "initialDelaySeconds": AMF_GATE_S, "periodSeconds": 5}
AMF_CTX_COLL = "amf.data.amfState"     # its database is found by what it holds (coredb "amf": tossi_amf on TossiCore)
STALE_MIN_EVENTS, STALE_RECENT_S = 3, 120


def _amf_stale_context(s: Signals) -> Match:
    gnb = next((f for f in s.facts if f["id"] == "gnb-n2"), None)
    f = next((x for x in s.facts if x["id"] == "amf-stale-ue-context" and x["status"] == "fail"), None)
    if not f or not gnb or gnb["status"] != "ok":
        return Match(0.0, [])
    # ongoing harm only: repeated stale use, the latest one recent, AND a UE failing now (a stale use during a
    # recovery that then succeeded must not restart a working AMF)
    now = time.time()
    n = int((re.search(r"exist (\d+)x", f["evidence"]) or [0, 0])[1])
    ue_fail = [x for x in s.facts if x["id"].startswith(("pdu:", "ue:")) and x["status"] == "fail"
               and now - float(x.get("at") or x.get("since") or 0) <= 1800] + \
              [x for x in s.facts if x["id"] == "sbi-dead-peer" and x["status"] == "fail"]
    if n < STALE_MIN_EVENTS or not ue_fail:              # the UE's latest session failed (it may have stopped retrying)
        return Match(0.0, [])
    purged = _LAST_PURGE.get("t", 0)
    if time.time() - purged < AMF_MIN_AGE_S:            # purged + restarted recently: do not loop
        return Match(0.0, [])
    return Match(0.95, [f"amf-stale-ue-context FAILED [{f['source']}]: {f['evidence'][:300]}"])


_LAST_PURGE: dict = {}


def _purge_amf_ue_context(a, authz, dry):
    """Delete the AMF's persisted UE context(s) named by GUTI (from the amf-stale-ue-context fact) after saving
    them to the agent's memory dir (the rollback). The phone's next NAS message then finds no context and
    registers afresh. Scope: only the named GUTIs; with no GUTI named, every persisted context of the AMF."""
    import json as _j
    import os as _o
    from pymongo import MongoClient  # type: ignore
    from TossiANAF_core.model import ActionResult
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    fs = {f["id"]: f for f in _cp_facts()}
    gutis = list((fs.get("amf-stale-ue-context") or {}).get("gutis") or a.get("gutis") or [])
    flt = {"guti": {"$in": gutis}} if gutis else {}
    uri = _o.getenv("TOSSICORE_MONGO_WRITE_URI", f"mongodb://mongodb-headless.{TOSSICORE_NS}:27017/?replicaSet=rs0")
    from TossiANAF_core import coredb
    with MongoClient(target.mongo_uri(uri), serverSelectionTimeoutMS=4000) as c:
        amf_db = coredb.db_for(c, "amf")
        if not amf_db:
            return ActionResult(False, "no database here holds the AMF's UE contexts (amf.data.amfState)", dry)
        col = c[amf_db][AMF_CTX_COLL]
        docs = list(col.find(flt))
        if dry:
            return ActionResult(True, f"[dry-run] would delete {len(docs)} AMF UE context(s) {gutis or 'all'}", True)
        if not docs:
            return ActionResult(True, "no persisted AMF UE context to purge", noop=True)
        path = _data_backup("amf-ue-context", {"db": amf_db, "coll": AMF_CTX_COLL, "docs": docs})
        n = col.delete_many({"_id": {"$in": [d["_id"] for d in docs]}}).deleted_count
    _LAST_PURGE["t"] = time.time()
    return ActionResult(n == len(docs), f"deleted {n} persisted AMF UE context(s) "
                        f"{[d.get('supi') for d in docs]} (backup {path})", undo=_data_undo(path))


# ---- NRF: registrations of replaced NF instances (their IPs belong to no pod/service) ----
def _nrf_stale(s: Signals) -> Match:
    f = next((x for x in s.facts if x["id"] == "nrf-stale-profiles" and x["status"] == "fail"), None)
    if not f or not f.get("stale"):
        return Match(0.0, [])
    return Match(0.95, [f"nrf-stale-profiles FAILED [{f['source']}]: {f['evidence'][:300]}"])


def _deregister_stale_nf(a, authz, dry):
    """Remove NRF registrations of NF instances that no longer exist: re-checked here (their IPs on no pod or
    service NOW, and another instance of the same type is live), copied to a backup, then deleted."""
    import json as _j
    import os as _o
    from pymongo import MongoClient  # type: ignore
    from TossiANAF_core.model import ActionResult
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    fs = {f["id"]: f for f in _cp_facts()}
    stale = (fs.get("nrf-stale-profiles") or {}).get("stale") or []
    # DEAD = no heartbeat for 10 min. An instance still heart-beating is ALIVE: never deleted (it would
    # re-register the same stale address, and deleting a live NF's registration breaks discovery of it)
    ids = [x["id"] for x in stale if not x.get("moved_to") and (x.get("hb_age") is None or x["hb_age"] > 600)]
    moved = {x["id"]: x["moved_to"] for x in stale if x.get("moved_to")}
    if not ids and not moved:
        return ActionResult(True, "no stale NRF registration to repair", noop=not dry)
    pods = _j.loads(datapath._hk(["-n", TOSSICORE_NS, "get", "pods", "-o", "json"]) or "{}").get("items") or []
    svcs = _j.loads(datapath._hk(["-n", TOSSICORE_NS, "get", "services", "-o", "json"]) or "{}").get("items") or []
    owned = {(p.get("status") or {}).get("podIP") for p in pods}
    for sv in svcs:
        owned |= {sv.get("spec", {}).get("clusterIP"), *(sv.get("spec", {}).get("externalIPs") or [])}
    uri = _o.getenv("TOSSICORE_MONGO_WRITE_URI", f"mongodb://mongodb-headless.{TOSSICORE_NS}:27017/?replicaSet=rs0")
    from TossiANAF_core import coredb
    with MongoClient(target.mongo_uri(uri), serverSelectionTimeoutMS=4000) as c:
        db = coredb.db_for(c, "nrf")
        if not db:
            return ActionResult(False, "no database here holds the NRF's registrations (NfProfile)", dry)
        col = c[db]["NfProfile"]
        allp = list(col.find({}))
        dead = []
        from TossiANAF_core.checks import nf_addresses as every, repoint_nf
        for p in allp:
            ips = every(p)
            live_same = [q for q in allp if q.get("nfType") == p.get("nfType") and q is not p and every(q) & owned]
            if p.get("nfInstanceId") in ids and ips and not ips & owned and live_same:
                dead.append(p)
        # a MOVED instance (alive, heartbeating from a new pod IP) is re-pointed, never removed: removing it only
        # makes it re-register with the same stale address
        movers = [p for p in allp if p.get("nfInstanceId") in moved and moved[p["nfInstanceId"]] in owned]
        if dry:
            return ActionResult(True, f"[dry-run] remove {[(p.get('nfType'), p.get('nfInstanceId')) for p in dead]}; "
                                      f"re-point {[(p.get('nfInstanceId'), moved[p['nfInstanceId']]) for p in movers]}", True)
        if not dead and not movers:
            return ActionResult(True, "re-check: none of them is stale any more")
        path = _data_backup("nrf-profiles", {"db": db, "coll": "NfProfile", "removed": dead, "repointed": movers})
        n = col.delete_many({"_id": {"$in": [p["_id"] for p in dead]}}).deleted_count if dead else 0
        for p in movers:
            # every occurrence of a dead address in the registration (ipv4Addresses, ipEndPoints AND the
            # apiPrefix URLs other NFs build their requests from) -> where the instance heartbeats from now
            col.replace_one({"_id": p["_id"]}, repoint_nf(p, every(p) - owned, moved[p["nfInstanceId"]]))
    return ActionResult(True, f"removed {n} dead NRF registration(s) "
                        f"{[(p.get('nfType'), str(p.get('nfInstanceId'))[:8]) for p in dead]}; re-pointed "
                        f"{[(p.get('nfType'), str(p.get('nfInstanceId'))[:8], moved[p['nfInstanceId']]) for p in movers]} "
                        f"(backup {path})", undo=_data_undo(path))


def nrf_profiles_ok() -> Kpi:
    f = {x["id"]: x for x in _cp_facts()}.get("nrf-stale-profiles")
    if not f or f.get("collected_at", 0) < time.time() - 90:
        return Kpi("nrf_profiles_ok", None, None, "no fresh NRF fact")
    return Kpi("nrf_profiles_ok", 1.0 if f["status"] == "ok" else 0.0, f["status"] == "ok", f["evidence"][:120])


# ---- an NF keeps calling an address the NRF no longer lists: its discovery cache is stale -> restart it ----
_CALLER_NFS = ("smf", "amf", "ausf", "udm", "udr", "pcf", "nssf", "nrf", "webui", "upf-adapter")
# NFs whose calls come from a DISCOVERY cache (a restart makes them discover again). Not the NRF: it discovers no
# one — it calls the callback addresses stored in its subscriptions (MongoDB), which a restart does not change
# (2026-09-28: 52 subscriptions to dead AMF/SMF pod addresses; restarting the NRF would not have removed one).
_DISCOVERING_NFS = tuple(c for c in _CALLER_NFS if c != "nrf")
_CACHE_RESTART: dict = {}


def _stale_discovery_cache(s: Signals) -> Match:
    dead = next((f for f in s.facts if f["id"] == "sbi-dead-peer" and f["status"] == "fail"), None)
    nrf = next((f for f in s.facts if f["id"] == "nrf-stale-profiles"), None)
    if not dead or not nrf or nrf["status"] != "ok" or dead.get("registered"):
        return Match(0.0, [])                             # the NRF still lists it: that is the other fault
    callers = [c for c in dead.get("callers") or [] if c in _DISCOVERING_NFS
               and time.time() - _CACHE_RESTART.get(c, 0) >= AMF_MIN_AGE_S]
    if not callers or time.time() - float(dead.get("last_at") or 0) > 300:
        return Match(0.0, [])
    return Match(0.95, [f"sbi-dead-peer FAILED [{dead['source']}]: {dead['evidence'][:240]}",
                        f"nrf-stale-profiles ok: {nrf['evidence'][:120]} — so {callers} use a CACHED address"])


def _restart_stale_callers(a, authz, dry):
    """Restart each NF that keeps dialing an address no pod has while the NRF is already correct (its
    discovery cache is stale). The AMF gets its gated restart; others a rollout restart. Once per 10 min each."""
    from TossiANAF_core.model import ActionResult
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    f = {x["id"]: x for x in _cp_facts()}.get("sbi-dead-peer") or {}
    callers = [c for c in f.get("callers") or [] if c in _DISCOVERING_NFS
               and time.time() - _CACHE_RESTART.get(c, 0) >= AMF_MIN_AGE_S]
    if not callers:
        return ActionResult(True, "no NF with a stale cached address (re-check)")
    if dry:
        return ActionResult(True, f"[dry-run] restart {callers}", True)
    done = []
    for c in callers:
        if c == "amf":
            r = _restart_amf_gated({}, True, False)
        else:
            out = datapath._hk(["-n", TOSSICORE_NS, "rollout", "restart", f"deploy/{c}"])
            st = datapath._hk(["-n", TOSSICORE_NS, "rollout", "status", f"deploy/{c}", "--timeout=180s"], timeout=200)
            r = ActionResult("successfully rolled out" in st, f"{out.strip()[-80:]} | {st.strip()[-80:]}")
        _CACHE_RESTART[c] = time.time()
        done.append(f"{c}: {'ok' if r.ok else 'FAILED'} ({r.detail[:100]})")
    return ActionResult(all("ok" in d.split(":")[1][:4] for d in done), "; ".join(done))


def dead_peers_cleared() -> Kpi:
    f = {x["id"]: x for x in _cp_facts()}.get("sbi-dead-peer")
    if not f or f.get("collected_at", 0) < time.time() - 90:
        return Kpi("dead_peers_cleared", None, None, "no fresh dead-peer fact")
    last = float(f.get("last_at") or 0)
    ok = f["status"] == "ok" or last < max(_CACHE_RESTART.values() or [0])
    return Kpi("dead_peers_cleared", 1.0 if ok else 0.0, ok, f["evidence"][:120])


# ---- SMF assigns UE addresses outside the pool: its per-instance counter drifted with every restart ----
def _smf_pool_drift(s: Signals) -> Match:
    f = next((x for x in s.facts if x["id"] == "ue-ip-pool" and x["status"] == "fail"), None)
    if not f or not (f.get("smf_count") or 0) > 1:
        return Match(0.0, [])
    if time.time() - _CACHE_RESTART.get("smf", 0) < AMF_MIN_AGE_S:
        return Match(0.0, [])                             # the SMF was restarted < 10 min ago: not again yet
    return Match(0.95, [f"ue-ip-pool FAILED [{f['source']}]: {f['evidence'][:260]}"])


def _reset_smf_ip_allocator(a, authz, dry):
    """The SMF derives UE addresses from an instance counter (<smf db>.counter smfCount) that grows on
    every SMF start; above 1 the addresses leave the configured pool. Back up the counter, set it so the next
    start is instance 1, restart the SMF ONCE, confirm it initialised as smfCount 1."""
    import json as _j
    import os as _o
    from pymongo import MongoClient  # type: ignore
    from TossiANAF_core.model import ActionResult
    if not authz:
        return ActionResult(False, "BLOCKED (authz)", dry)
    uri = _o.getenv("TOSSICORE_MONGO_WRITE_URI", f"mongodb://mongodb-headless.{TOSSICORE_NS}:27017/?replicaSet=rs0")
    from TossiANAF_core import coredb
    with MongoClient(target.mongo_uri(uri), serverSelectionTimeoutMS=5000) as c:
        smf_db = coredb.db_for(c, "smf") or coredb.default_name("smf")
        col = c[smf_db]["counter"]
        doc = col.find_one({"_id": "smfCount"})
        if not doc:
            return ActionResult(False, f"no smfCount counter in {smf_db}", dry)
        if dry:
            return ActionResult(True, f"[dry-run] smfCount {doc.get('count')} -> 1, then one SMF restart", True)
        path = _data_backup("smf-counter", {"db": smf_db, "coll": "counter", "doc": doc})
        col.update_one({"_id": "smfCount"}, {"$set": {"count": 1}})
    out = datapath._hk(["-n", TOSSICORE_NS, "rollout", "restart", "deploy/smf"])
    st = datapath._hk(["-n", TOSSICORE_NS, "rollout", "status", "deploy/smf", "--timeout=180s"], timeout=200)
    _CACHE_RESTART["smf"] = time.time()
    return ActionResult("successfully rolled out" in st, f"smfCount {doc.get('count')} -> 1 (backup {path}); "
                        f"{out.strip()[-60:]} | {st.strip()[-60:]}", undo=_data_undo(path))


def smf_instance_one() -> Kpi:
    log = datapath._hk(["-n", TOSSICORE_NS, "logs", "deploy/smf", "-c", "smf", "--tail=4000"], timeout=60)
    m = re.findall(r"init smfCount (\d+)", log or "")
    if not m:
        return Kpi("smf_instance_one", None, None, "SMF has not logged its instance counter yet")
    return Kpi("smf_instance_one", 1.0 if m[-1] == "1" else 0.0, m[-1] == "1", f"SMF initialised as smfCount {m[-1]}")


def _restart_amf_gated(a, authz, dry):
    """Restart the AMF so N2 is never taken before it has its served PLMN/TAC: the pod gets a readiness gate
    (tcp SBI after AMF_GATE_S) — kube-proxy routes the N2 service only to Ready pods, and the rolling update
    keeps the old AMF serving until the new one is Ready. Adding the gate IS the restart; later restarts reuse it."""
    import json as _j
    from TossiANAF_core.model import ActionResult
    if not authz:
        return ActionResult(False, "BLOCKED (authz) restart amf", dry)
    try:
        dep = _j.loads(datapath._hk(["-n", TOSSICORE_NS, "get", "deploy", "amf", "-o", "json"]))
        c = next(x for x in dep["spec"]["template"]["spec"]["containers"] if x["name"] == "amf")
    except Exception as e:  # noqa: BLE001
        return ActionResult(False, f"cannot read deploy/amf: {type(e).__name__}: {e}", dry)
    gated = (c.get("readinessProbe") or {}).get("tcpSocket", {}).get("port") == _AMF_PROBE["tcpSocket"]["port"]
    what = "rollout restart (readiness gate present)" if gated else f"add readiness gate ({AMF_GATE_S}s) — rolls the pod"
    if dry:
        return ActionResult(True, f"[dry-run] deploy/amf: {what}", True)
    if gated:
        out = datapath._hk(["-n", TOSSICORE_NS, "rollout", "restart", "deploy/amf"])
    else:
        patch = {"spec": {"template": {"spec": {"containers": [{"name": "amf", "readinessProbe": _AMF_PROBE}]}}}}
        out = datapath._hk(["-n", TOSSICORE_NS, "patch", "deploy", "amf", "--type=strategic", "-p", _j.dumps(patch)])
    st = datapath._hk(["-n", TOSSICORE_NS, "rollout", "status", "deploy/amf", "--timeout=180s"], timeout=200)
    return ActionResult("successfully rolled out" in st, f"{what}: {out.strip()[-160:]} | {st.strip()[-160:]}", False)


def _restart_amf_fresh(a, authz, dry):
    """Stop the AMF, purge the UE contexts it persisted (backed up), start it again behind its readiness gate — IN THAT
    ORDER: a purge while an AMF runs is undone (live 2026-10-21 16:11: purged, then the old AMF of the rolling restart
    wrote the contexts back and the new one loaded 3 unreadable ones 2 s after it started)."""
    import json as _j
    from TossiANAF_core.model import ActionResult
    if not authz:
        return ActionResult(False, "BLOCKED (authz) restart amf fresh", dry)
    if dry:
        return ActionResult(True, "[dry-run] deploy/amf: scale 0 -> purge persisted UE contexts -> gate -> scale 1", True)
    steps = [datapath._hk(["-n", TOSSICORE_NS, "scale", "deploy/amf", "--replicas=0"]).strip()[-80:]]
    for _ in range(30):                                  # every AMF process gone before the purge
        if not datapath._hk(["-n", TOSSICORE_NS, "get", "pods", "-l", "app=amf", "-o", "name"]).strip():
            break
        time.sleep(2)
    pr = _purge_amf_ue_context({}, authz, False)
    steps.append(pr.detail[:160])
    try:                                                 # the readiness gate (kept from an earlier gated restart)
        dep = _j.loads(datapath._hk(["-n", TOSSICORE_NS, "get", "deploy", "amf", "-o", "json"]))
        c = next(x for x in dep["spec"]["template"]["spec"]["containers"] if x["name"] == "amf")
        if (c.get("readinessProbe") or {}).get("tcpSocket", {}).get("port") != _AMF_PROBE["tcpSocket"]["port"]:
            patch = {"spec": {"template": {"spec": {"containers": [{"name": "amf", "readinessProbe": _AMF_PROBE}]}}}}
            steps.append(datapath._hk(["-n", TOSSICORE_NS, "patch", "deploy", "amf", "--type=strategic",
                                       "-p", _j.dumps(patch)]).strip()[-80:])
    except Exception as e:  # noqa: BLE001
        steps.append(f"gate not checked: {e}")
    steps.append(datapath._hk(["-n", TOSSICORE_NS, "scale", "deploy/amf", "--replicas=1"]).strip()[-80:])
    st = datapath._hk(["-n", TOSSICORE_NS, "rollout", "status", "deploy/amf", "--timeout=180s"], timeout=200)
    _CACHE_RESTART["amf"] = time.time()
    _LAST_PURGE["t"] = time.time()
    return ActionResult(pr.ok and "successfully rolled out" in st, " | ".join(steps + [st.strip()[-100:]]),
                        undo=getattr(pr, "undo", None))


def amf_serving() -> Kpi:
    """After an AMF restart: the CP agent's facts from the NEW AMF show no handler panic and every connected
    gNB set up (NG Setup accepted)."""
    started = _amf_started()
    fs = {f["id"]: f for f in _cp_facts()}
    pan, ngs = fs.get("amf-panics"), [f for k, f in fs.items() if k.startswith("ng-setup")]
    if not started or not pan or pan.get("collected_at", 0) < started + 20:
        return Kpi("amf_serving", None, None, "no CP facts from the new AMF yet")
    bad = ([pan["id"]] if pan["status"] == "fail" else []) + [f["id"] for f in ngs if f["status"] == "fail"]
    if not ngs or any(f["status"] == "unknown" for f in ngs):
        return Kpi("amf_serving", None, None, f"gNB NG Setup not confirmed yet: {[f['evidence'][:80] for f in ngs]}")
    return Kpi("amf_serving", 0.0 if bad else 1.0, not bad, f"failing: {bad or 'none'}")


def n4_association_stable() -> Kpi:
    from tossicore_cp_agent.domain import n4_association_stable as k
    return k()


def _facts(s: Signals) -> list[dict]:
    """Node + TossiANAF pod state as facts (the probe's raw sensing, graded): each node Ready without
    pressure; no pod wedged (NotReady >= WEDGE_MIN_S with its sandbox up); no pod failing on image/crash."""
    p, out = s.probes, []
    for n, c in (p.get("nodes") or {}).items():
        press = [k for k in ("MemoryPressure", "DiskPressure", "PIDPressure") if c.get(k) == "True"]
        cap = (p.get("node_capacity") or {}).get(n) or {}
        keys = ("cpu", "memory", "hugepages-1Gi", "hugepages-2Mi")
        room = ("; capacity — allocatable " + ", ".join(f"{k} {cap['allocatable'][k]}" for k in keys
                                                       if k in cap.get("allocatable", {}))
                + "; requested by its pods " + ", ".join(f"{k} {cap['requested'][k]}" for k in keys
                                                         if k in cap.get("requested", {}))
                + (f"; one UPF instance (statefulset upf) requests: {p['upf_requests']}" if p.get("upf_requests") else "")
                if cap else "")
        out.append(fact(f"node:{n}", None if c.get("Ready") is None else (c.get("Ready") == "True" and not press),
                        "infra", f"Ready={c.get('Ready')}" + (f" pressure={press}" if press else "") + room,
                        source="k8s node conditions + kubectl describe node (allocatable / allocated)",
                        scope=f"node {n}", **({"capacity": cap} if cap else {})))
    for key, what in (("wedged_pods", "wedged (NotReady with sandbox + containers up)"),
                      ("unhealthy_pods", "failing on image pull / crash")):
        v = p.get(key)
        pods = [f"{x['ns']}/{x['pod']}" for x in v or []]
        # where each un-pullable image is on the node, measured (node_tools.with_image_presence)
        imgs = {x["image"]: x["where"] for x in v or [] if x.get("where") and x.get("image")}
        yn = {True: "has it", False: "does NOT have it", None: "unknown"}
        seen = "".join(f"; {i}: cluster runtime {yn[w.get('runtime')]}, node Docker store {yn[w.get('docker')]}"
                       for i, w in imgs.items())
        # every un-pullable image is in the node's Docker store and not in the runtime: the cause is measured
        local = bool(imgs) and all(w.get("runtime") is False and w.get("docker") is True for w in imgs.values()) \
            and all(x.get("where") for x in v or [] if re.search(r"ImagePull|ErrImage", x.get("reason") or "", re.I))
        out.append(fact(f"pods-not-{key.split('_')[0]}", None if v is None else not v, "infra",
                        (f"{len(pods)} TossiANAF pod(s) {what}: {pods[:5]}{seen}" if pods else f"no TossiANAF pod {what}"),
                        source="k8s + crictl", scope=f"namespaces {sorted(node_tools.TOSSIANAF_NS)}",
                        pods=pods,                     # ns/pod: which workloads' readiness these explain (causality)
                        **({"images": [{"image": i, **w} for i, w in imgs.items()]} if imgs else {}),
                        **({"cause_measured": True} if key == "unhealthy_pods" and local else {})))
    out += _known_good_facts()
    try:                                  # this server's end of the N3 path to a gNB / UPF on another server
        from TossiANAF_core import n3path
        out += n3path.facts()
    except Exception as e:  # noqa: BLE001 — unreadable: said, never silent
        out.append(fact("n3-path", None, "infra", f"cannot read the N3 path between servers: {e}"[:300],
                        source="host ip route get", scope="N3 between servers"))
    cp = _cp_facts()
    from infra_agent import remote        # the servers the operator registered, reached over SSH
    from TossiANAF_core import target
    # the server watch runs once, on the TossiANAF host; an instance bound to another server is that server's executor
    return out + cp + _n4_relay(cp) + ([] if target.HOST_SERVER else remote.facts())


RELAY_MIN_CHANGES = int(os.getenv("TOSSIANAF_RELAY_MIN_CHANGES", "2"))
RELAY_SETTLE_S = int(os.getenv("TOSSIANAF_RELAY_SETTLE_S", "90"))


def _n4_relay(facts: list[dict]) -> list[dict]:
    """The SMF keeps re-associating with a UPF because the heartbeat answers it gets report a CHANGED PFCP recovery
    timestamp — yet that UPF accepted every association and did not restart (its own pfcp-agent log + its container
    restarts). A UPF that did not restart has the same recovery timestamp: the changed one comes from the N4 relay
    between them (the upf-adapter), which holds a wrong recovery state. Measured from both ends (live 2026-10-15: the
    primary in this loop for 30+ min after upf2's pfcp-agent was re-rolled; the agents investigated it for minutes)."""
    n4 = next((f for f in facts if f["id"] == "n4-association-stable"), None)
    if not n4 or n4.get("status") != "fail" or int(n4.get("recovery_changed") or 0) < RELAY_MIN_CHANGES:
        return []
    tg = {str(x) for x in n4.get("targets") or []}
    hit = [f for f in facts if f["id"].startswith("n4-accept") and f.get("status") == "ok"
           and tg & ({str(a) for a in f.get("addresses") or []} | {str(f.get("node"))})]
    if not hit:
        return []
    # a UPF that restarted has a NEW timestamp: the SMF's first re-association after it is right. Only while that is
    # fresh — the loop going on past RELAY_SETTLE_S after the restart is the relay again (live 2026-10-15: a pfcp-agent
    # restart at 14:24 restarted the loop; a rule that excused it for the whole restart window kept the relay
    # undiagnosed while both UPFs looped)
    now = time.time()
    fresh = [f["id"] for f in facts if f["id"].startswith("restart:pfcp-agent") and f.get("status") == "fail"
             and now - float(f.get("finished_at") or now) < RELAY_SETTLE_S]
    if fresh:
        return []
    names = sorted({str(f.get("upf") or f["id"]) for f in hit})
    return [fact("n4-relay", False, "infra",
                 f"the SMF re-associates with UPF {names} (NodeID {sorted(tg)}) — {n4.get('recovery_changed')} heartbeat "
                 f"answers in 30 s reported a CHANGED PFCP recovery timestamp — yet that UPF accepted every association "
                 f"and its pfcp-agent did not restart: the changed timestamp comes from the N4 relay between them (the "
                 f"upf-adapter), which holds a wrong recovery state for it",
                 source=f"SMF log (via {CP_AGENT}) + UPF pfcp-agent log (via {UPF_AGENT})",
                 scope=f"N4 relay SMF <-> UPF {names}", confidence="high", cause_measured=True,
                 upfs=names, targets=sorted(tg), relay="upf-adapter")]


# --- node ontology ---------------------------------------------------------- #
def _node_desync(s: Signals) -> Match:
    ev, sc = [], 0.0
    w = s.probes.get("wedged_pods") or []
    if w:
        ev.append(f"{len(w)} pod(s) wedged — containerd sandbox READY + containers Running, but the "
                  f"pod stays NotReady in k8s (kubelet pod-worker stuck): "
                  f"{[x['ns'] + '/' + x['pod'] for x in w][:4]}")
        sc += 0.8
    return Match(min(sc, 1.0), ev)


def _node_not_ready(s: Signals) -> Match:
    ev, sc = [], 0.0
    for n, c in (s.probes.get("nodes") or {}).items():
        if c.get("Ready") not in ("True", None):
            ev.append(f"node {n} Ready={c.get('Ready')}"); sc += 0.7
        for p in ("MemoryPressure", "DiskPressure", "PIDPressure"):
            if c.get(p) == "True":
                ev.append(f"node {n} {p}=True"); sc += 0.3
    return Match(min(sc, 1.0), ev)


def _unhealthy_pods(s: Signals) -> Match:
    """RAW sensor, not a classifier: surface TossiANAF pods whose containers are unhealthy (image/crash)
    as EVIDENCE for the LLM to reason over — it decides the cause and the fix, not this function."""
    ev, sc = [], 0.0
    bad = s.probes.get("unhealthy_pods") or []
    if bad:
        ev.append("unhealthy pods: " + "; ".join(
            f"{b['ns']}/{b['pod']}[{b['container']}] {b['reason']}"
            f"{' img=' + b['image'] if b.get('image') else ''}" for b in bad[:5]))
        sc += 0.8
    return Match(min(sc, 1.0), ev)


def _invariant(prefix: str, trace_hops: tuple = ()):
    def det(s: Signals) -> Match:
        bad = [i for i in s.facts if i["id"].startswith(prefix) and i["ok"] is False]
        if not bad:
            return Match(0.0, [])
        ev = [f"{i['id']} FAILED [{i['confidence']}, {i['source']}, scope {i['scope']}]: {i['evidence']}"
              for i in bad]
        sc = 0.85
        tr = s.probes.get("datapath_trace") or {}
        if tr.get("first_failure") in trace_hops:     # the live trace fails exactly where this breaks it
            ev.append(datapath.summarize(tr))
            sc = 0.97
        return Match(sc, ev)
    return det


def _unexplained_hop(s: Signals) -> Match:
    """The scoped trace fails at an infra-owned hop but NO invariant explains it — a new failure mode.
    Surfaced with the trace as evidence so reasoning starts from where the packet died, not from guesses."""
    hop = next((f for f in s.facts if f.get("hop") and f["ok"] is False and f["owner"] == "infra"), None)
    if not hop or any(f["ok"] is False for f in s.facts if f["id"].startswith(("l2-adjacency-", "host-"))):
        return Match(0.0, [])
    return Match(0.7, [f"{hop['id']} FAILED [{hop['confidence']}, {hop['source']}, scope {hop['scope']}]: "
                       f"{hop['evidence']}", "no host invariant fails — cause not yet known"])


ONTOLOGY = [
    # ONE broad resource-layer signature so the agent NOTICES an unhealthy pod (image/crash) and hands
    # it to the LLM ReAct loop — the LLM diagnoses the specific cause + fix + who owns it. This is a
    # trigger for reasoning, NOT a per-cause if/else runbook.
    FaultSignature(
        id="resource-pod-unhealthy", name="Resource-layer pod unhealthy (image/crash)", detector=_unhealthy_pods,
        event_type="equipmentAlarm", probable_cause="underlyingResourceUnavailable", severity="critical",
        usecase="TS28.545 NE availability / image lifecycle", cause_ref="K8s container not Ready",
        root_cause="A pod in TossiANAF scope cannot become Ready (image pull / container crash). The LLM "
                   "investigates the specific cause on the node and decides the fix (or hands off).",
        attribution="infra"),
    FaultSignature(
        id="node-kubelet-pod-desync", name="Kubelet pod-worker wedged (containerd/k8s desync)",
        detector=_node_desync, event_type="equipmentAlarm",
        probable_cause="underlyingResourceUnavailable", severity="critical",
        usecase="TS28.545 NE availability / infrastructure self-recovery",
        cause_ref="kubelet PLEG/pod-worker stuck; sandbox READY + containers Running but pod NotReady",
        root_cause="The kubelet's pod worker is wedged: the containerd sandbox is up and containers "
                   "run, but the pod never becomes Ready and plain recreation recurs. Fix = a targeted "
                   "recreate of the wedged pod, or (node-wide, with approval) a kubelet restart.",
        attribution="infra"),
    FaultSignature(
        id="node-not-ready", name="Node NotReady / resource pressure", detector=_node_not_ready,
        event_type="equipmentAlarm", probable_cause="underlyingResourceUnavailable", severity="critical",
        usecase="TS28.545 NE availability", cause_ref="Kubernetes Node condition",
        root_cause="A node is NotReady or under memory/disk/PID pressure — infra intervention needed.",
        attribution="infra"),
    FaultSignature(
        id="smf-upf-not-associated", name="SMF refuses PDU sessions: UPF not associated in DataPath",
        detector=_upf_not_associated, event_type="communicationsAlarm", probable_cause="communicationsProtocolError",
        severity="critical", usecase="TS23.527 PFCP restoration after UPF restart",
        cause_ref="SMF DataPath: UPF node not in Associated state (TS 29.244 association)",
        root_cause="The SMF does not consider the UPF associated, so every PDU session establishment fails. With "
                   "the upf-adapter in the N4 path this follows a UPF restart (the adapter keeps the old "
                   "association). First fix: restart the upf-adapter; if that does not resolve it, reason further.",
        attribution="core"),
    FaultSignature(
        id="smf-upf-not-associated-persists", name="SMF still refuses PDU sessions after a upf-adapter restart",
        detector=_upf_not_associated_persists, event_type="communicationsAlarm",
        probable_cause="communicationsProtocolError", severity="critical",
        usecase="TS23.527 PFCP restoration after UPF restart",
        root_cause="The upf-adapter was restarted less than 10 minutes ago and the SMF still reports the UPF not "
                   "associated in its datapath: a restart is not the fix here. Reason from the N4 facts "
                   "(pfcp-peer, pfcp-session-rejects, n4-association-stable) — no automatic restart.",
        attribution="core"),
    FaultSignature(
        id="smf-pfcp-reassociation-loop", name="SMF keeps re-associating with the UPF (recovery timestamp changed)",
        detector=_n4_reassociation_loop, event_type="communicationsAlarm", probable_cause="communicationsProtocolError",
        severity="critical", usecase="TS23.527 PFCP restoration after UPF restart",
        cause_ref="PFCP heartbeat recovery timestamp mismatch (TS 29.244 §19A)",
        root_cause="The UPF restarted (new PFCP recovery timestamp) but the upf-adapter kept the old association, "
                   "so every heartbeat reports 'recovery timestamp changed' and the SMF re-associates again and "
                   "again, disturbing sessions. Fix: restart the upf-adapter.",
        attribution="core"),
    FaultSignature(
        id="upf-pipeline-config-drift", name="UPF pipeline built from the image's upf.jsonc, not the configured one",
        detector=_upf_config_drift, event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 user-plane transport",
        cause_ref="bess-upf up4.bess reads conf/upf.jsonc relative to /opt/bess/bessctl, not CONF_FILE",
        root_cause="The BESS pipeline was built from the image's default /opt/bess/bessctl/conf/upf.jsonc instead of the "
                   "configured ConfigMap upf (e.g. gtppsc false vs true): with the gNB's PDU-session-container "
                   "headers every uplink misses pdrLookup. Operator's fix: mount the ConfigMap's upf.jsonc over the "
                   "image file (subPath, once) and restart upf-0.",
        attribution="upf"),
    FaultSignature(
        id="upf-routes-lost", name="UPF routes lost: routectl lost bessd and never re-added them",
        detector=_upf_routes_lost, event_type="communicationsAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS28.545 user-plane transport",
        cause_ref="routectl gRPC to bessd: 'BESS daemon not connected' after a bessd restart",
        root_cause="bessd restarted (its route tables start empty) and routectl lost its connection to it and never "
                   "reconnected, so BESS has no access/core routes: every packet of every session dies in "
                   "*bad_route (5G attaches, no internet). Fix: restart the routectl container so it re-adds them.",
        attribution="core"),
    FaultSignature(
        id="amf-ue-context-unreadable", name="The AMF holds UE contexts it could not read back (crash on next use)",
        detector=_amf_ctx_unreadable, event_type="processingErrorAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS28.545 NF fault supervision",
        cause_ref="AMF log 'AMFUe Unmarshal failed' since the AMF process started",
        root_cause="The AMF persists UE contexts it cannot read back (the AMF stores an empty N1N2 transfer status); "
                   "after a restart it loads them half-initialised and the UE's next Service Request crashes it — then "
                   "the CU's NG Setup is refused on the restart and the cell goes off air. Fix: purge the persisted "
                   "contexts (backed up; the UEs register afresh) and restart the AMF behind its readiness gate.",
        attribution="core"),
    FaultSignature(
        id="smf-ue-pool-drift", name="SMF assigns UE addresses outside the configured pool (instance counter drift)",
        detector=_smf_pool_drift, event_type="processingErrorAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS28.545 NF fault supervision",
        cause_ref="SMF ip_allocator:'unique id - ip <outside pool> ... smfCount N' with N > 1",
        root_cause="The SMF derives UE addresses from a per-instance counter in MongoDB that grows on every SMF "
                   "start; after several restarts it hands out addresses outside the UE pool, which the host "
                   "routes and NAT do not cover: 5G attaches, no internet. Fix: reset the counter, restart the SMF once.",
        attribution="core"),
    FaultSignature(
        id="nf-stale-discovery-cache", name="An NF keeps calling an address the NRF no longer lists (stale cache)",
        detector=_stale_discovery_cache, event_type="communicationsAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS23.502 NF discovery",
        cause_ref="SBI calls to an address no pod/service has, while the NRF registration is already correct",
        root_cause="The calling NF cached the peer's old address when it discovered it (before the peer moved) "
                   "and keeps using the cache. Fix: restart the calling NF so it discovers the peer again.",
        attribution="core"),
    FaultSignature(
        id="nrf-stale-profiles", name="NRF still lists replaced NF instances (dead addresses)",
        detector=_nrf_stale, event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="major", usecase="TS23.502 NF discovery",
        cause_ref="NRF NfProfile REGISTERED with IPs no pod/service has (the old instance never deregistered)",
        root_cause="An NF was replaced (new pod, new IP) but its old NRF registration stayed REGISTERED, so NFs "
                   "that discover it call a dead address. Fix: remove the stale registrations (backed up).",
        attribution="core"),
    FaultSignature(
        id="bessd-flowmeasure-crash-loop", name="bessd crash loop in its FlowMeasure stats read (measure_flow on)",
        detector=_bessd_flowmeasure_loop, event_type="processingErrorAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS28.545 NF fault supervision",
        cause_ref="bessd SIGSEGV in FlowMeasure::CommandReadStats serving the pfcp-agent's preQosFlowMeasure read",
        root_cause="bessd keeps crashing inside FlowMeasure::CommandReadStats while the pfcp-agent reads flow "
                   "latency stats (enabled by measure_flow in upf.jsonc); every crash wipes all sessions and "
                   "routes. Fix the cause: measure_flow off, then restart bessd, the pfcp-agent and routectl.",
        attribution="core"),
    FaultSignature(
        id="ue-sessions-lost", name="UE sessions the SMF holds and BESS lost (measured)",
        detector=_sessions_lost_measured, event_type="communicationsAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS23.527 restoration after a UPF restart",
        cause_ref="SMF session store vs the UPF's PDR log / bessd start / PFCP connection drop",
        root_cause="The SMF still holds these UEs' sessions but BESS lost them (a bessd restart, a pfcp-agent restart, "
                   "or a dropped PFCP connection): every packet misses pdrLookup. Operator's rule: re-register every UE "
                   "lost in the event so its session is established again; a soft UE that does not come back is "
                   "restarted with its radio by its DU agent.",
        attribution="core"),
    FaultSignature(
        id="bess-session-lost", name="A live UE session BESS no longer knows (lost in a bessd restart)",
        detector=_bess_session_lost, event_type="communicationsAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS23.527 restoration after a UPF restart",
        cause_ref="pdrLookup miss for the UE's TEID; session programmed before bessd's current start",
        root_cause="bessd restarted after the UE's session was programmed and the pfcp-agent never re-programmed "
                   "it: the SMF still counts the session, the UE keeps sending, BESS drops everything. A pfcp-agent "
                   "or bessd restart does NOT bring it back (the pfcp-agent keeps no sessions, the SMF does "
                   "not re-send them — live 2026-10-17). Operator's fix: re-establish it — re-register the UE(s).",
        attribution="core"),
    FaultSignature(
        id="bess-session-lost-persists", name="Session still lost after a pfcp-agent restart",
        detector=_bess_session_lost_persists, event_type="communicationsAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS23.527 restoration after a UPF restart",
        root_cause="The SMF did not re-establish the lost session after the UPF restart: make the UE register "
                   "again (purge its AMF context, restart the AMF behind its readiness gate).",
        attribution="core"),
    FaultSignature(
        id="amf-stale-ue-context", name="AMF serves UEs from contexts bound to a gNB connection that no longer exists",
        detector=_amf_stale_context, event_type="processingErrorAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS28.545 NF fault supervision",
        cause_ref="NGAP RadioNetwork[14] unknown-local-UE-NGAP-ID / AMF 'Ran Connection is not Exist'",
        root_cause="After a gNB or AMF restart the AMF keeps (and reloads from MongoDB) UE contexts bound to the "
                   "old gNB connection: it addresses the UE with IDs the gNB no longer knows, so setups fail and "
                   "the phone loses service. A restart alone does not clear it (the context is persisted). Fix: "
                   "purge the stale persisted context(s), then restart the AMF behind its readiness gate.",
        attribution="core"),
    FaultSignature(
        id="amf-ue-context-corrupt", name="AMF handler panics on a UE's context: its PDU sessions never complete",
        detector=_amf_ue_context_corrupt, event_type="processingErrorAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS28.545 NF fault supervision",
        cause_ref="AMF N1N2MessageTransfer 500 (recovered panic in the handler) -> SMF 'N1N2Transfer failed'",
        root_cause="The AMF holds a UE context it can no longer serve (after a gNB or AMF restart): its request "
                   "handler panics on it (recovered, so the AMF looks healthy), answers the SMF with HTTP 500, and "
                   "the UE's PDU session never completes. Fix: restart the AMF behind a readiness gate so the gNB "
                   "re-attaches only once the new AMF has its PLMN/TAC.",
        attribution="core"),
    FaultSignature(
        id="amf-ue-context-corrupt-persists", name="AMF still panics after a restart",
        detector=_amf_ue_context_persists, event_type="processingErrorAlarm", probable_cause="softwareError",
        severity="critical", usecase="TS28.545 NF fault supervision",
        root_cause="The AMF was restarted less than 10 minutes ago and still panics in a handler: a restart is "
                   "not the fix — reason from the panic and the UE's history, no second restart.",
        attribution="core"),
    FaultSignature(
        id="host-upf-subnet-route-missing", name="Host lost its on-link route to the UPF N3/N6 subnet",
        detector=_invariant("host-upf-route-", ("l2-to-upf", "upf-ingress", "n6-to-host", "downlink-into-upf")),
        event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 user-plane transport",
        cause_ref="host connected route for the UPF subnet (on the access/core macvlan) vs ip route get",
        root_cause="The host no longer routes the UPF's N3/N6 subnet on-link through the interface that owns "
                   "it (the connected route was deleted), so GTP-U and N6 traffic for the UPF goes to the "
                   "default gateway. Fix: restore the connected route on that interface.",
        attribution="infra"),
    FaultSignature(
        id="host-upf-l2-adjacency", name="UPF pod macvlan is on a different NIC than the host's access/core",
        detector=_invariant("l2-adjacency-", ("upf-ingress", "n6-to-host", "downlink-into-upf")),
        event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 user-plane transport",
        cause_ref="Multus NAD master vs host macvlan parent (sibling macvlans only talk on the same parent)",
        root_cause="The UPF pod's access/core macvlans hang off a different parent NIC than the host macvlans "
                   "that carry the gNB route, neighbour pins and NAT, so GTP-U the host sends to the UPF "
                   "leaves on the wrong wire and never reaches BESS: 5G attaches, no internet. Fix: point "
                   "the NAD master at the host's NIC and recreate the UPF pod.",
        attribution="infra"),
    FaultSignature(
        id="host-datapath-hop-unexplained", name="User-plane hop fails on the infra side (no invariant explains it)",
        detector=_unexplained_hop,
        event_type="communicationsAlarm", probable_cause="communicationsSubsystemFailure",
        severity="critical", usecase="TS28.545 user-plane transport",
        root_cause="The session's packets die at an infra-owned hop of the scoped trace, and none of the "
                   "known host invariants fails. Investigate that hop from the trace evidence.",
        attribution="infra"),
    FaultSignature(
        id="known-good-drift", name="This server differs from its last known-good state",
        detector=_invariant("known-good:"),
        event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 stack restore after reboot",
        cause_ref="the live host (cluster service; every host dependency of the workloads meant to run here — NICs, "
                  "addresses, routes, forwarding, VFs, PCI drivers, hugepages, PTP daemons and their files) vs the "
                  "record taken while the stack served with the configuration in force now",
        root_cause="Something the stack depended on while it delivered service is missing now (typically after a "
                   "reboot or a wiped network): fix by restoring exactly the recorded state.",
        attribution="infra"),
    FaultSignature(
        id="host-dependency-lost", name="A host dependency of the running RAN is not as it was while healthy",
        detector=_invariant("host-dep:"),
        event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 RAN host prerequisites",
        cause_ref="the DU's radio config (addresses, interfaces, PCI devices) resolved on the host vs the state "
                  "remembered while that same config ran healthy",
        root_cause="A host resource the running radio config depends on differs from what it was while the DU ran "
                   "healthy on this config (a NIC left down, its address or MTU lost — typically after a reboot). "
                   "Fix: restore exactly the remembered state and persist it; no carrier needs the cable or power.",
        attribution="infra"),
    FaultSignature(
        id="host-upf-neighbor-stale", name="Host neighbour entry for the UPF N3/N6 points at a stale MAC",
        detector=_invariant("host-neighbor-", ("l2-to-upf", "upf-ingress")),
        event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 user-plane transport",
        cause_ref="host ip neigh (pinned, BESS does not answer ARP) vs the UPF pod's current MAC",
        root_cause="The host's pinned neighbour entry for the UPF N3/N6 address carries an old MAC (the UPF "
                   "pod was recreated with a new MAC). Frames toward the UPF go to a MAC nobody owns and "
                   "are lost before BESS: 5G attaches, no internet. Fix: re-pin to the UPF's current MAC.",
        attribution="infra"),
    FaultSignature(
        id="host-ue-pool-route-missing", name="Host has no route for the UE pool back into the UPF N6",
        detector=_invariant("host-ue-pool-route", ("downlink-into-upf",)),
        event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 user-plane transport",
        root_cause="Replies to UE addresses cannot reach the UPF: no host route for the UE pool via the UPF "
                   "N6 address.", attribution="infra"),
    FaultSignature(
        id="host-ue-pool-nat-missing", name="No NAT for the UE pool on the internet egress",
        detector=_invariant("host-ue-pool-nat", ("nat-out",)),
        event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 user-plane transport",
        root_cause="UE traffic leaves the UPF but is not masqueraded out of the host's internet interface.",
        attribution="infra"),
    FaultSignature(
        id="host-ip-forward-off", name="Host IP forwarding disabled",
        detector=_invariant("host-ip-forward"),
        event_type="communicationsAlarm", probable_cause="configurationOrCustomizationError",
        severity="critical", usecase="TS28.545 user-plane transport",
        root_cause="net.ipv4.ip_forward=0 on the host: user-plane traffic cannot be forwarded.",
        attribution="infra"),
]

# The ONLY stored rule is the operator's own. Every other fault goes perception -> LLM diagnosis (proven) -> the one
# typed action it calls for -> verification; a fix that really worked is LEARNED into memory (memory.py scores it:
# +1 when it fixed its fault, -1 when it did not, removed when it harmed the stack) and only then replayed.
RUNBOOKS = {
    # operator 2026-10-17 (after a pfcp-agent, a bessd and a routectl restart failed to bring two lost sessions back):
    # re-establish them — re-register every UE whose session BESS lost, together
    "ue-sessions-lost": Runbook("ue-sessions-lost", "re-register the UEs whose sessions BESS lost", "operator-proven",
                                "operator: sessions the SMF holds and BESS lost are re-established by re-registering "
                                "those UEs (a soft UE that does not come back gets its radio restarted)",
                                [Step("reregister-ue", {"all_lost": True})]),
    # operator 2026-09-25: only while a gNB is connected AND a UE is trying to establish a PDU session AND the
    # SMF cannot see the UPF in its datapath -> restart the upf-adapter first; if that does not solve it, the LLM
    "smf-upf-not-associated": Runbook("smf-upf-not-associated", "restart the upf-adapter", "operator-proven",
                                      "operator: restart upf-adapter first when the SMF reports UPF not associated",
                                      [Step("rollout-restart", {"deploy": "upf-adapter"},
                                            verify_kpi="n4_association_stable")]),
    # operator 2026-10-21 ("whenever these problems come, let my TossiANAF fix that as soon as possible" — not by changing
    # the AMF's code): a context the AMF cannot read back is purged at once and the AMF restarted behind its readiness
    # gate (which also keeps the CU's N2 away until the AMF has its served TAIs: no refused NG Setup on a restart)
    "amf-ue-context-unreadable": Runbook("amf-ue-context-unreadable",
                                         "purge the unreadable AMF UE contexts, restart the AMF behind its readiness gate",
                                         "operator-proven",
                                         "operator: purge the persisted UE contexts the AMF cannot read back (backed up), "
                                         "then a gated AMF restart",
                                         [Step("restart-amf-fresh", {}, verify_kpi="amf_serving")]),
    # operator 2026-10-05 and 2026-10-13 (chose it by hand both times) and 2026-10-21 ("make the counter fix proactive:
    # check the counter the moment the SMF starts, before any phone attaches; if that instance's address block falls
    # outside the pool, reset the counter and restart the SMF straight away")
    "smf-ue-pool-drift": Runbook("smf-ue-pool-drift", "reset the SMF instance counter and restart the SMF once",
                                 "operator-proven",
                                 "operator: an SMF instance whose UE addresses fall (or will fall) outside the UE pool "
                                 "gets its counter reset (backed up) and one SMF restart, before a UE attaches",
                                 [Step("reset-smf-ip-allocator", {}, verify_kpi="smf_instance_one")]),
    # operator 2026-08-19 (aether-ims-datapath-working): the pipeline must build from the CONFIGURED upf.jsonc
    "upf-pipeline-config-drift": Runbook("upf-pipeline-config-drift", "mount the configured upf.jsonc and restart upf-0",
                                         "operator-proven",
                                         "operator: gtppsc:true in cm upf + subPath-mount it over the image file + "
                                         "restart upf-0 so the pipeline rebuilds from it",
                                         [Step("mount-upf-config", {}, verify_kpi="upf_config_applied")]),
}

_ACTION_HINT = (
    "REPAIRS ARE TYPED ACTIONS ONLY. node / host / kubectl / bessctl are for READING (logs, get, describe, ip "
    "route show, bessctl show...); any write through them is REFUSED. To change something, choose one of:\n"
    '  rollout-restart{"deploy":"<amf|smf|upf-adapter|nrf|...>"} — restart one NF deployment\n'
    '  restart-amf-gated{} — restart the AMF behind a readiness gate (the gNB re-attaches only after it has '
    "its PLMN/TAC)\n"
    '  purge-amf-ue-context{"gutis":["<guti>"]} — delete a stale persisted AMF UE context (backed up); the UE '
    "registers afresh (no gutis = all persisted contexts)\n"
    '  restart-upf-container{"container":"routectl|bessd|pfcp-agent"} — restart one UPF container\n'
    '  set-upf-config{"key":"measure_flow|measure_upf","value":false} — one allow-listed UPF flag (backed up)\n'
    '  set-upf-route{"dst":"<ip or prefix>","dev":"access|core"} (optional "via": gateway on that interface; '
    "default: the gateway the pod already uses there) — point one "
    "destination of the UPF pod at its access/core interface so routectl programs it into BESS accessRoutes/"
    "coreRoutes (old route backed up; done when routectl logged the add)\n"
    "  deregister-stale-nf{} — remove NRF registrations whose address no pod/service has (re-checked, backed up)\n"
    "  fix-upf-subnet-route{} fix-upf-l2-adjacency{} fix-upf-neighbor{} fix-n3-route{} fix-ue-pool-route{} fix-ue-pool-nat{} "
    "set-tcp-mss-clamp{pool,mss} ensure-ttl-index{} "
    "fix-ip-forward{} — host datapath invariants, each re-derives the correct value and verifies it. They change the "
    "HOST's (the node's) own tables and links only; the UPF pod's own routes, which BESS accessRoutes/coreRoutes "
    "are built from, change only through set-upf-route\n"
    '  import-image{"image":"<the exact reference the pod spec names>"} — a TossiANAF pod fails to pull an image the '
    "cluster's runtime does not have but this node's Docker store does (image_presence shows it): copies it in, pins "
    "it against image garbage collection, recreates the failing pods; verified in the runtime\n"
    "Pick the action whose effect matches the PROVEN cause; after it, check the failing facts cleared. If no "
    "typed action fits, conclude with the finding (escalate) — never improvise a shell change.\n\n"
    "For a 'node-kubelet-pod-desync' fault the DIAGNOSIS is ALREADY clear from the evidence + kubectl "
    "(the pod is stuck NotReady/PodInitializing while its sandbox and containers are actually running "
    "— a wedged kubelet pod-worker). Do NOT rabbit-hole inspecting the container runtime (crictl/ctr/"
    "containerd) — you do NOT need it. Confirm with at most 1-2 kubectl reads, then GO TO THE FIX:\n"
    '  restart-sandbox{"ns":"<ns>","pod":"<pod>"}  — OPTIONAL first move (force-recreate the pod). For '
    "a POD-WORKER wedge this usually re-wedges, so try it AT MOST ONCE, then escalate the fix.\n"
    '  restart-kubelet{}  — THE ACTUAL FIX: restarts the kubelet unit (it AUTO-DISCOVERS the unit — '
    "rke2/k3s/kubelet — you do NOT need to find it yourself). It is NODE-WIDE so it is PROPOSED for "
    "operator approval. After confirming the wedge, choose action restart-kubelet to PROPOSE it — do "
    "not keep investigating.\n"
    '  node{"cmd":"<cmd on the node>"}  — ONLY if you genuinely need a deeper node read; use `node` '
    "(runs on the real node via nsenter), never `host`/`kubectl` (those run in this agent's own pod).\n"
    "\nFor a DELEGATED IMAGE fault (ImagePullBackOff / ErrImagePull / a container that will not start "
    "because its image is missing) — this IS your job (image/registry = resource layer). INVESTIGATE on "
    "the node, do not one-shot escalate:\n"
    "1. Get the EXACT image the pod wants: "
    'kubectl{"args":["-n","<ns>","get","pod","<pod>","-o","jsonpath={.spec.containers[*].image}"]}\n'
    "2. Check WHERE that image exists on the node — the fault's evidence already says it when measured; else read it "
    "with image-presence{\"image\":\"<ref>\"} (the check image_presence while investigating): the "
    "cluster's runtime AND the node's Docker store. Never conclude an image is absent from a store you did not read. In the runtime already: the pull is failing needlessly — the fix "
    "is imagePullPolicy IfNotPresent. Absent from the runtime but in Docker (a locally built image the registry never "
    "had, or one the kubelet's image garbage collection removed on a full disk): import-image{\"image\":\"<ref>\"}.\n"
    "3. If it is in neither, try to pull it and READ the real error: "
    'node{"cmd":"crictl pull <image>"} — 403/denied/not-found means the image is genuinely unavailable '
    "from the registry; then conclude with that SPECIFIC finding and PROPOSE the remedy (provide/build the "
    "image, or patch the deployment to a pullable tag) for operator approval — do not silently give up.\n"
    "4. For a CrashLoopBackOff container, read WHY it exits before concluding: "
    'node{"cmd":"crictl logs --tail 80 $(crictl ps -a --name <container> -q | head -1)"} '
    'or kubectl{"args":["-n","<ns>","logs","<pod>","-c","<container>","--previous","--tail=80"]}.\n'
    "\nFor a SCALE-OUT / SCALE-IN goal (deploy an additional NF instance, or remove one): do NOT "
    "hand-compose helm/kubectl — that is how you clone a conflicting-IP pod and starve a shared CPU "
    "core. Use the TESTED operator. To reach a TOTAL number of UPFs (\"scale the UPF to 2\") pass the total: "
    "scale-nf{\"nf\":\"upf\",\"target\":2} — it counts the UPFs running and adds or removes the difference "
    "(nothing when already there). To add one: scale-nf{\"nf\":\"upf\",\"action\":\"out\"} (it derives "
    "a DISTINCT namespace/IPs/UE-pool + a DEDICATED CPU core, deploys privileged with NET_ADMIN, wires "
    "the SMF, VERIFIES the PFCP association, and ROLLS BACK if it fails), or "
    "scale-nf{\"nf\":\"upf\",\"action\":\"in\"} to remove the last one. It is deterministic + verified; "
    "trust its result and do not second-guess it with raw commands.")


_SENT = {"t": 0.0, "upf": None}


def _sentinel() -> list[dict]:
    """The host datapath settings (routes, NAT, sysctl, MACs, macvlans) re-read alone — cheap host reads — returning the
    ones that broke and measured their own cause. The UPF's addresses are re-read once a minute."""
    if not _serves(CORE):
        return []
    if _SENT["upf"] is None or time.time() - _SENT["t"] > 60:
        _SENT.update(t=time.time(), upf=datapath.upf_facts())
    if (_SENT["upf"] or {}).get("error"):
        return []
    return [f for f in datapath.check_invariants(_SENT["upf"], fresh=True)
            if f.get("status") == "fail" and f.get("cause_measured")]


DOMAIN = Domain(
    name=os.getenv("AGENT_NAME", "infra-agent"),        # infra-agent@<server>: that server's executor (§16)
    # the core's shared facts (N2, N4, user plane) only from the infra agent on the core's own server: another server's
    # infra agent (or the TossiANAF host's) would read a different core's logs, or none (§16)
    baseline="core" if _serves(CORE) else "host",
    org=CORE,
    description=("TossiANAF executor: the ONLY agent that changes the 5G core and its node. Executes every change — "
                 "operator intents (scale an NF out/in, e.g. add a second UPF; restart an NF or container; change "
                 "UPF config or routes) and the repairs the CP/UPF agents prove. Every change is a typed action "
                 "checked by the Tool Gateway, verified, and rolled back on harm; node-wide actions and data "
                 "writes wait for operator approval. Also watches node, kubelet and containerd health."),
    kpis=[node_ready] + ([n4_association_stable, amf_serving, upf_routes_ok, upf_stable, ue_sessions_ok, nrf_profiles_ok,
                          dead_peers_cleared, smf_instance_one, upf_config_applied, upf_subnet_route_ok,
                          upf_l2_adjacency_ok, upf_l2_neighbors_ok, ue_pool_route_ok, ue_pool_nat_ok, ip_forward_ok]
                         if _serves(CORE) else []),          # the core's KPIs: only its own server's executor
    log_foci={},
    ready_nfs=[],
    probes=_probe,
    facts=_facts,
    sentinel=_sentinel,
    ontology=ONTOLOGY,
    runbooks=RUNBOOKS,
    conditions={},
    extra_primitives={"node": _node, "restart-sandbox": _restart_sandbox, "restart-kubelet": _restart_kubelet,
                      "import-image": _import_image, "image-presence": _image_presence,
                      "restart-host-service": _restart_host_service,
                      "restart-amf-gated": _restart_amf_gated, "purge-amf-ue-context": _purge_amf_ue_context,
                      "restart-amf-fresh": _restart_amf_fresh,
                      "set-upf-config": _set_upf_config, "deregister-stale-nf": _deregister_stale_nf,
                      "restart-stale-callers": _restart_stale_callers, "reset-smf-ip-allocator": _reset_smf_ip_allocator, "restart-upf-container": _restart_upf_container,
                      "set-upf-route": _set_upf_route, "restore-upf-backup": _restore_upf_backup,
                      "mount-upf-config": _mount_upf_config,
                      "restore-data-backup": _restore_data_backup,
                      "scale-nf": scaleops.scale_nf, "provision-subscriber": _provision_subscriber, "restore-host-net": _restore_host_net,
                      "restore-known-good": _restore_known_good,
                      "delete-records": _delete_records, "set-tcp-mss-clamp": _set_tcp_mss_clamp,
                      "remove-tcp-mss-clamp": _remove_tcp_mss_clamp, "ensure-ttl-index": _ensure_ttl_index,
                      "drop-ttl-index": _drop_ttl_index, **_DATAPATH_PRIMS},
    action_hint=_ACTION_HINT,
    slot_schema={"type": "object",
                 "properties": {"target_ns": {"type": "string"}, "target_pod": {"type": "string"},
                                "evidence": {"type": "string"}, "dry_run": {"type": "boolean"}},
                 "required": []},
)
