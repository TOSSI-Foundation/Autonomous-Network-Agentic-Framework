# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
tossicore_upf_agent/domain.py — the TossiCore USER-PLANE (BESS-UPF) domain (data only).

Reuses the shared core; adds UPF KPIs, a bessctl datapath probe and a BESS/GTP-U/PFCP detection
ontology (X.733-classified, grounded in TS 29.244 / TS 23.527).

Perception rule: WHERE a packet dies comes from the shared, scoped user-plane facts (datapath.py —
TEID-filtered captures, published by the infra-agent). BESS port/module counters are UNSCOPED (they
count every session plus any stray LAN traffic on the ports), so they are shown only as corroboration
and never decide a fault. Removed 2026-09-24 because each produced a wrong conclusion: the raw BESS drop
ratio and "no access RX"/"pipeline drop" stages (fooled by LAN noise), the pfcp-agent-older-than-bessd
invariant (disproven: pfcpiface re-programs a restarted bessd), the hardcoded downlink-route hotfix
(stale gNB IP, verified by a KPI that never had data), and KPIs whose metrics this UPF does not export.
"""
from __future__ import annotations

import os
import re
import time

from TossiANAF_core import deploymode, tools
from TossiANAF_core.model import Domain, FaultSignature, Kpi, Match, Signals, fact
from TossiANAF_core.names import CORE, UPF_AGENT


# --- KPIs (UPF) -------------------------------------------------------------- #
def active_pfcp_sessions() -> Kpi:
    # no active-session gauge (pfcp_sessions doesn't exist). Derive from the UPF's pfcp_messages_total
    # counters: established - deleted (Success responses). None until session traffic appears.
    est = tools.prom_query('sum(pfcp_messages_total{message_type=~".*Establishment.*",result="Success"})')
    dele = tools.prom_query('sum(pfcp_messages_total{message_type=~".*Deletion.*",result="Success"})')
    v = None if (est is None and dele is None) else max(0.0, (est or 0.0) - (dele or 0.0))
    return Kpi("active_pfcp_sessions", v, None, "active PFCP sessions (established - deleted)")


def upf_throughput_bps() -> Kpi:
    v = tools.prom_query("sum(rate(upf_bytes_count[1m]))*8")
    return Kpi("upf_throughput_bps", v, None, "UPF throughput bps")


KPIS = [active_pfcp_sessions, upf_throughput_bps]


# --- BESS pipeline context (UNSCOPED) ---------------------------------------- #
# `bessctl show module` lists, per module, packets on every OUTPUT gate and the module it feeds. Diffed
# against the previous cycle it shows where traffic went NOW. It cannot tell a session's packets from LAN
# noise, so it is context for the reasoner, never a verdict.
_MOD_RE = re.compile(r"^  (\S+)::(\w+)(?:\(([^)]*)\))?", re.M)
_OGATE_RE = re.compile(r"(\d+): batches \d+\s+packets (\d+)\s+-> \d+:(\S+)")
_prev_edges: dict[tuple, int] = {}


def _parse_pipeline(txt: str) -> tuple[dict, dict, list]:
    """-> (module->class, module->ctor-args, [(src, gate, packets, dst)])"""
    cls, args, edges = {}, {}, []
    blocks = re.split(r"\n(?=  \S)", "\n" + txt)
    for b in blocks:
        h = _MOD_RE.search(b)
        if not h:
            continue
        name = h.group(1)
        cls.setdefault(name, h.group(2))
        args.setdefault(name, h.group(3) or "")
        og = b.split("Output gates:", 1)[1] if "Output gates:" in b else ""
        for g, p, dst in _OGATE_RE.findall(og):
            edges.append((name, int(g), int(p), dst))
    return cls, args, list(dict.fromkeys(edges))   # modules may print twice; dedupe identical edges


def _pipeline_context() -> dict:
    global _prev_edges
    raw = tools.bessctl("show module")
    if not (raw or "").strip():
        # nothing listed: an EMPTY pipeline if bessd itself answers (the pipeline script did not build — e.g. its
        # ports could not be created), else blindness. Seen live: an empty pipeline read as "cannot observe".
        w = tools.bessctl("show worker") or ""
        if w.strip() and not re.search(r"refused|not running|error|\[stderr\]|no pod", w, re.I):
            return {"bess_pipeline_empty": True}
    if not raw or "Forbidden" in raw or "[stderr]" in raw[:400] or "::" not in raw:
        # Surface blindness EXPLICITLY — never let "could not look" read as "nothing is wrong".
        return {"bess_pipeline_error": (raw or "empty bessctl output").strip()[:300]}
    cls, args, edges = _parse_pipeline(raw)
    cur = {(s, g, d): p for s, g, p, d in edges}
    first = not _prev_edges
    use = cur if first else {k: max(0, v - _prev_edges.get(k, 0)) for k, v in cur.items()}
    _prev_edges = cur
    rx = sum(p for (s, g, d), p in use.items() if cls.get(s) in ("QueueInc", "PortInc"))
    tx = sum(p for (s, g, d), p in use.items() if cls.get(d) in ("QueueOut", "PortOut"))
    drops = sorted(((p, f"{s}:gate{g}->{d}") for (s, g, d), p in use.items() if cls.get(d) == "Sink" and p),
                   reverse=True)
    rules = {m: int(r.group(1)) for m, a in args.items() for r in [re.search(r"(\d+) rules", a)] if r}
    window = "since bessd start" if first else "since last cycle"
    return {"bess_pipeline_summary":
            f"BESS pipeline, UNSCOPED ({window}; all port traffic incl. non-session/LAN frames — "
            f"corroboration only): RX={rx} TX={tx} dropped={sum(p for p, _ in drops)}"
            + (f"; top drop {drops[0][1]} = {drops[0][0]} pkts" if drops else "")
            + (f"; match-table rules: {rules}" if rules else ""),
            "bess_drop_hotspots": [f"{n} = {p}" for p, n in drops[:5]], "bess_match_rules": rules,
            "bess_modules": len(cls)}


# --- probe ------------------------------------------------------------------- #
def _probe() -> dict:
    """The primary UPF in depth + every other UPF this agent owns (the master assigns scaled-out ones to it)."""
    out = _probe_primary()
    others = _instance_facts()[1]
    out["upf_instances"] = [{"namespace": PRIMARY_NS, "name": out.get("datapath_pod") or "upf-0",
                             "status": "ok" if out.get("datapath_status") == "Running" else out.get("datapath_status")},
                            *others]
    return out


_PRIMARY_PJ: dict = {"pj": {}}     # the primary UPF pod as last read (its images, IPs, labels)


def _primary_images() -> dict:
    return {c["name"]: c.get("image") for c in (_PRIMARY_PJ["pj"].get("spec") or {}).get("containers") or []}


def _upf_kind() -> str:
    """The user plane the deploy agent put in, by its record: 'bess' or 'eupf' (a core deployed some other way: BESS)."""
    from TossiANAF_core import datapath
    return str(datapath.deploy_record().get("upf_type") or "bess")


def _eupf_api(pod: str, path: str):
    """The eUPF's own REST API in its pod (busybox wget): parsed JSON, None when it does not answer."""
    import json as _json
    out = tools._pod_exec("eupf", ["wget", "-qO-", "-T", "5", f"http://127.0.0.1:8080/api/v1/{path}"], container="eupf",
                          pod=pod)
    try:
        return _json.loads(out)
    except ValueError:
        return None


def _probe_eupf() -> dict:
    """The eUPF: its pod, its XDP program on each interface it was given (its own start-up log: the image's busybox
    ip cannot show an XDP program), its PFCP associations and sessions and XDP verdicts (its REST API). Nothing of
    BESS (bessctl, pfcp-agent) exists in it."""
    import json as _json
    pod = tools.pod_with_container("eupf", "eupf")
    if not pod:
        return {"upf_type": "eupf", "datapath_pod": None, "datapath_status": "missing"}
    phase, rd = tools.pod_phase(pod), tools.pod_readiness(pod)
    out = {"upf_type": "eupf", "datapath_pod": pod, "datapath_status": phase, "datapath_ready": rd.get("ready"),
           "datapath_total": rd.get("total"), "datapath_failing": rd.get("failing"),
           "datapath_not_ready": rd.get("not_ready")}
    if phase != "Running":
        out["datapath_reason"] = tools.pod_diagnostics(pod) or "(no scheduling reason surfaced by K8s yet)"
        return out
    head = tools._kubectl(["logs", pod, "-c", "eupf", "--limit-bytes=65536"])     # its start-up lines
    m = re.search(r"interface_name:\[([^\]]*)\]", head)
    a = re.search(r"xdp_attach_mode:(\w+)", head)
    out.update(eupf_ifaces=(m.group(1).split() if m else []),
               eupf_attached=sorted(set(_xdp_attached(head))),
               eupf_attach_mode=a.group(1) if a else None, eupf_log_read=not head.startswith("[") and bool(head))
    assoc, sessions = _eupf_api(pod, "pfcp_associations"), _eupf_api(pod, "pfcp_sessions")
    out.update(eupf_associations=({k: (v or {}).get("Addr") for k, v in assoc.items()} if isinstance(assoc, dict)
                                  else None),
               eupf_sessions=len(sessions) if isinstance(sessions, list) else None,
               eupf_xdp_stats=_eupf_api(pod, "xdp_stats"))
    # what its eBPF program counted: GTP-U packets in (since the last look) and its next-hop lookups
    pk, rt = _eupf_api(pod, "packet_stats"), _eupf_api(pod, "route_stats")
    if isinstance(pk, dict) and "rx_gtp_pdu" in pk:
        now, prev = time.time(), _EUPF_SEEN.get(pod)
        xs = out.get("eupf_xdp_stats") if isinstance(out.get("eupf_xdp_stats"), dict) else {}
        red = int(xs["redirect"]) if str(xs.get("redirect", "")).isdigit() else None
        _EUPF_SEEN.clear()
        _EUPF_SEEN[pod] = (now, int(pk["rx_gtp_pdu"]), red)
        if prev and now > prev[0]:
            gtp_in = int(pk["rx_gtp_pdu"]) - prev[1]
            out.update(eupf_gtp_in=gtp_in, eupf_gtp_window_s=round(now - prev[0]))
            # every packet the eUPF forwards is an XDP redirect, both ways: what was redirected beyond the uplink GTP-U
            # that arrived went DOWN to the gNB (live 2026-10-31: redirect 32,280 vs rx_gtp_pdu 15,093)
            if red is not None and len(prev) > 2 and prev[2] is not None:
                out["eupf_dl_out"] = max(0, (red - prev[2]) - gtp_in)
        out["eupf_gtp_total"] = int(pk["rx_gtp_pdu"])
    if isinstance(rt, dict):
        out["eupf_route_stats"] = {k: rt.get(k) for k in ("fib_lookup_ip4_ok", "fib_lookup_ip4_error_pass",
                                                         "fib_lookup_ip4_error_drop")}
    try:
        _PRIMARY_PJ.update(pj=_json.loads(tools._kubectl(["get", "pod", pod, "-o", "json"]) or "{}"))
    except ValueError:
        _PRIMARY_PJ.update(pj={})
    cs = (_PRIMARY_PJ["pj"].get("status") or {}).get("containerStatuses") or []
    out["datapath_containers"] = {c["name"]: {"restarts": c.get("restartCount", 0),
                                              "started": ((c.get("state") or {}).get("running") or {}).get("startedAt", ""),
                                              "last": (c.get("lastState") or {}).get("terminated") or {}} for c in cs}
    return out


_EUPF_SEEN: dict = {}     # eUPF pod -> (when, rx_gtp_pdu) at the last look


def _eupf_facts(p: dict) -> list[dict]:
    """What the eUPF itself says: its XDP program on every interface, a PFCP association with the SMF, its sessions."""
    pod = p.get("datapath_pod")
    out = []
    want, got = p.get("eupf_ifaces") or ["access", "core"], set(p.get("eupf_attached") or [])
    miss = [i for i in want if i not in got]
    out.append(fact("eupf-xdp-attached", (not miss) if p.get("eupf_log_read") else None, "upf",
                    (f"XDP program ({p.get('eupf_attach_mode') or '?'}) attached on {', '.join(want)}" if not miss else
                     f"no XDP program on {', '.join(miss)}: the eUPF forwards nothing there")
                    if p.get("eupf_log_read") else "the eUPF's start-up log could not be read",
                    source="eUPF start-up log (XDP program attached)", scope=f"pod {pod}",
                    attach_mode=p.get("eupf_attach_mode"), missing=miss))
    assoc = p.get("eupf_associations")
    out.append(fact("eupf-pfcp-association", None if assoc is None else bool(assoc), "upf",
                    "the eUPF's API did not answer" if assoc is None else
                    (f"PFCP associated with {', '.join(f'{k} ({v})' for k, v in assoc.items())}" if assoc else
                     "no PFCP association: no SMF has set one up with this eUPF, so it can hold no session"),
                    source="eUPF REST /api/v1/pfcp_associations", scope=f"pod {pod}"))
    n, win = p.get("eupf_gtp_in"), p.get("eupf_gtp_window_s")
    if n is not None and p.get("eupf_sessions"):
        rs = p.get("eupf_route_stats") or {}
        # silence alone is not a fault (an idle phone sends nothing): it is UNKNOWN, with what would explain it
        out.append(fact("eupf-uplink-arriving", True if n > 0 else None, "upf",
                        (f"{n} GTP-U packet(s) reached the eUPF on access in {win} s" if n > 0 else
                         f"no GTP-U packet reached the eUPF on access in {win} s ({p.get('eupf_gtp_total')} since it "
                         f"started) while it holds {p['eupf_sessions']} session(s): an idle phone, or N3 broken before "
                         f"the eUPF — the host's route / neighbour for its N3 address (infra agent) tells which")
                        + (f"; next-hop lookups ok={rs.get('fib_lookup_ip4_ok')} to-kernel="
                           f"{rs.get('fib_lookup_ip4_error_pass')} dropped={rs.get('fib_lookup_ip4_error_drop')}"
                           if rs else ""),
                        source="eUPF eBPF counters (REST packet_stats, route_stats)", scope=f"pod {pod} access",
                        gtp_in=n, window_s=win))
    dl = p.get("eupf_dl_out")
    if dl is not None and p.get("eupf_sessions"):
        # the downlink half of 'data both ways' on the eUPF (the BESS trace and its per-UE counters do not exist here:
        # without this nothing was ever judged served on the eUPF, so no known-good stack was recorded after the switch)
        out.append(fact("eupf-downlink-leaving", True if dl > 0 else None, "upf",
                        (f"{dl} packet(s) went down to the gNB through the eUPF in {win} s" if dl > 0 else
                         f"no downlink packet left the eUPF towards the gNB in {win} s: an idle phone, or nothing "
                         f"comes back from N6"),
                        source="eUPF eBPF counters (REST xdp_stats redirect minus packet_stats rx_gtp_pdu)",
                        scope=f"pod {pod} core -> access", dl_out=dl, window_s=win))
    if p.get("eupf_sessions") is not None:
        st = p.get("eupf_xdp_stats")
        out.append(fact("eupf-sessions", True, "upf", f"the eUPF holds {p['eupf_sessions']} PFCP session(s)"
                        + (f"; XDP verdicts {st}" if isinstance(st, dict) else ""),
                        source="eUPF REST /api/v1/pfcp_sessions + xdp_stats", scope=f"pod {pod}",
                        sessions=p["eupf_sessions"]))
    return out


def _probe_primary() -> dict:
    if _upf_kind() == "eupf":
        return _probe_eupf()
    # Resolve the UPF DATAPATH pod by the container it owns (upf-0 has bessd + pfcp-agent), never by
    # the fuzzy name 'upf' (which also matches the upf-adapter SMF↔UPF PFCP bridge, container
    # 'upfadapter' — NOT the datapath). Report its lifecycle phase: if it is not Running, the BESS
    # datapath is unavailable and there is nothing to probe — say so plainly rather than mis-target.
    upf_pod = tools.pod_with_container("bessd", "upf") or tools.pod_with_container("pfcp-agent", "upf")
    if not upf_pod:
        return {"datapath_pod": None, "datapath_status": "missing"}
    phase = tools.pod_phase(upf_pod)
    rd = tools.pod_readiness(upf_pod)     # 2/5 truth: phase=Running can still hide a degraded pod
    degraded = bool(rd.get("degraded") and rd.get("failing"))   # ready<total AND a REAL failure
    if phase != "Running" or degraded:
        return {"datapath_pod": upf_pod, "datapath_status": phase,
                "datapath_ready": rd.get("ready"), "datapath_total": rd.get("total"),
                "datapath_failing": rd.get("failing"), "datapath_not_ready": rd.get("not_ready"),
                "datapath_reason": tools.pod_diagnostics(upf_pod) or "(no scheduling reason surfaced by K8s yet)"}
    gtppsc = tools._pod_exec("upf", ["grep", "-o", '"gtppsc":[a-z]*', "/tmp/conf/upf.jsonc"],
                             container="pfcp-agent", pod=upf_pod).strip()
    import json as _json
    try:
        _PRIMARY_PJ.update(pj=_json.loads(tools._kubectl(["get", "pod", upf_pod, "-o", "json"]) or "{}"))
    except ValueError:
        _PRIMARY_PJ.update(pj={})
    cs = (_PRIMARY_PJ["pj"].get("status") or {}).get("containerStatuses") or []
    containers = {c["name"]: {"restarts": c.get("restartCount", 0),
                              "started": ((c.get("state") or {}).get("running") or {}).get("startedAt", ""),
                              "last": (c.get("lastState") or {}).get("terminated") or {}} for c in cs}
    return {**_pipeline_context(), "gtppsc_config": gtppsc[:80], "datapath_containers": containers,
            "datapath_pod": upf_pod, "datapath_status": phase, **_pipeline_conf(upf_pod)}


# the pipeline script builds from the image's /opt/bess/bessctl/conf/upf.jsonc (a relative conf/ path), NOT from
# CONF_FILE=/etc/bess/conf/upf.jsonc (the ConfigMap): the operator found the running datapath on gtppsc:false while the
# ConfigMap said true — every uplink with the gNB's PDU-session-container header then missed pdrLookup (2026-08-19;
# live again 2026-09-30: 78,248 uplink packets to pdrLookupFail, 85 matched)
# A pipeline whose parser takes CONF_FILE builds from the configured file itself: nothing can drift (TossiCore's UPF
# since 2.6.3-f95cc48 — live 2026-10-29 the check compared that image's unused default with the ConfigMap, reported a
# drift that was not there, and the repair it led to restarted the UPF and broke the datapath for minutes).
BUILT_CONF, CONFIGURED_CONF = "/opt/bess/bessctl/conf/upf.jsonc", "/etc/bess/conf/upf.jsonc"
PARSER = "/opt/bess/bessctl/conf/parser.py"
# the eUPF's "XDP program attached" start-up line: TossiCore words (from 11-04) and the earlier eUPF words
_XDP_ATTACHED = re.compile(r'XDP program attached\s+interface=("(?:[^"\\]|\\.)*"|\S+)|Attached XDP program to iface "([^"]+)"')


def _xdp_attached(log: str) -> list[str]:
    """The interfaces the eUPF's start-up lines say it attached its XDP program to, in either wording."""
    return [(a.strip('"') if a else b) for a, b in _XDP_ATTACHED.findall(log)]


_FLAG = re.compile(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*(true|false)')


def _pipeline_conf(upf_pod: str, ns: str | None = None) -> dict:
    """The switches the BESS pipeline was BUILT with vs the ones CONFIGURED for it: every on/off key both files set."""
    # which file the pipeline script reads: its parser's own CONF_FILE when it takes one, else the image's file
    cmd = ["sh", "-c", f"if [ -n \"$CONF_FILE\" ] && grep -q 'get_env(\"CONF_FILE\"' {PARSER} 2>/dev/null; "
                       f"then echo \"@@READS@@ $CONF_FILE\"; else echo '@@READS@@ {BUILT_CONF}'; fi; "
                       f"cat {BUILT_CONF}; echo @@SPLIT@@; cat {CONFIGURED_CONF}"]
    out = (tools.exec_in(ns, upf_pod, "bessd", cmd) if ns else
           tools._pod_exec("upf", cmd, container="bessd", pod=upf_pod))
    if "@@SPLIT@@" not in out:
        return {}
    m = re.search(r"@@READS@@ (\S+)", out)
    reads = m.group(1) if m else BUILT_CONF
    built_txt, conf_txt = re.sub(r"@@READS@@ \S+\n?", "", out).split("@@SPLIT@@", 1)
    if reads == CONFIGURED_CONF:
        built_txt = conf_txt                               # it builds from the configured file: the same switches
    built, conf = {}, {}
    for txt, into in ((built_txt, built), (conf_txt, conf)):
        for k, v in _FLAG.findall(txt):
            into.setdefault(k, v == "true")
    drift = {k: {"built": built[k], "configured": conf[k]} for k in sorted(built.keys() & conf.keys())
             if built[k] != conf[k]}
    return {"pipeline_conf_drift": drift, "pipeline_conf_keys": len(built.keys() & conf.keys()), "pipeline_reads": reads}


# ---- every UPF this agent owns: the master's inventory assigns scaled-out UPFs to it ------------------------------
_ASSIGNED = {"t": 0.0, "rows": []}
_INSTANCE_VIEW: dict = {"t": 0.0, "facts": [], "summary": []}
PRIMARY_NS = os.getenv("TOSSICORE_NS", "aether-5gc")


def _assigned_upfs() -> list[dict]:
    """The UPFs the master assigned to this agent (cached a minute; the last answer is kept if the master is away)."""
    if time.time() - _ASSIGNED["t"] < 60:
        return _ASSIGNED["rows"]
    try:
        from TossiANAF_core import actgate, psop_driver
        r = psop_driver.call(actgate.MASTER_AGENT, "inventory", {"owner": DOMAIN.name}, timeout_s=10)
        if r is not None:
            _ASSIGNED.update(rows=[x for x in r.get("instances") or [] if x.get("kind") == "upf"])
    except Exception:  # noqa: BLE001
        pass
    _ASSIGNED["t"] = time.time()
    return _ASSIGNED["rows"]


def _instances() -> list[dict]:
    """Every UPF datapath this agent owns besides the primary one: another datapath pod in its own namespace (a
    scaled StatefulSet: upf-1, ...) and every UPF the master's inventory assigns to it in another namespace."""
    out = []
    primary = tools.pod_with_container("bessd", "upf") or tools.pod_with_container("pfcp-agent", "upf")
    for p in tools.pods_with_container("bessd"):
        if p != primary:
            out.append({"ns": None, "pod": p, "inst": p})
    for row in _assigned_upfs():
        ns = row.get("namespace") or ""
        if not ns or ns == PRIMARY_NS:
            continue
        pods, err = tools.pods_in(ns)
        if err:
            out.append({"ns": ns, "pod": None, "inst": f"{ns}/{row.get('name') or 'upf'}",
                        "why": f"cannot read namespace {ns}: {err} — the read-only observer role is not bound there "
                               f"(deploy/k8s-upf-observer.yaml; scale-nf binds it for new UPFs)"})
            continue
        dps = [p for p in pods if "bessd" in p["containers"]] or [p for p in pods if p["name"].startswith("upf-")]
        if not dps:
            out.append({"ns": ns, "pod": None, "inst": f"{ns}/{row.get('name') or 'upf'}",
                        "why": f"no UPF datapath pod in namespace {ns}"})
        out += [{"ns": ns, "pod": p["name"], "inst": f"{ns}/{p['name']}"} for p in dps]
    return out


_INST_LOGS: dict = {}            # instance -> live.UpfLogs (its pfcp-agent / bessd / routectl followed every cycle)
_FAIL_WAIT = re.compile(r"ImagePull|ErrImage|CrashLoop|BackOff|CreateContainer|Error")


def _n4_addresses(ns: str | None, pj: dict) -> list[str]:
    """Every address the SMF may know this UPF by: its pod IP and the ClusterIP of each Service selecting the pod (the
    SMF resolves the UPF's node name to the Service — 'sent PFCP Association Request to NodeID[<ClusterIP>]')."""
    import json as _json
    labels = (pj.get("metadata") or {}).get("labels") or {}
    out = [x for x in [(pj.get("status") or {}).get("podIP")] if x]
    try:
        svcs = _json.loads(tools.kubectl_in(ns or tools.NS, ["get", "svc", "-o", "json"]) or "{}").get("items") or []
    except ValueError:
        svcs = []
    for sv in svcs:
        sel, ip = (sv.get("spec") or {}).get("selector") or {}, (sv.get("spec") or {}).get("clusterIP")
        if sel and ip and ip != "None" and all(labels.get(k) == v for k, v in sel.items()):
            out.append(ip)
    return sorted(set(out))


def _n4_detail(out: list[dict], sfx: str, pj: dict, primary_images: dict | None = None) -> None:
    """A UPF refusing the SMF's association, put next to what bessctl MEASURES of the same UPF: its pipeline answers and
    is built, so its datapath runs — what the pfcp-agent calls 'datapath down' is its own link to bessd. The images it
    runs (and the primary UPF's, when they differ) go with it: a different pfcp-agent build is a different behaviour."""
    f = next((x for x in out if x["id"] == "n4-accept" + sfx and x["status"] == "fail"), None)
    if not f:
        return
    spec = {c["name"]: c.get("image") for c in (pj.get("spec") or {}).get("containers") or []}
    started = {c["name"]: ((c.get("state") or {}).get("running") or {}).get("startedAt")
               for c in (pj.get("status") or {}).get("containerStatuses") or []}
    f["images"] = spec
    diff = {k: {"this": v, "primary": primary_images[k]} for k, v in spec.items()
            if primary_images and primary_images.get(k) and primary_images[k] != v}
    if diff:
        f["image_differs"] = diff
        f["evidence"] += (f"; it runs different images than the primary UPF: "
                          + ", ".join(f"{k} {d['this']} (primary: {d['primary']})" for k, d in diff.items()))
    if "datapath down" in str(f.get("reason") or ""):
        obs = next((x for x in out if x["id"] == "bess-observable" + sfx), {})
        pipe = next((x for x in out if x["id"] == "bess-pipeline" + sfx), {})
        if obs.get("status") == "ok" and pipe.get("status") == "ok":
            f["evidence"] += (f"; yet its bessd answers bessctl and its pipeline is built ({pipe.get('evidence')}): the "
                              f"datapath runs — what is down is the pfcp-agent's own gRPC link to bessd (pfcp-agent "
                              f"started {started.get('pfcp-agent')}, bessd {started.get('bessd')})")
            f["cause_measured"] = True
            f["datapath_runs"] = True


def _instance_deep(i: dict) -> tuple[list[dict], dict]:
    """One non-primary UPF in depth — the same view as the primary one, ids '<kind>:<instance>', attribute upf:
    its pod, the BESS pipeline it built (and with which config), its PDR rules, its restarts and the live analysis of
    its pfcp-agent / bessd / routectl logs (N4 peer, rejects, next hops, routes, crash loop)."""
    import json as _json
    from TossiANAF_core import restarts
    from TossiANAF_core.restarts import _epoch
    from tossicore_upf_agent import live
    inst, ns, pod = i["inst"], i["ns"], i["pod"]
    sfx, where, src_ns = f":{inst}", f"UPF {inst}", f" (namespace {ns or PRIMARY_NS})"

    def F(kind, ok, ev, source, scope, **kw):
        return fact(kind + sfx, ok, "upf", ev, source=source + src_ns, scope=f"{scope} of {where}", upf=inst, **kw)
    if not pod:
        return [F("upf-datapath-pod", None, i.get("why") or "no datapath pod", "k8s", "datapath pod")], \
            {"namespace": ns or PRIMARY_NS, "name": inst, "status": "unobservable", "why": (i.get("why") or "")[:120]}
    pj = {}
    try:
        pj = _json.loads(tools.kubectl_in(ns, ["get", "pod", pod, "-o", "json"]) or "{}")
    except ValueError:
        pass
    st = pj.get("status") or {}
    phase, cs = st.get("phase"), st.get("containerStatuses") or []
    failing = {c["name"]: (c.get("state") or {}).get("waiting", {}).get("reason") for c in cs
               if _FAIL_WAIT.search(str((c.get("state") or {}).get("waiting", {}).get("reason") or ""))}
    not_ready = sorted(c["name"] for c in cs if not c.get("ready"))
    ok = None if not phase else (phase == "Running" and not failing)
    out = [F("upf-datapath-pod", ok, f"{pod} is {phase}; ready {len(cs) - len(not_ready)}/{len(cs)}"
             + (f"; not ready: {not_ready}" if not_ready else "") + (f"; failing: {failing}" if failing else ""),
             "k8s pod status", f"pod {pod}")]
    out += [{**f, "upf": inst} for f in restarts.container_facts([pj] if pj else [], "upf", include_stable=True,
                                                                    name_of=lambda _p, c: f"{c}@{inst}")]
    summary = {"namespace": ns or PRIMARY_NS, "name": inst, "status": "ok" if ok else (phase or "unknown")}
    if phase != "Running":
        return out, summary
    mods = tools.exec_in(ns or tools.NS, pod, "bessd", ["bessctl", "show", "module"])
    if not mods.strip() or "::" not in mods:
        blind = "[stderr]" in mods or "error" in mods.lower() or not mods.strip()
        out.append(F("bess-observable", None if blind else True, f"bessctl show module: {mods.strip()[:160]!r}",
                     "bessctl show module", "bessd"))
        if not blind:
            out.append(F("bess-pipeline", False, "bessd answers but its pipeline is EMPTY: no module — no ports, "
                         "routes or rules (the pipeline script did not build; its reason is in the bessd log)",
                         "bessctl show module", "bessd pipeline", confidence="high"))
    else:
        cls, args, _edges = _parse_pipeline(mods)
        rules = {m: int(r.group(1)) for m, a in args.items() for r in [re.search(r"(\d+) rules", a)] if r}
        out.append(F("bess-observable", True, "bessctl show module readable", "bessctl show module", "bessd"))
        out.append(F("bess-pipeline", True, f"BESS pipeline built: {len(cls)} modules", "bessctl show module",
                     "bessd pipeline"))
        if "pdrLookup" in rules:
            out.append(F("bess-pdr-rules", True, f"BESS pdrLookup holds {rules['pdrLookup']} rule(s)",
                         "bessctl show module", "bessd pdrLookup", rules=rules["pdrLookup"]))
        summary["bess_modules"] = len(cls)
    conf = _pipeline_conf(pod, ns or tools.NS)
    drift = conf.get("pipeline_conf_drift")
    if drift is not None:
        out.append(F("upf-pipeline-config", not drift,
                     ("the BESS pipeline was BUILT from " + BUILT_CONF + ", not the CONFIGURED " + CONFIGURED_CONF + ": "
                      + "; ".join(f"{k} built={v['built']} configured={v['configured']}" for k, v in drift.items()))
                     if drift else f"the BESS pipeline runs its configured settings ({conf.get('pipeline_conf_keys')} "
                                   f"on/off keys match)", f"bessd: {BUILT_CONF} vs {CONFIGURED_CONF}", "bessd pipeline",
                     confidence="high", **({"drift": drift} if drift else {})))
    logs = _INST_LOGS.get(inst)
    if logs is None or logs.ns != ns:
        logs = _INST_LOGS[inst] = live.UpfLogs(lambda p=pod: p, ns=ns, inst=inst, suffix=sfx)
    logs.poll()
    bs = next((((c.get("state") or {}).get("running") or {}).get("startedAt") for c in cs if c["name"] == "bessd"), "")
    out += logs.facts(_epoch(bs) if bs else None)
    for f in out:
        if f["id"] == "n4-accept" + sfx:
            f["addresses"] = _n4_addresses(ns, pj)
    _n4_detail(out, sfx, pj, _primary_images())
    peer = next((f for f in out if f["id"] == "pfcp-peer" + sfx), None)
    if peer:
        summary["n4"] = peer["evidence"][:160]
    summary["failing"] = [f["id"] for f in out if f["status"] == "fail"]
    return out, summary


def _instance_facts() -> tuple[list[dict], list[dict]]:
    """(facts, summary) for every UPF this agent owns other than the primary one, each in depth (cached 30 s)."""
    if time.time() - _INSTANCE_VIEW["t"] < 30:
        return _INSTANCE_VIEW["facts"], _INSTANCE_VIEW["summary"]
    facts, summary = [], []
    insts = _instances()
    for i in insts:
        try:
            f, s_ = _instance_deep(i)
        except Exception as e:  # noqa: BLE001 — one instance must not blind the others
            f = [fact(f"upf-datapath-pod:{i['inst']}", None, "upf", f"could not observe it: {type(e).__name__}: {e}",
                      source="upf agent", scope=f"UPF {i['inst']}", upf=i["inst"])]
            s_ = {"namespace": i["ns"] or PRIMARY_NS, "name": i["inst"], "status": "unobservable"}
        facts += f
        summary.append(s_)
    for gone in [k for k in _INST_LOGS if k not in {i["inst"] for i in insts}]:
        del _INST_LOGS[gone]                          # a UPF that is gone takes its log state with it
    _INSTANCE_VIEW.update(t=time.time(), facts=facts, summary=summary)
    return facts, summary


def _facts(s: Signals) -> list[dict]:
    """The UPF pod's own state as facts: datapath pod Running with every container Ready, whether BESS
    can be observed at all (an unreadable pipeline is UNKNOWN, never healthy), plus the live analysis of
    the pfcp-agent / bessd / routectl logs (live.py)."""
    from TossiANAF_core import datapath, gnb_state
    from tossicore_upf_agent import bess, live
    live.poll()
    from TossiANAF_core.restarts import _epoch
    if s.probes.get("upf_type") == "eupf":
        # the eUPF: its own state only — the BESS log analysis and session view read pfcp-agent / bessd it has not got
        pod = s.probes.get("datapath_pod")
        out = [f if f.get("upf") or f.get("owner") not in ("upf", "infra") else {**f, "upf": pod or "upf"}
               for f in _pod_facts(s) + _restart_facts(s)]
        out.append(deploymode.watched_fact("upf", [pod or "upf"]))
        return out
    bs = ((s.probes.get("datapath_containers") or {}).get("bessd") or {}).get("started", "")
    out = _pod_facts(s) + _restart_facts(s) + live.facts(_epoch(bs) if bs else None)
    pod = s.probes.get("datapath_pod")
    for f in out:
        if f["id"] == "n4-accept":
            f["addresses"] = _n4_addresses(None, _PRIMARY_PJ["pj"])
    _n4_detail(out, "", _PRIMARY_PJ["pj"])
    # the per-session BESS view: only meaningful while a gNB is connected (no RAN -> no user traffic)
    if pod and s.probes.get("datapath_status") == "Running" and gnb_state.truth_connected() is not False:
        f = datapath.upf_facts()
        if not f.get("error"):
            bessd_started = ((s.probes.get("datapath_containers") or {}).get("bessd") or {}).get("started", "")
            programmed = live.SOURCES["pfcp-agent"].state.get("programmed") or {}
            reply = _ask_master(sorted(programmed)[-20:], f"BESS holds {len(programmed)} programmed UE session(s)")
            active = ([x["ip"] for x in reply.get("sessions") or [] if x.get("ip")]
                      if reply and reply.get("smf_known") else None)
            out += bess.session_view(pod, f, programmed, active, bessd_started,
                                     sessions=(reply or {}).get("sessions") if (reply or {}).get("smf_known") else None,
                                     flushed=live.SOURCES["pfcp-agent"].state.get("flushed") or {})
            # the end-to-end fact only the master agent can derive (the SMF's gNB N3 vs the routes in BESS)
            for cf in (reply or {}).get("cross_domain") or []:
                if cf["id"] == "upf-route-to-gnb":
                    out.append({**cf, "source": f"{cf['source']} (master agent, A2A-T session-state)"})
    # the primary UPF's own facts name it too, so a fact about ANOTHER UPF is never linked to them (causality)
    out = [f if f.get("upf") or f.get("owner") not in ("upf", "infra") else {**f, "upf": pod or "upf"} for f in out]
    inst, summary = _instance_facts()
    out += inst
    out.append(deploymode.watched_fact("upf", [pod or "upf"] + [x["name"] for x in summary]))
    return out


from TossiANAF_core.actgate import MASTER_AGENT  # noqa: E402  (the master, by its name)
_ASK: dict = {"t": 0.0, "reply": None}


def _ask_master(ue_ips: list[str], observation: str) -> dict | None:
    """Agent-to-agent over A2A-T (Task-T 'session-state' on the master agent, which keeps every agent's state):
    report what BESS holds, and ask which of these UEs the SMF holds an ACTIVE PDU session for, which gNB N3
    their downlink goes to, and the end-to-end facts. None = not answered (liveness unknown, never a yes)."""
    import time as _t
    from TossiANAF_core import config, psop_driver
    if _t.time() - _ASK["t"] < 20:
        return _ASK["reply"]
    r = psop_driver.call(MASTER_AGENT, "session-state",
                         {"ue_ips": ue_ips, "observation": observation, "from": UPF_AGENT}, timeout_s=30)
    _ASK.update(t=_t.time(), reply=r)
    if r is None:
        config.log("A2A-T", f"{UPF_AGENT} -> master session-state: no answer (session liveness unknown)")
    else:
        live_ = {ip: v.get("active") for ip, v in (r.get("asked") or {}).items()}
        config.log("A2A-T", f"{UPF_AGENT} -> master session-state: SMF holds {len(r.get('sessions') or [])} "
                            f"active session(s); asked {live_}")
    return r


def _restart_facts(s: Signals) -> list[dict]:
    """restart:<container> for the UPF pod (shared logic, TossiANAF_core.restarts) + for bessd, what the pfcp-agent
    did in the seconds before the crash (the rule operation that triggered it)."""
    from TossiANAF_core import restarts
    from tossicore_upf_agent import live
    pod = s.probes.get("datapath_pod")
    if not pod:
        return []
    pods = [p for p in restarts.fetch("pods") if p["metadata"]["name"] == pod]
    out = restarts.container_facts(pods, "upf", name_of=lambda _p, c: c, include_stable=True)
    ev = live.SOURCES["pfcp-agent"].state.get("events") or []
    for f in out:
        if f["id"] == "restart:bessd" and f.get("finished_at"):
            near = [f"{k} {t - f['finished_at']:+.1f}s" for t, k in ev if -5 <= t - f["finished_at"] <= 1]
            if near:
                f["evidence"] += f"; pfcp-agent operations just before the crash: {near[-6:]}"
    return out


def _pod_facts(s: Signals) -> list[dict]:
    p = s.probes
    pod, st = p.get("datapath_pod"), p.get("datapath_status")
    failing = p.get("datapath_failing") or {}
    ok = None if not st else (st == "Running" and not failing)
    out = [fact("upf-datapath-pod", ok, "upf",
                f"{pod or 'no UPF datapath pod'} is {st}" + (f"; failing: {failing}" if failing else ""),
                source="k8s pod status", scope=f"pod {pod}" if pod else "")]
    if p.get("upf_type") == "eupf":
        return out + (_eupf_facts(p) if ok else [])
    if ok:
        err = p.get("bess_pipeline_error")
        out.append(fact("bess-observable", None if err else True, "upf",
                        f"bessctl refused: {err[:160]}" if err else "bessctl show module readable",
                        source="bessctl show module", scope=f"{pod}/bessd"))
        if p.get("bess_pipeline_empty"):
            out.append(fact("bess-pipeline", False, "upf", "bessd answers but its pipeline is EMPTY: bessctl show "
                            "module lists no module — no ports, routes or rules; the pipeline script did not build "
                            "(its reason is in the bessd log)", source="bessctl show module + show worker",
                            scope=f"{pod}/bessd pipeline", confidence="high"))
        elif p.get("bess_modules"):
            out.append(fact("bess-pipeline", True, "upf", f"BESS pipeline built: {p['bess_modules']} modules",
                            source="bessctl show module", scope=f"{pod}/bessd pipeline"))
        drift = p.get("pipeline_conf_drift")
        if drift is not None:
            out.append(fact("upf-pipeline-config", not drift, "upf",
                            ("the BESS pipeline was BUILT from " + BUILT_CONF + " (the image's file), not the CONFIGURED "
                             + CONFIGURED_CONF + " (ConfigMap upf): " + "; ".join(
                                 f"{k} built={v['built']} configured={v['configured']}" for k, v in drift.items())
                             + " — the running datapath does not run the configuration that was set")
                            if drift else f"the BESS pipeline runs its configured settings ({p.get('pipeline_conf_keys')} "
                                          f"on/off keys match)",
                            source=f"bessd: {BUILT_CONF} vs {CONFIGURED_CONF}", scope=f"{pod}/bessd pipeline",
                            confidence="high", **({"drift": drift} if drift else {})))
        rules = (p.get("bess_match_rules") or {}).get("pdrLookup")
        if rules is not None:              # a measurement for the judge (SMF sessions vs UPF rules)
            out.append(fact("bess-pdr-rules", True, "upf", f"BESS pdrLookup holds {rules} rule(s)",
                            source="bessctl show module", scope=f"{pod}/bessd pdrLookup", rules=rules))
    return out


# --- detection ontology ------------------------------------------------------ #
def _has(log: str, p: str) -> bool:
    return bool(re.search(p, log, re.I))


def _datapath_down(s: Signals) -> Match:  # the UPF datapath POD itself is not running
    """Highest-level UPF fault: the datapath pod (bessd owner, e.g. upf-0) is not Running —
    Pending / Failed / CrashLoopBackOff / missing. Nothing else in the datapath can work."""
    ev, sc = [], 0.0
    status = s.probes.get("datapath_status")
    pod = s.probes.get("datapath_pod") or "upf datapath pod"
    ready, total = s.probes.get("datapath_ready"), s.probes.get("datapath_total")
    failing = s.probes.get("datapath_failing") or {}
    not_running = bool(status) and status not in ("Running", None)
    degraded = bool(total and ready is not None and ready < total and failing)
    if not_running:
        ev.append(f"datapath pod {pod} status={status} (not Running)"); sc += 0.8
    elif degraded:   # phase=Running but e.g. 2/5 Ready with real container failures
        ev.append(f"datapath pod {pod} degraded: {ready}/{total} containers Ready "
                  f"(failing: {', '.join(failing.keys())})"); sc += 0.8
    for c, r in failing.items():   # name the SPECIFIC container-level cause for the RCA/LLM
        ev.append(f"container {c}: {r}"); sc += 0.1
    if _has(s.events or "", r"FailedScheduling|CrashLoopBackOff|OOMKilled|BackOff|Unschedulable|ImagePull"):
        ev.append("events: UPF pod scheduling/crash failure"); sc += 0.2
    return Match(min(sc, 1.0), ev)


def _hop_failed(hop: str, when=lambda ev: True):
    """A UPF-owned hop of the scoped trace FAILED: the session's own packets entered BESS on one of the UPF
    pod's interfaces (capture inside its netns) and did not leave on the other. Only then is it BESS."""
    def det(s: Signals) -> Match:
        f = next((x for x in s.facts if x.get("hop") == hop and x["ok"] is False), None)
        if not f or f["owner"] != "upf" or not when(f["evidence"]):
            return Match(0.0, [])
        ev = [f"{f['id']} FAILED [{f['confidence']}, {f['source']}, scope {f['scope']}]: {f['evidence']}"]
        if s.probes.get("bess_pipeline_summary"):
            ev.append(s.probes["bess_pipeline_summary"])
        return Match(0.95 if f["confidence"] == "high" else 0.85, ev)
    return det


def _datapath_unobservable(s: Signals) -> Match:  # the agent CANNOT see inside BESS
    """If bessctl is refused (e.g. RBAC Forbidden) the pipeline is unobservable — that must be a
    first-class finding, never silently read as 'healthy'. Irrelevant while no gNB is connected."""
    err = s.probes.get("bess_pipeline_error")
    if not err or s.service_active is False:
        return Match(0.0, [])
    return Match(0.6, [f"bessctl unavailable to this agent: {err[:160]}",
                       "BESS pipeline health is UNKNOWN (not observed) — do NOT claim the datapath is healthy"])


def _gtpu_path_fail(s: Signals) -> Match:  # TS 29.244 User Plane Path Failure
    if _has(s.logs.get("upf", "") + s.logs.get("pfcpiface", ""),
            r"path failure|echo.*(timeout|fail)|GTP-U.*unreachable|peer.*down"):
        return Match(0.7, ["UPF: GTP-U Echo/path failure to a peer (N3/N9)"])
    return Match(0.0, [])


def _gtpu_error_ind(s: Signals) -> Match:  # TS 29.244 Error Indication (stale TEID)
    if _has(s.logs.get("upf", "") + s.logs.get("pfcpiface", ""),
            r"Error Indication|invalid.*TEID|unknown.*(TEID|F-TEID)"):
        return Match(0.6, ["UPF: GTP-U Error Indication (stale/invalid TEID)"])
    return Match(0.0, [])


def _pfcp_restoration(s: Signals) -> Match:  # TS 23.527 restoration after restart
    if _has(s.logs.get("pfcpiface", "") + s.logs.get("upf", ""),
            r"recovery timestamp|association.*(restore|re-?establish)|restoration|node report"):
        return Match(0.6, ["UPF: PFCP association/session restoration pending (post-restart)"])
    return Match(0.0, [])


def _session_estab_fail(s: Signals) -> Match:  # PDR/FAR install failure
    if _has(s.logs.get("upf", "") + s.logs.get("pfcpiface", ""),
            r"pdr.*(install|lookup).*fail|FAR.*fail|session.*establish.*fail|method failed"):
        return Match(0.6, ["UPF: PFCP session establishment / BESS rule install failure"])
    return Match(0.0, [])


ONTOLOGY = [
    FaultSignature(
        id="upf-datapath-pod-down", name="UPF datapath pod not running", detector=_datapath_down,
        event_type="equipmentAlarm", probable_cause="underlyingResourceUnavailable",
        severity="critical", usecase="TS28.545 NE availability / self-recovery",
        cause_ref="K8s pod phase != Running (Pending/Failed/CrashLoopBackOff)",
        root_cause="The UPF datapath pod (bessd owner, e.g. upf-0) is not Running — the entire user "
                   "plane is down; no PDU session can carry traffic until it is scheduled/running.",
        attribution="core"),   # service_dependent stays False: a down datapath is a fault at ALL times
    FaultSignature(
        id="upf-uplink-pdr-miss", name="UPF pdrLookup miss for the live session", detector=_hop_failed("upf-uplink-forward", lambda ev: "pdrLookup matched 0 " in ev),
        event_type="communicationsAlarm", probable_cause="communicationsProtocolError",
        severity="critical", usecase="TS28.545 GTP-U/PFCP datapath fault",
        cause_ref="TS 29.244 PDR/PDI match (F-TEID, UE IP, N3 address) vs live GTP-U packets",
        root_cause="The session's own GTP-U frames reach the UPF pod but match no installed PDR, so nothing "
                   "leaves N6. Discriminate from evidence before acting: is a PDR for this TEID/UE IP "
                   "actually installed in BESS (rules lost while the PFCP session persisted), or does the "
                   "installed PDI differ from the live packets (N3 address, TEID, UE IP)?",
        service_dependent=True),
    FaultSignature(
        id="upf-pipeline-blackhole", name="UPF forwards nothing for the live session (non-PDR drop)",
        detector=_hop_failed("upf-uplink-forward", lambda ev: "pdrLookup matched 0 " not in ev),
        event_type="communicationsAlarm", probable_cause="communicationsSubsystemFailure",
        severity="critical", usecase="TS28.545 user-plane forwarding failure",
        root_cause="The session's frames reach the UPF pod and are not attributable to a PDR miss, yet none "
                   "leave N6 — dropped at another BESS module (route table, next-hop MAC, FAR/QER). The "
                   "unscoped pipeline counters point at candidate modules; confirm before acting.",
        service_dependent=True),
    FaultSignature(
        id="upf-downlink-blackhole", name="UPF does not forward downlink back to the gNB",
        detector=_hop_failed("upf-downlink-forward"),
        event_type="communicationsAlarm", probable_cause="communicationsSubsystemFailure",
        severity="critical", usecase="TS28.545 datapath connectivity loss",
        root_cause="Replies for the UE reach the UPF's N6 but no GTP-U carrying them leaves the UPF N3 toward "
                   "the gNB — dropped inside BESS on the downlink (DL PDR/FAR, access route or next-hop MAC "
                   "toward the gNB). Confirm the dropping module before acting.",
        service_dependent=True),
    FaultSignature(
        id="upf-datapath-unobservable", name="UPF datapath unobservable (bessctl refused)",
        detector=_datapath_unobservable,
        event_type="processingErrorAlarm", probable_cause="configurationOrCustomizationError",
        severity="major", usecase="TS28.545 datapath observability",
        root_cause="This agent cannot run bessctl inside the UPF pod (e.g. RBAC Forbidden on pods/exec), "
                   "so the BESS pipeline cannot be inspected. Hand off to a peer with exec (infra-agent) "
                   "or request the missing read permission — do NOT assume the datapath is healthy."),
    FaultSignature(
        id="upf-gtpu-path-failure", name="GTP-U path failure to N3/N9 peer", detector=_gtpu_path_fail,
        event_type="communicationsAlarm", probable_cause="lossOfSignal",
        severity="critical", usecase="TS23.527 User-Plane path failure / restoration",
        cause_ref="GTP-U Echo timeout -> PFCP Node Report User-Plane-Path-Failure (TS 29.244)",
        root_cause="GTP-U Echo to a GTP-U peer (gNB/UPF) unanswered -> path down",
        service_dependent=True),
    FaultSignature(
        id="upf-gtpu-error-indication", name="GTP-U Error Indication (stale TEID)", detector=_gtpu_error_ind,
        event_type="communicationsAlarm", probable_cause="communicationsProtocolError",
        severity="major", usecase="TS23.527 error-indication handling",
        cause_ref="GTP-U Error Indication -> F-TEID unknown (TS 29.244 / 29.281)",
        root_cause="Peer sent GTP-U Error Indication for an unknown/stale F-TEID",
        service_dependent=True),
    FaultSignature(
        id="upf-pfcp-restoration", name="PFCP association/session restoration pending", detector=_pfcp_restoration,
        event_type="communicationsAlarm", probable_cause="communicationsSubsystemFailure",
        severity="major", usecase="TS23.527 PFCP restoration after restart",
        cause_ref="PFCP recovery timestamp change / association re-establish (TS 29.244)",
        root_cause="UPF/SMF restarted; PFCP association/sessions need restoration"),
    FaultSignature(
        id="upf-session-establishment-fail", name="PFCP session / rule install failure", detector=_session_estab_fail,
        event_type="processingErrorAlarm", probable_cause="configurationOrCustomizationError",
        severity="major", usecase="TS28.545 datapath rule provisioning failure",
        cause_ref="PFCP Session Establishment reject / PDR-FAR install (TS 29.244)",
        root_cause="PDR/FAR/QER install failed -> sessions not programmed in BESS",
        service_dependent=True),
]

# No engineered runbooks: every UPF fix is derived from the facts at the time (and learned only once
# verified). The previous hotfix runbooks encoded a stale gNB address and a disproven cause.
RUNBOOKS: dict = {}


DOMAIN = Domain(
    name=UPF_AGENT,
    org=CORE,
    description=("Observes and diagnoses the TossiCore user plane (BESS UPF): pipeline, PDR/FAR rules, access/core "
                 "routes, per-UE uplink/downlink, N4 from the UPF side. Answers questions about the user plane "
                 "from live evidence and proves the cause of its faults. It watches EVERY UPF it owns: the primary "
                 "one, each other datapath pod in its namespace and every scaled-out UPF in its own namespace (the same "
                 "facts, named '<kind>:<instance>' with attribute upf). It does not change the network: every "
                 "change (restart, UPF config or route, scale out/in) is executed by infra-agent."),
    kpis=KPIS,
    log_foci={"upf": "pdrLookup|accessbad_route|datapath|heartbeat|recovery|inactivity|error|drop|crash|route|gtpu|worker|throttle|pfcp",
              "pfcpiface": "pfcp|association|datapath|error|heartbeat|recovery|node|down|deadline|method failed",
              "bess": "error|crash|drop|pdr|route|gtpu|worker|core|assert|panic|fail"},
    ready_nfs=["upf"],
    probes=_probe,
    facts=_facts,
    ontology=ONTOLOGY,
    runbooks=RUNBOOKS,
    conditions={},
    extra_primitives={},
    slot_schema={"type": "object",
                 "properties": {"target_kpi": {"type": "string"}, "dry_run": {"type": "boolean"}},
                 "required": ["target_kpi"]},
    # this agent grounds diagnoses in the 3GPP user-plane skills (PFCP/N4 TS 29.244, GTP-U, QoS/PDR-FAR).
    rag_scope={"domain": "core", "layer": "upf"},
)
