# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
playbooks.py — EVIDENCE FIRST: the standard read-only evidence for a fault of a given SHAPE, collected by code
before the LLM reasons (investigate.py).

Live, the LLM wandered: it guessed a caller, re-read the same log, and ran out of rounds before it had the
decisive evidence. How to investigate a crash or a missing record is method, not an answer — the same for any
container or any subscriber — so code runs it, each step chosen from what the previous step returned. The LLM
then reads COMPLETE evidence and may still ask for more; the verifier and the proof review are unchanged.

  crash          (restart:<container>)  crashed log + backtrace -> termination reason -> every container of the
                                        pod at the crash second -> objects of the crashing class -> who calls them,
                                        over the whole log -> the pod's config for that feature
  missing record (subscriber:<imsi>)    the collection -> the field records really use -> the record -> a CONTROL
                                        (a UE that registered) -> other formats -> deletes (oplog) -> provisioning log
"""
from __future__ import annotations

import ast
import json
import re
import time
from typing import Callable

from TossiANAF_core import checks, nflog

Run = Callable[[str, dict, str], tuple[bool, str]]      # (tool, args, why) -> (ok, output); records the evidence
_FAIL = re.compile(r"EOF|Unavailable|connection reset|refused|broken pipe|deadline exceeded", re.I)


def _go_panic(block: str) -> dict:
    from TossiANAF_core.restarts import go_frame
    m = re.search(r"panic: (.*)", block)
    if not m:
        return {}
    lines = block.splitlines()
    idx = next(i for i, ln in enumerate(lines) if "panic: " in ln)
    errs = [p for p in (nflog.parse(ln) for ln in lines[:idx]) if p and p.level in ("ERROR", "PANIC", "FATAL")]
    before = errs[-1].msg[:140] if errs else ""
    return {"panic": m.group(1).strip()[:90], "frame": go_frame(block) or "?", "before": before}


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _call(msg: str) -> str:
    """The request named in a caller's failure line: 'preQosFlowMeasure read failed: rpc error..' -> 'preQosFlowMeasure read'."""
    m = msg.split("\t")
    text = next((x for x in m if re.search(r"failed|error", x, re.I) and not re.match(r"\s*(ERROR|WARN)\s*$", x)
                 and ":" not in x.split(" ")[0]), msg)
    text = re.sub(r"^error calling ", "", text.strip(), flags=re.I)
    return re.split(r" method failed| failed|: rpc error| rpc error", text)[0].strip()[:60]


def crash(agent: str, root: dict, facts: list[dict], run: Run) -> list[dict]:
    f = root["fact"]
    scope, t = str(f.get("scope", "")), f.get("finished_at")
    if "/" not in scope or not t:
        return []
    pod, cont = scope.split("/", 1)
    ok, log = run("previous_log", {"pod": pod, "container": cont, "crash": True},
                  "the crash block of the crashed instance: what it did just before, the signal/panic, the stack")
    run("container_status", {"pod": pod, "container": cont}, "termination reason (OOMKilled vs Error) and limits")
    ok_t, tl = run("pod_timeline", {"pod": pod, "around": _iso(float(t)), "before_s": 5, "after_s": 2},
                   "what every container of the pod did at the crash second")
    frame0 = re.search(r"\(0\): \S*? \[([\w:~]+)\]", log or "") or re.search(r"\(0\): \S*?\[([\w:~]+)\]", log or "")
    cls = frame0.group(1).split("::")[0] if frame0 and "::" in frame0.group(1) else ""
    names: list[str] = []
    if cls and "bess_modules" in checks.available(agent):
        ok_m, mods = run("bess_modules", {"grep": f"::{cls}\\("}, f"which pipeline objects are {cls} instances")
        names = re.findall(rf"^\s*(\w+)::{re.escape(cls)}\(", mods or "", re.M)
    # who was calling into the crashed process at that second (a request that died with it)
    callers, calls = [], {}
    for ln in (tl or "").splitlines():
        m = re.match(r"\S+ \[([\w-]+)(?: \(previous instance\))?\] (.*)", ln)
        if m and m.group(1) != cont and _FAIL.search(m.group(2)):
            if m.group(1) not in callers:
                callers.append(m.group(1))
            calls.setdefault(m.group(1), [])
            c = _call(m.group(2))
            if c and not c.lower().startswith("rpc error") and c not in calls[m.group(1)]:
                calls[m.group(1)].append(c)
    pattern = "|".join(names) if names else ""
    for c in callers[:2]:
        if pattern:
            run("log_search", {"pod": pod, "container": c, "pattern": pattern},
                f"every call of {c} into the {cls} objects over its whole log — at every crash?")
    words = [w.lower() for w in re.findall(r"[A-Z][a-z]{3,}", cls)]
    p = next((x for x in checks._pods() if x["metadata"]["name"] == pod), {})
    cms = [v["configMap"]["name"] for v in (p.get("spec") or {}).get("volumes") or [] if v.get("configMap")]
    for cm in cms[:2]:
        if words:
            run("configmap", {"name": cm, "grep": "|".join(words)}, f"the pod's settings for {cls}")
    # the differential: every observable way this crash could have happened, each refutable by the evidence above
    hyps = []
    for caller in callers[:2]:
        hit = [c for c in calls.get(caller, []) if any(n in c for n in names)]
        rest = [c for c in calls.get(caller, []) if c not in hit]
        if hit:
            hyps.append(f"{cont} crashed while serving {caller}'s {', '.join(hit)} request — a call to "
                        f"{'/'.join(n for n in names if any(n in c for c in hit))}, a {cls} object (frame 0 is {cls})")
        if rest:
            hyps.append(f"{cont} crashed while serving one of {caller}'s other in-flight requests ({', '.join(rest[:5])})")
    go = _go_panic(log or "")
    if go:                                               # a Go NF: the panic names the function; what preceded it?
        where = f"panicked ({go['panic']}) in {go['frame']}"
        if go["before"]:
            hyps.append(f"{cont} {where} while handling the failure logged just before it: {go['before']}")
        hyps.append(f"{cont} {where} during normal handling, with no failure logged before it")
    hyps.append(f"{cont} was killed for memory (OOM) or by the kubelet, not by a crash of its own")
    if not go:                                           # an RPC server (bessd): was anyone calling in?
        hyps.append(f"{cont} crashed on its own with no request from another process in flight")
    return [{"id": f"H{i}", "cause": c} for i, c in enumerate(hyps, 1)]


_DATA = {"auth keys": "authenticationSubscription", "AM data": "provisionedData.amData",
         "SM data": "provisionedData.smData"}


def missing_record(agent: str, root: dict, facts: list[dict], run: Run) -> list[dict]:
    f = root["fact"]
    imsi = f["id"].split(":", 1)[1]
    what = next((v for k, v in _DATA.items() if k in str(f.get("evidence", ""))), "authenticationSubscription")
    ok, cols = run("mongo_collections", {}, "where subscriber data lives")
    db = coll = None
    for ln in (cols or "").splitlines():
        m = re.match(r"^([\w-]+): (\[.*\])$", ln.strip())
        if not m:
            continue
        try:
            names = ast.literal_eval(m.group(2))
        except (ValueError, SyntaxError):
            continue
        hit = next((n for n in names if n.endswith(what)), None)
        if hit:
            db, coll = m.group(1), hit
            break
    if not db:
        return []
    ok, sample = run("mongo_find", {"db": db, "collection": coll, "filter": {}, "limit": 1},
                     "the field records really use for the subscriber id")
    field = "ueId"
    try:
        doc = (json.loads(sample.split("\n", 1)[1]) or [{}])[0]
        field = next((k for k, v in doc.items() if isinstance(v, str) and v.startswith("imsi-")), field)
    except (ValueError, IndexError):
        pass
    run("mongo_find", {"db": db, "collection": coll, "filter": {field: f"imsi-{imsi}"}}, "the record itself")
    ctrl = next((x["id"].split(":", 1)[1] for x in facts if x["id"].startswith("ue:") and x["status"] == "ok"
                 and "registered" in str(x.get("evidence", "")) and x["id"].split(":", 1)[1] != imsi), None)
    if ctrl:
        run("mongo_find", {"db": db, "collection": coll, "filter": {field: f"imsi-{ctrl}"}},
            f"CONTROL: the same query for {ctrl}, a UE that registered")
    run("mongo_find", {"db": db, "collection": coll, "filter": {field: {"$regex": imsi[-7:]}}},
        "the subscriber under any other id format")
    run("mongo_find", {"db": "local", "collection": "oplog.rs", "filter": {"op": "d", "ns": f"{db}.{coll}"},
                       "limit": 5}, "was any record of this collection ever deleted (within the oplog)")
    web = next((x["metadata"]["name"] for x in checks._pods() if x["metadata"]["name"].startswith("webui")), None)
    if web:
        cont = ((next(x for x in checks._pods() if x["metadata"]["name"] == web).get("spec") or {})
                .get("containers") or [{}])[0].get("name", "webui")
        run("log_search", {"pod": web, "container": cont, "pattern": imsi}, "was this subscriber ever provisioned")
        if ctrl:
            run("log_search", {"pod": web, "container": cont, "pattern": ctrl}, f"CONTROL: provisioning of {ctrl}")
    if any(p["metadata"]["name"].startswith("udr") for p in checks._pods()):
        run("configmap", {"name": "udr", "grep": "mongo|DbName|[Uu]rl"},
            "which database the UDR itself reads subscriber keys from")
    # each hypothesis carries what it predicts, so the query results the playbook gathered decide between them
    return [{"id": f"H{i}", "cause": c} for i, c in enumerate([
        f"the database the UDR reads ({db}) holds no {what} record for imsi-{imsi}, while it holds them for "
        f"registered subscribers (predicts: the query for imsi-{imsi} finds nothing, the same query for a known "
        f"identity finds its record)",
        f"the record exists under another id format than imsi-{imsi} (predicts: a search by the IMSI's digits finds "
        f"a record)",
        f"the UDR reads a different database or instance than the one queried ({db}) (predicts: the UDR's "
        f"configuration names another database or host)",
        f"the record was deleted within the window the oplog covers (predicts: local.oplog.rs holds an op \"d\" "
        f"entry on that collection)",
        f"the lookup is broken for every subscriber (predicts: the same query for a known identity finds nothing "
        f"too)"], 1)]


def anomaly(agent: str, root: dict, facts: list[dict], run: Run) -> list[dict]:
    """A pattern an NF logged (or a UE's failing procedure): what the NF(s) logged around its first occurrence,
    and how often it happens. Seeds the benign alternative the LLM must rule in or out."""
    f = root["fact"]
    t = float(f.get("since") or time.time())
    pods = {p["metadata"]["name"]: p for p in checks._pods()}
    targets = []
    if f.get("journey"):                                 # a UE's procedure spans AMF + SMF
        for nf in ("amf", "smf"):
            pod = next((n for n in pods if n.startswith(nf + "-")), None)
            if pod:
                targets.append((pod, nf))
    elif f.get("pod") in pods:
        targets.append((f["pod"], f.get("container") or f.get("nf")))
    for pod, cont in targets[:2]:
        run("log_window", {"pod": pod, "container": cont, "around": _iso(t), "before_s": 30, "after_s": 15},
            f"what {cont} logged around the first occurrence")
    words = [w for w in re.findall(r"[A-Za-z][A-Za-z_]{4,}", str(f.get("template") or f.get("evidence", "")))
             if w.lower() not in ("error", "failed", "component", "category")][:3]
    if targets and words:
        run("log_search", {"pod": targets[0][0], "container": targets[0][1], "pattern": ".*".join(words[:2])},
            "how often this pattern occurs over the NF's whole log")
    nf = f.get("nf") or (targets[0][1] if targets else "the NF")
    return [{"id": "H1", "cause": f"benign: this is normal behaviour of {nf} with no effect on any UE or session "
                                  f"(e.g. a retry, a cache miss or a race that recovers)", "benign": True}]


_SINK = re.compile(r"(\w+):gate(\d+)->(\w+)")


def datapath(agent: str, root: dict, facts: list[dict], run: Run) -> list[dict]:
    """User plane broken while a session is up: where in the BESS pipeline do the packets die, and why there.
    Evidence first — every drop sink with its counters, the UPF pod's own routes (routectl programs BESS's
    accessRoutes/coreRoutes only from routes on the access/core interfaces), the UPF config the pipeline was
    built from, and what routectl / the pfcp-agent logged for the addresses involved. One hypothesis per drop
    sink seen: each names what that sink means in the up4 pipeline, for the LLM to prove or refute."""
    related = [root["fact"]] + [f for f in facts if f["status"] == "fail" and f["id"].startswith(
        ("bess-drops", "bess-uplink:", "bess-downlink:", "upf-route-to-gnb", "hop:upf-", "bess-access-routes",
         "bess-core-routes"))]
    text = " ".join(str(f.get("evidence", "")) for f in related)
    sinks = {(m.group(1), m.group(3)) for m in _SINK.finditer(text)}
    sinks |= {(f"{x}Routes", f"{x}bad_route") for x in re.findall(r"\b(access|core)bad_route\b", text)}
    ues = sorted({f["id"].split(":", 1)[1] for f in related if f["id"].startswith(("bess-uplink:", "bess-downlink:"))})
    peers = sorted({ip for f in related if f["id"] == "upf-route-to-gnb" for ip in f.get("missing") or []})
    pod = next((p for p in checks._pods() if any(c.get("name") == "bessd" for c in
                                                  (p.get("spec") or {}).get("containers") or [])), None)
    if not pod:
        return []
    name = pod["metadata"]["name"]
    conts = [c.get("name") for c in (pod.get("spec") or {}).get("containers") or []]
    mods = sorted({m for m, _ in sinks} | {"accessRoutes", "coreRoutes", "pdrLookup"})
    run("bess_modules", {"grep": "|".join(mods) + "|bad_route|Fail"},
        "every module on the drop paths with its gate counters: where do packets die, and how many")
    rc = "routectl" if "routectl" in conts else "bessd"
    run("pod_routes", {"pod": name, "container": rc},
        "the UPF pod's routes: which interface each destination (gNB N3, UE pool, N6) leaves by")
    for ip in peers[:2]:
        run("pod_routes", {"pod": name, "container": rc, "dst": ip},
            f"the kernel's own answer: which interface {ip} (gNB N3 with no BESS access route) leaves the UPF pod by")
    cms = [v["configMap"]["name"] for v in (pod.get("spec") or {}).get("volumes") or [] if v.get("configMap")]
    for cm in cms[:1]:
        run("configmap", {"name": cm, "grep": "gtppsc|mode|ifname|ue_ip_pool|measure"},
            "the UPF settings the pipeline was built from (interfaces, PSC header, mode)")
    if "routectl" in conts:
        want = "|".join(re.escape(ip) for ip in peers) or "route"
        run("log_search", {"pod": name, "container": "routectl", "pattern": f"{want}|[Aa]dd.*route|[Dd]el.*route"},
            f"what routectl programmed into BESS for {peers or 'the routes'} since it started")
    if "pfcp-agent" in conts and ues:
        run("log_search", {"pod": name, "container": "pfcp-agent", "pattern": "|".join(re.escape(u) for u in ues[:3])},
            f"the PDRs the pfcp-agent installed for UE {ues[:3]} (TEID, tunnel address)")
    # hypotheses are about the ROOT's own drop sinks (a route root is not explained by a rule-match failure)
    own = str(root["fact"].get("evidence", ""))
    mine = {(m, k) for m, k in sinks if k in own or m in own} or sinks
    hyps = []
    for mod, sink in sorted(mine):
        if sink.endswith("bad_route"):
            iface = "access" if mod.startswith("access") else "core"
            hyps.append(f"packets are dropped in {mod} ({sink}) because BESS {mod} has no route for their destination"
                        + (f" (gNB N3 {peers})" if peers and iface == "access" else "")
                        + f": routectl programs {mod} only from the pod's routes on the {iface} interface, and the "
                          f"pod routes that destination via another interface")
            hyps.append(f"routectl is not programming BESS {mod} at all (not connected to bessd), so routes the pod "
                        f"has on the {iface} interface are missing in {mod}")
        elif sink.endswith("Fail"):
            # one mechanism per hypothesis, each with what it predicts (they are told apart by the listed rules and
            # the ConfigMap), not the symptom "packets die in X" restated
            hyps.append(f"no rule for these packets' TEID / UE address is installed in BESS {mod} (so they end in "
                        f"{sink}): the session was never programmed or was already released (predicts: the rules "
                        f"{mod} lists do not include that TEID / UE address)")
            hyps.append(f"the gNB still sends on a session the SMF released (predicts: the pfcp-agent log shows that "
                        f"session deleted before these packets, and {mod} no longer lists its rule)")
    if any(k.endswith("Fail") for _, k in mine):     # rule matching depends on how packets are parsed
        hyps.append("a rule for the packets IS installed, but BESS parses the gNB's GTP-U differently from how it is "
                    "sent: gtppsc (PDU Session Container extension header) is false in the UPF ConfigMap while the gNB "
                    "sends that header, so the inner packet is read at the wrong offset and never matches (predicts: "
                    "the rule is listed AND the ConfigMap shows gtppsc = False)")
        hyps.append("a rule for the packets IS installed, but the access/core interface names the pipeline was built "
                    "with do not match the pod's interfaces (predicts: the ConfigMap's access/core ifname differs from "
                    "the interfaces the pod routes use)")
    return [{"id": f"H{i}", "cause": c} for i, c in enumerate(dict.fromkeys(hyps), 1)]


def _pod_of(container: str) -> str | None:
    return next((p["metadata"]["name"] for p in checks._pods()
                 if any(c.get("name") == container for c in (p.get("spec") or {}).get("containers") or [])), None)


def n4(agent: str, root: dict, facts: list[dict], run: Run) -> list[dict]:
    """N4 (SMF <-> UPF) association failing: where does the SMF send N4, where does the UPF listen, and what does
    each end log about it. The two addresses and the two logs decide between the candidates."""
    smf, upf = _pod_of("smf"), _pod_of("pfcp-agent")
    if smf:
        run("log_search", {"pod": smf, "container": "smf", "pattern": "PFCP|pfcp|[Aa]ssociation|[Hh]eartbeat|UPF"},
            "where the SMF sends N4 (the address in its association/heartbeat lines) and what fails")
    run("configmap", {"name": "smf", "grep": "nodeID|node_id|upf|UPF|pfcp|addr|enableUPFAdapter"},
        "the UPF address the SMF is configured to associate with")
    if upf:
        run("log_search", {"pod": upf, "container": "pfcp-agent",
                           "pattern": "listen|n4Addr|[Aa]ssociation|datapath|reject"},
            "the address the UPF's pfcp-agent listens on, and whether it rejects associations")
    return [{"id": f"H{i}", "cause": c} for i, c in enumerate([
        "the SMF sends N4 to an address no UPF listens on (predicts: the SMF's log/config names a UPF address "
        "different from the address the UPF's pfcp-agent listens on)",
        "the UPF refuses the association because its datapath is not ready (predicts: the pfcp-agent logs "
        "'datapath down' or rejects the SMF's association requests)",
        "the network path between SMF and UPF drops PFCP (predicts: the SMF targets the UPF's own listen address, "
        "yet the UPF logs no request from it)"], 1)]


def pipeline(agent: str, root: dict, facts: list[dict], run: Run) -> list[dict]:
    """The BESS pipeline did not build: what bessd logged while running the pipeline script."""
    pod = _pod_of("bessd")
    if pod:
        run("log_search", {"pod": pod, "container": "bessd",
                           "pattern": "E[0-9]{4}|[Ee]rror|[Ff]ail|denied|not permitted|[Aa]bort|not found|[Ii]nvalid"},
            "the errors bessd logged while building the pipeline")
        run("configmap", {"name": "upf", "grep": "mode|ifname|workers|hwcksum"},
            "the settings the pipeline script builds the ports from")
    return [{"id": f"H{i}", "cause": c} for i, c in enumerate([
        "the pipeline script could not create its ports because the bessd container lacks a privilege or "
        "capability (predicts: the bessd log shows 'Operation not permitted' / 'Permission denied' creating a port)",
        "the pipeline script failed on a configuration value from upf.jsonc (predicts: the bessd log names an "
        "invalid or unsupported setting)",
        "an interface the configuration names does not exist in the pod (predicts: the bessd log says the device "
        "was not found)"], 1)]


def ip_pool(agent: str, root: dict, facts: list[dict], run: Run) -> list[dict]:
    """UE addresses outside the configured pool: the pools the SMF is configured with, the addresses it logged
    allocating (and how it initialised its allocator), and the allocator state it keeps in Mongo."""
    smf = _pod_of("smf")
    run("configmap", {"name": "smf", "grep": "ueSubnet|dnn|pool|staticIp"}, "the UE pools the SMF is configured with")
    if smf:
        run("log_search", {"pod": smf, "container": "smf", "pattern": "smfCount|ip_allocator|allocated UE IP|pool"},
            "the addresses the SMF allocated, and how it initialised its allocator")
    run("mongo_find", {"db": "tossi_smf", "collection": "counter", "filter": {}},
        "the allocator/instance state the SMF keeps across restarts")
    return [{"id": f"H{i}", "cause": c} for i, c in enumerate([
        "the SMF derives UE addresses from its instance counter (smfCount) and the counter is above 1, which shifts "
        "the addresses out of the configured pool (predicts: the SMF's counter collection holds smfCount > 1 and the SMF log "
        "shows 'init smfCount N' with N > 1)",
        "the pool the SMF is configured with is not the pool the UEs are expected in (predicts: the SMF config's "
        "ueSubnet for that DNN differs from the pool the fact names)",
        "another SMF instance allocates from an overlapping pool (predicts: more than one SMF pod, or DNNs with "
        "overlapping subnets in the SMF config)"], 1)]


def for_root(root: dict) -> Callable | None:
    fid = root["fact"]["id"]
    if fid.startswith(("upf-route-to-gnb", "bess-drops", "bess-uplink:", "bess-downlink:", "hop:upf-")):
        return datapath
    if fid.startswith("log-anomaly:"):
        return anomaly
    if fid.startswith("restart:"):
        return crash
    if fid.startswith("subscriber:"):
        return missing_record
    if fid in ("n4-association-stable", "pfcp-association"):
        return n4
    if fid == "bess-pipeline":
        return pipeline
    if fid == "ue-ip-pool":
        return ip_pool
    return None
