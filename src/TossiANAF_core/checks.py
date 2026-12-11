# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
checks.py — the READ-ONLY checks the investigation stage may run to prove or refute a hypothesis.

A fixed, typed registry: the LLM names a check and its arguments, this module validates every argument
(names, regexes, JSON filters) and runs it with an argv list — never a shell string built from LLM text.
Nothing here can change the network: no exec of arbitrary commands, no writes, no `bessctl` beyond
`show` (never `get_runtime_config` — it crashes bessd), no Mongo operator that runs JavaScript.
Every result is plain text (ANSI stripped, secrets masked) so a cited quote can be verified verbatim.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import time
from collections import Counter

from TossiANAF_core import config, tools
from TossiANAF_core.names import CP_AGENT, UPF_AGENT

MAX_OUT = 20000                                  # stored per check; the prompt shows a window of it
_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$")
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_SECRET = re.compile(r"(?i)^(k|op|opc|key|.*permanentkey.*|.*opckey.*|opcvalue|.*password.*|.*secret.*|.*token.*)$")
_JS_OPS = ("$where", "$function", "$accumulator", "$expr")


class CheckError(ValueError):
    pass


def _name(v, what: str) -> str:
    v = str(v or "")
    if not _NAME.match(v):
        raise CheckError(f"{what} {v!r} is not a valid k8s name")
    return v


def _regex(v, what: str = "pattern") -> str:
    v = str(v or "")
    if len(v) > 200:
        raise CheckError(f"{what} longer than 200 chars")
    try:
        re.compile(v)
    except re.error as e:
        raise CheckError(f"{what} is not a valid regex: {e}") from e
    return v


def _int(v, lo: int, hi: int, default: int) -> int:
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def _strip(s: str) -> str:
    """ANSI removed, C++ symbols named — the WHOLE text: raw input is filtered first, cut only at the end
    (cutting a log before searching it once turned 10 matches into '0 matching lines' — false evidence)."""
    return _SYM.sub(_with_name, _ANSI.sub("", s or ""))


def _clean(s: str) -> str:
    return _strip(s)[:MAX_OUT]


_SYM = re.compile(r"\b(_ZN?K?\d\w+)\b(?! \[)")        # the WHOLE symbol, not yet annotated (idempotent)


def _with_name(m) -> str:
    from TossiANAF_core.restarts import _demangle
    name = _demangle(m.group(1))
    return m.group(1) if name == m.group(1) else f"{m.group(1)} [{name}]"


def _pod(args: dict) -> str:
    pod = _name(args.get("pod"), "pod")
    names = {p["metadata"]["name"] for p in _pods()}
    if pod not in names:
        raise CheckError(f"no pod {pod!r} in namespace {tools.NS} (pods: {sorted(names)[:20]})")
    return pod


def _pods() -> list[dict]:
    from TossiANAF_core import restarts
    return restarts.fetch("pods")


# ---- the checks ---------------------------------------------------------------------------------------
def pods(_args: dict) -> str:
    rows = []
    for p in _pods():
        for c in (p.get("status") or {}).get("containerStatuses") or []:
            st = next(iter((c.get("state") or {}).keys()), "?")
            rows.append(f"{p['metadata']['name']}/{c['name']} state={st} restarts={c.get('restartCount', 0)}")
    return "\n".join(rows)


def container_status(args: dict) -> str:
    pod, cname = _pod(args), _name(args.get("container"), "container")
    p = next(x for x in _pods() if x["metadata"]["name"] == pod)
    c = next((c for c in (p.get("status") or {}).get("containerStatuses") or [] if c["name"] == cname), None)
    spec = next((c for c in p["spec"].get("containers", []) if c["name"] == cname), {})
    if c is None:
        raise CheckError(f"pod {pod} has no container {cname!r}")
    return json.dumps({"container": cname, "restartCount": c.get("restartCount"), "ready": c.get("ready"),
                       "state": c.get("state"), "lastState": c.get("lastState"),
                       "resources": spec.get("resources") or "none set (no requests/limits)",
                       "image": c.get("image")}, indent=1, default=str)


def previous_log(args: dict) -> str:
    """The log of the container's PREVIOUS instance (the one that crashed): crash messages, backtraces."""
    pod, cname = _pod(args), _name(args.get("container"), "container")
    grep = _regex(args.get("grep", "")) if args.get("grep") else ""
    out = _strip(tools._kubectl(["logs", pod, "-c", cname, "--previous", "--timestamps", "--tail=3000"], timeout=60))
    lines = out.splitlines()
    if args.get("crash"):                               # the crash itself: what led to it + the stack
        idx = next((i for i, ln in enumerate(lines) if _CRASH_MARK.search(ln)), None)
        if idx is None:
            return "no crash marker (signal / panic / fatal / abort) in the previous instance's log; last lines:\n" + \
                "\n".join(lines[-20:])
        lines = lines[max(0, idx - 25): idx + 45]
    rpc = any(re.search(r"grpc.*(RequestHandler|SyncRequest|ServerContext)|ServerContext", ln) for ln in lines)
    if grep:
        rx = re.compile(grep, re.I)
        lines = [ln for ln in lines if rx.search(ln)]
    body = "\n".join(lines[-_int(args.get("tail"), 10, 400, 120):])
    if rpc and re.search(r"Signal: \d+|Backtrace", out):
        body += ("\nNOTE (from the backtrace frames): the crash happened while this process was SERVING a gRPC "
                 "request — the request came from ANOTHER process; that caller's log at the crash second shows which "
                 "call it was.")
    return body


_CRASH_MARK = re.compile(r"(^|\s)(F\d{4} \d\d:|Signal: \d+|panic: |fatal error: |\[signal SIG)")


def log_search(args: dict) -> str:
    """Every line of a container's CURRENT log matching a regex (timestamps kept) + matches per minute —
    to see how often something happens and whether it lines up with another event."""
    pod, cname = _pod(args), _name(args.get("container"), "container")
    rx = re.compile(_regex(args.get("pattern")), re.I)
    out = _strip(tools._kubectl(["logs", pod, "-c", cname, "--timestamps"], timeout=90))
    hits = [ln for ln in out.splitlines() if rx.search(ln)]
    per_min = Counter(ln[:16] for ln in hits)
    head = f"{len(hits)} matching line(s) in {pod}/{cname} (log from {out[:30].split(' ')[0] or '?'})\n"
    head += "per minute: " + ", ".join(f"{k[11:16]}={v}" for k, v in sorted(per_min.items())[-40:]) + "\n"
    return head + "\n".join(ln[:300] for ln in hits[-60:])


def log_window(args: dict) -> str:
    """A container's log lines from `before_s` before to `after_s` after an ISO time."""
    pod, cname = _pod(args), _name(args.get("container"), "container")
    try:
        at = dt.datetime.fromisoformat(str(args.get("around")).replace("Z", "+00:00"))
    except ValueError as e:
        raise CheckError("around must be an ISO time like 2026-09-25T06:55:03Z") from e
    b, a = _int(args.get("before_s"), 0, 600, 10), _int(args.get("after_s"), 0, 600, 5)
    since = (at - dt.timedelta(seconds=b)).strftime("%Y-%m-%dT%H:%M:%SZ")
    until = (at + dt.timedelta(seconds=a)).isoformat().replace("+00:00", "Z")
    src = ["--previous"] if args.get("previous") else []
    out = _strip(tools._kubectl(["logs", pod, "-c", cname, "--timestamps", *src, f"--since-time={since}"], timeout=60))
    rx = re.compile(_regex(args["grep"]), re.I) if args.get("grep") else None
    lines = [ln for ln in out.splitlines() if ln[:30] <= until and (not rx or rx.search(ln))]
    return "\n".join(ln[:300] for ln in lines[:150]) or f"no lines in {pod}/{cname} between {since} and {until}"


def pod_timeline(args: dict) -> str:
    """What EVERY container of a pod logged around one moment, merged in time order — who did what at that
    second (e.g. which process called into another when it crashed). A container that restarted after the
    moment is read from its previous instance."""
    pod = _pod(args)
    try:
        at = dt.datetime.fromisoformat(str(args.get("around")).replace("Z", "+00:00"))
    except ValueError as e:
        raise CheckError("around must be an ISO time like 2026-09-25T06:55:03Z") from e
    b, a = _int(args.get("before_s"), 0, 60, 10), _int(args.get("after_s"), 0, 30, 3)
    since = (at - dt.timedelta(seconds=b)).strftime("%Y-%m-%dT%H:%M:%SZ")
    lo, hi = (at - dt.timedelta(seconds=b)).isoformat().replace("+00:00", "Z"), \
        (at + dt.timedelta(seconds=a)).isoformat().replace("+00:00", "Z")
    rx = re.compile(_regex(args["grep"]), re.I) if args.get("grep") else None
    p = next(x for x in _pods() if x["metadata"]["name"] == pod)
    rows, notes = [], []
    for c in (p.get("status") or {}).get("containerStatuses") or []:
        started = ((c.get("state") or {}).get("running") or {}).get("startedAt") or ""
        prev = bool(started) and started > lo[:20]              # the moment is in the previous instance
        out = _strip(tools._kubectl(["logs", pod, "-c", c["name"], "--timestamps", *(["--previous"] if prev else []),
                                     *([] if prev else [f"--since-time={since}"])], timeout=60))
        if out.startswith("[tool-error]") or "[stderr]" in out:
            notes.append(f"{c['name']}: unreadable")
            continue
        n = 0
        for ln in out.splitlines():
            if lo <= ln[:30] <= hi and (not rx or rx.search(ln)):
                rows.append((ln[:30], f"[{c['name']}{' (previous instance)' if prev else ''}] {ln[31:][:260]}"))
                n += 1
        notes.append(f"{c['name']}: {n} line(s)")
    rows.sort()
    return (f"{pod} from {lo} to {hi} — " + ", ".join(notes) + "\n"
            + "\n".join(f"{t} {r}" for t, r in rows[:200]))


def events(args: dict) -> str:
    obj = _name(args["object"], "object") if args.get("object") else ""
    out = tools._kubectl(["get", "events", "--sort-by=.lastTimestamp", "-o",
                          "custom-columns=LAST:.lastTimestamp,TYPE:.type,REASON:.reason,OBJ:.involvedObject.name,"
                          "COUNT:.count,MSG:.message", "--no-headers"])
    return "\n".join(ln for ln in out.splitlines() if not obj or obj in ln)[-6000:] or "no events"


# where a component documents its own configuration: its image's default config file, whose // comments explain
# each key (e.g. `// Enable PDU Session Container extension` above "gtppsc" in bess-upf). Only WHERE the docs
# live — what a key means is read from the image, version-matched (benchmark 2026-09-28: the model misread gtppsc)
CONFIG_DOCS = {"upf.jsonc": ("bessd", "/opt/bess/bessctl/conf/upf.jsonc")}
_DOCS_CACHE: dict[str, dict[str, str]] = {}


def _doc_map(text: str) -> dict[str, str]:
    """key -> the // comment lines right above it in a documented JSONC file."""
    out, pending = {}, []
    for ln in text.splitlines():
        t = ln.strip()
        if not t:                                            # a blank line ends a comment block
            pending = []
            continue
        if t.startswith("//"):
            c = t.lstrip("/").strip()
            # a commented-out example or an "uncomment below" hint is not documentation of the next key
            if c and not c.startswith('"') and not c.lower().startswith("uncomment"):
                pending.append(c)
            continue
        m = re.match(r'"([A-Za-z0-9_]+)"\s*:', t)
        if m and pending:
            out[m.group(1)] = " ".join(pending)[:200]
        if t:
            pending = []
    return out


def config_docs(data_key: str) -> dict[str, str]:
    if data_key not in _DOCS_CACHE:
        cont, path = CONFIG_DOCS.get(data_key, (None, None))
        txt = ""
        if cont:
            pod = tools.pod_with_container(cont)
            txt = tools._pod_exec("", ["cat", path], container=cont, pod=pod) if pod else ""
        _DOCS_CACHE[data_key] = _doc_map(txt or "")
    return _DOCS_CACHE[data_key]


_CM_SUFFIX = re.compile(r"[-_.](config|configmap|conf|cfg|cm|settings)$")


def _configmap_named(name: str) -> tuple[str, str]:
    """(the ConfigMap to read, a note) for a name the model guessed: as asked when it exists; else the one named after
    the same component (`ausf-config` -> `ausf`) when exactly one is; else a CheckError that lists the real names (live
    12-11, three: the model asked for `ausf-config`, the AUSF's ConfigMap is `ausf`, it never saw the wrong nrfUri and
    guessed the NRF was down instead)."""
    raw = tools._kubectl(["get", "configmap", "-o", "jsonpath={.items[*].metadata.name}"])
    if raw.startswith("[tool-error]") or "[stderr]" in raw:
        return name, ""
    names = raw.split()
    if not names or not all(_NAME.match(n) for n in names):   # not a list of names: read the name as asked
        return name, ""
    if name in names:
        return name, ""
    stem = _CM_SUFFIX.sub("", name)
    hits = [n for n in names if n == stem] or [n for n in names if _CM_SUFFIX.sub("", n) == stem] or \
        [n for n in names if n.startswith(stem + "-") or n.startswith(stem + "_")]
    if len(hits) == 1:
        return hits[0], f"(no ConfigMap {name!r} in {tools.NS}; this is {hits[0]!r}, the one named after {stem!r})\n"
    raise CheckError(f"no ConfigMap {name!r} in namespace {tools.NS} "
                     f"({'several match ' + repr(stem) + ': ' + str(hits) if hits else 'ConfigMaps: ' + str(sorted(names)[:40])})")


_URL = re.compile(r"\bhttps?://([a-z0-9](?:[-a-z0-9]*[a-z0-9])?)((?:\.[a-z0-9-]+)*):(\d{1,5})\b")


def _service_ports() -> dict[str, list[int]]:
    """Each Service in this namespace -> the ports it exposes ({} when they cannot be read)."""
    raw = tools._kubectl(["get", "service", "-o", "json"])
    try:
        items = json.loads(raw).get("items") or []
    except ValueError:
        return {}
    return {i["metadata"]["name"]: sorted({int(p["port"]) for p in (i.get("spec") or {}).get("ports") or []
                                           if p.get("port")}) for i in items if i.get("metadata", {}).get("name")}


def _url_notes(row: str, svcs: dict[str, list[int]]) -> str:
    """A config value that is a URL to a Service of this namespace, checked against the ports that Service exposes (live
    12-11, three: `nrfUri: https://nrf:29511` read as "the correct URL"; the NRF Service exposes 29510, and nothing in
    the evidence said so — the investigation ended undetermined three times)."""
    notes = []
    for m in _URL.finditer(row):
        host, dom, port = m.group(1), m.group(2), int(m.group(3))
        if dom and dom != "." + tools.NS and not dom.startswith("." + tools.NS + "."):
            continue                                     # another namespace's Service, or not a Service name at all
        ports = svcs.get(host)
        if ports is None:
            continue
        notes.append(f"Service {host} exposes port {port}: matches" if port in ports else
                     f"Service {host} exposes port(s) {ports}: {port} is NOT one of them")
    return ("   // " + "; ".join(notes)) if notes else ""


def configmap(args: dict) -> str:
    """A ConfigMap's data, JSON(C) values flattened to `path = value` lines, secrets masked; a key the component
    documents in its image carries that documentation (`// ...`). A name that does not exist resolves to the ConfigMap
    named after the same component, or fails with the real names."""
    name, note = _configmap_named(_name(args.get("name"), "configmap"))
    raw = tools._kubectl(["get", "configmap", name, "-o", "json"])
    try:
        data = json.loads(raw).get("data") or {}
    except ValueError:
        raise CheckError(f"cannot read configmap {name}: {raw.strip()[-200:]}") from None
    grep = re.compile(_regex(args["grep"]), re.I) if args.get("grep") else None
    rows = []
    for k, v in data.items():
        try:
            flat = _flatten(json.loads(re.sub(r"(?m)^\s*//.*$", "", v)))
        except ValueError:
            rows += [f"{k}: {ln}" for ln in v.splitlines()]
            continue
        docs = config_docs(k) if k in CONFIG_DOCS else {}
        rows += [f"{k}:{p} = {x}" + (f"   // {docs[p.split('.')[-1]]}" if p.split(".")[-1] in docs else "")
                 for p, x in flat]
    rows = [r for r in rows if not grep or grep.search(r)]
    if any(_URL.search(r) for r in rows):
        svcs = _service_ports()
        rows = [r + _url_notes(r, svcs) for r in rows]
    return (note + ("\n".join(rows) or "no matching keys"))[:MAX_OUT]


def _flatten(v, path=""):
    if isinstance(v, dict):
        for k, x in v.items():
            p = f"{path}.{k}" if path else str(k)
            if _SECRET.match(str(k)):
                yield p, "***"
            else:
                yield from _flatten(x, p)
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _flatten(x, f"{path}[{i}]")
    else:
        yield path, json.dumps(v)


def bess_modules(args: dict) -> str:
    """`bessctl show module` in the UPF datapath pod (read-only; never get_runtime_config). With grep: only the
    matching lines (the full pipeline is larger than one check output)."""
    out = _strip(tools.bessctl("show module"))
    if args.get("grep"):
        rx = re.compile(_regex(args["grep"]), re.I)
        out = "\n".join(ln for ln in out.splitlines() if rx.search(ln)) or "no matching lines"
    return out


def pod_routes(args: dict) -> str:
    """`ip route` + `ip -4 neigh` inside a pod (read-only): which interface each destination leaves the pod by and
    whether its next hop resolves — e.g. whether BESS's routectl can see a route on the access/core interface."""
    pod = _pod(args)
    cmd = ["exec", pod] + (["-c", _name(args["container"], "container")] if args.get("container") else [])
    sh = "echo '# ip route'; ip route; echo; echo '# ip -4 neigh'; ip -4 neigh"
    if args.get("dst"):                              # the kernel's own answer for ONE destination
        dst = str(args["dst"])
        if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", dst):
            raise CheckError(f"dst {dst!r} is not an IPv4 address")
        sh = f"echo '# ip route get {dst}'; ip route get {dst}; echo; " + sh
    return _strip(tools._kubectl(cmd + ["--", "sh", "-c", sh]))


def _mask(v):
    if isinstance(v, dict):
        return {k: ("***" if _SECRET.match(str(k)) else _mask(x)) for k, x in v.items()}
    if isinstance(v, list):
        return [_mask(x) for x in v]
    return v


def _mongo(serves: str = ""):
    """The core's MongoDB; serves="data" / "auth": the one the UDR serves subscriber data / auth keys from, as the
    UDR's own configuration names it (live 2026-10-29: TossiCore's UDR reads the NMS's MongoDB while the core's
    namespace keeps an old copy — read there, a provisioned SIM looked missing and a missing one provisioned)."""
    from pymongo import MongoClient  # type: ignore
    uri = os.getenv("TOSSICORE_MONGO_URI", f"mongodb://mongodb-headless.{tools.NS}:27017/?directConnection=true")
    if serves:
        uri = udr_mongo_uri(serves) or uri
    from TossiANAF_core import target
    return MongoClient(target.mongo_uri(uri), serverSelectionTimeoutMS=4000, socketTimeoutMS=8000)


_UDR_DB: dict = {"t": 0.0, "m": {}}


def udr_mongo_uri(serves: str = "data") -> str | None:
    """The MongoDB URI in the UDR's configuration: authUrl for "auth" (falls back to url), url for "data"."""
    if time.time() - _UDR_DB["t"] > 60:
        import yaml
        m = {}
        for v in (tools.configmap_data("udr") or {}).values():
            if "mongodb" not in str(v):
                continue
            try:
                m = ((yaml.safe_load(v) or {}).get("configuration") or {}).get("mongodb") or {}
                break
            except Exception:  # noqa: BLE001 — not the config file
                continue
        _UDR_DB.update(t=time.time(), m=m)
    m = _UDR_DB["m"]
    uri = (m.get("authUrl") if serves == "auth" else None) or m.get("url")
    return str(uri) if uri else None


def _db_host(uri: str) -> str:
    """Which MongoDB a URI names, for telling two spellings of one apart (the core namespace's name dropped)."""
    host = re.sub(r"^mongodb(\+srv)?://([^@/]+@)?", "", uri).split("/")[0].split(",")[0].split(":")[0]
    parts = [p for p in host.split(".") if p not in ("svc", "cluster", "local")]
    return ".".join(parts[:-1] if len(parts) > 1 and parts[-1] == tools.NS else parts)


def _mongos() -> list:
    """Every distinct MongoDB the core reads: the UDR's first (what it serves wins), then the core's own."""
    core = os.getenv("TOSSICORE_MONGO_URI", f"mongodb://mongodb-headless.{tools.NS}:27017/?directConnection=true")
    seen, out = set(), []
    for serves in ("data", "auth", ""):
        uri = udr_mongo_uri(serves) if serves else core
        if uri and _db_host(uri) not in seen:
            seen.add(_db_host(uri))
            out.append(serves)
    return out


def host_datapath(args: dict) -> str:
    """READ-ONLY (infra): re-read the host<->UPF datapath invariants fresh and show, for each, the MEASURED value vs
    the EXPECTED one — the host neighbour MAC vs the UPF pod's current MAC (a stale pinned MAC after the pod was
    recreated), the on-link routes to the UPF N3/N6 subnets, the UE-pool route and MASQUERADE, and IP forwarding.
    Proves a host-config mismatch an uplink/downlink hop fails on, without a UE: the exact MACs/routes are in the
    evidence to cite. `grep`: keep only invariants (or evidence) matching this substring."""
    from TossiANAF_core import datapath
    want = str(args.get("grep") or "")
    out = []
    for f in datapath.check_invariants(fresh=True):
        fid = str(f.get("id") or "")
        if not fid.startswith(("host-", "l2-adjacency-", "upf-route-", "upf-next-hops")):
            continue
        if want and want not in fid and want not in str(f.get("evidence") or ""):
            continue
        out.append(f"{fid} [{f.get('status')}]: {str(f.get('evidence') or '')[:400]}")
    return "\n".join(out) or "no host datapath invariants match"


def image_presence(args: dict) -> str:
    """READ-ONLY (infra): where an image is on the node — the cluster's runtime (what the kubelet starts containers
    from, with whether it is pinned against image garbage collection) and the node's Docker store — to tell an image
    the registry cannot give but the node holds from one that is nowhere."""
    from TossiANAF_core import node_tools
    image = str(args.get("image") or "").strip()
    if not image:
        raise CheckError("image is required (the exact reference the pod spec names)")
    h = node_tools.image_presence(image)
    if h.get("error"):
        raise CheckError(h["error"])
    yn = {True: "present", False: "ABSENT", None: "unknown"}
    return (f"image {image}\n"
            f"cluster runtime ({h['socket']}): {yn[h['in_runtime']]} — {h['runtime']}\n"
            f"node Docker store: {yn[h['in_docker']]} — {h['docker']}")


def mongo_indexes(args: dict) -> str:
    """READ-ONLY: a collection's indexes, with any TTL (expireAfterSeconds) — whether stored records ever expire."""
    db, coll = str(args.get("db") or ""), str(args.get("collection") or "")
    if not db or not coll:
        return "need db and collection"
    with _mongo() as c:
        rows = [f"{i.get('name')}: key={dict(i.get('key') or {})}"
                + (f" TTL expireAfterSeconds={i['expireAfterSeconds']}" if i.get("expireAfterSeconds") is not None
                   else "") for i in c[db][coll].list_indexes()]
    return f"{db}.{coll} indexes:\n" + "\n".join(rows)


def _where_label(serves: str) -> str:
    return {"data": "the UDR's subscriber database", "auth": "the UDR's auth-key database"}.get(serves, "the core's database")


def _holding(db: str, coll: str):
    """A client on the first MongoDB (the UDR's first) that holds db.coll; the core's when none does."""
    for serves in _mongos():
        c = _mongo(serves)
        try:
            if db in c.list_database_names() and coll in c[db].list_collection_names():
                return c
        except Exception:  # noqa: BLE001 — that one unreadable: try the next
            pass
        getattr(c, "close", lambda: None)()
    return _mongo()


def mongo_collections(_args: dict) -> str:
    out, several = [], len(_mongos()) > 1
    for serves in _mongos():
        with _mongo(serves) as c:
            out += [(f"[{_where_label(serves)}] " if several else "") + f"{d}: {sorted(c[d].list_collection_names())}"
                    for d in c.list_database_names() if d not in ("admin", "config", "local")]
    return "\n".join(out)


def mongo_find(args: dict) -> str:
    db, coll = str(args.get("db") or ""), str(args.get("collection") or "")
    if not re.match(r"^[\w-]{1,64}$", db) or not re.match(r"^[\w.-]{1,120}$", coll):
        raise CheckError("db/collection must be plain names")
    flt = args.get("filter") or {}
    if isinstance(flt, str):
        try:
            flt = json.loads(flt)
        except ValueError as e:
            raise CheckError("filter must be a JSON object") from e
    if not isinstance(flt, dict) or any(op in json.dumps(flt) for op in _JS_OPS):
        raise CheckError(f"filter must be a JSON object without {_JS_OPS}")
    n = _int(args.get("limit"), 1, 5, 3)
    with _holding(db, coll) as c:
        moved = ""
        if db not in c.list_database_names():
            # a name from another core (another database name on TossiCore's tossi_smf, live 2026-11-14): the one database that
            # holds this collection is read instead, and the answer says so
            dbs = [d for d in c.list_database_names() if d not in ("admin", "config", "local")]
            holders = [d for d in dbs if coll in c[d].list_collection_names()]
            if len(holders) != 1:
                raise CheckError(f"no database {db!r} (databases: {dbs})")
            moved, db = f"[no database {db!r} here: read from {holders[0]}, the one that holds {coll}] ", holders[0]
        if coll not in c[db].list_collection_names():
            raise CheckError(f"no collection {coll!r} in {db} (collections: {sorted(c[db].list_collection_names())})")
        docs = list(c[db][coll].find(flt, limit=n))
        total = c[db][coll].count_documents(flt, limit=1000)
        window = ""
        if (db, coll) == ("local", "oplog.rs"):          # a capped log: say how far back it can see
            first = next(iter(c[db][coll].find({}, sort=[("$natural", 1)], limit=1)), {})
            ts = first.get("ts")
            window = (f" [the oplog is capped: it covers only from "
                      f"{ts.as_datetime().strftime('%Y-%m-%dT%H:%M:%SZ') if hasattr(ts, 'as_datetime') else ts} "
                      f"to now; anything older is not observable]")
        if not total:
            # an EMPTY result proves absence only if the query could have matched: every filter field must
            # exist in this collection's documents (a wrong field name returns 0 for present records too)
            sample = c[db][coll].find_one({}) or {}
            missing = [k for k in flt if not k.startswith("$") and k.split(".")[0] not in sample]
            if sample and missing:
                raise CheckError(f"filter field(s) {missing} do not exist in {db}.{coll} documents (their fields: "
                                 f"{sorted(sample)[:20]}) — an empty result would prove nothing")
            if not sample:
                return moved + f"0 matching document(s) in {db}.{coll} for {json.dumps(flt)}; the collection is EMPTY"
            like = {k: sample.get(k) for k in flt if not k.startswith("$") and isinstance(sample.get(k), (str, int))}
            return moved + (f"0 matching document(s) in {db}.{coll} for {json.dumps(flt)}{window} — EMPTY RESULT: it proves absence "
                    f"only if a control query of the same form finds a known identity. For comparison, an existing "
                    f"document has {json.dumps(like)} ({c[db][coll].count_documents({}, limit=100000)} documents in "
                    f"the collection).")
    return moved + f"{total} matching document(s) in {db}.{coll} for {json.dumps(flt)}{window}; first {len(docs)}:\n" + \
        json.dumps(_mask(docs), indent=1, default=str)[:MAX_OUT]


def prom(args: dict) -> str:
    import urllib.parse
    import urllib.request
    expr = str(args.get("expr") or "")
    if not expr or len(expr) > 300:
        raise CheckError("expr must be a PromQL expression of at most 300 chars")
    from TossiANAF_core import target
    with urllib.request.urlopen(target.http_url(f"{config.PROM_URL}/api/v1/query?query={urllib.parse.quote(expr)}"),
                                timeout=15) as r:
        res = json.loads(r.read())["data"]["result"]
    return "\n".join(f"{x['metric']} = {x['value'][1]}" for x in res[:40]) or f"no series for {expr}"


# name -> (function, argument spec, what it shows, which agents may use it; None = all)
WHERE_SCAN_MAX = 3000        # records read per collection (the core's collections are small; a big one says so)


def _path_of(doc, value: str, path: str = "") -> str | None:
    """The field path where `value` appears inside one record."""
    if isinstance(doc, dict):
        for k, v in doc.items():
            p = _path_of(v, value, f"{path}.{k}" if path else str(k))
            if p:
                return p
    elif isinstance(doc, list):
        for i, v in enumerate(doc):
            p = _path_of(v, value, f"{path}[{i}]")
            if p:
                return p
    elif value in str(doc):
        return path or "(value)"
    return None


def mongo_where(args: dict) -> str:
    """Where a value (an address, an id, an IMSI) appears in the core's databases — every collection, with how many
    records hold it and in which field. For a value no one expected to find somewhere: a dead address still stored."""
    value = str(args.get("value") or "").strip()
    if not 3 <= len(value) <= 120:
        raise CheckError("value must be 3-120 characters (plain text, matched as a substring)")
    found, empty, several = [], [], len(_mongos()) > 1
    for serves in _mongos():
        tag = f"[{_where_label(serves)}] " if several else ""
        with _mongo(serves) as c:
            for db in c.list_database_names():
                if db in ("admin", "config", "local"):
                    continue
                for coll in sorted(c[db].list_collection_names()):
                    if coll.startswith("system."):
                        continue
                    n, hits, where, sample = 0, 0, None, ""
                    for doc in c[db][coll].find({}, limit=WHERE_SCAN_MAX):
                        n += 1
                        if value in json.dumps(doc, default=str):
                            hits += 1
                            if where is None:
                                where = _path_of(doc, value)
                                leaf = where.split(".")[-1].split("[")[0] if where else ""
                                sample = "***" if _SECRET.match(leaf) else str(_dig(doc, where))[:160]
                    if hits:
                        found.append(f"{tag}{db}.{coll}: {hits} of {n} record(s)" + (
                            " (scan capped)" if n >= WHERE_SCAN_MAX else "") + f"; field {where}: {sample!r}")
                    else:
                        empty.append(f"{tag}{db}.{coll}")
    return ((f"'{value}' appears in:\n" + "\n".join(found)) if found else f"'{value}' appears in no collection") + \
        f"\nnot in: {', '.join(empty[:40])}" + (" ..." if len(empty) > 40 else "")


def _dig(doc, path: str | None):
    if not path:
        return doc
    cur = doc
    for part in re.findall(r"[^.\[\]]+|\[\d+\]", path):
        try:
            cur = cur[int(part[1:-1])] if part.startswith("[") else cur[part]
        except (KeyError, IndexError, TypeError, ValueError):
            return cur
    return cur


CHECKS: dict[str, tuple] = {
    "pods": (pods, {}, "every pod/container of the namespace with state and restart count", None),
    "container_status": (container_status, {"pod": "name", "container": "name"},
                         "a container's restart count, current state, LAST TERMINATION (reason e.g. OOMKilled/"
                         "Error, exit code, signal, start/finish time) and resource limits", None),
    "previous_log": (previous_log, {"pod": "name", "container": "name", "grep": "regex?", "tail": "int?",
                                    "crash": "bool? (only the crash block: 25 lines before the crash + the stack)"},
                     "the log of the container's PREVIOUS instance (the one that crashed): crash message, signal, "
                     "BACKTRACE (which function crashed)", None),
    "log_search": (log_search, {"pod": "name", "container": "name", "pattern": "regex"},
                   "all lines of a container's current log matching a regex, with timestamps and a per-minute "
                   "count — to see how often something happens and whether it coincides with another event", None),
    "log_window": (log_window, {"pod": "name", "container": "name", "around": "ISO time", "before_s": "int?",
                                "after_s": "int?", "grep": "regex?", "previous": "bool?"},
                   "a container's log lines in a time window around a moment (what it did just before/after)", None),
    "pod_timeline": (pod_timeline, {"pod": "name", "around": "ISO time", "before_s": "int? <=60", "after_s": "int? <=30",
                                    "grep": "regex?"},
                     "what EVERY container of a pod logged around one moment, merged in time order — who did what "
                     "at that second (the caller of a crashing RPC, the side that disconnected first)", None),
    "events": (events, {"object": "name?"}, "Kubernetes events of the namespace (OOMKilling, BackOff, Killing...)",
               None),
    "configmap": (configmap, {"name": "name", "grep": "regex?"},
                  "a ConfigMap's settings flattened to path = value (secrets masked)", None),
    "bess_modules": (bess_modules, {"grep": "regex?"},
                     "the live BESS pipeline: every module as name::Class, its gates and packet counters (use grep)",
                     (UPF_AGENT,)),
    "pod_routes": (pod_routes, {"pod": "name", "container": "name?", "dst": "IPv4? (ip route get: which interface it leaves by)"},
                   "a pod's kernel routes and ARP neighbours (which interface each destination leaves by) — BESS's "
                   "routectl programs accessRoutes/coreRoutes only from routes on the access/core interfaces",
                   (UPF_AGENT,)),
    "mongo_collections": (mongo_collections, {}, "the MongoDB databases/collections (UDR, NRF, SMF, webui data)",
                          (CP_AGENT,)),
    "mongo_find": (mongo_find, {"db": "name", "collection": "name", "filter": "JSON object", "limit": "int?"},
                   "read-only find in MongoDB (subscriber/auth/session/NF-profile records; secrets masked)",
                   (CP_AGENT,)),
    "host_datapath": (host_datapath, {"grep": "substring? (e.g. 'neighbor', 'route', an IP)"},
                      "the host<->UPF datapath invariants read FRESH: neighbour MAC vs the UPF pod's current MAC, "
                      "on-link routes to the UPF subnets, UE-pool route + NAT, IP forwarding — to PROVE a host-config "
                      "mismatch (e.g. a stale pinned MAC) an uplink/downlink hop fails on", ("infra-agent",)),
    "mongo_indexes": (mongo_indexes, {"db": "name", "collection": "name"},
                      "a collection's indexes and any TTL (expireAfterSeconds): whether its records ever expire on "
                      "their own", (CP_AGENT,)),
    "mongo_where": (mongo_where, {"value": "text (an address, id, IMSI)"},
                    "WHERE a value appears in the core's databases: every collection that holds it, how many records "
                    "and in which field (e.g. where a dead address is still stored)", (CP_AGENT,)),
    "prom": (prom, {"expr": "PromQL"}, "a Prometheus instant query (the core's exported KPIs)", None),
    "image_presence": (image_presence, {"image": "the image reference the pod spec names"},
                       "WHERE an image is on the node: in the cluster's container runtime (what the kubelet starts "
                       "from; pinned or not) and in the node's Docker store — an image the registry does not have can "
                       "still be on the node", ("infra-agent",)),
}


def analyze(p: dict) -> str:
    """#6: a small stdlib-only Python program run in the sandbox pod (sandbox.py) over evidence the investigation
    already read — the investigation turns `inputs` (evidence ids) into those texts before this runs."""
    from TossiANAF_core import sandbox
    inputs = p.get("inputs")
    if not isinstance(inputs, dict) or not inputs:
        raise CheckError("inputs must name evidence already read in this investigation (check:N or a fact id)")
    return sandbox.analyze(str(p.get("code") or ""), inputs)


def _sandbox_check() -> None:
    from TossiANAF_core import sandbox
    if sandbox.enabled():                     # off by default: no sandbox, no check
        CHECKS["analyze"] = (analyze, {"code": "python (standard library only; INPUTS = {id: text}; print the "
                                                "result)", "inputs": "list of evidence ids already read (check:N, "
                                                "fact ids)"},
                             "COMPUTE over evidence you already have — count, decode, compare, rate — in a locked "
                             "sandbox with no network; what the program prints is the result", None)


_sandbox_check()


def available(agent: str) -> dict[str, tuple]:
    # an instance bound to a server ('infra-agent-192-168-1-113') has its role's checks
    from TossiANAF_core import target
    role = target.role_of(agent)
    return {k: v for k, v in CHECKS.items() if v[3] is None or agent in v[3] or role in v[3]}


def catalog(agent: str) -> str:
    return "\n".join(f"- {k} {json.dumps(v[1])}: {v[2]}" for k, v in available(agent).items())


def run(agent: str, tool: str, args: dict) -> tuple[bool, str]:
    """-> (ok, output). ok=False: the check was refused or failed; the output says why."""
    spec = available(agent).get(tool)
    if not spec:
        return False, f"[refused] {tool!r} is not a read-only check available to {agent}"
    if not isinstance(args, dict):
        return False, "[refused] args must be a JSON object"
    unknown = set(args) - set(spec[1])
    if unknown:
        return False, f"[refused] unknown argument(s) {sorted(unknown)} for {tool}; allowed {list(spec[1])}"
    try:
        out = spec[0](args)
    except CheckError as e:
        return False, f"[refused] {e}"
    except Exception as e:  # noqa: BLE001 — a failing read is evidence of nothing, not a crash
        return False, f"[failed] {type(e).__name__}: {str(e)[:300]}"
    out = _clean(out)
    if out.startswith("[tool-error]") or "\n[stderr]" in out:
        return False, f"[failed] {out.strip()[-400:]}"
    return True, out


def nf_addresses(p: dict) -> set[str]:
    """The addresses an NRF registration says the NF is reachable at: ipv4Addresses, every service's
    ipEndPoints, and the host of every service's apiPrefix — never other data (UE pools, ranges)."""
    out = {str(i) for i in p.get("ipv4Addresses") or []}
    for sv in p.get("nfServices") or []:
        out |= {str(ep.get("ipv4Address")) for ep in sv.get("ipEndPoints") or [] if ep.get("ipv4Address")}
        m = re.match(r"^\w+://([\d.]+)", str(sv.get("apiPrefix") or ""))
        if m:
            out.add(m.group(1))
    return {i for i in out if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", i)}


def repoint_nf(p: dict, dead: set[str], ip: str) -> dict:
    """The registration with every DEAD address in its address fields replaced by `ip` (nothing else touched)."""
    q = dict(p)
    q["ipv4Addresses"] = [ip if str(i) in dead else i for i in p.get("ipv4Addresses") or []]
    svcs = []
    for sv in p.get("nfServices") or []:
        sv = dict(sv)
        sv["ipEndPoints"] = [dict(ep, ipv4Address=ip) if ep.get("ipv4Address") in dead else ep
                             for ep in sv.get("ipEndPoints") or []]
        ap = str(sv.get("apiPrefix") or "")
        for d in dead:
            ap = re.sub(rf"^(\w+://){re.escape(d)}\b", rf"\g<1>{ip}", ap)
        if sv.get("apiPrefix") is not None:
            sv["apiPrefix"] = ap
        svcs.append(sv)
    if p.get("nfServices") is not None:
        q["nfServices"] = svcs
    return q
