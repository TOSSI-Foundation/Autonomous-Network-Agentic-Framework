# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
explore.py — TossiANAF investigates an intent itself before it says anything (operator 2026-10-18: "i dont have to tell
you anything ... you can fully investigate things yourself").

A ReAct loop: each step the model chooses up to PARALLEL independent READ-ONLY tool calls, they run at once, it sees the
outputs, and it goes on until it has what the intent needs; every output is evidence (E1, E2 ...) the reading must cite.
(Live 2026-10-18: one call per step took 13 model rounds and ~125 s before the operator saw anything — batching the
look-ups an engineer would run together takes 3-5 rounds.) The tools are typed — the model never writes a
command: arguments are validated and quoted, files are read only under the allowed roots, Secrets are never read,
and nothing here can change anything. What it finds is facts with their evidence and the real decisions left for the
operator (e.g. "three N310 configurations exist here: which one?"), never questions about facts it could look up.
Runs on the executor with host access (infra-agent).
"""
from __future__ import annotations

import json
import os
import re
import shlex
import time
from concurrent.futures import ThreadPoolExecutor

from TossiANAF_core import config
from TossiANAF_core.change import reference, site

MAX_STEPS = int(os.getenv("TOSSIANAF_EXPLORE_STEPS", "6"))              # model rounds
PARALLEL = int(os.getenv("TOSSIANAF_EXPLORE_PARALLEL", "4"))            # tool calls one round may run at once
BUDGET_S = int(os.getenv("TOSSIANAF_EXPLORE_BUDGET_S", "120"))          # past this, the next round must conclude
TIMEOUT_S = int(os.getenv("TOSSIANAF_EXPLORE_TIMEOUT_S", "90"))
OUT_CHARS = int(os.getenv("TOSSIANAF_EXPLORE_OUT_CHARS", "1800"))
_WORD = re.compile(r"^[A-Za-z0-9._-]{2,40}$")
_NAME = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,61}[a-z0-9])?$")
_KINDS = {"deployments", "deployment", "pods", "pod", "configmaps", "configmap", "services", "service", "statefulsets",
          "daemonsets", "jobs", "nodes", "network-attachment-definitions", "net-attach-def", "namespaces"}
_CONFIG_NAME = r"\( -iname '*.yml' -o -iname '*.yaml' -o -iname '*.json' -o -iname '*.conf' -o -iname '*.cfg' \)"

SYSTEM = ("You investigate a 5G network before anything is planned, like an engineer at a terminal: a few read-only "
          "look-ups at a time, until you know what the operator's request needs. You never guess what you can look "
          "up. You answer with one JSON object and nothing else.")

TOOLS = {
    "facts": ("search the live facts the TossiANAF agents publish (status of every NF, DU, cell, link, config)",
              {"match": "words to look for, e.g. 'du-split' or 'ocudu-du'"}),
    "find_files": ("find configuration files on the host whose NAME contains a word",
                   {"name_contains": "e.g. 'n310'", "under": "optional folder (default: every allowed root)"}),
    "grep_files": ("find configuration files on the host whose CONTENT contains a text",
                   {"text": "e.g. 'type=n3xx'", "under": "optional folder"}),
    "list_dir": ("list a folder on the host", {"path": "absolute path"}),
    "read_file": ("read one configuration file on the host", {"path": "absolute path"}),
    "kubectl_get": ("read Kubernetes objects (never Secrets)",
                    {"kind": "deployments | pods | configmaps | services | network-attachment-definitions | nodes ...",
                     "namespace": "optional", "name": "optional"}),
    "helm_values": ("the values of a Helm release (credentials masked)", {"release": "name", "namespace": "ns"}),
    "workload_config": ("the configuration a running workload (Deployment / StatefulSet) is given: its ConfigMaps, "
                        "credentials masked", {"name": "workload name", "namespace": "ns"}),
    "host_network": ("the host's interfaces with their subnets and the cluster's Multus networks", {}),
    "relate_addresses": ("which host interface and which networks carry each IPv4 address",
                         {"addresses": "list of IPv4 addresses"}),
    "reach": ("does an address answer from the host: ping, or a TCP port that something you read names",
              {"address": "IPv4", "port": "optional: only a port shown in what you found so far"}),
    "processes": ("running processes whose command line contains a word (e.g. is a radio already in use)",
                  {"match": "word"}),
    "kb": ("the RAN knowledge base (3GPP / O-RAN specs, OCUDU code): cited lines for a question", {"query": "text"}),
}


class Tools:
    """The read-only tools, over the host (node_exec) and the cluster. Injected in tests."""

    def __init__(self, run=None, kubectl=None, facts=None, kb=None):
        self.files: dict[str, str] = {}      # path -> full text of every file read (a chosen one becomes a profile)
        self.seen = ""                       # every output so far (and the intent): a probed port must appear in it
        if run is None:
            from TossiANAF_core import node_tools
            run = lambda cmd: node_tools.node_exec(cmd, timeout=30)       # noqa: E731
        if kubectl is None:
            from TossiANAF_core.change.adapters.helm import Host
            h = Host()
            kubectl = lambda args: h.kubectl(args, timeout=30)[1]        # noqa: E731
        self.run, self.kubectl = run, kubectl
        self.facts_src = facts
        self.kb_src = kb

    # every tool returns text (the evidence); a refusal is text too, so the model learns the limits
    def call(self, tool: str, args: dict) -> str:
        tool = re.sub(r"[^a-z_]", "", str(tool).split("(")[0].strip().lower())   # "host_network()" is host_network
        fn = getattr(self, f"t_{tool}", None)
        if tool not in TOOLS or fn is None:
            return f"no such tool {tool!r}; tools: {', '.join(TOOLS)}"
        try:
            out = redact(str(fn(**{k: v for k, v in (args or {}).items() if k in TOOLS[tool][1]})))
            return out[:OUT_CHARS * 3 if tool == "read_file" else OUT_CHARS]
        except TypeError as e:
            return f"bad arguments for {tool}: {e}"
        except Exception as e:  # noqa: BLE001
            return f"{tool} failed: {type(e).__name__}: {str(e)[:200]}"

    def _roots(self, under: str = "") -> list[str]:
        if under:
            why = reference.allowed(under)
            if why:
                raise ValueError(why)
            return [under.rstrip("/")]
        return [r for r in reference.ROOTS if r]

    def t_facts(self, match: str = "") -> str:
        facts = self.facts_src() if self.facts_src else _master_facts()
        words = [w for w in re.findall(r"[a-z0-9:._-]+", str(match).lower()) if len(w) > 1]
        rows = [f for f in facts if not words or all(w in json.dumps(f).lower() for w in words)]
        return "\n".join(f"[{f.get('id')}] {f.get('status')}: {str(f.get('evidence') or '')[:300]}"
                         for f in rows[:20]) or "no fact matches"

    def t_find_files(self, name_contains: str, under: str = "") -> str:
        if not _WORD.match(str(name_contains)):
            return "name_contains: 2-40 letters, digits, '.', '_' or '-'"
        out = []
        for r in self._roots(under):
            out.append(self.run(f"find {shlex.quote(r)} -maxdepth 6 -type f {_CONFIG_NAME} "
                                f"-iname {shlex.quote('*' + name_contains + '*')} -size -256k "
                                f"-printf '%TY-%Tm-%Td %p\\n' 2>/dev/null | sort -r | head -40"))
        return "\n".join(x for x in out if x.strip()) or "no file found"

    def t_grep_files(self, text: str, under: str = "") -> str:
        alts = [a.strip() for a in str(text).split("|") if a.strip()][:5]      # "a|b" = any of these plain texts
        if not alts or not all(re.fullmatch(r"[A-Za-z0-9 ._=,:/-]{2,60}", a) for a in alts):
            return "text: plain text (2-60 letters, digits, ' ._=,:/-'), alternatives separated by '|'"
        pats = " ".join(f"-e {shlex.quote(a)}" for a in alts)
        out = []
        for r in self._roots(under):
            out.append(self.run(f"grep -rIlF --include='*.yml' --include='*.yaml' --include='*.json' "
                                f"--include='*.conf' --include='*.cfg' -m1 {pats} {shlex.quote(r)} "
                                f"2>/dev/null | head -40"))
        return "\n".join(x for x in out if x.strip()) or "no file contains it"

    def t_list_dir(self, path: str) -> str:
        why = reference.allowed(path)
        if why:
            return why
        return self.run(f"ls -la --time-style=+%Y-%m-%d {shlex.quote(path)} 2>&1 | head -80")

    def t_read_file(self, path: str) -> str:
        why = reference.allowed(path)
        if why:
            return why
        if not re.search(r"\.(ya?ml|json|conf|cfg)(\.[A-Za-z0-9._-]+)?$", path, re.I):
            return "only configuration files (yml / yaml / json / conf / cfg) are read"
        text = self.run(f"head -c 65536 {shlex.quote(path)}")
        if not text.startswith("[node-exec-error]"):
            self.files[path] = text
        return text

    def t_kubectl_get(self, kind: str, namespace: str = "", name: str = "") -> str:
        k = str(kind).lower()
        if k not in _KINDS:
            return f"kind must be one of {sorted(_KINDS)} (Secrets are never read)"
        args = ["get", k]
        if name:
            if not _NAME.match(str(name)):
                return "bad name"
            args.append(name)
        if namespace:
            if not _NAME.match(str(namespace)):
                return "bad namespace"
            args += ["-n", namespace]
        elif k not in ("nodes", "namespaces"):
            args.append("-A")
        if k in ("configmaps", "configmap") and name:
            args += ["-o", "yaml"]
        else:
            args += ["-o", "wide"]
        out = self.kubectl(args)
        if name and ("NotFound" in (out or "") or "not found" in (out or "").lower()):
            # a guessed name: say which ones exist, so the next step uses a real one (live 2026-10-21: the explorer
            # asked for '<release>-smf' / '<release>-upf' for 24 steps; the objects are 'smf' / 'upf')
            names = self.kubectl(["get", k, *(["-n", namespace] if namespace else ["-A"]), "-o", "name"])
            out = (f"{k} '{name}' does not exist{' in ' + namespace if namespace else ''}. The {k} that exist:\n"
                   f"{(names or '').strip()[:1500]}")
        return out

    def t_helm_values(self, release: str, namespace: str) -> str:
        if not (_NAME.match(str(release)) and _NAME.match(str(namespace))):
            return "bad release or namespace"
        from TossiANAF_core.change.adapters.helm import Host, mask
        rc, out = Host().helm(["get", "values", release, "-n", namespace, "--all", "-o", "json"], timeout=30)
        if rc != 0:
            return out[-300:]
        import yaml
        return yaml.safe_dump(mask(json.loads(out or "{}"), []), sort_keys=False)

    def t_workload_config(self, name: str, namespace: str) -> str:
        if not (_NAME.match(str(name)) and _NAME.match(str(namespace))):
            return "bad name or namespace"
        for kind in ("deployment", "statefulset"):
            raw = self.kubectl(["get", kind, name, "-n", namespace, "-o", "json"])
            try:
                obj = json.loads(raw or "{}")
            except ValueError:
                continue
            vols = (((obj.get("spec") or {}).get("template") or {}).get("spec") or {}).get("volumes") or []
            cms = [(v.get("configMap") or {}).get("name") for v in vols if v.get("configMap")]
            out = [f"{kind} {namespace}/{name} mounts ConfigMaps {cms}"]
            for cm in cms[:4]:
                data = self.kubectl(["get", "configmap", cm, "-n", namespace, "-o", "jsonpath={.data}"])
                try:
                    for k, v in (json.loads(data or "{}") or {}).items():
                        out.append(f"--- {cm}/{k}\n{v}")
                except ValueError:
                    out.append(f"--- {cm}: {data[:200]}")
            return "\n".join(out)
        names = self.kubectl(["get", "deployments,statefulsets", "-n", namespace, "-o", "name"])
        return (f"no Deployment or StatefulSet {namespace}/{name}. The workloads in {namespace}:\n"
                f"{(names or '').strip()[:1200]}")

    def t_host_network(self) -> str:
        return site.text(site.context([], run=self.run, kubectl=self.kubectl))

    def t_relate_addresses(self, addresses) -> str:
        addrs = [a for a in (addresses if isinstance(addresses, list) else re.split(r"[ ,]+", str(addresses)))
                 if site.addresses_in(a)]
        return site.text(site.context(addrs[:8], run=self.run, kubectl=self.kubectl))

    def t_reach(self, address: str, port=None) -> str:
        if not site.addresses_in(str(address)):
            return "not a valid IPv4 address"
        if port in (None, "", 0, "0"):
            up = site.ping_from_host(self.run, str(address))
            return {True: f"{address} answers ping from the host",
                    False: f"{address} does not answer ping from the host", None: "ping could not be tried"}[up]
        if not re.search(rf"(?<!\d){int(port)}(?!\d)", self.seen):
            up = site.ping_from_host(self.run, str(address))
            return (f"port {port} appears in nothing found so far, so it was not probed (a guessed port proves "
                    f"nothing either way); ping instead: {address} "
                    + {True: "answers", False: "does not answer", None: "could not be pinged"}[up])
        up = site.reach_from_host(self.run, str(address), int(port))
        return {True: f"{address}:{port} answers (TCP) from the host",
                False: f"nothing answers on TCP port {port} at {address} (that says nothing about the address itself: "
                       f"ping it without a port)", None: "not a valid address"}[up]

    def t_processes(self, match: str) -> str:
        if not _WORD.match(str(match)):
            return "match: 2-40 plain characters"
        return self.run(f"ps -eo pid,etime,args | grep -i -- {shlex.quote(match)} | grep -v grep | cut -c1-220 | "
                        f"head -20") or f"no process matches {match}"

    def t_kb(self, query: str) -> str:
        if self.kb_src:
            return self.kb_src(query)
        from TossiANAF_core import knowledge
        return knowledge.context(str(query)[:300], 600) if knowledge.enabled() else "the knowledge base is not reachable"


_CRED_LINE = re.compile(r"(?im)^(\s*-?\s*[\"']?(?:[\w.-]*[_.-])?(k|ki|opc|op|key|password|passwd|secret|token)"
                        r"[\"']?\s*[:=]\s*)(?!\s*$)(.+)$")


def redact(text: str) -> str:
    """Credentials never leave a tool: 'k: <value>' / 'opc=<value>' lines keep their key, lose their value."""
    return _CRED_LINE.sub(lambda m: m.group(1) + "<secret>", text)


def _master_facts() -> list[dict]:
    from TossiANAF_core import actgate
    return actgate._all_facts() or []


_LAST = "\nNO STEPS LEFT: answer with the finish object NOW, from what you found."


_WHERE: dict = {"at": 0.0, "text": ""}


def where() -> str:
    """Where this executor looks, MEASURED: its server, the namespaces it watches there and the Helm releases in them
    (live 2026-10-20: asked about the core on five, the model guessed a namespace and a release;
    five's core had other names, and every look-up came back empty)."""
    import time as _t
    if _t.time() - _WHERE["at"] < 60 and _WHERE["text"]:
        return _WHERE["text"]
    from TossiANAF_core import target
    nss = [n.strip() for n in os.getenv("TOSSIANAF_NAMESPACES", "").split(",") if n.strip()]
    rels = []
    from TossiANAF_core.change.adapters.helm import Host
    for ns in nss[:6]:
        if not _NAME.match(ns):
            continue
        try:
            rc, out = Host().helm(["list", "-n", ns, "-o", "json"], timeout=20)
            rels += [f"{r.get('name')} (namespace {ns}, chart {r.get('chart')})" for r in (json.loads(out) if rc == 0 else [])]
        except Exception:  # noqa: BLE001 — no Helm here: the namespaces still stand
            pass
    lines = [f"server: {target.here() or 'the TossiANAF host'}"]
    if nss:
        lines.append("namespaces this executor watches there: " + ", ".join(nss))
    if rels:
        lines.append("Helm releases in them: " + "; ".join(rels))
    text = "\n".join(lines)
    _WHERE.update(at=_t.time(), text=text)
    return text


def prompt(intent: str, hints: str, steps: list[dict], final: bool = False, left: int | None = None) -> str:
    tools = "\n".join(f"- {n}({', '.join(f'{k}: {v}' for k, v in a.items())}): {d}" for n, (d, a) in TOOLS.items())
    here = where()
    done = "\n".join(f"E{i + 1} = {s['tool']}({json.dumps(s['args'])}) ->\n{s['out']}" for i, s in enumerate(steps))
    return f"""The operator asked: "{intent}"
{('What the operator added: ' + hints) if hints else ''}

Where you are (measured — use these names; never guess a namespace or release name):
{here}

Read-only tools:
{tools}

What you found so far:
{done or '(nothing yet)'}

Answer with ONE of these JSON objects:
{{"thought": "<one short sentence>", "calls": [{{"tool": "<tool name>", "args": {{...}}}}, ... up to {PARALLEL}]}}
{{"finish": {{"findings": [{{"what": "<a fact the request needs>", "value": "<its value>", "evidence": ["E<n>"]}}],
             "decisions": [{{"what": "<a choice only the operator can make>", "options": ["<option>", ...],
                            "evidence": ["E<n>"]}}],
             "summary": "<two sentences: what the request needs and what you found>"}}}}
Configured settings — subscribers, slices, DNNs, address pools, QoS, PLMN / TAC, NF parameters — are in the network's
configuration objects (its ConfigMaps, Helm values, provisioning configuration): list them (kubectl_get configmaps with
the namespace) and read the one that holds them. Runtime state (sessions, links) is in the facts. Never guess an object
name: list the kind first, or use a name you have read.
Look at what exists before concluding: the objects the request is about and their current configuration (facts,
workload_config), the equipment it names (configuration files on this host, whether it answers, whether something
already uses it), the networks it needs. Put the look-ups that do not depend on each other in ONE step (they run at
once). Do not repeat a call. Usually 3-4 steps are enough.
When several files or objects fit what the operator named (e.g. several configuration files for the equipment), that
is a decision: list them all as its options (full paths), even if one looks best.
A port you probe must come from something you read; a closed port is not a fault of the equipment (ping it).
Steps left: {0 if final else (MAX_STEPS - len(steps) if left is None else left)}.{_LAST if final else ""}
A decision is only a real choice between things you found — never a question about a fact you could look up, and
never whether to do what the operator asked."""


def investigate(intent: str, hints: str = "", ask=None, tools: Tools | None = None,
                seed: list[dict] | None = None, on_step=None, budget_s: float | None = None,
                max_steps: int | None = None) -> dict:
    """-> {steps: [{tool, args, out, at}], findings, decisions, summary, stopped}. Read-only, bounded. `seed`: what
    the agents already know (their facts relevant to the request, their own descriptions), as the first evidence.
    `on_step(step)`: each tool output as it arrives (the portal shows the investigation live)."""
    from TossiANAF_core.change.planner import parse_json
    tools = tools or Tools()
    ask = ask or _ask
    t0 = time.time()
    steps: list[dict] = [dict(x, at=time.time()) for x in seed or []]
    tools.seen = " ".join([intent, hints, *(str(x.get("out") or "") for x in steps)])

    def done(why: str, f: dict | None = None) -> dict:
        f = f or {}
        return {"steps": steps, "findings": _cited(f.get("findings"), steps),
                "decisions": _cited(f.get("decisions"), steps), "summary": str(f.get("summary") or "")[:600],
                "stopped": why, "files": dict(tools.files), "seconds": round(time.time() - t0, 1)}

    def run(call: dict) -> dict:
        tool = str(call.get("tool") or "")
        args = call.get("args") if isinstance(call.get("args"), dict) else {}
        if any(s["tool"] == tool and s["args"] == args for s in steps):
            return {"tool": tool, "args": args, "out": "(already done: use what the E-lines above show)"}
        return {"tool": tool, "args": args, "out": tools.call(tool, args)}

    def answer(text: str):
        """The model's JSON; a reply cut off before its closing braces is closed (live 2026-10-18: a valid step
        missing only its final '}' ended the investigation); an unreadable one is asked again, once."""
        raw = ask(text) or ""
        out = parse_json(raw) or parse_json(config._close_partial(raw.strip().strip("`").removeprefix("json")))
        if out is None:
            raw = ask(text + "\nYour last answer was not one valid JSON object. Answer with ONE JSON object only.") \
                or ""
            out = parse_json(raw) or parse_json(config._close_partial(raw.strip().strip("`").removeprefix("json")))
        return out

    rounds, budget, most = 0, budget_s or BUDGET_S, max_steps or MAX_STEPS     # the caller's time, else the defaults
    for rounds in range(1, most + 1):
        final = time.time() - t0 > budget
        out = answer(prompt(intent, hints, steps, final=final, left=most - rounds + 1))
        if out is None:
            return done("no JSON answer")
        if "finish" in out and isinstance(out["finish"], dict):
            return done("finished", out["finish"])
        if final:
            return done(f"no conclusion after {round(time.time() - t0)} s")
        calls = out.get("calls") if isinstance(out.get("calls"), list) else [out]
        calls = list({json.dumps([c.get("tool"), c.get("args")], sort_keys=True, default=str): c
                      for c in calls if isinstance(c, dict) and c.get("tool")}.values())[:PARALLEL]
        if not calls:
            return done("no tool call and no conclusion")
        with ThreadPoolExecutor(max_workers=len(calls)) as pool:      # independent look-ups run at once
            for res in pool.map(run, calls):
                st = dict(res, at=time.time())
                steps.append(st)
                tools.seen += " " + str(st["out"])
                if on_step:
                    try:
                        on_step(st)
                    except Exception:  # noqa: BLE001 — progress is best effort, never the investigation's problem
                        pass
    out = answer(prompt(intent, hints, steps, final=True))                   # the budget is spent: conclude
    if out and isinstance(out.get("finish"), dict):
        return done(f"finished after {rounds} steps", out["finish"])
    return done(f"{rounds} steps used, no conclusion")


def _cited(rows, steps: list[dict]) -> list[dict]:
    """Keep what cites real evidence; a finding's value must appear in what it cites."""
    out = []
    for r in rows or []:
        if not isinstance(r, dict):
            continue
        ev = [e for e in r.get("evidence") or [] if re.fullmatch(r"E\d+", str(e)) and 0 < int(str(e)[1:]) <= len(steps)]
        if not ev:
            continue
        text = " ".join(steps[int(e[1:]) - 1]["out"] for e in ev).lower()
        if "options" in r:                     # a choice is between things the evidence shows, never placeholders
            opts = [str(o) for o in r.get("options") or [] if str(o).strip() and str(o).lower() in text]
            if len(opts) < 2:
                continue
            r = {**r, "options": opts}
        if "value" in r and str(r["value"]).strip() and str(r["value"]).lower() not in text:
            parts = [p for p in re.findall(r"[a-z0-9._=/-]+", str(r["value"]).lower()) if len(p) > 2]
            if not parts or not all(p in text for p in parts):
                continue                       # a value its evidence does not show is not a finding
        out.append({**{k: r[k] for k in ("what", "value", "options") if k in r}, "evidence": ev})
    return out


def _ask(text: str) -> str:
    """Primary model (structured JSON, many short steps); the telecom model when it is down."""
    order = [(config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY)]
    if config.DIAG_LLM_BASE_URL:
        order.append((config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL or config.LLM_MODEL, config.DIAG_LLM_KEY))
    for base, model, key in order:
        if not base:
            continue
        try:
            with config.operator_lane(True):
                return config.chat(base, model, key, text, TIMEOUT_S, system=SYSTEM, purpose="investigate-intent")
        except Exception:  # noqa: BLE001
            continue
    return ""
