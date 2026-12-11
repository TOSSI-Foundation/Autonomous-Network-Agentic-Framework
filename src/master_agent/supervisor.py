# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
supervisor.py — the fleet supervisor (design §16.5): the stacks the operator watches become agent instances bound
to them.

Every FLEET_S it reconciles, the Kubernetes way (idempotent; nothing changes when nothing should):
  * each role of a watched stack (stack catalog) is bound to that stack: the role's Deployment gets the target, the
    stack's namespaces and the kubeconfig Secret the infra agent set up for that role on that server, and runs;
  * each server with a watched stack gets its own infra agent, `infra-agent@<server>` (Deployment
    infra-agent-<server>): that server's executor — host commands over SSH, its cluster through its own access;
  * a stack the operator stops watching: its roles stop (replicas 0), the server's infra agent is removed.
One instance per role in this version (one 5G core and one RAN per TossiANAF network): a second watched stack of the same
kind WAITS, and the Servers tab says why; it is never half-watched. Site values per server (paths, knobs) come from the
operator's ConfigMap <tag>-site-<server>, loaded last by every instance on that server.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import re
import subprocess
import threading
import time

from TossiANAF_core import fleet, target
from TossiANAF_core.state import PersistentRecords
from TossiANAF_core.names import CORE, LABEL, NS, TAG

FLEET_S = int(os.getenv("TOSSIANAF_FLEET_S", "20"))
# a watched stack no longer found on its server (removed some other way than the deploy agent) for this long: its agents
# stop; a shorter gap (one discovery that read nothing) never stops them (live 2026-11-13: OCUDU uninstalled on three, its
# CU and DU agents stayed bound and watched nothing for hours)
GONE_S = int(os.getenv("TOSSIANAF_FLEET_GONE_S", "300"))
_MISSING: dict[str, float] = {}           # "server/stack" -> when it was first not found
MOUNT = f"/var/run/{TAG}-target"
ON = os.getenv("TOSSIANAF_FLEET", "on").lower() in ("on", "1", "true", "yes")
_LOCK = threading.Lock()
_ST: dict = {"status": {}, "instances": {}, "errors": {}, "started": False, "secrets": {}, "at": 0.0, "hidden": set()}
_BIND: PersistentRecords | None = None
# what the supervisor sets on an instance itself (the base Deployment's own values for these are replaced)
_OWN = {"TOSSIANAF_TARGET", "KUBECONFIG", "TOSSIANAF_EXECUTORS", "INFRA_AGENT_NAME", "TOSSIANAF_HOST_SERVER",
        "TOSSIANAF_HOST_ADDRESS", "TOSSIANAF_HOST_USER", "TOSSIANAF_HOST_PORT", "TOSSIANAF_INFRA_SCOPE",
        "AGENT_FORMER_NAMES"}
_INFRA_OWN = _OWN | {"AGENT_NAME", "AGENT_ADVERTISE_URL"}


def _bindings() -> PersistentRecords:
    global _BIND
    if _BIND is None:
        _BIND = PersistentRecords("fleet-bindings")
    return _BIND


def _kubectl(args: list[str], stdin: str | None = None, timeout: int = 30) -> tuple[int, str]:
    try:
        r = subprocess.run(["kubectl", "-n", NS, *args], capture_output=True, text=True, timeout=timeout, input=stdin)
        return r.returncode, (r.stdout if r.returncode == 0 else f"{r.stdout}{r.stderr}").strip()
    except Exception as e:  # noqa: BLE001
        return 1, f"{type(e).__name__}: {e}"


def _failed(agent: str, why: str) -> str:
    """A step that did not happen: said once when it starts failing (never a line every cycle), kept in the status."""
    if (_ST.get("errors") or {}).get(agent) != why:
        print(f"[fleet] {agent}: {why}", flush=True)
    return why


def _say(text: str) -> None:
    print(f"[fleet] {text}", flush=True)
    try:
        from master_agent import status_api
        status_api.record_activity("fleet", "master", text)
    except Exception:  # noqa: BLE001
        pass


# --- access (from the infra agent) ------------------------------------------------------------------------------ #
_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$")


def store_access(body: dict) -> dict:
    """The infra agent's kubeconfigs for one server's cluster (one per role): kept as Secrets only the bound instance
    mounts. Never logged; the reply names the roles only."""
    server = str(body.get("server") or "")
    configs = body.get("kubeconfigs") or {}
    known = {r for st in (fleet.catalog().get("stacks") or {}).values() for r in st.get("roles") or []} | {fleet.INFRA}
    if not _NAME.match(server) or not isinstance(configs, dict) or not configs:
        return {"ok": False, "error": "server and kubeconfigs required"}
    expires = time.time() + float(body.get("expires_in") or fleet.TOKEN_S)
    stored, failed = [], {}
    for role, kc in configs.items():
        if role not in known or not isinstance(kc, str) or len(kc) > 20000:
            failed[str(role)[:40]] = "unknown role or bad kubeconfig"
            continue
        sec = {"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
               "metadata": {"name": fleet.secret_name(server, role), "namespace": NS,
                            "labels": {LABEL + "server": server, LABEL + "role": role,
                                       "app.kubernetes.io/managed-by": f"{TAG}-fleet"},
                            "annotations": {LABEL + "expires-at": str(int(expires))}},
               "data": {"kubeconfig": base64.b64encode(kc.encode()).decode()}}
        rc, out = _kubectl(["apply", "-f", "-"], stdin=json.dumps(sec))
        if rc == 0:
            stored.append(role)
        else:
            failed[role] = out[-200:]
    if stored:
        _say(f"access to {server}'s cluster set up for {', '.join(sorted(stored))} (token valid "
             f"{int(fleet.TOKEN_S // 3600)} h, rotated before expiry)")
    with _LOCK:
        _ST["secrets"].pop(server, None)                  # re-read on the next cycle
    return {"ok": not failed, "stored": stored, "failed": failed}


def _secrets() -> dict[tuple[str, str], float]:
    """(server, role) -> expiry of the access Secrets present."""
    rc, out = _kubectl(["get", "secret", "-l", f"app.kubernetes.io/managed-by={TAG}-fleet", "-o", "json"])
    if rc != 0:
        return {}
    have = {}
    for s in json.loads(out or "{}").get("items") or []:
        lab, ann = s["metadata"].get("labels") or {}, s["metadata"].get("annotations") or {}
        key = (lab.get(LABEL + "server", ""), lab.get(LABEL + "role", ""))
        have[key] = float(ann.get(LABEL + "expires-at") or 0)
    return have


# --- what should run ---------------------------------------------------------------------------------------------- #
def _servers() -> tuple[dict, dict]:
    """Every server with its discovery, the TossiANAF host included when the operator watches a stack on it."""
    from master_agent import servers_api
    return servers_api.fleet_view()


def _names_for(b: dict, server: str, stack: str, roles: list[str]) -> dict[str, str]:
    """{role: instance name} for one stack: the names its agents already have; else the plain role names when none of them
    is taken by another stack, else <role>-<server> for all (one stack's agents named alike)."""
    mine = {(x.get("role") or i): i for i, x in b.items() if (x["server"], x["stack"]) == (server, stack)}
    if all(r in mine for r in roles):
        return {r: mine[r] for r in roles}
    taken = lambda i: i in b and (b[i]["server"], b[i]["stack"]) != (server, stack)    # noqa: E731
    plain = not any(taken(r) for r in roles)
    return {r: mine.get(r) or (r if plain else target.instance(r, server)) for r in roles}


def plan() -> tuple[dict, dict]:
    """-> (instances {agent: spec}, status {(server, stack): {state, why, instances}}). Bindings are kept (first come
    keeps the role) so a restart or a second watched core never moves a running agent."""
    from TossiANAF_core import servers
    reg, disc = _servers()
    b = _bindings()
    status: dict = {}
    restore: dict[str, dict[str, list[str]]] = {}        # a server whose Kubernetes is stopped: only its infra agent
    watch_only: dict[str, dict[str, list[str]]] = {}     # stacks with no agent role here (SMO, RIC): the infra agent's watch
    for role, x in list(b.items()):                      # released: the stack is no longer watched (or the server went)
        if x["server"] not in reg or x["stack"] not in (reg[x["server"]].get("watch_stacks") or []):
            del b[role]
    for name in sorted(reg):
        rec = reg[name]
        if not rec.get("connected_at"):
            continue
        found = {st["id"]: st["where"] for st in servers.stacks(disc.get(name) or {})} if disc.get(name) else None
        if not rec.get("self") and servers.own_agents(disc.get(name)):
            for i, x in list(b.items()):                 # its agents of this install stop (they acted beside its own)
                if x["server"] == name:
                    del b[i]
            for stack in rec.get("watch_stacks") or []:
                status[f"{name}/{stack}"] = {"state": "own-agents", "why": "this server runs its own TOSSI Agents: they "
                                             "look after it, so TOSSI Agents here do not (two installs never repair "
                                             "one server)"}
            continue
        for stack in rec.get("watch_stacks") or []:
            spec = fleet.stack_spec(stack)
            key = f"{name}/{stack}"
            if not spec:
                status[key] = {"state": "unsupported", "why": "discovered — TossiANAF has no agents for this stack yet"}
                continue
            if found is None:
                status[key] = {"state": "waiting", "why": "waiting for the first discovery of this server"}
                continue
            nss = found.get(stack) or []
            if not nss and ((disc.get(name) or {}).get("k8s_flavour") or {}).get("stopped"):
                # Kubernetes installed but not running there (a power cut, a cluster not started at boot: three
                # 2026-11-27): its stacks are not gone. Their bindings stay, and the server keeps its infra agent, whose
                # restore-known-good starts the cluster; the stack's own agents wait until it runs
                _MISSING.pop(key, None)
                prev = next((x["namespaces"] for x in b.values() if (x["server"], x["stack"]) == (name, stack)), [])
                restore.setdefault(name, {})[stack] = prev
                kf = (disc.get(name) or {}).get("k8s_flavour") or {}
                status[key] = {"state": "waiting", "why": f"{kf.get('name') or 'Kubernetes'} on {rec.get('address') or name} is "
                               "stopped (it did not start at boot): its infra agent starts it, then this stack's agents"}
                continue
            if not nss:
                # measured on the discoveries, not the clock (live 2026-11-14: TossiCore destroyed and deployed again
                # within 5 minutes; the last discovery was still from before the new deploy, so its agents were
                # stopped and started again): gone = a discovery GONE_S after the first that missed it misses it too
                seen_at = float((disc.get(name) or {}).get("discovered_at") or 0) or time.time()
                since = _MISSING.setdefault(key, seen_at)
                gone = seen_at - since >= GONE_S
                mine = [r for r, x in b.items() if (x["server"], x["stack"]) == (name, stack)]
                if gone:
                    for r in mine:
                        del b[r]                  # the stack is gone: its agents stop, never watch nothing
                status[key] = {"state": "waiting", "why": "not found running on Kubernetes there" + (
                    " — its agents are stopped until it runs again" if gone and mine else
                    " — TossiANAF watches Kubernetes stacks in this version")}
                continue
            _MISSING.pop(key, None)
            if not spec.get("roles"):
                # a stack its own ops agent repairs (SMO, Near-RT RIC: no role bound here): its server's infra agent
                # watches it, read only as the catalog says. Before, such a stack never got a verdict, so the Servers
                # page said "Waiting" for ever and the agents never watched it (operator 2026-12-04)
                watch_only.setdefault(name, {})[stack] = nss
                continue
            # every watched stack has its own agents (operator 2026-11-27: "two stacks, a third, a fourth ... I want all"):
            # the first stack of a kind keeps the plain role names (cu-agent ...), each further one <role>-<server>; one
            # stack's agents are named alike, never mixed
            # a role the catalog no longer has for this stack (retired: the CU and DU agents, 2026-12-07) lets its
            # binding go, so its agent stops and its name is free
            for i, x in list(b.items()):
                if (x["server"], x["stack"]) == (name, stack) and (x.get("role") or i) not in spec["roles"]:
                    del b[i]
            names = _names_for(b, name, stack, spec["roles"])
            for r, i in names.items():
                since = (b.get(i) or {}).get("at") or time.time()
                b[i] = {"server": name, "stack": stack, "role": r, "namespaces": nss, "at": since}
    inst: dict = {}
    per_server: dict[str, dict[str, list[str]]] = {}
    for _i, x in b.items():
        if x["server"] in restore and x["stack"] in restore[x["server"]]:
            continue                                     # its cluster is down: its agents wait (the infra agent stays)
        per_server.setdefault(x["server"], {})[x["stack"]] = x["namespaces"]
    for server, stacks in watch_only.items():
        for stack, nss in stacks.items():
            per_server.setdefault(server, {}).setdefault(stack, nss)
    for server, stacks in restore.items():               # the infra agent of a server whose cluster is stopped
        for stack, nss in stacks.items():
            per_server.setdefault(server, {}).setdefault(stack, nss)
    for server, stacks in per_server.items():
        rec = reg[server]
        # the TossiANAF host's own stacks are executed by its own infra agent (no second one on the same host)
        infra = fleet.INFRA if rec.get("self") else target.instance(fleet.INFRA, server)
        for stack, nss in stacks.items():
            spec = fleet.stack_spec(stack)
            if stack in restore.get(server, {}):
                continue                                 # status already says why; only the infra agent runs
            names = _names_for(b, server, stack, spec["roles"])
            for role in spec["roles"]:
                me = names[role]
                env = {k: fleet.fill(v, nss, infra) for k, v in (spec.get("env") or {}).items()}
                env.update(TOSSIANAF_TARGET=f"{server}/{stack}", KUBECONFIG=f"{MOUNT}/kubeconfig",
                           INFRA_AGENT_NAME=infra, AGENT_NAME=me,
                           # the executors of THIS stack: its own instances (cu-agent-<server> ...), its server's infra agent
                           TOSSIANAF_EXECUTORS=",".join(names.get(x, x) for x in
                                                        (fleet.fill(e, nss, infra) for e in spec.get("executors") or [])))
                # the agents it took over from (catalog `former`), named for this stack as it is: what they learned and
                # their state maps are its own (memory, state), their registry cards go
                env["AGENT_FORMER_NAMES"] = ",".join(f + me[len(role):] for f in (spec.get("former") or {}).get(role, []))
                if me != role:
                    env["AGENT_ADVERTISE_URL"] = f"http://{target.k8s_name(me)}.{NS}:8000"
                inst[me] = {"agent": me, "deploy": target.k8s_name(me), "role": role, "server": server, "stack": stack,
                            "secret": fleet.secret_name(server, role), "env": env}
            status[f"{server}/{stack}"] = {"state": "bound", "why": "", "instances": [*names.values(), infra]}
        allns = sorted({ns for nss in stacks.values() for ns in nss})
        watch = allns + ([NS] if rec.get("self") and NS not in allns else [])     # the host's agent keeps TossiANAF's own
        inst[infra] = {"agent": infra, "deploy": target.k8s_name(infra), "role": fleet.INFRA, "server": server,
                       "stack": "+".join(sorted(stacks)), "secret": fleet.secret_name(server, fleet.INFRA),
                       "env": {"AGENT_NAME": infra, "INFRA_AGENT_NAME": infra,
                               "AGENT_ADVERTISE_URL": f"http://{target.k8s_name(infra)}.{NS}:8000",
                               "TOSSIANAF_TARGET": f"{server}/{'+'.join(sorted(stacks))}",
                               "KUBECONFIG": f"{MOUNT}/kubeconfig", "TOSSIANAF_NAMESPACES": ",".join(watch),
                               "TOSSICORE_NS": allns[0] if len(allns) == 1 else (stacks.get(CORE) or allns)[0],
                               "TOSSIANAF_EXECUTORS": infra,
                               # the TossiANAF host's own stacks: host commands stay local (nsenter), never SSH
                               "TOSSIANAF_HOST_SERVER": "" if rec.get("self") else server,
                               "TOSSIANAF_HOST_ADDRESS": "" if rec.get("self") else str(rec.get("address") or ""),
                               "TOSSIANAF_HOST_USER": "" if rec.get("self") else str(rec.get("user") or ""),
                               "TOSSIANAF_HOST_PORT": str(rec.get("port") or 22),
                               "TOSSIANAF_INFRA_SCOPE": ",".join(sorted(stacks))}}
    return inst, status


# --- making it so ------------------------------------------------------------------------------------------------- #
def _site_keys(server: str) -> set[str]:
    rc, out = _kubectl(["get", "configmap", f"{TAG}-site-{server}", "-o", "json"])
    return set((json.loads(out).get("data") or {}).keys()) if rc == 0 else set()


def _env_set(env: list[dict], want: dict[str, str], drop: set[str]) -> list[dict]:
    """The env with `want` set: a key keeps its place in the base (an install re-applying the template and the fleet
    then agree — live 2026-10-29: the same values in another order were a new pod template, every install rolled the
    agents twice), `drop` keys go, new keys follow sorted."""
    want, out = dict(want), []
    for e in env:
        if e["name"] in want:
            out.append({"name": e["name"], "value": want.pop(e["name"])})
        elif e["name"] not in drop:
            out.append(e)
    return out + [{"name": k, "value": v} for k, v in sorted(want.items())]


def _bound(dep: dict, spec: dict, replicas: int, site: set[str]) -> dict:
    """The role's Deployment bound to its target: the supervisor's env (the base's own values for those keys dropped,
    and the operator's site values win over the base's), the access Secret mounted, the site ConfigMap loaded last."""
    d = copy.deepcopy(dep)
    for k in ("status",):
        d.pop(k, None)
    md = d["metadata"]
    for k in ("resourceVersion", "uid", "creationTimestamp", "generation", "managedFields"):
        md.pop(k, None)
    (md.setdefault("annotations", {})).pop("kubectl.kubernetes.io/last-applied-configuration", None)
    own = _INFRA_OWN if spec["role"] == fleet.INFRA else _OWN
    tpl = d["spec"]["template"]
    pod = tpl["spec"]
    c = pod["containers"][0]
    c["env"] = _env_set(c.get("env") or [], {k: str(v) for k, v in spec["env"].items()}, own | site)
    c["envFrom"] = [x for x in c.get("envFrom") or [] if not str((x.get("configMapRef") or {}).get("name", ""))
                    .startswith(f"{TAG}-site-")] + [{"configMapRef": {"name": f"{TAG}-site-{spec['server']}",
                                                                      "optional": True}}]
    c["volumeMounts"] = [m for m in c.get("volumeMounts") or [] if m["name"] != "target-access"] + \
        [{"name": "target-access", "mountPath": MOUNT, "readOnly": True}]
    pod["volumes"] = [v for v in pod.get("volumes") or [] if v["name"] != "target-access"] + \
        [{"name": "target-access", "secret": {"secretName": spec["secret"], "defaultMode": 0o444}}]
    lab = {LABEL + "server": spec["server"], LABEL + "role": spec["role"]}
    tpl.setdefault("metadata", {}).setdefault("labels", {}).update(lab)
    md.setdefault("labels", {}).update(lab)
    d["spec"]["replicas"] = replicas
    h = hashlib.sha256(json.dumps([d["spec"], spec["agent"]], sort_keys=True).encode()).hexdigest()[:16]
    md["annotations"].update({LABEL + "target": f"{spec['server']}/{spec['stack']}", LABEL + "fleet-hash": h})
    return d


def _unbound(dep: dict) -> dict:
    """The TossiANAF host's infra Deployment without a stack: no target, no access mount, scope = the host only."""
    d = copy.deepcopy(dep)
    d.pop("status", None)
    md = d["metadata"]
    for k in ("uid", "creationTimestamp", "generation", "managedFields"):
        md.pop(k, None)
    for k in (LABEL + "target", LABEL + "fleet-hash"):
        (md.get("annotations") or {}).pop(k, None)
    pod = d["spec"]["template"]["spec"]
    c = pod["containers"][0]
    c["env"] = _env_set(c.get("env") or [], {"TOSSIANAF_INFRA_SCOPE": "", "TOSSIANAF_NAMESPACES": NS},
                        {"TOSSIANAF_TARGET", "KUBECONFIG"})
    c["volumeMounts"] = [m for m in c.get("volumeMounts") or [] if m["name"] != "target-access"]
    pod["volumes"] = [v for v in pod.get("volumes") or [] if v["name"] != "target-access"]
    return d


def _infra_from(base: dict, spec: dict) -> dict:
    """A server's infra agent: the TossiANAF host's infra Deployment as the template, under its own name and selector."""
    d = copy.deepcopy(base)
    name = spec["deploy"]
    d["metadata"] = {"name": name, "namespace": NS, "labels": {"app": name}, "annotations": {}}
    d["spec"]["selector"] = {"matchLabels": {"app": name}}
    d["spec"]["template"].setdefault("metadata", {})["labels"] = {"app": name}
    return d


def _get(kind: str, name: str) -> dict | None:
    rc, out = _kubectl(["get", kind, name, "-o", "json"])
    return json.loads(out) if rc == 0 else None


def _apply(obj: dict, replace: bool) -> tuple[bool, str]:
    rc, out = _kubectl(["replace" if replace else "create", "-f", "-"], stdin=json.dumps(obj))
    return rc == 0, out[-300:]


def reconcile() -> None:
    inst, status = plan()
    have = _secrets()
    now = time.time()
    errors: dict = {}
    rc, out = _kubectl(["get", "deploy", "-o", "json"])
    deps = {d["metadata"]["name"]: d for d in (json.loads(out).get("items") or [])} if rc == 0 else {}
    # the agents not running for a stack (a role at 0, an executor removed): never listed as "not reporting" — the
    # operator sees only the stacks watched (live 2026-11-13: a destroyed core's agents stayed on the Agents page)
    hidden = {n for n, d in deps.items() if not d["spec"].get("replicas")} | set(_ST.get("hidden") or ())
    base_infra = deps.get(fleet.INFRA)
    sites: dict[str, set[str]] = {}
    for agent, spec in inst.items():
        ok_access = have.get((spec["server"], spec["role"]), 0) > now
        st = status.get(f"{spec['server']}/{spec['stack']}") if spec["role"] != fleet.INFRA else None
        if not ok_access:
            for key, s in status.items():
                if key.startswith(f"{spec['server']}/") and s.get("state") == "bound":
                    s.update(state="access", why="setting up TossiANAF's access to this cluster over SSH (the infra "
                                                 "agent on the TossiANAF host does it once, then rotates it)")
            continue
        site = sites.setdefault(spec["server"], _site_keys(spec["server"]))
        cur = deps.get(spec["deploy"])
        if spec["role"] == fleet.INFRA:
            if base_infra is None:
                errors[agent] = "no infra-agent Deployment to use as the template"
                continue
            # a server's executor is ALWAYS rebuilt from the TossiANAF host's infra Deployment, so its image and settings
            # follow the base (2026-10-19: built from itself, the executors stayed on 1.59 after the base went to 1.60)
            src = (cur or base_infra) if spec["deploy"] == fleet.INFRA else _infra_from(base_infra, spec)
        elif spec["deploy"] != spec["role"]:
            # a further stack's instance (cu-agent-<server> ...): always rebuilt from the role's own Deployment, so its
            # image and settings follow the base, like a server's infra agent
            base = deps.get(spec["role"])
            if base is None:
                errors[agent] = f"no {spec['role']} Deployment in {NS} to use as the template"
                continue
            src = _infra_from(base, spec)
        else:
            if cur is None:
                errors[agent] = f"no {spec['deploy']} Deployment in {NS}"
                continue
            src = cur
        want = _bound(src, spec, 1, site)
        if cur and (cur["metadata"].get("annotations") or {}).get(LABEL + "fleet-hash") == \
                want["metadata"]["annotations"][LABEL + "fleet-hash"] and cur["spec"].get("replicas") == 1:
            continue
        if cur:
            want["metadata"]["resourceVersion"] = cur["metadata"]["resourceVersion"]
        ok, why = _apply(want, replace=bool(cur))
        if ok:
            _say(f"{agent} now watches {spec['server']}/{spec['stack']}" if spec["role"] != fleet.INFRA else
                 f"{agent} runs as {spec['server']}'s executor (host over SSH, its cluster through TossiANAF's access)")
        else:
            errors[agent] = why
        if (spec["role"] == fleet.INFRA or spec["deploy"] != spec["role"]) and not _get("service", spec["deploy"]):
            svc = {"apiVersion": "v1", "kind": "Service",
                   "metadata": {"name": spec["deploy"], "namespace": NS,
                                "labels": {"app.kubernetes.io/managed-by": f"{TAG}-fleet"}},
                   "spec": {"selector": {"app": spec["deploy"]},
                            "ports": [{"name": "a2a", "port": 8000, "targetPort": 8000}]}}
            _apply(svc, replace=False)
        if st is not None and ok:
            st["state"] = "bound"
    # instances no longer wanted: a role stops (its Deployment stays, at 0); a server's infra agent goes
    for name, d in deps.items():
        ann = d["metadata"].get("annotations") or {}
        if LABEL + "target" not in ann:
            continue
        role = (d["metadata"].get("labels") or {}).get(LABEL + "role") or name
        agent = (role if role != fleet.INFRA or name == fleet.INFRA
                 else target.instance(fleet.INFRA, (d["metadata"].get("labels") or {}).get(LABEL + "server", "")))
        if role != fleet.INFRA and name != role:
            agent = name                                 # a further stack's instance: known by its own name
        if agent in inst:
            continue
        if role == fleet.INFRA and name == fleet.INFRA:      # the TossiANAF host's own: back to the host only, never stopped
            ok, why = _apply(_unbound(d), replace=True)
            if ok:
                _say("infra-agent no longer executes a stack on the TossiANAF host — back to the server watch only")
            else:
                errors[agent] = why
        elif role == fleet.INFRA or name != role:
            rc, out = _kubectl(["delete", "deploy,service", name, "--wait=false"])
            if rc == 0:
                hidden.add(name)
                _say(f"{agent} removed — TossiANAF no longer watches a stack on that server")
            else:
                errors[agent] = _failed(agent, f"could not remove {name}: {out[-200:]}")
        elif d["spec"].get("replicas"):
            # a patch of the Deployment, never `kubectl scale`: the master's Role grants patch on deployments, not the
            # deployments/scale subresource (live 2026-11-13: refused every 20 s while the log said "stopped", so the
            # core agents of a destroyed TossiCore kept running blind and opened 13 incidents)
            rc, out = _kubectl(["patch", "deploy", name, "--type=merge", "-p", '{"spec":{"replicas":0}}'])
            if rc == 0:
                hidden.add(name)
                _say(f"{name} stopped — the stack it watched ({ann[LABEL + 'target']}) is no longer watched")
            else:
                errors[agent] = _failed(agent, f"could not stop {name}: {out[-200:]}")
    with _LOCK:
        _ST.update(status=status, instances=inst, errors=errors, at=now,
                   hidden={n for n in hidden if n not in inst and n not in (fleet.INFRA, "master-agent")})


def _loop() -> None:
    while True:
        try:
            reconcile()
        except Exception as e:  # noqa: BLE001 — one bad cycle never stops the fleet
            print(f"[fleet] reconcile failed: {type(e).__name__}: {e}", flush=True)
        time.sleep(FLEET_S)


def start() -> None:
    if ON and not _ST["started"]:
        _ST["started"] = True
        threading.Thread(target=_loop, daemon=True, name="fleet").start()


# --- what the rest of the master asks ----------------------------------------------------------------------------- #
def snapshot() -> dict:
    with _LOCK:
        return {"status": dict(_ST["status"]), "errors": dict(_ST["errors"]), "at": _ST["at"],
                "instances": {a: {k: s[k] for k in ("server", "stack", "role", "deploy")}
                              for a, s in _ST["instances"].items()}}


def instances() -> dict:
    with _LOCK:
        return dict(_ST["instances"])


def hidden() -> set[str]:
    """The agents the fleet does not run now (their stack is not watched): left out of the Agents page."""
    with _LOCK:
        return set(_ST.get("hidden") or ())


def executors() -> set[str]:
    """The servers' infra agents (each executes the changes on its own server)."""
    return {a for a, s in instances().items() if s["role"] == fleet.INFRA}


def infra_for(stack: str) -> str | None:
    """The infra agent of the server whose `stack` TossiANAF watches ('tossicore' -> 'infra-agent@five')."""
    inst = instances()
    for s in inst.values():
        if s["role"] != fleet.INFRA and s["stack"] == stack:
            return next((a for a, x in inst.items() if x["role"] == fleet.INFRA and x["server"] == s["server"]), None)
    return None


def expected() -> set[str]:
    """Every instance that should be reporting facts (the judge marks a silent one)."""
    return set(instances())
