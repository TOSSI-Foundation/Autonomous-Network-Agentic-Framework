# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
target.py — which stack this agent instance watches, and how it reaches it (design §16.4).

The fleet supervisor (master) binds an agent role to a target "<server>/<stack>" and gives the instance that cluster's
least-privilege kubeconfig (KUBECONFIG): every kubectl / client call then goes to the target's API. With no target the
agent watches the cluster it runs in, as before.

An infra agent bound to another server (TOSSIANAF_HOST_SERVER) runs its host commands THERE, over TossiANAF's SSH key. The key
stays on the TossiANAF host (root-only): the privileged pod enters the host and runs ssh from there, through the same
multiplexed connection the server watch uses.

In-cluster addresses of a remote target (pod IPs, Service names) do not route from the TossiANAF cluster, so they are
reached through `kubectl port-forward` over the target's API: endpoint() for a pod port, http_url() for a Service URL.
"""
from __future__ import annotations

import os
import queue
import re
import shlex
import subprocess
import threading
import time
from TossiANAF_core.names import NS

TARGET = os.getenv("TOSSIANAF_TARGET", "").strip()
SERVER, _, STACK = TARGET.partition("/")
HOST_SERVER = os.getenv("TOSSIANAF_HOST_SERVER", "").strip()
TOSSIANAF_NS = NS
FORWARD_START_S = int(os.getenv("TOSSIANAF_FORWARD_START_S", "10"))


def remote() -> bool:
    """This instance watches a stack on another cluster (its API through KUBECONFIG)."""
    return bool(TARGET) and bool(os.getenv("KUBECONFIG"))


def _roles() -> list[str]:
    """Every agent role, longest first (so 'tossicore-cp-agent' is never read as a prefix of another)."""
    from TossiANAF_core import fleet
    roles = {fleet.INFRA, "master-agent", "toolgateway"}
    for spec in (fleet.catalog().get("stacks") or {}).values():
        roles |= set(spec.get("roles") or [])
    return sorted(roles, key=len, reverse=True)


def role_of(agent: str) -> str:
    """'infra-agent-192-168-1-115' -> 'infra-agent' (names from before 1.60, 'infra-agent@three', too)."""
    a = str(agent or "")
    if "@" in a:
        return a.split("@", 1)[0]
    return next((r for r in _roles() if a == r or a.startswith(r + "-")), a)


def sibling(role: str, agent: str | None = None) -> str:
    """The instance of `role` that watches the same stack as `agent` (this instance by default): one stack's agents share a
    suffix ('cu-agent-192-168-1-113' -> 'du-agent-192-168-1-113'); the first stack's are the plain role names. The infra
    agent is the server's executor, named apart (INFRA_AGENT_NAME)."""
    from TossiANAF_core import fleet
    if role == fleet.INFRA:
        return os.getenv("INFRA_AGENT_NAME") or fleet.INFRA
    me = str(agent if agent is not None else (os.getenv("AGENT_NAME") or ""))
    base = role_of(me)
    return role + me[len(base):] if base and me.startswith(base) and base != me and base != fleet.INFRA else role


def server_of(agent: str) -> str:
    """'infra-agent-192-168-1-115' -> '192-168-1-115'; '' for an instance on the TossiANAF host."""
    a = str(agent or "")
    if "@" in a:
        return a.partition("@")[2]
    r = role_of(a)
    return a[len(r) + 1:] if a != r and a.startswith(r + "-") else ""


def here() -> str:
    """The server this instance acts on: its host server, its target's server, or the TossiANAF host's own name
    (TOSSIANAF_SERVER_NAME); '' for the original one-cluster deployment."""
    return HOST_SERVER or SERVER or os.getenv("TOSSIANAF_SERVER_NAME", "").strip()


def instance(role: str, server: str = "") -> str:
    """A server's instance of a role: 'infra-agent-192-168-1-115'. The Registry Center accepts only letters, digits,
    '-', '_' and spaces in a card's name — 'infra-agent@<server>' (1.59) was refused (HTTP 422), so no repair could be
    handed to another server's executor (2026-10-19)."""
    return f"{role}-{server}" if server else role


def k8s_name(agent: str) -> str:
    """The Deployment / Service name of an instance (the instance name itself; '@' from before 1.60 -> '-')."""
    return str(agent).replace("@", "-")


def card(base: dict | None = None) -> dict:
    """What an instance adds to its registry card and its fact reports: where it looks."""
    out = dict(base or {})
    if TARGET:
        out["target"] = TARGET
    if HOST_SERVER:
        out["host_server"] = HOST_SERVER
    return out


# --- host commands -------------------------------------------------------------------------------------------------- #
def host_server() -> dict | None:
    """The server this infra instance's host commands run on, or None for the TossiANAF host itself."""
    if not HOST_SERVER:
        return None
    return {"name": HOST_SERVER, "address": os.getenv("TOSSIANAF_HOST_ADDRESS", "").strip(),
            "user": os.getenv("TOSSIANAF_HOST_USER", "").strip(), "port": int(os.getenv("TOSSIANAF_HOST_PORT", "22") or 22)}


def host_command(cmd: str) -> str:
    """The TossiANAF-host command that runs `cmd` on this instance's host: `cmd` itself, or ssh to TOSSIANAF_HOST_SERVER (as
    root through sudo -n when the SSH user is not root). stdin passes through to `cmd`."""
    srv = host_server()
    if not srv:
        return cmd
    from TossiANAF_core import servers
    if not srv["address"] or not srv["user"]:
        return f"echo '[target-error] no address / SSH user for server {HOST_SERVER}' >&2; exit 255"
    return servers.ssh_command(srv, cmd if srv["user"] == "root" else f"sudo -n bash -lc {shlex.quote(cmd)}")


# --- tunnels into a remote target --------------------------------------------------------------------------------- #
_PF: dict[tuple, dict] = {}
_PF_LOCK = threading.Lock()
_FWD = re.compile(r"Forwarding from 127\.0\.0\.1:(\d+)")


def _drain(p: subprocess.Popen, q: queue.Queue) -> None:
    for line in p.stdout:                               # port-forward logs every connection: keep the pipe empty
        q.put(line)


def _forward(ns: str, ref: str, port: int) -> tuple[int | None, str]:
    """A local port forwarded to `ref` ('pod/x' or 'svc/x') port `port` in `ns` of the target, started once and
    restarted when it died (the pod was replaced). -> (local port, '') or (None, why)."""
    key = (ns, ref, int(port))
    with _PF_LOCK:
        cur = _PF.get(key)
        if cur and cur["proc"].poll() is None:
            return cur["lport"], ""
        try:
            p = subprocess.Popen(["kubectl", "-n", ns, "port-forward", "--address", "127.0.0.1", ref, f":{int(port)}"],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        except Exception as e:  # noqa: BLE001
            return None, f"port-forward could not start: {e}"
        q: queue.Queue = queue.Queue()
        threading.Thread(target=_drain, args=(p, q), daemon=True, name=f"pf-{ref}").start()
        seen, end = [], time.time() + FORWARD_START_S
        while time.time() < end:
            try:
                line = q.get(timeout=0.5)
            except queue.Empty:
                if p.poll() is not None:
                    break
                continue
            m = _FWD.search(line)
            if m:
                _PF[key] = {"proc": p, "lport": int(m.group(1)), "at": time.time()}
                return int(m.group(1)), ""
            seen.append(line.strip())
        p.kill()
        _PF.pop(key, None)
        return None, f"port-forward to {ns}/{ref}:{port} failed: {' '.join(seen)[-200:] or 'no answer'}"


def endpoint(ns: str, pod: str | None, host: str | None, port: int) -> tuple[str | None, int, str]:
    """Where to connect for `pod`'s `port` (its address `host` in its own cluster): (host, port) locally, or a local
    forward when the pod is on a remote target. -> (host, port, why-not)."""
    if not remote() or not pod:
        return host, port, "" if host else "no pod address"
    lport, why = _forward(ns, f"pod/{pod}", port)
    return ("127.0.0.1", lport, "") if lport else (None, port, why)


_SVC = re.compile(r"^(https?)://([a-z0-9]([a-z0-9-]*[a-z0-9])?)\.([a-z0-9]([a-z0-9-]*[a-z0-9])?)"
                  r"(?:\.svc(?:\.cluster\.local)?)?:(\d+)(/.*)?$")


_SAME: dict = {}


def same_cluster() -> bool:
    """The target's cluster IS the one this instance runs in (its kubeconfig's CA = this pod's service-account CA): its
    Services are reached directly, never through a forward (live 2026-10-29: the core watched on the TossiANAF host's own
    cluster went through a forward the target access may not open into `monitoring` — every Prometheus KPI read None)."""
    if "v" not in _SAME:
        v = False
        try:
            import base64
            import yaml
            cfg = yaml.safe_load(open(os.environ["KUBECONFIG"])) or {}
            ca = ((cfg.get("clusters") or [{}])[0].get("cluster") or {}).get("certificate-authority-data") or ""
            mine = open("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt", "rb").read().strip()
            v = bool(ca) and base64.b64decode(ca).strip() == mine
        except Exception:  # noqa: BLE001 — unknown: treated as another cluster (the forward, as before)
            v = False
        _SAME["v"] = v
    return _SAME["v"]


def http_url(url: str) -> str:
    """A Service URL of the watched stack ('http://webui.aether-5gc:5000/api') as this instance can reach it: unchanged
    locally, through a forward to that Service on a remote target. TossiANAF's own Services are never forwarded."""
    m = _SVC.match(url or "")
    if not remote() or not m or m.group(4) == TOSSIANAF_NS or same_cluster():
        return url
    lport, why = _forward(m.group(4), f"svc/{m.group(2)}", int(m.group(6)))
    if not lport:
        raise OSError(why)
    return f"{m.group(1)}://127.0.0.1:{lport}{m.group(7) or ''}"


_MONGO = re.compile(r"^mongodb://([^@/]+@)?([a-z0-9]([a-z0-9-]*[a-z0-9])?)\.([a-z0-9]([a-z0-9-]*[a-z0-9])?)"
                    r"(?:\.svc(?:\.cluster\.local)?)?:(\d+)(?:,[^/]*)?/?(\?.*)?$")


def mongo_uri(uri: str) -> str:
    """The stack's MongoDB as this instance can reach it: unchanged locally; on a remote target a forward to that
    Service with a DIRECT connection (replica-set discovery would hand back member names that do not route here, and
    a write to a member that is not primary is refused, never redirected)."""
    m = _MONGO.match(uri or "")
    if not remote() or not m or m.group(4) == TOSSIANAF_NS or same_cluster():
        return uri
    lport, why = _forward(m.group(4), f"svc/{m.group(2)}", int(m.group(6)))
    if not lport:
        raise OSError(why)
    direct = f"mongodb://{m.group(1) or ''}127.0.0.1:{lport}/?directConnection=true"
    # a forward to the Service lands on ANY member; writes need the PRIMARY (live 2026-10-21: the operator's AMF
    # context purge failed 'NotPrimaryError' on the secondary): ask the member who the primary is, forward to that pod
    try:
        from pymongo import MongoClient  # type: ignore
        with MongoClient(direct, serverSelectionTimeoutMS=4000) as c:
            hello = c.admin.command("hello")
        if hello.get("isWritablePrimary") or hello.get("ismaster") or not hello.get("primary"):
            return direct
        pod = str(hello["primary"]).split(".", 1)[0].split(":", 1)[0]
        pport = int(str(hello["primary"]).rsplit(":", 1)[1]) if ":" in str(hello["primary"]) else int(m.group(6))
        plport, pwhy = _forward(m.group(4), f"pod/{pod}", pport)
        if plport:
            return f"mongodb://{m.group(1) or ''}127.0.0.1:{plport}/?directConnection=true"
    except Exception:  # noqa: BLE001 — no answer: the Service forward as before (reads still work)
        pass
    return direct
