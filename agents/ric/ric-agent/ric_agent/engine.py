# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The Near-RT RIC deployer: one click deploys the RIC completely, on THIS server or on ANY server the TOSSI agents reach, and the agent
heals the first deploy by itself.

Where: every command about the RIC (kubectl, helm, git, the ric-dep scripts, the recipe and the patch files, the chart repository) runs
ON THE CHOSEN SERVER through one runner: runner.Runner here, runner.RemoteRunner over SSH elsewhere (targets.py). Nothing has to be on
that server first: not ric-dep, not Helm, not even Kubernetes (installed when asked, on a server without any of its parts). The agent's
own state (state.json per server, jobs, servers.json) is the only thing it keeps on its own server.

What a deploy does, in order (every step is a line of the job's log):
  1 check          every requirement (preflight.py); a blocker stops here and nothing is changed
  2 clean up       only for a reinstall, or leftovers of an earlier failed deploy of THIS agent on THIS server
  3 prerequisites  Helm 3, git, curl, python3: each only when missing
  4 Kubernetes     only when asked, and only on a server with no Kubernetes part at all (it/dep's setup_k8s.sh, 1.32.8)
  5 fetch          ric-plt/ric-dep at the pinned commit (gerrit; GitHub as the fallback), on the server
  6 patch          the three ingress templates (class and strip-path): without it Kong answers 404 on every route
  7 install        a throwaway chart repository on the server's loopback (for ric-common), then bin/install with the RIC's own Helm
                   state, in ONE script whose trap always stops the repository; it runs to its end whatever its exit code says
  8 verify         HTTP checks through Kong on the server's node: appmgr, the A1 mediator (health, policy types), e2mgr
  An attempt that fails writes its evidence to the log, cleans up and starts again: `max_cycles` attempts at most, and none when every
  failing pod has a cause a reinstall cannot fix (a missing image).
Once the RIC has been healthy the agent only WATCHES it (healthy / degraded): a later fault never wipes anything.

phase (per server): idle | deploying | healthy | partial | degraded | failing
The SMO deploy agent reads /api/ric/registration to put each RIC into the Policy Management Service's configuration.
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import json
import re
import os
import shlex
import tempfile
import shutil
import threading
import time
import uuid
from pathlib import Path
import yaml

from . import xapp_onboard, a1, diagnose, e2, health, master, ops_unit, preflight, recipe, xapps
from .config import RELEASES, Config
from .fs import CommandFs
from .runner import Runner
from .targets import Targets

ADAPTER_CLASS = "org.onap.ccsdk.oran.a1policymanagementservice.clients.A1MediatorAdapterI$Factory"
A1_SERVICE, A1_PORT = "service-ricplt-a1mediator-http", 10000
# the HTTP checks through Kong: (what, path, the answer must be a JSON list)
PROBES = (("appmgr", "/appmgr/ric/v1/health/ready", False), ("A1 mediator health", "/a1mediator/A1-P/v2/healthcheck", False),
          ("A1 mediator policy types", "/a1mediator/A1-P/v2/policytypes", True), ("e2mgr", "/e2mgr/v1/health", False))
PV_PREFIX = "pv-ricplt-"
HOST_PV_DIRS = "/mnt/pv-ricplt-*"
PATCH_NAME = "ric-dep-m-release-ingress.patch"


class Busy(Exception):
    pass


class Job:
    def __init__(self, dir_: Path, action: str, flavour: str, target: str, user: str, runner: Runner | None = None):
        self.id = time.strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.action, self.flavour, self.target, self.user = action, flavour, target, user
        self.state, self.rc, self.started, self.ended = "running", None, time.time(), None
        self.steps: list[dict] = []
        self.dir = dir_ / self.id
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.dir / "log"
        self.runner = runner or Runner()       # the commands of this job run on its server (here, or over SSH)
        self.cancelled = False
        self.log(f"$ {action} {flavour}  [{target}]  by {user}")

    def log(self, text: str) -> None:
        with self.log_path.open("a") as f:
            f.write(text if text.endswith("\n") else text + "\n")

    def step(self, label: str) -> None:
        for s in self.steps:
            if s["state"] == "current":
                s["state"] = "done"
        self.steps.append({"label": label, "state": "current"})
        self.log(f"== {label}")

    def mark(self, state: str) -> None:
        for s in self.steps:
            if s["state"] == "current":
                s["state"] = state

    def view(self, offset: int | None = None) -> dict:
        v = {"id": self.id, "action": self.action, "flavour": self.flavour, "target": self.target, "user": self.user,
             "state": self.state, "rc": self.rc, "started": self.started, "ended": self.ended, "steps": self.steps}
        if offset is not None:
            text = self.log_path.read_text(errors="replace") if self.log_path.exists() else ""
            v.update(log=text[offset:], offset=len(text))
        return v

    def finish(self, ok: bool) -> None:
        self.state = "cancelled" if self.cancelled else "ok" if ok else "failed"
        self.rc = 0 if ok else 1
        self.ended = time.time()
        self.mark("done" if self.state == "ok" else "failed")
        self.log(f"\n[{self.state}]")
        (self.dir / "job.json").write_text(json.dumps(self.view()))


class Target:
    """One server the RIC can be deployed on, with what the agent knows of it: its own state (the RIC it installed there) and its own
    last looks. This server keeps its state where it always was; every other server has a folder of its own."""

    def __init__(self, name: str, info: dict, state_dir: Path, now: float, kubeconfig: str = ""):
        self.name, self.info, self.info_at = name, info, now
        self.dir = state_dir if info.get("host") else state_dir / "targets" / name
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.kubeconfig = kubeconfig
        self.snap: dict | None = None
        self.snap_at = 0.0
        self.bad_looks = 0
        self.cluster: tuple[float, dict] | None = None
        self.ip: tuple[float, str] | None = None
        self.foreign: tuple[float, dict | None] | None = None      # a RIC here that this agent did not install: when it was looked at, and its pods


class Deployer:
    def __init__(self, cfg: Config, sleep=time.sleep, clock=time.time, targets: Targets | None = None):
        self.cfg, self.sleep, self.clock = cfg, sleep, clock
        cfg.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        (cfg.state_dir / "jobs").mkdir(exist_ok=True)
        self.jobs: list[Job] = []
        self.lock = threading.Lock()
        self.job: Job | None = None
        self.targets_of = targets or Targets(cfg)
        self._known: dict[str, Target] = {}
        self._tl = threading.local()         # the server a request, a job or a look is about (else: the selected one)
        self._announced: dict[str, float] = {}  # when the TossiANAF master was last told about each server's RIC (master.py)
        self._load_jobs()
        self._interrupted()
        self.cur.kubeconfig = self.cur.kubeconfig or cfg.kubeconfig or self.state().get("kubeconfig", "")

    # ---- the servers -------------------------------------------------------------------------------------------
    def _target(self, name: str) -> Target:
        t = self._known.get(name)
        now = self.clock()
        if t and now - t.info_at < 30:
            return t
        try:
            info = self.targets_of.find(name)
        except ValueError:
            if t:
                return t
            raise
        if t:
            t.info, t.info_at = info, now
        else:
            t = self._known[name] = Target(name, info, self.cfg.state_dir, now, self.cfg.kubeconfig if info.get("host") else "")
            if not t.kubeconfig:
                try:
                    t.kubeconfig = json.loads((t.dir / "state.json").read_text()).get("kubeconfig", "")
                except (OSError, ValueError):
                    pass
        return t

    @property
    def cur(self) -> Target:
        return self._target(getattr(self._tl, "name", None) or self.selected())

    @contextlib.contextmanager
    def use(self, name: str | None):
        """Everything in the block is about the server `name` (None: the selected one). Raises ValueError for one nobody reaches."""
        if name:
            self._target(name)
        prev = getattr(self._tl, "name", None)
        self._tl.name = name or None
        try:
            yield
        finally:
            self._tl.name = prev

    def selected(self) -> str:
        try:
            return (self.cfg.state_dir / "target").read_text().strip() or "host"
        except OSError:
            return "host"

    kubeconfig = property(lambda self: self.cur.kubeconfig, lambda self, v: setattr(self.cur, "kubeconfig", v))
    snap = property(lambda self: self.cur.snap, lambda self, v: setattr(self.cur, "snap", v))
    snap_at = property(lambda self: self.cur.snap_at, lambda self, v: setattr(self.cur, "snap_at", v))
    bad_looks = property(lambda self: self.cur.bad_looks, lambda self, v: setattr(self.cur, "bad_looks", v))

    def _interrupted(self) -> None:
        """The agent stopped in the middle of a deploy (on any server): nothing is assumed."""
        for f in [self.cfg.state_dir / "state.json", *sorted((self.cfg.state_dir / "targets").glob("*/state.json"))]:
            try:
                st = json.loads(f.read_text())
            except (OSError, ValueError):
                continue
            if st.get("phase") == "deploying":
                st.update(phase="failing", reason="the agent restarted while the deploy was running; deploy again to clean up and start over")
                f.write_text(json.dumps(st, indent=1))

    def _load_jobs(self) -> None:
        found = sorted((self.cfg.state_dir / "jobs").glob("*/job.json"), reverse=True)
        for f in found[40:]:
            shutil.rmtree(f.parent, ignore_errors=True)
        for f in found[:20]:
            try:
                v = json.loads(f.read_text())
                j = Job.__new__(Job)
                j.__dict__.update(id=v["id"], action=v["action"], flavour=v["flavour"], target=v["target"], user=v["user"],
                                  state=v["state"], rc=v["rc"], started=v["started"], ended=v["ended"], steps=v["steps"],
                                  dir=f.parent, log_path=f.parent / "log", runner=Runner(), cancelled=False)
            except (OSError, ValueError, KeyError):
                continue
            self.jobs.append(j)

    # ---- state (on the agent's server, per target) ----------------------------------------------------------------
    @property
    def _state_path(self) -> Path:
        return self.cur.dir / "state.json"

    def state(self) -> dict:
        try:
            return json.loads(self._state_path.read_text())
        except (OSError, ValueError):
            return {"phase": "idle", "attempts": []}

    def _save(self, st: dict) -> None:
        tmp = self._state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=1))
        os.replace(tmp, self._state_path)

    def _set(self, **kw) -> dict:
        st = self.state()
        st.update(kw)
        self._save(st)
        return st

    # ---- running things (on the target) ----------------------------------------------------------------------------
    def _env(self) -> dict:
        """Every command (kubectl and helm alike) gets the RIC's own Helm state on the target, never root's, and the cluster."""
        env = dict(self.cfg.helm_env)
        if self.kubeconfig:
            env["KUBECONFIG"] = self.kubeconfig
        return env

    def runner(self) -> Runner:
        """A runner of commands on the current server: here, or over SSH with the agents' key (targets.py)."""
        return self.targets_of.runner(self.cur.info, self._env())

    def sh(self, cmd: str, timeout: int = 60) -> tuple[int, str]:
        """A short command whose output is the answer (a kubectl read), run on the server. Never shown in a job's log."""
        return self.runner().run(cmd, timeout)

    @property
    def fs(self) -> CommandFs:
        return CommandFs(self.sh)

    def target(self) -> str:
        return self.cur.name

    def targets(self) -> dict:
        ts = self.targets_of.listing()
        return {"targets": [t["name"] for t in ts], "selected": self.selected() if any(t["name"] == self.selected() for t in ts) else "host",
                "servers": [{k: t[k] for k in ("name", "address", "user", "port", "host", "connected", "reachable", "role") if k in t} for t in ts]}

    def select(self, name: str) -> None:
        self._target(name)
        if self.job:
            raise Busy("a job is running: the server cannot be changed now")
        (self.cfg.state_dir / "target").write_text(name)

    def pods(self) -> dict | None:
        rc, out = self.sh("kubectl get pods -A -o json", 90)
        if rc != 0:
            return None
        try:
            items = json.loads(out).get("items") or []
        except ValueError:
            return None
        self.snap = health.snapshot(items, self.cfg.namespaces)
        self.snap_at = self.clock()
        return self.snap

    FOREIGN_TTL_S = 30

    def _foreign(self) -> dict | None:
        """The pods of a RIC on the current server that this agent did not install (a hand-made one), or None. Read only, and looked at
        at most every 30 s, because the page polls the status: it is shown, never adopted, changed or removed."""
        t, now = self.cur, self.clock()
        if t.foreign and now - t.foreign[0] < self.FOREIGN_TTL_S:
            return t.foreign[1]
        snap = None
        rc, out = self.sh("kubectl get pods -A -o json", 90)
        if rc == 0:
            try:
                snap = health.snapshot(json.loads(out).get("items") or [], self.cfg.namespaces)
            except ValueError:
                snap = None
        t.foreign = (now, snap if snap and snap["total"] else None)
        return t.foreign[1]

    def node_ip(self) -> str:
        """The address the RIC on the current server is reached by: its first node's InternalIP (this server: TOSSI_RIC_EXTERNAL_IP first)."""
        if self.cur.info.get("host") and self.cfg.external_ip:
            return self.cfg.external_ip
        t = self.cur
        if t.ip and self.clock() - t.ip[0] < 60 and t.ip[1]:
            return t.ip[1]
        ip = ""
        rc, out = self.sh("kubectl get nodes -o json", 60)
        try:
            for n in json.loads(out).get("items") or []:
                ip = next((a["address"] for a in (n.get("status") or {}).get("addresses") or [] if a.get("type") == "InternalIP"), "")
                if ip:
                    break
        except ValueError:
            pass
        t.ip = (self.clock(), ip)
        return ip

    # ---- read: check, survey, status, registration ------------------------------------------------------------------
    def flavours(self) -> dict:
        c = self.cfg
        return {"flavours": [{"name": "m-release", "title": "Near-RT RIC, M release", "heavy": False,
                              "desc": "The O-RAN SC Near-RT RIC platform (ric-plt/ric-dep m-release; the N release reuses it) with its own Kong "
                                      f"(NodePorts {c.kong_http}/{c.kong_tls}, ingress class {c.ingress_class}) so that it can share a cluster with the SMO.",
                              "includes": list(RELEASES)}],
                "needs": {"cpu": c.need_cpu, "mem_gb": c.need_mem_gb, "pods": c.need_pods, "disk_gb": c.need_disk_gb, "k8s": "1.30",
                          "helm_min": "3.0.0", "helm_max": "4.0.0"},
                "ref": c.ref, "sha": c.sha, "ports": self._ports(), "ingress_class": c.ingress_class}

    def _ports(self) -> dict:
        c = self.cfg
        return {"kong_http": c.kong_http, "kong_tls": c.kong_tls, "o1_netconf": c.o1_netconf_port, "e2term_sctp": c.e2term_sctp_port}

    def check(self, install_k8s: bool = False) -> dict:
        """Every requirement of the current server, found against needed. Changes nothing."""
        return preflight.run_checks(self.cfg, self.sh, self.target(), owned=bool(self.state().get("installed")), plan_k8s=install_k8s,
                                    info=self.cur.info)

    def survey(self, name: str) -> dict:
        """Can the RIC go on this server, and what kind of server is it? Read-only: what the Deploy page shows beside each server.
        kind: ours (this agent installed a RIC there) | has-ric (a RIC, or a RIC's cluster objects, that are not ours: never taken over)
        | shared (a cluster that runs other things) | cluster (a cluster with nothing else on it) | empty (no Kubernetes: the deploy can
        install it) | has-parts (Kubernetes parts but no cluster that answers: the installer would purge them, so it never runs)
        | has-ran (the server runs the RAN: the RIC and the SMO never go on a RAN server; stronger than empty, cluster, shared and has-ric,
        weaker than unreachable, no-sudo and has-parts) | unreachable | no-sudo."""
        info = self.targets_of.find(name)
        out = {"name": name, "address": info.get("address", ""), "host": bool(info.get("host")), "t": self.clock()}
        with self.use(name):
            rc, text = self.sh("true", 25)
            if rc != 0:
                return {**out, "kind": "unreachable", "fits": False, "recommended": False, "blocks": [text.strip()[:200] or "no answer"], "fixes": [],
                        "warns": [], "summary": "The agent cannot reach this server over SSH.",
                        "fix": "Check that the server is on, and that the agents' SSH key is installed on it (NMS Servers page)."}
            st = self.state()
            owned = bool(st.get("installed"))
            rep = preflight.run_checks(self.cfg, self.sh, name, owned=owned, plan_k8s=True, quick=True, info=info)
            cl = rep.get("cluster") or {"exists": False}
            blocks = [p["text"] for p in rep["problems"] if p["level"] == "block"]
            fixes = [p["fix"] for p in rep["problems"] if p["level"] == "block" and p["fix"]]
            by = {c["name"]: c for c in rep["checks"]}
            parts = []
            if not cl["exists"]:
                probe = " ".join(f"command -v {b};" for b in self.cfg.k8s_leftovers) + " " + " ".join(f"test -e {f} && echo {f};" for f in self.cfg.k8s_folders)
                parts = [x.strip() for x in self.sh(probe, 20)[1].splitlines() if x.strip()]
            nosudo = bool(by.get("sudo without a password")) and not by["sudo without a password"]["ok"]
            foreign = not by.get("No RIC already on this cluster", {"ok": True})["ok"] or not by.get("No cluster role or webhook of another RIC", {"ok": True})["ok"]
            ran = rep.get("ran") or []                           # a RIC this agent installed stays "ours" (first branch): a RAN signal there is a warning only
            if owned and st.get("phase", "idle") != "idle":
                kind = "ours"
            elif nosudo:
                kind = "no-sudo"
            elif not cl["exists"] and parts:
                kind = "has-parts"
            elif ran:
                kind = "has-ran"
            elif cl["exists"]:
                kind = "has-ric" if foreign else "shared" if cl["shared"] else "cluster"
            else:
                kind = "empty"
            if kind == "has-parts":
                blocks.append("Kubernetes or container parts are here (" + ", ".join(parts[:5]) + ") but no cluster answers: the Kubernetes "
                              "installer would remove them, so the agent never runs it.")
                fixes.append("Give the agent that cluster's admin kubeconfig (it is looked for in /root/.kube/config, /etc/kubernetes/admin.conf, "
                             "RKE2 and K3s), or clean the server yourself.")
            fits = rep["verdict"] != "incompatible" and kind not in ("has-parts", "has-ric", "no-sudo")   # a RAN server fits, with a warning
            facts = {"kubernetes": by.get("Kubernetes", {}).get("found", ""), "cluster": cl,
                     "cpu": next((c["found"] for c in rep["checks"] if c["name"] in ("CPUs", "CPUs on this server")), ""),
                     "memory": next((c["found"] for c in rep["checks"] if c["name"] in ("Memory", "Memory on this server")), ""),
                     "phase": st.get("phase", "idle") if kind == "ours" else ""}
        summary = {"ours": f"The RIC this agent installed here ({st.get('phase')}).",
                   "has-ric": "A Near-RT RIC (or what is left of one) that this agent did not install: it is never taken over or removed.",
                   "shared": f"A cluster that already runs {cl.get('other_pods', 0)} other pods ({', '.join(cl.get('other_namespaces', [])[:4])}): the RIC "
                             "would share it, in namespaces and on ports of its own.",
                   "cluster": "A cluster with nothing else on it.",
                   "empty": "No Kubernetes: the deploy can install it here, if you ask it to (a server of its own).",
                   "has-parts": "Parts of Kubernetes without a working cluster.",
                   "has-ran": "This server runs the RAN (" + "; ".join(ran[:3]) + "): the RIC can go here too, sharing CPU and memory with it.",
                   "no-sudo": "The agents' user needs passwordless sudo here.",
                   "unreachable": "Not reachable."}[kind]
        return {**out, "kind": kind, "fits": fits, "recommended": fits and kind in ("empty", "cluster"), "blocks": blocks, "fixes": fixes,
                "warns": [p["text"] for p in rep["problems"] if p["level"] == "warn"], "summary": summary, "facts": facts}

    def survey_all(self, fresh: bool = False) -> dict:
        """Every server, looked at in parallel (each look is a few SSH commands); a look younger than a minute is reused."""
        cache = self.__dict__.setdefault("_surveys", {})
        names = [t["name"] for t in self.targets_of.listing()]
        out: dict[str, dict] = {}

        def one(n: str) -> None:
            c = cache.get(n)
            if c and not fresh and self.clock() - c["t"] < 60:
                out[n] = c
                return
            try:
                out[n] = cache[n] = self.survey(n)
            except Exception as e:  # noqa: BLE001 - one server's trouble is that server's answer, not the page's
                out[n] = {"name": n, "kind": "unreachable", "fits": False, "recommended": False, "blocks": [f"{type(e).__name__}: {e}"[:200]],
                          "fixes": [], "warns": [], "summary": "The look at this server failed.", "t": self.clock()}
        threads = [threading.Thread(target=one, args=(n,), daemon=True) for n in names]
        for t in threads:
            t.start()
        for t in threads:
            t.join(120)
        return {"servers": [out[n] for n in names if n in out], "selected": self.selected()}

    def cluster_id(self) -> dict:
        """Who the current server's cluster is: the SMO agent compares it with its own to choose between the in-cluster and the
        external A1 address."""
        t = self.cur
        if t.cluster and self.clock() - t.cluster[0] < 60:
            return t.cluster[1]
        rc, uid = self.sh("kubectl get ns kube-system -o jsonpath='{.metadata.uid}'", 20)
        rc2, server = self.sh("kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'", 20)
        v = {"cluster_uid": uid.strip().strip("'") if rc == 0 else "", "cluster_server": server.strip().strip("'") if rc2 == 0 else ""}
        t.cluster = (self.clock(), v)
        return v

    def _registration_here(self) -> dict | None:
        c, st, t = self.cfg, self.state(), self.cur
        phase = st.get("phase", "idle")
        if phase not in ("healthy", "degraded", "partial") or not st.get("installed"):
            return None
        ip = self.node_ip()
        return {"name": c.ric_name(t.name, bool(t.info.get("host"))), "target": t.name, "address": ip or "", "phase": phase,
                "available": phase == "healthy" or bool(st.get("a1_ok")), "release": c.ref, "sha": c.sha, **self.cluster_id(),
                "a1": {"in_cluster_url": f"http://{A1_SERVICE}.{c.namespaces[0]}:{A1_PORT}",
                       "external_url": f"http://{ip}:{c.kong_http}/a1mediator" if ip else "",
                       "adapter_class": ADAPTER_CLASS},
                "ports": self._ports()}

    def registration(self) -> dict:
        """What the SMO agent needs to put the RICs into the PMS configuration: one entry per server with a RIC of this agent's. A RIC
        that is not deployed is not registered."""
        out = []
        for t in self._servers_with_state():
            try:
                with self.use(t):
                    r = self._registration_here()
            except Exception:  # noqa: BLE001 - one server's trouble never hides the others
                r = None
            if r:
                out.append(r)
        return {"rics": out}

    def _servers_with_state(self) -> list[str]:
        names = []
        for t in self.targets_of.listing():
            f = (self.cfg.state_dir if t.get("host") else self.cfg.state_dir / "targets" / t["name"]) / "state.json"
            if f.exists():
                names.append(t["name"])
        return names

    def status(self) -> dict:
        st = self.state()
        phase = st.get("phase", "idle")
        t = self.cur
        out = {"target": t.name, "host": bool(t.info.get("host")), "address": t.info.get("address", ""), "phase": phase,
               "deployed": phase in ("healthy", "degraded"), "deploying": phase == "deploying" and st.get("reason") != "removing", "stopping": phase == "deploying" and st.get("reason") == "removing", "flavour": st.get("flavour"),
               "since": st.get("healthy_at") or st.get("since"), "cycle": st.get("cycle", 0), "max_cycles": self.cfg.max_cycles,
               "reason": st.get("reason", ""), "healthy_once": bool(st.get("healthy_once")), "attempts": st.get("attempts", [])[-6:],
               "namespaces": [], "problems": [], "accepted": bool(st.get("accepted")), "components": [], "release": self.cfg.ref, "sha": self.cfg.sha,
               "ports": self._ports(), "a1_ok": bool(st.get("a1_ok")), "smo_url": self.cfg.smo_url,
               "can_accept": phase in ("partial", "failing") and bool(st.get("installed")) and bool(st.get("problems") or st.get("verify_problem")),
               "registration": None, "foreign": False}
        if phase in ("deploying", "healthy", "partial", "degraded", "failing"):
            snap = self.snap if self.clock() - self.snap_at < 5 and self.snap else self.pods()
            if snap:
                out["namespaces"] = snap["namespaces"]
                out["components"] = self._components(snap)
                out["problems"] = self._problems(snap, st)
            if phase in ("partial", "degraded", "failing") and st.get("verify_problem"):
                out["problems"] = out["problems"] + [st["verify_problem"]]
            out["registration"] = self._registration_here()
        else:
            # nothing of this agent's is here, but a RIC that someone installed by hand may be: its pods are shown, read only
            f = self._foreign()
            if f:
                out.update(foreign=True, namespaces=f["namespaces"], components=self._components(f))
        return out

    def _components(self, snap: dict) -> list[dict]:
        by: dict = {}
        for n in snap["namespaces"]:
            for p in n["pods"]:
                c = by.setdefault((n["name"], diagnose.component_of(p["name"])),
                                  {"name": diagnose.component_of(p["name"]), "namespace": n["name"], "up": 0, "total": 0, "state": "running"})
                c["total"] += 1
                c["up"] += p["state"] in ("running", "completed")
                if p["state"] == "failed":
                    c["state"] = "failed"
                elif p["state"] == "pending" and c["state"] != "failed":
                    c["state"] = "starting"
        return sorted(by.values(), key=lambda c: (c["namespace"], c["name"]))

    def _problems(self, snap: dict, st: dict) -> list[dict]:
        known = {p["name"]: p for p in st.get("problems") or []}
        out = []
        for p in snap["failed"]:
            k = known.get(p["name"]) or {}
            ex = {key: k[key] for key in ("hint", "reinstall_helps", "image") if key in k} or diagnose.explain(p["why"])
            out.append({"name": p["name"], "why": p["why"], **ex})
        return out

    def _explain(self, snap: dict | None) -> list[dict]:
        """What each failed pod means: from its own events (the kubelet says if an image is not found)."""
        out = []
        prev = {x.get("name"): x for x in self.state().get("problems") or []}     # events are forgotten after an hour: keep the stronger words
        for p in (snap or {}).get("failed", [])[:12]:
            ns = next((n["name"] for n in snap["namespaces"] if p in n["pods"]), "")
            rc, ev = self.sh(f"kubectl get events -n {shlex.quote(ns)} --field-selector involvedObject.name={shlex.quote(p['name'])} -o json", 30)
            try:
                items = json.loads(ev).get("items") or []
            except ValueError:
                items = []
            cname = p["why"].split(":")[0].strip()
            bad = [e for e in items if e.get("reason", "Failed") in ("Failed", "BackOff")]
            mine = [e for e in bad if f"{{{cname}}}" in str((e.get("involvedObject") or {}).get("fieldPath", ""))]
            text = "\n".join(str(e.get("message", "")) for e in (mine or bad))
            ex = diagnose.explain(p["why"], text)
            old = prev.get(p["name"])
            if old and old.get("reinstall_helps") is False and ex["reinstall_helps"] and (not ex.get("image") or ex["image"] == old.get("image")):
                ex = {k: old[k] for k in ("hint", "reinstall_helps", "image") if k in old}
            out.append({"name": p["name"], "namespace": ns, "why": p["why"], **ex})
        return out

    # ---- write: deploy, reinstall, stop, accept ---------------------------------------------------------------------
    def _start(self, action: str, flavour: str, user: str, work) -> Job:
        user = "".join(ch for ch in str(user) if ch.isalnum() or ch in "._@-")[:40] or "admin"
        with self.lock:
            if self.job:
                raise Busy(f"{self.job.action} {self.job.flavour} on {self.job.target} is still running ({self.job.id})")
            lockf = open(self.cfg.state_dir / "lock", "a+")
            try:
                fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                lockf.close()
                raise Busy("another deploy is running") from None
            tname = self.target()
            job = Job(self.cfg.state_dir / "jobs", action, flavour, tname, user, self.runner())
            self.job = job
            self.jobs.insert(0, job)
            del self.jobs[40:]

        def go():
            ok = False
            self._tl.name = tname            # the job is about the server it was started for, whatever is selected meanwhile
            try:
                ok = work(job)
            except Exception as e:  # noqa: BLE001
                job.log(f"error: {type(e).__name__}: {e}")
                self._set(phase="failing", reason=f"the agent hit an error: {type(e).__name__}: {e}")
            try:
                self._repo_stop(job)          # whatever happened: the throwaway chart repository never outlives the job
            except Exception:  # noqa: BLE001
                pass
            job.finish(ok)
            with self.lock:
                self.job = None
            fcntl.flock(lockf, fcntl.LOCK_UN)
            lockf.close()
        threading.Thread(target=go, daemon=True, name=f"ric-{action}").start()
        return job

    def deploy(self, user: str = "admin", reinstall: bool = False, install_k8s: bool = False) -> Job:
        st = self.state()
        phase = st.get("phase", "idle")
        if phase in ("deploying", "healthy", "degraded") and not reinstall:
            raise Busy(f"a RIC is {'being deployed' if phase == 'deploying' else 'deployed'} on {self.target()}: reinstall or stop it first")
        if reinstall and not st.get("installed"):
            raise ValueError(f"this agent installed no RIC on {self.target()} (it never reinstalls one it did not install)")
        bad = self.cfg.problems()
        if bad:
            raise ValueError("not deployable: " + " ".join(bad))
        dirty = bool(st.get("installed")) and (reinstall or phase in ("failing", "partial"))
        work = lambda j: self._deploy(j, dirty, install_k8s)                                 # noqa: E731
        # a RIC of this agent's that is there is changed: under the platform's change lock (a first deploy needs none)
        return self._start("reinstall" if reinstall else "deploy", self.cfg.ref, user,
                           (lambda j: self._leased(j, "reinstall" if reinstall else "redeploy", work)) if dirty else work)

    def stop(self, user: str = "admin") -> Job:
        st = self.state()
        if st.get("phase", "idle") == "idle" or not st.get("installed"):
            raise ValueError(f"this agent installed no RIC on {self.target()} (it never removes one it did not install)")
        return self._start("stop", self.cfg.ref, user, lambda j: self._leased(j, "stop", self._stop))

    def _leased(self, job: Job, action: str, work) -> bool:
        """`work` changes a RIC of this agent's: under the TossiANAF master's lease on its namespaces (master.held), so no
        TossiANAF agent repairs it at the same time. Refused: said, nothing changed."""
        try:
            with master.held(self.cfg, self.target(), action, log=job.log):
                return work(job)
        except master.NotGranted as e:
            job.log(f"!! not started: the platform's change lock was not given ({e}). Try again when that repair is over.")
            return False

    def accept(self, user: str = "admin") -> dict:
        """The operator keeps a RIC that is up with problems as it is: it is watched, and no more is said about it."""
        st = self.state()
        if st.get("phase") not in ("partial", "failing") or not st.get("installed") or not (st.get("problems") or st.get("verify_problem")):
            raise ValueError("there is no RIC up with problems to keep")
        self._set(phase="degraded", accepted=True, accepted_by=user)
        return self.status()

    def would_remove(self) -> list[str]:
        c = self.cfg
        return [f"on {self.target()}: the Helm releases {c.release_prefix}-* and the namespaces {', '.join(c.namespaces)}",
                f"the RIC's persistent volumes ({PV_PREFIX}*), its IngressClass {c.ingress_class} and the folders {HOST_PV_DIRS} (only on a node of that cluster)",
                "nothing of the SMO or of anything else: other namespaces, volumes, the Kong CRDs and the class `kong` are never touched; nor Kubernetes"]

    def cancel(self, jid: str) -> Job | None:
        j = next((x for x in self.jobs if x.id == jid and x.state == "running"), None)
        if j:
            j.cancelled = True
            j.runner.cancel()
        return j

    # ---- the deploy (every command on the job's server) ------------------------------------------------------------
    def _run(self, job: Job, cmd: str, timeout: int = 600, cwd: str | None = None) -> tuple[int, str]:
        job.log(f"$ {cmd}")
        rc, out = job.runner.run(cmd, timeout, on_line=job.log, cwd=cwd)
        job.log(f"[exit {rc}]")
        return rc, out

    def _fail(self, job: Job, reason: str, problems: list | None = None) -> None:
        job.log(f"!! {reason}")
        self._set(phase="failing", reason=reason, problems=problems or [])

    def _log_checks(self, job: Job, rep: dict) -> None:
        for ck in rep["checks"]:
            job.log(f"  {'ok ' if ck['ok'] else 'NO '} {ck['name']}: needs {ck['need']}; found {ck['found']}")
        cl = rep.get("cluster") or {}
        if cl.get("exists"):
            job.log("  the RIC adds: " + "; ".join(cl.get("adds") or []))
            job.log("  it shares: " + (cl.get("shares") or ""))
            job.log("  it leaves alone: " + (cl.get("leaves") or ""))

    def _clone(self, job: Job, d: str, url: str, fallback: str, ref: str, sha: str, what: str) -> bool:
        q = shlex.quote
        ok, _ = self.sh(f"test \"$(git -C {q(d)} rev-parse HEAD 2>/dev/null)\" = {sha}", 20)
        if ok == 0:
            job.log(f"{what} is at {sha[:8]} already")
            return True
        cmd = (f"set -e; mkdir -p $(dirname {q(d)}); "
               f"test -d {q(d)}/.git || git clone -b {q(ref)} {q(url)} {q(d)} "
               f"|| {{ rm -rf {q(d)}; git clone -b {q(ref)} {q(fallback)} {q(d)}; }}; "
               f"git -C {q(d)} fetch origin {q(ref)}; git -C {q(d)} checkout -f {sha}")
        rc, out = self._run(job, cmd, 1200)
        if rc != 0:
            self._fail(job, f"{what} could not be fetched: {_last(out)}")
        return rc == 0

    def _fetch(self, job: Job) -> bool:
        c = self.cfg
        return self._clone(job, c.dep_dir, c.repo_url, c.repo_fallback, c.ref, c.sha, "ric-dep")

    def _patch(self, job: Job) -> bool:
        """The ingress templates of appmgr, e2mgr and a1mediator get their class and `strip-path`: the agent's own patch file is copied
        to the server and applied there, idempotently. The checkout upstream is never changed otherwise."""
        c = self.cfg
        dest = f"{c.remote_dir}/{PATCH_NAME}"
        self.fs.write(dest, c.patch_file.read_text())        # the agent's own file, from its package, to the target
        d, p = shlex.quote(c.dep_dir), shlex.quote(dest)
        if self.sh(f"git -C {d} apply --check {p}", 30)[0] == 0:
            rc, out = self._run(job, f"git -C {d} apply {p}", 60)
            if rc != 0:
                self._fail(job, f"the ingress patch could not be applied: {_last(out)}")
            return rc == 0
        if self.sh(f"git -C {d} apply --reverse --check {p}", 30)[0] == 0:
            job.log("the ingress patch is applied already")
            return True
        self._fail(job, "the ingress patch does not apply to this ric-dep checkout (is it the pinned commit?)")
        return False

    def _prerequisites(self, job: Job, rep: dict) -> bool:
        missing = [ck["name"] for ck in rep["checks"] if ck["fixable"] and ck["name"] in ("Helm", "git", "curl", "python3")]
        if not missing:
            job.log("nothing to install: Helm, git, curl and python3 are there")
            return True
        apt = [t for t in ("git", "curl", "python3") if t in missing]
        if apt:
            rc, out = self._run(job, f"sudo -n apt-get update -qq; sudo -n apt-get install -y {' '.join(apt)}", 900)
            if rc != 0:
                self._fail(job, f"the prerequisites could not be installed ({', '.join(apt)}): {_last(out)}")
                return False
        if "Helm" in missing:
            v = self.cfg.helm_version
            script = ("set -e; a=$(uname -m); case $a in x86_64) a=amd64;; aarch64) a=arm64;; esac; d=$(mktemp -d); "
                      f"curl -fsSL https://get.helm.sh/helm-v{v}-linux-$a.tar.gz -o $d/h.tgz; tar -xzf $d/h.tgz -C $d; "
                      "install -m 0755 $d/linux-$a/helm /usr/local/bin/helm; rm -rf $d")
            rc, out = self._run(job, f"sudo -n bash -c {shlex.quote(script)}", 600)
            if rc != 0:
                self._fail(job, f"Helm could not be installed: {_last(out)}")
                return False
        for t in [m for m in missing if m != "Helm"]:
            if self.sh(f"command -v {t}", 10)[0] != 0:
                self._fail(job, f"{t} is still missing after the install")
                return False
        if "Helm" in missing and self.sh("helm version --template='{{.Version}}'", 20)[0] != 0:
            self._fail(job, "Helm was installed but does not run")
            return False
        return True

    def _install_k8s(self, job: Job) -> bool:
        """Kubernetes on a server that has none, by it/dep's own tools/setup_k8s/scripts/setup_k8s.sh (fetched to the server at the pinned
        commit). That script asks "remove any existing cluster? (y/N)" and, answered y, purges kubeadm, kubelet, kubectl and containerd: so
        it runs only on a server where none of them exists, and only as root. ric-dep's bin/install_k8s_and_helm.sh (Kubernetes 1.28,
        it purges what it finds) is NEVER run."""
        c = self.cfg
        if self.sh("test \"$(id -u)\" = 0", 10)[0] != 0:
            self._fail(job, "Kubernetes can be installed only as root (the agents' user needs passwordless sudo on that server)")
            return False
        probe = " ".join(f"command -v {b};" for b in c.k8s_leftovers) + " " + " ".join(f"test -e {f} && echo {f};" for f in c.k8s_folders)
        rc, out = self.sh(probe, 20)
        found = [x.strip() for x in out.splitlines() if x.strip()]
        if found:
            self._fail(job, "This server already has Kubernetes or container components (" + ", ".join(found[:6]) + "). The install script "
                       "would remove them, so the agent will not run it. Give the agent that cluster's admin kubeconfig instead.")
            return False
        rc, ip = self.sh("ip -4 route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p' | head -1", 10)
        ip = ip.strip()
        if rc != 0 or not ip:
            self._fail(job, "this server's address could not be found (ip route get 1.1.1.1)")
            return False
        if not self._clone(job, c.itdep_dir, c.itdep_url, c.itdep_fallback, c.itdep_ref, c.itdep_sha, "it/dep (for its Kubernetes installer)"):
            return False
        work = f"{c.remote_dir}/k8s-work"
        self.sh(f"mkdir -p {shlex.quote(work)}", 20)
        script = f"{c.itdep_dir}/tools/setup_k8s/scripts/setup_k8s.sh"
        job.log(f"Kubernetes {c.k8s_version} on {ip}: swap is turned off for good, /etc/fstab and sysctl are edited, containerd, kubeadm and Calico are installed")
        rc, out = self._run(job, f"printf 'y\\n' | SUDO_USER=root bash {shlex.quote(script)} --ip-address {ip} --kube-version {c.k8s_version}",
                            c.k8s_timeout_s, cwd=work)
        if rc != 0:
            self._fail(job, f"Kubernetes could not be installed: {_last(out)}")
            return False
        self.kubeconfig = "/root/.kube/config"
        self._set(k8s_installed=True, kubeconfig=self.kubeconfig)
        job.runner = self.runner()            # the job's commands from now on reach the cluster that was just made
        if self.sh("kubectl get nodes", 60)[0] != 0:
            self._fail(job, "Kubernetes was installed but the cluster does not answer (kubectl get nodes)")
            return False
        kc = shlex.quote(c.kubelet_config)
        self._run(job, f"grep -q '^serializeImagePulls' {kc} || printf 'serializeImagePulls: false\\nmaxParallelImagePulls: {c.parallel_pulls}\\n' >> {kc}; "
                       "systemctl restart kubelet", 120)
        rc, _ = self._run(job, "kubectl wait --for=condition=Ready nodes --all --timeout=300s", 330)
        if rc != 0:
            self._fail(job, "Kubernetes was installed but its node did not become Ready within 5 minutes")
            return False
        job.log("Kubernetes is up. The agent does not remove it later: only the RIC.")
        return True

    # the chart repository `local`: bin/install builds every chart's ric-common dependency from it. It lives on the target, on its
    # loopback, for exactly as long as bin/install runs: ONE script starts it, runs the install and stops it in its trap (an error, a
    # cancel and a dropped SSH connection all end the script, and so the repository).
    @property
    def _repo_dir(self) -> str:
        return f"{self.cfg.remote_dir}/chartrepo"

    def _install_script(self, recipe_path: str) -> str:
        c, q = self.cfg, shlex.quote
        url = f"http://127.0.0.1:{c.chart_port}/charts"
        common = f"{c.dep_dir}/ric-common/Common-Template/helm/ric-common"
        helm_dirs = " ".join(q(v) for k, v in c.helm_env.items() if not k.endswith("_CONFIG"))
        return f"""set -u
repo={q(self._repo_dir)}; pidf="$repo/server.pid"
stop() {{ if [ -f "$pidf" ]; then kill "$(cat "$pidf")" 2>/dev/null; rm -f "$pidf"; fi; helm repo remove local >/dev/null 2>&1; true; }}
trap stop EXIT
trap 'exit 130' HUP INT TERM
if (exec 3<>/dev/tcp/127.0.0.1/{c.chart_port}) 2>/dev/null; then echo "port {c.chart_port} on 127.0.0.1 is in use on this server: the chart repository cannot start"; exit 3; fi
rm -rf "$repo"; mkdir -p "$repo/charts" {q(c.remote_dir)}/work {helm_dirs}
echo "(a throwaway chart repository on 127.0.0.1:{c.chart_port} of this server, stopped when the install ends)"
helm package -d "$repo/charts" {q(common)} || {{ echo "the ric-common chart could not be packaged"; exit 4; }}
helm repo index "$repo/charts" --url {url} || {{ echo "the chart repository's index could not be made"; exit 4; }}
( cd "$repo" && {c.chart_server_cmd.format(port=c.chart_port)} ) </dev/null >/dev/null 2>&1 &
echo $! > "$pidf"
up=; for i in $(seq 1 15); do if curl -s -m 3 -o /dev/null {url}/index.yaml; then up=1; break; fi; sleep 1; done
[ -n "$up" ] || {{ echo "the chart repository did not start"; exit 5; }}
helm repo remove local >/dev/null 2>&1
helm repo add local {url} || {{ echo "the chart repository could not be added"; exit 6; }}
helm search repo local/ric-common | grep -q ric-common || {{ echo "ric-common is not in the chart repository local"; exit 6; }}
# an earlier run's Job cannot be patched (immutable): the secret generator is made again by the install
kubectl delete job tiller-secret-generator -n ricinfra --ignore-not-found
cd {q(c.remote_dir)}/work && bash {q(c.dep_dir + '/bin/install')} -f {q(recipe_path)}
"""

    def _repo_stop(self, job: Job | None = None) -> None:
        """Belt and braces after a job: a repository whose script was cut off hard is stopped by its pid file."""
        pidf = shlex.quote(f"{self._repo_dir}/server.pid")
        rc, out = self.sh(f"if [ -f {pidf} ]; then kill \"$(cat {pidf})\" 2>/dev/null; rm -f {pidf}; helm repo remove local >/dev/null 2>&1; echo stopped; fi; true", 30)
        if job and "stopped" in (out or ""):
            job.log("the chart repository (left over) is stopped")

    def _run_install(self, job: Job, recipe_path: str) -> tuple[int, str]:
        rc, out = self._run(job, self._install_script(recipe_path), self.cfg.install_timeout_s)
        job.log("the chart repository is stopped")
        return rc, out

    def _deploy(self, job: Job, dirty: bool, install_k8s: bool = False) -> bool:
        c = self.cfg
        self._set(phase="deploying", flavour=c.ref, cycle=0, reason="", since=self.clock(), healthy_once=False, attempts=[],
                  by=job.user, problems=[], verify_problem=None, accepted=False, a1_ok=False)
        job.step(f"Check {self.target()}")
        rep = self.check(install_k8s)
        self._log_checks(job, rep)
        if rep["verdict"] == "incompatible":
            self._fail(job, "Cannot deploy: " + " ".join(p["text"] + (" " + p["fix"] if p.get("fix") else "") for p in rep["problems"] if p["level"] == "block"))
            return False
        if job.cancelled:
            return False
        if dirty:
            job.step("Clean up what an earlier deploy left")
            if not self._cleanup(job):
                self._fail(job, "the namespaces of the earlier RIC are still being deleted")
                return False
        job.step("Install the prerequisites")        # first: fetching needs git
        if not self._prerequisites(job, rep):
            return False
        if any(ck["name"] == "Kubernetes" and not ck["ok"] for ck in rep["checks"]):
            job.step("Install Kubernetes")
            if not self._install_k8s(job):
                return False
            job.step("Check the cluster again")
            rep = self.check()
            self._log_checks(job, rep)
            if rep["verdict"] == "incompatible":
                self._fail(job, "Cannot deploy: " + " ".join(p["text"] + (" " + p["fix"] if p.get("fix") else "") for p in rep["problems"] if p["level"] == "block"))
                return False
        job.step("Fetch ric-dep")
        if not self._fetch(job):
            return False
        job.step("Patch the ingress charts")
        if not self._patch(job):
            return False
        ip = self.node_ip()
        if not ip:
            self._fail(job, "the node's address could not be found (kubectl get nodes)")
            return False
        job.step("Write the recipe")
        path = recipe.write(self.fs, c, ip, f"{c.remote_dir}/recipe.yaml")
        job.log(f"{path} on {self.target()}: Kong on {c.kong_http}/{c.kong_tls}, ingress class {c.ingress_class}, Kong Manager inside the cluster")
        self._set(installed=True)          # from here on this agent owns what is in the RIC's namespaces there, and only then may it clean up
        info: list[dict] = []
        reason = ""
        for n in range(1, c.max_cycles + 1):
            self._set(cycle=n)
            job.step(f"Install the RIC (attempt {n} of {c.max_cycles})")
            at = {"n": n, "started": self.clock(), "result": "", "reason": ""}
            rc, out = self._run_install(job, path)
            if job.cancelled:
                return False
            done_at = self.clock()           # only now does the clock of the pods start, whatever the script's exit code said
            reason, info = "", []
            snap = self.pods()
            if rc != 0:
                job.log(f"!! the install script exited with an error: {_last(out)}")
                job.log(f"The deployment is over; the pods decide now: they get {c.fail_grace_s // 60} min to come out of any error state.")
            if rc != 0 and (snap is None or snap["total"] == 0):
                reason = f"the install script exited with an error and nothing was deployed: {_last(out)}"
            else:
                job.step(f"Wait for the pods (attempt {n})")
                verdict, reason = self._converge(job, done_at)
                if verdict == "cancelled":
                    return False
                if verdict == "up":
                    job.step(f"Check that the RIC answers (attempt {n})")
                    ok, reason = self._verify(job)
                    if job.cancelled:
                        return False
                    if ok:
                        at.update(result="healthy", ended=self.clock())
                        self._set(phase="healthy", reason="", healthy_once=True, healthy_at=self.clock(), a1_ok=True, verify_problem=None,
                                  problems=[], attempts=self.state()["attempts"] + [at])
                        job.log("The RIC is up: every pod is running and Kong answers for appmgr, the A1 mediator and e2mgr.")
                        self._tell_master(True, job, "ric-deployed", f"the Near-RT RIC ({self.cfg.ref}) is up on {self.target()}")
                        return True
            at.update(result="failed", reason=reason, ended=self.clock())
            self._set(attempts=self.state()["attempts"] + [at])
            job.log(f"!! attempt {n} failed: {reason}")
            self._evidence(job)
            info = self._explain(self.snap)
            if info and not any(x["reinstall_helps"] for x in info):
                job.log("!! every pod still failing has a cause a reinstall cannot fix (see above): no second attempt, it would change nothing")
                return self._conclude(job, f"every pod still failing has a cause a reinstall cannot fix: {reason}", info)
            if n < c.max_cycles:
                job.step(f"Clean up (uninstall) before attempt {n + 1}")
                if not self._cleanup(job):
                    return self._conclude(job, f"the earlier attempt could not be cleaned up: {reason}", info)
        return self._conclude(job, f"the RIC did not come up after {c.max_cycles} attempts. Last: {reason}", info)

    def _pull_fix(self, job: Job, snap: dict, tried: set) -> bool:
        """Pods that cannot pull their image (as the SMO agent does, Q130): placeholder Docker Hub credentials in the RIC's
        pull secrets are emptied (the pull goes anonymous) and those pods restarted to pull now. Once per pod owner; a
        real login and other namespaces are never touched. -> something was done (the wait starts over)."""
        bad = []
        for n in snap["namespaces"]:
            for p in n["pods"]:
                owner = (n["name"], re.sub(r"(-[a-z0-9]{8,10})?-[a-z0-9]{5}$", "", p["name"]))
                if any(r in (p.get("why") or "") for r in PULL_FAIL) and owner not in tried:
                    bad.append((n["name"], p["name"], owner))
        if not bad:
            return False
        tried.update(o for _, _, o in bad)
        rc, out = self.sh("kubectl get secret -A -o json", 60)
        try:
            secrets = json.loads(out).get("items") or [] if rc == 0 else []
        except ValueError:
            secrets = []
        for sec in secrets:
            md, typ = sec.get("metadata") or {}, sec.get("type", "")
            if md.get("namespace") not in self.cfg.namespaces or typ not in ("kubernetes.io/dockercfg", "kubernetes.io/dockerconfigjson"):
                continue
            key = ".dockercfg" if typ == "kubernetes.io/dockercfg" else ".dockerconfigjson"
            try:
                doc = json.loads(base64.b64decode((sec.get("data") or {}).get(key, "")) or b"{}")
            except ValueError:
                continue
            auths = doc.get("auths", doc) if isinstance(doc, dict) else {}

            def user(v):
                try:
                    return base64.b64decode(v.get("auth", "")).decode().split(":")[0] if v.get("auth") else v.get("username", "")
                except ValueError:
                    return ""
            if any(h in HUB_HOSTS and user(v) in PLACEHOLDER_USERS for h, v in auths.items() if isinstance(v, dict)):
                empty = base64.b64encode(b"{}" if key == ".dockercfg" else b'{"auths":{}}').decode()
                job.log(f"== {md['namespace']}/{md['name']}: placeholder Docker Hub credentials (Docker Hub refuses the pull with 401): "
                        "emptied, the pull goes anonymous")
                self.sh(f"kubectl -n {shlex.quote(md['namespace'])} patch secret {shlex.quote(md['name'])} --type merge "
                        f"-p {shlex.quote(json.dumps({'data': {key: empty}}))}", 30)
        for ns, name, _ in bad:
            job.log(f"== {ns}/{name} could not pull its image: restarted to pull again now")
            self.sh(f"kubectl -n {shlex.quote(ns)} delete pod {shlex.quote(name)} --wait=false", 30)
        return True

    def _converge(self, job: Job, started: float) -> tuple[str, str]:
        c = self.cfg
        settle = health.Settle(started, c.settle_samples, c.fail_grace_s, c.converge_s)
        tried: set = set()
        while True:
            if job.cancelled:
                return "cancelled", ""
            snap = self.pods()
            if snap is None:
                job.log("!! the pods could not be read (kubectl); trying again")
            elif self._pull_fix(job, snap, tried):
                settle = health.Settle(self.clock(), c.settle_samples, c.fail_grace_s, c.converge_s)   # their time starts again
            else:
                up = sum(1 for n in snap["namespaces"] for p in n["pods"] if p["state"] in ("running", "completed"))
                job.log(f"pods: {up} of {snap['total']} up, {len(snap['failed'])} failed, {len(snap['pending'])} starting")
                v, why = settle.look(snap, self.clock())
                if v != "wait":
                    return v, why
            self.sleep(c.poll_s)

    # ---- the RIC answers (beyond "the pods are up"): asked from the server itself, on its node's address ---------------
    def _probe(self, base: str) -> list[dict]:
        out = []
        for what, path, is_list in PROBES:
            rc, body = self.sh(f"curl -s -m 8 -w '\\n%{{http_code}}' {shlex.quote(base + path)}", 20)
            lines = (body or "").rstrip("\n").split("\n")
            code = lines[-1].strip() if rc == 0 and lines else "no answer"
            text = "\n".join(lines[:-1])
            ok = code == "200"
            if ok and is_list:
                try:
                    ok = isinstance(json.loads(text), list)
                except ValueError:
                    ok = False
            out.append({"what": what, "path": path, "code": code, "ok": ok})
        return out

    def e2_nodes(self) -> dict:
        """The E2 nodes the RIC's E2 Manager knows, asked through Kong on the RIC's node (e2.nodes)."""
        ip = self.node_ip()
        if not ip:
            return {"ok": False, "why": "no Near-RT RIC on the selected server (its node address is unknown)", "nodes": []}
        rc, body = self.sh(f"curl -s -m 8 -w '\\n%{{http_code}}' http://{ip}:{self.cfg.kong_http}/e2mgr/v1/nodeb/states", 20)
        lines = (body or "").rstrip("\n").split("\n")
        code = lines[-1].strip() if rc == 0 and lines else "no answer"
        if code != "200":
            return {"ok": False, "why": f"the E2 Manager answered {code} (through Kong on {ip}:{self.cfg.kong_http})", "nodes": []}
        try:
            return {"ok": True, "nodes": e2.nodes("\n".join(lines[:-1]))}
        except ValueError as x:
            return {"ok": False, "why": str(x), "nodes": []}

    def _a1_ok(self) -> bool:
        ip = self.node_ip()
        if not ip:
            return False
        what, path, _ = PROBES[1]
        rc, body = self.sh(f"curl -s -m 8 -o /dev/null -w '%{{http_code}}' http://{ip}:{self.cfg.kong_http}{path}", 20)
        return rc == 0 and body.strip() == "200"

    def _verify(self, job: Job) -> tuple[bool, str]:
        """-> (ok, reason). Kong syncs its routes late: the checks are repeated for `verify_s`."""
        c = self.cfg
        base = f"http://{self.node_ip()}:{c.kong_http}"
        looks = max(1, c.verify_s // max(1, c.verify_poll_s))
        res: list[dict] = []
        for i in range(looks):
            res = self._probe(base)
            bad = [r for r in res if not r["ok"]]
            if not bad:
                job.log("Kong answers: " + ", ".join(f"{r['what']} {r['code']}" for r in res))
                return True, ""
            job.log(f"look {i + 1} of {looks}: " + ", ".join(f"{r['what']} {r['code']}" for r in bad))
            if job.cancelled:
                return False, "cancelled"
            if i < looks - 1:
                self.sleep(c.verify_poll_s)
        bad = [r for r in res if not r["ok"]]
        no_route = [r for r in bad if r["code"] == "404"]
        if no_route:
            why = ("the pods are up but Kong has no route for " + ", ".join(r["path"] for r in no_route)
                   + f" (404 on {base}): is the ingress class {c.ingress_class} served by a controller, and are the ingresses patched?")
        else:
            why = "the pods are up but the RIC does not answer through Kong on " + base + ": " + ", ".join(f"{r['what']} {r['code']}" for r in bad)
        self._set(verify_problem={"name": "RIC routes", "namespace": c.namespaces[0], "why": why, "hint": "Kong does not route to the RIC's services.",
                                  "reinstall_helps": True})
        return False, why

    def _evidence(self, job: Job) -> None:
        """What the failed pods say, kept in the log BEFORE the clean-up wipes them."""
        snap = self.snap or {"failed": [], "pending": []}
        for p in (snap["failed"] or snap["pending"])[:5]:
            ns = next((n["name"] for n in snap["namespaces"] if p in n["pods"]), "")
            job.log(f"-- evidence: {ns}/{p['name']} ({p['why'] or 'not ready'})")
            self._run(job, f"kubectl -n {shlex.quote(ns)} describe pod {shlex.quote(p['name'])} | tail -n 25", 60)
            self._run(job, f"kubectl -n {shlex.quote(ns)} logs {shlex.quote(p['name'])} --all-containers --tail=20 2>&1 | tail -n 40", 60)

    def _conclude(self, job: Job, reason: str, info: list[dict]) -> bool:
        snap = self.snap or self.pods() or {"total": 0, "namespaces": []}
        up = sum(1 for n in snap["namespaces"] for p in n["pods"] if p["state"] in ("running", "completed"))
        total = snap["total"]
        self._set(a1_ok=self._a1_ok() if total else False)
        if total and 100 * up >= self.cfg.partial_min_up_pct * total:
            job.log(f"The RIC is up with problems: {up} of {total} pods are up. Keep it as it is, or reinstall.")
            self._set(phase="partial", reason=reason, problems=info, accepted=False)
            return True
        self._fail(job, reason, info)
        return False

    # ---- clean-up (on the job's server) ------------------------------------------------------------------------------
    def _cleanup(self, job: Job) -> bool:
        """Only what this agent's install made: the RIC's Helm releases and namespaces, its volumes, its IngressClass. Never
        `kubectl delete pv --all`, never another namespace, never the Kong CRDs, never the SMO's IngressClass `kong`, never Kubernetes."""
        c = self.cfg
        for comp in RELEASES:
            self._run(job, f"helm delete -n {c.namespaces[0]} {c.release_prefix}-{comp}", 300)
        self._run(job, f"kubectl delete cm -n {c.namespaces[0]} ricplt-recipe --ignore-not-found", 60)
        self._run(job, "kubectl delete ns " + " ".join(reversed(c.namespaces)) + " --ignore-not-found --wait=false", 120)
        if not self._gone(job):
            return False
        rc, out = self.sh("kubectl get pv -o json", 60)
        try:
            pvs = json.loads(out).get("items") or []
        except ValueError:
            pvs = []
        mine = [p["metadata"]["name"] for p in pvs
                if p["metadata"]["name"].startswith(PV_PREFIX) or ((p.get("spec") or {}).get("claimRef") or {}).get("namespace") in c.namespaces]
        for n in mine:
            self._run(job, f"kubectl delete pv {shlex.quote(n)} --wait=false", 120)
        if c.ingress_class != "kong":
            self._run(job, f"kubectl delete ingressclass {shlex.quote(c.ingress_class)} --ignore-not-found", 60)
        if self._is_cluster_node():
            self._run(job, f"sudo -n bash -c {shlex.quote('rm -rf ' + HOST_PV_DIRS)}", 120)      # the glob is expanded by the privileged shell
        else:
            job.log("!! this server is not a node of the cluster: its /mnt folders are not touched (the RIC's volume folders are on the cluster's own nodes)")
        return True

    def _is_cluster_node(self) -> bool:
        """Is the job's server one of its cluster's nodes? Only then are its /mnt/pv-ricplt-* folders the RIC's."""
        rc, out = self.sh("kubectl get nodes -o json", 60)
        try:
            nodes = json.loads(out).get("items") or []
        except ValueError:
            return False
        rc, mine = self.sh("hostname -I; hostname", 10)
        local = set(mine.split())
        return any(a.get("address") in local for n in nodes for a in (n.get("status") or {}).get("addresses") or [])

    def _gone(self, job: Job) -> bool:
        end = self.clock() + self.cfg.gone_s
        names = " ".join(self.cfg.namespaces)
        while True:
            rc, out = self.sh(f"kubectl get ns {names} --no-headers 2>/dev/null | wc -l", 30)
            if rc == 0 and out.strip() == "0":
                job.log("the namespaces of the RIC are gone")
                return True
            if self.clock() >= end:
                job.log(f"!! still being deleted after {self.cfg.gone_s // 60} min: {out.strip()} namespace(s)")
                return False
            if job.cancelled:
                return False
            self.sleep(min(10, self.cfg.poll_s))

    def _stop(self, job: Job) -> bool:
        job.step(f"Remove the RIC from {self.target()}")
        self._set(phase="deploying", reason="removing")
        ok = self._cleanup(job)
        if ok:
            self._set(phase="idle", reason="", flavour=None, cycle=0, healthy_once=False, attempts=[], since=None, installed=False,
                      problems=[], verify_problem=None, accepted=False, a1_ok=False)
            self._tell_master(False, job, "ric-removed", f"the Near-RT RIC was removed from {self.target()}")
        else:
            self._set(phase="failing", reason="the namespaces of the RIC are still being deleted")
        return ok

    def _tell_master(self, on: bool, job: Job | None = None, kind: str = "", detail: str = "") -> None:
        """The TossiANAF master learns that this server has (or no longer has) a RIC of this agent's, and with a kind, the
        deploy's context for its activity feed (master.py). Never stops anything; said in the job's log when it cannot."""
        name = self.target()
        self._announced[name] = self.clock()
        try:
            said = self._ops_follow()
        except Exception as e:  # noqa: BLE001 - said, never a stop
            said = f"the RIC ops agent was not started or stopped: {type(e).__name__}"
        if said and job:
            job.log(said)
        if not self.cfg.master_url:
            return                               # no master (a lab, a test): nothing to tell
        why = master.announce(self.cfg, name, on)
        if kind:
            st = self.state()
            master.context(self.cfg, name, kind, detail, {"release": self.cfg.ref, "sha": str(self.cfg.sha)[:8],
                                                          "phase": st.get("phase")})
        if why and job:
            job.log(f"(the TossiANAF master was not told: {why}. The agent tells it again within {master.ANNOUNCE_S // 60} min.)")

    # ---- watching (after the first success: never repairing) ------------------------------------------------------
    def watch_once(self) -> str:
        """One look at the current server's healthy, partial or degraded RIC. -> the phase now. Never starts a clean-up."""
        st = self.state()
        concluded = st.get("phase") == "failing" and st.get("installed") and str(st.get("reason", "")).startswith(
            ("the RIC did not come up after", "every pod still failing"))
        if (st.get("phase") not in ("healthy", "degraded", "partial") and not (st.get("phase") == "failing" and concluded)) or self.job:
            return st.get("phase", "idle")
        snap = self.pods()
        if snap is None:
            return st["phase"]
        a1 = self._a1_ok()
        if a1 != bool(st.get("a1_ok")):
            self._set(a1_ok=a1)
        ok_now = health.healthy(snap) and a1
        if st["phase"] == "failing":
            up = sum(1 for n in snap["namespaces"] for p in n["pods"] if p["state"] in ("running", "completed"))
            if ok_now:
                self._set(phase="healthy", reason="", healthy_once=True, healthy_at=self.clock(), problems=[], verify_problem=None)
                return "healthy"
            if snap["total"] and 100 * up >= self.cfg.partial_min_up_pct * snap["total"]:
                self._set(phase="partial", reason=st.get("reason", ""), problems=self._explain(snap), accepted=False)
                return "partial"
            return "failing"
        prob = self._explain(snap) if snap["failed"] else []
        if st["phase"] in ("partial", "degraded") and prob != st.get("problems"):
            self._set(problems=prob)
        if ok_now:
            self.bad_looks = 0
            if st["phase"] != "healthy":
                self._set(phase="healthy", reason="", verify_problem=None)
            return "healthy"
        self.bad_looks += 1
        if self.bad_looks >= 3 and st["phase"] != "partial":
            why = "; ".join(f"{p['name']} ({p['why']})" for p in snap["failed"][:6]) or \
                  (f"{len(snap['pending'])} pod(s) are not ready: {', '.join(p['name'] for p in snap['pending'][:4])}" if snap["pending"]
                   else "the A1 mediator does not answer through Kong")
            self._set(phase="degraded", reason=why)
            return "degraded"
        return st["phase"]

    # Route distribution (the RIC's RMR bus): the Routing Manager pushes each part its routing table. A part that started
    # before the Routing Manager (or across its restart) never takes the new table: the Routing Manager logs "Updating
    # Routes to Endpoint: <part>:<port> failed" over and over, and the part keeps its old routes (live 2026-11-27: the
    # Subscription Manager could not reach E2 Termination, every xApp KPM subscription timed out at the gNB). A restart of
    # that part makes it ask for the routes again.
    ROUTE_FAILS = 3                # failed pushes to one part within the window before it is restarted
    ROUTE_WINDOW = "5m"
    ROUTE_EVERY_S = 600            # one restart of a part per 10 minutes at most (never a loop)

    def _route_repair(self, log=None) -> list[str]:
        """The parts the Routing Manager cannot push routes to: restarted (once per ROUTE_EVERY_S). -> the restarted ones."""
        st = self.state()
        if not st.get("installed") or st.get("phase") not in ("healthy", "degraded") or self.job:
            return []
        rc, out = self.sh(f"kubectl logs -n {self.cfg.namespaces[0]} deploy/deployment-ricplt-rtmgr --since={self.ROUTE_WINDOW} 2>/dev/null", 60)
        if rc != 0:
            return []
        fails: dict[str, int] = {}
        for m in re.finditer(r"Updating Routes to Endpoint: (service-ricplt-([a-z0-9]+)-rmr[a-z0-9-]*)\.[a-z0-9-]+:\d+ failed", out or ""):
            fails[m.group(2)] = fails.get(m.group(2), 0) + 1
        done = dict(st.get("route_repairs") or {})
        restarted = []
        for part, n in sorted(fails.items()):
            if n < self.ROUTE_FAILS or self.clock() - float(done.get(part, 0)) < self.ROUTE_EVERY_S:
                continue
            dep = f"deployment-ricplt-{part}"
            rc2, _ = self.sh(f"kubectl rollout restart deployment/{dep} -n {self.cfg.namespaces[0]}", 60)
            if rc2 == 0:
                done[part] = self.clock()
                restarted.append(dep)
                msg = f"{dep} restarted: the Routing Manager could not push it its routes {n} times in {self.ROUTE_WINDOW} (it asks again on start)"
                (log or (lambda s: None))(msg)
                self._tell_master(True, None, "ric-route-repair", msg)
        if restarted:
            self._set(route_repairs=done)
        return restarted

    # live 2026-11-30: E2 Termination announces itself to the E2 Manager once, at start; that announcement was lost (the
    # E2 Manager was not ready), so the E2 Manager knew no E2T ("E2TInstance not found") and dropped every gNB's E2
    # Setup: the gNB reached E2T, no E2 node was ever CONNECTED. A restart makes E2T announce itself again.
    E2T_GRACE_S = 120              # E2T runs but is unknown to the E2 Manager this long before it is restarted
    E2T_EVERY_S = 600              # one restart per 10 minutes at most (never a loop)

    def _e2t_repair(self, log=None) -> list[str]:
        """E2 Termination running but unknown to the E2 Manager (its e2t/list empty) for E2T_GRACE_S: restarted.
        -> the restarted deployments."""
        st = self.state()
        if not st.get("installed") or st.get("phase") not in ("healthy", "degraded") or self.job:
            return []
        ns = self.cfg.namespaces[0]
        ip = self.node_ip()
        if not ip:
            return []
        rc, body = self.sh(f"curl -s -m 8 -w '\\n%{{http_code}}' http://{ip}:{self.cfg.kong_http}/e2mgr/v1/e2t/list", 20)
        lines = (body or "").rstrip("\n").split("\n")
        if rc != 0 or not lines or lines[-1].strip() != "200":
            return []                                  # no answer: nothing known, nothing done
        try:
            known = json.loads("\n".join(lines[:-1]) or "null")
        except ValueError:
            return []
        rc, out = self.sh(f"kubectl get deploy -n {ns} -o name 2>/dev/null | grep e2term", 30)
        deps = [x.strip().split("/")[-1] for x in (out or "").splitlines() if x.strip()]
        if not isinstance(known, list) or known or not deps:
            if st.get("e2t_unknown_since") is not None:
                self._set(e2t_unknown_since=None)
            return []
        now = self.clock()
        since = st.get("e2t_unknown_since")
        if since is None:
            self._set(e2t_unknown_since=now)
            return []
        last = (st.get("e2t_repairs") or {}).get("e2term")
        if now - float(since) < self.E2T_GRACE_S or (last is not None and now - float(last) < self.E2T_EVERY_S):
            return []
        restarted = []
        for dep in deps:
            rc2, _ = self.sh(f"kubectl rollout restart deployment/{dep} -n {ns}", 60)
            if rc2 == 0:
                restarted.append(dep)
        if restarted:
            msg = (", ".join(restarted) + f" restarted: E2 Termination ran but the E2 Manager did not know it for "
                   f"{int(now - float(since))} s, so every gNB's E2 Setup was dropped (it announces itself on start)")
            (log or (lambda s: None))(msg)
            self._tell_master(True, None, "ric-e2t-repair", msg)
            self._set(e2t_repairs={"e2term": now}, e2t_unknown_since=None)
        return restarted

    def watch_all(self) -> None:
        """One look at every server that has a RIC of this agent's (each with its own state)."""
        if self.clock() - getattr(self, "_introduced_at", 0.0) >= master.INTRODUCE_S:
            self._introduced_at = self.clock()                 # this agent in the registry, through the master (MDO)
            master.introduce(self.cfg)
        for name in self._servers_with_state():
            try:
                with self.use(name):
                    self.watch_once()
                    if not self.cfg.ops_unit:          # no RIC ops agent installed: the repairs run here, as before
                        self._a1_repair()
                        self._route_repair()
                        self._e2t_repair()
                    if self.clock() - self._announced.get(name, 0) >= master.ANNOUNCE_S:
                        st = self.state()          # said again: a master that was down or restarted still learns it
                        self._tell_master(bool(st.get("installed")) and st.get("phase") != "idle")
            except Exception:  # noqa: BLE001 - one server's trouble never stops the others
                pass

    # ---- xApps on a RIC of this agent's (xapps.py) --------------------------------------------------------------------
    def xapps(self) -> dict:
        """The catalog's xApps and which of them run on the selected server's RIC."""
        st = self.state()
        if not st.get("installed") or st.get("phase") == "idle":
            return {"ok": False, "why": f"no Near-RT RIC of this agent on {self.target()}: deploy it first",
                    "xapps": [self._xapp_view(x, [], []) for x in self._all_xapps()]}
        rc, rel = self.sh(f"helm list -n {xapps.NAMESPACE} -o json", 30)
        rp, pods = self.sh(f"kubectl get pods -n {xapps.NAMESPACE} -o json", 30)
        try:
            releases = json.loads(rel) if rc == 0 and rel.strip() else []
            items = json.loads(pods).get("items", []) if rp == 0 and pods.strip() else []
        except ValueError:
            return {"ok": False, "why": "the RIC's Helm or Kubernetes answered something unreadable", "xapps": []}
        return {"ok": True, "xapps": [self._xapp_view(x, releases, items) for x in self._all_xapps()]}

    def xapp_install(self, name: str, user: str = "admin") -> Job:
        x = self._xapp(name)
        return self._start("xapp-install", name, user, lambda j: self._xapp_job(j, lambda: self._xapp_install(j, x)))

    def xapp_remove(self, name: str, user: str = "admin") -> Job:
        x = self._xapp(name)
        q = shlex.quote
        return self._start("xapp-remove", name, user, lambda j: self._xapp_job(
            j, lambda: self._run(j, f"helm uninstall {q(x['name'])} -n {xapps.NAMESPACE} --ignore-not-found --wait --timeout 5m", 400)[0] == 0))

    # -- A1 policies and xApp settings, changed by hand (the NMS's RIC page; no TOSSI Agents needed) ------------------------
    def _a1(self, method: str, path: str, value=None) -> tuple[str, str]:
        """One call to the RIC's A1 mediator through Kong. -> (HTTP code or "no answer", body)."""
        ip = self.node_ip()
        if not ip:
            raise ValueError(f"no Near-RT RIC on {self.target()} (its node address is unknown)")
        url = shlex.quote(f"http://{ip}:{self.cfg.kong_http}/a1mediator/A1-P/v2{path}")
        data = f"-H 'Content-Type: application/json' -d {shlex.quote(json.dumps(value))} " if value is not None else ""
        rc, out = self.sh(f"curl -s -m 10 -X {method} {data}-w '\\n%{{http_code}}' {url}", 25)
        lines = (out or "").rstrip("\n").split("\n")
        if rc != 0 or not lines or not lines[-1].strip().isdigit():
            return "no answer", ""
        return lines[-1].strip(), "\n".join(lines[:-1])

    def a1_policies(self) -> dict:
        """Every A1 policy type of the RIC (name, schema) and each type's policies with their values."""
        code, body = self._a1("GET", "/policytypes")
        if code != "200":
            return {"ok": False, "why": f"the A1 mediator answered {code}", "types": []}
        try:
            ids = json.loads(body or "[]")
        except ValueError:
            return {"ok": False, "why": "the A1 mediator's policy types are not JSON", "types": []}
        types = []
        for t in ids if isinstance(ids, list) else []:
            row = {"id": t, "name": "", "description": "", "schema": {}, "policies": []}
            c, b = self._a1("GET", f"/policytypes/{a1.type_id(t)}")
            if c == "200":
                try:
                    d = json.loads(b)
                    row.update(name=d.get("name", ""), description=d.get("description", ""), schema=d.get("create_schema") or {})
                except ValueError:
                    pass
            c, b = self._a1("GET", f"/policytypes/{a1.type_id(t)}/policies")
            try:
                pids = json.loads(b) if c == "200" else []
            except ValueError:
                pids = []
            for pid in pids if isinstance(pids, list) else []:
                c2, b2 = self._a1("GET", f"/policytypes/{a1.type_id(t)}/policies/{a1.policy_id(pid)}")
                try:
                    val = json.loads(b2) if c2 == "200" else None
                except ValueError:
                    val = None
                c3, b3 = self._a1("GET", f"/policytypes/{a1.type_id(t)}/policies/{a1.policy_id(pid)}/status")
                try:
                    status = json.loads(b3) if c3 == "200" else None
                except ValueError:
                    status = None
                row["policies"].append({"id": pid, "value": val, "status": status})
            types.append(row)
        return {"ok": True, "types": types}

    def a1_put(self, type_id, pid, value, user: str = "admin") -> dict:
        """Create or change one A1 policy (its value checked against the type's schema first)."""
        t, p = a1.type_id(type_id), a1.policy_id(pid)
        c, b = self._a1("GET", f"/policytypes/{t}")
        if c != "200":
            return {"ok": False, "why": f"the RIC has no A1 policy type {t} (the A1 mediator answered {c})"}
        try:
            schema = json.loads(b).get("create_schema") or {}
        except ValueError:
            schema = {}
        bad = a1.check_value(value, schema)
        if bad:
            return {"ok": False, "why": "; ".join(bad)}
        code, body = self._a1("PUT", f"/policytypes/{t}/policies/{p}", value)
        ok = code in ("200", "201", "202", "204")
        self._tell_master(True, None, "a1-policy-set", f"{user} set A1 policy {p} of type {t}" + ("" if ok else f": answer {code}"))
        return {"ok": ok, "code": code, "why": "" if ok else (body.strip()[:300] or f"the A1 mediator answered {code}")}

    def a1_delete(self, type_id, pid, user: str = "admin") -> dict:
        t, p = a1.type_id(type_id), a1.policy_id(pid)
        code, body = self._a1("DELETE", f"/policytypes/{t}/policies/{p}")
        ok = code in ("200", "202", "204")
        self._tell_master(True, None, "a1-policy-delete", f"{user} deleted A1 policy {p} of type {t}" + ("" if ok else f": answer {code}"))
        return {"ok": ok, "code": code, "why": "" if ok else (body.strip()[:300] or f"the A1 mediator answered {code}")}

    def _controls(self, name: str) -> dict:
        rc, out = self.sh(f"helm get values {shlex.quote(name)} -n {xapps.NAMESPACE} -a -o json", 30)
        if rc != 0:
            raise ValueError(f"{name} is not installed on {self.target()}")
        try:
            return (json.loads(out or "{}") or {}).get("controls") or {}
        except ValueError:
            raise ValueError(f"Helm answered something unreadable for {name}") from None

    def xapp_config(self, name: str) -> dict:
        """The settings (`controls`) an installed xApp runs with."""
        self._xapp(name)
        return {"ok": True, "xapp": name, "controls": self._controls(name)}

    def xapp_config_set(self, name: str, controls, user: str = "admin") -> Job:
        """Change some of an xApp's settings: a Helm upgrade with the other values kept (the xApp restarts with them)."""
        x = self._xapp(name)
        bad = a1.check_controls(controls, self._controls(name))
        if bad:
            raise ValueError("; ".join(bad))
        q = shlex.quote

        def work(job: Job) -> bool:
            d = f"{self.cfg.remote_dir}/xapps/{x['chart']}"
            job.step(f"write the {x['name']} chart on {self.target()}")
            for rel, text in xapps.chart_files(x["name"]):
                self.fs.write(f"{d}/{rel}", text)
            self.fs.write(f"{d}.controls.yaml", yaml.safe_dump({"controls": controls}))
            job.step(f"upgrade {x['name']} with " + ", ".join(f"{k}={json.dumps(v)}" for k, v in controls.items()))
            rc, _ = self._run(job, f"helm upgrade {q(x['name'])} {q(d)} -n {xapps.NAMESPACE} --reuse-values "
                                   f"-f {q(d + '.controls.yaml')} --wait --timeout 10m", 900)
            return rc == 0
        return self._start("xapp-config", name, user, lambda j: self._xapp_job(j, lambda: work(j)))

    def _xapp(self, name: str) -> dict:
        x = xapps.BY_NAME.get(name) or next((o for o in self.onboarded() if o["name"] == name), None)
        if not x:
            raise ValueError(f"no xApp {name!r}: onboard it first, or install one of {', '.join(xapps.BY_NAME)}")
        st = self.state()
        if not st.get("installed") or st.get("phase") not in ("healthy", "degraded", "partial"):
            raise ValueError(f"no running Near-RT RIC of this agent on {self.target()}: deploy it first")
        return x

    @staticmethod
    def _xapp_job(job: Job, work) -> bool:
        """An xApp job that fails says why and leaves the RIC's own state alone (a failed xApp is not a failing RIC)."""
        try:
            return bool(work())
        except Exception as e:  # noqa: BLE001
            job.log(f"!! {type(e).__name__}: {e}")
            return False

    def _xapp_install(self, job: Job, x: dict) -> bool:
        if x.get("descriptor"):
            return self._xapp_install_descriptor(job, x)
        q = shlex.quote
        d = f"{self.cfg.remote_dir}/xapps/{x['chart']}"
        job.step(f"write the {x['name']} chart on {self.target()}")
        for rel, text in xapps.chart_files(x["name"]):
            self.fs.write(f"{d}/{rel}", text)
        job.step(f"install {x['name']} into {xapps.NAMESPACE} ({x['image']})")
        self.fs.write(f"{d}.image.yaml", xapps.image_values(x["name"], x["image"]))      # beside the chart, not inside it
        rc, _ = self._run(job, f"helm upgrade --install {q(x['name'])} {q(d)} -n {xapps.NAMESPACE} --create-namespace "
                               f"-f {q(d + '.image.yaml')} --wait --timeout 10m", 900)
        if rc:
            return False
        job.step("A1 policy types it serves")
        return self._a1_types(job.log, x)

    # ---- any xApp from its descriptor (the xApp deploy agent: python -m ric_agent xapps; operator 2026-11-29) --------------
    def _onboard_dir(self) -> Path:
        return Path(self.cfg.state_dir) / "xapps-onboarded"

    def onboarded(self) -> list[dict]:
        """The xApps onboarded from their descriptors (kept by this agent, so they can be installed again)."""
        out = []
        for f in sorted(self._onboard_dir().glob("*/xapp.json")):
            try:
                out.append(json.loads(f.read_text()))
            except (OSError, ValueError):
                continue
        return out

    def _all_xapps(self) -> list[dict]:
        return list(xapps.CATALOG) + [o for o in self.onboarded() if o["name"] not in xapps.BY_NAME]

    @staticmethod
    def _xapp_view(x: dict, releases: list[dict], pods: list[dict]) -> dict:
        return {**xapps.view(x, releases, pods), "onboarded": bool(x.get("descriptor")), "version": x.get("version", "")}

    def xapp_onboard(self, descriptor, schema=None, a1_types=None, user: str = "admin", form=None, pull=None) -> dict:
        """Check an xApp's descriptor (config-file.json, schema.json, the A1 policy types it serves) and keep it; nothing is
        installed yet. A catalog name cannot be taken. `form` instead of a descriptor: name, version, image, ports, RMR
        messages, environment (the descriptor is written from it). `pull`: {private, username, token} for an image in a
        private registry; kept by this agent only (root-only file), never shown, used as the pull secret at install."""
        if form is not None and descriptor is None:
            try:
                descriptor = xapp_onboard.descriptor_from_form(form)
            except (ValueError, TypeError) as e:
                return {"ok": False, "why": str(e)}
        bad = xapp_onboard.check_descriptor(descriptor, schema, registry=self.cfg.xapp_registry)
        bad += xapp_onboard.check_pull(pull)
        types = a1_types or []
        if not isinstance(types, list) or not all(isinstance(t, dict) and isinstance(t.get("policy_type_id"), int) and t.get("name")
                                                  for t in types):
            bad.append("a1_types, when given, is a list of A1 policy types: {policy_type_id, name, description, create_schema}.")
        if bad:
            return {"ok": False, "why": " ".join(bad)}
        name, version = xapp_onboard.name_and_version(descriptor)
        if name in xapps.BY_NAME:
            return {"ok": False, "why": f"{name} is an xApp of the catalog: install it from the list"}
        im = descriptor["containers"][0]["image"]
        x = {"name": name, "version": version, "title": name, "what": f"Onboarded by {user} from its descriptor (version {version}).",
             "image": f"{im['registry']}/{im['name']}:{im['tag']}", "a1_types": types, "descriptor": descriptor,
             "schema": schema if isinstance(schema, dict) else xapp_onboard.DEFAULT_SCHEMA}
        d = self._onboard_dir() / name
        d.mkdir(parents=True, exist_ok=True)
        x["private"] = bool(pull and pull.get("private"))
        (d / "xapp.json").write_text(json.dumps(x))
        cred = d / "pull.json"
        if x["private"]:
            fd = os.open(cred, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump({"username": str(pull["username"]).strip(), "token": str(pull["token"]).strip()}, fh)
        elif cred.exists():
            cred.unlink()
        self._tell_master(True, None, "xapp-onboard", f"{user} onboarded the xApp {name} {version}")
        return {"ok": True, "name": name, "version": version, "image": x["image"], "private": x["private"]}

    def xapp_forget(self, name: str, user: str = "admin") -> dict:
        """Drop an onboarded xApp's descriptor (only when it is not installed)."""
        d = self._onboard_dir() / name
        if name in xapps.BY_NAME or not (d / "xapp.json").exists():
            return {"ok": False, "why": f"no onboarded xApp {name!r}"}
        if any(v["name"] == name and v["installed"] for v in self.xapps().get("xapps", [])):
            return {"ok": False, "why": f"{name} is installed: remove it first"}
        shutil.rmtree(d, ignore_errors=True)            # its pull credentials (pull.json) go with it
        return {"ok": True}

    def _xapp_install_descriptor(self, job: Job, x: dict) -> bool:
        q = shlex.quote
        d = f"{self.cfg.remote_dir}/xapps/{x['name']}"
        job.step(f"build the {x['name']} {x['version']} chart from its descriptor (the standard O-RAN SC xApp template)")
        with tempfile.TemporaryDirectory() as tmp:
            chart = xapp_onboard.build_chart(x["descriptor"], x.get("schema"), Path(tmp))
            files = [(str(p.relative_to(chart)), p.read_text()) for p in sorted(chart.rglob("*")) if p.is_file()]
        job.step(f"write the chart on {self.target()}")
        self._run(job, f"rm -rf {q(d)}", 30)
        for rel, text in files:
            self.fs.write(f"{d}/{rel}", text)
        if not self._xapp_pull_secret(job, x):
            return False
        job.step(f"install {x['name']} into {xapps.NAMESPACE} ({x['image']})")
        rc, _ = self._run(job, f"helm upgrade --install {q(x['name'])} {q(d)} -n {xapps.NAMESPACE} --create-namespace "
                               f"--wait --timeout 10m", 900)
        if rc:
            self._xapp_pull_said(job, x)
            return False
        ok = True
        if x.get("a1_types"):
            job.step("A1 policy types it serves")
            ok = self._a1_types(job.log, x)
        job.step("registered with the RIC's App Manager")
        return self._xapp_registered(job, x["name"]) and ok

    def _xapp_pull_secret(self, job: Job, x: dict) -> bool:
        """A private image's pull secret in ricxapp (the name the chart's template uses), from the kept credentials. The
        token goes through a root-only file on the server that is removed at once: never in a command line or the log."""
        cred = self._onboard_dir() / x["name"] / "pull.json"
        if not x.get("private"):
            return True
        if not cred.exists():
            job.log(f"!! {x['name']} is a private image but its registry credentials are gone: onboard it again with them")
            return False
        c = json.loads(cred.read_text())
        q, ns = shlex.quote, xapps.NAMESPACE
        regs = sorted({str(k["image"]["registry"]) for k in x["descriptor"].get("containers", []) if isinstance(k.get("image"), dict)})
        tmp = f"{self.cfg.remote_dir}/.pull-{x['name']}"
        self._run(job, f"kubectl create namespace {ns} --dry-run=client -o yaml | kubectl apply -f - >/dev/null; "
                       f"rm -rf {q(tmp)}; install -d -m 700 {q(tmp)}", 60)
        ok = True
        for reg in regs:
            name = xapp_onboard.secret_name(reg)
            job.step(f"the pull secret {name} for {reg} (user {c['username']})")
            f = f"{tmp}/{name}.json"
            self.fs.write(f, xapp_onboard.dockerconfig(reg, c["username"], c["token"]), mode="0600")
            rc, _ = self._run(job, f"kubectl -n {ns} create secret generic {q(name)} --type=kubernetes.io/dockerconfigjson "
                                   f"--from-file=.dockerconfigjson={q(f)} --dry-run=client -o yaml | kubectl apply -f -", 60)
            ok = ok and rc == 0
        self._run(job, f"rm -rf {q(tmp)}", 30)
        return ok

    def _xapp_pull_said(self, job: Job, x: dict) -> None:
        """When the install failed because the image could not be pulled: said plainly, with what to do."""
        rc, out = self.sh(f"kubectl get pods -n {xapps.NAMESPACE} --no-headers -o custom-columns=N:.metadata.name,R:.status.containerStatuses[*].state.waiting.reason,M:.status.containerStatuses[*].state.waiting.message", 30)
        lines = [ln for ln in (out or "").splitlines() if ln.startswith(x["name"]) and ("ImagePull" in ln or "ErrImage" in ln)]
        if not lines:
            return
        why = ("the registry refused the credentials kept for it, or the token cannot read this image" if x.get("private")
               else "it is not public (onboard it again as a private image with a user name and token), or the name or tag is wrong")
        job.log(f"!! the image {x['image']} could not be pulled: {why}")
        job.log("   " + lines[0][:300])

    def _xapp_registered(self, job: Job, name: str, tries: int = 6) -> bool:
        """The xApp told the App Manager it is up (it must, or no route reaches it): asked through Kong, a few times."""
        ip = self.node_ip()
        if not ip:
            job.log("!! the RIC's node address is unknown: registration not checked")
            return False
        url = shlex.quote(f"http://{ip}:{self.cfg.kong_http}/appmgr/ric/v1/xapps")
        for i in range(tries):
            rc, out = self.sh(f"curl -s -m 8 {url}", 20)
            try:
                if rc == 0 and any(isinstance(a, dict) and a.get("name") == name for a in json.loads(out or "[]")):
                    job.log(f"{name} is registered with the App Manager")
                    return True
            except ValueError:
                pass
            if i < tries - 1:
                self.sleep(10)
        job.log(f"!! {name} did not register with the App Manager: its image must register itself (the xApp frameworks do)")
        self._xapp_own_log(job, name)
        return False

    def _xapp_own_log(self, job: Job, name: str) -> None:
        """What the xApp's own log says when it did not register (live 2026-11-30: a sample xApp crashed at start
        reading the RIC's database, the install only said "did not register"): its error lines, or its last lines."""
        rc, out = self.sh(f"kubectl logs -n {xapps.NAMESPACE} -l app={xapps.NAMESPACE}-{name} --tail=80 2>&1", 30)
        lines = [ln for ln in (out or "").splitlines() if ln.strip() and " sends: ts=" not in ln]
        if rc != 0 or not lines:
            return
        # a crash: a Python traceback, a Go panic, or a log record of level ERROR/FATAL (not any line with the word "error")
        err = [i for i, ln in enumerate(lines) if re.search(r'Traceback \(most recent|^panic:|"crit":\s*"(ERROR|FATAL)"|Exception:', ln)]
        shown = lines[err[0]:][-12:] if err else lines[-40:]
        if not err:                                       # running: each different message once (a repeated wait shows once)
            seen, uniq = set(), []
            for ln in shown:
                m = re.search(r'"msg":"([^"]{0,160})', ln)
                k = m.group(1) if m else ln[:160]
                if k not in seen:
                    seen.add(k)
                    uniq.append(ln)
            shown = uniq[-8:]
        job.log(f"   the xApp's own log says ({'it crashed' if err else 'it runs but did not register'}):")
        for ln in shown:
            try:                                          # a JSON log record: its level and message only
                rec = json.loads(ln)
                ln = f"{rec.get('crit', '')} {rec.get('msg', ln)}".strip() if isinstance(rec, dict) else ln
            except ValueError:
                pass
            job.log("   | " + str(ln)[:220])
        if not err:
            job.log(f"   a running xApp that does not register is most often added under another name than its own (its "
                    f"config-file.json xapp_name): {name} must be the name it uses for itself")

    def _a1_types(self, say, x: dict) -> bool:
        """Create every A1 policy type `x` serves that the RIC's A1 mediator lacks (through Kong on the RIC's node)."""
        ip = self.node_ip()
        if not ip:
            say("!! the RIC's node address is unknown: A1 policy types not checked")
            return False
        base = f"http://{ip}:{self.cfg.kong_http}/a1mediator/A1-P/v2/policytypes"
        rc, have = self.sh(f"curl -s -m 8 {shlex.quote(base)}", 20)
        ok = rc == 0
        for t in xapps.missing_types(have if rc == 0 else "[]", x):
            url = f"{base}/{t['policy_type_id']}"
            rc, code = self.sh(f"curl -s -m 10 -o /dev/null -w '%{{http_code}}' -X PUT -H 'Content-Type: application/json' "
                               f"-d {shlex.quote(json.dumps(t))} {shlex.quote(url)}", 20)
            done = rc == 0 and code.strip() in ("200", "201", "204")
            say(f"A1 policy type {t['policy_type_id']} ({t['name']}): " + ("created" if done else f"NOT created (answer {code.strip() or rc})"))
            ok = ok and done
        return ok

    def _a1_repair(self) -> None:
        """The A1 policy types of every installed catalog xApp, created again when the RIC lost them (a restart)."""
        if self.state().get("phase") not in ("healthy", "degraded"):
            return
        for x in self.xapps().get("xapps", []):
            if x["installed"]:
                self._a1_types(lambda _m: None, xapps.BY_NAME[x["name"]])

    def repair_all(self) -> None:
        """One round of the RIC ops agent (python -m ric_agent ops): the repairs of every RIC of this agent's that is up
        (A1 policy types put back, RMR routes pushed again). Never during a deploy (its phase says so)."""
        for name in self._servers_with_state():
            try:
                with self.use(name):
                    if self.state().get("phase") in ("healthy", "degraded"):
                        self._a1_repair()
                        self._route_repair()
                        self._e2t_repair()
            except Exception:  # noqa: BLE001 - one server's trouble never stops the others
                pass

    def ops_forever(self) -> None:
        while True:
            try:
                self.repair_all()
            except Exception:  # noqa: BLE001 - repairing never stops
                pass
            self.sleep(self.cfg.monitor_s)

    def _ops_follow(self) -> str:
        """The RIC ops agent runs while any RIC of this agent's is up, and stops when none is (operator 2026-11-28: each
        stack its own agents)."""
        if not self.cfg.ops_unit:
            return ""
        up = False
        for name in self._servers_with_state():
            with self.use(name):
                st = self.state()
                up = up or (bool(st.get("installed")) and st.get("phase") not in ("idle", None))
        return ops_unit.follow(self.cfg.ops_unit, up, what="RIC")

    def watch_forever(self) -> None:
        while True:
            try:
                self.watch_all()
            except Exception:  # noqa: BLE001 - watching never stops
                pass
            self.sleep(self.cfg.monitor_s)


def _last(out: str, n: int = 240) -> str:
    lines = [x.strip() for x in (out or "").strip().splitlines() if x.strip()]
    return lines[-1][:n] if lines else "no output"


# pods that cannot pull, and the placeholder Docker Hub login some charts ship (Docker Hub refuses it: 401), as the SMO agent
PULL_FAIL = ("ImagePullBackOff", "ErrImagePull")
HUB_HOSTS = ("docker.io", "index.docker.io", "registry-1.docker.io", "https://index.docker.io/v1/")
PLACEHOLDER_USERS = ("docker",)
