# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SMO deployer: one click deploys the SMO completely, and the agent heals the first deploy by itself.

What a deploy does, in order (every step is a line of the job's log):
  1 check        the prerequisites of smo-install's README, found against needed (preflight.py); a blocker stops here
  2 fetch        it/dep at the pinned commit
  3 prerequisites  layer-0/0-setup-helm3.sh (Helm 3.12.3, git, make, the Helm plugins, the chart repositories; every one
                 only when missing)
  4 attempt n    2-install-oran.sh [flavour], then the pods are watched until they are all up (health.Settle)
                 an error that lasts, or an install that exits with an error: the evidence is written to the log, the
                 SMO is cleaned up (uninstall-all.sh), and attempt n+1 starts. After `max_cycles` attempts the SMO is
                 `failing`, with the reason, and nothing more runs by itself.
Once the SMO has been healthy, the agent only WATCHES it (healthy / degraded): a later fault never wipes the data. The
operator's Reinstall (a clean-up and a new deploy, with a warning that data is wiped) is the only way back.

phase: idle | deploying | healthy | partial | degraded | failing
  partial   the attempts are used up and most of the SMO is up: the operator keeps it as it is (accept) or reinstalls
  degraded  it was healthy, or the operator accepted it as it is, and a pod is not up now (only shown, never repaired)
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import json
import os
import re
import shlex
import shutil
import threading
import time
import uuid
from pathlib import Path

from . import aif, components, diagnose, health, images, master, ops_unit, pms, preflight, pull, unms, unms_issues, unms_ops, unms_view
from .config import Config
from .runner import Runner
from .targets import Targets

# the namespaces 2-install-oran.sh makes (the simulators' `network` and the CI's `tests` belong to installs this agent never runs,
# so it never touches them: a stranger's cluster may have namespaces of those names)
SMO_PV_NAMESPACES = ("onap", "nonrtric", "smo")
SMO_STORAGE_CLASS = "smo-storage"          # helm-override/default/oran-override.yaml, packages/pre-configuration/smo-sc.yaml


def aif_source() -> str:
    """Where AIF's source is taken from: TOSSI_AIF_SOURCE when set (a folder; a git URL once it is published), else the
    copy the release carries beside this agent (<release>/smo/tossi-aif, put there by the build with its UNMS agents)."""
    import os
    beside = Path(__file__).resolve().parents[2] / "tossi-aif"
    return os.environ.get("TOSSI_AIF_SOURCE", "") or (str(beside) if beside.is_dir() else "")


class Busy(Exception):
    pass


class Job:
    total = 0

    def __init__(self, dir_: Path, action: str, flavour: str, target: str, user: str, runner: Runner | None = None):
        self.id = time.strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.action, self.flavour, self.target, self.user = action, flavour, target, user
        self.state, self.rc, self.started, self.ended = "running", None, time.time(), None
        self.steps: list[dict] = []
        self.dir = dir_ / self.id
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.dir / "log"
        self.runner = runner or Runner()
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
        """The step in progress ends as `state` (done | failed)."""
        for s in self.steps:
            if s["state"] == "current":
                s["state"] = state

    def view(self, offset: int | None = None) -> dict:
        v = {"id": self.id, "action": self.action, "flavour": self.flavour, "target": self.target, "user": self.user,
             "state": self.state, "rc": self.rc, "started": self.started, "ended": self.ended, "steps": self.steps,
             "total": self.total}
        if offset is not None:
            text = self.log_path.read_text(errors="replace") if self.log_path.exists() else ""
            v.update(log=text[offset:], offset=len(text))
        return v

    def finish(self, ok: bool) -> None:
        self.state = "cancelled" if self.cancelled else "ok" if ok else "failed"
        self.rc = 0 if ok else 1
        self.ended = time.time()
        if self.state != "ok":
            self.mark("failed")
        else:
            self.mark("done")
        self.log(f"\n[{self.state}]")
        (self.dir / "job.json").write_text(json.dumps(self.view()))


class Target:
    """One server the SMO can be deployed on, with what the agent knows of it: its own state (the SMO it installed there, its attempts)
    and its own last look at the pods. This server keeps its state where it always was; every other server has a folder of its own."""

    def __init__(self, name: str, info: dict, state_dir: Path, now: float, kubeconfig: str = ""):
        self.name, self.info, self.info_at = name, info, now
        self.dir = state_dir if info.get("host") else state_dir / "targets" / name
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.kubeconfig = kubeconfig         # a cluster the agent made (Kubernetes install) is reached through its own kubeconfig
        self.snap: dict | None = None        # the last look at the pods
        self.snap_at = 0.0
        self.bad_looks = 0                   # monitor: looks in a row with the pods not all up
        self._pull_tried: set = set()        # monitor: the pods (by owner) whose pull it fixed once
        self.links: dict | None = None
        self.links_at = 0.0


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
        self._tl = threading.local()         # the target a request, a job or a look is about (else: the selected one)
        self.http = pms.http_json            # the RIC agent and the PMS are asked through this (a test replaces it)
        self.pms = pms.Pms(self)
        self.pms_lock = threading.Lock()
        self._announced: dict[str, float] = {}  # when the TossiANAF master was last told about each server's SMO (master.py)
        self._load_jobs()
        self._interrupted()
        self.cur.kubeconfig = self.cur.kubeconfig or cfg.kubeconfig or self.state().get("kubeconfig", "")

    # ---- the servers -------------------------------------------------------------------------------------------
    def _target(self, name: str) -> Target:
        """The target called `name`: its description is asked for again after 30 s (the master may add or remove servers); a master that
        does not answer leaves what is known. A name nobody reaches is a ValueError that says how to add it."""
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
    _pull_tried = property(lambda self: self.cur._pull_tried)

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
        """The jobs of earlier runs (their log and steps), newest first; folders past the newest 40 are removed."""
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
                if j.state == "running":
                    # the agent restarted in the middle of it (live 12-10: ./tossi install during a Stop): nothing runs it
                    # any more, and it would show "running" for ever
                    j.state, j.rc, j.ended = "failed", j.rc if j.rc not in (None, 0) else 1, j.ended or f.stat().st_mtime
                    with open(j.log_path, "a") as lf:
                        lf.write("\n!! the agent restarted while this job was running: it stopped here. Run it again.\n")
                    v.update(state=j.state, rc=j.rc, ended=j.ended)
                    f.write_text(json.dumps(v))
            except (OSError, ValueError, KeyError):
                continue
            self.jobs.append(j)

    # ---- state ------------------------------------------------------------------------------------------------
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

    # ---- running things ---------------------------------------------------------------------------------------
    def _env(self) -> dict:
        return {"KUBECONFIG": self.kubeconfig} if self.kubeconfig else {}

    def runner(self) -> Runner:
        """A runner of commands on the current target: here, or over SSH with the agents' key (targets.py)."""
        return self.targets_of.runner(self.cur.info, self._env())

    def sh(self, cmd: str, timeout: int = 60) -> tuple[int, str]:
        """A short command whose output is the answer (a kubectl read), run on the target. Never shown in a job's log."""
        return self.runner().run(cmd, timeout)

    def target(self) -> str:
        return self.cur.name

    def targets(self) -> dict:
        """The servers the SMO can go on (this one and those the agents reach), and the selected one."""
        ts = self.targets_of.listing()
        return {"targets": [t["name"] for t in ts], "selected": self.selected() if any(t["name"] == self.selected() for t in ts) else "host",
                "servers": [{k: t[k] for k in ("name", "address", "user", "port", "host", "connected", "reachable") if k in t} for t in ts]}

    def select(self, name: str) -> None:
        """The server the page shows. A running job keeps its own server (_tl), so another one can be chosen and checked
        meanwhile (operator 2026-12-07); a second deploy still waits for the first (_start)."""
        self._target(name)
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

    # ---- read: check, status ----------------------------------------------------------------------------------
    def flavours(self) -> dict:
        return {"flavours": [{"name": "recommended", "title": "Recommended SMO", "heavy": True,
                              "desc": "The full O-RAN SC SMO (Non-RT RIC, ONAP, the common services and RANPM); or the components you choose.",
                              "includes": [c["name"] for c in components.COMPONENTS if components.PRESELECTED[c["key"]]],
                              "leaves_out": [c["name"] for c in components.COMPONENTS if not components.PRESELECTED[c["key"]]]}],
                "needs": {"cpu": self.cfg.need_cpu, "mem_gb": self.cfg.need_mem_gb, "disk_gb": self.cfg.need_disk_gb,
                          "k8s": "1.30", "helm_min": "3.12.0", "helm_max": "4.0.0"}}

    def components(self) -> dict:
        # default: preselected (the recommended SMO); in_default_flavour: what smo-install's own default flavour has (the Full SMO)
        return {"components": [{"key": c["key"], "name": c["name"], "default": components.PRESELECTED[c["key"]], "in_default_flavour": c["default"]}
                               for c in components.COMPONENTS],
                "ref": self.cfg.ref, "sha": self.cfg.sha}

    def check(self, chosen: dict | None = None, install_k8s: bool = False) -> dict:
        """The prerequisites, and the choice against its rules. Changes nothing."""
        sel = components.selection(chosen)
        name = components.flavour_name(sel)
        rep = preflight.run_checks(self.cfg, self.sh, "kubectl", name, self.target(), owned=bool(self.state().get("installed")),
                                   plan_k8s=install_k8s, sel=sel, info=self.cur.info)
        bad, warn = components.problems(sel)
        rep["problems"] = [{"level": "block", "text": t, "fix": ""} for t in bad] + rep["problems"] + [{"level": "warn", "text": t, "fix": ""} for t in warn]
        if bad:
            rep["verdict"] = "incompatible"
        rep["selection"] = sel
        return rep

    def status(self) -> dict:
        st = self.state()
        phase = st.get("phase", "idle")
        tgt = self.target()
        out = {"target": tgt, "phase": phase, "deployed": phase in ("healthy", "degraded"), "deploying": phase == "deploying" and st.get("reason") != "removing", "stopping": phase == "deploying" and st.get("reason") == "removing",
               "flavour": st.get("flavour"), "since": st.get("healthy_at") or st.get("since"), "cycle": st.get("cycle", 0),
               "max_cycles": self.cfg.max_cycles, "reason": st.get("reason", ""), "healthy_once": bool(st.get("healthy_once")),
               "selection": st.get("selection"), "attempts": st.get("attempts", [])[-6:], "namespaces": [], "problems": [],
               "accepted": bool(st.get("accepted")), "pms": st.get("pms"), "image_hub": images.hub_of(self.cfg.image_hub), "components": [], "links": {"node_ip": "", "host_ips": [], "links": [], "other": []},
               "can_accept": phase in ("partial", "failing") and bool(st.get("installed")) and bool(st.get("problems"))}
        if phase in ("deploying", "healthy", "partial", "degraded", "failing"):
            snap = self.snap if self.clock() - self.snap_at < 5 and self.snap else self.pods()
            if snap:
                out["namespaces"] = snap["namespaces"]
                out["components"] = self._components(snap)
                out["problems"] = self._problems(snap, st)
            if phase in ("healthy", "partial", "degraded"):
                out["links"] = self.links()
        return out

    # ---- the servers, before one is chosen ---------------------------------------------------------------------
    def survey(self, name: str) -> dict:
        """Can the SMO go on this server, and what kind of server is it? Read-only: the answer the Deploy page shows beside each server.
        kind: ours (this agent installed an SMO there) | has-smo (an SMO that is not ours) | shared (a cluster that runs other things)
        | cluster (a cluster with nothing else on it) | empty (no Kubernetes: the deploy can install it) | has-parts (Kubernetes parts but
        no cluster that answers: the install would remove them, so it never runs) | has-ran (the RAN runs on this server: the SMO never shares a
        server with the RAN) | unreachable | no-sudo."""
        info = self.targets_of.find(name)
        out = {"name": name, "address": info.get("address", ""), "host": bool(info.get("host")), "t": self.clock()}
        with self.use(name):
            rc, text = self.sh("true", 25)
            if rc != 0:
                return {**out, "kind": "unreachable", "fits": False, "recommended": False, "blocks": [text.strip()[:200] or "no answer"],
                        "summary": "The agent cannot reach this server over SSH.", "fix": "Check that the server is on, and that the agents' SSH key is installed on it (NMS Servers page)."}
            st = self.state()
            owned = bool(st.get("installed"))
            rep = preflight.run_checks(self.cfg, self.sh, "kubectl", "survey", name, owned=owned, plan_k8s=True, quick=True, info=info)
            cl = rep.get("cluster") or {"exists": False}
            blocks = [p["text"] for p in rep["problems"] if p["level"] == "block"]
            fixes = [p["fix"] for p in rep["problems"] if p["level"] == "block" and p["fix"]]
            by = {c["name"]: c for c in rep["checks"]}
            parts = []
            if not cl["exists"]:
                probe = " ".join(f"command -v {b};" for b in self.cfg.k8s_leftovers) + " " + " ".join(f"test -e {f} && echo {f};" for f in self.cfg.k8s_folders)
                parts = [x.strip() for x in self.sh(probe, 20)[1].splitlines() if x.strip()]
            nosudo = bool(by.get("sudo without a password")) and not by["sudo without a password"]["ok"]
            if owned and st.get("phase", "idle") != "idle":
                kind = "ours"
            elif nosudo:
                kind = "no-sudo"
            elif cl["exists"]:
                kind = "has-smo" if not by.get("No SMO already on this cluster", {"ok": True})["ok"] else "shared" if cl["shared"] else "cluster"
            else:
                kind = "has-parts" if parts else "empty"
            ran = by.get("No RAN on this server")
            if ran and not ran["ok"] and kind not in ("ours", "no-sudo", "has-parts"):
                kind = "has-ran"                      # over empty / cluster / shared / has-smo; an `ours` server stays ours (it is only warned)
            if kind == "has-parts":
                blocks.append("Kubernetes or container parts are here (" + ", ".join(parts[:5]) + ") but no cluster answers: the install script would remove them, so the agent never runs it.")
                fixes.append("Point the agent at that cluster (its admin kubeconfig), or clean the server yourself.")
            fits = rep["verdict"] != "incompatible" and kind not in ("has-parts", "has-smo", "no-sudo")   # a RAN server fits, with a warning
            facts = {"kubernetes": next((c["found"] for c in rep["checks"] if c["name"] == "Kubernetes"), ""), "cluster": cl,
                     "cpu": next((c["found"] for c in rep["checks"] if c["name"] in ("CPUs", "CPUs on this server")), ""),
                     "memory": next((c["found"] for c in rep["checks"] if c["name"] in ("Memory", "Memory on this server")), ""),
                     "phase": st.get("phase", "idle") if kind == "ours" else ""}
        summary = {"ours": f"The SMO this agent installed here ({st.get('phase')}).",
                   "has-smo": "An SMO is already on this cluster that this agent did not install: it never takes one over.",
                   "shared": f"A cluster that already runs {cl.get('other_pods', 0)} other pods ({', '.join(cl.get('other_namespaces', [])[:4])}): the SMO would share it.",
                   "cluster": "A cluster with nothing else on it.",
                   "empty": "No Kubernetes: the deploy can install it here (a dedicated server).",
                   "has-parts": "Parts of Kubernetes without a working cluster.",
                   "has-ran": f"This server runs the RAN ({by['No RAN on this server']['found'] if 'No RAN on this server' in by else ''}): the SMO can go here too, sharing CPU and memory with it.",
                   "no-sudo": "The agent's user needs passwordless sudo here.",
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
                          "summary": "The look at this server failed.", "t": self.clock()}
        threads = [threading.Thread(target=one, args=(n,), daemon=True) for n in names]
        for t in threads:
            t.start()
        for t in threads:
            t.join(120)
        return {"servers": [out[n] for n in names if n in out], "selected": self.selected()}

    def _components(self, snap: dict) -> list[dict]:
        """The SMO as its components: pods that are copies of one thing count as one, with how many of them are up."""
        by: dict = {}
        for n in snap["namespaces"]:
            for p in n["pods"]:
                c = by.setdefault((n["name"], diagnose.component_of(p["name"])), {"name": diagnose.component_of(p["name"]), "namespace": n["name"], "up": 0, "total": 0, "state": "running"})
                c["total"] += 1
                c["up"] += p["state"] in ("running", "completed")
                if p["state"] == "failed":
                    c["state"] = "failed"
                elif p["state"] == "pending" and c["state"] != "failed":
                    c["state"] = "starting"
        return sorted(by.values(), key=lambda c: (c["namespace"], c["name"]))

    def _problems(self, snap: dict, st: dict) -> list[dict]:
        """The failed pods with what they mean. The words come from what was explained when the attempts ended, else from the pod."""
        known = {p["name"]: p for p in st.get("problems") or []}
        out = []
        for p in snap["failed"]:
            k = known.get(p["name"]) or {}
            ex = {key: k[key] for key in ("hint", "reinstall_helps", "image") if key in k} or diagnose.explain(p["why"])
            out.append({"name": p["name"], "why": p["why"], **ex})
        return out

    def links(self) -> dict:
        if self.clock() - self.cur.links_at < 60 and self.cur.links:
            return self.cur.links
        rc, out = self.sh("kubectl get svc -A -o json", 60)
        rc2, nodes = self.sh("kubectl get nodes -o json", 60)
        try:
            services = json.loads(out).get("items") or []
            ips = [a["address"] for n in json.loads(nodes).get("items") or [] for a in (n.get("status") or {}).get("addresses") or []
                   if a.get("type") == "InternalIP"]
        except ValueError:
            return {"node_ip": "", "host_ips": [], "links": [], "other": []}
        # NodePorts answer on every address of the server: the page links to the one the operator reached it by
        rc3, mine = self.sh("hostname -I", 10)
        self.cur.links = diagnose.links(services, ips[0] if ips else "", self.cfg.namespaces, [x for x in mine.split() if "." in x] if rc3 == 0 else [])
        self.cur.links_at = self.clock()
        return self.cur.links

    def _explain(self, snap: dict | None) -> list[dict]:
        """What each failed pod means: from its own events (the kubelet says if an image is not found)."""
        out = []
        # Kubernetes forgets events after an hour: what was explained while the evidence was there is not replaced by a weaker guess
        prev = {x.get("name"): x for x in self.state().get("problems") or []}
        for p in (snap or {}).get("failed", [])[:12]:
            ns = next((n["name"] for n in snap["namespaces"] if p in n["pods"]), "")
            rc, ev = self.sh(f"kubectl get events -n {shlex.quote(ns)} --field-selector involvedObject.name={shlex.quote(p['name'])} -o json", 30)
            try:
                items = json.loads(ev).get("items") or []
            except ValueError:
                items = []
            # the pull that failed, of the container that is failing: the other events are other containers' (an init container
            # that pulled fine, a pull that worked after a retry). Events with no reason (none from a real cluster) are kept.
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

    # ---- write: deploy, reinstall, stop ----------------------------------------------------------------------
    def _start(self, action: str, flavour: str, user: str, work, total: int = 0) -> Job:
        user = "".join(ch for ch in str(user) if ch.isalnum() or ch in "._@-")[:40] or "admin"
        with self.lock:
            if self.job:
                raise Busy(f"{self.job.action} {self.job.flavour} is still running ({self.job.id})")
            lockf = open(self.cfg.state_dir / "lock", "a+")
            try:
                fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                lockf.close()
                raise Busy("another deploy is running") from None
            tname = self.target()
            job = Job(self.cfg.state_dir / "jobs", action, flavour, tname, user, self.runner())
            job.total = total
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
            job.finish(ok)
            with self.lock:
                self.job = None
            fcntl.flock(lockf, fcntl.LOCK_UN)
            lockf.close()
        threading.Thread(target=go, daemon=True, name=f"smo-{action}").start()
        return job

    def deploy(self, chosen: dict | None, user: str = "admin", reinstall: bool = False, install_k8s: bool = False,
               unms: dict | None = None) -> Job:
        sel = components.selection(chosen)
        st = self.state()
        phase = st.get("phase", "idle")
        if phase in ("deploying", "healthy", "degraded") and not reinstall:
            raise Busy(f"an SMO is {'being deployed' if phase == 'deploying' else 'deployed'} here: reinstall or stop it first")
        bad, _ = components.problems(sel)          # the choice's own rules are answered at once; the cluster is checked by the job
        if bad:
            raise ValueError("not deployable: " + " ".join(bad))
        # leftovers of an earlier failed deploy, or the operator's reinstall: cleaned first
        dirty = bool(st.get("installed")) and (reinstall or phase in ("failing", "partial"))
        if unms:
            unms_ops.refuse_outside(self._look(), bool(unms.get("aif", True)), None)
        name = components.flavour_name(sel)
        def work(j):
            ok = self._deploy(j, sel, dirty, install_k8s)
            # "deploy UNMS with the SMO" (the recommended way: the same server): once the SMO is up, in the same job
            if ok and unms and not j.cancelled:
                ok = self._unms_job(j, lambda: unms_ops.install(j, self._run, self.sh, self.cur.info.get("address", ""),
                                                                 str(unms.get("password") or ""), bool(unms.get("aif", True)), aif_source(),
                                                                 str(unms.get("owner") or "")))
            # a cancelled deploy leaves what it installed so far: never "deploying" (that would refuse the next deploy), but failing,
            # so the next deploy cleans it up first
            if j.cancelled and self.state().get("phase") == "deploying":
                self._set(phase="failing", reason="the deploy was cancelled: deploy again to clean up what it left and start over")
            return ok
        # an SMO of this agent's that is there is changed: under the platform's change lock (a first deploy needs none)
        return self._start("reinstall" if reinstall else "deploy", name, user,
                           (lambda j: self._leased(j, "reinstall" if reinstall else "redeploy", work)) if dirty else work)

    # ---- UNMS (+ AIF) on the SMO's server (unms_ops.py) -------------------------------------------------------------
    def unms_status(self) -> dict:
        info = self.cur.info
        try:
            return {"target": self.target(), **unms_ops.look(self.sh, info.get("address", "")), "smo": self.state().get("phase", "idle")}
        except Exception as e:  # noqa: BLE001 - a status read never fails the page
            return {"target": self.target(), "installed": False, "ready": False, "url": "", "image": "", "aif": False, "aif_containers": 0,
                    "smo": "idle", "pod": None, "aif_info": {"home": aif.HOME, "installed": False, "expires": None, "containers": []},
                    "outside": {"unms_units": [], "aif": None}, "why": f"{type(e).__name__}: {e}"}

    def _look(self) -> dict:
        return unms_ops.look(self.sh, self.cur.info.get("address", ""))

    def _smo_address(self, smo: str) -> str:
        with self.use(smo):
            if not self.state().get("installed"):
                raise ValueError(f"this agent installed no SMO on {smo}: UNMS needs an SMO to manage")
            addr = self.cur.info.get("address", "")
        if not addr:
            raise ValueError(f"the address of {smo} is unknown")
        return addr

    def _unms_install(self, j: Job, password: str, with_aif: bool, owner: str, smo: str, smo_addr: str, pre: list | None = None) -> bool:
        remote = None
        if smo:
            with self.use(smo):
                remote = {"kubeconfig": unms_ops.smo_access(j, self.sh, smo_addr), "address": smo_addr}
        ok = unms_ops.install(j, self._run, self.sh, self.cur.info.get("address", ""), password, with_aif, aif_source(), owner,
                              remote=remote, pre=pre)
        if ok:
            self._set(unms_smo=smo)
            if with_aif:
                self.ensure_shim(force=True)
        return ok

    def ensure_shim(self, force: bool = False) -> None:
        if force or Path(aif.HOME, "scripts").is_dir():
            self.sh(aif.shim_cmd(aif.HOME, aif.sync_token(self.cfg.state_dir)), 30)

    def aif_sync(self, target: str) -> dict:
        cmd = aif.SYNC_CMDS.get(target)
        if not cmd:
            raise ValueError("target must be validate-agents or provision-reprovision")
        if self.job:
            raise Busy(f"{self.job.action} {self.job.flavour} is still running ({self.job.id})")
        rc, out = self.sh(f"cd {shlex.quote(aif.HOME)} && {cmd}", 600)
        return {"rc": rc, "output": "\n".join(out.splitlines()[-200:])}

    def unms_deploy(self, user: str, admin_password: str, with_aif: bool = True, owner: str = "", smo: str = "",
                    replace_aif: bool = False) -> Job:
        """UNMS on the selected server. `smo`: the server whose SMO it manages, when that is another one (the SMO must be one this
        agent installed); empty or the same server: the SMO next to it."""
        smo = "" if smo in ("", self.target()) else smo
        smo_addr = self._smo_address(smo) if smo else ""
        st = self._look()
        if st["installed"]:
            raise ValueError("UNMS is already installed here: use Redeploy (it asks for the current admin password)")
        unms_ops.refuse_outside(st, with_aif, replace_aif)
        replace = unms_ops.needs_replace(st, with_aif, replace_aif)
        pre = unms_ops.replace_steps(st["outside"]["aif"]["home"]) if replace else None

        def work(j):
            return self._unms_install(j, admin_password, with_aif, owner, smo, smo_addr, pre)
        return self._start("unms-deploy", "unms+aif" if with_aif else "unms", user, lambda j: self._unms_job(j, lambda: work(j)),
                           unms_ops.plan_install(with_aif, bool(smo), replace))

    def unms_redeploy(self, user: str, admin_password: str, with_aif: bool = True, owner: str = "") -> Job:
        if len(admin_password) < 8:
            raise ValueError("the UNMS admin password needs at least 8 characters")
        unms_ops.check_admin(self.sh, admin_password)
        st = self._look()
        unms_ops.refuse_outside(st, with_aif, None)
        smo = self.state().get("unms_smo") or ""
        smo_addr = self._smo_address(smo) if smo else ""
        aif_too = with_aif and bool(st["aif_info"]["installed"])

        def work(j):
            if not unms_ops.remove(j, self._run, aif_too):
                return False
            j.step("UNMS: wait until its namespace is gone")
            if self._run(j, unms_ops.NS_GONE, 400)[0]:
                return False
            return self._unms_install(j, admin_password, with_aif, owner, smo, smo_addr)
        total = unms_ops.plan_remove(aif_too) + 1 + unms_ops.plan_install(with_aif, bool(smo), False)
        return self._start("unms-redeploy", "unms+aif" if with_aif else "unms", user, lambda j: self._unms_job(j, lambda: work(j)), total)

    def unms_destroy(self, user: str, aif_too: bool = True) -> Job:
        smo = self.state().get("unms_smo") or ""

        def work(j):
            ok = unms_ops.remove(j, self._run, aif_too)
            if ok and smo:
                j.step(f"UNMS's account on the SMO's cluster ({smo})")
                with self.use(smo):
                    unms_ops.remove_access(self.sh)
                self._set(unms_smo="")
            return ok
        return self._start("unms-destroy", "unms+aif" if aif_too else "unms", user, lambda j: self._unms_job(j, lambda: work(j)),
                           unms_ops.plan_remove(aif_too) + (1 if smo else 0))

    def _steps_job(self, action: str, flavour: str, user: str, steps: list) -> Job:
        def work(j):
            return unms_ops.run_steps(j, self._run, steps, 900)
        return self._start(action, flavour, user, lambda j: self._unms_job(j, lambda: work(j)), len(steps))

    def unms_restart(self, user: str) -> Job:
        if not self._look()["installed"]:
            raise ValueError("no UNMS is installed here")
        self.ensure_shim()
        return self._steps_job("unms-restart", "unms", user, unms_ops.RESTART)

    def unms_password(self, user: str, old: str, new: str) -> Job:
        if len(new) < 8:
            raise ValueError("the new password needs at least 8 characters")
        if not self._look()["installed"]:
            raise ValueError("no UNMS is installed here")
        secret = unms_ops.read_secret(self.sh)
        if not secret.get("OPERATORS") or not unms.verify_password(unms.admin_entry(secret["OPERATORS"]), old):
            raise ValueError("the old password is not the current one")
        data = unms.rotate_admin(secret, new)

        def work(j):
            j.step("UNMS: the admin's new password (only its hash is kept)")
            rc, out = unms_ops.apply_secret(self.sh, data)
            if rc:
                j.log(f"!! UNMS: the Secret could not be applied: {out.strip()[-200:]}")
                return False
            return unms_ops.run_steps(j, self._run, unms_ops.RESTART, 900)
        return self._start("unms-password", "unms", user, lambda j: self._unms_job(j, lambda: work(j)), 1 + len(unms_ops.RESTART))

    def _our_aif(self) -> dict:
        info = self._look()["aif_info"]
        if not info["installed"]:
            raise ValueError("the NMS's AIF is not installed here")
        return info

    def aif_restart(self, user: str) -> Job:
        self._our_aif()
        return self._steps_job("aif-restart", "aif", user, [(f"AIF: {t}", c) for t, c in aif.restart_steps(aif.HOME)])

    def aif_delegations(self, user: str, days: int | None = None) -> Job:
        self._our_aif()
        if days is not None and (isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 365):
            raise ValueError("days must be a whole number from 1 to 365")
        steps = ([unms_issues.lifetime_step(days)] if days is not None else []) + unms_issues.delegation_steps(unms_ops.look_issues(self.sh))
        return self._steps_job("aif-delegations", "aif", user, steps)

    def aif_destroy(self, user: str) -> Job:
        self._our_aif()
        return self._steps_job("aif-destroy", "aif", user, [(f"AIF: {t}", c) for t, c in aif.down_steps(aif.HOME)])

    def unms_issues(self) -> dict:
        return {"issues": unms_issues.detect(unms_ops.look_issues(self.sh), self.sh, aif_source())}

    def unms_fix(self, user: str, id_: str) -> Job:
        if id_ not in unms_issues.IDS:
            raise ValueError("unknown issue")
        st = unms_ops.look_issues(self.sh)
        found = next((i for i in unms_issues.detect(st, self.sh, aif_source()) if i["id"] == id_), None)
        if not found or not found["fixable"]:
            raise ValueError("this issue is not present, or has no automatic fix")
        return self._steps_job("unms-fix", id_, user, unms_issues.fix_steps(id_, st))

    def unms_logs(self, src: str, tail: int = 300) -> dict:
        tail = max(20, min(2000, int(tail)))
        if src == "unms":
            base = f"kubectl -n {unms.NAMESPACE} logs deploy/{unms.RELEASE} --tail={tail} 2>&1"
            text = self.sh(base, 60)[1]
            if not text.strip():
                text = self.sh(base + " --previous", 60)[1]
            return {"src": src, "text": _not_there(text, "UNMS")}
        if src not in aif.GROUP:
            raise ValueError("unknown log source")
        text = self.sh(f"kubectl -n {aif.NS} logs deploy/{src} --all-containers --tail={tail} 2>&1", 60)[1]
        return {"src": src, "text": _not_there(text, f"AIF's {src}")}

    @staticmethod
    def _unms_job(job: Job, work) -> bool:
        """A UNMS job that fails says why and leaves the SMO's own state alone (UNMS failing is not the SMO failing)."""
        try:
            return bool(work())
        except Exception as e:  # noqa: BLE001
            job.log(f"!! {type(e).__name__}: {e}")
            return False

    def stop(self, user: str = "admin") -> Job:
        st = self.state()
        if st.get("phase", "idle") == "idle" or not st.get("installed"):
            raise ValueError("this agent installed no SMO here (it never removes one it did not install)")
        return self._start("stop", st.get("flavour") or "default", user, lambda j: self._leased(j, "stop", self._stop))

    def _leased(self, job: Job, action: str, work) -> bool:
        """`work` changes an SMO of this agent's: under the TossiANAF master's lease on its namespaces (master.held), so the
        SMO ops agent and the TossiANAF agents never repair it at the same time. Refused: said, nothing changed."""
        try:
            with master.held(self.cfg, self.cur.name, action, log=job.log):
                return work(job)
        except master.NotGranted as e:
            job.log(f"!! not started: the platform's change lock was not given ({e}). Try again when that repair is over.")
            return False

    def accept(self, user: str = "admin") -> dict:
        """The operator keeps an SMO that is up with problems as it is: it is watched, and no more is said about it."""
        st = self.state()
        if st.get("phase") not in ("partial", "failing") or not st.get("installed") or not st.get("problems"):
            raise ValueError("there is no SMO up with problems to keep")
        self._set(phase="degraded", accepted=True, accepted_by=user)
        return self.status()

    def would_remove(self) -> list[str]:
        ns = ", ".join(self.cfg.namespaces)
        out = [f"the Helm releases and namespaces of the SMO ({ns})",
               f"the SMO's persistent volumes (storage class {SMO_STORAGE_CLASS}) and the folders /dockerdata-nfs and /dockerdata"]
        out.append("EVERY PersistentVolume of this cluster (uninstall-all.sh, dedicated cluster)" if self.cfg.dedicated_cluster
                   else "no other PersistentVolume of this cluster (a shared cluster: only the SMO's are deleted)")
        return out

    def cancel(self, jid: str) -> Job | None:
        j = next((x for x in self.jobs if x.id == jid and x.state == "running"), None)
        if j:
            j.cancelled = True
            j.runner.cancel()
        return j

    # ---- the deploy -------------------------------------------------------------------------------------------
    def _run(self, job: Job, cmd: str, timeout: int = 600, cwd: str | None = None) -> tuple[int, str]:
        job.log(f"$ {cmd}")
        mine = set(self.cfg.namespaces) | {"openebs"}
        def line(x: str) -> None:
            # the install script prints `kubectl get ns`: the cluster's other namespaces are not the SMO's business
            m = NS_ROW.match(x)
            if not (m and m.group(1) not in mine):
                job.log(x)
        rc, out = job.runner.run(cmd, timeout, on_line=line, cwd=cwd)
        job.log(f"[exit {rc}]")
        return rc, out

    @property
    def _scripts(self) -> str:
        return str(self.cfg.dep_dir / "smo-install" / "scripts")

    def _fetch(self, job: Job) -> bool:
        d, c = str(self.cfg.dep_dir), self.cfg
        ok, _ = self.sh(f"test \"$(git -C {shlex.quote(d)} rev-parse HEAD 2>/dev/null)\" = {c.sha}", 20)
        if ok == 0:
            job.log(f"it/dep is at {c.sha[:8]} already")
            return True
        cmd = (f"set -e; command -v git >/dev/null 2>&1 || apt-get install -y git; test -d {shlex.quote(d)}/.git || git clone --recursive -b {shlex.quote(c.ref)} {shlex.quote(c.repo_url)} {shlex.quote(d)}; "
               f"git -C {shlex.quote(d)} fetch origin {shlex.quote(c.ref)}; git -C {shlex.quote(d)} checkout {c.sha}; "
               f"git -C {shlex.quote(d)} submodule update --init --recursive")
        rc, out = self._run(job, cmd, 1200)
        if rc != 0:
            self._fail(job, f"it/dep could not be fetched: {_last(out)}")
        return rc == 0

    @property
    def hub(self) -> str:
        return images.hub_of(self.cfg.image_hub)

    def _hub_patch(self, job: Job) -> bool:
        """it/dep's install scripts call helm for the operators with their own --set flags, and the charts build some image names no value reaches:
        a patch (images.patch_text) points both at our Docker Hub, and hands Strimzi's operator the cluster's Kubernetes version (read here from
        /version; Strimzi 0.45 cannot read that answer itself from Kubernetes 1.33 on). Applied once: if it is there already
        (`git apply --reverse --check` passes) it is left alone; one made for another account, or by an earlier agent, is taken off first."""
        c, hub = self.cfg, self.hub
        d = shlex.quote(str(c.dep_dir))
        # the patch files are written ON the server the SMO goes on (next to its it/dep clone), through its runner, and git applies them there
        fs = components.CommandFs(self.sh)
        vfile = f"{c.dep_dir}.k8s-version"
        rc, raw = self.sh("kubectl get --raw /version", 30)
        try:
            fs.write(vfile, images.strimzi_version(raw if rc == 0 else ""))
        except ValueError:
            self._fail(job, f"the cluster's Kubernetes version could not be read (kubectl get --raw /version): {_last(raw)}")
            return False
        job.log(f"Strimzi is told the cluster's Kubernetes version ({vfile})")
        new, old = shlex.quote(f"{c.dep_dir}.hub.patch"), shlex.quote(f"{c.dep_dir}.hub-before.patch")
        fs.write(f"{c.dep_dir}.hub.patch", images.patch_text(hub, vfile))
        if self.sh(f"git -C {d} apply --reverse --check {new}", 60)[0] == 0:
            job.log(f"the install scripts already use the Docker Hub account {hub}")
            self._set(hub_patch={"hub": hub, "v": 2})
            return True
        before = (self.state().get("hub_patch") or {}).get("hub")
        # what may be on the clone instead: this patch for another account, or the images-only patch of an earlier agent
        for text in ([images.patch_text(before, vfile)] if before and before != hub else []) + \
                [images.legacy_patch_text(h) for h in dict.fromkeys(x for x in (hub, before) if x)]:
            fs.write(f"{c.dep_dir}.hub-before.patch", text)
            if self.sh(f"git -C {d} apply --reverse --check {old}", 60)[0] == 0:
                self._run(job, f"git -C {d} apply --reverse {old}", 60)
                break
        rc, out = self._run(job, f"git -C {d} apply --check {new} && git -C {d} apply {new}", 60)
        if rc != 0:
            self._fail(job, f"the Docker Hub patch does not apply to it/dep at {c.sha[:8]}: {_last(out)}")
            return False
        job.log(f"the install scripts of it/dep now take every image from the Docker Hub account {hub}")
        self._set(hub_patch={"hub": hub, "v": 2})
        return True

    def _pull_images(self, job: Job, sel: dict) -> bool:
        """Every image of the choice on the server before the install scripts run (pull.py): from Docker Hub, one at a
        time, Docker Hub's "slow down" waited out. An image that still cannot be pulled stops the deploy here, before
        anything is installed. No crictl on the server: the kubelet pulls them during the install, as before."""
        refs = [r["target"] for r in images.required(sel, self.hub)]
        job.log(f"{len(refs)} images, from Docker Hub ({self.hub}), {pull.PARALLEL} at a time")
        pretty = {"@@HERE": "  here already:", "@@PULLED": "  pulled", "@@WAIT": " ", "@@FAILED": "  NOT pulled:"}

        def show(line: str) -> None:
            tag, _, rest = line.partition(" ")
            job.log(f"{pretty[tag]} {rest}" if tag in pretty else line)
        job.log("$ crictl pull (each image of the choice that is not here)")
        rc, out = job.runner.run(pull.script(refs), pull.TIMEOUT_S, on_line=show)
        if job.cancelled:
            return False
        if pull.no_crictl(out):
            job.log("(no crictl on this server: the kubelet pulls the images during the install)")
            return True
        pulled, here, failed = pull.parse(out)
        # one image the line dropped no longer fails the whole deploy (operator 2026-12-07: 69 of 70 pulled, one TLS
        # timeout, 28 min lost): what failed for the line gets a second round, one at a time, now that the line is free
        again = [r for r, w in failed.items() if not pull.missing(w)]
        if again and not job.cancelled:
            job.log(f"{len(again)} of {len(refs)} could not be pulled in the first round: asked again, one at a time")
            rc, out2 = job.runner.run(pull.script(again, parallel=1), pull.TIMEOUT_S, on_line=show)
            if job.cancelled:
                return False
            p2, h2, f2 = pull.parse(out2)
            pulled, here = pulled + p2, here + h2
            failed = {**{r: w for r, w in failed.items() if r not in again}, **f2}
        if failed or len(pulled) + len(here) < len(refs):
            gone = [r for r, w in failed.items() if pull.missing(w)]
            why = "; ".join(f"{r}: {w}" for r, w in list(failed.items())[:3]) or f"the pull stopped (exit {rc})"
            hint = (f"{', '.join(gone[:4])} {'is' if len(gone) == 1 else 'are'} not on Docker Hub ({self.hub}): {images.PUSH_HINT}, then deploy again"
                    if gone else "Docker Hub or this server's line did not answer for them, even after waiting. "
                    f"The {len(pulled) + len(here)} images pulled stay on the server: deploy again and only the missing ones are pulled")
            self._fail(job, f"{len(failed) or len(refs) - len(pulled) - len(here)} of {len(refs)} images could not be pulled ({why}). "
                            f"{hint}; nothing was installed")
            return False
        job.log(f"every image is here: {len(pulled)} pulled now, {len(here)} here already")
        return True

    def _install_k8s(self, job: Job) -> bool:
        """Kubernetes on a server that has none, by it/dep's own tools/setup_k8s/scripts/setup_k8s.sh. That script asks
        "remove any existing cluster? (y/N)" and, answered y, purges kubeadm, kubelet, kubectl and containerd: so it runs only
        on a server where none of them exists, and only as root (it sets up root's kubeconfig, SUDO_USER=root)."""
        c = self.cfg
        if self.sh("test \"$(id -u)\" = 0", 10)[0] != 0:
            self._fail(job, "Kubernetes can be installed only by an agent that runs as root (the systemd service does)")
            return False
        probe = " ".join(f"command -v {b};" for b in c.k8s_leftovers) + " " + " ".join(f"test -e {f} && echo {f};" for f in c.k8s_folders)
        rc, out = self.sh(probe, 20)
        found = [x.strip() for x in out.splitlines() if x.strip()]
        if found:
            self._fail(job, "This server already has Kubernetes or container components (" + ", ".join(found[:6]) + "). The install script "
                       "would remove them, so the agent will not run it. Point the agent at that cluster (TOSSI_SMO_KUBECONFIG) instead.")
            return False
        rc, ip = self.sh("ip -4 route get 1.1.1.1 | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p' | head -1", 10)
        ip = ip.strip()
        if rc != 0 or not ip:
            self._fail(job, "this server's address could not be found (ip route get 1.1.1.1)")
            return False
        work = c.state_dir / "k8s-work"
        self.sh(f"mkdir -p {shlex.quote(str(work))}", 20)           # on the target (this server, or the one the deploy is for)
        script = c.dep_dir / "tools" / "setup_k8s" / "scripts" / "setup_k8s.sh"
        job.log(f"Kubernetes {c.k8s_version} on {ip}: swap is turned off, /etc/fstab and sysctl are edited, containerd, kubeadm and Calico are installed")
        rc, out = self._run(job, f"printf 'y\\n' | SUDO_USER=root bash {shlex.quote(str(script))} --ip-address {ip} --kube-version {c.k8s_version}",
                            c.k8s_timeout_s, cwd=str(work))
        if rc != 0:
            self._fail(job, f"Kubernetes could not be installed: {_last(out)}")
            return False
        self.kubeconfig = "/root/.kube/config"
        self._set(k8s_installed=True, kubeconfig=self.kubeconfig)
        if self.sh("kubectl get nodes", 60)[0] != 0:
            self._fail(job, "Kubernetes was installed but the cluster does not answer (kubectl get nodes)")
            return False
        # kubeadm's kubelet pulls images one at a time ("including waiting" in the pod's events): on a cluster this agent made,
        # let it pull several at once before the SMO's dozens of images are asked for
        kc = shlex.quote(c.kubelet_config)
        self._run(job, f"grep -q '^serializeImagePulls' {kc} || printf 'serializeImagePulls: false\\nmaxParallelImagePulls: {c.parallel_pulls}\\n' >> {kc}; "
                       "systemctl restart kubelet", 120)
        # the install script returns when its pods run, not when the node and the pods are Ready: wait for that, so the check
        # that follows never races a node that is still NotReady
        rc, _ = self._run(job, "kubectl wait --for=condition=Ready nodes --all --timeout=300s", 330)
        if rc != 0:
            self._fail(job, "Kubernetes was installed but its node did not become Ready within 5 minutes")
            return False
        job.log("Kubernetes is up. The agent does not remove it later: only the SMO.")
        return True

    def _fail(self, job: Job, reason: str, problems: list | None = None) -> None:
        job.log(f"!! {reason}")
        self._set(phase="failing", reason=reason, problems=problems or [])

    def _conclude(self, job: Job, reason: str, info: list[dict]) -> bool:
        """The attempts are over and the SMO is not all up. With most of it up it is "up with problems": what is up stays, and
        the operator chooses (keep it, or reinstall: data is wiped). With little of it up, it is failing."""
        snap = self.snap or self.pods() or {"total": 0, "namespaces": []}
        up = sum(1 for n in snap["namespaces"] for p in n["pods"] if p["state"] in ("running", "completed"))
        total = snap["total"]
        if total and 100 * up >= self.cfg.partial_min_up_pct * total:
            job.log(f"The SMO is up with problems: {up} of {total} pods are up. Keep it as it is, or reinstall (all data is wiped).")
            self._set(phase="partial", reason=reason, problems=info, accepted=False)
            return True
        self._fail(job, reason, info)
        return False

    def _deploy(self, job: Job, sel: dict, dirty: bool, install_k8s: bool = False) -> bool:
        c = self.cfg
        name = components.flavour_name(sel)
        # a fresh deploy starts from nothing: what an earlier install left in the state (failed pods, "keep it as it is", the PMS
        # configuration it had applied) says nothing about this one
        st = self._set(phase="deploying", flavour=name, selection=sel, cycle=0, reason="", since=self.clock(), healthy_once=False,
                       attempts=[], by=job.user, problems=[], accepted=False, pms=None, pms_base=None, pms_entries=[], pms_managed=[],
                       pms_applied="", pms_synced_at=0, accepted_by="")
        job.step("Check the cluster")
        rep = self.check(sel, install_k8s)
        for ck in rep["checks"]:
            job.log(f"  {'ok ' if ck['ok'] else 'NO '} {ck['name']}: needs {ck['need']}; found {ck['found']}")
        if rep["verdict"] == "incompatible":
            self._fail(job, "Cannot deploy: " + " ".join(p["text"] for p in rep["problems"] if p["level"] == "block"))
            return False
        if job.cancelled:
            return False
        if dirty:
            job.step("Clean up what an earlier deploy left")
            self._cleanup(job)
        if any(ck["fixable"] and ck["name"].startswith("No operator or storage class") for ck in rep["checks"]):
            job.step("Remove the CRDs an earlier SMO left (unused)")
            self._leftovers(job)
        job.step("Fetch it/dep")
        if not self._fetch(job):
            return False
        if any(ck["name"] == "Kubernetes" and not ck["ok"] for ck in rep["checks"]):
            job.step("Install Kubernetes")
            if not self._install_k8s(job):
                return False
            job.step("Check the cluster again")
            rep = self.check(sel)
            for ck in rep["checks"]:
                job.log(f"  {'ok ' if ck['ok'] else 'NO '} {ck['name']}: needs {ck['need']}; found {ck['found']}")
            if rep["verdict"] == "incompatible":
                self._fail(job, "Cannot deploy: " + " ".join(p["text"] for p in rep["problems"] if p["level"] == "block"))
                return False
        job.step("Use our Docker Hub images")
        if not self._hub_patch(job):
            return False
        job.step("Pull the images")
        if not self._pull_images(job, sel):
            return False
        job.step("Install the prerequisites")
        rc, out = self._run(job, f"bash {shlex.quote(self._scripts)}/layer-0/0-setup-helm3.sh", 1200)
        if rc != 0:
            self._fail(job, f"the prerequisites could not be installed: {_last(out)}")
            return False
        # smo-install's 0-setup-helm3.sh downloads the macOS (darwin) build of the cm-push plugin; on Linux it cannot run. Release
        # mode does not use it, but a plugin that is there and broken is wrong: it is replaced by the Linux build
        rc, _ = self._run(job, "helm cm-push --help >/dev/null 2>&1 || { helm plugin remove cm-push; "
                               "helm plugin install https://github.com/chartmuseum/helm-push --version v0.11.1; }", 300)
        if rc != 0:
            job.log("!! the Linux build of the cm-push plugin could not be installed (release mode does not use it); going on")
        # OpenEBS is the SMO's storage; one that was there before is somebody else's and is never removed
        pre, _ = self.sh("helm list -n openebs -q 2>/dev/null | grep -qx openebs", 30)
        self._set(openebs_preexisting=(pre == 0))
        flavour = components.write_flavour(c.dep_dir, sel, self.hub, None if self.cur.info.get("host") else components.CommandFs(self.sh))
        self._set(installed=True)           # from here on this agent owns what is on the cluster, and only then may it clean up
        for n in range(1, c.max_cycles + 1):
            self._set(cycle=n)
            job.step(f"Install the SMO (attempt {n} of {c.max_cycles})")
            at = {"n": n, "started": self.clock(), "result": "", "reason": ""}
            rc, out = self._run(job, f"bash {shlex.quote(self._scripts)}/layer-2/2-install-oran.sh {flavour}", c.install_timeout_s)
            if job.cancelled:
                return False
            # the install is over: nothing is left to be deployed. Only now does the clock of the pods start, and it starts
            # whatever the script's exit code said (its own `kubectl wait`s time out on a slow image pull and mean little)
            done_at = self.clock()
            reason = ""
            snap = self.pods()
            if rc != 0:
                job.log(f"!! the install script exited with an error: {_last(out)}")
                job.log(f"The deployment is over; the pods decide now: they get {c.fail_grace_s // 60} min to come out of any error state.")
            missing = self._missing_releases(out)
            if missing:
                # a chart the script tried to install is not there (live 2026-12-10: oran-smo's download hit "no route
                # to host"): its pods never appear, so the pods alone would call the SMO up with a part missing
                why = _helm_error(out)
                job.log(f"!! the install did not install {', '.join(missing)}" + (f": {why}" if why else ""))
                reason = f"the install did not install {', '.join(missing)}" + (f" ({why})" if why else "")
            elif rc != 0 and (snap is None or snap["total"] == 0):
                reason = f"the install script exited with an error and nothing was deployed: {_last(out)}"
            else:
                job.step(f"Wait for the pods (attempt {n})")
                verdict, reason = self._converge(job, done_at)
                if verdict == "up":
                    self._configure_pms(job)
                    at.update(result="healthy", ended=self.clock())
                    st = self.state()
                    self._set(phase="healthy", reason="", healthy_once=True, healthy_at=self.clock(), attempts=st["attempts"] + [at])
                    job.log("The SMO is up: every pod is running.")
                    self._tell_master(True, job, "smo-deployed", f"the SMO ({name}) is up on {self.cur.name}")
                    return True
                if verdict == "cancelled":
                    return False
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
                self._cleanup(job)
        return self._conclude(job, f"the SMO did not come up after {c.max_cycles} attempts. Last: {reason}", info)
        return False

    def _pull_fix(self, job: Job, snap: dict, tried: set) -> bool:
        """Pods that cannot pull their image: a reinstall pulls the same way and fails the same way. Placeholder Docker Hub
        credentials in the SMO's pull secrets are emptied (the pull goes anonymous), and those pods are restarted to pull now.
        Once per pod. -> something was done (the wait starts over)."""
        bad = []
        for n in snap["namespaces"]:
            for p in n["pods"]:
                # by the pod's owner (its name without the generated suffix): the restarted pod has a new name, and is not
                # restarted again if it still cannot pull (that is not this cause: the deploy's own verdict takes over)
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

    def _missing_releases(self, out: str) -> list[str]:
        """The Helm releases the install script started ("Release X does not exist. Installing it now.") that Helm does not have."""
        tried = list(dict.fromkeys(TRIED_RELEASE.findall(out or "")))
        if not tried:
            return []
        rc, lst = self.sh("helm list -A -o json 2>/dev/null", 30)
        try:
            have = {r.get("name") for r in json.loads(lst or "[]")} if rc == 0 else None
        except ValueError:
            have = None
        return [] if have is None else [r for r in tried if r not in have]    # Helm unreadable: the pods decide, as before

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

    def _evidence(self, job: Job) -> None:
        """What the failed pods say, kept in the log BEFORE the clean-up wipes them."""
        snap = self.snap or {"failed": [], "pending": []}
        for p in (snap["failed"] or snap["pending"])[:5]:
            ns = next((n["name"] for n in snap["namespaces"] if p in n["pods"]), "")
            job.log(f"-- evidence: {ns}/{p['name']} ({p['why'] or 'not ready'})")
            self._run(job, f"kubectl -n {ns} describe pod {p['name']} | tail -n 25", 60)
            self._run(job, f"kubectl -n {ns} logs {p['name']} --all-containers --tail=20 2>&1 | tail -n 40", 60)

    # ---- clean-up ---------------------------------------------------------------------------------------------
    # the SMO's Kafka objects: Strimzi's topic and user operators hold each one (a finalizer) until they removed it from the
    # broker. With the broker down they never can, and the uninstall scripts' deletes wait forever (live 2026-11-27: 24
    # topics stuck from 09:51, the reinstall's clean-up hung 20 min behind a broker crash-looping on a missing Keycloak realm)
    KAFKA_KINDS = ("kafkatopic", "kafkauser")

    def _release_kafka_objects(self, job: Job) -> None:
        """Before the SMO is removed: its Kafka topics and users let go of Strimzi's finalizer. The broker that holds them is
        removed with them, so nothing is left behind; only the SMO's own namespaces are touched."""
        for ns in SMO_PV_NAMESPACES:
            rc, out = self.sh(f"kubectl get {','.join(self.KAFKA_KINDS)} -n {shlex.quote(ns)} -o name 2>/dev/null", 60)
            names = [n for n in (out or "").split() if n.strip()] if rc == 0 else []
            if not names:
                continue
            patch = shlex.quote('{"metadata":{"finalizers":null}}')
            for n in names:
                self.sh(f"kubectl patch {shlex.quote(n)} -n {shlex.quote(ns)} --type=merge -p {patch}", 30)
            job.log(f"== {ns}: {len(names)} Kafka topics/users let go of Strimzi's hold (the broker goes with them)")

    def _cleanup(self, job: Job) -> bool:
        """uninstall-all.sh on a dedicated cluster. On a shared one only what 2-install-oran.sh makes is removed: its three
        uninstall scripts (not the simulators' or the CI's, whose namespaces are not ours), and the SMO's own volumes instead
        of the one line that deletes every PersistentVolume of the cluster."""
        sc, c = self._scripts, self.cfg
        self._release_kafka_objects(job)
        if c.dedicated_cluster:
            self._run(job, f"bash {shlex.quote(sc)}/uninstall-all.sh", 1800, cwd=sc)
        else:
            for s in ("uninstall-onap", "uninstall-nonrtric", "uninstall-smo"):
                self._run(job, f"bash ./sub-scripts/{s}.sh", 1200, cwd=sc)
            self._run(job, f"kubectl delete -f packages/pre-configuration/smo-sc.yaml --ignore-not-found", 120, cwd=sc)
            if not self.state().get("openebs_preexisting"):
                self._run(job, "helm delete openebs -n openebs", 300)
            rc, out = self.sh("kubectl get pv -o json", 60)
            try:
                pvs = json.loads(out).get("items") or []
            except ValueError:
                pvs = []
            mine = [p["metadata"]["name"] for p in pvs
                    if ((p.get("spec") or {}).get("claimRef") or {}).get("namespace") in SMO_PV_NAMESPACES
                    or (p.get("spec") or {}).get("storageClassName") == SMO_STORAGE_CLASS
                    or p["metadata"]["name"].startswith("nonrtric-pv")]
            for n in mine:
                self._run(job, f"kubectl delete pv {shlex.quote(n)} --wait=false", 120)
            if self._is_cluster_node():
                self._run(job, "sudo -n rm -rf /dockerdata-nfs/* /dockerdata/*", 300)
            else:
                job.log("!! this server is not a node of the cluster: its /dockerdata folders are not touched "
                        "(the SMO's data folders are on the cluster's own nodes)")
        return self._gone(job)

    # the custom resource definitions the SMO's install brings (Helm keeps CRDs when it uninstalls): by the release that put
    # them there, or Strimzi's label (its chart ships them unannotated)
    CRD_RELEASES = ("mariadb-operator-crds", "mariadb-operator", "strimzi-kafka-operator")

    def _leftovers(self, job: Job) -> None:
        """After a Stop: the SMO install's CRDs no object uses any more, and the openebs namespace it made when empty. A
        CRD of a release someone else installed (openebs there before the SMO) or still in use is never touched."""
        rc, out = self.sh("kubectl get crd -o json", 60)
        try:
            crds = json.loads(out).get("items") or [] if rc == 0 else []
        except ValueError:
            crds = []
        ours = set(self.CRD_RELEASES) | ({"openebs"} if not self.state().get("openebs_preexisting") else set())
        rc, ops = self.sh("kubectl get deploy -A -o name 2>/dev/null | grep -c strimzi-cluster-operator", 30)
        strimzi_runs = ops.strip() not in ("", "0")
        for c in crds:
            md = c.get("metadata") or {}
            rel = (md.get("annotations") or {}).get("meta.helm.sh/release-name")
            if not (rel in ours or ((md.get("labels") or {}).get("app") == "strimzi" and not strimzi_runs)):
                continue
            name = md.get("name", "")
            rc, n = self.sh(f"kubectl get {shlex.quote(name)} -A --no-headers 2>/dev/null | wc -l", 30)
            if rc == 0 and n.strip() == "0":
                self._run(job, f"kubectl delete crd {shlex.quote(name)} --wait=false", 60)
        if not self.state().get("openebs_preexisting"):
            rc, n = self.sh("kubectl get all -n openebs --no-headers 2>/dev/null | wc -l", 30)
            if rc == 0 and n.strip() == "0":
                self._run(job, "kubectl delete ns openebs --ignore-not-found --wait=false", 60)

    def _is_cluster_node(self) -> bool:
        """Is this server one of the cluster's nodes? Only then are its /dockerdata folders the SMO's."""
        rc, out = self.sh("kubectl get nodes -o json", 60)
        try:
            nodes = json.loads(out).get("items") or []
        except ValueError:
            return False
        rc, mine = self.sh("hostname -I; hostname", 10)
        local = set(mine.split())
        return any(a.get("address") in local for n in nodes for a in (n.get("status") or {}).get("addresses") or [])

    def _gone(self, job: Job) -> bool:
        """A new install waits until the namespaces of the old one are really gone."""
        end = self.clock() + self.cfg.gone_s
        names = " ".join(self.cfg.namespaces)
        while True:
            rc, out = self.sh(f"kubectl get ns {names} --no-headers 2>/dev/null | wc -l", 30)
            if rc == 0 and out.strip() == "0":
                job.log("the namespaces of the SMO are gone")
                return True
            if self.clock() >= end:
                job.log(f"!! still being deleted after {self.cfg.gone_s // 60} min: {out.strip()} namespace(s)")
                return False
            if job.cancelled:
                return False
            self.sleep(min(10, self.cfg.poll_s))

    def _stop(self, job: Job) -> bool:
        job.step("Remove the SMO")
        self._set(phase="deploying", reason="removing")
        ok = self._cleanup(job)
        if ok and not self.cfg.dedicated_cluster:
            self._leftovers(job)
        if ok:
            self._set(phase="idle", reason="", flavour=None, selection=None, cycle=0, healthy_once=False, attempts=[], since=None, installed=False,
                      pms=None, pms_base=None, pms_entries=[], pms_managed=[], pms_applied="", pms_synced_at=0)
            self._tell_master(False, job, "smo-removed", f"the SMO was removed from {self.cur.name}")
        else:
            self._set(phase="failing", reason="the namespaces of the SMO are still being deleted")
        return ok

    def _tell_master(self, on: bool, job: Job | None = None, kind: str = "", detail: str = "") -> None:
        """The TossiANAF master learns that this server has (or no longer has) an SMO of this agent's, and with a kind, the
        deploy's context for its activity feed (master.py). Never stops anything; said in the job's log when it cannot."""
        name = self.cur.name
        self._announced[name] = self.clock()
        said = self._ops_follow(on)
        if said and job:
            job.log(said)
        if not self.cfg.master_url:
            return                               # no master (a lab, a test): nothing to tell
        why = master.announce(self.cfg, name, on)
        if kind:
            st = self.state()
            master.context(self.cfg, name, kind, detail, {"flavour": st.get("flavour"), "release": self.cfg.ref,
                                                          "sha": str(self.cfg.sha)[:8], "phase": st.get("phase")})
        if why and job:
            job.log(f"(the TossiANAF master was not told: {why}. The agent tells it again within {master.ANNOUNCE_S // 60} min.)")

    def _ops_follow(self, on: bool) -> str:
        """The SMO ops agent runs while this host's SMO does (ops_unit). An SMO on another server is not watched by it:
        it reaches this host's cluster only, which is said in the state, never a guess at another cluster."""
        if not self.cfg.ops_unit:
            return ""
        if not self.cur.info.get("host"):
            if on:
                self._set(ops_agent=f"the SMO ops agent watches this host's cluster only: the SMO on {self.cur.name} is not watched by it")
            return ""
        said = ops_unit.follow(self.cfg.ops_unit, on, self.kubeconfig or "")
        self._set(ops_agent=said if "did not" in said else ("running" if on else "stopped"))
        return said

    # ---- the PMS configuration (pms.py) ------------------------------------------------------------------------
    def _configure_pms(self, job: Job) -> None:
        """The last step of a deploy: the PMS reads a working RIC list. A failure here is said and kept, never a failed deploy."""
        if not (self.state().get("selection") or {}).get("pms", True):
            job.log("the Policy Management Service is not part of this choice: its configuration is left alone")
            return
        job.step("Configure PMS")
        try:
            with self.pms_lock:
                rec = self.pms.sync(job.log, job.step)
            if not rec["ok"]:
                job.log(f"!! the PMS configuration is not complete: {rec['error']}. The SMO itself is up; the agent tries again by itself.")
        except Exception as e:  # noqa: BLE001
            job.log(f"!! the PMS configuration could not be made: {type(e).__name__}: {e}. The SMO itself is up.")

    def _watch_pms(self, phase: str) -> None:
        """A healthy or degraded SMO: when the RICs the RIC agent reports are not what the PMS was given, give it the new list
        (a rewrite of the file only; a first-time fix of an SMO that has none also restarts the PMS once). At most once a minute."""
        st = self.state()
        if phase not in ("healthy", "degraded") or not st.get("installed") or self.job or not (st.get("selection") or {}).get("pms", True):
            return
        if self.clock() - float(st.get("pms_synced_at") or 0) < self.cfg.pms_sync_min_s:
            return
        if not self.pms_lock.acquire(blocking=False):
            return
        try:
            if self.pms.pending():
                self.pms.sync()
        finally:
            self.pms_lock.release()

    # ---- A1: which Near-RT RICs each SMO controls (the operator's choice) --------------------------------------------------
    def _smo_targets(self) -> list[tuple[str, str, dict]]:
        """(server, address, state) of every server with an SMO of this agent's."""
        out = []
        for t in self.targets_of.listing():
            f = (self.cfg.state_dir if t.get("host") else self.cfg.state_dir / "targets" / t["name"]) / "state.json"
            try:
                st = json.loads(f.read_text()) if f.exists() else {}
            except (OSError, ValueError):
                st = {}
            if st.get("installed"):
                out.append((t["name"], t.get("address", ""), st))
        return out

    def a1_view(self) -> dict:
        """Every Near-RT RIC the RIC agent knows, whether this SMO controls it, and which other SMO does."""
        here = self.target()
        try:
            reg = self.pms.registration() or {}
        except Exception as e:  # noqa: BLE001 - the RIC agent down: said, the choices still shown
            reg = {"error": str(e)}
        held: dict = {}
        smos = self._smo_targets()
        key = pms.ric_key                          # the former default name and the new one are the same RIC
        for name, _, st in smos:
            for r in pms.chosen_rics(st):
                held.setdefault(key(r), []).append(name)
        mine_raw = pms.chosen_rics(self.state())
        mine = {key(x) for x in mine_raw}
        names = [r for r in reg.get("rics") or [] if isinstance(r, dict) and r.get("name")]
        known = {key(r["name"]) for r in names}
        rics = [{"name": r["name"], "server": r.get("target", ""), "address": r.get("address", ""), "available": bool(r.get("available")),
                 "chosen": key(r["name"]) in mine, "held_by": [h for h in held.get(key(r["name"]), []) if h != here]} for r in names]
        # a RIC chosen here that the RIC agent no longer reports: shown, so it can be released
        rics += [{"name": n, "server": "", "address": "", "available": False, "chosen": True, "held_by": [], "gone": True}
                 for n in sorted(mine_raw) if key(n) not in known]
        return {"smo": here, "installed": bool(self.state().get("installed")), "rics": rics,
                "smos": [{"name": n, "address": a} for n, a, _ in smos], **({"error": reg["error"]} if reg.get("error") else {})}

    def a1_set(self, ric: str, on: bool, user: str = "admin") -> Job:
        """This SMO takes (on) or releases a Near-RT RIC over A1, then its PMS is synced. A RIC another SMO controls is refused."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", ric or ""):
            raise ValueError("a Near-RT RIC name is needed")
        here, st = self.target(), self.state()
        if not st.get("installed"):
            raise ValueError(f"this agent installed no SMO on {here}")
        if on:
            for name, _, ost in self._smo_targets():
                if name != here and pms.ric_key(ric) in {pms.ric_key(x) for x in pms.chosen_rics(ost)}:
                    raise ValueError(f"{ric} is controlled by the SMO on {name}: release it there first (two SMOs on one RIC "
                                     "delete each other's policies)")
        cur = pms.chosen_rics(st)
        rest = [x for x in cur if pms.ric_key(x) != pms.ric_key(ric)]
        self._set(a1_rics=sorted(set(rest) | {ric}) if on else rest)
        return self.pms_sync(user)

    def pms_sync(self, user: str = "admin") -> Job:
        """The operator's "sync now": the same sync as a job (log and steps), the file is written again even when nothing changed."""
        st = self.state()
        if not st.get("installed") or st.get("phase", "idle") in ("idle", "deploying"):
            raise ValueError("this agent installed no SMO here (it never changes one it did not install)")
        return self._start("pms-sync", st.get("flavour") or "", user, self._pms_job)

    def _pms_job(self, job: Job) -> bool:
        job.step("Configure PMS")
        try:
            with self.pms_lock:
                return bool(self.pms.sync(job.log, job.step, force=True)["ok"])
        except Exception as e:  # noqa: BLE001 - this job never changes what the SMO is (the state's phase): it only says it failed
            job.log(f"!! the PMS configuration could not be made: {type(e).__name__}: {e}")
            return False

    def pms_status(self) -> dict:
        st = self.state()
        live, why = self.pms.live() if st.get("installed") else (None, "no SMO installed by this agent")
        return {"ric_agent": bool(self.cfg.ric_url), "synced": bool(st.get("pms_applied")), "pms": st.get("pms"), "managed": st.get("pms_managed") or [],
                "live": live, "live_error": why}

    # ---- watching (after the first success: never repairing) --------------------------------------------------
    # the umbrella releases smo-install always installs last: both there and every SMO release finished (none pending or
    # failed) = a deploy cut off or cancelled after its install had in fact completed
    UMBRELLA = ("oran-nonrtric", "oran-smo")

    # the umbrella release each choice installs, and its name for the operator
    PARTS = (("oran-nonrtric", "Non-RT RIC", None), ("oran-smo", "SMO topology", None), ("onap", "ONAP", "onap"))

    def _helm_rows(self) -> list | None:
        rc, out = self.sh("helm list -A -o json 2>/dev/null", 30)
        try:
            return json.loads(out) if rc == 0 and out.strip() else ([] if rc == 0 else None)
        except ValueError:
            return None

    def _missing_parts(self, rows: list | None = None) -> list[str]:
        """The parts the operator chose whose release is not installed and finished (an SMO without them is never healthy:
        its pods can all be up while a whole part, ONAP, was never installed). Helm unreadable: nothing said."""
        rows = self._helm_rows() if rows is None else rows
        if rows is None:
            return []
        sel = self.state().get("selection") or {}
        done = {r.get("name") for r in rows if r.get("status") == "deployed"}
        return [label for rel, label, key in self.PARTS if (key is None or sel.get(key)) and rel not in done]

    def _releases_complete(self) -> bool:
        if self.job:
            return False
        rows = self._helm_rows()
        if rows is None:
            return False
        ours = [r for r in rows if r.get("namespace") in self.cfg.namespaces or r.get("name") in self.UMBRELLA]
        return not self._missing_parts(rows) and all(r.get("status") == "deployed" for r in ours)

    def watch_once(self) -> str:
        """One look at the pods of a healthy or degraded SMO, then at its PMS configuration. -> the phase now."""
        phase = self._watch_pods()
        try:
            self._watch_pms(phase)
        except Exception:  # noqa: BLE001 - watching never stops
            pass
        return phase

    def _watch_pods(self) -> str:
        """One look at a healthy or degraded SMO. -> the phase now. Never starts a clean-up: only the operator does."""
        st = self.state()
        # "failing" is looked at again only when it was reached because the attempts ran out (the SMO was fully installed, so
        # what is up now is a fair picture). A deploy that was cut off (the agent restarted) may be half-installed: not touched.
        concluded = st.get("phase") == "failing" and st.get("installed") and (str(st.get("reason", "")).startswith(
            ("the SMO did not come up after", "every pod still failing")) or self._releases_complete()) or st.get("concluded")
        if (st.get("phase") not in ("healthy", "degraded", "partial") and not (st.get("phase") == "failing" and concluded)) or self.job:
            return st.get("phase", "idle")
        snap = self.pods()
        if snap is None:
            return st["phase"]
        missing = self._missing_parts()
        if missing and health.healthy(snap):
            why = f"{', '.join(missing)} {'is' if len(missing) == 1 else 'are'} not installed: deploy again to install what is missing"
            if st["phase"] != "partial" or st.get("reason") != why:
                self._set(phase="partial", reason=why, problems=[why], accepted=False)
            return "partial"
        if st["phase"] == "failing":
            up = sum(1 for n in snap["namespaces"] for p in n["pods"] if p["state"] in ("running", "completed"))
            if health.healthy(snap):
                self._set(phase="healthy", reason="", healthy_once=True, healthy_at=self.clock(), problems=[])
                return "healthy"
            if snap["total"] and 100 * up >= self.cfg.partial_min_up_pct * snap["total"]:
                self._set(phase="partial", reason=st.get("reason", ""), problems=self._explain(snap), accepted=False)
                return "partial"
            return "failing"
        # a pod that cannot pull: the same fix as during a deploy, by the watcher, once per pod (no redeploy for it)
        if st["phase"] in ("partial", "degraded") and self._pull_fix(_Say(), snap, self._pull_tried):
            return st["phase"]
        # what is failing, in words, kept current: an explanation written earlier is not trusted (the pods change)
        prob = self._explain(snap) if snap["failed"] else []
        if st["phase"] in ("partial", "degraded") and prob != st.get("problems"):
            self._set(problems=prob)
        if health.healthy(snap):
            self.bad_looks = 0
            if st["phase"] != "healthy":
                self._set(phase="healthy", reason="")
            return "healthy"
        self.bad_looks += 1
        if self.bad_looks >= 3 and st["phase"] != "partial":
            why = "; ".join(f"{p['name']} ({p['why']})" for p in snap["failed"][:6]) or \
                  f"{len(snap['pending'])} pod(s) are not ready: {', '.join(p['name'] for p in snap['pending'][:4])}"
            self._set(phase="degraded", reason=why)
            return "degraded"
        return st["phase"]

    def watch_all(self) -> None:
        """One look at every server that has an SMO of this agent's (each with its own state)."""
        if self.clock() - getattr(self, "_introduced_at", 0.0) >= master.INTRODUCE_S:
            self._introduced_at = self.clock()                 # this agent in the registry, through the master (MDO)
            master.introduce(self.cfg)
        for t in self.targets_of.listing():
            f = (self.cfg.state_dir if t.get("host") else self.cfg.state_dir / "targets" / t["name"]) / "state.json"
            if not f.exists():
                continue
            try:
                with self.use(t["name"]):
                    self.watch_once()
                    if self.clock() - self._announced.get(t["name"], 0) >= master.ANNOUNCE_S:
                        st = self.state()          # said again: a master that was down or restarted still learns it
                        self._tell_master(bool(st.get("installed")) and st.get("phase") != "idle")
            except Exception:  # noqa: BLE001 - one server's trouble never stops the others
                pass

    def watch_forever(self) -> None:
        while True:
            try:
                self.watch_all()
            except Exception:  # noqa: BLE001 - watching never stops
                pass
            self.sleep(self.cfg.monitor_s)


NS_ROW = re.compile(r"^([a-z0-9][a-z0-9-]*)\s+(Active|Terminating)\s+\S+\s*$")
# what charts put in a pull secret when nobody set credentials (ONAP: global.repositoryCred docker/docker): Docker Hub answers a pull
# that carries it with 401, while the same pull without credentials works (our images are public)
PLACEHOLDER_USERS = ("docker",)
HUB_HOSTS = ("docker.io", "index.docker.io", "registry-1.docker.io", "https://index.docker.io/v1/")
PULL_FAIL = ("ImagePullBackOff", "ErrImagePull")


class _Say:
    """The watcher's log: the agent's own output (journal), as a job's log is during a deploy."""
    def log(self, x: str) -> None:
        print(f"[watch] {x}", flush=True)


def _not_there(text: str, what: str) -> str:
    """kubectl's NotFound for a workload that is not deployed, said plainly (live 12-10: a red kubectl error on the logs)."""
    if "(NotFound)" in (text or "") and len((text or "").strip().splitlines()) <= 2:
        return f"{what} is not deployed on this server: there are no logs to show. Deploy it, then its logs appear here."
    return text


TRIED_RELEASE = re.compile(r'^Release "([^"]+)" does not exist\. Installing it now\.', re.M)


def _helm_error(out: str, n: int = 240) -> str:
    """Helm's first "Error: ..." line in the output ("" if none)."""
    return next((x.strip()[:n] for x in (out or "").splitlines() if x.startswith("Error: ")), "")


def _last(out: str, n: int = 240) -> str:
    lines = [x.strip() for x in (out or "").strip().splitlines() if x.strip()]
    return lines[-1][:n] if lines else "no output"
