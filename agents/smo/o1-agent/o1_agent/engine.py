# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The O1 integration: one click connects a RAN to the SMO, and the agent heals the first connection by itself.

What a deploy of one RAN does (every step is a line of the job's log):
  1 check      what it needs, found against needed (preflight.py); a blocker stops here, nothing is touched
  2 apply      one pod on the RAN's cluster: the NETCONF server and the O1 adapter (manifests.py), and the NodePort SDNC mounts it by
  3 start      the pod is waited for: both images pulled, both containers ready
  4 adapter    the adapter is connected to its NETCONF server and to the gNB
  5 register   the node is mounted in SDNC, and waited for until it is connected with its 3GPP modules usable
  6 PM         the PM job is set to the consumer the admin named (none named: the job stays locked, a warning)
  7 verify     every check along the data path, deep: a change written through SDNC must reach the gNB, and be put back (hops.py)
An attempt that fails is healed only if the agent can heal that failure (a pod, a mount, SDNC), and tried again; at most
`max_cycles` attempts, and only the first time a RAN is connected. A failure that is the RAN's, the admin's or the SMO's to fix
(the gNB is not running, an image is missing, a collector address is wrong) is reported at once, with the cause and the fix.
Once a RAN has been healthy, it is only watched (healthy / degraded): a later fault is shown, never "repaired" by redeploying.

phase: idle | deploying | healthy | degraded | failing
"""
from __future__ import annotations

import json
import os
import re
import shutil
import threading
import time
import uuid
from pathlib import Path

from . import diagnose as dg
from . import hops, manifests, preflight
from .config import Config
from .runner import Runner
from .world import World

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
IP_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
PM_METRICS = ["DlUeThroughput_Cell", "UlUeThroughput_Cell", "VirtualResUtilization", "DLLat_gNB-DU"]
# SDNC's node description of a RAN's NETCONF server
NODE_FIELDS = {"netconf-node-topology:tcp-only": False, "netconf-node-topology:keepalive-delay": 0, "netconf-node-topology:sleep-factor": 1.5,
               "netconf-node-topology:connection-timeout-millis": 20000, "netconf-node-topology:max-connection-attempts": 0,
               "netconf-node-topology:between-attempts-timeout-millis": 2000}


class Busy(Exception):
    pass


class Job:
    def __init__(self, dir_: Path, action: str, ran: str, user: str):
        self.id = time.strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self.action, self.ran, self.user = action, ran, user
        self.state, self.rc, self.started, self.ended = "running", None, time.time(), None
        self.steps: list[dict] = []
        self.dir = dir_ / self.id
        self.dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.dir / "log"
        self.cancelled = False
        self.log(f"$ {action} {ran}  by {user}")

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
        v = {"id": self.id, "action": self.action, "ran": self.ran, "user": self.user, "state": self.state, "rc": self.rc,
             "started": self.started, "ended": self.ended, "steps": self.steps}
        if offset is not None:
            text = self.log_path.read_text(errors="replace") if self.log_path.exists() else ""
            v.update(log=text[offset:], offset=len(text))
        return v

    def finish(self, ok: bool) -> None:
        self.state = "cancelled" if self.cancelled else "ok" if ok else "failed"
        self.rc = 0 if ok else 1
        self.ended = time.time()
        self.mark("done" if ok else "failed")
        self.log(f"\n[{self.state}]")
        (self.dir / "job.json").write_text(json.dumps(self.view()))


class Integrator:
    def __init__(self, cfg: Config, world=None, sleep=time.sleep, clock=time.time):
        self.cfg, self.sleep, self.clock = cfg, sleep, clock
        self.w = world or World(cfg)
        for d in ("jobs", "state", "kubeconfigs"):
            (cfg.state_dir / d).mkdir(parents=True, exist_ok=True, mode=0o700)
        self.jobs: list[Job] = []
        self.lock = threading.Lock()
        self.job: Job | None = None
        self.thread: threading.Thread | None = None
        self._load_jobs()
        for r in self._records().values():           # the agent stopped in the middle of a deploy: nothing is assumed
            st = self.state(r["name"])
            if st.get("phase") == "deploying":
                self._set(r["name"], phase="failing", reason="the agent restarted while the deploy was running; deploy again")

    # ---- storage --------------------------------------------------------------------------------------------------
    def _load_jobs(self) -> None:
        found = sorted((self.cfg.state_dir / "jobs").glob("*/job.json"), reverse=True)
        for f in found[40:]:
            shutil.rmtree(f.parent, ignore_errors=True)
        for f in found[:20]:
            try:
                v = json.loads(f.read_text())
                j = Job.__new__(Job)
                j.__dict__.update(id=v["id"], action=v["action"], ran=v["ran"], user=v["user"], state=v["state"], rc=v["rc"], started=v["started"],
                                  ended=v["ended"], steps=v["steps"], dir=f.parent, log_path=f.parent / "log", cancelled=False)
            except (OSError, ValueError, KeyError):
                continue
            self.jobs.append(j)

    @property
    def _rans_path(self) -> Path:
        return self.cfg.state_dir / "rans.json"

    def _records(self) -> dict:
        try:
            return json.loads(self._rans_path.read_text())
        except (OSError, ValueError):
            return {}

    def _save_records(self, recs: dict) -> None:
        tmp = self._rans_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(recs, indent=1))
        os.replace(tmp, self._rans_path)

    def state(self, name: str) -> dict:
        try:
            return json.loads((self.cfg.state_dir / "state" / f"{name}.json").read_text())
        except (OSError, ValueError):
            return {"phase": "idle", "attempts": [], "events": [], "hops": [], "healthy_once": False}

    def _set(self, name: str, **kw) -> dict:
        st = self.state(name)
        st.update(kw)
        p = self.cfg.state_dir / "state" / f"{name}.json"
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(st, indent=1, default=str))
        os.replace(tmp, p)
        return st

    def event(self, name: str, kind: str, text: str) -> None:
        """The timeline of a RAN (kept, since Kubernetes forgets its events after an hour)."""
        ev = self.state(name).get("events", [])
        ev.append({"t": self.clock(), "kind": kind, "text": text[:300]})
        self._set(name, events=ev[-200:])

    # ---- the RANs -------------------------------------------------------------------------------------------------
    def ran(self, name: str) -> dict:
        r = self._records().get(name)
        if not r:
            raise ValueError("no such RAN")
        return r

    def public(self, r: dict) -> dict:
        return {k: v for k, v in r.items() if k != "kubeconfig"}

    def rans(self) -> list[dict]:
        out = []
        for r in self._records().values():
            st = self.state(r["name"])
            out.append({**self.public(r), "phase": st.get("phase"), "reason": st.get("reason", ""), "since": st.get("since")})
        return out

    def _validate(self, b: dict, existing: dict | None = None) -> dict:
        r = dict(existing or {})
        for k in ("name", "node_ip", "ws_host", "ws_port", "netconf_port_wanted", "pm_target", "context", "ves_host"):
            if k in b and b[k] not in (None, ""):
                r[k] = b[k]
        if "pm_target" in b and b["pm_target"] in (None, ""):
            r["pm_target"] = ""
        name = str(r.get("name", ""))
        if not NAME_RE.fullmatch(name):
            raise ValueError("the name: 2 to 31 characters, lower-case letters, digits and dashes, starting with a letter")
        for k in ("node_ip", "ws_host"):
            v = str(r.get(k, ""))
            m = IP_RE.fullmatch(v)
            if not m or any(int(g) > 255 for g in m.groups()):
                raise ValueError(f"{k}: an IPv4 address")
            r[k] = v
        try:
            r["ws_port"] = int(r.get("ws_port") or 8001)
        except (TypeError, ValueError):
            raise ValueError("ws_port: a number") from None
        if not 1 <= r["ws_port"] <= 65535:
            raise ValueError("ws_port: 1-65535")
        pm = str(r.get("pm_target") or "").strip()
        if pm and not re.fullmatch(r"https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~/%\-]*)?", pm):
            raise ValueError("pm_target: an http(s) address without a login, for example http://192.168.1.50:8080/pm")
        r["pm_target"] = pm
        return r

    def _kubeconfig_ok(self, text: str) -> str | None:
        """A kubeconfig the agent may use: its own credentials inside, and nothing that runs a program or reads a local file."""
        if len(text) > 65536:
            return "the kubeconfig is too big"
        tmp = self.cfg.state_dir / "kubeconfigs" / f".check-{uuid.uuid4().hex[:8]}"
        tmp.write_text(text)
        tmp.chmod(0o600)
        try:
            rc, out = Runner().run(f"kubectl --kubeconfig {tmp} config view --raw -o json", 20)
            if rc != 0:
                return "that is not a kubeconfig"
            try:
                cfg = json.loads(out)
            except ValueError:
                return "that is not a kubeconfig"
            for u in cfg.get("users") or []:
                user = u.get("user") or {}
                if user.get("exec") or user.get("auth-provider"):
                    return "the kubeconfig runs a program to log in (exec or auth-provider): not accepted; use a token"
                if user.get("tokenFile") or user.get("client-certificate") or user.get("client-key"):
                    return "the kubeconfig reads files of this server: embed the token or the certificate in it"
            for c in cfg.get("clusters") or []:
                if (c.get("cluster") or {}).get("certificate-authority"):
                    return "the kubeconfig reads a file of this server: embed the certificate authority in it"
            if not cfg.get("clusters") or not cfg.get("users"):
                return "the kubeconfig has no cluster or no user"
            return None
        finally:
            tmp.unlink(missing_ok=True)

    def add_ran(self, b: dict, user: str = "admin") -> dict:
        recs = self._records()
        r = self._validate(b)
        if r["name"] in recs:
            raise ValueError("a RAN of that name exists")
        text = str(b.get("kubeconfig") or "")
        why = self._kubeconfig_ok(text) if text else "the RAN's kubeconfig is needed (what the onboarding script prints)"
        if why:
            raise ValueError(why)
        p = self.cfg.state_dir / "kubeconfigs" / f"{r['name']}.conf"
        p.write_text(text)
        p.chmod(0o600)
        r["kubeconfig"] = str(p)
        used = {x.get("netconf_node_port") for x in recs.values()}
        want = b.get("netconf_node_port")
        port = int(want) if want else next(x for x in range(self.cfg.node_port_base, 32768) if x not in used)
        if port in used or not 30000 <= port <= 32767:
            raise ValueError("netconf_node_port: 30000-32767 and not used by another RAN")
        r["netconf_node_port"] = port
        r["created"] = self.clock()
        recs[r["name"]] = r
        self._save_records(recs)
        self.event(r["name"], "info", f"RAN added by {user}")
        return self.public(r)

    def update_ran(self, name: str, b: dict, user: str = "admin") -> dict:
        recs = self._records()
        if name not in recs:
            raise ValueError("no such RAN")
        r = self._validate({**b, "name": name}, recs[name])
        recs[name] = r
        self._save_records(recs)
        return self.public(r)

    def remove_ran(self, name: str, user: str = "admin") -> None:
        recs = self._records()
        if name not in recs:
            raise ValueError("no such RAN")
        if self.state(name).get("phase") not in ("idle", "failing") or (self.job and self.job.ran == name):
            raise Busy("stop the RAN first")
        Path(recs[name]["kubeconfig"]).unlink(missing_ok=True)
        recs.pop(name)
        self._save_records(recs)
        (self.cfg.state_dir / "state" / f"{name}.json").unlink(missing_ok=True)

    # ---- SDNC -----------------------------------------------------------------------------------------------------
    def _put_node(self, ran: dict) -> tuple[int, str]:
        node = {"node-id": ran["name"], "netconf-node-topology:host": ran["node_ip"], "netconf-node-topology:port": ran["netconf_node_port"],
                "netconf-node-topology:username": self.cfg.netconf_user, "netconf-node-topology:password": self.cfg.netconf_password, **NODE_FIELDS}
        return self.w.http("PUT", hops.node_url(self.cfg, ran["name"]), self.cfg.sdnc_user, self.cfg.sdnc_password,
                           json.dumps({"network-topology:node": [node]}), "application/yang-data+json", timeout=30)

    def _delete_node(self, ran: dict) -> tuple[int, str]:
        return self.w.http("DELETE", hops.node_url(self.cfg, ran["name"]), self.cfg.sdnc_user, self.cfg.sdnc_password, timeout=30)

    def _put_pm_job(self, ran: dict) -> tuple[int, str]:
        target = ran.get("pm_target") or ""
        attrs = {"administrativeState": "UNLOCKED" if target else "LOCKED", "performanceMetrics": PM_METRICS, "granularityPeriod": 1,
                 "streamTarget": target or "http://pm-consumer-not-set.invalid/"}
        body = {"_3gpp-nr-nrm-gnbcucpfunction:PerfMetricJob": [{"id": hops.dn(ran)["job"], "attributes": attrs}]}
        return self.w.http("PUT", hops.mount_url(self.cfg, ran["name"], hops.job_path(ran)), self.cfg.sdnc_user, self.cfg.sdnc_password,
                           json.dumps(body), "application/yang-data+json", timeout=30)

    def set_pm_target(self, name: str, target: str, user: str = "admin") -> dict:
        r = self.update_ran(name, {"pm_target": target}, user)
        applied = None
        if self.state(name).get("phase") in ("healthy", "degraded"):
            st, text = self._put_pm_job(r)
            applied = {"status": st, "ok": 200 <= st < 300, "detail": "" if 200 <= st < 300 else dg.short(text)}
            self.event(name, "info", f"PM consumer set to {target or '(none)'} by {user}; SDNC answered {st}")
        return {"ran": r, "applied": applied}

    # ---- read: check, status --------------------------------------------------------------------------------------
    def check(self, name: str) -> dict:
        return preflight.run(self.cfg, self.w, self.ran(name), list(self._records().values()))

    def status(self, name: str) -> dict:
        r = self.ran(name)
        st = self.state(name)
        hp = hops.first_problem(st.get("hops") or [])
        return {"ran": self.public(r), "phase": st.get("phase"), "since": st.get("since"), "reason": st.get("reason", ""), "fix": st.get("fix", ""),
                "healthy_once": st.get("healthy_once", False), "attempts": st.get("attempts", []), "hops": st.get("hops", []),
                "hops_at": st.get("hops_at"), "first_problem": hp["id"] if hp else None, "events": (st.get("events") or [])[-40:],
                "job": self.job.id if self.job and self.job.ran == name else None, "images": {"adapter": self.cfg.adapter_image, "netconf": self.cfg.netconf_image}}

    def verify(self, name: str, deep: bool = True) -> dict:
        """Look now (the dashboard's button): every check, deep by default."""
        r = self.ran(name)
        if self.job and self.job.ran == name:
            raise Busy("a job is running for this RAN")
        lk = hops.Look(self.cfg, self.w, r, self.sleep, self.clock)
        h = hops.run(lk, deep=deep, previous_sent=(self.state(name).get("pm_sent")))
        self._record_hops(name, h)
        st = self.state(name)
        # a deploy that failed on something the admin had to fix: once every link passes, the RAN is healthy, no redeploy needed
        if st.get("phase") == "failing" and deep and not hops.first_not_ok(h) and any(x["id"] == "mount" and x["state"] == "ok" for x in h):
            self._set(name, phase="healthy", since=self.clock(), reason=self._notes(name), fix="", healthy_once=True, bad_looks=0)
            self.event(name, "info", "every check passes now: the RAN is healthy (verified after a fix)")
        return self.status(name)

    def _record_hops(self, name: str, h: list[dict]) -> None:
        old = {x["id"]: x["state"] for x in self.state(name).get("hops") or []}
        sent = next((x for x in h if x["id"] == "pm" and x["state"] == "ok"), None)
        kw = {"hops": h, "hops_at": self.clock()}
        ad = None
        if sent:
            m = re.match(r"(\d+) envelope", sent["found"])
            kw["pm_sent"] = int(m.group(1)) if m else None
        self._set(name, **kw)
        for x in h:
            if old and old.get(x["id"]) != x["state"] and x["state"] in ("problem", "ok", "warn") and old.get(x["id"]) is not None:
                self.event(name, "problem" if x["state"] == "problem" else "info", f"{x['title']}: {old.get(x['id'])} -> {x['state']}: {x['found']}")

    # ---- jobs -----------------------------------------------------------------------------------------------------
    def _start(self, action: str, name: str, user: str, target) -> Job:
        with self.lock:
            if self.job:
                raise Busy("a job is running")
            job = Job(self.cfg.state_dir / "jobs", action, name, user)
            self.job = job
            self.jobs.insert(0, job)
            del self.jobs[40:]
        self.thread = threading.Thread(target=self._run_job, args=(job, target), daemon=True, name=f"o1-{action}")
        self.thread.start()
        return job

    def _run_job(self, job: Job, target) -> None:
        ok = False
        try:
            ok = bool(target(job))
        except Exception as e:  # noqa: BLE001 - a failed job is an answer, with its reason in the log
            job.log(f"the agent hit an error: {type(e).__name__}: {e}")
            self._set(job.ran, phase="failing", reason=f"the agent hit an error ({type(e).__name__}); see the job's log", fix="")
        finally:
            job.finish(ok)
            self.job = None

    def join(self, timeout: float = 30) -> None:
        if self.thread:
            self.thread.join(timeout)

    def cancel(self, job_id: str) -> Job | None:
        j = self.job
        if j and j.id == job_id:
            j.cancelled = True
            return j
        return None

    def deploy(self, name: str, user: str = "admin") -> Job:
        ran = self.ran(name)
        first = not self.state(name).get("healthy_once")
        job = self._start("deploy", name, user, lambda j: self._deploy(j, ran, first))
        return job

    def stop(self, name: str, user: str = "admin") -> Job:
        ran = self.ran(name)
        return self._start("stop", name, user, lambda j: self._stop(j, ran))

    # ---- the deploy -----------------------------------------------------------------------------------------------
    def _deploy(self, job: Job, ran: dict, first: bool) -> bool:
        name = ran["name"]
        cycles = self.cfg.max_cycles if first else 1
        self._set(name, phase="deploying", since=self.clock(), reason="", fix="", attempts=[], hops=[])
        self.event(name, "info", f"deploy started by {job.user} ({cycles} attempt(s))")
        job.step("Check")
        report = preflight.run(self.cfg, self.w, ran, list(self._records().values()))
        for c in report["checks"]:
            job.log(f"  [{c['state']:7}] {c['title']}: {c['found']}" + (f"  -> {c['fix']}" if c["fix"] and c["state"] != "ok" else ""))
        if not report["ok"]:
            bad = next(c for c in report["checks"] if c["state"] == "problem")
            self._fail(name, f"{bad['title']}: {bad['found']}", bad["fix"], [])
            job.log("a blocker: nothing was changed")
            return False
        attempts: list[dict] = []
        last: dict | None = None
        for n in range(1, cycles + 1):
            if cycles > 1:
                job.step(f"Attempt {n} of {cycles}")
            problem = self._attempt(job, ran)
            attempts.append({"n": n, "ok": problem is None, "problem": problem and {k: problem[k] for k in ("id", "title", "found", "cause", "fix", "who")}})
            self._set(name, attempts=attempts)
            if job.cancelled:
                self._fail(name, "cancelled", "", attempts)
                return False
            if problem is None:
                self._set(name, phase="healthy", since=self.clock(), reason=self._notes(name), fix="", healthy_once=True)
                self.event(name, "info", "the RAN is connected: every check along the data path passed")
                job.log("\nthe RAN is registered in the SMO, and every check passed")
                return True
            last = problem
            job.log(f"\nattempt {n}: {problem['title']}: {problem['found']}\n  cause: {problem['cause']}\n  fix:   {problem['fix']}  [{problem['who']}]")
            if problem["who"] != "agent" or n == cycles:
                break
            job.step(f"Heal after attempt {n}")
            self._heal(job, ran, problem, n)
        self._fail(name, f"{last['title']}: {last['found']}", last["fix"] + (f" ({last['cause']})" if last.get("cause") else ""), attempts)
        return False

    def _notes(self, name: str) -> str:
        warn = [h for h in self.state(name).get("hops") or [] if h["state"] == "warn"]
        return "; ".join(f"{h['title']}: {h['found']}" for h in warn)

    def _fail(self, name: str, reason: str, fix: str, attempts: list) -> None:
        self._set(name, phase="failing", since=self.clock(), reason=reason, fix=fix, attempts=attempts)
        self.event(name, "problem", f"failed: {reason}")

    def _attempt(self, job: Job, ran: dict) -> dict | None:
        """One attempt. -> None when every check passed, else the hop that is the first broken link."""
        cfg, name = self.cfg, ran["name"]
        lk = hops.Look(cfg, self.w, ran, self.sleep, self.clock)

        job.step("Apply: the NETCONF server and the O1 adapter on the RAN's cluster")
        rc, out = self.w.kubectl(ran, "apply -f -", manifests.render_json(cfg, ran), timeout=60)
        job.log(out.strip())
        if rc != 0:
            why = out.lower()
            diag = ({"cause": "The NodePort is taken by another service on the RAN's cluster.", "fix": "Choose another NETCONF NodePort for this RAN.", "who": "admin"}
                    if "already allocated" in why or "port is already" in why else
                    {"cause": "The cluster refused the manifests (permissions or a webhook).", "fix": "Read the job's log; onboard the RAN again if the account lacks rights.", "who": "admin"})
            return hops.hop("pod", "problem", "kubectl apply failed: " + dg.short(out, 160), "the manifests are applied", diag=diag)

        job.step("Start: wait for both containers")
        p = self._wait(job, lambda: hops.check_pod(hops.Look(cfg, self.w, ran, self.sleep, self.clock)), cfg.pod_ready_s, early=self._pod_gives_up)
        if p["state"] != "ok":
            return p
        job.log(p["found"])

        job.step("Adapter: connected to its NETCONF server and to the gNB")
        gnb_ok = hops.check_ran(lk)["state"] == "ok"
        a = self._wait(job, lambda: hops.check_adapter(hops.Look(cfg, self.w, ran, self.sleep, self.clock), gnb_ok), cfg.adapter_s)
        if a["state"] != "ok":
            return a
        job.log(a["found"])

        job.step("Register in SDNC")
        st, text = self._put_node(ran)
        job.log(f"PUT node {name} -> {st} {dg.short(text, 80)}")
        if st == 0 or st >= 300:
            return hops.hop("mount", "problem", f"SDNC answered {st or 'nothing'} to the registration", "the node is accepted", dg.short(text), dg.mount(st, None, text))
        m = self._wait(job, lambda: hops.check_mount(hops.Look(cfg, self.w, ran, self.sleep, self.clock)), cfg.mount_s)
        if m["state"] != "ok":
            return m
        job.log(m["found"])

        job.step("PM: the consumer")
        if ran.get("pm_target"):
            st, text = self._put_pm_job(ran)
            job.log(f"PM job -> {st}; consumer {ran['pm_target']}")
            if st == 0 or st >= 300:
                return hops.hop("pm", "problem", f"SDNC refused the PM job ({st})", "the PM job is set", dg.short(text), dg.pm_job_missing())
        else:
            self._put_pm_job(ran)    # the job is made, locked
            job.log("no PM consumer is set: the PM job stays locked (set one on the RAN's page)")

        job.step("Verify: every check along the data path")
        t0 = self.clock()
        while True:
            h = hops.run(hops.Look(cfg, self.w, ran, self.sleep, self.clock), deep=True)
            bad = hops.first_not_ok(h)
            for x in h:
                job.log(f"  [{x['state']:7}] {x['title']}: {x['found']}")
            if not bad or self.clock() - t0 > cfg.pm_s or job.cancelled:
                break
            job.log("  looking again: a fresh start can take a moment")
            self.sleep(5)
        self._record_hops(name, h)
        return bad

    def _wait(self, job: Job, check, timeout: int, early=None) -> dict:
        t0, last, seen = self.clock(), None, {}
        while True:
            last = check()
            if last["state"] == "ok" or job.cancelled:
                return last
            if early:
                gone = early(last, seen, self.clock() - t0)
                if gone:
                    return last
            if self.clock() - t0 > timeout:
                job.log(f"gave up after {timeout} s: {last['found']}")
                return last
            self.sleep(5)

    @staticmethod
    def _pod_gives_up(h: dict, seen: dict, waited: float) -> bool:
        """An image that cannot be pulled, or a container that crashes again and again, will not come up by waiting."""
        f = h.get("found", "")
        if "ImagePullBackOff" in f or "ErrImagePull" in f:
            seen["pull"] = seen.get("pull", waited)
            return waited - seen["pull"] > 150 or "manifest unknown" in h.get("evidence", "").lower()
        return "CrashLoopBackOff" in f and waited > 90

    # ---- heal -----------------------------------------------------------------------------------------------------
    def _heal(self, job: Job, ran: dict, problem: dict, n: int) -> None:
        """What the agent can heal: start clean (pod and node), and as the last resort restart SDNC."""
        name = ran["name"]
        job.log(f"heal: remove the pod and the node, then apply again ({problem['id']} was the first broken link)")
        self.event(name, "fix", f"healing after: {problem['title']}: {problem['found']}")
        st, _ = self._delete_node(ran)
        job.log(f"  SDNC node deleted -> {st}")
        self._remove_pod(job, ran)
        if problem["id"] in ("mount", "cm") and n >= 1:
            job.log(f"  the mount did not hold: restart SDNC ({self.cfg.sdnc_pod}), the last resort")
            self.event(name, "fix", f"restarting {self.cfg.sdnc_pod}")
            rc, out = self.w.smo_kubectl(f"-n {self.cfg.sdnc_namespace} delete pod {self.cfg.sdnc_pod} --wait=false", 60)
            job.log("  " + dg.short(out, 160))
            t0 = self.clock()
            while self.clock() - t0 < 600:
                self.sleep(10)
                rc, out = self.w.smo_kubectl(f"-n {self.cfg.sdnc_namespace} get pod {self.cfg.sdnc_pod} -o jsonpath={{.status.containerStatuses[0].ready}}", 30)
                if rc == 0 and out.strip() == "true":
                    st2, _ = self.w.http("GET", f"{self.cfg.sdnc_url}{hops.TOPO}", self.cfg.sdnc_user, self.cfg.sdnc_password, timeout=15)
                    if st2 == 200:
                        job.log("  SDNC is back")
                        break

    def _remove_pod(self, job: Job, ran: dict) -> int:
        """Delete the pod and its port, and wait until the pod is really gone: a pod still shutting down must not be taken for the new one."""
        name = ran["name"]
        rc, out = self.w.kubectl(ran, f"delete deployment,service -l tossi.org/ran={name} --cascade=foreground --wait=true --timeout=120s", timeout=150)
        job.log("  " + dg.short(out, 200))
        t0 = self.clock()
        while self.clock() - t0 < 120:
            r2, o2 = self.w.kubectl(ran, f"get pods -l tossi.org/ran={name} -o name", timeout=30)
            if r2 == 0 and not o2.strip():
                return rc
            self.sleep(3)
        job.log("  the pod is still shutting down after 120 s")
        return rc if rc != 0 else 1

    def _stop(self, job: Job, ran: dict) -> bool:
        name = ran["name"]
        job.step("Remove the node from SDNC")
        st, text = self._delete_node(ran)
        job.log(f"DELETE node {name} -> {st}")
        job.step("Remove the O1 pod and its port")
        rc = self._remove_pod(job, ran)
        ok = rc == 0 and st in (200, 204, 404)
        self._set(name, phase="idle" if ok else "failing", since=self.clock(), reason="" if ok else "could not remove everything; see the job's log",
                  fix="", healthy_once=False, hops=[], attempts=[], pm_sent=None)
        self.event(name, "info", f"stopped by {job.user}")
        return ok

    # ---- watch ----------------------------------------------------------------------------------------------------
    def watch_once(self) -> None:
        """One look at every RAN that is up. After the first success a RAN is only watched, never repaired."""
        for r in list(self._records().values()):
            name = r["name"]
            st = self.state(name)
            if st.get("phase") not in ("healthy", "degraded") or (self.job and self.job.ran == name):
                continue
            h = hops.run(hops.Look(self.cfg, self.w, r, self.sleep, self.clock), deep=False, previous_sent=st.get("pm_sent"))
            self._record_hops(name, h)
            bad = hops.first_problem(h)
            n = st.get("bad_looks", 0)
            if bad:
                n += 1
                self._set(name, bad_looks=n)
                if n >= self.cfg.bad_looks and st["phase"] != "degraded":
                    self._set(name, phase="degraded", since=self.clock(), reason=f"{bad['title']}: {bad['found']}", fix=bad["fix"])
                    self.event(name, "problem", f"degraded: {bad['title']}: {bad['found']} (cause: {bad['cause']})")
            else:
                self._set(name, bad_looks=0)
                if st["phase"] == "degraded":
                    self._set(name, phase="healthy", since=self.clock(), reason=self._notes(name), fix="")
                    self.event(name, "info", "healthy again")

    def watch_forever(self) -> None:
        while True:
            try:
                self.watch_once()
            except Exception:  # noqa: BLE001 - the watcher never stops
                pass
            time.sleep(self.cfg.monitor_s)

    # ---- support bundle -------------------------------------------------------------------------------------------
    def bundle(self, name: str) -> dict:
        """Everything needed to understand a RAN's trouble in one place, secrets stripped."""
        r = self.ran(name)
        out = {"taken": self.clock(), "ran": self.public(r), "state": self.state(name), "images": {"adapter": self.cfg.adapter_image, "netconf": self.cfg.netconf_image},
               "jobs": [j.view() for j in self.jobs if j.ran == name][:5]}
        for j in out["jobs"]:
            pth = self.cfg.state_dir / "jobs" / j["id"] / "log"
            j["log_tail"] = pth.read_text(errors="replace")[-6000:] if pth.exists() else ""
        lk = hops.Look(self.cfg, self.w, r, self.sleep, self.clock)
        out["hops"] = hops.run(lk, deep=False)
        pod = (lk.pod() or {}).get("pod")
        if pod:
            pn = pod["metadata"]["name"]
            out["pod"] = {"status": pod.get("status")}
            for c in ("netconf", "adapter"):
                rc, text = self.w.kubectl(r, f"logs {pn} -c {c} --tail=80", timeout=30)
                out.setdefault("logs", {})[c] = self._redact(text)
            rc, text = self.w.kubectl(r, f"get events --field-selector involvedObject.name={pn} -o json", timeout=30)
            out["events"] = self._redact(text)[-4000:]
        out["adapter_status"] = lk.adapter()[0]
        st, node, text = lk.node()
        out["sdnc_node"] = {"http": st, "node": node}
        return json.loads(self._redact(json.dumps(out, default=str)))

    @staticmethod
    def _redact(text: str) -> str:
        text = re.sub(r"(--(?:netconf|ves)_password[\"',\s:]+)[^\"',\s]+", r"\1<hidden>", text)
        text = re.sub(r"(password[\"']?\s*[:=]\s*[\"']?)[^\"',\s}]+", r"\1<hidden>", text, flags=re.I)
        return re.sub(r"(token[\"']?\s*[:=]\s*[\"']?)[A-Za-z0-9._\-]{20,}", r"\1<hidden>", text, flags=re.I)
