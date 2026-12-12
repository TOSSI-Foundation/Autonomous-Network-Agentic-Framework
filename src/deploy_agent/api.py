# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
api.py — the deploy agent for the TOSSI NMS: the same questions, checks and deploy as `tossi-core`, over HTTP.

  GET  /api/deploy/targets     where TossiCore can go: this host and every server the agents reach, and what is there
  GET  /api/deploy/questions   the question schema (defaults, options, help) and the SIM presets (label + IMSI, no key)
  POST /api/deploy/check       {answers} -> problems in plain words, this server's verdict for every user-plane mode,
                               what would be deployed, the host steps the agent would make (nothing is changed)
  POST /api/deploy/apply       {answers, prepare: true} -> starts the deploy (one at a time); prepare = the user's yes to
                               the host steps /check listed
  GET  /api/deploy/status      deployed or not, the running deploy's progress lines, the last run (that server's)
  GET  /api/deploy/workloads   the core's network functions on that server now (ready, restarts, since, version)
  POST /api/deploy/destroy     {} -> what would be removed; {"confirm": "destroy"} -> removes it
  POST /api/deploy/retry       the last deploy again with the same answers, only after it failed (the NMS copilot)
Every call takes "target" (a server's name; none = this host): check / apply / destroy in the body, status as ?target=.

Secure by default: listens on 127.0.0.1, every call needs TOSSI_DEPLOY_TOKEN (none set = every call refused), request
bodies are never logged, no key is ever in a response. Run: python -m deploy_agent.api
"""
from __future__ import annotations

import hmac
import json
import re
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# a run's lines the NMS gets and last-run.json keeps: all of a run (a core deploy says ~150). Only the last 60 were
# sent, so the job view lost a run's first steps and its times (operator 2026-12-08: "3 steps, 1 min 55 s" for a 6-min run)
RUN_LINES = 1000

from deploy_agent import (blueprint, engine, netplan, preflight, questions, ran_contexts, ranlink, runner, selfupdate, server_connect,
                          subscribers, targets, upf_modes, wizard)

MAX_BODY = 4 * 1024 * 1024
STATE_DIR = os.getenv("TOSSI_DEPLOY_STATE", "/var/lib/tossi/deploy")


class Service:
    """One deploy agent: the blueprint, the host it runs on, the deploy in flight."""

    def __init__(self, run=None, state_dir: str = STATE_DIR, site: str | None = None, nms_factory=None, report=None):
        self._plans: dict[str, list] = {}           # each server's last plan (shown while its deploy runs)
        self.run, self.dir, self.site = run or runner.Local(), state_dir, site or os.getenv("TOSSI_DEPLOY_SITE") or None
        self.nms_factory, self.report = nms_factory, report
        self.lines: list[str] = []
        self._task_line: str | None = None                 # the last task line shown, taken back if it is skipped
        self.running: threading.Thread | None = None
        self.last: dict = {}
        # the last deploy's answers, for a retry after it failed (the copilot): in memory only, never on disk (the
        # answers can carry SIM keys); a restart forgets them, and a retry then needs the Deploy page again
        self._last_apply: dict | None = None
        self.started_at = 0.0                              # when the running (or last) job started: the NMS's timer
        self.last_target: str | None = None                # the server the last run was on
        self.last_host = False                             # ... and whether that was this deploy agent's own server
        self.lock = threading.Lock()
        # the answers a deployed core was read back from (its record + the NMS), per server and deploy: read once
        self._read_back: dict[tuple, dict | None] = {}
        self._linker: ranlink.Linker | None = None
        self._plan = None                              # the network builder's plan runner (plan.py), made on first use
        self._links_seen: tuple[float, dict] | None = None   # the last read of the cores and RAN stacks (20 s)
        self._lmf_notes: set[str] = set()                    # why a cell is not placed: said once (sync_lmf)
        self._load_last()

    # the last run's lines and result, kept on disk: a restart (the self-update right after a deploy) shows them again
    # instead of an empty page (live 2026-12-05 seven: the deploy's lines vanished the moment it ended)
    def _keep_last(self) -> None:
        p = os.path.join(self.dir, "last-run.json")
        try:
            with open(p + ".tmp", "w") as fh:
                os.chmod(p + ".tmp", 0o600)
                json.dump({"lines": self.lines[-RUN_LINES:], "last": self.last, "last_target": self.last_target,
                           "last_host": self.last_host, "action": getattr(self, "action", "deploy")}, fh)
            os.replace(p + ".tmp", p)
        except OSError:
            pass                                    # only what a restart shows: never a reason to fail a run

    def _load_last(self) -> None:
        try:
            with open(os.path.join(self.dir, "last-run.json")) as fh:
                k = json.load(fh)
            self.lines, self.last = list(k.get("lines") or []), dict(k.get("last") or {})
            self.last_target, self.last_host = k.get("last_target"), bool(k.get("last_host"))
            self.action = k.get("action") or "deploy"
        except (OSError, ValueError, AttributeError):
            pass

    def _target(self, name: str | None) -> dict:
        return targets.find(name) if name and name != "host" else dict(targets.HOST)

    def _where(self, t: dict) -> tuple:
        """(the target's runner, the host's runner, its state folder): the core on this host keeps the old folder."""
        if t.get("host"):
            return self.run, self.run, self.dir
        return targets.run_for(t), self.run, os.path.join(self.dir, "targets", t["name"])

    mcx_job: dict = {"state": "none"}

    def _mcx_core(self, name: str | None) -> tuple:
        t, bp, run, ns, k = self._senf_core(name)
        p = ((bp.get("network") or {}).get("plmn") or {})
        mcc, mnc = str(p.get("mcc") or "001"), str(p.get("mnc") or "01")
        return t, bp, run, ns, k, mcc, mnc

    def mcx_view(self, name: str | None) -> dict:
        """TossiCore MCX for the NMS: on or off, running or not, where phones reach it, its users (never a password)."""
        from deploy_agent import mcx_site
        try:
            t, bp, run, ns, k, mcc, mnc = self._mcx_core(name)
        except ValueError as e:
            return {"ok": False, "why": str(e), "enabled": False, "running": False, "users": []}
        out = {"ok": True, "server": t.get("name"), "enabled": bool((bp.get("mcx") or {}).get("enabled")), "running": False,
               "job": Service.mcx_job, "users": [], "access": None}
        rc, js = run(f"{k} get pod -l app=mcx -o json", 30)
        try:
            pods = json.loads(js).get("items") or [] if rc == 0 else []
        except ValueError:
            pods = []
        ready = [p for p in pods if all(c.get("ready") for c in (p.get("status") or {}).get("containerStatuses") or [{}])]
        if ready:
            out["running"] = True
            addr = str((bp.get("mcx") or {}).get("address") or (ready[0].get("status") or {}).get("hostIP") or "")
            out["access"] = mcx_site.access(addr, mcc, mnc)
            # the TOSSI MCX app's setup code for this site (its public CA, no secret): the NMS shows it as a QR code
            rc, ca = run(f"cat {mcx_site.CA_PEM}", 15)
            out["setup"] = mcx_site.setup(addr, mcc, mnc, ca if rc == 0 else "")
            rc, txt = run(f"{k} exec deploy/mcx -c mcx -- mcx-users -file /var/lib/tossi-mcx/users.yaml list", 30)
            out["users"] = mcx_site.parse_list(txt) if rc == 0 else []
        return out

    def mcx_set(self, body: dict) -> tuple[int, dict]:
        """Turn TossiCore MCX on (its step alone) or off (its own undo; its data stays for the next start)."""
        from deploy_agent import mcx_site
        on = bool(body.get("enabled"))
        if self.running and self.running.is_alive():
            return 409, {"ok": False, "why": "a deploy is running: try again when it has finished"}
        if Service.mcx_job.get("state") == "running":
            return 409, {"ok": False, "why": "MCX is being started or stopped already"}
        try:
            t, _, _, _, _, _, _ = self._mcx_core(body.get("target") or None)
        except ValueError as e:
            return 400, {"ok": False, "why": str(e)}
        mcx_site.save(self.dir, on)

        def work():
            Service.mcx_job = {"state": "running", "want": "on" if on else "off", "at": time.time()}
            try:
                st = self._state(t)
                a = self._deployed_answers(t, st)
                d = self._deployer(self._bp(a, t), False, t, answers=a)
                r = d.apply_step("mcx") if on else d.remove_step("mcx")
            except Exception as e:  # noqa: BLE001 — said, never a stack trace
                r = {"ok": False, "why": type(e).__name__}
            Service.mcx_job = {"state": "done" if r.get("ok") else "failed", "want": "on" if on else "off",
                               "at": time.time(), "why": r.get("why", "")}
        threading.Thread(target=work, daemon=True).start()
        return 202, {"ok": True, "note": "MCX starts now (about a minute)" if on else "MCX stops now; its users and data stay for the next start"}

    def senf_switch(self, on: bool, target: str | None = None) -> dict:
        """Sensing on or off on a deployed core (Q132): the choice kept, then the SenF step alone applied, or taken away by
        its own undo; the rest of the core is not touched. -> {ok, changed, why}."""
        from deploy_agent import senf_site
        senf_site.set_enabled(self.dir, on)
        t = self._target(target)
        st = self._state(t)
        a = self._deployed_answers(t, st)
        d = self._deployer(self._bp(a, t), False, t, answers=a)
        return d.apply_step("senf") if on else d.remove_step("senf")

    def mcx_users(self, body: dict) -> tuple[int, dict]:
        """Add a user for a SIM, give a user a new password, or remove one: through the running MCX's own mcx-users.
        A new password is made here and returned once; it is never kept."""
        import shlex

        from deploy_agent import mcx_site
        try:
            t, bp, run, ns, k, mcc, mnc = self._mcx_core(body.get("target") or None)
            action = str(body.get("action") or "")
            user = mcx_site.check_user(body.get("username"))
            f = "-file /var/lib/tossi-mcx/users.yaml"
            if action == "add":
                cmd = f"add {shlex.quote(user)} {shlex.quote(mcx_site.mcptt_id(body.get('imsi'), mcc, mnc))}"
            elif action == "passwd":
                cmd = f"passwd {shlex.quote(user)}"
            elif action == "remove":
                cmd = f"remove {shlex.quote(user)}"
            else:
                raise ValueError("action is add, passwd or remove")
        except ValueError as e:
            return 400, {"ok": False, "why": str(e)}
        pw = mcx_site.new_password() if action in ("add", "passwd") else ""
        # the password never in a process list: on this host through a file only root reads (removed at once); to another
        # server inside the command, which the SSH runner sends on stdin
        tmp = ""
        if pw and isinstance(run, runner.Local) and not isinstance(run, runner.Ssh):
            import tempfile
            fd, tmp = tempfile.mkstemp(prefix="mcx-", dir=self.dir)
            with os.fdopen(fd, "w") as fh:
                fh.write(pw + "\n")
            feed = f"cat {shlex.quote(tmp)} | "
        else:
            feed = f"printf '%s\\n' {shlex.quote(pw)} | " if pw else ""
        try:
            rc, out = run(f"{feed}{k} exec -i deploy/mcx -c mcx -- mcx-users {f} {cmd}", 30)
        finally:
            if tmp:
                os.remove(tmp)
        if rc != 0:
            last = next((x.strip() for x in reversed((out or "").splitlines()) if x.strip()), f"exit {rc}")
            return 200, {"ok": False, "why": last[:300]}
        return 200, {"ok": True, "username": user, **({"password": pw} if pw else {}),
                     "note": "the password is shown this once: give it to the user now" if pw else f"{user} removed"}

    senf_rolled: dict = {"state": "none"}

    def senf_roll(self) -> dict:
        """The SenF settings just saved, applied at once on every deployed TossiCore: its SenF step alone, from the
        answers that core was deployed with (never a form's), in the background. A running deploy takes them itself."""
        if self.running and self.running.is_alive():
            return {"note": "saved: the deploy running now rolls the SenF out with them"}
        ts = [t for t in self.linker().targets_fn() if t.get("deployed")]
        if not ts:
            return {"note": "saved: the first Deploy › TossiCore starts the SenF with them"}

        def work():
            Service.senf_rolled = {"state": "running", "at": time.time()}
            done = []
            for t in ts:
                try:
                    st = self._state(t)
                    a = self._deployed_answers(t, st)
                    r = self._deployer(self._bp(a, t), False, t, answers=a).apply_step("senf")
                except Exception as e:  # noqa: BLE001 — said, never a stack trace
                    r = {"ok": False, "why": f"{type(e).__name__}"}
                done.append({"server": t.get("name"), **r})
            ok = all(x.get("ok") for x in done)
            Service.senf_rolled = {"state": "done" if ok else "failed", "at": time.time(), "servers": done}
        threading.Thread(target=work, daemon=True).start()
        return {"note": "saved, and the SenF restarts with them now (only the SenF; about 15 s)"}

    def _senf_core(self, name: str | None) -> tuple:
        """(target, blueprint, runner, kubectl prefix) of the TossiCore a sensing test runs beside."""
        ts = [t for t in self.linker().targets_fn() if t.get("deployed")]
        t = next((x for x in ts if x.get("name") == name), None) if name else (ts[0] if ts else None)
        if not t:
            raise ValueError(f"no TossiCore deployed{' on ' + name if name else ''}: Deploy › TossiCore first")
        bp = self._bp(None, t)
        run, _, _ = self._where(t)
        ns = bp.get("namespace") or ranlink.CORE_NS
        return t, bp, run, ns, f"{bp.get('kube') or 'kubectl'} -n {ranlink._q(ns)}"

    def senf_test(self, body: dict) -> tuple[int, dict]:
        """Start a sensing test (senf_test): the test AF's Job beside the SenF, replacing an earlier one."""
        import base64

        from deploy_agent import senf_site, senf_test
        if (Service.senf_rolled or {}).get("state") == "running":
            # a test started during a SenF restart subscribes to the pod that is going away, and its subscription goes
            # with it (live 2026-11-28: 201, then nothing): wait for the restart
            return 409, {"ok": False, "why": "the SenF is restarting with the settings just saved: run the test when it is back (about 15 s)"}
        try:
            t, bp, run, ns, k = self._senf_core(body.get("target") or None)
            p = senf_test.plan(body, senf_site.load(self.dir))
        except ValueError as e:
            return 400, {"ok": False, "why": str(e)}
        image = str(blueprint.release_images(bp).get("senf_af") or "")
        if not image:
            return 400, {"ok": False, "why": "this release has no test AF image (release.yaml images.senf_af)"}
        y = base64.b64encode(senf_test.job_yaml(p, image, ns).encode()).decode()
        rc, out = run(f"{k} delete job {senf_test.JOB} --ignore-not-found --wait=true && echo {y} | base64 -d | {k} apply -f -", 90)
        if rc:
            return 200, {"ok": False, "why": f"the Job was not created: {out.strip()[-300:]}"}
        return 200, {"ok": True, "server": t.get("name"), **p,
                     "note": f"the AF {p['af']} asks the SenF for {p['minutes']} min; notifications show here as they come"}

    def senf_test_view(self, name: str | None) -> dict:
        """The sensing test's state and what the AF received."""
        import json as _json

        from deploy_agent import senf_test
        try:
            t, _, run, _, k = self._senf_core(name)
        except ValueError as e:
            return {"ok": False, "why": str(e), "state": "none"}
        rc, js = run(f"{k} get job {senf_test.JOB} -o json", 30)
        if rc:
            return {"ok": True, "server": t.get("name"), "state": "none"}
        try:
            st = _json.loads(js).get("status") or {}
        except ValueError:
            st = {}
        state = ("running" if st.get("active") else "done" if st.get("succeeded") else "failed" if st.get("failed") else "starting")
        _, log = run(f"{k} logs job/{senf_test.JOB} --tail=600", 30)
        return {"ok": True, "server": t.get("name"), "state": state, "started": st.get("startTime"), **senf_test.read_log(log)}

    def _bp(self, answers: dict | None, t: dict | None = None) -> dict:
        bp = blueprint.load(self.site)
        bp = questions.apply_answers(bp, answers) if answers else bp
        t = t or dict(targets.HOST)
        bp = blueprint.for_target(bp, t)
        # the gNBs on other servers linked to this core (ranlink): its UPF routes back to each one (live 2026-11-14:
        # a gNB on three was linked, its downlink had no route in the UPF and every packet was dropped)
        names = {str(t.get("name") or "")} | ({"host", targets.HOST.get("name", "host")} if t.get("host") else set())
        try:
            with open(os.path.join(self.dir, "links.json")) as fh:
                gnbs = ranlink.remote_gnbs(json.load(fh), names)
        except (OSError, ValueError):
            gnbs = []
        if gnbs:
            bp.setdefault("upf", {})["ran_n3"] = gnbs
        # the UPF subnets the network step chose free on this server (Q194): the core, routes and ranlink all use them
        try:
            chosen = ((self._state(t).get("netplan") or {}).get("addressing"))
        except Exception:  # noqa: BLE001 - no record yet: the defaults
            chosen = None
        cur = (bp.get("upf") or {}).get("addressing")
        if isinstance(chosen, dict) and chosen.get("_chosen") and (not cur or cur.get("_chosen")):
            bp.setdefault("upf", {})["addressing"] = chosen
        # TossiCore MCX: on when the operator turned it on (TOSSI Core > MCX); without a choice, on only where it runs
        from deploy_agent import mcx_site
        try:
            ran = "mcx" in (self._state(t).get("steps") or {})
        except Exception:  # noqa: BLE001 — unknown: kept as the blueprint says
            ran = bool((bp.get("mcx") or {}).get("enabled"))
        # this deploy's own yes (the TossiCore page's MCX add-on, Q241) wins: it was overwritten here and MCX never came
        # (live 2026-12-03 three: Review said "Add-ons: IMS - MCX", the run said MCX not wanted)
        bp.setdefault("mcx", {})["enabled"] = True if (answers or {}).get("mcx") == "yes" else mcx_site.enabled(self.dir, ran)
        # the SenF's service area and authorized AFs, as the operator set them in the NMS (Sensing page)
        from deploy_agent import senf_site
        sv = senf_site.load(self.dir)
        if sv["service_area"] or sv["afs"]:
            bp.setdefault("senf", {}).update(sv)
        # the LMF's cells and NTN satellites read from the gNBs connected to this core (sync_lmf): its next Helm deploy
        # renders the same LMF config instead of undoing them
        d = self.dir if t.get("host") else os.path.join(self.dir, "targets", str(t.get("name") or ""))
        try:
            with open(os.path.join(d, "lmf.json")) as fh:
                bp.setdefault("lmf", {})["discovered"] = json.load(fh)
        except (OSError, ValueError):
            pass
        return bp

    def _deployer(self, bp: dict, prepare: bool, t: dict | None = None, answers: dict | None = None) -> engine.Deployer:
        run, host_run, d = self._where(t or dict(targets.HOST))
        return engine.Deployer(bp, run, d, nms_factory=self.nms_factory, say=self._say,
                               report=self.report, confirm=lambda steps: bool(prepare), host_run=host_run,
                               progress=self._progress, answers=answers)

    def targets(self) -> dict:
        """Where TossiCore can be deployed, and whether it is deployed there now."""
        out = []
        for t in targets.listing():
            d = os.path.join(self.dir, "targets", t["name"]) if not t.get("host") else self.dir
            st = {}
            try:
                with open(os.path.join(d, "state.json")) as fh:
                    st = json.load(fh)
            except (OSError, ValueError):
                pass
            out.append({**{k: t.get(k) for k in ("name", "address", "user", "host", "connected", "reachable")},
                        "deployed": st.get("fingerprint") is not None, "record": st.get("record"),
                        # the deployed core's answers (never a key): the NMS starts its form from them, so a deploy
                        # from it keeps every data network and QoS unless they are changed there
                        "answers": self._deployed_answers(t, st)})
        return {"targets": out}

    def _deployed_answers(self, t: dict, st: dict) -> dict | None:
        if engine.saved_answers(st) or not st.get("record"):
            return engine.saved_answers(st)
        key = (t["name"], st.get("fingerprint"))
        if key not in self._read_back:
            try:
                self._read_back[key] = self._deployer(self._bp(None, t), False, t).deployed_answers()
            except Exception:  # noqa: BLE001 — unknown, never a guess
                self._read_back[key] = None
        return self._read_back[key]

    def _say(self, *parts) -> None:
        self.lines.append(f"{time.strftime('%H:%M:%S')} " + " ".join(str(p) for p in parts))
        del self.lines[:-300]

    def _progress(self, title: str, task: str) -> None:
        """What a long step is doing now (the Ansible task it is on): a line of its own, so the NMS never looks stuck.
        An empty task: the one just shown was skipped, so its line goes."""
        if not task:
            if self.lines and self.lines[-1] is self._task_line:
                self.lines.pop()
            return
        line = f"      {task}"
        if not self.lines or not self.lines[-1].endswith(line):
            self._say(line)
            self._task_line = self.lines[-1]

    def questions(self) -> dict:
        return {"schema": questions.SCHEMA,
                "presets": [{"id": k, "label": p.get("label", k), "imsi": str(p["imsi"])}
                            for k, p in blueprint.presets().items()],
                "max_subscribers": questions.MAX_SUBSCRIBERS, "max_custom": questions.MAX_CUSTOM}

    def _state(self, t: dict) -> dict:
        d = os.path.join(self.dir, "targets", t["name"]) if not t.get("host") else self.dir
        try:
            with open(os.path.join(d, "state.json")) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}

    def check(self, answers: dict, target: str | None = None) -> dict:
        a = {**questions.defaults(), **(answers or {})}
        errs = questions.validate(a)
        t = self._target(target)
        st = self._state(t)
        a, kept_dnns, lost = engine.keep_running(a, st.get("record"), self._deployed_answers(t, st))
        if lost:
            errs = [*errs, engine.dropped_says(lost)]
        run, _host_run, sdir = self._where(t)
        bp0 = self._bp(a, t)
        try:                                           # the PF this deploy agent made the UPF's VFs on, by its record
            with open(os.path.join(sdir, "state.json")) as fh:
                saved = json.load(fh)
            np_state, rec = saved.get("netplan") or {}, saved.get("record") or {}
        except (OSError, ValueError):
            np_state, rec, saved = {}, {}, {}
        bp0.setdefault("upf", {})["proven_ports"] = upf_modes.proven_ports(saved)
        if np_state.get("vfs_on"):
            bp0.setdefault("upf", {})["own_vfs_on"] = np_state["vfs_on"]
        bp0.setdefault("upf", {}).update(upf_modes.own_from_record(np_state, rec))   # the whole NICs the UPF holds
        host = upf_modes.probe_for(bp0, run)
        modes = {m: {k: r[k] for k in ("verdict", "summary", "ports")}
                 for m in upf_modes.MODES for r in [upf_modes.check_mode(m, host, a.get("upf_nic") or "auto")]}
        bp = self._bp(a, t)
        # a mode this server cannot run does not block: the deploy says why and runs AF_PACKET (engine._upf_fallback)
        want = a["upf_mode"]
        fb = ({"wanted": want, "mode": engine.Deployer.FALLBACK_UPF_MODE, "why": modes[want]["summary"]}
              if modes[want]["verdict"] == "incompatible" and want != engine.Deployer.FALLBACK_UPF_MODE
              and modes[engine.Deployer.FALLBACK_UPF_MODE]["verdict"] != "incompatible" else None)
        use = fb["mode"] if fb else want
        net = netplan.plan(use, host, bp, {"core_gateway": a.get("core_gateway")})
        out = {"ok": not errs and modes[use]["verdict"] != "incompatible" and net["ok"], "problems": errs,
               "upf_modes": modes, "upf": modes.get(want), "upf_fallback": fb,
               "network": {k: net.get(k) for k in ("ok", "why", "needs", "kind", "ports", "upf_addresses", "host",
                                                   "routes", "nat", "warn")}}
        if not errs:
            sims = subscribers.expand(a.get("subscribers") or {})
            out["summary"] = wizard.summary(a)
            out["subscribers"] = {"count": len(sims), "first": sims[0]["imsi"] if sims else None,
                                  "last": sims[-1]["imsi"] if sims else None}
            d = self._deployer(self._bp(a, t), False, t)
            out["plan"] = d.plan()
            fixes = [c for c in preflight.run(d.bp, run) if not c["ok"] and c.get("fixable") and c.get("cmds")]
            out["host_steps"] = [c["does"] for c in fixes if not c.get("auto")]     # these wait for the user's yes
            out["host_auto"] = [c["does"] for c in fixes if c.get("auto")]          # the deploy agent just does these
        out["kept_dnns"] = kept_dnns            # running networks the form left out: kept as they run
        out["platform"] = []                    # the platform is ./tossi install's, not the core check's (2026-12-05)
        return out

    def _platform(self) -> engine.Deployer | None:
        """The platform (NMS, agents) on this server, when this deploy agent installed it: a deploy brings it up to the
        release first (operator 2026-11-13: one click updates everything the release pins)."""
        return engine.platform_deployer(self.site, self.dir, self.run, nms_factory=self.nms_factory, say=self._say,
                                        report=self.report, confirm=lambda steps: True, progress=self._progress)

    def apply(self, answers: dict, prepare: bool, target: str | None = None) -> tuple[int, dict]:
        a = {**questions.defaults(), **(answers or {})}
        errs = questions.validate(a)
        t = self._target(target)
        st = self._state(t)
        a, kept_dnns, lost = engine.keep_running(a, st.get("record"), self._deployed_answers(t, st))
        if lost:
            errs = [*errs, engine.dropped_says(lost)]
        if errs:
            return 400, {"ok": False, "problems": errs}
        with self.lock:
            if self.running and self.running.is_alive():
                return 409, {"ok": False, "why": "a deploy is already running"}
            if self._linker and self._linker.running():
                return 409, {"ok": False, "link_running": True,
                             "why": f"a RAN is being connected to TossiCore ({self._linker.busy_note()}): deploy when "
                                    f"it has finished, or stop it"}
            sims = subscribers.expand(a.get("subscribers") or {})
            d = self._deployer(self._bp(a, t), prepare, t, answers=a)
            self.lines.clear()
            self.last, self.last_target, self.action = {}, t["name"], "deploy"
            self.last_host = bool(t.get("host"))
            self._say(f"deploying TossiCore on {'this host' if t.get('host') else t['name']}")
            self._last_apply = {"target": t["name"], "answers": dict(answers or {}), "prepare": bool(prepare)}

            def work():
                try:
                    # a TossiCore deploy deploys TossiCore only (operator 2026-11-28): the NMS, the agents and every
                    # domain's deploy agent come from ./tossi install alone, and are not spoken of here (operator
                    # 2026-12-05: the "newer platform parts" note was irrelevant on the core's page, and wrong while the
                    # install's background part was still bringing those parts up)
                    self.last = d.apply(sims)
                    if self.last.get("ok"):
                        ran_servers(say=self._say)       # a server that got Kubernetes now: the TossiRAN tab sees it
                except engine.Busy as e:
                    self.last = {"ok": False, "why": str(e)}
                except Exception as e:  # noqa: BLE001 — the NMS is told, never a stack trace with a key in it
                    self.last = {"ok": False, "why": f"the deploy stopped: {type(e).__name__}"}
                # a fallback is said in the last line too, where the operator looks (not only where it happened)
                fb = d.fallback_said() if self.last.get("ok") else ""
                self.last.update(action="deploy", ended_at=time.time())
                self._say((f"done, but {fb}" if fb else "done") if self.last.get("ok")
                          else f"stopped: {self.last.get('why', '')[:300]}")
                self._keep_last()
            runner.STOP.clear()                     # a new job: an earlier Stop is over
            self.started_at = time.time()
            self.running = threading.Thread(target=work, daemon=True)
            self.running.start()
        return 202, {"ok": True, "started": True, "subscribers": len(sims), "target": t["name"]}

    def kubernetes(self, prepare: bool, target: str | None = None) -> tuple[int, dict]:
        """Kubernetes only, on a server TOSSI RAN cannot use yet because it has no cluster (the RAN Server card's
        "Install Kubernetes", operator 2026-11-17: "like our core agent"): the TossiCore deploy's own checks and kubeadm
        step (engine.Deployer.kubernetes), then the server is a context of the TOSSI RAN deploy agent at once."""
        t = self._target(target)
        with self.lock:
            if self.running and self.running.is_alive():
                return 409, {"ok": False, "why": "a deploy is already running"}
            if self._linker and self._linker.running():
                return 409, {"ok": False, "link_running": True,
                             "why": f"a RAN is being connected to TossiCore ({self._linker.busy_note()}): try again "
                                    f"when it has finished, or stop it"}
            bp = self._bp(None, t)
            bp["steps"] = [s for s in bp.get("steps") or [] if s["name"] in engine.KUBERNETES_STEPS]
            d = self._deployer(bp, prepare, t)
            where = "this host" if t.get("host") else t["name"]
            self.lines.clear()
            self.last, self.last_target, self.action = {}, t["name"], "kubernetes"
            self.last_host = bool(t.get("host"))
            self._say(f"installing Kubernetes on {where}")

            def work():
                try:
                    self.last = d.kubernetes()
                    if self.last.get("ok"):
                        ran_servers(say=self._say)      # a context of the RAN deploy agent now, not in two minutes
                except engine.Busy as e:
                    self.last = {"ok": False, "why": str(e)}
                except Exception as e:  # noqa: BLE001 — the NMS is told, never a stack trace with a key in it
                    self.last = {"ok": False, "why": f"the Kubernetes install stopped: {type(e).__name__}"}
                self.last.update(action="kubernetes", ended_at=time.time())
                self._say(f"done: Kubernetes runs on {where}" if self.last.get("ok")
                          else f"stopped: {self.last.get('why', '')[:300]}")
                self._keep_last()
            runner.STOP.clear()                     # a new job: an earlier Stop is over
            self.started_at = time.time()
            self.running = threading.Thread(target=work, daemon=True)
            self.running.start()
        return 202, {"ok": True, "started": True, "target": t["name"]}

    def _mine(self, t: dict) -> bool:
        """Is the last run this server's? This deploy agent's own server has two names: "host" (before the master lists
        it) and its listed name (192-168-4-62): one server (live 2026-12-03 .62: a run started as "host" was never
        shown to the page that asked by the listed name, which then said a deploy ran on another server)."""
        return self.last_target == t["name"] or (self.last_host and bool(t.get("host")))

    def progress(self, target: str | None = None) -> dict:
        """Only what runs on a server now and how its last run ended — no plan, so nothing is read over SSH (the RAN
        page polls this every few seconds while Kubernetes is installed; live 2026-11-18 the full status, which checks
        every step on the server, took longer than the page waited and the failure of the install was never shown)."""
        t = self._target(target)
        busy = bool(self.running and self.running.is_alive())
        mine = self._mine(t)
        return {"running": busy and mine, "busy_on": (t["name"] if mine else self.last_target) if busy else None,
                "action": getattr(self, "action", "deploy") if mine else None,
                "lines": self.lines[-RUN_LINES:] if mine else [],
                "last": {k: v for k, v in (self.last or {}).items()
                         if k in ("ok", "changed", "stopped_at", "why", "action", "ended_at")} if mine else {},
                "started_at": getattr(self, "started_at", 0.0) if busy else None,
                "target": t["name"]}

    def status(self, target: str | None = None) -> dict:
        t = self._target(target)
        d = self._deployer(self._bp(None, t), False, t)
        # while this server's deploy runs, its own lines say where it is: every step's check is not run again beside it
        # (live 2026-12-05 seven: the page asks every 2 s, each answer ran ~15 kubectl/helm checks next to the deploy's
        # own, the answers took over 30 s and piled up, and the NMS showed "no answer from the deploy agent")
        running_here = bool(self.running and self.running.is_alive()) and self._mine(t)
        st = d.status(plan=not running_here)
        if running_here:
            plan = self._plans.get(t["name"]) or []
        else:
            plan = st.get("plan") or []
            self._plans[t["name"]] = plan
        if self._mine(t) and self.last.get("ok") is False:
            # what a run that stopped later had finished is done (the checks only count a deploy that went through);
            # after a run that went through, the checks say it (a changed release is to do again)
            ran = {x.get("step"): x.get("result") for x in self.last.get("steps") or []}
            plan = [{**p, "status": "done"} if ran.get(p.get("step")) in ("applied", "already done") else p for p in plan]
        # the progress and the last run are those of this server only: another server's page never shows them
        busy = bool(self.running and self.running.is_alive())
        mine = self._mine(t)
        return {"running": busy and mine, "busy_on": (t["name"] if mine else self.last_target) if busy else None,
                "action": getattr(self, "action", "deploy") if mine else None,     # what runs or ran last: deploy | destroy
                "lines": self.lines[-RUN_LINES:] if mine else [],
                "last": {k: v for k, v in (self.last or {}).items()
                         if k in ("ok", "changed", "stopped_at", "why", "action", "ended_at")} if mine else {},
                "deployed": st.get("deployed_fingerprint") is not None, "record": d.state().get("record"),
                "plan": plan, "target": t["name"]}

    def linker(self) -> ranlink.Linker:
        """TossiCore and TossiRAN connected to each other (ranlink): the offers on the Deploy page, and the link made."""
        if self._linker is None:
            def targets_fn() -> list[dict]:
                got = {x["name"]: x for x in self.targets()["targets"]}
                return [{**t, **{k: (got.get(t["name"]) or {}).get(k) for k in ("deployed", "record", "answers")}}
                        for t in targets.listing()]

            def master(path: str) -> dict | None:      # the master's views (open reads): its gNBs on the AMF, its facts
                import urllib.request
                base = os.getenv("TOSSIANAF_MASTER_URL", "http://127.0.0.1:30890").rstrip("/")
                try:
                    with urllib.request.urlopen(f"{base}{path}", timeout=5) as r:
                        return json.loads(r.read() or b"{}")
                except Exception:  # noqa: BLE001 — "not seen yet": the link waits and then says so
                    return None
            self._linker = ranlink.Linker(targets_fn, lambda t: self._bp(None, t), lambda t: self._where(t)[0],
                                          self.run, gnb_fn=lambda: master("/api/v1/agents/gnb"),
                                          facts_fn=lambda: master("/api/v1/agents/facts"),
                                          contexts_refresh=lambda ts: ran_contexts.refresh(ts, targets.run_for),
                                          nms_for=self.nms_factory, state_dir=self.dir)
        return self._linker

    def plan(self):
        """The network builder (Q104): one plan -> TossiCore, the RAN, RIC, SMO and xApps, each by its own deploy agent."""
        if self._plan is None:
            from deploy_agent import plan as plan_mod
            self._plan = plan_mod.Runner(self, self.dir)
        return self._plan

    def links(self, fresh: bool = False) -> dict:
        """What runs where and whether it is connected; read again at most every 20 s (it asks every server's helm)."""
        lk = self.linker()
        if fresh or not self._links_seen or time.time() - self._links_seen[0] > 20:
            self._links_seen = (time.time(), lk.view())
        return {**self._links_seen[1], "job": lk.job, "read_at": self._links_seen[0]}

    def connect(self, offer_id: str) -> tuple[int, dict]:
        if self.running and self.running.is_alive():
            return 409, {"ok": False, "why": "a TossiCore deploy is running: connect when it has finished"}
        code, body = self.linker().start(offer_id)
        self._links_seen = None                        # the next read shows what changed
        return code, body

    def link_cancel(self, confirm: str) -> tuple[int, dict]:
        """Stop the running RAN link job (Connect / Set up on the Deploy page)."""
        if self._linker is None:
            return 409, {"ok": False, "why": "no RAN link job is running"}
        return self._linker.cancel(confirm)

    def prepare_view(self, stack: str, server: str) -> dict:
        return self.linker().prepare_view(stack, server)

    def prepare(self, core: str, server: str, stack: str) -> tuple[int, dict]:
        if self.running and self.running.is_alive():
            return 409, {"ok": False, "why": "a TossiCore deploy is running: set the RAN up when it has finished"}
        if not (core and server and stack):
            return 400, {"ok": False, "why": "core, server and stack are needed"}
        code, body = self.linker().start_prepare(core, server, stack)
        self._links_seen = None
        return code, body

    LMF_NTN_WAIT_S = 90          # how long the LMF pod may take to see a new satellite file (kubelet volume refresh)
    LMF_BACKUPS = 40             # replaced LMF configs kept in the core's state folder (lmf-backup/)

    def sync_lmf(self, say=print, sleep=time.sleep) -> dict:
        """Every deployed TossiCore's LMF knows the cells of the gNBs connected to it (lmfsite): where each cell is,
        and for an NTN cell its satellite. Runs every minute (_follow): the RAN deploy stamps a new ephemeris epoch at
        every deploy, and a stale one puts every Multi-RTT fix tens of km off. Changes the LMF only: its satellite file
        (ConfigMap lmf-ntn, which it reads again when it changes) and, when its cells or positioning change, its config
        (read at start: the LMF alone restarts). What was applied is kept per core (lmf.json) for its next Helm deploy.
        A gNB's settings are never changed here; the site file's lmf.follow_ran: false turns this off."""
        from deploy_agent import lmfsite
        errors: list[str] = []
        lk = self.linker()
        ts = lk.targets_fn()
        host = next((t for t in ts if t.get("host")), dict(targets.HOST))
        try:
            rans = lk.rans(self._bp(None, host), errors)
            cores = lk.cores(ts, errors)
        except Exception as e:  # noqa: BLE001 — not read this round: nothing changes
            return {"ok": False, "why": f"RAN or cores not read: {type(e).__name__}"}
        done: dict[str, str] = {}
        for core in cores:
            t = next((x for x in ts if x.get("name") == core["server"]), None)
            if not t:
                continue
            bp = self._bp(None, t)
            site = bp.get("lmf") or {}
            if site.get("enabled") is False or site.get("follow_ran") is False:
                continue
            # the gNBs whose N2 goes to this core's AMF: their cells are where this core's UEs are. ranlink.status
            # compares a gNB's running config the way the NMS page does (live 2026-11-18: matches(), which is for a
            # stack's saved settings, compared SD 010203 from the gNB with 66051 from the core and found no gNB)
            mine = [r for r in rans if r.get("now") and not r.get("ue_only")
                    and ranlink.status(core, r) in ("linked", "differs")]
            configs = [cfg for r in mine for rel in r.get("releases") or []
                       for cfg in lmfsite.gnb_configs((lk.manifests.get(r["server"]) or {}).get(rel, ""))]
            if not configs:
                continue                              # no gNB connected: the LMF keeps what it has
            p = (bp.get("network") or {}).get("plmn") or {}
            plmn = ({"mcc": str(p["mcc"]), "mnc": str(p["mnc"])} if p.get("mcc") and p.get("mnc") else
                    {"mcc": core["plmn"][:3], "mnc": core["plmn"][3:]})
            try:
                done[core["server"]] = self._apply_lmf(t, bp, lmfsite.plan(configs, plmn, site), site, say, sleep)
            except Exception as e:  # noqa: BLE001 — said; the next round tries again
                done[core["server"]] = f"not applied: {type(e).__name__}: {str(e)[:160]}"
                say(f"LMF on {core['server']}: {done[core['server']]}")
        return {"ok": True, "cores": done, "errors": errors}

    def _apply_lmf(self, t: dict, bp: dict, pl: dict, site: dict, say, sleep) -> str:
        import base64

        import yaml

        from deploy_agent import lmfsite
        run, _, d = self._where(t)
        k = f"{bp.get('kube') or 'kubectl'} -n {ranlink._q(bp.get('namespace') or ranlink.CORE_NS)}"
        path = os.path.join(d, "lmf.json")
        try:
            with open(path) as fh:
                prev = json.load(fh)
        except (OSError, ValueError):
            prev = {}

        def put(text: str, dest: str) -> str:            # a file on the core's server, its text never in the shell
            return f"echo {base64.b64encode(text.encode()).decode()} | base64 -d > {dest}"

        said: list[str] = []
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())

        def keep(name: str, text: str) -> None:          # a copy of every config replaced, to roll it back by hand
            if not text.strip():
                return
            bdir = os.path.join(d, "lmf-backup")
            os.makedirs(bdir, exist_ok=True)
            with open(os.path.join(bdir, f"{stamp}-{name}"), "w") as fh:
                fh.write(text)
            for old in sorted(os.listdir(bdir))[:-self.LMF_BACKUPS]:   # the newest LMF_BACKUPS files stay
                os.remove(os.path.join(bdir, old))

        # 1. the satellites first: an LMF that starts with NTN on reads them at once
        sats = lmfsite.satellites_yaml(pl["satellites"]) if pl["satellites"] else ""
        sats_dg = lmfsite.digest(sats) if sats else prev.get("satellites", "")
        if sats and sats_dg != prev.get("satellites"):
            rc, old = run(f"{k} get configmap lmf-ntn -o jsonpath='{{.data.satellites\\.yaml}}'", 30)
            keep("satellites.yaml", old if rc == 0 else "")
            tmp = "/tmp/tossi-lmf-ntn.yaml"
            rc, out = run(f"{put(sats, tmp)} && {k} create configmap lmf-ntn --from-file=satellites.yaml={tmp} "
                          f"--dry-run=client -o yaml | {k} apply -f - ; rc=$?; rm -f {tmp}; exit $rc", 60)
            if rc != 0:
                raise RuntimeError(f"the satellite file (ConfigMap lmf-ntn) not written: {out.strip()[-160:]}")
            # an annotation makes the kubelet refresh the pod's ConfigMap volume now, not up to a minute later
            run(f"{k} annotate pod -l app=lmf --overwrite tossi.org/lmf-ntn={sats_dg}", 30)
            epoch = pl["satellites"][0]["epoch"].rstrip("Z")
            seen = False
            for _ in range(max(1, self.LMF_NTN_WAIT_S // 5)):
                rc, out = run(f"{k} exec deploy/lmf -- cat {lmfsite.SATELLITES_FILE}", 30)
                if rc == 0 and epoch in out:
                    seen = True
                    break
                sleep(5)
            said.append(f"satellite file for epoch {epoch}Z written"
                        + ("" if seen else f", not seen in the LMF pod after {self.LMF_NTN_WAIT_S} s"))
        # 2. its config: cells and positioning (read at start, so the LMF restarts — the LMF alone)
        rc, cur = run(f"{k} get configmap lmf -o jsonpath='{{.data.lmfcfg\\.yaml}}'", 30)
        if rc != 0 or not cur.strip():
            raise RuntimeError("the LMF's config (ConfigMap lmf) not read")
        new = lmfsite.render_lmfcfg(cur, pl, site)
        if yaml.safe_load(new) != yaml.safe_load(cur):
            keep("lmfcfg.yaml", cur)
            tmp = "/tmp/tossi-lmf-patch.json"
            rc, out = run(f"{put(json.dumps({'data': {'lmfcfg.yaml': new}}), tmp)} && {k} patch configmap lmf "
                          f"--type merge --patch-file {tmp}; rc=$?; rm -f {tmp}; exit $rc", 60)
            if rc != 0:
                raise RuntimeError(f"the LMF's config not changed: {out.strip()[-160:]}")
            rc, out = run(f"{k} rollout restart deployment/lmf && {k} rollout status deployment/lmf --timeout=180s", 240)
            said.append(f"{len(pl['cells'])} cell(s), Multi-RTT over NTN {'on' if pl['ntn'] else 'off'}: LMF restarted"
                        + ("" if rc == 0 else f", not ready yet ({out.strip()[-120:]})"))
        # 3. kept for the core's next Helm deploy (core.lmf), so an upgrade renders the same config instead of undoing it
        rec = {"cells": pl["cells"], "ntn": lmfsite.positioning(pl["ntn"], site)["ntn"], "satellites": sats_dg}
        if {x: prev.get(x) for x in rec} != rec:
            os.makedirs(d, exist_ok=True)
            with open(path, "w") as fh:
                json.dump({**rec, "at": int(time.time())}, fh, indent=1)
        for n in pl["notes"]:
            if n not in self._lmf_notes:
                self._lmf_notes.add(n)
                say(f"LMF on {t.get('name')}: {n}")
        if said:
            say(f"LMF on {t.get('name')}: " + "; ".join(said))
        return "; ".join(said) or "up to date"

    def sync_ran_watch(self, say=print, deployed=None) -> dict:
        """A TossiRAN stack running on a server is watched there, so its CU and DU agents start; a server whose TossiRAN
        stacks are all gone is not watched any more — only what this agent reported itself is ever withdrawn (operator
        2026-11-14: "why are my CU/DU agents not running when my RAN stack is running?": the RAN deploy agent deploys,
        and nobody told the master). A gNB TossiRAN did not deploy (foreign) is never reported."""
        from deploy_agent import report as reportmod
        deployed = deployed or reportmod.deployed
        path = os.path.join(self.dir, "ran-watch.json")
        try:
            with open(path) as fh:
                told = set(json.load(fh))
        except (OSError, ValueError):
            told = set()
        errors: list[str] = []
        host = next((t for t in targets.listing() if t.get("host")), dict(targets.HOST))
        try:
            rans = self.linker().rans(self._bp(None, host), errors)
        except Exception as e:  # noqa: BLE001 — not read this round: nothing changes
            return {"ok": False, "why": f"RAN stacks not read: {type(e).__name__}"}
        if errors and not rans:
            return {"ok": False, "why": "; ".join(errors)[:200]}
        running = {str(r["server"]) for r in rans if r.get("stack") and not r.get("foreign")}
        changed = {}
        for server in sorted(running - told):
            why = deployed(server, "tossiran", True, this_host=server == "host")
            if not why:
                told.add(server)
                changed[server] = "watched"
                say(f"TOSSI Agents watch TossiRAN on {server}: its CU and DU agents start")
        for server in sorted(told - running):
            why = deployed(server, "tossiran", False, this_host=server == "host")
            if not why:
                told.discard(server)
                changed[server] = "not watched"
                say(f"TOSSI Agents stop watching TossiRAN on {server}: no TossiRAN stack runs there any more")
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(sorted(told), fh)
        os.replace(tmp, path)
        return {"ok": True, "running": sorted(running), "changed": changed}

    def workloads(self, target: str | None = None) -> dict:
        t = self._target(target)
        return {**self._deployer(self._bp(None, t), False, t).workloads(), "target": t["name"]}

    # an agent the page's switch turns on but that is not on this server yet (operator 2026-12-05: "it shows a block sign,
    # what is its use if it can't run it"): the platform step that installs it, alone
    INSTALLS = {"tossi-ran-deploy": "ran-agent", "tossi-smo-deploy": "smo-agent", "tossi-smo-ops": "smo-ops-agent",
                "tossi-ric-deploy": "ric-agent", "tossi-xapp-deploy": "ric-agent", "tossi-ric-ops": "ric-agent",
                "tossi-o1-agent": "o1-agent"}

    def agent_install(self, unit: str | None = None) -> tuple[int, dict]:
        """POST {unit}: install that agent on this server (its platform step alone, in the background; what runs stays).
        GET (unit None): each install asked here, {unit: {state: running | done | failed, why}}."""
        if not hasattr(self, "installs"):
            self.installs = {}
        if unit is None:
            return 200, {"installs": self.installs}
        unit = unit.removesuffix(".service")
        step = self.INSTALLS.get(unit)
        if not step:
            return 400, {"ok": False, "why": f"{unit} is not an agent this deploy agent installs"}
        if (self.installs.get(unit) or {}).get("state") == "running":
            return 200, {"ok": True, "said": "already installing"}
        p = self._platform()
        if p is None:
            return 409, {"ok": False, "why": "the platform here was not installed by ./tossi install: install the agents with it"}
        self.installs[unit] = {"state": "running", "why": "", "step": step, "at": time.time()}

        def work():
            try:
                r = p.apply_step(step)
                self.installs[unit] = {"state": "done" if r.get("ok") else "failed", "why": r.get("why", ""), "step": step,
                                       "at": time.time()}
            except Exception as e:  # noqa: BLE001 — the page is told, never a stack trace
                self.installs[unit] = {"state": "failed", "why": f"the install stopped: {type(e).__name__}", "step": step,
                                       "at": time.time()}
        threading.Thread(target=work, daemon=True).start()
        return 202, {"ok": True, "step": step}

    # The platform parts the NMS governs (operator 2026-12-07: "the agents are a part of the NMS: the NMS controls them
    # fully, and if one is down the NMS redeploys it"): their state, and one of them installed or redeployed alone, in
    # the background. Never the NMS itself, Kubernetes or the images: the NMS does not take away what it runs on.
    PLATFORM_STEPS = ("agents", "monitoring", "learning", "agent-control", "ran-agent", "ran-services", "smo-agent",
                      "smo-ops-agent", "ric-agent", "o1-agent")
    PLATFORM_VIEW_S = 20                    # a plan runs every step's check: kept a short while, a page polls

    def platform_view(self) -> tuple[int, dict]:
        """GET: {installed, steps: [{step, title, status: done | will-run | ...}], jobs: {step: {state, action, why}}}."""
        jobs = self.__dict__.setdefault("platform_jobs", {})
        p = self._platform()
        if p is None:
            return 200, {"installed": False, "why": "the platform here was not installed by ./tossi install", "steps": [],
                         "jobs": jobs}
        cached = self.__dict__.get("_platform_plan")
        running = any(j.get("state") == "running" for j in jobs.values())
        if not cached or running or time.time() - cached[0] > self.PLATFORM_VIEW_S:
            steps = [x for x in p.plan() if x.get("step") in self.PLATFORM_STEPS]
            cached = self._platform_plan = (time.time(), steps)
        return 200, {"installed": True, "steps": cached[1], "jobs": jobs}

    # Every job this agent runs, or ran last, in one short answer (operator 2026-12-08: the NMS top bar shows every
    # running deploy job on every page): only what it keeps in memory, so nothing is read on a server and no check runs.
    # A job: {id, kind, action, name, server, state: running | ok | failed | cancelled, started, ended, step, why};
    # kind: core | plan | platform | install | mcx | link. The core's lines while it runs, for the NMS to find its step.
    def jobs_view(self) -> dict:
        jobs: list[dict] = []
        busy = bool(self.running and self.running.is_alive())
        last = self.last or {}
        if busy or last.get("ended_at"):
            action = (getattr(self, "action", None) if busy else last.get("action")) or "deploy"
            jobs.append({"id": f"core:{self.started_at}", "kind": "core", "action": action, "name": "TossiCore",
                         "server": self.last_target or "host", "state": "running" if busy else "ok" if last.get("ok") else "failed",
                         "started": self.started_at or None, "ended": None if busy else last.get("ended_at"),
                         "why": "" if busy else str(last.get("why") or "")[:200], "lines": self.lines[-RUN_LINES:] if busy else []})
        pj = self.plan().job
        if pj:
            run = next((x for x in pj.get("steps") or [] if x.get("state") == "running"), None)
            jobs.append({"id": f"plan:{pj.get('id')}", "kind": "plan", "action": pj.get("kind") or "deploy", "name": "network",
                         "server": "", "state": {"interrupted": "failed"}.get(pj.get("state"), pj.get("state")),
                         "started": pj.get("started"), "ended": pj.get("ended"), "step": (run or {}).get("title", "")})
        # a platform part or an agent install keeps one time: when it started while it runs, when it ended after
        for kind, rows in (("platform", self.__dict__.get("platform_jobs") or {}), ("install", getattr(self, "installs", {}))):
            for name, j in rows.items():
                busy_ = j.get("state") == "running"
                jobs.append({"id": f"{kind}:{name}", "kind": kind, "action": j.get("action") or "install", "name": name,
                             "server": "host", "state": "running" if busy_ else "ok" if j.get("state") == "done" else "failed",
                             "started": j.get("at") if busy_ else None, "ended": None if busy_ else j.get("at"),
                             "why": str(j.get("why") or "")[:200]})
        mj = Service.mcx_job
        if mj.get("state") in ("running", "done", "failed"):
            busy_ = mj["state"] == "running"
            jobs.append({"id": "mcx", "kind": "mcx", "action": "start" if mj.get("want") == "on" else "stop", "name": "MCX",
                         "server": "", "state": "running" if busy_ else "ok" if mj["state"] == "done" else "failed",
                         "started": mj.get("at") if busy_ else None, "ended": None if busy_ else mj.get("at"),
                         "why": str(mj.get("why") or "")[:200]})
        lj = self._linker.job if self._linker else None
        if lj:
            # "prepare:<core>:<server>:<stack>" sets a RAN stack up for a core; any other id connects a running one
            part = str(lj.get("id") or "").split(":")
            prep = part[0] == "prepare" and len(part) == 4
            jobs.append({"id": f"link:{lj.get('id')}", "kind": "link", "action": "prepare" if prep else "connect",
                         "name": part[3] if prep else str(lj.get("id") or ""), "server": part[2] if prep else "",
                         "state": lj.get("state"), "started": lj.get("started"), "ended": lj.get("ended")})
        return {"ok": True, "now": time.time(), "jobs": jobs}

    def platform_step(self, step: str, action: str) -> tuple[int, dict]:
        """POST {step, action: install | redeploy}: install runs the step when it is not in place; redeploy runs it even
        when its check passes (what was stopped, deleted or changed by hand comes back as the release has it)."""
        jobs = self.__dict__.setdefault("platform_jobs", {})
        if step not in self.PLATFORM_STEPS:
            return 400, {"ok": False, "why": f"{step or 'that'} is not a part this deploy agent installs for the NMS"}
        if action not in ("install", "redeploy"):
            return 400, {"ok": False, "why": "action is install or redeploy"}
        if (jobs.get(step) or {}).get("state") == "running":
            return 200, {"ok": True, "said": "already running"}
        p = self._platform()
        if p is None:
            return 409, {"ok": False, "why": "the platform here was not installed by ./tossi install: install it with it first"}
        jobs[step] = {"state": "running", "action": action, "why": "", "at": time.time()}
        self.__dict__.pop("_platform_plan", None)

        def work():
            try:
                r = p.apply_step(step, force=action == "redeploy")
                jobs[step] = {"state": "done" if r.get("ok") else "failed", "action": action, "why": r.get("why", ""),
                              "changed": bool(r.get("changed")), "at": time.time()}
            except engine.Busy:
                jobs[step] = {"state": "failed", "action": action, "at": time.time(),
                              "why": "another install or deploy runs on this server: try again when it ends"}
            except Exception as e:  # noqa: BLE001 — the page is told, never a stack trace
                jobs[step] = {"state": "failed", "action": action, "why": f"it stopped: {type(e).__name__}", "at": time.time()}
            self.__dict__.pop("_platform_plan", None)
        threading.Thread(target=work, daemon=True).start()
        return 202, {"ok": True, "step": step, "action": action}

    def retry(self, target: str | None = None) -> tuple[int, dict]:
        """The last deploy again, with the same answers, only after it FAILED on that server and nothing runs (the NMS
        copilot's safe fix; "Deploy again goes on from there", as after a Stop). Never a first deploy, never after one
        that went through, never with answers it was not given."""
        t = self._target(target)
        with self.lock:
            busy = bool(self.running and self.running.is_alive())
            last, mine = dict(self.last or {}), self.last_target == t["name"]
            saved = self._last_apply if (self._last_apply or {}).get("target") == t["name"] else None
        if busy:
            return 409, {"ok": False, "why": "a deploy or destroy runs now"}
        if not mine or last.get("action") != "deploy" or last.get("ok") is not False:
            return 409, {"ok": False, "why": f"the last deploy on {t['name']} did not fail: nothing to retry"}
        if not saved:
            return 409, {"ok": False, "why": "the deploy agent restarted since that deploy: deploy again from the Deploy page"}
        return self.apply(saved["answers"], saved["prepare"], t["name"])

    def cancel(self, confirm: str) -> tuple[int, dict]:
        """Stop the running TossiCore deploy (Q260, operator 2026-12-03: "I don't even have a cancel option"): as Ctrl+C
        in a terminal, the command that runs ends (with its children), no further step starts, what is done stays;
        Deploy again goes on from there. {} = what would stop; confirm "stop" = stop it. A destroy is never stopped
        half-way."""
        with self.lock:
            if not (self.running and self.running.is_alive()):
                return 409, {"ok": False, "why": "no deploy is running"}
            if self.action == "destroy":
                return 409, {"ok": False, "why": "a destroy is running: it is not stopped half-way"}
            if confirm != "stop":
                return 200, {"ok": True, "running": self.action or "deploy", "target": self.last_target}
            if runner.STOP.is_set():
                return 200, {"ok": True, "said": "already stopping"}
            runner.STOP.set()
        n = runner.stop_all()
        self._say("")
        self._say("=== STOP asked: " + ("the running step ends now" if n else "no further step starts")
                  + "; what is done stays")
        return 202, {"ok": True}

    def destroy(self, confirm: str, target: str | None = None) -> tuple[int, dict]:
        t = self._target(target)
        d = self._deployer(self._bp(None, t), False, t)
        if confirm != "destroy":
            return 200, d.destroy(dry=True)
        # in the background like a deploy: the page follows its lines and says how it ended (live 2026-11-13: it ran 3-4
        # minutes inside one request, the page said "Sending..." and nothing when it was over)
        with self.lock:
            if self.running and self.running.is_alive():
                return 409, {"ok": False, "why": "a deploy is running"}
            if self._linker and self._linker.running():
                return 409, {"ok": False, "link_running": True,
                             "why": f"a RAN is being connected to TossiCore ({self._linker.busy_note()}): destroy "
                                    f"when it has finished, or stop it"}
            self.lines.clear()
            self.last, self.last_target, self.action = {}, t["name"], "destroy"
            self.last_host = bool(t.get("host"))
            self._say(f"destroying TossiCore on {'this host' if t.get('host') else t['name']}")

            def work():
                try:
                    r = d.destroy(dry=False)
                    self.last = {k: v for k, v in r.items() if k in ("ok", "why", "stopped_at")}
                except Exception as e:  # noqa: BLE001 — said on the page, never a stack trace
                    self.last = {"ok": False, "why": f"the destroy stopped: {type(e).__name__}"}
                self.last.update(action="destroy", ended_at=time.time())
                self._say("done: TossiCore removed" if self.last.get("ok")
                          else f"stopped: {str(self.last.get('why') or '')[:300]}")
                self._keep_last()
            runner.STOP.clear()                     # a new job: an earlier Stop is over
            self.started_at = time.time()
            self.running = threading.Thread(target=work, daemon=True)
            self.running.start()
        return 202, {"ok": True, "started": True, "target": t["name"]}


def handler(svc: Service, token: str):
    class H(BaseHTTPRequestHandler):
        server_version = "tossi-deploy"

        def log_message(self, fmt, *args):          # method + path + status only; never a body
            pass

        def _send(self, code: int, body: dict) -> None:
            raw = json.dumps(body, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authed(self) -> bool:
            got = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
            if not token or not got or not hmac.compare_digest(got, token):
                self._send(401, {"ok": False, "why": "a valid deploy token is required"})
                return False
            return True

        def _body(self) -> dict | None:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                self._send(413, {"ok": False, "why": "request too large"})
                return None
            try:
                return json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                self._send(400, {"ok": False, "why": "the body is not JSON"})
                return None

        def do_GET(self):  # noqa: N802
            self._safe(self._get)

        def do_POST(self):  # noqa: N802
            self._safe(self._post)

        def _safe(self, fn) -> None:
            """Every error is an answer the NMS can show, never a dropped connection or a trace (it could hold a key)."""
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                try:
                    self._send(500, {"ok": False, "why": f"the deploy agent hit an error ({type(e).__name__})"})
                except Exception:  # noqa: BLE001 — the client went away
                    pass

        def _get(self):
            if not self._authed():
                return
            path, _, qs = self.path.partition("?")
            query = dict(x.split("=", 1) for x in qs.split("&") if "=" in x)
            if path == "/api/deploy/targets":
                return self._send(200, svc.targets())
            if path == "/api/deploy/questions":
                return self._send(200, svc.questions())
            if path == "/api/deploy/status":
                if query.get("light") == "1":
                    return self._send(200, svc.progress(query.get("target") or None))
                return self._send(200, svc.status(query.get("target") or None))
            if path == "/api/deploy/mcx":                     # TossiCore MCX: on/off, where to reach it, its users
                return self._send(200, svc.mcx_view(query.get("target") or None))
            if path == "/api/deploy/senf/test":              # the sensing test: its state and the notifications
                return self._send(200, svc.senf_test_view(query.get("target") or None))
            if path == "/api/deploy/senf":                   # the SenF's service area and authorized AFs
                from deploy_agent import senf_site
                return self._send(200, {**senf_site.load(svc.dir), "roll": svc.senf_rolled})
            if path == "/api/deploy/plan":                   # the network builder's plan job: its steps and what was said
                return self._send(200, svc.plan().view())
            if path.startswith("/api/deploy/plan/jobs/"):     # an earlier plan job by its id (a page's earlier deploy window)
                return self._send(*svc.plan().job_by_id(path.rsplit("/", 1)[1]))
            if path == "/api/deploy/jobs":                   # every job this agent runs or ran last (the NMS top bar)
                return self._send(200, svc.jobs_view())
            if path == "/api/deploy/platform":               # the platform parts the NMS governs: state and jobs
                return self._send(*svc.platform_view())
            if path == "/api/deploy/agents/install":         # the agent installs asked from the pages, and how they went
                return self._send(*svc.agent_install())
            if path == "/api/deploy/agents":                 # every agent and TOSSI service here, running or why not
                from deploy_agent import agent_control
                return self._send(200, agent_control.listing())
            if path == "/api/deploy/workloads":
                return self._send(200, svc.workloads(query.get("target") or None))
            if path == "/api/deploy/links":
                return self._send(200, svc.links(query.get("fresh") == "1"))
            if path == "/api/deploy/links/prepare":
                return self._send(200, svc.prepare_view(query.get("stack") or "", query.get("server") or ""))
            self._send(404, {"ok": False, "why": "no such endpoint"})

        def _post(self):
            if not self._authed():
                return
            body = self._body()
            if body is None:
                return
            tgt = str(body.get("target") or "") or None
            try:
                if self.path == "/api/deploy/plan/check":       # a whole-network plan checked: its problems, its steps
                    return self._send(*svc.plan().check(body.get("plan")))
                if self.path == "/api/deploy/platform/step":    # one platform part installed or redeployed (the NMS)
                    return self._send(*svc.platform_step(str(body.get("step") or ""), str(body.get("action") or "")))
                if self.path == "/api/deploy/agents/install":   # install an agent that is not here yet (its platform step)
                    return self._send(*svc.agent_install(str(body.get("unit") or "")))
                if self.path == "/api/deploy/cancel":           # stop the running TossiCore deploy (confirm: stop)
                    return self._send(*svc.cancel(str(body.get("confirm") or "")))
                if self.path == "/api/deploy/plan/cancel":      # stop the running deploy and take down what it made (confirm: cancel)
                    return self._send(*svc.plan().cancel(str(body.get("confirm") or ""), str(body.get("user") or "admin")))
                if self.path == "/api/deploy/plan/destroy":     # the last deploy taken down ({} = what would go; confirm: destroy)
                    return self._send(*svc.plan().destroy(str(body.get("confirm") or ""), str(body.get("user") or "admin")))
                if self.path == "/api/deploy/plan":             # a whole-network plan started (one at a time)
                    return self._send(*svc.plan().start(body.get("plan"), str(body.get("user") or "admin")))
                if self.path == "/api/deploy/mcx":              # turn TossiCore MCX on or off
                    return self._send(*svc.mcx_set(body))
                if self.path == "/api/deploy/mcx/users":        # add a user, a new password, remove a user
                    return self._send(*svc.mcx_users(body))
                if self.path == "/api/deploy/senf/test":       # start a sensing test (the test AF's Job)
                    return self._send(*svc.senf_test(body))
                if self.path == "/api/deploy/senf":
                    from deploy_agent import senf_site
                    code, out = senf_site.save(svc.dir, body)
                    if code == 200:
                        out.update(svc.senf_roll())                    # applied at once: only the SenF rolls
                    return self._send(code, out)
                if self.path == "/api/deploy/change":           # a structured change: set-image / undo (no model)
                    from deploy_agent import change
                    rdir, sdir = str((blueprint.load(svc.site).get("release") or {}).get("dir") or ""), svc.dir
                    if body.get("kind") == "undo":
                        return self._send(*change.undo(rdir, sdir))
                    if body.get("kind") == "set-image":
                        return self._send(*change.set_image(rdir, sdir, body.get("nf"), body.get("image"), bool(body.get("apply"))))
                    return self._send(400, {"ok": False, "why": "kind is set-image or undo"})
                m_ac = re.fullmatch(r"/api/deploy/agents/([a-z0-9.-]+)/(start|stop|restart)", self.path)
                if m_ac:                                     # start / stop / restart one agent (operator 2026-11-28)
                    from deploy_agent import agent_control
                    return self._send(*agent_control.act(m_ac.group(1), m_ac.group(2)))
                if self.path == "/api/deploy/check":
                    return self._send(200, svc.check(body.get("answers") or {}, tgt))
                if self.path == "/api/deploy/apply":
                    return self._send(*svc.apply(body.get("answers") or {}, bool(body.get("prepare")), tgt))
                if self.path == "/api/deploy/retry":            # the last deploy again, only after it failed (copilot)
                    return self._send(*svc.retry(tgt))
                if self.path == "/api/deploy/destroy":
                    return self._send(*svc.destroy(str(body.get("confirm") or ""), tgt))
                if self.path == "/api/deploy/kubernetes":
                    return self._send(*svc.kubernetes(bool(body.get("prepare")), tgt))
                if self.path == "/api/deploy/servers/connect":    # the NMS: put TOSSI's key on a server, once
                    srv = {k: body.get(k) for k in ("name", "address", "user", "port")}
                    ok, why = server_connect.connect(srv, str(body.get("password") or ""))
                    return self._send(200, {"ok": ok, **({} if ok else {"error": why})})
                if self.path == "/api/deploy/links/connect":
                    return self._send(*svc.connect(str(body.get("id") or "")))
                if self.path == "/api/deploy/links/cancel":         # stop the running link job (confirm: stop)
                    return self._send(*svc.link_cancel(str(body.get("confirm") or "")))
                if self.path == "/api/deploy/links/prepare":
                    return self._send(*svc.prepare(str(body.get("core") or ""), str(body.get("server") or ""),
                                                   str(body.get("stack") or "")))
            except ValueError as e:                       # a server the agents do not reach: said, never a trace
                return self._send(400, {"ok": False, "why": str(e)})
            self._send(404, {"ok": False, "why": "no such endpoint"})
    return H


def serve(svc: Service | None = None, addr: str | None = None, token: str | None = None) -> ThreadingHTTPServer:
    host, _, port = (addr or os.getenv("TOSSI_DEPLOY_ADDR", "127.0.0.1:8095")).rpartition(":")
    srv = ThreadingHTTPServer((host or "127.0.0.1", int(port)),
                              handler(svc or Service(), token if token is not None else os.getenv("TOSSI_DEPLOY_TOKEN", "")))
    return srv


def follow_release(svc: Service, say=print) -> bool:
    """One look at the release folder: when its deploy agent differs from this one and no deploy runs, it is installed
    (True: the caller starts again on it). A bundle that would not start is tried once, not every minute."""
    if not selfupdate.enabled():
        return False
    try:
        rd = (blueprint.load(svc.site).get("release") or {}).get("dir")
    except Exception:  # noqa: BLE001 — no site file yet: nothing to follow
        return False
    if not selfupdate.pending(rd):
        return False
    bundle = os.path.join(rd, selfupdate.BUNDLE)
    digest = selfupdate.digest_bundle(bundle)
    if digest == getattr(svc, "_refused_bundle", None):
        return False
    with svc.lock:                                      # no deploy starts while the code is swapped
        if (svc.running and svc.running.is_alive()) or selfupdate.deploy_running(svc.dir):
            return False
        try:
            say(selfupdate.install(rd))
            return True
        except Exception as e:  # noqa: BLE001 — the running agent goes on
            svc._refused_bundle = digest
            say(f"the deploy agent was not updated: {e}")
            return False


def ran_servers(say=print) -> None:
    """The servers with Kubernetes, as contexts of the TOSSI RAN deploy agent (ran_contexts): said when one is added."""
    try:
        ts = targets.listing()
        known = {str(t.get("name")) for t in ts} if targets.nms_answers() else None   # None: nothing taken out on a guess
        for line in ran_contexts.refresh(ts, targets.run_for, known=known):
            if not line.endswith(": added") or line not in _said:
                say(f"TOSSI RAN deploy agent: {line}")
                _said.add(line)
    except Exception as e:  # noqa: BLE001 — the next round tries again
        say(f"TOSSI RAN deploy agent: servers not read ({type(e).__name__})")


_said: set[str] = set()


def _follow(svc: Service, every: float = 60.0) -> None:
    rounds = 0
    while True:
        time.sleep(every)
        if follow_release(svc, say=lambda m: print(m, flush=True)):
            selfupdate.restart(["deploy_agent.api"])
        rounds += 1
        if rounds % 10 == 1:                            # every ten minutes: servers added or deployed meanwhile
            ran_servers(say=lambda m: print(m, flush=True))
        try:                                            # every minute: the LMF knows the connected gNBs' cells
            svc.sync_lmf(say=lambda m: print(m, flush=True))
        except Exception as e:  # noqa: BLE001 — the next round tries again
            print(f"LMF not synced: {type(e).__name__}", flush=True)
        if rounds % 2 == 1:                             # every two minutes: TossiRAN stacks watched where they run
            try:
                svc.sync_ran_watch(say=lambda m: print(m, flush=True))
            except Exception as e:  # noqa: BLE001 — the next round tries again
                print(f"TossiRAN watch not synced: {type(e).__name__}", flush=True)


if __name__ == "__main__":
    service = Service()
    if follow_release(service, say=lambda m: print(m, flush=True)):
        selfupdate.restart(["deploy_agent.api"])
    s = serve(service)
    threading.Thread(target=_follow, args=(service,), daemon=True).start()
    from deploy_agent import master_intro                   # in the agents registry: integrations by intent (Q200)
    threading.Thread(target=master_intro.keep, daemon=True).start()
    print(f"TOSSI deploy agent API on http://{s.server_address[0]}:{s.server_address[1]}")
    s.serve_forever()
