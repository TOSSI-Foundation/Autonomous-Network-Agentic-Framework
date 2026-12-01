# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The ops agent's loop: an issue is found -> the model debugs it -> if it finds the fix, the autonomy level decides -> verify.

Every `scan_s` the engine reads the pods of onap, nonrtric and smo and turns what is wrong into INCIDENTS, one per (workload, cause).

  1. Rules first: a cause the catalogue (or a fix learned earlier) already answers is a known issue.
  2. Otherwise the MODEL debugs it (investigate.py): it reads events, describe, logs, the workload's spec, and calls the change it wants.
  3. The model FOUND the fix when its change is a typed action backed by quotes that really are in what the cluster returned, made after
     the logs were read when the change needs them. A found fix is a known issue now, and the autonomy level decides:
        L1  the fix is shown as a proposal; nothing is changed
        L2  a notice: the fix runs when the operator approves it
        L3  a notice with a `grace_s` (10 min) countdown: the operator may apply it now or hold it; unanswered, the agent applies it
     Never on a countdown: removing dead pods (a tidy-up the operator asked to always approve) and any workload with a data volume.
  4. Not found (no evidence that matches, nothing the agent can change, the model failed): a QUESTION for the operator, never on its own.
  5. After a change the model gets the result, checks the workload again and goes on (another fix if the first did not hold, within
     2 changes of a workload per hour), then concludes; the incident closes when the cause is gone.

The deploy agent comes first (gate.py): while it deploys, reinstalls or removes the SMO, or the first deployment is unsettled, no incident
is opened, nothing is said and no timer runs. Changes are made holding the deploy agent's lock.
"""
from __future__ import annotations

import threading
import time
import uuid

from . import actions, catalogue, gate as gatemod, master_lease, perceive, probes, rapps
from .config import Config
from .investigate import Investigator
from .kube import Kube, KubeError
from .llm import Model
from .store import Governance, Store

OPEN = ("new", "noticed", "investigating", "asked", "info", "verifying")


class Ops:
    def __init__(self, cfg: Config, store: Store | None = None, model: Model | None = None, clock=time.time, kube_factory=None, threaded: bool = True,
                 sleep=time.sleep):
        self.cfg, self.clock, self.threaded, self.sleep = cfg, clock, threaded, sleep
        self.store = store or Store(cfg.state_dir)
        self.gov = Governance(self.store, cfg.default_autonomy)
        self.model = model or Model(cfg.state_dir / "llm.json")
        self._kube_factory = kube_factory or (lambda kc: Kube(cfg, kc))
        self.lock = threading.RLock()
        self.wake = threading.Event()
        self.incidents: dict[str, dict] = {i["id"]: i for i in self.store.load("incidents.json", [])}
        self.learned: list[dict] = self.store.load("learned.json", [])
        self.history: list[dict] = self.store.load("history.json", [])
        self.gate = gatemod.Gate(False, "starting", quiet=True)
        self.last_scan: dict = {"at": 0, "pods": 0, "counts": {}}
        self.error = ""
        self._investigating = threading.Semaphore(1)
        self.prober = probes.Prober(cfg.probe_fails, {tuple(x) for x in self.store.load("answered.json", [])})
        self._rapp_findings: list[dict] = []
        self._rapps_at = 0.0
        for i in self.incidents.values():           # a restart in the middle of something: nothing is assumed
            if i["status"] == "investigating":
                i["status"] = "new"
            if i["status"] == "verifying" and not i.get("verify_at"):
                i["verify_at"] = self.clock()

    # ---- bookkeeping ------------------------------------------------------------------------------------------
    def _save(self) -> None:
        self.store.save("incidents.json", list(self.incidents.values())[-300:])
        self.store.save("history.json", self.history[-200:])
        self.store.save("learned.json", self.learned)
        self.store.save("answered.json", sorted(list(x) for x in self.prober.answered))

    def _say(self, inc: dict, text: str, who: str = "agent") -> None:
        inc.setdefault("log", []).append({"at": self.clock(), "who": who, "text": text})
        inc["log"] = inc["log"][-40:]
        self.store.audit(who, text, incident=inc["id"], key=inc["key"])

    def _autonomy(self) -> dict:
        return self.gov.get()

    # ---- the loop ---------------------------------------------------------------------------------------------
    def tick(self) -> None:
        with self.lock:
            g = self.gate = gatemod.check(self.cfg, self.clock())
            gov = self._autonomy()
            if g.quiet:
                for i in self.incidents.values():
                    if i["status"] == "noticed":
                        i["due_at"] = self.clock() + self.cfg.grace_s     # the countdown does not run while the deploy agent is at work
                return
            kube = self._kube_factory(g.kubeconfig)
            try:
                pods = kube.pods()
            except (KubeError, ValueError) as e:
                self.error = f"cannot read the cluster: {e}"
                return
            self.error = ""
            fs = perceive.findings(pods, self.clock(), self.cfg.young_s)
            try:                                         # running is not answering: call each component's API too
                have = {(f["namespace"], f["workload"]) for f in fs["findings"]}
                fs["findings"] += [f for f in self.prober.findings(kube, self.cfg.namespaces, pods, self.clock(), self.cfg.young_s)
                                   if (f["namespace"], f["workload"]) not in have]
            except (KubeError, ValueError) as e:
                self.error = f"the API probes could not run: {e}"
            if self.clock() - self._rapps_at >= self.cfg.scan_s * 4:     # rApps every ~2 min: a footprint costs a few calls
                try:
                    self._rapp_findings = rapps.findings(rapps.Rapps(kube, self.cfg))
                except (KubeError, ValueError, KeyError) as e:
                    self._rapp_findings = []
                    self.error = f"the rApp check could not run: {e}"
                self._rapps_at = self.clock()
            fs["findings"] += self._rapp_findings
            self.last_scan = {"at": self.clock(), "pods": fs["pods"], "counts": fs["counts"]}
            self._reconcile(fs)
            for inc in list(self.incidents.values()):
                if inc["status"] in OPEN:
                    self._advance(inc, g, gov, kube, fs)
            self._save()

    def _reconcile(self, fs: dict) -> None:
        by_key = {f["key"]: f for f in fs["findings"]}
        mine = {i["key"]: i for i in self.incidents.values() if i["status"] in OPEN or i["status"] == "held"}
        for key, f in by_key.items():
            inc = mine.get(key)
            if inc is None:
                inc = {"id": uuid.uuid4().hex[:10], "key": key, "namespace": f["namespace"], "kind": f["kind"], "workload": f["workload"],
                       "cause": f["cause"], "status": "new", "opened": self.clock(), "known": False, "proposal": None, "log": [], "attempts": 0}
                self.incidents[inc["id"]] = inc
                self._say(inc, f"found: {f['cause']} on {f['kind']} {f['workload']} in {f['namespace']}: {f['detail']}")
            inc.update(pods=f["pods"], detail=f["detail"], healthy_pods=f["healthy_pods"], data=f["data"], seen_at=self.clock())
        for key, inc in mine.items():
            if key not in by_key and inc.get("applied") and inc["status"] in ("asked", "noticed", "investigating") and not inc.get("verify_at"):
                # the agent changed something for it: it counts as resolved only once it has STAYED clear for settle_s
                inc.update(status="verifying", verify_at=self.clock() + self.cfg.settle_s, question=None, pending_write=False)
                self._say(inc, f"the cause is gone after the change; watching it for {self.cfg.settle_s} s before it counts as resolved")
                continue
            if key not in by_key and inc["status"] != "verifying" and not (inc["status"] == "investigating" and inc.get("applied_in_session")):
                inc.update(status="resolved", closed=self.clock())
                self._say(inc, "it cleared on its own" if not inc.get("fixed_by") else "it is gone")
                if inc.get("applied"):
                    self._learn(inc, True)

    # ---- one incident -----------------------------------------------------------------------------------------
    def _advance(self, inc: dict, g, gov: dict, kube: Kube, fs: dict) -> None:
        now = self.clock()
        st = inc["status"]
        if st == "new":
            return self._classify(inc, gov, kube)
        if st == "verifying":
            return self._verify(inc, fs, now)
        if st == "info" and (inc.get("proposal") or {}).get("action") in actions.ACTIONS and gov["autonomy"] in ("L2", "L3"):
            # a fix found while the level only allowed proposing: the operator raised the level since, so it is a notice now
            inc.update(status="noticed", due_at=now + self.cfg.grace_s)
            self._say(inc, f"autonomy is {gov['autonomy']} now: the fix found earlier is offered. " + self._timer_words(inc, gov))
            return
        if st == "noticed":
            if not g.may_act:
                inc["due_at"] = now + self.cfg.grace_s
                return
            if gov["frozen"]:
                return
            if inc.get("approved_by") or (gov["autonomy"] == "L3" and now >= inc.get("due_at", 1e18) and not self._waits(inc)):
                return self._execute(inc, gov, kube)
        if st == "asked" and inc.get("approved_by") and g.may_act and not gov["frozen"]:
            return self._execute(inc, gov, kube)

    def _classify(self, inc: dict, gov: dict, kube: Kube) -> None:
        f = {k: inc[k] for k in ("namespace", "kind", "workload", "cause", "detail", "pods")}
        events = ""
        if inc["cause"] == "image-pull" and inc["pods"]:
            try:
                events = " ".join(e.get("message", "") for e in kube.events(inc["namespace"], inc["pods"][0]["name"]))
            except KubeError:
                pass
        if inc["cause"] == "crash-loop" and inc["pods"]:
            # the crashed container's own last words: a known cause is read there, never guessed (Q139 Keycloak realms)
            try:
                events = kube.logs(inc["namespace"], inc["pods"][0]["name"], tail=300, previous=True)
            except KubeError:
                events = ""
        prop = catalogue.known(f, events)
        if prop and prop.get("action") == "restore_keycloak_realms":
            inc["logs_read"] = True            # the log was read AND it proved this cause; other fixes keep their own guard
        src = "the catalogue"
        if prop is None:
            prop, src = self._learned_for(inc), "a fix learned earlier"
        if prop:
            inc.update(known=True, proposal=prop, source=src, notice_at=self.clock())
            if prop["action"] == "none":
                inc["status"] = "info"
                self._say(inc, f"known issue, nothing to do from here: {prop['why']}")
                return
            inc.update(status="noticed", due_at=self.clock() + self.cfg.grace_s)
            self._say(inc, f"known issue ({src}): proposes to {prop['label']}. " + self._timer_words(inc, gov))
            return
        inc["known"] = False
        if inc["cause"] == "dead-leftover":
            fb = catalogue.dead_pods(f)
            inc.update(fallback=fb, proposal_hint=(fb["hint"] + " " + fb["note"]).strip())
        if gov["autonomy"] in ("L1", "L2", "L3") and self.model.available():
            inc["status"] = "investigating"
            self._say(inc, "the rules have no fix for this: the model is debugging it")
            self._start_investigation(inc, kube, "")
        else:
            self._ask_without_model(inc, gov)

    @staticmethod
    def _waits(inc: dict) -> bool:
        """These never proceed on a countdown: a workload with a data volume, and a removal of dead pods (the operator may want to look first)."""
        prop = inc.get("proposal") or {}
        # data_safe: the fix never touches the volume (it restarts a pod that is not serving; Q139)
        return bool((inc.get("data") and not prop.get("data_safe")) or prop.get("ask_first"))

    def _timer_words(self, inc: dict, gov: dict) -> str:
        if self._waits(inc):
            return "It waits for the operator: nothing is removed until a person approves."
        if gov["autonomy"] == "L3":
            return f"If nobody answers in {self.cfg.grace_s // 60} min it proceeds."
        if gov["autonomy"] == "L2":
            return "It waits for the operator's approval."
        return f"Autonomy is {gov['autonomy']}: the agent only proposes it and changes nothing; apply it yourself, or raise the level."

    def _learned_for(self, inc: dict) -> dict | None:
        if inc.get("data"):
            return None
        for l in self.learned:
            if l["cause"] == inc["cause"] and l["workload"] == inc["workload"] and l["namespace"] == inc["namespace"] and l["ok"] > l["fail"]:
                return {"action": l["action"], "cls": "guarded", "namespace": inc["namespace"], "workload": inc["workload"], "kind": inc["kind"],
                        "label": f"{l['action'].replace('_', ' ')} {inc['workload']}",
                        "why": f"This fix worked {l['ok']} time(s) before for the same cause on this workload (the operator approved it and it was verified).", "note": ""}
        return None

    # ---- the model's part -------------------------------------------------------------------------------------
    def _start_investigation(self, inc: dict, kube: Kube, note: str, tool_result: str | None = None) -> None:
        gov = self._autonomy()["autonomy"]

        def work():
            with self._investigating:
                r = Investigator(self.cfg, kube, self.model, self.clock, self.prober.last).run(inc, note, autonomy=gov, may_act=self.gate.may_act, tool_result=tool_result)
            with self.lock:
                self._outcome(inc, r)
                self._save()
        if self.threaded:
            threading.Thread(target=work, daemon=True, name=f"ops-investigate-{inc['id']}").start()
        else:
            work()

    def _outcome(self, inc: dict, r: dict) -> None:
        """The loop stopped: it concluded, or it wants a change (a question for the operator), or it failed."""
        if inc["status"] != "investigating":
            return
        inc["logs_read"] = bool(r.get("logs_read"))
        if r.get("ok") and r.get("state") == "pending":
            prop = r["proposal"]
            found, why_not = self._found(inc, prop)
            if found:
                return self._found_fix(inc, prop, pending=True)
            inc.update(proposal=prop, pending_write=True, status="asked", approved_by=None)
            inc["question"] = {"text": f"The model wants to change something on {inc['kind']} {inc['workload']} ({inc['namespace']}): {prop['label']}.",
                               "verdict": "", "not_established": "", "proposal": prop["label"],
                               "why": (prop.get("why") or "") + (" " + prop["note"] if prop.get("note") else "") + f" It is asked because {why_not}.",
                               "quotes": prop.get("evidence_ok", []), "quotes_dropped": len(prop.get("evidence_bad", [])),
                               "options": [{"id": "apply", "label": f"Approve: {prop['label']}"}, {"id": "skip", "label": "Do not change anything; leave it"},
                                           {"id": "ask", "label": "Decline this and tell the model something"}]}
            self._say(inc, f"the model asks to: {prop['label']}. Waiting for the operator.")
            return
        self._concluded(inc, r)

    def _found(self, inc: dict, prop: dict) -> tuple[bool, str]:
        """Did the model FIND a fix, so that the autonomy level decides (a known issue), or is it a question (unknown)?
        Found = a typed change, backed by at least one quote that is really in the evidence and none that is not, after the logs were
        read when the change needs them."""
        if prop.get("action") not in actions.ACTIONS:
            return False, "the model found no change the agent can make"
        if not prop.get("evidence_ok"):
            return False, "the model gave no evidence for it that matches what the cluster returned"
        if prop.get("evidence_bad"):
            return False, f"{len(prop['evidence_bad'])} of the model's quotes are not in what the cluster returned"
        if actions.ACTIONS[prop["action"]]["needs_logs"] and not inc.get("logs_read"):
            return False, "the logs were not read first"
        if prop.get("person_must"):
            # the model itself says the cause needs a person: then its change does not fix the cause, it only churns
            return False, f"the model also says a person must fix the cause ({prop['person_must'][:200]}), so this change would not fix it"
        return True, ""

    def _found_fix(self, inc: dict, prop: dict, pending: bool) -> None:
        """A fix the model found and backed with evidence: a known issue now. The notice goes up; the autonomy level decides."""
        gov = self._autonomy()
        inc.update(proposal=prop, pending_write=pending, status="noticed", known=True, source="the model's investigation", approved_by=None,
                   due_at=self.clock() + self.cfg.grace_s, notice_at=self.clock(), question=None)
        if gov["autonomy"] in ("L0", "L1"):
            inc["status"] = "info"
        self._say(inc, f"the model found the cause and a fix: {prop['label']} (evidence: {'; '.join(prop['evidence_ok'])[:300]}). " + self._timer_words(inc, gov))

    def _concluded(self, inc: dict, r: dict) -> None:
        if inc["status"] != "investigating":
            return
        inc.pop("pending_write", None)
        if not r.get("ok"):
            self._say(inc, f"the model could not conclude: {r.get('error')}")
            inc["investigation"] = {"error": r.get("error")}
            return self._ask_without_model(inc, self._autonomy(), why=f"The model could not investigate ({r.get('error')}).")
        inc["investigation"] = {k: r[k] for k in ("summary", "verdict", "quotes_ok", "quotes_bad", "not_established", "turns", "recovered", "person_must")}
        if inc.pop("applied_in_session", False) and r.get("recovered"):
            # the model saw it recover; it counts as resolved only once it has STAYED clear for settle_s
            inc.update(status="verifying", verify_at=self.clock() + self.cfg.settle_s, question=None)
            self._say(inc, f"the model reports it recovered: {r['summary']} Watching it for {self.cfg.settle_s} s before it counts as resolved."
                      + (f" A person must still: {r['person_must']}" if r.get("person_must") else ""))
            return
        prop = r["proposal"]
        prop.setdefault("evidence_ok", r["quotes_ok"])
        prop.setdefault("person_must", r.get("person_must", ""))
        prop.setdefault("evidence_bad", r["quotes_bad"])
        if inc.get("fallback") and prop["action"] == "clear_failed_pods":
            prop = {**inc["fallback"], **{k: v for k, v in prop.items() if v and k != "label"}, "ask_first": True, "cls": "safe"}
        inc["proposal"] = prop
        if self._found(inc, prop)[0]:
            return self._found_fix(inc, prop, pending=False)
        executable = prop["action"] in actions.ACTIONS and not (prop["action"] != "clear_failed_pods" and not r.get("logs_read"))
        inc["question"] = {
            "text": (f"{inc['kind']} {inc['workload']} ({inc['namespace']}): " + ("the model reports it recovered. " if r.get("recovered") else "")
                     + r["summary"] + (f" A person must still: {r['person_must']}" if r.get("person_must") else "")),
            "verdict": r["verdict"], "quotes": r["quotes_ok"], "quotes_dropped": len(r["quotes_bad"]), "not_established": r["not_established"],
            "proposal": prop["label"], "why": prop["why"],
            "options": ([{"id": "apply", "label": f"Apply: {prop['label']}"}] if executable else []) + [{"id": "skip", "label": "Leave it as it is"}, {"id": "ask", "label": "Tell the model something and ask again"}]}
        if prop["action"] in actions.ACTIONS and not executable:
            inc["question"]["why"] += " (The agent cannot apply this one: the logs of the pod were not read first.)"
        inc["status"] = "asked"
        self._say(inc, f"investigated ({r['verdict']}): {r['summary']} Proposes: {prop['label']}. Waiting for the operator.")

    def _ask_without_model(self, inc: dict, gov: dict, why: str = "") -> None:
        reason = why or ("No model is set." if not self.model.cfg() else "The model is not used at this autonomy level or is not answering right now.")
        fb = inc.get("fallback")
        if fb:
            inc["proposal"] = fb
        inc["question"] = {"text": f"Unknown issue on {inc['kind']} {inc['workload']} ({inc['namespace']}): {inc['cause']}. {inc.get('detail', '')}",
                           "verdict": "UNVERIFIED", "quotes": [], "quotes_dropped": 0,
                           "not_established": reason + (" Nothing was investigated, so nothing is recovered: the only thing the rules can do for dead pods is tidy them away." if fb else " The agent has no fix for this cause."),
                           "proposal": fb["label"] if fb else "", "why": fb["why"] if fb else "",
                           "options": ([{"id": "apply", "label": f"Apply: {fb['label']}"}] if fb else []) + [{"id": "skip", "label": "Understood, leave it"},
                                                                                                          {"id": "ask", "label": "Ask the model to investigate (once it is available)"}]}
        inc["status"] = "asked"
        self._say(inc, f"unknown issue; asking the operator. {reason}")

    # ---- acting -----------------------------------------------------------------------------------------------
    def _execute(self, inc: dict, gov: dict, kube: Kube) -> None:
        prop = inc["proposal"]
        if gov["autonomy"] in ("L0", "L1"):
            inc["status"] = "info" if inc["known"] else "asked"
            self._say(inc, f"not applied: autonomy {gov['autonomy']} only tells")
            inc["approved_by"] = None
            return
        approved = bool(inc.get("approved_by"))
        who = inc.get("approved_by") or "agent (the notice was not answered)"
        try:
            # the deploy agent's lock (this server), then the platform's one change lock (the TossiANAF master), if any
            with gatemod.deploy_lock(self.cfg), master_lease.held(prop.get("namespace", ""), prop.get("kind", ""),
                                                                  prop.get("workload", ""), prop["action"]) as lease:
                lease["changed"] = True          # unless it says otherwise: a kubectl that failed half way may have changed part
                try:
                    res = actions.execute(self.cfg, kube, prop, operator_approved=approved, logs_read=bool(inc.get("logs_read")) or prop["action"] == "clear_failed_pods",
                                          history=self.history, key=inc["key"], now=self.clock(), keep=lambda p: self._keep(kube, inc, p), sleep=self.sleep)
                except actions.Refused:
                    lease["changed"] = False     # a guard stops it before anything is changed
                    raise
                lease["changed"] = res.get("did") != "nothing"
        except gatemod.Held as e:
            inc["due_at"] = self.clock() + self.cfg.grace_s
            self._say(inc, f"waiting: {e}")
            return
        except master_lease.NotGranted as e:
            inc["due_at"] = self.clock() + self.cfg.settle_s     # the lock frees in minutes: asked again then
            self._say(inc, f"waiting for the platform's change lock: {e}")
            return
        except (actions.Refused, KubeError) as e:
            text = f"refused by a guard: {e}" if isinstance(e, actions.Refused) else f"the change failed: {e}"
            self._say(inc, text, who)
            if inc.get("pending_write"):
                return self._resume(inc, kube, f"the change was NOT made: {e}")      # the model sees why, and changes its plan
            inc.update(status="asked", approved_by=None, question={
                "text": (f"The agent will not apply '{prop['label']}': {e}" if isinstance(e, actions.Refused) else f"The change failed: {e}"),
                "verdict": "", "quotes": [], "quotes_dropped": 0, "not_established": "", "proposal": prop["label"], "why": str(e),
                "options": [{"id": "skip", "label": "Understood, leave it"}]})
            return
        self.history.append({"key": inc["key"], "at": self.clock(), "action": prop["action"]})
        if prop.get("kind") == "rapp":
            self._rapps_at = 0.0                 # look at the rApps again on the next scan
        inc.update(fixed_by=who, applied=res, attempts=inc.get("attempts", 0) + 1, approved_by=None)
        self._say(inc, f"applied by {who}: {res['did']}. {res['detail']}", who)
        if inc.get("pending_write"):
            inc["applied_in_session"] = True
            return self._resume(inc, kube, f"done: {res['did']}. {res['detail']} Now check the workload again with the read tools, then conclude.")
        inc.update(status="verifying", verify_at=self.clock() + (30 if prop["action"] == "clear_failed_pods" else self.cfg.settle_s))

    def _resume(self, inc: dict, kube: Kube, result: str, note: str = "") -> None:
        inc.update(status="investigating", question=None, approved_by=None, pending_write=False)
        self._start_investigation(inc, kube, note, tool_result=result)

    def _keep(self, kube: Kube, inc: dict, pod: dict) -> None:
        """Before a dead pod is removed: its reason, message, events and last log lines go to the audit log."""
        md, st = pod["metadata"], pod.get("status") or {}
        rec = {"pod": md["name"], "namespace": md["namespace"], "phase": st.get("phase"), "reason": st.get("reason"), "message": st.get("message"),
               "started": st.get("startTime")}
        try:
            rec["events"] = [f"{e.get('reason')}: {e.get('message')}" for e in kube.events(md["namespace"], md["name"])][-8:]
        except KubeError as e:
            rec["events"] = [f"(not readable: {e})"]
        try:
            rec["log_tail"] = kube.logs(md["namespace"], md["name"], tail=20)[-2000:]
        except KubeError as e:
            rec["log_tail"] = f"(no logs: {e})"
        self.store.audit("agent", "kept the record of a dead pod before removing it", incident=inc["id"], **rec)

    def _verify(self, inc: dict, fs: dict, now: float) -> None:
        if now < inc.get("verify_at", 0):
            return
        done, words = actions.verify(fs, inc)
        if done:
            inc.update(status="resolved", closed=now)
            self._say(inc, f"resolved: {words}")
            self._learn(inc, True)
            return
        self._learn(inc, False)
        inc.update(status="asked", approved_by=None, question={
            "text": f"The fix ({inc['proposal']['label']}) did not hold: {words}", "verdict": "", "quotes": [], "quotes_dropped": 0, "not_established": "",
            "proposal": "", "why": "", "options": [{"id": "skip", "label": "Understood, leave it"}, {"id": "ask", "label": "Ask the model to investigate again"}]})
        self._say(inc, f"the fix did not hold: {words}. Asking the operator.")

    def _learn(self, inc: dict, ok: bool) -> None:
        p = inc.get("proposal") or {}
        if p.get("action") != "restart_workload" or inc.get("data"):
            return
        if ok and not (inc.get("fixed_by") and not str(inc["fixed_by"]).startswith("agent")):
            return                          # learned only when the operator approved it
        for l in self.learned:
            if (l["cause"], l["workload"], l["namespace"], l["action"]) == (inc["cause"], inc["workload"], inc["namespace"], p["action"]):
                l["ok" if ok else "fail"] += 1
                return
        if ok:
            self.learned.append({"cause": inc["cause"], "workload": inc["workload"], "namespace": inc["namespace"], "action": p["action"], "ok": 1, "fail": 0, "since": self.clock()})

    # ---- the operator -----------------------------------------------------------------------------------------
    def _get(self, iid: str) -> dict:
        inc = self.incidents.get(iid)
        if not inc:
            raise KeyError("no such incident")
        return inc

    def approve(self, iid: str, by: str) -> dict:
        """Apply now (a known fix before its countdown ends, or the model's proposal)."""
        with self.lock:
            inc = self._get(iid)
            if inc["status"] not in ("noticed", "asked") or not inc.get("proposal") or inc["proposal"]["action"] not in actions.ACTIONS:
                raise ValueError("there is nothing to apply for this incident")
            gov = self._autonomy()
            if gov["autonomy"] in ("L0", "L1"):
                raise ValueError(f"autonomy is {gov['autonomy']}: the agent changes nothing at this level")
            inc["approved_by"] = by
            self._say(inc, "approved: apply now", by)
        self.wake.set()
        return self.view(inc)

    def hold(self, iid: str, by: str) -> dict:
        with self.lock:
            inc = self._get(iid)
            if inc["status"] not in ("noticed", "asked", "info", "new", "investigating"):
                raise ValueError("this incident is not waiting for an answer")
            inc.update(status="held", approved_by=None)
            self._say(inc, "held: leave it as it is (the agent will not touch this until it clears or a person reopens it)", by)
            self._save()
        return self.view(inc)

    def revert(self, iid: str, by: str) -> dict:
        """Undo the change the agent made for this incident, when it can be undone (the emptyDir limit)."""
        with self.lock:
            inc = self._get(iid)
            if not (inc.get("applied") or {}).get("undo"):
                raise ValueError("this incident has no change that can be undone (a restart or a removed pod leaves nothing to put back)")
            if self._autonomy()["frozen"]:
                raise ValueError("the kill switch is on: nothing is changed, an undo neither")
            kube = self._kube_factory(self.gate.kubeconfig)
            try:
                u = inc["applied"]["undo"]
                with gatemod.deploy_lock(self.cfg), master_lease.held(u.get("namespace", ""), u.get("kind", ""),
                                                                      u.get("workload", ""), "revert") as lease:
                    lease["changed"] = True
                    res = actions.revert(self.cfg, kube, inc["applied"])
            except (gatemod.Held, master_lease.NotGranted, actions.Refused, KubeError) as e:
                raise ValueError(f"not undone: {e}") from e
            inc["applied"] = {**inc["applied"], "undo": None, "reverted": res}
            self._say(inc, f"undone by {by}: {res['did']}", by)
            self._save()
        return self.view(inc, full=True)

    def reopen(self, iid: str, by: str) -> dict:
        with self.lock:
            inc = self._get(iid)
            if inc["status"] != "held":
                raise ValueError("only a held incident can be reopened")
            inc.update(status="new", proposal=None, known=False, question=None)
            self._say(inc, "reopened", by)
        self.wake.set()
        return self.view(inc)

    def answer(self, iid: str, choice: str, by: str, note: str = "") -> dict:
        if choice == "apply":
            return self.approve(iid, by)
        if choice == "skip":
            return self.hold(iid, by)
        if choice == "ask":
            with self.lock:
                inc = self._get(iid)
                if inc["status"] != "asked":
                    raise ValueError("this incident is not waiting for an answer")
                if not self.model.available() or self._autonomy()["autonomy"] == "L0":
                    raise ValueError("no model is available to ask (set one, or the autonomy level is L0)")
                self._say(inc, f"asked the model again. Operator's note: {note[:300] or '(none)'}", by)
                if inc.get("pending_write"):
                    self._resume(inc, self._kube_factory(self.gate.kubeconfig), "the operator declined this change and did not allow it", note[:600])
                else:
                    inc.update(status="investigating", question=None)
                    self._start_investigation(inc, self._kube_factory(self.gate.kubeconfig), note[:600])
            return self.view(inc)
        raise ValueError("choice is apply, skip or ask")

    # ---- views ------------------------------------------------------------------------------------------------
    def view(self, inc: dict, full: bool = False) -> dict:
        now = self.clock()
        out = {k: inc.get(k) for k in ("id", "key", "namespace", "kind", "workload", "cause", "status", "known", "source", "detail", "opened", "closed", "attempts", "data", "healthy_pods")}
        out["proposal"] = inc.get("proposal")
        out["question"] = inc.get("question")
        out["pods"] = [p["name"] for p in inc.get("pods") or []]
        if inc["status"] == "noticed":
            out["countdown_s"] = None if self._waits(inc) or self._autonomy()["autonomy"] != "L3" else max(0, int(inc.get("due_at", now) - now))
            out["waits_for_operator"] = out["countdown_s"] is None
        out["can_revert"] = bool((inc.get("applied") or {}).get("undo"))
        if full:
            out["log"] = inc.get("log", [])
            out["investigation"] = inc.get("investigation")
            out["applied"] = inc.get("applied")
        return out

    def incidents_view(self, include_closed: bool = False) -> list[dict]:
        with self.lock:
            rows = [i for i in self.incidents.values() if include_closed or i["status"] in OPEN or i["status"] == "held"]
            return [self.view(i) for i in sorted(rows, key=lambda x: -x["opened"])]

    def notifications(self) -> list[dict]:
        """What the dashboard shows the operator: known issues with their countdown, questions, nothing-to-do notices."""
        with self.lock:
            out = []
            for i in sorted(self.incidents.values(), key=lambda x: -x["opened"]):
                if i["status"] not in ("noticed", "asked", "info"):
                    continue
                v = self.view(i)
                kind = {"noticed": "notice", "asked": "question", "info": "info"}[i["status"]]
                out.append({"id": i["id"], "kind": kind, "namespace": i["namespace"], "workload": i["workload"], "cause": i["cause"],
                            "title": (i["proposal"] or {}).get("label") if kind == "notice" else (i.get("question") or {}).get("text", i["cause"]),
                            "detail": (i["proposal"] or {}).get("why", "") if kind != "question" else "", "note": (i["proposal"] or {}).get("note", ""),
                            "countdown_s": v.get("countdown_s"), "waits_for_operator": v.get("waits_for_operator"),
                            "question": i.get("question"), "opened": i["opened"]})
            return out

    def status(self) -> dict:
        with self.lock:
            open_ = [i for i in self.incidents.values() if i["status"] in OPEN]
            return {"gate": self.gate.view(), "governance": self._autonomy(), "model": self.model.view(), "change_lock": master_lease.view(), "scan": self.last_scan, "error": self.error,
                    "namespaces": list(self.cfg.namespaces), "grace_s": self.cfg.grace_s,
                    "incidents": {"open": len(open_), "waiting_for_operator": sum(1 for i in open_ if i["status"] in ("asked",) or (i["status"] == "noticed")),
                                  "held": sum(1 for i in self.incidents.values() if i["status"] == "held")},
                    "learned": len(self.learned), "probes": self.prober.last}

    def forever(self) -> None:
        while True:
            try:
                self.tick()
            except Exception as e:  # noqa: BLE001 - watching never stops
                self.error = f"the ops agent hit an error ({type(e).__name__}: {e})"
            self.wake.wait(self.cfg.scan_s)
            self.wake.clear()
