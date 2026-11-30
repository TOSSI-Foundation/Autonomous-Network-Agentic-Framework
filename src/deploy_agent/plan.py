# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
plan.py — the network builder (Q104, operator 2026-11-29): ONE plan from the NMS Deploy page -> the whole network.

A plan names what the operator wants and where:
  core   required  {"server": "host", "answers": {...} | None}   None = keep the TossiCore that runs (deploy defaults if none)
  ran    required  {"server": "host", "stack": "<RAN stack>"}
  ric    optional  {"server": ...}                              the Near-RT RIC
  smo    optional  {"server": ..., "components": {...}}         the SMO (UNMS is one of its components)
  xapps  optional  ["<xApp>", ...]                              on the plan's RIC
  install_kubernetes  bool (default True): a server without Kubernetes gets it from the domain's own deploy

Every part is deployed by its OWN deploy agent (they keep owning their domain); this module only runs them in order:
  1 the deploy agents the plan needs are started (agent control)   2 TossiCore
  3 the RAN stack set up for that core (ranlink.prepare: AMF route, N3 route, SIMs, its core settings)
  4 the RAN stack deployed (RAN deploy agent)   5 Near-RT RIC   6 E2: the RAN stack to that RIC (RAN deploy agent's E2)
  7 SMO   8 the RIC in the SMO's A1 (PMS) configuration   9 each xApp on the RIC   10 a last look at every part
The links are made because the operator chose both ends in the plan (never to something nobody chose). Running the same
plan again skips what is already right; a failing optional part never undoes the core and the RAN (the job says what
failed and the operator runs the plan again). The job is kept on disk: an agent restart mid-plan says so.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

PLAN_FILE = "plan-job.json"
# every plan job is also kept on its own (the newest KEEP_JOBS), so a page shows an earlier deploy's log by its id (Q154,
# operator 2026-11-30: "when I start a new deploy I should be able to go back to the previous ones")
JOBS_DIR, KEEP_JOBS = "plan-jobs", 30
JOB_ID = re.compile(r"^[\w-]{1,40}$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
DONE = ("ok", "failed", "cancelled")

# each domain's deploy agent: its env file (address + token, root only), the names read from it, its API prefix, its unit
AGENTS = {
    "ran": ("/etc/tossi/ran-deploy.env", "TOSSI_RAN_AGENT_ADDR", "TOSSI_RAN_DEPLOY_TOKEN", "/api/deploy", "tossi-ran-deploy.service"),
    "ric": ("/etc/tossi/ric-deploy.env", "TOSSI_RIC_AGENT_ADDR", "TOSSI_RIC_DEPLOY_TOKEN", "/api/ric", "tossi-ric-deploy.service"),
    "smo": ("/etc/tossi/smo-deploy.env", "TOSSI_SMO_AGENT_ADDR", "TOSSI_SMO_DEPLOY_TOKEN", "/api/smo", "tossi-smo-deploy.service"),
    "xapp": ("/etc/tossi/xapp-deploy.env", "TOSSI_XAPP_AGENT_ADDR", "TOSSI_XAPP_DEPLOY_TOKEN", "/api/xapp", "tossi-xapp-deploy.service"),
}


# ---- the plan: checked and turned into steps (pure) ---------------------------------------------------------------------

def _server(part: dict | None) -> str:
    return str((part or {}).get("server") or "host")


def validate(plan: dict) -> tuple[dict, list[str]]:
    """The plan cleaned (servers default to this one), and every problem in plain words."""
    p = plan if isinstance(plan, dict) else {}
    errs: list[str] = []
    core, ran = p.get("core"), p.get("ran")
    if not isinstance(core, dict):
        errs.append("TossiCore is part of every network: the plan has no core")
        core = {}
    if not isinstance(ran, dict) or not ran.get("stack"):
        errs.append("TossiRAN is part of every network: the plan names no RAN stack")
        ran = ran if isinstance(ran, dict) else {}
    answers = core.get("answers")
    if answers is not None and not isinstance(answers, dict):
        errs.append("the core's answers must be a set of answers (or none, to keep the core that runs)")
        answers = None
    out = {"core": {"server": _server(core), "answers": answers, "mcx": bool(core.get("mcx")),
                    # Sensing (SenF): True on, False off, None = as it is (Q132)
                    "senf": core.get("senf") if isinstance(core.get("senf"), bool) else None},
           "ran": {"server": _server(ran), "stack": str(ran.get("stack") or ""),
                   "settings": {str(k): str(v) for k, v in (ran.get("settings") or {}).items()} if isinstance(ran.get("settings"), dict) else {},
                   # its settings were changed on the page (the RAN configs editor saved them): a running stack is deployed again
                   "redeploy": bool(ran.get("redeploy"))},
           # E2: the RAN stacks this RIC serves, [{stack, server}]; "here" = the plan's own RAN (the default)
           "ric": ({"server": _server(p["ric"]),
                    "e2": [{"stack": str(x.get("stack") or ""), "server": _server(x)} for x in p["ric"].get("e2") or [] if isinstance(x, dict)]
                    if isinstance(p["ric"].get("e2"), list) else [{"stack": "here", "server": "here"}],
                    # A1: which SMO controls this RIC: "" none, "here" the plan's own SMO, else the server of an SMO of ours that
                    # runs (Q158: a RIC alone, the SMO already there). A RIC answers to one SMO (the SMO agent refuses two).
                    "a1_from": str(p["ric"].get("a1_from") or "")}
                   if isinstance(p.get("ric"), dict) else None),
           "smo": ({"server": _server(p["smo"]), "components": dict(p["smo"].get("components") or {}),
                    "unms": bool(p["smo"].get("unms")), "unms_password": str(p["smo"].get("unms_password") or ""),
                    "unms_aif": p["smo"].get("unms_aif") is not False,
                    # A1: the Near-RT RICs this SMO controls (names our RIC agent reports); "here" = the plan's own RIC
                    "a1": ([str(x) for x in p["smo"].get("a1") or []] if isinstance(p["smo"].get("a1"), list)
                           else (["here"] if isinstance(p.get("ric"), dict) else []))}
                   if isinstance(p.get("smo"), dict) else None),
           "xapps": [str(x) for x in (p.get("xapps") or [])],
           "install_kubernetes": bool(p.get("install_kubernetes", True))}
    for what, part in (("core", out["core"]), ("RAN", out["ran"]), ("RIC", out["ric"]), ("SMO", out["smo"])):
        if part and not NAME.match(part["server"]):
            errs.append(f"the {what}'s server name is not valid")
    if out["ran"]["stack"] and not NAME.match(out["ran"]["stack"]):
        errs.append("the RAN stack's name is not valid")
    bad = [x for x in out["xapps"] if not re.match(r"^[a-z0-9-]{1,40}$", x)]
    if bad:
        errs.append("xApp names are lowercase letters, digits and '-': " + ", ".join(bad[:3]))
    if out["smo"] and out["smo"]["unms"] and len(out["smo"]["unms_password"]) < 8:
        errs.append("UNMS needs its admin password: open SMO configs in the TOSSI SMO section (Edit), then type one of 8 characters or more, or press Generate")
    # the core's answers edited on the page (its Configs): checked by the core's own rules now, not at its deploy
    if answers:
        from . import questions
        errs += questions.validate({**questions.defaults(), **answers})
    bad_keys = [k for k in out["ran"]["settings"] if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$", k)]
    if bad_keys:
        errs.append("a RAN setting's name is not valid: " + ", ".join(bad_keys[:3]))
    if out["ric"]:
        for x in out["ric"]["e2"]:
            if x["stack"] != "here" and not NAME.match(x["stack"]):
                errs.append("an E2 stack's name is not valid")
    if out["smo"]:
        if "here" in out["smo"]["a1"] and not out["ric"]:
            errs.append("A1 to the RIC of this deploy: add the Near-RT RIC, or pick a running one")
        for x in out["smo"]["a1"]:
            if x != "here" and not NAME.match(x):
                errs.append("an A1 RIC's name is not valid")
    if out["ric"] and out["ric"]["a1_from"]:
        f = out["ric"]["a1_from"]
        if f == "here" and not out["smo"]:
            errs.append("A1 from the SMO of this deploy: add the SMO in the TOSSI SMO section, or pick an SMO that runs")
        elif f == "here" and "here" not in out["smo"]["a1"]:
            out["smo"]["a1"].append("here")              # one link, said in both sections
        elif f != "here" and out["smo"] and "here" in out["smo"]["a1"]:
            errs.append(f"The Near-RT RIC of this deploy can be controlled by one SMO only: the TOSSI SMO section gives it to the "
                        f"SMO of this deploy, the NRT RIC section to the SMO on {f}. Keep one of the two")
        elif f != "here" and not NAME.match(f):
            errs.append("the A1 SMO's server name is not valid")
    if out["xapps"] and not out["ric"]:
        errs.append("xApps run on a Near-RT RIC: add the RIC to the plan")
    if len(set(out["xapps"])) != len(out["xapps"]):
        errs.append("an xApp is named twice")
    return out, errs


def hide_keys(answers):
    """The core's answers as the job keeps and shows them: a SIM's K and OPc never (used for the deploy, never kept)."""
    if not isinstance(answers, dict) or not isinstance(answers.get("subscribers"), dict):
        return answers
    sub = answers["subscribers"]

    def masked(x):
        return {**x, **{k: "hidden" for k in ("key", "opc") if x.get(k)}} if isinstance(x, dict) else x
    return {**answers, "subscribers": {**sub, "blocks": [masked(b) for b in sub.get("blocks") or []],
                                       "custom": [masked(c) for c in sub.get("custom") or []]}}


# the part of the network each step works on: the deploy log and the page say it in front of every line (Q147, operator
# 2026-11-30: "I can't tell which step is running, TossiCore or TossiRAN; if something fails, in which part")
PARTS = {"agents": "DEPLOY AGENTS", "core": "TOSSI CORE", "mcx": "TOSSI CORE MCX", "senf": "TOSSI CORE SENSING",
         "ran-link": "CORE-RAN LINK", "ran": "TOSSI RAN", "ric": "TOSSI NRT RIC", "e2": "E2 RAN-RIC", "smo": "TOSSI SMO",
         "a1": "A1 SMO-RIC", "a1-ric": "A1 SMO-RIC", "unms": "TOSSI SMO UNMS", "check": "FINAL CHECK"}


def part_of(sid: str) -> str:
    """"ran" -> "TOSSI RAN"; "xapp:kpimon" -> "XAPP kpimon"; "undo-ric" -> "TOSSI NRT RIC" (a destroy step: the part it takes down)."""
    sid = sid[5:] if sid.startswith("undo-") else sid
    if sid.startswith("xapp:"):
        return f"XAPP {sid[5:]}"
    return PARTS.get(sid, sid.upper())


def final_line(steps_: list[dict], took: str) -> str:
    """the deploy's last line: everything deployed (each part named), or which part failed and what was skipped"""
    parts = lambda st: list(dict.fromkeys(s.get("part") or part_of(s["id"]) for s in steps_  # noqa: E731
                                          if s["state"] == st and s["id"] not in ("agents", "check")))
    bad = [s for s in steps_ if s["state"] == "failed"]
    if not bad:
        return f"=== DONE in {took}: everything is deployed: {', '.join(parts('ok'))}"
    skipped = parts("skipped")
    return (f"=== FAILED after {took}: " + "; ".join(f"{s.get('part') or part_of(s['id'])} failed ({s['title']})" for s in bad) +
            (f". Deployed: {', '.join(parts('ok'))}" if parts("ok") else "") + (f". Skipped: {', '.join(skipped)}" if skipped else ""))


def _parted(out: list[dict]) -> list[dict]:
    return [{**x, "part": part_of(x["id"])} for x in out]


def steps(plan: dict) -> list[dict]:
    """The steps of a (validated) plan, in order: {id, title}."""
    c, r = plan["core"], plan["ran"]
    out = [{"id": "agents", "title": "the deploy agents this plan needs are running"},
           {"id": "core", "title": f"TossiCore on {c['server']}"},
           *([{"id": "mcx", "title": "MCX on that core"}] if c.get("mcx") else []),
           *([{"id": "senf", "title": f"Sensing (SenF) {'on' if c['senf'] else 'off'}"}] if c.get("senf") is not None else []),
           {"id": "ran-link", "title": f"{r['stack']} set up for that core (AMF, N3 route, SIMs)"},
           {"id": "ran", "title": f"{r['stack']} on {r['server']}"}]
    if plan.get("ric"):
        out.append({"id": "ric", "title": f"Near-RT RIC on {plan['ric']['server']}"})
        e2 = [r["stack"] if x["stack"] == "here" else f"{x['stack']} on {x['server']}" for x in plan["ric"].get("e2") or []]
        if e2:
            out.append({"id": "e2", "title": "E2 to that RIC: " + ", ".join(e2)})
    f = (plan.get("ric") or {}).get("a1_from") or ""
    if f and f != "here":
        out.append({"id": "a1-ric", "title": f"A1: the SMO on {f} controls this Near-RT RIC"})
    out += [{"id": f"xapp:{x}", "title": f"xApp {x} on the RIC"} for x in plan.get("xapps") or []]
    if plan.get("smo"):
        out.append({"id": "smo", "title": f"SMO on {plan['smo']['server']}"})
        a1 = ["the RIC of this deploy" if x == "here" else x for x in plan["smo"].get("a1") or []]
        if a1:
            out.append({"id": "a1", "title": "A1 from the SMO: " + ", ".join(a1)})
        if plan["smo"].get("unms"):                    # Q186: after A1 (one SMO agent job at a time), in the background
            out.append({"id": "unms", "title": "UNMS + AIF on that SMO (in the background)"})
    out.append({"id": "check", "title": "every part checked"})
    return _parted(out)


KEPT = re.compile(r"kept|already|nothing changed", re.I)


def undo_steps(job: dict | None) -> list[dict]:
    """What a finished deploy MADE, to take down in reverse order (Q143, operator 2026-11-30: "where is the destroy
    button?"). A part the deploy only kept (it ran already) is never in it: a running core stays unless that deploy made it."""
    if not job or job.get("state") not in ("ok", "failed") or job.get("kind") == "destroy":
        return []
    p = job.get("plan") or {}
    made = {s["id"] for s in job.get("steps") or [] if s.get("state") == "ok" and not KEPT.search(str(s.get("said") or ""))}
    out = []
    for x in reversed(p.get("xapps") or []):
        if f"xapp:{x}" in made:
            out.append({"id": f"undo-xapp:{x}", "title": f"xApp {x} removed"})
    if "a1-ric" in made:
        out.append({"id": "undo-a1-ric", "title": f"the SMO on {p['ric'].get('a1_from')} releases this Near-RT RIC"})
    if "a1" in made and "smo" not in made:
        out.append({"id": "undo-a1", "title": "the SMO releases the RICs this deploy gave it over A1"})
    if "unms" in made:
        out.append({"id": "undo-unms", "title": f"UNMS (+ AIF) on {p['smo']['server']} removed"})
    if "smo" in made:
        out.append({"id": "undo-smo", "title": f"SMO on {p['smo']['server']} stopped"})
    if "e2" in made and "ran" not in made:
        out.append({"id": "undo-e2", "title": "E2 to the RIC turned off for the RAN stacks this deploy connected"})
    if "ric" in made:
        out.append({"id": "undo-ric", "title": f"Near-RT RIC on {p['ric']['server']} stopped"})
    if "ran" in made:
        out.append({"id": "undo-ran", "title": f"{p['ran']['stack']} on {p['ran']['server']} stopped"})
    if "core" in made:
        out.append({"id": "undo-core", "title": f"TossiCore on {p['core']['server']} destroyed"})
    return _parted(out)


def units(plan: dict) -> list[str]:
    """The deploy agents (systemd units) this plan needs."""
    a1_out = bool((plan.get("ric") or {}).get("a1_from") not in (None, "", "here"))
    need = ["ran"] + (["ric"] if plan.get("ric") else []) + (["smo"] if plan.get("smo") or a1_out else []) \
        + (["xapp"] if plan.get("xapps") else [])
    return [AGENTS[n][4] for n in need]


# ---- does each server fit what is placed on it (pure) ----------------------------------------------------------------------
# (cpu cores, RAM GB, disk GB) each part needs: "min" = it runs, "rec" = comfortable. MEASURED on a running install
# 2026-11-29 (crictl stats, image sizes): core+NMS+Kubernetes 4.6 GiB / 2 cores / 2.5 GB images; SMO (ONAP parts, Kafka)
# 24.6 GiB / 10.4 GB images; RIC 0.7 GiB / 1.3 GB; an xApp 0.05 GiB / 0.1 GB. RAN: an estimate until a stack is measured.
# Operator 2026-11-29: core+RAN fits 20-30 GB disk, everything 50-60 GB; never refuse "low", red only when it cannot run.
NEEDS = {
    "core": {"min": (4, 8, 20), "rec": (8, 16, 30)},
    "ran": {"min": (4, 4, 10), "rec": (8, 8, 15)},
    "ric": {"min": (2, 4, 5), "rec": (4, 8, 10)},
    "smo": {"min": (4, 16, 20), "rec": (8, 32, 30)},
    "xapp": {"min": (0.5, 0.5, 1), "rec": (1, 1, 2)},
}
ESTIMATED = {"ran"}


def placed(plan: dict, kept: set[str] = frozenset()) -> dict[str, list[str]]:
    """Which parts go on which server. kept: parts that already run (their disk is already used: not counted again)."""
    out: dict[str, list[str]] = {}
    for part in ("core", "ran", "ric", "smo"):
        if plan.get(part):
            out.setdefault(plan[part]["server"], []).append(part)
    for _ in plan.get("xapps") or []:
        out.setdefault(plan["ric"]["server"], []).append("xapp")
    return out


def fit(plan: dict, facts: dict[str, dict | None], kept: set[str] = frozenset()) -> list[dict]:
    """Per server: what is placed there, its facts, and a level: ok (>= recommended), low (runs; between minimum and
    recommended), no (below the minimum: it cannot run) or unknown (the server could not be read)."""
    out = []
    for server, parts in placed(plan).items():
        f = facts.get(server)
        need = {k: [0.0, 0.0, 0.0] for k in ("min", "rec")}
        for p in parts:
            for k in need:
                c, m, d = NEEDS[p][k]
                need[k][0] += c
                need[k][1] += m
                need[k][2] += 0 if p in kept else d
        row = {"server": server, "parts": parts, "facts": f, "min": need["min"], "rec": need["rec"],
               "estimate": any(p in ESTIMATED for p in parts)}
        if not f:
            row.update(level="unknown", says=f"{server} could not be read: its fit is not known")
        else:
            have = (f.get("cpus") or 0, f.get("mem_gb") or 0, f.get("disk_free_gb") or 0)
            names = ("CPU cores", "GB RAM", "GB free disk")
            short_min = [f"{names[i]}: {have[i]:g} of {need['min'][i]:g} needed" for i in range(3) if have[i] < need["min"][i]]
            short_rec = [f"{names[i]}: {have[i]:g} of {need['rec'][i]:g} recommended" for i in range(3) if have[i] < need["rec"][i]]
            if short_min:
                row.update(level="no", says="cannot run there: " + "; ".join(short_min))
            elif short_rec:
                row.update(level="low", says="runs, may be slow: " + "; ".join(short_rec))
            else:
                row.update(level="ok", says="fits")
        out.append(row)
    return out


FACTS_CMD = ("nproc; awk '/MemTotal/ {print int($2/1048576+0.5)}' /proc/meminfo; "
             "df -BG --output=avail / | tail -1 | tr -dc 0-9; echo")


def parse_facts(out: str) -> dict | None:
    """nproc, RAM GB, free disk GB (FACTS_CMD's three lines) -> facts, or None when the answer is not that."""
    nums = [x.strip() for x in (out or "").strip().splitlines()]
    try:
        cpus, mem, disk = (int(x) for x in nums[-3:])
    except ValueError:
        return None
    return {"cpus": cpus, "mem_gb": mem, "disk_free_gb": disk}


# ---- a domain's deploy agent ---------------------------------------------------------------------------------------------

def agent_env(path: str, names: tuple[str, ...]) -> dict:
    """Only the named values from an agent's env file."""
    out = {}
    try:
        with open(path) as fh:
            for line in fh:
                k, _, v = line.strip().partition("=")
                if k in names:
                    out[k] = v.strip().strip('"')
    except OSError:
        pass
    return out


class Agent:
    """One domain's deploy agent API, as the plan calls it (address and token from its own env file)."""

    def __init__(self, name: str, url: str, token: str, prefix: str, opener=urllib.request.urlopen):
        self.name, self.url, self.token, self.prefix, self.opener = name, url.rstrip("/"), token, prefix, opener

    @classmethod
    def of(cls, name: str) -> "Agent | None":
        env, addr, tok, prefix, _ = AGENTS[name]
        e = agent_env(env, (addr, tok))
        return cls(name, f"http://{e[addr]}", e.get(tok, ""), prefix) if e.get(addr) else None

    def call(self, method: str, path: str, body: dict | None = None, timeout: int = 60):
        req = urllib.request.Request(f"{self.url}{self.prefix}{path}", None if body is None else json.dumps(body).encode(),
                                     {"Content-Type": "application/json",
                                      **({"Authorization": f"Bearer {self.token}"} if self.token else {})}, method=method)
        try:
            with self.opener(req, timeout=timeout) as r:
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            try:
                why = json.loads(e.read() or b"{}")
                why = why.get("detail") or why.get("why") if isinstance(why, dict) else None
            except ValueError:
                why = None
            raise RuntimeError(f"the {self.name} deploy agent answered {e.code}: {why or e.reason}") from None
        except (urllib.error.URLError, OSError) as e:
            raise RuntimeError(f"the {self.name} deploy agent cannot be reached ({getattr(e, 'reason', e)})") from None

    def wait(self, job: dict, say, sleep=time.sleep, clock=time.time, timeout_s: int = 3600) -> None:
        """Until the job ends; a job that did not end well raises with the last lines of its log."""
        jid = (job or {}).get("id")
        if not jid:
            raise RuntimeError(f"the {self.name} deploy agent started no job: {str(job)[:200]}")
        end, said, asked = clock() + timeout_s, "", False
        quiet, last_line = clock(), ""                 # Q184: a long step says its latest log line, ~every 30 s
        seen = 0                                       # Q185: the job's new log lines, as they come
        while True:
            # the plan was cancelled (Q182): the agent's own job is cancelled too, once; its end is still waited for
            stop = getattr(self, "should_stop", None)
            if stop and stop() and not asked:
                asked = True
                say(f"   {self.name}: cancelling its job")
                try:
                    self.call("POST", f"/jobs/{jid}/cancel", {})
                except Exception:  # noqa: BLE001 — an agent that cannot cancel finishes its job; the plan stops after it
                    pass
            j = self.call("GET", f"/jobs/{jid}?offset=0") or {}
            st = j.get("state")
            cur = next((s.get("label") for s in reversed(j.get("steps") or []) if s.get("state") == "current"), "")
            if cur and cur != said:
                say(f"   {self.name}: {cur}")
                said, quiet = cur, clock()
            # Q185 (operator 2026-11-30: "make it verbose so I can see what is happening"): the job's new lines that say
            # what it does ([INFO] / [SUCCESS] / [WARN] / [make] / "== ..."), up to 8 a look; never raw command output
            log = j.get("log") or ""
            rows = log.splitlines() if isinstance(log, str) else [str(x) for x in log]
            new = [x.strip() for x in rows[seen:] if re.match(r"^\s*(\[(INFO|SUCCESS|WARN|OK|make|ok)\]|==\s|>>\s|\d+/\d+\s)", x)]
            if seen and new:
                for x in new[-8:]:
                    say(f"      {x[:130]}")
                quiet, last_line = clock(), new[-1]
            seen = len(rows)
            if clock() - quiet >= 30:
                log = j.get("log") or ""
                tail = next((x.strip() for x in reversed(log.splitlines() if isinstance(log, str) else list(log))
                             if str(x).strip()), "")
                if tail and tail != last_line:
                    say(f"      {str(tail)[:130]}")
                    last_line = tail
                quiet = clock()
            if st == "ok":
                return
            if st in ("failed", "cancelled"):
                tail = " | ".join(str(j.get("log") or "").strip().splitlines()[-4:])
                raise RuntimeError(f"the {self.name} job {st}: {tail[-400:]}")
            if clock() > end:
                raise RuntimeError(f"the {self.name} job did not end in {timeout_s // 60} minutes")
            sleep(5)


# ---- the runner ------------------------------------------------------------------------------------------------------------

class Runner:
    """Runs one plan at a time in a thread; the job (steps, their state, the lines said) is saved after every step.

    svc: the deploy agent's Service (TossiCore: apply / status / running / last; the RAN link: linker()).
    agent_for(name) -> Agent | None; control(unit, action) -> (code, body) (agent_control.act)."""

    def __init__(self, svc, state_dir: str, agent_for=Agent.of, control=None, sleep=time.sleep, clock=time.time,
                 thread=threading.Thread):
        self.svc, self.dir, self.agent_for, self.sleep, self.clock, self.thread = svc, state_dir, agent_for, sleep, clock, thread
        if control is None:
            from . import agent_control
            control = agent_control.act
        self.control = control
        self._tl = threading.local()                    # each lane's own tag (Q186)
        self._io = threading.RLock()                    # the job's lines and file, written by one lane at a time
        self.lock = threading.RLock()                   # a cancel can come from the run itself (Q182)
        self.job: dict | None = self._load()

    # -- the job on disk --
    def _path(self) -> str:
        return os.path.join(self.dir, PLAN_FILE)

    def _load(self) -> dict | None:
        try:
            with open(self._path()) as fh:
                j = json.load(fh)
        except (OSError, ValueError):
            return None
        if j.get("state") == "running":                # the agent restarted mid-plan: nothing runs it any more
            j["state"] = "interrupted"
            j["lines"] = [*j.get("lines", []), "the deploy agent restarted during this plan: run it again "
                                               "(what is already right is skipped)"]
            for s in j.get("steps", []):
                if s.get("state") == "running":
                    s["state"] = "interrupted"
        return j

    def _save(self) -> None:
        with self._io:
            self._save_now()

    def _save_now(self) -> None:
        try:
            os.makedirs(self.dir, exist_ok=True)
            tmp = self._path() + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(self.job, fh)
            os.replace(tmp, self._path())
            if self.job and JOB_ID.match(str(self.job.get("id") or "")):
                d = os.path.join(self.dir, JOBS_DIR)
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, f"{self.job['id']}.json.tmp"), "w") as fh:
                    json.dump(self.job, fh)
                os.replace(os.path.join(d, f"{self.job['id']}.json.tmp"), os.path.join(d, f"{self.job['id']}.json"))
                for old in sorted(x for x in os.listdir(d) if x.endswith(".json"))[:-KEEP_JOBS]:
                    os.remove(os.path.join(d, old))
        except OSError:
            pass                                       # the job still runs; only the restart note is lost

    def job_by_id(self, job_id: str) -> tuple[int, dict]:
        """one earlier (or the current) plan job, by its id: its steps and its log"""
        if self.job and self.job.get("id") == job_id:
            return 200, {"job": self.job}
        if not JOB_ID.match(job_id or ""):
            return 400, {"ok": False, "why": "not a job id"}
        try:
            with open(os.path.join(self.dir, JOBS_DIR, f"{job_id}.json")) as fh:
                return 200, {"job": json.load(fh)}
        except (OSError, ValueError):
            return 404, {"ok": False, "why": f"no plan job {job_id} is kept (the newest {KEEP_JOBS} are)"}

    @property
    def _tag(self) -> str:
        return getattr(self._tl, "tag", "")

    @_tag.setter
    def _tag(self, v: str) -> None:
        self._tl.tag = v

    def _say(self, line: str) -> None:
        tag = self._tag
        with self._io:
            self.job["lines"] = [*self.job["lines"], f"  {tag} | {line.strip()}" if tag else line][-400:]

    def _head(self, i: int, n: int, s: dict) -> None:
        """the line a step starts with: which part, which step of how many (a blank line before it, between parts)"""
        self._tag = ""
        if self.job["lines"]:
            self._say("")
        self._say(f"=== [{i}/{n}] {s.get('part') or part_of(s['id'])}: {s['title']}")
        self._tag = s.get("part") or part_of(s["id"])

    def _end(self, s: dict, ok: bool, took: str, said: str) -> None:
        self._tag = ""
        part = s.get("part") or part_of(s["id"])
        self._say(f"--- {part} OK in {took}: {said}" if ok else f"!!! {part} FAILED after {took}: {said}")

    def view(self) -> dict:
        return {"job": self.job, "destroy": undo_steps(self.job)}

    def destroy(self, confirm: str, user: str = "admin") -> tuple[int, dict]:
        """The last deploy taken down: what it made, in reverse, each part by its own agent (Q143)."""
        undo = undo_steps(self.job)
        if confirm != "destroy":
            return 200, {"ok": True, "would_remove": undo}
        with self.lock:
            if self.job and self.job.get("state") == "running":
                return 409, {"ok": False, "why": "a deploy or destroy is running"}
            if not undo:
                return 400, {"ok": False, "why": "the last deploy made nothing that is still there to remove"}
            made_by = self.job
            self.job = {"id": time.strftime("%Y%m%d-%H%M%S", time.gmtime(self.clock())), "kind": "destroy", "user": user,
                        "plan": made_by["plan"], "of": made_by.get("id"), "state": "running", "started": self.clock(), "ended": None,
                        "lines": [], "steps": [{**s, "state": "waiting", "said": ""} for s in undo]}
            self._save()
            self.thread(target=self._run_undo, daemon=True).start()
        return 202, {"ok": True, "job": self.job}

    def _run_undo(self) -> None:
        p, n = self.job["plan"], len(self.job["steps"])
        for i, s in enumerate(self.job["steps"], 1):
            s["state"] = "running"
            self._save()
            t0 = self.clock()
            self._head(i, n, s)
            try:
                said = self._undo(s["id"], p) or "done"
                s.update(state="ok", said=said)
                self._end(s, True, self._took(t0), said)
            except Exception as e:  # noqa: BLE001 — said; the next parts are still taken down
                s.update(state="failed", said=str(e)[:500])
                self._end(s, False, self._took(t0), str(e)[:500])
            self._save()
        self._tag = ""
        bad = [s for s in self.job["steps"] if s["state"] == "failed"]
        self.job.update(state="failed" if bad else "ok", ended=self.clock())
        self._say("")
        self._say(f"=== DESTROY FAILED after {self._took(self.job['started'])}: still there: " +
                  "; ".join(f"{s['part']} ({s['title']})" for s in bad) if bad else
                  f"=== DESTROY DONE in {self._took(self.job['started'])}: everything this deploy made is removed")
        self._save()

    def _undo(self, sid: str, p: dict) -> str:
        if sid.startswith("undo-xapp:"):
            a, name = self._agent("xapp"), sid.split(":", 1)[1]
            a.wait(a.call("POST", f"/xapps/{name}/remove", {"confirm": "remove", "target": p["ric"]["server"]}), self._say, self.sleep, self.clock, 900)
            return f"{name} removed"
        if sid == "undo-a1-ric":
            return self._a1_ric(p, False)
        if sid == "undo-a1":
            a = self._agent("smo")
            a.call("POST", "/targets", {"name": p["smo"]["server"]})
            rics = (a.call("GET", "/a1") or {}).get("rics") or []
            gone = []
            for want in p["smo"].get("a1") or []:
                r = next((x for x in rics if x.get("server") == (p.get("ric") or {}).get("server")), None) if want == "here" else \
                    next((x for x in rics if x.get("name") == want), None)
                if r and r.get("chosen"):
                    a.wait(a.call("POST", "/a1", {"ric": r["name"], "on": False}), self._say, self.sleep, self.clock, 900)
                    gone.append(r["name"])
            return "released " + ", ".join(gone) if gone else "nothing to release"
        if sid == "undo-unms":
            a = self._agent("smo")
            a.call("POST", "/targets", {"name": p["smo"]["server"]})
            a.wait(a.call("POST", "/unms/destroy", {"confirm": "destroy", "aif": True}), self._say, self.sleep, self.clock, 1800)
            return "removed"
        if sid in ("undo-smo", "undo-ric"):
            name = sid[5:]
            a = self._agent(name)
            a.call("POST", "/targets", {"name": p[name]["server"]})
            a.wait(a.call("POST", "/stop", {"confirm": "stop"}), self._say, self.sleep, self.clock, 3600)
            return "stopped"
        if sid == "undo-e2":
            a, done = self._agent("ran"), []
            for x in p["ric"].get("e2") or []:
                stack, server = (p["ran"]["stack"], p["ran"]["server"]) if x["stack"] == "here" else (x["stack"], x["server"])
                a.call("POST", "/targets", {"name": server})
                r = a.call("POST", "/e2", {"stack": stack, "e2": "off", "apply": True}) or {}
                if r.get("id"):
                    a.wait(r, self._say, self.sleep, self.clock, 1800)
                done.append(stack)
            return "E2 off for " + ", ".join(done)
        if sid == "undo-ran":
            a, r = self._agent("ran"), p["ran"]
            before = (a.call("GET", "/targets") or {}).get("selected")
            a.call("POST", "/targets", {"name": r["server"]})
            try:
                a.wait(a.call("POST", f"/stacks/{r['stack']}/stop", {"user": "tossi-plan"}), self._say, self.sleep, self.clock)
            finally:
                if before and before != r["server"]:
                    a.call("POST", "/targets", {"name": before})
            return f"{r['stack']} stopped"
        if sid == "undo-core":
            code, body = self.svc.destroy("destroy", p["core"]["server"])
            if code != 202:
                raise RuntimeError(body.get("why") or f"refused ({code})")
            while self.svc.running and self.svc.running.is_alive():
                self.sleep(5)
            if not (self.svc.last or {}).get("ok"):
                raise RuntimeError(f"the TossiCore destroy stopped: {(self.svc.last or {}).get('why', '')}")
            return "TossiCore destroyed"
        raise RuntimeError(f"unknown step {sid}")

    # -- start --
    def facts(self, servers: list[str]) -> dict[str, dict | None]:
        """Each server's CPU cores, RAM and free disk, read over the deploy agent's own access (kept 60 s)."""
        cache = getattr(self, "_facts", {})
        out = {}
        for s in servers:
            at, f = cache.get(s, (0, None))
            if self.clock() - at > 60:
                try:
                    t = self.svc._target(s)
                    rc, txt = self.svc._where(t)[0](FACTS_CMD, 20)
                    f = parse_facts(txt) if rc == 0 else None
                except Exception:  # noqa: BLE001 — a server not read is "unknown", never a failed check
                    f = None
                cache[s] = (self.clock(), f)
            out[s] = f
        self._facts = cache
        return out

    def check(self, plan: dict) -> tuple[int, dict]:
        p, errs = validate(plan)
        if errs:
            return 400, {"ok": False, "problems": errs, "plan": p, "steps": [], "fit": []}
        kept = {"core"} if p["core"]["answers"] is None and self.svc.status(p["core"]["server"]).get("deployed") else set()
        f = fit(p, self.facts(list(placed(p))), kept)
        return 200, {"ok": True, "problems": [], "plan": p, "steps": steps(p), "fit": f}

    def start(self, plan: dict, user: str = "admin") -> tuple[int, dict]:
        p, errs = validate(plan)
        if errs:
            return 400, {"ok": False, "problems": errs}
        no = [r["says"] for r in fit(p, self.facts(list(placed(p))))  if r["level"] == "no"]
        if no:                                         # only what truly cannot run is refused; "low" is said, never refused
            return 400, {"ok": False, "problems": no}
        with self.lock:
            if self.job and self.job.get("state") == "running":
                return 409, {"ok": False, "why": "a plan is already running", "job": self.job}
            if self.svc.running and self.svc.running.is_alive():
                return 409, {"ok": False, "why": "a TossiCore deploy is running: start the plan when it has finished"}
            # a password given for this deploy is used, never kept: the job on disk and on the page shows it as hidden
            # the SIMs' K and OPc likewise (Q174, live 11-30: the core was run with the hidden copy -> "K must be 32 hex")
            self._secret = {"unms_password": (p.get("smo") or {}).get("unms_password", ""), "core_answers": p["core"]["answers"]}
            shown = {**p, "smo": {**p["smo"], "unms_password": "hidden" if p["smo"]["unms_password"] else ""}} if p.get("smo") else p
            shown = {**shown, "core": {**shown["core"], "answers": hide_keys(shown["core"]["answers"])}}
            self.job = {"id": time.strftime("%Y%m%d-%H%M%S", time.gmtime(self.clock())), "user": user, "plan": shown,
                        "state": "running", "started": self.clock(), "ended": None, "lines": [],
                        "steps": [{**s, "state": "waiting", "said": ""} for s in steps(p)]}
            self._save()
            self.thread(target=self._run, daemon=True).start()
        return 202, {"ok": True, "job": self.job}

    # -- run --
    def _run(self) -> None:
        p, failed_core = self.job["plan"], False
        secret = getattr(self, "_secret", {})
        if p.get("smo"):
            p = {**p, "smo": {**p["smo"], "unms_password": secret.get("unms_password", "")}}
        if "core_answers" in secret:                   # the real answers (keys included), never the shown copy
            p = {**p, "core": {**p["core"], "answers": secret["core_answers"]}}
        steps, n = self.job["steps"], len(self.job["steps"])
        self._cancel, self._bg, state = False, None, {"core": False}
        num = {s_["id"]: k for k, s_ in enumerate(steps, 1)}

        def one(s_: dict, skip: str = "") -> bool:
            """one step; False when it failed or was skipped"""
            i = num[s_["id"]]
            if self._cancel or skip:
                s_.update(state="skipped", said="cancelled" if self._cancel else skip)
                self._tag = ""
                self._say(f"--- [{i}/{n}] {s_.get('part') or part_of(s_['id'])}: skipped ({s_['said']})")
                return False
            s_["state"], s_["started"] = "running", self.clock()          # the page times the step (Q179)
            self._save()
            t0 = self.clock()
            self._head(i, n, s_)
            try:
                said = self._step(s_["id"], p) or "done"
                s_.update(state="ok", said=said)
                self._end(s_, True, self._took(t0), said)
                return True
            except Exception as e:  # noqa: BLE001 — said in words; a key never travels in an exception here
                s_.update(state="failed", said=str(e)[:500])
                self._end(s_, False, self._took(t0), str(e)[:500])
                return False
            finally:
                s_["ended"] = self.clock()             # the page shows how long each step took (Q187)
                self._save()

        def lane(ids: list[dict], why: str) -> None:
            """steps that need the one before (RIC > E2 > xApps): after a failure the rest says why it did not run"""
            ok = True
            for s_ in ids:
                ok = one(s_, "" if ok else why) and ok
            state[why] = ok

        a_ids = [x for x in steps if x["id"] in ("ric", "e2") or x["id"].startswith("xapp:")]
        b_ids = [x for x in steps if x["id"] == "smo"]
        first = min([num[x["id"]] for x in a_ids + b_ids] or [n + 1])
        for s_ in steps[:first - 1]:                    # the core, its add-ons, the core-RAN link, the RAN: in order
            if state["core"] and s_["id"] != "check":
                one(s_, "TossiCore or the RAN did not come up")
                continue
            if not one(s_) and s_["id"] in ("agents", "core", "ran-link", "ran"):
                state["core"] = True                   # the other parts need the core and the RAN
        rest = [x for x in steps[first - 1:] if x not in a_ids and x not in b_ids]
        if state["core"]:
            for s_ in a_ids + b_ids + rest:
                one(s_, "" if s_["id"] == "check" else "TossiCore or the RAN did not come up")
        else:
            # Q186 (operator 2026-11-30): the RIC lane and the SMO lane at the same time; A1, UNMS and the check after both
            t = self.thread(target=lambda: lane(a_ids, "the Near-RT RIC did not come up"), daemon=True)
            t.start()
            lane(b_ids, "the SMO did not come up")
            getattr(t, "join", lambda: None)()
            # what each later step needs is the RIC / the SMO step itself, not its whole lane (a failed xApp leaves A1 alone)
            st = {x["id"]: x["state"] for x in steps}
            for s_ in rest:
                need = {"a1": (("ric", "the Near-RT RIC did not come up"), ("smo", "the SMO did not come up")),
                        "unms": (("smo", "the SMO did not come up"),)}.get(s_["id"], ())
                why = next((w for sid, w in need if sid in st and st[sid] != "ok"), "")
                if s_["id"] == "check" and self._bg:
                    self._unms_wait(steps)
                one(s_, why)
        self._secret = {}
        self._tag = ""
        if self._cancel:
            self._take_back(p)
            return
        bad = [s for s in self.job["steps"] if s["state"] == "failed"]
        self.job.update(state="failed" if bad else "ok", ended=self.clock())
        self._say("")
        self._say(final_line(self.job["steps"], self._took(self.job["started"])))
        self._save()

    def _take_back(self, p: dict) -> None:
        """After a cancel: what this deploy made, taken down in reverse (the Destroy steps), said under the job."""
        undo = undo_steps({**self.job, "state": "ok", "kind": "deploy"})
        self._say("")
        self._say(f"=== CANCELLED: taking down what this deploy made ({len(undo)} part{'s' if len(undo) != 1 else ''})")
        bad = []
        for k, u in enumerate(undo, 1):
            u = {**u, "part": part_of(u["id"])}
            self._head(k, len(undo), u)
            t0 = self.clock()
            try:
                said = self._undo(u["id"], p) or "done"
                self._end(u, True, self._took(t0), said)
            except Exception as e:  # noqa: BLE001 — said; the next parts are still taken down
                bad.append(u)
                self._end(u, False, self._took(t0), str(e)[:400])
            self._save()
        self._tag = ""
        self.job.update(state="cancelled", ended=self.clock(), undone=not bad)
        self._say("")
        self._say(f"=== CANCELLED after {self._took(self.job['started'])}: " +
                  ("still there: " + "; ".join(f"{u['part']} ({u['title']})" for u in bad) if bad
                   else "everything this deploy made is taken down" if undo else "it had made nothing yet"))
        self._cancel = False
        self._save()

    def _real(self, name: str) -> str:
        """"host" -> this server's own name in the deploy agent's targets (any other name is kept)."""
        if name != "host":
            return name
        t = next((x for x in (self.svc.targets() or {}).get("targets") or [] if x.get("host")), None)
        return str(t.get("name")) if t and t.get("name") else name

    def _took(self, t0: float) -> str:
        s = int(self.clock() - t0)
        return f"{s // 60} min {s % 60} s" if s >= 60 else f"{s} s"

    def _agent(self, name: str) -> Agent:
        a = self.agent_for(name)
        if a is None:
            raise RuntimeError(f"the {name} deploy agent is not installed on this server (./tossi install installs it)")
        a.should_stop = lambda: getattr(self, "_cancel", False)
        return a

    def cancel(self, confirm: str, user: str = "admin") -> tuple[int, dict]:
        """Stop the running deploy (Q182, operator 2026-11-30): the step that runs ends first (a deploy agent's job is
        cancelled; TossiCore's deploy cannot stop half-way), no further step starts, then what this deploy made is taken
        down in reverse, each part by its own agent. {} = what it would do; confirm "cancel" = do it."""
        with self.lock:
            j = self.job
            if not j or j.get("state") != "running" or j.get("kind") == "destroy":
                return 409, {"ok": False, "why": "no deploy is running"}
            if confirm != "cancel":
                return 200, {"ok": True, "running": next((s["title"] for s in j["steps"] if s.get("state") == "running"), "")}
            if getattr(self, "_cancel", False):
                return 200, {"ok": True, "said": "already cancelling"}
            self._cancel = True
            self._cancel_by = user
        self._say("")
        self._say(f"=== CANCEL asked by {user}: the running step ends first, then what this deploy made is taken down")
        return 202, {"ok": True}

    def _step(self, sid: str, p: dict) -> str:
        if sid == "agents":
            started = []
            for u in units(p):
                code, body = self.control(u, "start")
                if code != 200 or body.get("ok") is False:
                    raise RuntimeError(f"{u} could not be started: {body.get('why') or body.get('said') or code}")
                if body.get("changed") is not False:
                    started.append(u.replace(".service", ""))
            if started:
                self.sleep(5)                          # its API answers a few seconds after the start
            return f"started {', '.join(started)}" if started else "all were running"
        if sid == "core":
            return self._core(p["core"])
        if sid == "senf":
            r = self.svc.senf_switch(p["core"]["senf"], self._real(p["core"]["server"]))
            if not r.get("ok"):
                raise RuntimeError(r.get("why") or "the SenF step did not go through")
            return f"Sensing is {'on' if p['core']['senf'] else 'off'}" + ("" if r.get("changed") else " already: nothing changed")
        if sid == "mcx":
            return self._mcx(self._real(p["core"]["server"]))    # Q180: "no TossiCore deployed on host"
        if sid == "ran-link":
            # the link looks servers up by their own names: "host" (the page's name for this server) is its real name there
            # (Q9 live test 11-30: "no TossiCore server named host")
            self.svc.linker().prepare(self._real(p["core"]["server"]), p["ran"]["server"], p["ran"]["stack"], say=self._say)
            return "the RAN takes this core's AMF, network code, tracking area and slice"
        if sid == "ran":
            return self._ran(p["ran"])
        if sid in ("ric", "smo"):
            return self._domain(sid, p[sid], p["install_kubernetes"])
        if sid == "e2":
            said = []
            for x in p["ric"]["e2"]:
                stack, server = (p["ran"]["stack"], p["ran"]["server"]) if x["stack"] == "here" else (x["stack"], x["server"])
                said.append(self._e2(stack, p["ric"]["server"], server))
            said.append(self._e2_seen(p["ric"]["server"]))
            return "; ".join(said)
        if sid == "a1":
            return self._a1(p)
        if sid == "unms":
            return self._unms_start(p["smo"])
        if sid == "a1-ric":
            return self._a1_ric(p, True)
        if sid.startswith("xapp:"):
            return self._xapp(sid.split(":", 1)[1], p["ric"]["server"])
        if sid == "check":
            return self._check(p)
        raise RuntimeError(f"unknown step {sid}")

    def _core(self, c: dict) -> str:
        if c.get("senf") is not None:            # the deploy reads the choice: a core deployed now gets SenF only when it is on
            from . import senf_site
            senf_site.set_enabled(self.svc.dir, c["senf"])
        st = self.svc.status(c["server"])
        if c["answers"] is None and st.get("deployed"):
            return "TossiCore already runs there: kept as it is"
        seen = len(getattr(self.svc, "lines", None) or [])
        code, body = self.svc.apply(c["answers"] or {}, False, c["server"])
        if code != 202:
            raise RuntimeError("; ".join(body.get("problems") or []) or body.get("why") or f"refused ({code})")
        # the core deploy's own steps, said as they go (Q179, operator 2026-11-30: "stuck 5-6 minutes, show what is
        # happening, not too much"): its step lines only ("TossiCore network functions: done"), never their details
        seen = 0 if len(getattr(self.svc, "lines", None) or []) < seen else seen
        while self.svc.running and self.svc.running.is_alive():
            seen = self._relay_core(seen)
            self.sleep(5)
        self._relay_core(seen)
        last = self.svc.last or {}
        if not last.get("ok"):
            raise RuntimeError(f"the TossiCore deploy stopped: {last.get('why', '')}")
        return "TossiCore deployed"

    def _relay_core(self, seen: int) -> int:
        lines = list(getattr(self.svc, "lines", None) or [])
        # its steps, and (Q181, operator 2026-11-30: "a little more verbose, or it feels stuck") each step's own tasks,
        # indented under it; never a command's output
        for line in lines[seen:]:
            m = re.match(r"^\d\d:\d\d:\d\d {3}(\S.*)$", str(line))
            d = None if m else re.match(r"^\d\d:\d\d:\d\d {7}(\S.*)$", str(line))
            if m:
                self._say(m.group(1)[:140])
            elif d:
                self._say("   " + d.group(1)[:120])
        return len(lines)

    def _mcx(self, server: str) -> str:
        """TossiCore MCX turned on (its own step on the core, as the MCX page does), waited for."""
        if (self.svc.mcx_view(server) or {}).get("running"):
            return "MCX already runs there: kept"
        code, body = self.svc.mcx_set({"enabled": True, "target": server})
        if code != 202:
            raise RuntimeError(body.get("why") or f"refused ({code})")
        end = self.clock() + 900
        self.sleep(1)                                  # its job starts in a thread
        while (getattr(self.svc, "mcx_job", None) or {}).get("state") == "running":
            if self.clock() > end:
                raise RuntimeError("MCX did not start in 15 minutes")
            self.sleep(5)
        job = getattr(self.svc, "mcx_job", None) or {}
        if job.get("state") == "failed":
            raise RuntimeError(f"MCX did not start: {job.get('why', '')}")
        return "MCX runs (phones sign in with users from the MCX page)"

    def _ran(self, r: dict) -> str:
        a = self._agent("ran")
        run = (a.call("GET", "/running") or {}).get("running") or []
        before = (a.call("GET", "/targets") or {}).get("selected")
        a.call("POST", "/targets", {"name": r["server"]})
        changed = False
        if r.get("settings"):                          # the stack's settings edited on the page (its Configs)
            have = (a.call("GET", f"/stacks/{r['stack']}/configs") or {}).get("settings") or {}
            new = {**have, **r["settings"]}
            if new != have:
                a.call("PUT", f"/stacks/{r['stack']}/settings", {"settings": new})
                self._say(f"      {r['stack']}: settings saved ({', '.join(sorted(k for k in r['settings'] if have.get(k) != r['settings'][k]))})")
                changed = True
        if not changed and not r.get("redeploy") and \
                any(x.get("stack") == r["stack"] and x.get("server") == r["server"] and x.get("state") == "running" for x in run):
            if before and before != r["server"]:
                a.call("POST", "/targets", {"name": before})
            return f"{r['stack']} already runs on {r['server']}: kept"
        try:
            a.wait(a.call("POST", f"/stacks/{r['stack']}/deploy", {"user": "tossi-plan"}), self._say, self.sleep, self.clock)
        finally:
            if before and before != r["server"]:
                a.call("POST", "/targets", {"name": before})
        return f"{r['stack']} deployed"

    def _domain(self, name: str, part: dict, k8s: bool) -> str:
        a = self._agent(name)
        a.call("POST", "/targets", {"name": part["server"]})
        st = a.call("GET", "/status") or {}
        if st.get("phase") in ("healthy", "degraded") and (st.get("installed", True)):
            return f"already runs on {part['server']} ({st.get('phase')}): kept"
        # UNMS (+ AIF) is its own step after A1 (Q186): the SMO alone here
        body = {"install_kubernetes": k8s, **({"components": part["components"]} if part.get("components") else {})}
        a.wait(a.call("POST", "/deploy", body), self._say, self.sleep, self.clock, 7200)
        return f"deployed on {part['server']}"

    def _a1(self, p: dict) -> str:
        """This SMO controls the chosen Near-RT RICs over A1 (the SMO agent's own choice: one RIC, one SMO; its PMS synced)."""
        a = self._agent("smo")
        a.call("POST", "/targets", {"name": p["smo"]["server"]})
        view = a.call("GET", "/a1") or {}
        rics = view.get("rics") or []
        said = []
        for want in p["smo"]["a1"]:
            if want == "here":
                r = next((x for x in rics if x.get("server") == p["ric"]["server"]), None) or (rics[0] if len(rics) == 1 else None)
                if r is None:
                    raise RuntimeError(f"the SMO agent sees no Near-RT RIC on {p['ric']['server']} yet")
            else:
                r = next((x for x in rics if x.get("name") == want), None)
                if r is None:
                    raise RuntimeError(f"no Near-RT RIC named {want} is known to our RIC agent")
            if r.get("chosen"):
                said.append(f"{r['name']}: already controlled")
                continue
            a.wait(a.call("POST", "/a1", {"ric": r["name"], "on": True}), self._say, self.sleep, self.clock, 900)
            said.append(f"{r['name']}: controlled over A1")
        return "; ".join(said)

    def _unms_start(self, smo: dict) -> str:
        """UNMS (+ AIF) on the plan's SMO, as a background job of the SMO agent (Q186: the AIF's chaincode builds take
        many minutes); the final check waits for it. Started after A1: the SMO agent runs one job at a time."""
        a = self._agent("smo")
        a.call("POST", "/targets", {"name": smo["server"]})
        if (a.call("GET", "/unms") or {}).get("installed"):
            return "UNMS already runs there: kept"
        job = a.call("POST", "/unms/deploy", {"password": smo.get("unms_password", ""), "aif": smo.get("unms_aif", True)})
        if not (job or {}).get("id"):
            raise RuntimeError(f"the SMO agent did not start UNMS: {str(job)[:200]}")
        self._bg = (a, job)
        return f"installing in the background (job {job['id']}): the final check waits for it"

    def _unms_wait(self, steps: list[dict]) -> None:
        """The background UNMS (+ AIF) job's end, said under its own step (its state set from the job's)."""
        a, job = self._bg
        u = next(x for x in steps if x["id"] == "unms")
        self._tag = "TOSSI SMO UNMS"
        self._say("waiting for UNMS + AIF (the background job) ...")
        t0 = self.clock()
        try:
            a.wait(job, self._say, self.sleep, self.clock, 5400)
            u.update(state="ok", said="UNMS + AIF installed")
            self._end(u, True, self._took(t0), "UNMS + AIF installed")
        except Exception as e:  # noqa: BLE001
            u.update(state="failed", said=str(e)[:400])
            self._end(u, False, self._took(t0), str(e)[:400])
        self._bg = None
        self._save()

    def _a1_ric(self, p: dict, on: bool) -> str:
        """The SMO that runs on ric.a1_from takes (or releases) this plan's Near-RT RIC over A1 (the SMO agent's own choice)."""
        a, smo = self._agent("smo"), p["ric"]["a1_from"]
        a.call("POST", "/targets", {"name": smo})
        rics = (a.call("GET", "/a1") or {}).get("rics") or []
        r = next((x for x in rics if x.get("server") == p["ric"]["server"]), None)
        if r is None:
            raise RuntimeError(f"the SMO agent sees no Near-RT RIC on {p['ric']['server']} yet")
        if bool(r.get("chosen")) == on:
            return f"{r['name']}: {'already controlled by' if on else 'not controlled by'} the SMO on {smo}"
        if on and r.get("held_by"):
            raise RuntimeError(f"{r['name']} is controlled by the SMO on {', '.join(r['held_by'])}: a RIC answers to one SMO")
        a.wait(a.call("POST", "/a1", {"ric": r["name"], "on": on}), self._say, self.sleep, self.clock, 900)
        return f"{r['name']}: {'controlled by' if on else 'released by'} the SMO on {smo}"

    def _e2(self, stack: str, server: str, ran_server: str | None = None) -> str:
        """The RAN stack connected to the plan's RIC over E2 (the RAN deploy agent's E2 choice; it redeploys the stack)."""
        a = self._agent("ran")
        before = (a.call("GET", "/targets") or {}).get("selected")
        if ran_server:
            a.call("POST", "/targets", {"name": ran_server})
        try:
            return self._e2_on(a, stack, server)
        finally:
            if ran_server and before and before != ran_server:
                a.call("POST", "/targets", {"name": before})

    E2_WAIT_S = 600        # the RAN's E2 Setup seen at the RIC within this (its ops agent repairs E2T after 2 min)
    E2_POLL_S = 15

    def _e2_seen(self, server: str) -> str:
        """The RIC's own word that the RAN is connected: an E2 node CONNECTED in its E2 Manager (live 2026-11-30: the
        gNB reached E2 Termination, the E2 Manager did not know E2T and dropped every E2 Setup; the step said OK)."""
        r = self._agent("ric")
        if r is None:
            return "E2 at the RIC: not checked (no RIC deploy agent)"
        r.call("POST", "/targets", {"name": server})
        why = ""
        for i in range(max(1, self.E2_WAIT_S // self.E2_POLL_S)):
            v = r.call("GET", "/e2/nodes") or {}
            nodes = v.get("nodes") or []
            up = [n.get("name", "?") for n in nodes if n.get("status") == "CONNECTED"]
            if up:
                return "E2 nodes CONNECTED at the RIC: " + ", ".join(up)
            why = v.get("why") or (", ".join(f"{n.get('name')} {n.get('status')}" for n in nodes) or "no E2 node known")
            if i % 4 == 0:
                self._say(f"  waiting for the RAN's E2 Setup at the RIC ({why})")
            self.sleep(self.E2_POLL_S)
        raise RuntimeError(f"no E2 node is CONNECTED at the RIC after {self.E2_WAIT_S // 60} min ({why}): the RAN reaches "
                           f"E2 Termination but the E2 Manager did not take its E2 Setup")

    def _e2_on(self, a: "Agent", stack: str, server: str) -> str:
        v = a.call("GET", "/e2") or {}
        rics = v.get("rics") or []
        ric = next((x for x in rics if x.get("context") == server), None) or (rics[0] if len(rics) == 1 else None)
        if ric is None:
            raise RuntimeError(f"the RAN deploy agent sees no Near-RT RIC on {server} "
                               f"({', '.join(x.get('context', '?') for x in rics) or 'none found'})")
        st = next((x for x in v.get("stacks") or [] if x.get("stack") == stack), {})
        if st.get("connected_to") == ric.get("name"):
            return f"{stack} is already connected to {ric.get('name')}: kept"
        r = a.call("POST", "/e2", {"stack": stack, "e2": ric.get("name"), "apply": True}) or {}
        if r.get("id"):
            a.wait(r, self._say, self.sleep, self.clock, 1800)
        return f"{stack} connects to {ric.get('name')} ({ric.get('addr')}:{ric.get('port')})"

    def _xapp(self, name: str, server: str) -> str:
        a = self._agent("xapp")
        have = next((x for x in (a.call("GET", f"/xapps?target={server}") or {}).get("xapps") or [] if x.get("name") == name), None)
        if have is None:
            raise RuntimeError(f"no xApp named {name} is known to the xApp deploy agent")
        if have.get("installed"):
            return f"{name} already runs: kept"
        a.wait(a.call("POST", f"/xapps/{name}/install", {"target": server}), self._say, self.sleep, self.clock, 1800)
        return f"{name} installed"

    def _check(self, p: dict) -> str:
        out = []
        st = self.svc.status(p["core"]["server"])
        out.append("TossiCore " + ("deployed" if st.get("deployed") else "NOT deployed"))
        for name in ("ric", "smo"):
            if p.get(name):
                try:
                    a = self._agent(name)
                    a.call("POST", "/targets", {"name": p[name]["server"]})
                    out.append(f"{name.upper()} {(a.call('GET', '/status') or {}).get('phase', '?')}")
                except RuntimeError as e:
                    out.append(f"{name.upper()} not read ({e})")
        return "; ".join(out)
