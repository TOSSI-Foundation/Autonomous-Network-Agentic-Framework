# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
memory.py — the skill-hub: where a fix is saved AFTER verify proves it worked.

Pluggable + durable + shared across agents (config.MEMORY_BACKEND):
  * file  — JSONL (simple/dev)
  * sqlite — durable, queryable, shared on a PVC (default, product-ready)
  * http  — POST to a shared skill-hub / registry knowledge-graph service

A learned fix is only trusted when recall() reports a success_rate above threshold. The
remediation engine calls remember(..., worked=True) ONLY on verified resolution; unverified
attempts (worked=False) are recorded too, but never trusted as a fix.
"""
from __future__ import annotations

import json
import os
import time

from TossiANAF_core import config


def signature_key(fault_id: str, evidence: list[str]) -> str:
    heads = sorted(e.split(":")[0].strip().lower() for e in evidence)
    return f"{fault_id}|{'|'.join(heads)}"


# --- file backend ----------------------------------------------------------- #
def _file_remember(rec: dict) -> None:
    os.makedirs(os.path.dirname(config.MEMORY_PATH) or ".", exist_ok=True)
    with open(config.MEMORY_PATH, "a") as f:
        f.write(json.dumps(rec) + "\n")


def _file_rows(key: str) -> list[dict]:
    try:
        return [r for r in (json.loads(l) for l in open(config.MEMORY_PATH).read().splitlines())
                if r["key"] == key]
    except FileNotFoundError:
        return []


# --- sqlite backend --------------------------------------------------------- #
def _connect(path: str):
    """The memory is ONE file shared by the agents on this node: WAL (readers never block the writer), and a
    writer waits up to 15 s for a lock instead of failing with 'database is locked'."""
    import sqlite3
    con = sqlite3.connect(path, timeout=15)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.OperationalError:        # another writer holds it right now: the file keeps its mode
        pass
    return con


def _db():
    os.makedirs(os.path.dirname(config.MEMORY_PATH) or ".", exist_ok=True)
    con = _connect(config.MEMORY_PATH)
    con.execute("CREATE TABLE IF NOT EXISTS skillhub("
                "ts INT, key TEXT, fault TEXT, skill TEXT, worked INT, proof TEXT)")
    return con


def _sqlite_remember(rec: dict) -> None:
    con = _db()
    con.execute("INSERT INTO skillhub VALUES(?,?,?,?,?,?)",
                (rec["ts"], rec["key"], rec["fault"], rec["skill"],
                 1 if rec["worked"] else 0, rec.get("proof", "")))
    con.commit(); con.close()


def _sqlite_rows(key: str) -> list[dict]:
    con = _db()
    rows = con.execute("SELECT skill, worked FROM skillhub WHERE key=?", (key,)).fetchall()
    con.close()
    return [{"skill": s, "worked": bool(w)} for s, w in rows]


# --- http backend (shared skill-hub / registry KG) -------------------------- #
def _http_remember(rec: dict) -> None:
    import urllib.request
    try:
        req = urllib.request.Request(config.MEMORY_HTTP_URL + "/remember",
                                     json.dumps(rec).encode(), {"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=10)
    except Exception:  # noqa: BLE001
        _sqlite_remember(rec)   # never lose a proven fix


def _http_rows(key: str) -> list[dict]:
    import urllib.parse, urllib.request
    try:
        with urllib.request.urlopen(
                config.MEMORY_HTTP_URL + "/recall?key=" + urllib.parse.quote(key), timeout=10) as r:
            return json.loads(r.read())
    except Exception:  # noqa: BLE001
        return _sqlite_rows(key)


_REMEMBER = {"file": _file_remember, "sqlite": _sqlite_remember, "http": _http_remember}
_ROWS = {"file": _file_rows, "sqlite": _sqlite_rows, "http": _http_rows}


def remember(key: str, fault_id: str, skill_id: str, worked: bool, proof: str = "") -> None:
    rec = {"ts": int(time.time()), "key": key, "fault": fault_id, "skill": skill_id,
           "worked": worked, "proof": proof}
    _REMEMBER.get(config.MEMORY_BACKEND, _sqlite_remember)(rec)


def recall(key: str) -> dict | None:
    """Best proven skill for this signature: {'skill','success_rate','n'} or None."""
    rows = _ROWS.get(config.MEMORY_BACKEND, _sqlite_rows)(key)
    if not rows:
        return None
    by_skill: dict[str, list[bool]] = {}
    for r in rows:
        by_skill.setdefault(r["skill"], []).append(bool(r["worked"]))
    skill, outcomes = max(by_skill.items(), key=lambda kv: sum(kv[1]) / len(kv[1]))
    return {"skill": skill, "success_rate": sum(outcomes) / len(outcomes), "n": len(outcomes)}


# --- learned BENIGN anomalies (the other half of the loop: known-harmless, alongside known-fixes) --
# When the reasoner diagnoses a novel error/warn as NOT affecting the system, we record it here so it
# is never re-investigated — a benign classification is as much learned knowledge as a proven fix.
def remember_benign(fingerprint: str, summary: str) -> None:
    rec = {"ts": int(time.time()), "key": "benign:" + fingerprint, "fault": "benign",
           "skill": "diagnosed-benign", "worked": True, "proof": (summary or "no service impact")[:400]}
    _REMEMBER.get(config.MEMORY_BACKEND, _sqlite_remember)(rec)


def is_known_benign(fingerprint: str) -> str | None:
    """Return the recorded summary if this anomaly fingerprint was previously diagnosed benign."""
    rows = _ROWS.get(config.MEMORY_BACKEND, _sqlite_rows)("benign:" + fingerprint)
    return (rows[-1].get("proof") or "known-benign") if rows else None


# --- learned RUNBOOKS (full verified step-sequences the agent discovered itself) ---------- #
# A learned runbook is a whole remediation the agent proposed, APPLIED behind the guardian,
# and VERIFIED to have recovered the KPI. Only worked=True sequences are ever trusted/reused.
# Stored in a dedicated sqlite so it works regardless of MEMORY_BACKEND (file/sqlite/http).
def _learned_path() -> str:
    return (config.MEMORY_PATH if config.MEMORY_PATH.endswith(".learned.db")
            else config.MEMORY_PATH + ".learned.db")


def _learned_db():
    import sqlite3
    os.makedirs(os.path.dirname(_learned_path()) or ".", exist_ok=True)
    con = _connect(_learned_path())
    con.execute("CREATE TABLE IF NOT EXISTS learned("
                "ts INT, fault TEXT, steps TEXT, worked INT, proof TEXT)")
    try:        # every outcome carries its context: problem, diagnosis, result, what ran (operator 2026-09-26)
        con.execute("ALTER TABLE learned ADD COLUMN context TEXT")
    except sqlite3.OperationalError:
        pass
    _adopt_former(con)
    return con


_ADOPTED: set = set()


def _adopt_former(con) -> None:
    """A renamed agent keeps what it learned: fixes stored under a former name (AGENT_FORMER_NAMES, e.g.
    ocudu-cu-agent -> cu-agent) are re-keyed to the current name, once per process."""
    from TossiANAF_core import target
    me = os.getenv("AGENT_NAME", "")
    # fixes are kept per ROLE (_learn_key): a further stack's instance (ran-layers-agent-<server>, formerly
    # cu-agent-<server> ...) adopts the former ROLES' fixes under its own role
    role = target.role_of(me) if me else ""
    suffix = me[len(role):] if role and me.startswith(role) else ""
    for old in dict.fromkeys(x.strip() for x in os.getenv("AGENT_FORMER_NAMES", "").split(",")   # in order: the
                             if x.strip() and x.strip() != me):                                       # first one wins
        old = old[:-len(suffix)] if suffix and old.endswith(suffix) else old
        if not role or old in _ADOPTED or old == role:
            continue
        _ADOPTED.add(old)
        try:   # OR IGNORE: two former roles (the CU's and the DU's) with a fix for the same fault: the first named wins
            con.execute("UPDATE OR IGNORE learned SET fault = ? || substr(fault, ?) WHERE fault LIKE ?",
                        (role, len(old) + 1, f"{old}|%"))
            con.commit()
        except sqlite3.Error:
            pass


# Faults too GENERIC to learn a replayable fix for: a fix for one unknown anomaly must never be replayed
# on the next, different unknown anomaly (seen 2026-09-24: "novel-anomaly -> systemctl restart rke2-server").
_UNLEARNABLE = {"", "unknown", "novel-anomaly", "delegated-fault", "operator-intent", "none"}
# node-wide actions are never auto-replayed from memory (they need a human, every time)
_NODE_WIDE = ("restart-kubelet", "systemctl restart", "systemctl stop", "rke2", "k3s", "reboot", "kubelet")


def _learn_key(fault_id: str, agent: str | None = None) -> str:
    """Learned runbooks are scoped PER AGENT ROLE: the store is shared on one volume, and one agent's fix
    (with its own primitives/scope) must not be replayed by another. `agent`: read another agent's (the owner of a
    fault asks whether its EXECUTOR has a verified fix — it hands the fault over; the executor replays its own).
    Every instance of a role shares what the role learned (infra-agent@five reads infra-agent's); WHERE a fix was
    verified decides whether it is replayed or only a hint (get_learned_runbook, design §16.7)."""
    from TossiANAF_core import target
    agent = target.role_of(os.getenv("AGENT_NAME", "") if agent is None else agent)
    return f"{agent}|{fault_id}" if agent else fault_id


def _learnable(fault_id: str, steps: list[dict]) -> str:
    """'' if these steps may be stored as a replayable fix, else the reason they may not."""
    if (fault_id or "").lower() in _UNLEARNABLE:
        return f"fault id '{fault_id}' is too generic to learn a replayable fix for"
    try:
        from TossiANAF_core.remediation import Step, _destructive, _norm_args
        writes = [st for st in steps if _destructive(Step(st.get("action", ""), _norm_args(st.get("args")), "", ""))]
    except Exception:  # noqa: BLE001
        writes = steps
    if not writes:
        return "no state-changing step — a read cannot be a fix"
    flat = json.dumps(steps).lower()
    if any(k in flat for k in _NODE_WIDE):
        return "contains a node-wide action — never auto-replayed from memory"
    # a model's own command that VERIFIABLY fixed this fault is learned like a typed one (operator 2026-10-28: "when
    # there will be learning cmds which is used from working fixes, no need for human") — what is never learned stays
    # never learned (node-wide, above; the destroy-anything commands, below)
    from TossiANAF_core import cmdrisk
    never = [st.get("action") for st in steps if _generic_step(st)
             and cmdrisk._SH_NEVER.search(str((st.get("args") or {}).get("cmd") or st.get("args") or ""))]
    if never:
        return f"{never} can destroy data or the server — never replayed from memory"
    if "config-change:" in (fault_id or "") and not any(st.get("action") == "patch-config" for st in steps):
        # a measured CHANGE in a config is undone only by changing the config back: a restart that cleared it only
        # finished an earlier patch (live 2026-10-14: restart-radio was credited and replayed for a PLMN drift)
        return "a config change is undone only by a config change — these steps change no config"
    return ""


_GENERIC_TOOLS = ("kubectl", "node", "host", "bessctl", "patch-config", "exec", "shell")


def _generic_step(st: dict) -> bool:
    """A free-form tool step (never replayed) — patch-config in its TYPED form (ONE key by path) is a typed action."""
    a, args = st.get("action"), st.get("args") or {}
    if a == "patch-config" and isinstance(args, dict) and args.get("key") and args.get("path"):
        return False
    return a in _GENERIC_TOOLS
HARM = -9                      # outcome code: the fix broke something else -> never replayed, removed

# addition #2: a fix is judged in the deployment it runs in — what it did in ANOTHER deployment (another user plane)
# gives or takes at most one point: enough to try it once in a new one, never enough to outvote what happens here
PER_DEPLOYMENT = os.getenv("TOSSIANAF_LEARN_PER_DEPLOYMENT", "on").lower() in ("on", "1", "true", "yes")
OTHER_DEPLOYMENT_MAX = 1


def _deployment() -> str | None:
    """The deployment a fix runs in (datapath.deployment: the user plane 'type:mode', '' when there is no deploy
    record); None when switched off. Never blocks learning: a failed read is ''."""
    if not PER_DEPLOYMENT:
        return None
    try:
        from TossiANAF_core import datapath
        return datapath.deployment()
    except Exception:  # noqa: BLE001
        return ""


def _deployed_since() -> float:
    """When this core was last deployed (datapath.deployed_since). An investigation's notebook or trail from before it
    is about pods and settings that are gone: the next attempt starts fresh. 0 = not known / switched off: nothing is
    from 'before'."""
    if not PER_DEPLOYMENT:
        return 0.0
    try:
        from TossiANAF_core import datapath
        return datapath.deployed_since()
    except Exception:  # noqa: BLE001
        return 0.0


def _steps_key(steps) -> str:
    """One fix = its actions and their arguments. Anything else a caller attaches (a runbook's verify_kpi, 'when')
    must not make the same fix a different one: live 2026-09-30 a wrong fix kept score 1 after 20 recorded failures,
    because each failure was stored with verify_kpi and scored as another fix."""
    if isinstance(steps, str):
        try:
            steps = json.loads(steps)
        except ValueError:
            return steps
    return json.dumps([{"action": (x or {}).get("action"), "args": (x or {}).get("args") or {}}
                       for x in steps or [] if isinstance(x, dict)], sort_keys=True)


# --- instance-generalised learning: a fix learned on one instance of a fact class ("fact:du-radio:ocudu-du") is
# also stored for the CLASS ("fact:du-radio:*") with the instance in its arguments replaced by {instance}, and
# recalled for any instance with the placeholder filled in — so DU 2's stalled radio replays the fix learned on DU 1
# against DU 2, never against DU 1. The exact record stays as before; harm on one instance bars the whole class.
_INST = "{instance}"


def _split_fault(fault_id: str) -> tuple[str, str]:
    """'fact:<class>:<instance>' -> ('fact:<class>', '<instance>'); anything else -> (fault_id, '')."""
    if fault_id.startswith("fact:"):
        parts = fault_id[5:].split(":", 1)
        if len(parts) == 2 and parts[1]:
            return f"fact:{parts[0]}", parts[1]
    return fault_id, ""


def _class_id(fault_id: str) -> str | None:
    """The class key — only for instances that are real identifiers (a NF / pool name): a short or purely numeric
    instance (a PCI '1') could not be told apart from an ordinary argument value in the steps."""
    cls, inst = _split_fault(fault_id)
    return f"{cls}:*" if inst and len(inst) >= 3 and not inst.isdigit() else None


def _template(obj, inst: str, to_placeholder: bool):
    if isinstance(obj, dict):
        return {k: _template(v, inst, to_placeholder) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_template(v, inst, to_placeholder) for v in obj]
    if isinstance(obj, str):
        return obj.replace(inst, _INST) if to_placeholder else obj.replace(_INST, inst)
    return obj


def _steps_for_class(steps, inst: str):
    steps = json.loads(steps) if isinstance(steps, str) else steps
    return [{**st, "args": _template(st.get("args") or {}, inst, True)} for st in steps or [] if isinstance(st, dict)]


def _strings(obj) -> list[str]:
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, list):
        return [s for v in obj for s in _strings(v)]
    return [obj] if isinstance(obj, str) and obj else []


def _class_safe(class_steps) -> bool:
    """A class-wide fix may name only what it re-targets per instance ({instance}) or nothing specific at all. Steps
    that name some OTHER resource (live 2026-10-14: a soft UE's fix 'restart-radio {du: ocudu-du-2}' — the instance is
    the UE, the argument its DU) would be replayed against that resource for every instance: never generalised."""
    steps = json.loads(class_steps) if isinstance(class_steps, str) else class_steps
    vals = [s for st in steps or [] if isinstance(st, dict) for s in _strings(st.get("args") or {})]
    return not vals or any(_INST in s for s in vals)


def save_learned_runbook(fault_id: str, steps: list[dict], worked: bool, proof: str = "",
                         context: dict | None = None) -> bool:
    """Persist a candidate remediation and its verified outcome (worked True/False) WITH its context — the
    problem, the diagnosis (cause + proof), the result and exactly what ran. Refuses steps that cannot be a
    genuine fix (see _learnable) — returns False when nothing was stored."""
    why = _learnable(fault_id, steps)
    if why:
        config.log("LEARN", f"NOT learning a runbook for {fault_id}: {why}")
        return False
    from TossiANAF_core import target
    context = {**(context or {}), "server": target.here()}         # where it was verified (§16.7)
    dep = _deployment()
    if dep is not None:
        context["deployment"] = dep                                 # and in which deployment (#2)
    con = _learned_db()
    con.execute("INSERT INTO learned(ts, fault, steps, worked, proof, context) VALUES(?,?,?,?,?,?)",
                (int(time.time()), _learn_key(fault_id), _steps_key(steps),
                 1 if worked else 0, proof, json.dumps(context or {}, default=str)))
    cls = _class_id(fault_id)
    if cls and _class_safe(_steps_for_class(steps, _split_fault(fault_id)[1])):   # the class, instance-templated
        inst = _split_fault(fault_id)[1]
        con.execute("INSERT INTO learned(ts, fault, steps, worked, proof, context) VALUES(?,?,?,?,?,?)",
                    (int(time.time()), _learn_key(cls), _steps_key(_steps_for_class(steps, inst)),
                     1 if worked else 0, proof, json.dumps(context or {}, default=str)))
    con.commit(); con.close()
    if worked:
        try:
            from TossiANAF_core import toolgateway
            toolgateway.report_verified(os.getenv("AGENT_NAME", ""), sum(1 for st in steps or [] if st.get("action")))
        except Exception:  # noqa: BLE001 — the refund is best-effort
            pass
    if worked and context:
        config.log("LEARN", f"{fault_id}: stored as WORKED — problem: {str((context.get('problem') or {}).get('root'))} | "
                            f"diagnosis: {str((context.get('diagnosis') or {}).get('cause'))[:120]} | "
                            f"result: {str(context.get('result'))[:120]} | ran: "
                            f"{[r.get('action') for r in context.get('ran') or []]}")
    return True


def correct_learned(fault_id: str, false_steps: list[dict], steps: list[dict], context: dict) -> None:
    """Replace an outcome recorded wrongly (a false HARM from a transient reading) by the verified one, keeping
    why in the record. The context must say what proves the fix worked."""
    key = _learn_key(fault_id)
    con = _learned_db()
    want = _steps_key(false_steps)
    for rid, st in con.execute("SELECT rowid, steps FROM learned WHERE fault=? AND worked=?", (key, HARM)).fetchall():
        if _steps_key(st) == want:
            con.execute("DELETE FROM learned WHERE rowid=?", (rid,))
    con.commit(); con.close()
    save_learned_runbook(fault_id, steps, True, proof="verified (corrected record)", context=context)


def _context_part(raw: object) -> dict:
    """A stored context field: JSON, or (older rows) a Python dict's text."""
    if isinstance(raw, dict):
        return raw
    import ast
    for parse in (json.loads, ast.literal_eval):
        try:
            v = parse(str(raw or ""))
            return v if isinstance(v, dict) else {}
        except (ValueError, SyntaxError):
            continue
    return {}


def list_learned(limit: int = 200) -> list[dict]:
    """Every learned fix that worked at least once, one row per fix — its general form ("…:*") when there is one, else
    the exact place — newest first: the fault, what it runs, how often it was used and worked, when it last worked,
    and what the diagnosis said when it was learned (the NMS Learned fixes page)."""
    con = _learned_db()
    rows = con.execute("SELECT ts, fault, steps, worked, context FROM learned ORDER BY ts").fetchall()
    con.close()
    groups: dict[str, dict] = {}
    for ts, fault, steps, worked, ctx in rows:
        g = groups.setdefault(fault, {"uses": 0, "ok": 0, "harm": 0, "last_ok": 0, "first": ts, "steps": steps, "ctx": ""})
        g["uses"] += 1
        g["ok"] += worked == 1
        g["harm"] += worked == HARM
        if worked == 1:
            g["last_ok"], g["steps"], g["ctx"] = ts, steps, ctx or g["ctx"]
    out = []
    for fault, g in groups.items():
        general = fault.rsplit(":", 1)[0] + ":*" if ":" in fault.split("|", 1)[-1] else ""
        if not g["ok"] or (general and general != fault and general in groups):
            continue                                        # never worked, or its general form is listed
        agent, _, what = fault.partition("|")
        ctx = _context_part(g["ctx"])
        diag, problem = _context_part(ctx.get("diagnosis")), _context_part(ctx.get("problem"))
        try:
            actions = [str(s.get("action")) for s in json.loads(g["steps"] or "[]") if isinstance(s, dict)]
        except ValueError:
            actions = []
        out.append({"id": fault, "agent": agent if what else "", "fault": (what or fault).removeprefix("fact:"),
                    "fix": actions, "uses": g["uses"], "worked": g["ok"], "harmful": g["harm"],
                    "success": round(100 * g["ok"] / g["uses"]), "last_ok": g["last_ok"], "first": g["first"],
                    "cause": str(diag.get("cause") or "")[:300], "root": str(problem.get("root") or "")[:160],
                    "server": str(ctx.get("server") or "")})
    out.sort(key=lambda x: -x["last_ok"])
    return out[:limit]


def get_learned_runbook(fault_id: str, min_success: float = 0.5, agent: str | None = None,
                        min_score: int = 1) -> dict | None:
    """The learned fix with the best SCORE for a fault: +1 per verified success, -1 per attempt that did not
    fix it; replayed only while its score is >= 1; one that ever harmed the stack is never returned (and
    only typed steps count). -> {'steps','proof','score','success_rate','n'} or None.
    min_score: the score floor to be RETURNED. Default 1 = replay-trusted. A caller that only wants MEMORY
    CONTEXT for the model (an exact fix that worked before but is not trusted now — the operator's rule, 2026-10-01)
    passes a lower floor; it must treat the result as a HINT, never a blind replay."""
    con = _learned_db()
    rows = con.execute("SELECT steps, worked, proof, context, ts FROM learned WHERE fault=? ORDER BY ts",
                       (_learn_key(fault_id, agent),)).fetchall()
    cls, inst = _class_id(fault_id), _split_fault(fault_id)[1]
    if not rows and cls:                      # nothing for this instance yet: what the class learned, re-targeted
        rows = [(json.dumps(_template(json.loads(st), inst, False)), w, p, c, t) for st, w, p, c, t in con.execute(
            "SELECT steps, worked, proof, context, ts FROM learned WHERE fault=? ORDER BY ts", (_learn_key(cls, agent),))
            if _class_safe(st)]               # a class row naming another instance's resource is never replayed
    con.close()
    # a fix verified on ANOTHER server is a hint here, never a replay, until it is verified here once (§16.7): its
    # successes count for a hint (min_score < 1) only. A harm anywhere bars it everywhere.
    from TossiANAF_core import target
    me, dep = target.here(), _deployment()
    agg: dict[str, dict] = {}
    for steps, worked, proof, ctx, ts in rows:
        d = agg.setdefault(_steps_key(steps), {"ok": 0, "fail": 0, "harm": False, "proof": proof, "context": {},
                                               "last_ok": 0, "away_ok": 0, "away_fail": 0, "on": set(),
                                               "dep_ok": 0, "dep_fail": 0})
        c = json.loads(ctx) if ctx else {}
        if worked and worked != HARM and ctx:
            d["context"] = c                               # the latest verified success's context
        if worked == HARM:
            d["harm"] = True
        elif (c.get("server") or "") != me:
            d["away_ok" if worked else "away_fail"] += 1
            if worked:
                d["on"].add(c.get("server") or "(before multi-server)")
        else:
            here_now = dep is None or c.get("deployment") == dep   # a record from before #2 has none: another one
            if worked:
                d["ok"] += 1
                d["last_ok"] = max(d["last_ok"], int(ts or 0))  # when it last WORKED, verified
            else:
                d["fail"] += 1
            if here_now:
                d["dep_ok" if worked else "dep_fail"] += 1

    def local(v):
        """This server's verdict: what the fix did in THIS deployment, plus at most one point (either way) from what it
        did in other deployments on this server."""
        other = (v["ok"] - v["dep_ok"]) - (v["fail"] - v["dep_fail"])
        return max(-OTHER_DEPLOYMENT_MAX, min(other, OTHER_DEPLOYMENT_MAX)) + v["dep_ok"] - v["dep_fail"]

    def score(v):
        return local(v) + (v["away_ok"] - v["away_fail"] if min_score < 1 else 0)
    ok = {k: v for k, v in agg.items() if not v["harm"] and not _learnable(fault_id, json.loads(k))
          and score(v) >= min_score}
    if not ok:
        return None
    best_steps, best = max(ok.items(), key=lambda kv: (score(kv[1]), kv[1]["ok"]))
    hint = min_score < 1
    good = best["ok"] + (best["away_ok"] if hint else 0)
    n = best["ok"] + best["fail"] + (best["away_ok"] + best["away_fail"] if hint else 0)
    return {"steps": json.loads(best_steps), "proof": best["proof"], "score": score(best),
            "trusted": local(best) >= 1,                        # verified HERE: replayed; else a hint for the model
            "success_rate": good / n if n else 0.0, "n": n, "context": best.get("context") or {},
            "last_ok": best["last_ok"], "verified_elsewhere": sorted(best["on"]),
            # not yet run in this deployment: its trust is what it did in another one (#2)
            "other_deployment": not (best["dep_ok"] + best["dep_fail"]) and bool(best["ok"] + best["fail"])}


def harm_learned(fault_id: str, steps: list[dict], why: str, context: dict | None = None) -> None:
    """This fix broke something else: remove it for good (a HARM row keeps it from ever being re-learned)."""
    key, sj = _learn_key(fault_id), _steps_key(steps)
    con = _learned_db()
    pairs = [(key, sj)]
    cls = _class_id(fault_id)
    if cls:                                   # harm on one instance bars the fix for the whole class
        pairs.append((_learn_key(cls), _steps_key(_steps_for_class(steps, _split_fault(fault_id)[1]))))
    for k, st in pairs:
        con.execute("DELETE FROM learned WHERE fault=? AND steps=?", (k, st))
        con.execute("INSERT INTO learned(ts, fault, steps, worked, proof, context) VALUES(?,?,?,?,?,?)",
                    (int(time.time()), k, st, HARM, f"HARM: {why}"[:400], json.dumps(context or {}, default=str)))
    con.commit(); con.close()
    config.log("LEARN", f"REMOVED learned fix for {fault_id} — it harmed the stack: {why[:160]}")


def purge_untyped_learned() -> int:
    """Remove every learned fix that may never be replayed: a destroy-anything command (rm -rf, reboot, mkfs ...) or a
    node-wide one. A model's command that verifiably fixed a fault STAYS learned (operator 2026-10-28: learned commands
    run without asking) — this runs at every start, and used to remove them all."""
    from TossiANAF_core import cmdrisk
    con = _learned_db()
    rows = con.execute("SELECT rowid, fault, steps FROM learned WHERE worked != ?", (HARM,)).fetchall()

    def never(st: dict) -> bool:
        flat = json.dumps(st).lower()
        return _generic_step(st) and (bool(cmdrisk._SH_NEVER.search(str((st.get("args") or {}).get("cmd") or
                                                                         st.get("args") or "")))
                                      or any(k in flat for k in _NODE_WIDE))
    bad = [r[0] for r in rows if any(never(st) for st in json.loads(r[2] or "[]"))]
    for rid in bad:
        con.execute("DELETE FROM learned WHERE rowid=?", (rid,))
    con.commit(); con.close()
    if bad:
        config.log("LEARN", f"purged {len(bad)} learned fix(es) that may never be replayed (destroy / node-wide)")
    return len(bad)


# --- durable, COMPACT research state (resume an exhausted investigation after a restart) ---------- #
# Stores only the trail (commands + short outcomes) + goal/evidence — NOT the raw command outputs, so
# it stays tiny. One row per research_key; overwritten on each save.
def _research_db():
    con = _learned_db()   # reuse the same sqlite file
    con.execute("CREATE TABLE IF NOT EXISTS research(ts INT, key TEXT PRIMARY KEY, agent TEXT, "
                "fault TEXT, goal TEXT, kind TEXT, evidence TEXT, trail TEXT, session INT DEFAULT 0)")
    try:
        con.execute("ALTER TABLE research ADD COLUMN session INT DEFAULT 0")   # migrate older tables
    except Exception:  # noqa: BLE001 — column already exists
        pass
    return con


def _fit_json(items: list, limit: int) -> str:
    """Serialize `items` to JSON that fits within `limit` chars by DROPPING oldest items — never by
    slicing the serialized string (which would produce invalid JSON that json.loads can't parse)."""
    while items:
        blob = json.dumps(items)
        if len(blob) <= limit:
            return blob
        items = items[1:]          # drop the oldest, re-check — keeps the JSON always valid
    return "[]"


def save_research(key: str, agent: str, fault_id: str, goal: str, kind: str,
                  trail: list, evidence: list, session: int = 0) -> None:
    con = _research_db()
    def _cap(t):   # a session CONCLUSION is what the next session builds on — keep it (almost) whole
        return 700 if (t.get("action") or {}).get("tool") == "conclusion" else 180
    compact = [{"action": t.get("action"), "ok": t.get("ok"), "detail": str(t.get("detail") or "")[:_cap(t)],
                **({"noop": True} if t.get("noop") else {})}                  # a no-op stays a no-op when resumed
               for t in (trail or [])][-30:]      # keep more across sessions, still small
    con.execute("INSERT OR REPLACE INTO research VALUES(?,?,?,?,?,?,?,?,?)",
                (int(time.time()), key, agent, fault_id or "", (goal or "")[:600], kind or "heal",
                 _fit_json(list(evidence or []), 2000), _fit_json(compact, 9000), int(session)))
    con.commit(); con.close()


def load_research(key: str) -> dict | None:
    con = _research_db()
    row = con.execute("SELECT agent,fault,goal,kind,evidence,trail,session,ts FROM research WHERE key=?",
                      (key,)).fetchone()
    con.close()
    if not row:
        return None
    if (row[7] or 0) < _deployed_since():
        drop_research(key)                            # dropped once, not found stale (and logged) on every load
        config.log("LEARN", f"{key}: its research is from before the last deploy — not resumed, started fresh")
        return None

    def _loads(s):                 # tolerate any legacy/truncated row — never crash a resume
        try:
            return json.loads(s or "[]")
        except Exception:  # noqa: BLE001
            return []
    return {"agent": row[0], "fault_id": row[1], "goal": row[2], "kind": row[3],
            "evidence": _loads(row[4]), "trail": _loads(row[5]),
            "session": row[6] or 0}


def drop_research(key: str) -> None:
    con = _research_db()
    con.execute("DELETE FROM research WHERE key=?", (key,))
    con.commit(); con.close()


# --- DIAGNOSES (what the investigation stage proved, one row per occurrence of a root) ------------ #
# The history a later diagnosis of the same fault builds on: "this root was investigated 3 times; the proven
# cause was X, shown by checks Y". A diagnosis is NOT a fix — it never feeds the runbook/skill-hub trust.
def _diag_db():
    con = _learned_db()   # same sqlite file
    con.execute("CREATE TABLE IF NOT EXISTS diagnoses(ts INT, agent TEXT, fault TEXT, root TEXT, "
                "occurrence TEXT PRIMARY KEY, status TEXT, cause TEXT, record TEXT)")
    return con


# ---- the investigation NOTEBOOK: what every attempt on a fault established, kept across attempts ----------------
# One per agent + root fault, updated after EVERY round (progress survives a restart). The next attempt starts from
# it — hypotheses already tried and exactly why each failed, checks already run and what they found — instead of
# being handed earlier GUESSES to "re-verify" (live 2026-09-29: ten attempts re-proposed the same wrong cause).
def _nb_db():
    con = _learned_db()
    con.execute("CREATE TABLE IF NOT EXISTS notebooks(agent TEXT, root TEXT, updated REAL, book TEXT, "
                "PRIMARY KEY(agent, root))")
    return con


def load_notebook(agent: str, root: str) -> dict:
    con = _nb_db()
    row = con.execute("SELECT book, updated FROM notebooks WHERE agent=? AND root=?", (agent, root)).fetchone()
    con.close()
    if row and (row[1] or 0) < _deployed_since():
        drop_notebook(agent, root)                    # dropped once, not found stale (and logged) on every load
        config.log("LEARN", f"{agent} {root}: its notebook is from before the last deploy — this attempt starts fresh")
        return {}
    try:
        return json.loads(row[0]) if row else {}
    except ValueError:
        return {}


def save_notebook(agent: str, root: str, book: dict) -> None:
    con = _nb_db()
    con.execute("INSERT OR REPLACE INTO notebooks VALUES(?,?,?,?)",
                (agent, root, time.time(), json.dumps(book, default=str)[:60000]))
    con.commit()
    con.close()


def drop_notebook(agent: str, root: str) -> None:
    con = _nb_db()
    con.execute("DELETE FROM notebooks WHERE agent=? AND root=?", (agent, root))
    con.commit()
    con.close()


def save_diagnosis(agent: str, fault_id: str, root: str, occurrence: str, status: str, cause: str,
                   record: dict) -> None:
    con = _diag_db()
    con.execute("INSERT OR REPLACE INTO diagnoses VALUES(?,?,?,?,?,?,?,?)",
                (int(time.time()), agent, fault_id or "", root, occurrence, status, (cause or "")[:600],
                 _fit_json([record], 12000)))
    con.commit(); con.close()


def diagnosis_of(occurrence: str) -> dict | None:
    """The finished investigation of this occurrence, as stored: {ts, status, cause, record} (None if none)."""
    con = _diag_db()
    row = con.execute("SELECT ts, status, cause, record FROM diagnoses WHERE occurrence=? ORDER BY ts DESC LIMIT 1",
                      (occurrence,)).fetchone()
    con.close()
    if not row:
        return None
    try:
        rec = (json.loads(row[3]) or [{}])[0]
    except Exception:  # noqa: BLE001
        rec = {}
    return {"ts": float(row[0]), "status": row[1], "cause": row[2], "record": rec}


def diagnosed(occurrence: str, verifier: str) -> bool:
    """This occurrence was already investigated to the end under this evidence standard."""
    con = _diag_db()
    row = con.execute("SELECT record FROM diagnoses WHERE occurrence=?", (occurrence,)).fetchone()
    con.close()
    try:
        return bool(row) and (json.loads(row[0]) or [{}])[0].get("verifier") == verifier
    except Exception:  # noqa: BLE001
        return False


def past_diagnoses(agent: str, root: str, limit: int = 3, verifier: str | None = None) -> list[dict]:
    """Earlier FINISHED investigations of the same root fact by this agent, newest first — only those proven
    under the given verifier standard (older, weaker proofs are not evidence for a new one)."""
    con = _diag_db()
    rows = con.execute("SELECT ts, occurrence, status, cause, record FROM diagnoses WHERE agent=? AND root=? "
                       "ORDER BY ts DESC LIMIT ?", (agent, root, limit * 5)).fetchall()
    con.close()
    out, since = [], _deployed_since()
    for ts, occ, status, cause, rec in rows:
        try:
            r = (json.loads(rec) or [{}])[0]
        except Exception:  # noqa: BLE001
            r = {}
        if verifier and r.get("verifier") != verifier:
            continue
        out.append({"at": time.strftime("%Y-%m-%d %H:%M", time.gmtime(ts)), "occurrence": occ, "status": status,
                    "cause": cause, "proof": r.get("proof", [])[:6], "checks": r.get("checks_brief", [])[:6],
                    "reviewed": r.get("reviewed"), **({"before_last_deploy": True} if ts < since else {})})
    return out[:limit]
