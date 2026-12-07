# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
copilot.py — the NMS copilot ("Ask TOSSI", the panel on every NMS page), run here by the master (operator 2026-12-06:
"the copilot hands off to TOSSI Agents; it auto-fixes safe steps").

A TURN is one operator message. It runs in a thread; the NMS follows it step by step and can stop it:

  start(body)        -> {ok, turn}: body = {message, history, page: {path, title, text}, session, user: {name, admin},
                        auto, nms_actions: [{name, about}], nms_guide}
  view(turn)         -> the turn so far: its steps (what was read, what ran by itself), then the answer and proposals
  stop(turn)         -> the turn ends after the step in progress
  apply(body)        -> one proposal the operator confirmed: {session, proposal}

Each round the model sees the page the operator is on (its visible text), the conversation, what it has read so far,
and the TOOLS: the skills the deploy agents on the servers introduced (domain_agents: the core, RAN, SMO and Near-RT RIC
deploy agents), and this master's own views (incidents, services, facts, repairs waiting, changes). It answers with ONE
JSON object: what to read next, what to fix, what to say.

  * A read (a GET skill, a view of this master) runs at once.
  * A fix runs BY ITSELF only when it is a retry of a deploy that the deploy agent's own status, read just before, says
    has failed (RETRY below), for an admin who left "fix safe steps" on, once per conversation for the same thing, at
    most MAX_AUTO per turn. TOSSIANAF_COPILOT_AUTO=off turns that off for the whole site.
  * Every other fix is a PROPOSAL: shown in the NMS, run only when an admin confirms it (apply). A proposal the NMS
    runs itself (its own actions: a slice's bitrate, an NF image ...) is marked runner "nms" and never runs here.

Nothing here keeps a token or a key: the deploy agents' calls go through domain_agents.resolve, with their own tokens.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid

ROUNDS = int(os.getenv("TOSSIANAF_COPILOT_ROUNDS", "6"))
READS_PER_ROUND = int(os.getenv("TOSSIANAF_COPILOT_READS", "4"))
MAX_AUTO = int(os.getenv("TOSSIANAF_COPILOT_MAX_AUTO", "2"))
AUTO_ON = os.getenv("TOSSIANAF_COPILOT_AUTO", "on").lower() in ("on", "1", "true", "yes")
MODEL_TIMEOUT_S = int(os.getenv("TOSSIANAF_COPILOT_MODEL_TIMEOUT_S", "90"))
SESSION_KEEP_S = int(os.getenv("TOSSIANAF_COPILOT_SESSION_S", "7200"))
PROPOSAL_KEEP_S = int(os.getenv("TOSSIANAF_COPILOT_PROPOSAL_S", "1800"))
TURN_KEEP_S = 1800
PAGE_CHARS = 9000
OBS_CHARS = 3500                 # one read's result, as the model sees it
HISTORY_TURNS = 10
TURN_CHARS = 2500

_LOCK = threading.Lock()
_TURNS: dict[str, dict] = {}
_SESSIONS: dict[str, dict] = {}

SYSTEM = """You are the TOSSI copilot, inside the TOSSI NMS (the console of a TOSSI 5G network: TOSSI Core, TOSSI RAN, SMO,
Near-RT RIC, and TOSSI Agents that watch and repair it). The operator asks from the NMS page they are on: PAGE is its
visible text, so "this", "it" and "here" mean what that page shows.

Work like an engineer on call: find out first, then act. Read what you need with the READ tools (they are safe and run
at once), find the cause, then fix it with the FIX tools. Never guess a value you could read. Never invent a tool, a
stack, a server or an id: use only what the tools and the page show.

When a deploy failed (TOSSI Core, a RAN stack, the SMO, the Near-RT RIC): read its status and its last lines first, say
in one sentence why it failed, then fix it. A retry of a failed deploy is the usual first fix; when the cause is
something a retry cannot change (a wrong setting, a server that is down, a missing image), say what must change and
propose that instead.

Answer with ONE JSON object only, nothing before or after it:
{"say": "<what you tell the operator now; empty while you are still reading>",
 "read": [{"tool": "<a READ tool id>", "args": {...}}],
 "fix": [{"tool": "<a FIX tool id>", "args": {...}, "why": "<one short sentence>"}],
 "done": true | false}

- Put reads in "read" while you still need facts ("done": false). You get their results in the next round.
- Put a fix in "fix" when you know what to do. Some fixes run by themselves (a retry of a deploy that has failed); the
  others are shown to the operator, who confirms them. Either way, say in "say" what you did or propose and why.
- "done": true when you have answered. A question is answered from what you read; keep it short: a sentence for a
  simple question, a few lines or a short list for more. Plain words; never JSON field names or paths.
- If nothing can be read (an agent does not answer), say so and where in the NMS to look."""


# ---- the tools ------------------------------------------------------------------------------------------------------

def _views() -> list[dict]:
    """This master's own views (reads) and decisions (fixes)."""
    return [
        {"id": "agents.incidents", "kind": "read", "about": "Open and recent incidents: what broke, where, its status and the "
         "repair so far"},
        {"id": "agents.services", "kind": "read", "about": "Each service's end-to-end health now (the master's verdict) and "
         "which agents are reporting"},
        {"id": "agents.facts", "kind": "read", "about": "The latest facts one agent published (args: agent, e.g. "
         "tossicore-cp-agent, infra-agent, ran-layers-agent); without agent: which agents publish"},
        {"id": "agents.repairs-waiting", "kind": "read", "about": "Repairs the agents proposed that wait for an operator "
         "(each with its approval_id)"},
        {"id": "agents.changes", "kind": "read", "about": "Recent change records: what was changed, by whom, and their state"},
        {"id": "agents.deploy-agents", "kind": "read", "about": "The deploy agents on the servers: which answer, their "
         "server and domain"},
        {"id": "agents.approve-repair", "kind": "fix", "about": "Approve and run one repair that waits for an operator "
         "(args: approval_id from agents.repairs-waiting)"},
        {"id": "agents.reject-repair", "kind": "fix", "about": "Reject one repair that waits for an operator (args: "
         "approval_id, reason)"},
    ]


def tools(nms_actions: list | None = None) -> list[dict]:
    """Every tool of this turn: id, kind (read | fix), runner (agents | nms), about, domain."""
    from master_agent import domain_agents
    out = [{**t, "runner": "agents", "domain": "agents"} for t in _views()]
    for a in domain_agents.listing():
        if not a.get("live"):
            continue
        for s in a.get("skills") or []:
            if not s.get("call"):
                continue
            about = s.get("description") or s.get("name") or s["id"]
            params = s.get("params") or {}
            if params:
                about += " | args: " + ", ".join(
                    f"{k}{'' if p.get('required') else ' (optional)'}"
                    + (f" one of {', '.join(p['values'][:15])}" if p.get("values") else "") for k, p in params.items())
            if "{target}" not in s["call"]["path"] and s["call"]["method"] == "GET":
                about += " | args: target (optional: the server's name)"
            out.append({"id": f"{a['name']}.{s['id']}", "kind": "read" if s["call"]["method"] == "GET" else "fix",
                        "runner": "agents", "domain": a["domain"],
                        "about": f"{about} ({a['domain']}, on {a.get('server') or 'its server'})"[:600]})
    for x in nms_actions or []:
        name = str((x or {}).get("name") or "")
        if re.fullmatch(r"[a-z0-9_]{2,40}", name):
            out.append({"id": f"nms.{name}", "kind": "fix", "runner": "nms", "domain": "nms",
                        "about": str(x.get("about") or "")[:400]})
    return out


def _clip(v, n: int = OBS_CHARS) -> str:
    """A result as the model reads it: log lines kept from the end (the failure is there), the rest cut at n."""
    if isinstance(v, dict) and isinstance(v.get("lines"), list):
        v = {**v, "lines": v["lines"][-40:]}
    s = v if isinstance(v, str) else json.dumps(v, default=str)
    return s if len(s) <= n else s[: n - 40] + " ... (cut)"


def _read_view(tid: str, args: dict):
    from master_agent import change_records, incidents, status_api, domain_agents
    if tid == "agents.incidents":
        snap = incidents.snapshot()
        keep = ("id", "root", "status", "agent", "opened", "closed", "summary", "where", "cause")
        return {"incidents": [{k: i.get(k) for k in keep if i.get(k) is not None} for i in snap["incidents"][:15]],
                "repair_lease": snap.get("lease")}
    if tid == "agents.services":
        v = status_api.verdict()
        return {"services": v.get("services") or {}, "agents": v.get("agents") or {}}
    if tid == "agents.facts":
        facts = status_api.facts_store()
        agent = str(args.get("agent") or "")
        if agent:
            return facts.get(agent) or {"note": f"no facts from {agent}; agents that publish: {', '.join(sorted(facts))}"}
        return {"agents": sorted(facts)}
    if tid == "agents.repairs-waiting":
        status_api._expire_approvals()
        keep = ("id", "agent", "action", "args", "detail", "reason", "fault_id", "expires_at")
        return {"waiting": [{k: e.get(k) for k in keep if e.get(k) is not None} for e in list(status_api._approvals)[:15]]}
    if tid == "agents.changes":
        return change_records.snapshot(limit=15)
    if tid == "agents.deploy-agents":
        return {"agents": [{k: a.get(k) for k in ("name", "domain", "server", "live", "seen_s")} for a in domain_agents.listing()]}
    raise KeyError(tid)


def _run_view_fix(tid: str, args: dict, by: str) -> dict:
    from master_agent import status_api
    aid = str(args.get("approval_id") or "")
    e = status_api._find_approval(aid)
    if tid == "agents.reject-repair":
        return status_api._reject({"approval_id": aid, "reason": args.get("reason") or "rejected from the copilot"}, by)
    if e is None:
        return {"ok": False, "error": "no repair waits with that id (already decided or expired)"}
    return status_api._execute_change({"agent": e.get("agent"), "action": e.get("action"), "args": e.get("args") or {},
                                       "request": e.get("request") or e.get("detail") or "", "approval_id": aid, "_by": by})


def _call(tid: str, args: dict, by: str = "operator"):
    """Run one tool (a read, or a fix the operator approved or that is a safe retry). -> its result."""
    from master_agent import domain_agents
    from TossiANAF_core import config
    if tid.startswith("agents."):
        if tid in ("agents.approve-repair", "agents.reject-repair"):
            return _run_view_fix(tid, args, by)
        return _read_view(tid, args)
    run = domain_agents.resolve(tid)
    if run is None:
        raise KeyError(f"{tid} is not a skill of a deploy agent that answers now")
    with config.approval(config.OPERATOR_TOKEN):      # the operator's own turn: a fix here is one they confirmed / allowed
        return run(dict(args))


# ---- the safe fixes: a retry of a deploy that has failed ---------------------------------------------------------------

def _phase_failed(st: dict, _args: dict) -> bool:
    return isinstance(st, dict) and st.get("phase") in ("failing", "partial") and not st.get("deploying")


def _stack_failed(st, args: dict) -> bool:
    stack = str(args.get("stack") or "")
    rows = st if isinstance(st, list) else (st.get("stacks") or st.get("running") or st.get("items") or []) if isinstance(st, dict) else []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and stack and (r.get("name") == stack or r.get("stack") == stack):
            return r.get("state") == "failed"
    return False


def _core_failed(st: dict, _args: dict) -> bool:
    last = (st or {}).get("last") or {}
    return isinstance(st, dict) and not st.get("running") and last.get("ok") is False and last.get("action") in (None, "deploy")


# (domain, skill) -> (the status skill read just before, its args from the fix's args, "has it failed?")
RETRY = {
    ("core", "retry"): ("status", lambda a: {k: a[k] for k in ("target",) if a.get(k)}, _core_failed),
    ("ran", "deploy"): ("running", lambda a: {}, _stack_failed),
    ("smo", "deploy"): ("status", lambda a: {}, _phase_failed),
    ("ric", "deploy"): ("status", lambda a: {}, _phase_failed),
}


def _retry_rule(tool: dict):
    name, _, skill = tool["id"].partition(".")
    return RETRY.get((tool.get("domain"), skill)), name


def _auto_ok(tool: dict, args: dict, sess: dict, turn: dict) -> tuple[bool, str]:
    """May this fix run by itself now? -> (yes, why not)."""
    if not AUTO_ON:
        return False, "automatic fixes are off on this site"
    if not turn["auto"]:
        return False, "automatic fixes are off in this conversation"
    if not turn["admin"]:
        return False, "only an admin's conversation fixes by itself"
    rule, agent = _retry_rule(tool)
    if not rule:
        return False, ""
    key = tool["id"] + json.dumps(args, sort_keys=True)
    if key in sess["auto_done"]:
        return False, "it was already retried once in this conversation"
    if turn["auto_count"] >= MAX_AUTO:
        return False, f"{MAX_AUTO} automatic fixes already ran in this turn"
    status_skill, status_args, failed = rule
    try:
        st = _call(f"{agent}.{status_skill}", status_args(args))
    except Exception as e:  # noqa: BLE001 - status unreadable: not safe to retry blind
        return False, f"its status could not be read ({str(e)[:80]})"
    res = st.get("result") if isinstance(st, dict) and "result" in st else st
    if not failed(res, args):
        return False, "its status does not show a failed deploy"
    return True, ""


# ---- one turn ---------------------------------------------------------------------------------------------------------

def _prompt(turn: dict, catalog: list[dict], observations: list[dict], rnd: int) -> str:
    page = turn["page"]
    reads = [t for t in catalog if t["kind"] == "read"]
    fixes = [t for t in catalog if t["kind"] == "fix"]
    parts = [f"PAGE {page.get('title') or ''} ({page.get('path') or '?'}):\n{page.get('text') or '(no text)'}"]
    if turn.get("nms_guide"):
        parts.append("THE NMS (where things are):\n" + turn["nms_guide"][:3000])
    parts.append("READ tools:\n" + "\n".join(f"- {t['id']}: {t['about']}" for t in reads))
    parts.append("FIX tools:\n" + ("\n".join(f"- {t['id']}: {t['about']}" for t in fixes) or "(none answer now)"))
    if observations:
        parts.append("WHAT YOU READ AND DID SO FAR:\n" + "\n".join(
            f"- {o['tool']} {json.dumps(o.get('args') or {})}: {o['text']}" for o in observations))
    parts.append(f"OPERATOR ({turn['user'] or 'operator'}{', admin' if turn['admin'] else ''}): {turn['message']}")
    if rnd >= ROUNDS - 1:
        parts.append("This is your last round: answer now with what you have (\"done\": true).")
    return "\n\n".join(parts)


def _ask_model(prompt: str, history: list[dict]) -> str:
    from TossiANAF_core import config
    if not config.LLM_BASE_URL:
        raise RuntimeError("no model is set for TOSSI Agents (System > AI model in the NMS)")
    convo = "".join(f"{h['role'].upper()}: {h['content']}\n" for h in history)
    text = (f"EARLIER IN THIS CONVERSATION:\n{convo}\n" if convo else "") + prompt
    last = None
    for nudge in ("", "\n\nAnswer with ONE JSON object only, nothing before or after it."):
        with config.operator_lane(True):
            out = config.chat(config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY, text + nudge, MODEL_TIMEOUT_S,
                              system=SYSTEM, purpose="copilot")
        if parse(out) is not None:
            return out
        last = out
    return last or ""


def parse(text: str) -> dict | None:
    """The model's JSON object (a reasoning model's thinking dropped), or None."""
    t = text or ""
    if "</think>" in t:
        t = t.split("</think>", 1)[1]
    i, j = t.find("{"), t.rfind("}")
    if i < 0 or j <= i:
        return None
    try:
        v = json.loads(t[i:j + 1])
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


def _items(v) -> list[dict]:
    return [x for x in (v if isinstance(v, list) else []) if isinstance(x, dict) and isinstance(x.get("tool"), str)]


def _step(turn: dict, **s) -> None:
    with _LOCK:
        turn["steps"].append({"at": time.time(), **s})


def _label(tool: dict | None, tid: str) -> str:
    return (tool or {}).get("about", tid).split(" | ")[0].split(" (")[0][:90] or tid


def _run(turn: dict, ask=None) -> None:
    ask = ask or _ask_model
    sess = _session(turn["session"])
    observations: list[dict] = []
    say = ""
    try:
        for rnd in range(ROUNDS):
            if turn["stop"]:
                say = say or "Stopped."
                break
            catalog = tools(turn["nms_actions"])
            by_id = {t["id"]: t for t in catalog}
            reply = parse(ask(_prompt(turn, catalog, observations, rnd), turn["history"]))
            if reply is None:
                say = "The model did not give an answer that could be read. Ask again, or say it differently."
                break
            say = str(reply.get("say") or "").strip() or say
            reads = _items(reply.get("read"))[:READS_PER_ROUND]
            for r in reads:
                t = by_id.get(r["tool"])
                args = r.get("args") if isinstance(r.get("args"), dict) else {}
                if not t or t["kind"] != "read":
                    observations.append({"tool": r["tool"], "args": args, "text": "not a READ tool: use only the listed ones"})
                    continue
                _step(turn, kind="read", tool=t["id"], label=_label(t, t["id"]), state="running")
                try:
                    res = _call(t["id"], args)
                    text, ok = _clip(res.get("result") if isinstance(res, dict) and "result" in res else res), True
                except Exception as e:  # noqa: BLE001 - what failed is itself a finding
                    text, ok = f"could not be read: {str(e)[:200]}", False
                observations.append({"tool": t["id"], "args": args, "text": text})
                with _LOCK:
                    turn["steps"][-1].update(state="ok" if ok else "failed", note="" if ok else text[:160])
            ran = False
            for f in _items(reply.get("fix"))[:4]:
                t = by_id.get(f["tool"])
                args = f.get("args") if isinstance(f.get("args"), dict) else {}
                why = str(f.get("why") or "")[:240]
                if not t or t["kind"] != "fix":
                    observations.append({"tool": f["tool"], "args": args, "text": "not a FIX tool: use only the listed ones"})
                    continue
                if t["runner"] == "agents":
                    yes, why_not = _auto_ok(t, args, sess, turn)
                    if yes:
                        _step(turn, kind="auto", tool=t["id"], label=_label(t, t["id"]), why=why, state="running")
                        try:
                            res = _call(t["id"], args, turn["user"] or "operator")
                            ok = not (isinstance(res, dict) and res.get("ok") is False)
                            text = _clip(res.get("result") if isinstance(res, dict) and "result" in res else res, 600)
                        except Exception as e:  # noqa: BLE001
                            ok, text = False, str(e)[:200]
                        with _LOCK:
                            sess["auto_done"].add(t["id"] + json.dumps(args, sort_keys=True))
                            turn["auto_count"] += 1
                            turn["steps"][-1].update(state="ok" if ok else "failed", note=text[:200])
                        observations.append({"tool": t["id"], "args": args,
                                             "text": f"RAN BY ITSELF ({'started' if ok else 'failed'}): {text}"})
                        ran = True
                        continue
                    note = why_not
                else:
                    note = ""
                pid = _propose(sess, t, args, why)
                observations.append({"tool": t["id"], "args": args, "text": "PROPOSED to the operator (not run)"
                                     + (f": {note}" if note else "")})
                with _LOCK:
                    turn["proposals"].append({"id": pid, "tool": t["id"], "runner": t["runner"], "args": args,
                                              "label": _label(t, t["id"]), "why": why, "note": note})
            if reply.get("done") is True and not reads and not ran:
                break
            if not reads and not ran and not _items(reply.get("fix")):
                break                                        # nothing more to do or read: the answer stands
        with _LOCK:
            turn["answer"] = say or "I could not find an answer to that."
            turn["state"] = "done"
    except Exception as e:  # noqa: BLE001 - the NMS shows why, never a stack trace
        with _LOCK:
            turn["answer"] = say
            turn["error"] = str(e)[:300]
            turn["state"] = "failed"
    finally:
        turn["ended"] = time.time()


def _session(sid: str) -> dict:
    with _LOCK:
        now = time.time()
        for k in [k for k, s in _SESSIONS.items() if now - s["at"] > SESSION_KEEP_S]:
            del _SESSIONS[k]
        s = _SESSIONS.setdefault(sid, {"auto_done": set(), "proposals": {}, "at": now})
        s["at"] = now
        return s


def _propose(sess: dict, tool: dict, args: dict, why: str) -> str:
    pid = uuid.uuid4().hex[:12]
    with _LOCK:
        now = time.time()
        for k in [k for k, p in sess["proposals"].items() if now - p["at"] > PROPOSAL_KEEP_S]:
            del sess["proposals"][k]
        sess["proposals"][pid] = {"tool": tool["id"], "runner": tool["runner"], "args": args, "why": why, "at": now}
    return pid


def _clean_history(h) -> list[dict]:
    out = []
    for x in (h if isinstance(h, list) else [])[-HISTORY_TURNS:]:
        if isinstance(x, dict) and x.get("role") in ("user", "assistant") and str(x.get("content") or "").strip():
            out.append({"role": x["role"], "content": str(x["content"])[:TURN_CHARS]})
    return out


def start(body: dict, ask=None, background: bool = True) -> dict:
    msg = str(body.get("message") or "").strip()
    if not msg:
        return {"ok": False, "error": "an empty message"}
    sid = str(body.get("session") or "")
    if not re.fullmatch(r"[A-Za-z0-9-]{8,64}", sid):
        sid = uuid.uuid4().hex
    page = body.get("page") if isinstance(body.get("page"), dict) else {}
    user = body.get("user") if isinstance(body.get("user"), dict) else {}
    acts = body.get("nms_actions") if isinstance(body.get("nms_actions"), list) else []
    turn = {"id": uuid.uuid4().hex, "session": sid, "message": msg[:4000], "history": _clean_history(body.get("history")),
            "page": {"path": str(page.get("path") or "")[:200], "title": str(page.get("title") or "")[:200],
                     "text": str(page.get("text") or "")[:PAGE_CHARS]},
            "user": str(user.get("name") or body.get("_by") or "")[:80], "admin": bool(user.get("admin")),
            "auto": bool(body.get("auto", True)), "nms_actions": acts[:40],
            "nms_guide": str(body.get("nms_guide") or "")[:4000],
            "steps": [], "proposals": [], "answer": "", "state": "running", "stop": False, "auto_count": 0,
            "started": time.time(), "ended": None}
    with _LOCK:
        now = time.time()
        for k in [k for k, t in _TURNS.items() if t["ended"] and now - t["ended"] > TURN_KEEP_S]:
            del _TURNS[k]
        _TURNS[turn["id"]] = turn
    try:
        from master_agent.status_api import record_activity
        record_activity("copilot", turn["user"] or "operator", f"asked: {msg[:140]}")
    except Exception:  # noqa: BLE001 - the feed never stops a turn
        pass
    if background:
        threading.Thread(target=_run, args=(turn, ask), name="copilot", daemon=True).start()
    else:
        _run(turn, ask)
    return {"ok": True, "turn": turn["id"], "session": sid}


def view(tid: str) -> dict | None:
    with _LOCK:
        t = _TURNS.get(tid)
        if not t:
            return None
        return {"ok": True, "turn": t["id"], "session": t["session"], "state": t["state"],
                "steps": [dict(s) for s in t["steps"]], "answer": t["answer"], "error": t.get("error"),
                "proposals": [dict(p) for p in t["proposals"]], "auto_fixes": AUTO_ON,
                "took_s": round((t["ended"] or time.time()) - t["started"], 1)}


def stop(tid: str) -> dict:
    with _LOCK:
        t = _TURNS.get(tid)
        if not t:
            return {"ok": False, "error": "no such turn"}
        t["stop"] = True
    return {"ok": True}


def apply(body: dict) -> dict:
    """One proposal the operator confirmed (an admin: the NMS checks). -> {ok, done | error}"""
    sess = _SESSIONS.get(str(body.get("session") or ""))
    p = (sess or {}).get("proposals", {}).get(str(body.get("proposal") or ""))
    if not p:
        return {"ok": False, "error": "this proposal is no longer open (it expired or ran already): ask again"}
    if p["runner"] != "agents":
        return {"ok": False, "error": "the NMS runs this one itself"}
    by = str(body.get("by_user") or body.get("_by") or "operator")[:80]     # the NMS says which admin confirmed
    with _LOCK:
        del sess["proposals"][str(body["proposal"])]
    try:
        res = _call(p["tool"], p["args"], by)
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)[:300]}
    if isinstance(res, dict) and res.get("ok") is False:
        return {"ok": False, "error": str(res.get("error") or res.get("why") or "it did not go through")[:300]}
    try:
        from master_agent.status_api import record_activity
        record_activity("copilot", by, f"confirmed: {p['tool']} {json.dumps(p['args'])[:120]}")
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True, "done": _clip(res.get("result") if isinstance(res, dict) and "result" in res else res, 1200)}
