# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
cases.py — addition #5: every incident that closes is kept as a CASE that can be replayed.

A case is the picture the master had while the problem was still failing (every agent's facts, the last judge cycle
before it cleared), what causality made of that picture then (the roots and what each explains), and how it ended (the
incident's timeline: detected, diagnosed, the fix that ran, verified). tests/test_replay_cases.py feeds each case's
facts back through causality.analyze — the same input must still give the same roots, so a code change that would
have misread a real outage fails a test instead of the next outage (the lessons of 10-30 — a blind fixer, a stale pin
— become tests, not notes).

Nothing here acts on the network: a snapshot is kept in memory while an incident is open (one per judge cycle, shared
by every open incident), written to disk only when the incident closes. Off: TOSSIANAF_CASES=off.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time

ENABLED = os.getenv("TOSSIANAF_CASES", "on").lower() in ("on", "1", "true", "yes")
KEEP = int(os.getenv("TOSSIANAF_CASES_KEEP", "100"))
TEXT_MAX = 400                 # every text in a case is capped: facts carry log lines and command output
NOISE = ("restart:", "rollouts:", "log:", "log-anomaly:", "kpi:")   # roots no lesson comes from (incidents.NOISE)
# a key / token after its name; an HTTP header's scheme word (Bearer, Basic) is skipped, so the secret after it is masked
_SECRET = re.compile(r"(?i)\b(k|ki|opc|op|key|token|password|passwd|secret|authorization)(\"?\s*[:=]\s*\"?)"
                     r"(?:(?:bearer|basic|token)\s+)?[^\s\",}]+")
PERSIST_S = int(os.getenv("TOSSIANAF_CASES_PERSIST_S", "300"))   # an open root's picture is also written this often
_LOCK = threading.Lock()
_SNAP: dict[str, dict] = {}    # root -> the last picture while it failed: {"at": t, "facts": [...]}
_PERSISTED: dict[str, float] = {}   # root -> when its picture was last written to disk (a restart of the master
                                    # would lose the one in memory: live 2026-10-31, a 2-day incident left no case)


def _dir() -> str:
    from TossiANAF_core import config
    return os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", "cases")


def _scrub(v):
    """A copy safe to keep and share: texts capped, anything that looks like a key or token masked."""
    if isinstance(v, dict):
        return {k: _scrub(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_scrub(x) for x in v]
    if isinstance(v, str):
        return _SECRET.sub(lambda m: f"{m.group(1)}{m.group(2)}***", v[:TEXT_MAX])
    return v


def seen(open_roots: list[str], merged: dict, now: float | None = None) -> None:
    """Each judge cycle: the picture now, for every root still failing — ONE copy shared by all of them."""
    if not ENABLED or not open_roots:
        return
    try:                          # a shallow copy now (each cycle rebuilds the facts); scrubbed once, when it is written
        snap = {"at": now or time.time(), "facts": [dict(f) for f in merged.values() if isinstance(f, dict)]}
        with _LOCK:
            for r in open_roots:
                _SNAP[r] = snap
        due = [r for r in open_roots if snap["at"] - _PERSISTED.get(r, 0.0) >= PERSIST_S]
        if due:                   # and on disk, every PERSIST_S per root: it outlives a restart of the master
            disk = {"at": snap["at"], "facts": _scrub(snap["facts"])}
            os.makedirs(os.path.join(_dir(), ".open"), exist_ok=True)
            for r in due:
                tmp = _open_path(r) + ".tmp"
                with open(tmp, "w") as fh:
                    json.dump({"root": r, **disk}, fh, default=str)
                os.replace(tmp, _open_path(r))
                _PERSISTED[r] = snap["at"]
    except Exception:  # noqa: BLE001 — a case is a help; the judge cycle never waits on it
        pass


def _open_path(root: str) -> str:
    import hashlib
    return os.path.join(_dir(), ".open", hashlib.sha1(root.encode()).hexdigest()[:16] + ".json")


def _take_open(root: str) -> dict | None:
    """The picture written to disk while `root` failed (removed: the incident is closing)."""
    _PERSISTED.pop(root, None)
    try:
        with open(_open_path(root)) as fh:
            d = json.load(fh)
        os.remove(_open_path(root))
        return d if d.get("root") == root else None
    except (OSError, ValueError):
        return None


def _expected(facts: list[dict], at: float, root: str) -> dict:
    """What causality makes of the picture: is the incident's root a root, and what does it explain."""
    from TossiANAF_core import causality
    ca = causality.analyze([dict(f) for f in facts], now=at)
    roots = [r["fact"]["id"] for r in ca.get("roots") or []]
    return {"roots": roots, "root_is_root": root in roots,
            "explains": sorted(next((r.get("explains") or [] for r in ca.get("roots") or []
                                     if r["fact"]["id"] == root), [])),
            "explained_by": sorted((ca.get("explained") or {}).get(root) or [])}


def closed(inc: dict) -> str | None:
    """The incident just closed: write its case (-> the file's name), None when there is nothing to keep."""
    root = str(inc.get("root") or "")
    with _LOCK:
        snap = _SNAP.pop(root, None)
    disk = _take_open(root)                       # always taken: nothing is left behind for a closed incident
    snap = snap or disk                           # the master restarted while it was open: the copy on disk
    if not ENABLED or not snap or root.startswith(NOISE):
        return None
    try:
        snap = {"at": snap["at"], "facts": _scrub(snap["facts"])}
        case = {"id": inc.get("id"), "root": root, "owner": inc.get("owner"), "agent": inc.get("agent"),
                "opened": inc.get("opened"), "closed": inc.get("closed"),
                "took_s": round(float(inc.get("closed") or 0) - float(inc.get("opened") or 0), 1),
                "services": inc.get("services") or [], "consequence_of": inc.get("consequence_of") or [],
                "symptoms": inc.get("symptoms") or [], "snapshot_at": snap["at"],
                "timeline": _scrub([{k: e.get(k) for k in ("ts", "kind", "agent", "detail")}
                                    for e in inc.get("events") or []]),
                "expected": _expected(snap["facts"], snap["at"], root), "facts": snap["facts"]}
        os.makedirs(_dir(), exist_ok=True)
        name = f"{inc.get('id')}-{int(float(inc.get('closed') or time.time()))}.json"
        tmp = os.path.join(_dir(), f".{name}.tmp")
        with open(tmp, "w") as fh:
            json.dump(case, fh, indent=1, default=str)
        os.replace(tmp, os.path.join(_dir(), name))
        _prune()
        return name
    except Exception:  # noqa: BLE001
        return None


def _prune() -> None:
    files = sorted((f for f in os.listdir(_dir()) if f.endswith(".json")),
                   key=lambda f: os.path.getmtime(os.path.join(_dir(), f)))
    for f in files[:-KEEP] if KEEP > 0 else []:
        os.remove(os.path.join(_dir(), f))
    od = os.path.join(_dir(), ".open")             # a picture whose incident went without closing here: a week at most
    for f in os.listdir(od) if os.path.isdir(od) else []:
        if time.time() - os.path.getmtime(os.path.join(od, f)) > 7 * 86400:
            os.remove(os.path.join(od, f))


# --- #5 C: the reflection — one background model call per closed case: what went wrong, which check was missing ------
REFLECT = os.getenv("TOSSIANAF_CASE_REFLECT", "on").lower() in ("on", "1", "true", "yes")
REFLECT_PER_HOUR = int(os.getenv("TOSSIANAF_CASE_REFLECT_PER_HOUR", "4"))
RETRY_S = 3600                 # a case whose reflection failed waits this long (an unreachable model is not hammered)
RESCAN_S = 600                 # with nothing new in the folder, the cases are looked through at most this often
_REFLECT = {"busy": False, "times": []}
SYSTEM = ("You review how an autonomous 5G network's agents handled one incident that is now over. Be short and "
          "concrete; name checks, facts and steps by the ids given. Answer with ONE JSON object and nothing else.")


def _prompt(c: dict) -> str:
    failing = [{"id": f.get("id"), "owner": f.get("owner"), "evidence": str(f.get("evidence") or "")[:240]}
               for f in c.get("facts") or [] if f.get("status") == "fail"][:25]
    steps = [f"+{round(float(e.get('ts') or 0) - float(c.get('opened') or 0))}s {e.get('kind')} ({e.get('agent')}): "
             f"{str(e.get('detail') or '')[:200]}" for e in c.get("timeline") or []]
    return (f"INCIDENT {c.get('id')}: root {c.get('root')}, open {c.get('took_s')} s, services broken: "
            f"{c.get('services') or 'none'}.\nWHAT CAUSALITY SAID THEN: {json.dumps(c.get('expected'))}\n"
            f"WHAT WAS FAILING:\n{_data(json.dumps(failing))}\nWHAT HAPPENED, IN ORDER:\n{_data(chr(10).join(steps))}\n"
            "Answer: {\"went_wrong\": \"the cause, in one sentence\", \"missing_check\": \"a check that would have "
            "found it sooner, or 'none'\", \"slowest_step\": \"the step that took longest and why\", \"lesson\": \"one "
            "sentence the agents should keep\", \"root_right\": true or false (was the root above the real cause?)}")


def _data(text: str) -> str:
    from TossiANAF_core import prompts
    return prompts.data(text)


def _parse(txt: str) -> dict | None:
    m = re.search(r"\{.*\}", txt or "", re.S)
    try:
        d = json.loads(m.group(0)) if m else None
    except ValueError:
        return None
    keys = ("went_wrong", "missing_check", "slowest_step", "lesson", "root_right")
    return {k: (d.get(k) if k == "root_right" else str(d.get(k) or "")[:300]) for k in keys} if isinstance(d, dict) \
        else None


def _next_unreflected(now: float) -> str | None:
    for c in listing():
        if c.get("reflection"):
            continue
        full = get(c["file"]) or {}
        if now - float(full.get("reflection_tried") or 0) >= RETRY_S:
            return c["file"]
    return None


def maybe_reflect(open_incidents: int, now: float | None = None, wait: bool = False) -> bool:
    """Each judge cycle: start ONE reflection in the background when nothing is open, the model is reachable and this
    hour's budget allows it. -> True when one was started."""
    from TossiANAF_core import config
    now = now or time.time()
    if not (ENABLED and REFLECT and config.llm_enabled()) or open_incidents or _REFLECT["busy"]:
        return False
    _REFLECT["times"] = [t for t in _REFLECT["times"] if now - t < 3600]
    if len(_REFLECT["times"]) >= REFLECT_PER_HOUR or not config.llm_available()[0]:
        return False
    try:                          # the case files are read only when the folder changed, or every RESCAN_S
        stamp = os.stat(_dir()).st_mtime
    except OSError:
        return False
    if stamp == _REFLECT.get("stamp") and now - _REFLECT.get("scan_at", 0.0) < RESCAN_S:
        return False
    _REFLECT.update(stamp=stamp, scan_at=now)
    name = _next_unreflected(now)
    if not name:
        return False
    _REFLECT["busy"] = True
    _REFLECT["times"].append(now)
    t = threading.Thread(target=_reflect, args=(name,), daemon=True, name="case-reflect")
    t.start()
    if wait:
        t.join()
    return True


def _reflect(name: str) -> None:
    """One reflection, in the background lane (no lane set = background: it gives way to every real fault)."""
    from TossiANAF_core import config
    try:
        c = get(name)
        if not c:
            return
        c["reflection_tried"] = time.time()
        try:
            out = _parse(config.chat(config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY, _prompt(c), timeout=120,
                                     system=SYSTEM + " " + _data_rule(), purpose="case-reflect"))
        except Exception as e:  # noqa: BLE001
            out, c["reflection_error"] = None, str(e)[:200]
        if out:
            c["reflection"] = {**out, "at": time.time(), "model": config.LLM_MODEL}
            c.pop("reflection_error", None)
            config.log("CASES", f"{c.get('id')} {c.get('root')}: reflected — {out['lesson'][:160]}")
        _write(name, c)
        # its own write: the folder's mtime may not move within one timestamp tick, so the next look reads it anyway
        _REFLECT.pop("stamp", None)
    finally:
        _REFLECT["busy"] = False


def _data_rule() -> str:
    from TossiANAF_core import prompts
    return prompts.DATA_RULE


def _write(name: str, c: dict) -> None:
    tmp = os.path.join(_dir(), f".{name}.tmp")
    with open(tmp, "w") as fh:
        json.dump(c, fh, indent=1, default=str)
    os.replace(tmp, os.path.join(_dir(), name))


def listing() -> list[dict]:
    """Every kept case, newest first: what it was, how long it took (never its facts — see get())."""
    out = []
    try:
        names = [f for f in os.listdir(_dir()) if f.endswith(".json")]
    except OSError:
        return []
    for f in names:
        try:
            with open(os.path.join(_dir(), f)) as fh:
                c = json.load(fh)
        except (OSError, ValueError):
            continue
        out.append({"file": f, "id": c.get("id"), "root": c.get("root"), "agent": c.get("agent"),
                    "closed": c.get("closed"), "took_s": c.get("took_s"), "services": c.get("services"),
                    "root_is_root": (c.get("expected") or {}).get("root_is_root"),
                    "reflection": bool(c.get("reflection"))})
    return sorted(out, key=lambda c: float(c.get("closed") or 0), reverse=True)


def get(name: str) -> dict | None:
    """One case in full, by its file name (nothing outside the cases folder can be named)."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+\.json", name or "") or name.startswith("."):
        return None
    try:
        with open(os.path.join(_dir(), name)) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None
