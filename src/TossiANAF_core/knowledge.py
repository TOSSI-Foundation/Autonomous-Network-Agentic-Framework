# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
knowledge.py — TossiKB, the knowledge base TossiANAF reasons with about the 5G core and RAN: the 3GPP specifications, how
the core and RAN software implement each message, field and information element ("bindings"), recorded deviations
("quirks"), their source code and their log statements — every result labelled with a URN or a code location.

Where it runs (TOSSIANAF_KB_MODE, set on the NMS Knowledge base page or by ./tossi install):
  off     no knowledge base: TossiANAF works exactly as without it (the default)
  local   a TossiKB on the operator's own network or cluster (TOSSIANAF_KB_URL, TOSSIANAF_KB_TOKEN)
  online  a TossiKB run for the operator, reached over the internet with this site's key (same API)

How TossiANAF uses it (the core and RAN agents and the master), on its own once it is on — nothing to wire per site:
  * diagnosis   — context() fills the doctrine block of the diagnosis prompt (skillrag's seam);
  * perception  — enrich() explains the warning / error log lines of a FAILING core or RAN service (explain_log: which
                  code printed it, the fields and quirks involved) and attaches that as `doctrine`, never as evidence;
  * repair      — the read-only tool "knowledge" lets an investigation ask it (never in the measured fast path);
  * checks      — ungrounded() rejects a KB citation that did not come back from the KB in the same run.

Trust: spec text and code are quoted from source; bindings and quirks are machine-derived and "proposed" until an
engineer reviews them. A KB answer is doctrine to reason WITH — it never proves a cause, never gates or triggers a
repair.

Access: one key per site, kept in the Secret tossi-anaf-kb (never logged, never shown back). No URL or key, a 401, or
the KB down: every call returns {"error": ...} and TossiANAF works exactly as without it.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

MODE = os.getenv("TOSSIANAF_KB_MODE", "off").strip().lower()                # off | local | online
URL = os.getenv("TOSSIANAF_KB_URL", "").strip().rstrip("/")
TOKEN = os.getenv("TOSSIANAF_KB_TOKEN", "").strip()
LOG_MODE = os.getenv("TOSSIANAF_KB_LOG_MODE", "").strip()   # explain_log's RAN mode: OAI_OCUDU | AERIAL_OCUDU | ""
TIMEOUT_S = float(os.getenv("TOSSIANAF_KB_TIMEOUT_S", "8"))
CACHE_S = int(os.getenv("TOSSIANAF_KB_CACHE_S", "1800"))    # a snapshot KB: answers do not change between refreshes
CONTEXT_TOKENS = int(os.getenv("TOSSIANAF_KB_CONTEXT_TOKENS", "2500"))
ENRICH_MAX = int(os.getenv("TOSSIANAF_KB_ENRICH_MAX", "3"))  # log lines explained per perception cycle, at most
MODES = ("off", "local", "online")
# the heading of the KB's block in a prompt: the diagnosis checks the citations of a run whose prompt carries it
LABEL = "TOSSIKB"


_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, object]] = {}
_BREAKER = {"fails": 0, "until": 0.0, "why": ""}
_STATS = {"calls": 0, "errors": 0, "last_error": "", "last_ok": 0.0}


def enabled() -> bool:
    return MODE in ("local", "online") and bool(URL and TOKEN)


def status() -> dict:
    """For the agent card / status API: configured, where it runs, the address, the last outcome (never the key)."""
    return {"configured": enabled(), "mode": MODE if MODE in MODES else "off", "url": URL, "token": bool(TOKEN),
            "log_mode": LOG_MODE,
            "breaker_open_s": max(0, int(_BREAKER["until"] - time.time())), **_STATS}


# ── the REST functions ───────────────────────────────────────────────────────
# what never leaves the site in a question (an online TossiKB is outside the operator's network): subscriber ids (IMSI /
# SUPI: 15 digits) and 32-hex keys (K, OPc). The KB explains formats and messages; it needs neither.
_PRIVATE = ((re.compile(r"(?<![0-9])[0-9]{15}(?![0-9])"), "<imsi>"),
            (re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])"), "<key>"))


def _scrub(v: object) -> object:
    if isinstance(v, str):
        for rx, to in _PRIVATE:
            v = rx.sub(to, v)
        return v
    return [_scrub(x) for x in v] if isinstance(v, list) else v


def _get(path: str, params: dict | None = None) -> object:
    if not enabled():
        return {"error": "TossiKB is off for this site (set it on the NMS Knowledge base page)"}
    now = time.time()
    if now < _BREAKER["until"]:
        return {"error": f"TossiKB unavailable ({_BREAKER['why']}) — not asked again for {int(_BREAKER['until'] - now)}s"}
    q = {k: _scrub(v) for k, v in (params or {}).items() if v not in (None, "", [])}
    key = path + "?" + json.dumps(q, sort_keys=True)
    with _LOCK:
        hit = _CACHE.get(key)
        if hit and now - hit[0] <= CACHE_S:
            return hit[1]
    url = f"{URL}{path}" + (f"?{urllib.parse.urlencode(q, doseq=True)}" if q else "")
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {TOKEN}", "Accept": "application/json"})
    _STATS["calls"] += 1
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            out = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        why = "the TossiKB key was refused (401): set a valid key on the NMS Knowledge base page" if e.code == 401 else f"HTTP {e.code}"
        return _failed(why, long=e.code == 401)
    except Exception as e:  # noqa: BLE001 — unreachable / timeout / not JSON
        return _failed(f"{type(e).__name__}: {str(e)[:80]}")
    _BREAKER.update(fails=0, until=0.0, why="")
    _STATS["last_ok"] = time.time()
    if isinstance(out, dict) and out.get("error"):
        return out                                 # a failed lookup: the caller's model tries another route
    with _LOCK:
        _CACHE[key] = (time.time(), out)
        if len(_CACHE) > 2000:                     # bounded: drop the oldest half
            for k in sorted(_CACHE, key=lambda k: _CACHE[k][0])[:1000]:
                _CACHE.pop(k, None)
    return out


def _failed(why: str, long: bool = False) -> dict:
    _STATS["errors"] += 1
    _STATS["last_error"] = why
    _BREAKER["fails"] += 1
    if long or _BREAKER["fails"] >= 2:             # a refused token is not retried every cycle; nor a dead server
        _BREAKER["until"] = time.time() + (900 if long else min(600, 30 * 2 ** min(_BREAKER["fails"], 5)))
        _BREAKER["why"] = why
    return {"error": f"TossiKB: {why}"}


def _seg(s: str) -> str:
    return urllib.parse.quote(str(s), safe="")


def context(question: str, budget_tokens: int = CONTEXT_TOKENS) -> str:
    """A cited Markdown briefing for a question (context_pack); '' when unavailable."""
    out = _get("/context_pack", {"q": question[:2000], "budget_tokens": budget_tokens})
    return str(out.get("context") or "") if isinstance(out, dict) else ""


def explain_log(line: str, mode: str | None = None) -> object:
    return _get("/explain_log", {"line": line[:1000], "mode": LOG_MODE if mode is None else mode})


def lookup(urn: str) -> object:
    return _get("/lookup", {"urn": urn})


def message(name: str) -> object:
    return _get(f"/message/{_seg(name)}")


def field(name_or_urn: str, table: str | None = None) -> object:
    return _get("/field", {"name_or_urn": name_or_urn, "table": table})


def compare(structure: str, repos: list[str] | None = None) -> object:
    return _get(f"/compare/{_seg(structure)}", {"repo": repos or []})


def quirks(stack: str | None = None, state: str | None = None) -> object:
    return _get("/quirks", {"stack": stack, "state": state})


def code_search(q: str, repo: str | None = None, max_hits: int = 10) -> object:
    return _get("/code_search", {"q": q, "repo": repo, "max_hits": max_hits})


def read_code(location: str, before: int = 10, after: int = 30) -> object:
    return _get("/read_code", {"location": location, "before": before, "after": after})


def search(q: str, kinds: list[str] | None = None, limit: int = 10) -> object:
    return _get("/search", {"q": q, "kind": kinds or [], "limit": limit})


def tlv_support(sender: str, receiver: str | None = None, message: str = "CONFIG", tag: str | None = None) -> object:
    """Does `receiver` accept / apply TLV `tag` of `message` sent by `sender` (live API; not in the guide's list)."""
    return _get("/tlv_support", {"sender": sender, "receiver": receiver, "message": message, "tag": tag})


def interop(sender: str, receiver: str, protocol: str | None = None, message: str | None = None) -> object:
    """What `sender` puts in a message and what `receiver` reads from it (e.g. smf -> upf, pfcp): the fields one side
    sends that the other ignores or needs, from both sides' code."""
    return _get("/interop", {"sender": sender, "receiver": receiver, "protocol": protocol, "message": message})


FUNCTIONS = {"explain_log": explain_log, "context": context, "lookup": lookup, "message": message, "field": field,
             "compare": compare, "quirks": quirks, "code_search": code_search, "read_code": read_code,
             "search": search, "tlv_support": tlv_support, "interop": interop}


# ── citations: the KB's grounding check, inside TossiANAF ───────────────────────
# the KB's own patterns (its client's grounding check): a URN of the RAN or the core, and a source location file:line
URN = re.compile(r"(?<![\w:])(?:spec|fapi|sbi|ngap|nas|pfcp|gtpu|code|quirk|map|ver|bind|log|tlv):(?!:)[^\s\[\]()\"'`,;|]+")
LOC = re.compile(r"([\w.+-]+(?:/[\w.+-]+)*\.(?:c|h|cc|cpp|hpp|hh|tpp|py|go)):(\d+)")


def citations(text: str) -> tuple[set[str], set[tuple[str, int]]]:
    urns = {u.rstrip(".:*_") for u in URN.findall(text or "")}   # '**' / '_' = markdown emphasis
    locs = {(f, int(n)) for f, n in LOC.findall(text or "")}
    return urns, locs


def ungrounded(answer: str, seen: str) -> list[str]:
    """The KB citations in `answer` that did NOT come back from the KB in this run (`seen` = what it returned). A
    location counts when the same file:line, or a read range of that file covering it, was returned."""
    s_urns, s_locs = citations(seen)
    ranges = [(f, int(a), int(b)) for f, a, b in re.findall(r"([\w.+-]+(?:/[\w.+-]+)*\.\w+):(\d+)-(\d+)", seen or "")]
    a_urns, a_locs = citations(answer)
    bad = [u for u in sorted(a_urns) if u not in s_urns and u not in (seen or "")]
    for f, n in sorted(a_locs):
        if (f, n) in s_locs or any(f == rf and a <= n <= b for rf, a, b in ranges):
            continue
        bad.append(f"{f}:{n}")
    return bad


# ── perception: explain the log lines of a FAILING core or RAN service ─────────
_FAPI_LINE = re.compile(r"FAPI|SCF|\bP[57]\b|TLV|CONFIG\.re|\bTTI\b|UCI\.ind|CRC\.ind|ERROR\.ind|RX_DATA|"
                        r"SLOT\.ind|\bPHY\b|\bL1\b|xFAPI|cuphy|aerial", re.I)
# a core NF's line about its protocols and procedures (the core's own log statements are indexed: SD-Core, eUPF, ...)
_CORE_LINE = re.compile(r"\b(?:PFCP|N[2346]|N11|NGAP|NAS|GTP(?:-?U)?|SBI|PDU|QoS|QFI|QER|FAR|PDR|URR|DNN|SUPI|SUCI|GUTI|"
                        r"AMF|SMF|UPF|NRF|AUSF|UDM|UDR|PCF|NSSF|NEF)\b|session|registration|authentication", re.I)
_LINES = {"ran": _FAPI_LINE, "core": _CORE_LINE}
_LEVEL = re.compile(r"\b(W|E|C|warn(?:ing)?|err(?:or)?|crit(?:ical)?|fatal)\b|\[(?:W|E|C)\]", re.I)


def _shape(line: str) -> str:
    """A log line without its time and numbers: one explanation per format, not per occurrence."""
    return re.sub(r"\d+", "#", re.sub(r"^\S*\d{2}:\d{2}:\d{2}\S*\s*", "", line.strip()))[:240]


def brief(res: object) -> list[dict]:
    """explain_log's matches, compact: where it is printed, the FAPI fields and the quirks (with their state)."""
    matches = res.get("matches") if isinstance(res, dict) else res
    if isinstance(res, dict) and not matches and res.get("statement"):
        matches = [res]
    out = []
    for m in (matches or [])[:2]:
        if not isinstance(m, dict):
            continue
        qs = []
        for q in m.get("quirks") or []:
            if isinstance(q, dict):
                qs.append({"urn": q.get("urn") or q.get("id") or "", "state": q.get("state") or "proposed",
                           "summary": str(q.get("summary") or q.get("observed") or q.get("title") or "")[:220]})
            else:
                qs.append({"urn": str(q).split(" ")[0], "state": "proposed", "summary": str(q)[:220]})
        refs = [r.get("urn") if isinstance(r, dict) else str(r) for r in (m.get("fapi_refs") or [])]
        out.append({"statement": m.get("statement") or "", "code_location": m.get("code_location") or "",
                    "function": m.get("function") or "", "level": m.get("level") or "",
                    "fapi_refs": [r for r in refs if r][:4], "quirks": qs[:3]})
    return out


def enrich(facts: list[dict], logs: dict[str, str], domain: str = "ran") -> int:
    """Attach the KB's explanation of the warning-or-error lines to every FAILING fact of a core or RAN agent, as
    fact["doctrine"] (cited, labelled proposed where it rests on a binding or quirk): a RAN agent's FAPI / L1 lines, a
    core agent's lines about its protocols. Nothing when nothing fails, when the KB is off, or when no line is about
    the domain. Returns how many lines it explained."""
    failing = [f for f in facts if f.get("status") == "fail"]
    line_re = _LINES.get(domain)
    if not failing or not enabled() or line_re is None:
        return 0
    lines, shapes = [], set()
    for text in (logs or {}).values():
        for ln in reversed((text or "").splitlines()):          # the most recent first
            if not (line_re.search(ln) and _LEVEL.search(ln)):
                continue
            sh = _shape(ln)
            if sh in shapes:
                continue
            shapes.add(sh)
            lines.append(ln.strip())
            if len(lines) >= ENRICH_MAX:
                break
        if len(lines) >= ENRICH_MAX:
            break
    explained = []
    for ln in lines:
        b = brief(explain_log(ln, None if domain == "ran" else ""))     # the RAN mode is a RAN setting
        if b:
            explained.append({"line": ln[:240], "explained": b})
    if explained:
        note = ("TossiKB (doctrine, not a live fact: bindings and quirks are machine-derived and 'proposed' until "
                "an engineer reviews them)")
        for f in failing:
            f["doctrine"] = {"source": note, "log_lines": explained}
    return len(explained)


def doctrine_text(f: dict, limit: int = 600) -> str:
    """A fact's doctrine as one short paragraph for a prompt, citations in parentheses (brackets are fact ids)."""
    d = f.get("doctrine") or {}
    parts = []
    for x in d.get("log_lines") or []:
        for m in x.get("explained") or []:
            q = "; ".join(f"quirk ({q['urn']}, {q['state']}): {q['summary']}" for q in m.get("quirks") or [] if q.get("urn"))
            line = x["line"][:120].replace("[", "(").replace("]", ")")     # brackets are fact ids in a prompt
            parts.append(f"log '{line}' is printed by {m.get('function') or '?'} "
                         f"({m.get('code_location') or m.get('statement')})"
                         + (f"; FAPI {', '.join(f'({r})' for r in m.get('fapi_refs') or [])}" if m.get("fapi_refs") else "")
                         + (f"; {q}" if q else ""))
    return " | ".join(parts)[:limit]
