# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
refs.py — where an incident's knowledge comes from (operator 2026-10-17: "the skills path should be in every request, so
for anything related to our stack's errors it is known which spec and which code it came from; it helps the LLM
diagnose, and when it proves correct the console says this came from this spec").

Every incident gets its references when it is picked up — without the model, so they are ready before the LLM has a
slot:
  check       the TossiANAF check that measured it: the agent, the fact, how it is read, the failing reading     always
  spec        a protocol cause the agent decodes with its own table (PFCP cause: TS 29.244 Table 8.2.1-1)    when present
  code        which code printed a failing log line, from TossiKB (explain_log) — kept
              only when the code's own message format matches the line and covers enough of it
  kb          spec clauses the knowledge base relates to the failure (its search: "related", not authoritative)
  experience  the learned fix for this fault: how often it was verified, when last, and the references that fix
              was confirmed with
The knowledge base serves the domains in TOSSIANAF_REFS_KB_DOMAINS (default "ran,core": TossiKB holds both since
2026-10-30 — the core's specs, codecs, per-NF IE usage and log statements).

The LLM gets them as a numbered list and cites them as (R1); a verified fix confirms the ones it rested on, they are
stored with the learned fix and shown on the console. A reference is doctrine or history to reason WITH — never a proof
and never a trigger (only the check is a measurement).
"""
from __future__ import annotations

import os
import re
import threading
import time

KB_DOMAINS = {d.strip() for d in os.getenv("TOSSIANAF_REFS_KB_DOMAINS", "ran,core").split(",") if d.strip()}
TTL_S = int(os.getenv("TOSSIANAF_REFS_TTL_S", "300"))            # one computation per root for this long
KB_LINES = int(os.getenv("TOSSIANAF_REFS_KB_LINES", "3"))         # failing log lines explained per incident, at most
CODE_COVER = float(os.getenv("TOSSIANAF_REFS_CODE_COVER", "0.4"))  # the code's message text must cover this much of a line
KB_SPEC_MIN = float(os.getenv("TOSSIANAF_REFS_KB_SPEC_MIN", "0.5"))
KB_SPECS = int(os.getenv("TOSSIANAF_REFS_KB_SPECS", "2"))
MAX_REFS = 8
WAIT_S = float(os.getenv("TOSSIANAF_REFS_WAIT_S", "6"))           # how long a repair waits for its references, at most

KIND_LABEL = {"check": "TossiANAF check", "spec": "Spec", "code": "Code", "kb": "Related spec", "experience": "Past fix"}

_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, list]] = {}
_LOGS: dict[str, tuple[float, dict]] = {}           # agent -> (when, its last perception's log text per source)
_EXPLAINED: dict[str, list] = {}                    # log-line shape -> kept code matches (the KB is a snapshot)

_TS = re.compile(r"^\S*\d{2}:\d{2}:\d{2}\S*\s*")
_TAGS = re.compile(r"^(?:\[[^\]]*\]\s*)+")
_LEVEL = re.compile(r"\[(?:W|E|C|F)\]|\b(?:warn(?:ing)?|err(?:or)?|crit(?:ical)?|fatal)\b", re.I)
_SEVERE = re.compile(r"\[(?:E|C|F)\]|\b(?:error|crit(?:ical)?|fatal)\b", re.I)
# a process's own error banner before the message (OCUDU's report_error prints "OCUDU ERROR: <message>" to stderr and exits)
_BANNER = re.compile(r"^(?:[A-Z][\w-]*\s+)?(?:ERROR|FATAL|CRITICAL|WARNING)\s*:\s*", re.I)
_ACRO = re.compile(r"\b(?=[A-Za-z0-9-]*[A-Z])[A-Z][A-Za-z0-9]{0,5}\b")
_PFCP_CAUSE = re.compile(r"PFCP[^\n]{0,120}?cause\s*[\[(#:=]?\s*(\d{1,3})|cause\s*[\[(]?(\d{1,3})[\])]?[^\n]{0,40}PFCP", re.I)


def remember_logs(agent: str, logs: dict) -> None:
    """The perception's log text of this agent (per source), for explaining a failing incident's log lines."""
    if logs:
        _LOGS[agent] = (time.time(), logs)


def _scope(domain) -> str:
    return str((getattr(domain, "rag_scope", None) or {}).get("domain") or "")


def _message(line: str) -> str:
    return _BANNER.sub("", _TAGS.sub("", _TS.sub("", line.strip())).strip()).strip()


def _shape(line: str) -> str:
    return re.sub(r"\d+", "#", _message(line))[:240]


# a format's placeholders: fmt / Rust style ({}, {:x}) and printf style (%v, %s, %d, %+v, %.2f, %-10s); %% is a literal %
_PLACEHOLDER = re.compile(r"\{[^}]*\}|%%|%[-+ #0]*\d*(?:\.\d+)?[hlLqjzt]*[diouxXeEfFgGcsSpvqTtbw]")


def _covers(fmt: str, line: str) -> float:
    """How much of the line's message the code's format text makes up — 0 when the format does not match the line.
    Both placeholder styles count (live 2026-11-01: a Go core's '%v' formats never matched — nor would OAI's '%d')."""
    msg = _message(line)
    if not fmt or not msg:
        return 0.0
    pat, literal, at = "", "", 0
    for m in _PLACEHOLDER.finditer(fmt):
        text = fmt[at:m.start()] + ("%" if m.group() == "%%" else "")
        pat += re.escape(text) + ("" if m.group() == "%%" else ".*?")
        literal += text
        at = m.end()
    pat += re.escape(fmt[at:])
    literal += fmt[at:]
    if not re.search(pat, msg, re.I):
        return 0.0
    return len(re.sub(r"\s+", " ", literal).strip()) / max(1, len(msg))


# the protocol / RAN terms that tie a log line or a spec clause to an incident (spec vocabulary, not fault rules)
PROTO = {"f1", "e1", "ng", "ngap", "f1ap", "e1ap", "xnap", "gtp", "gtpu", "rrc", "pdcp", "rlc", "mac", "phy", "plmn", "tac",
         "sctp", "prach", "harq", "ssb", "pci", "amf", "upf", "n2", "n3", "pdu", "drb", "srb", "nas", "pfcp", "fapi",
         "sib", "csi", "pucch", "pusch", "pdsch", "pdcch", "arfcn", "ofh", "zmq", "nssai", "snssai", "sst", "tdd",
         "bwp", "mcs", "bler", "rnti", "cell", "setup", "slot",
         # the core's: its NFs, interfaces and session / QoS terms (TS 23.501, 29.244, 29.5xx)
         "smf", "n4", "n6", "n11", "sbi", "nrf", "ausf", "udm", "udr", "pcf", "nssf", "nef", "qos", "qfi", "qer", "far",
         "pdr", "urr", "dnn", "ambr", "gbr", "supi", "suci", "guti"}
WEAK = {"cell", "setup", "slot"}                 # too common alone to tie a SPEC clause to an incident
_NORM = {"f1c": "f1", "f1u": "f1", "f1setup": "f1", "ngsetup": "ng"}


def _tokens(text: str) -> set[str]:
    out = set()
    for t in re.split(r"[^a-z0-9]+", str(text or "").lower()):
        t = _NORM.get(t, t)
        if t in PROTO:
            out.add(t)
    return out


def _related(line: str, words: set[str]) -> bool:
    """A log line about this incident: it names one of the incident's protocol / config terms (F1, PLMN, NG, SCTP ...)."""
    return bool(words & _tokens(_message(line)))


def _incident_words(rid: str, f: dict) -> set[str]:
    """The incident's protocol / config terms: from its id, its reading and the failing facts it names."""
    return _tokens(f"{rid} {f.get('evidence') or ''} {' '.join(map(str, f.get('failing') or []))}")


def _code_refs(agent: str, rid: str, f: dict) -> list[dict]:
    from TossiANAF_core import knowledge
    _, logs = _LOGS.get(agent, (0.0, {}))
    words = _incident_words(rid, f)

    def pick(keep) -> list[str]:
        found, shapes = [], set()
        for text in (logs or {}).values():
            for ln in reversed((text or "").splitlines()):        # the most recent first
                if not _LEVEL.search(ln) or not keep(ln):
                    continue
                sh = _shape(ln)
                if sh not in shapes:
                    shapes.add(sh)
                    found.append(ln.strip())
                if len(found) >= KB_LINES:
                    return found
        return found
    # the lines that name the incident's terms; only when none does, the NF's own error / fatal lines (a crash names
    # nothing but itself)
    lines = pick(lambda ln: _related(ln, words)) or pick(lambda ln: bool(_SEVERE.search(ln)))
    out = []
    for ln in lines:
        sh = _shape(ln)
        if sh not in _EXPLAINED:
            res = knowledge.explain_log(ln)
            matches = res.get("matches") if isinstance(res, dict) else None
            kept = sorted(((_covers(str(m.get("format") or ""), ln), m) for m in (matches or []) if isinstance(m, dict)),
                          key=lambda cm: -cm[0])
            _EXPLAINED[sh] = [m for c, m in kept if c >= CODE_COVER][:1]
        for m in _EXPLAINED[sh]:
            loc = str(m.get("code_location") or m.get("statement") or "")
            caps = m.get("captures") or {}
            quirks = [q for q in m.get("quirks") or [] if isinstance(q, dict)]
            out.append({
                "kind": "code", "title": f"{m.get('function') or 'code'} printed this line",
                "source": loc, "quote": _message(ln)[:220]
                + (f"  (format: \"{m.get('format')}\"" + (f"; {', '.join(f'{k}={v}' for k, v in caps.items())}" if caps else "")
                   + ")" if m.get("format") else ""),
                "trust": "proposed" if quirks else "code",
                "note": "; ".join(f"quirk {q.get('urn') or q.get('id')}: {q.get('summary') or q.get('title') or ''}"[:160]
                                  for q in quirks[:2]),
            })
    return out


def _kb_spec_refs(rid: str, f: dict, code: list[dict]) -> list[dict]:
    """Spec clauses the knowledge base relates to the incident — asked with what the code printed when there is one
    ("F1 Setup Failure ... plmn-not-served-by-the-gNB-CU"), kept only when the clause names one of the incident's
    protocol terms (live 2026-10-17: a PLMN / F1 Setup fault got an IAB guard-symbol table and a PSCell clause)."""
    from TossiANAF_core import knowledge
    q = (code[0]["quote"].split("  (format:")[0] if code else
         f"{rid.replace('-', ' ').replace(':', ' ')} {str(f.get('evidence') or '')[:240]}")
    strong = (_incident_words(rid, f) | _tokens(q)) - WEAK
    if not strong:
        return []
    res = knowledge.search(q[:300], kinds=["spec_clause", "spec_table"], limit=8)
    out = []
    for x in res if isinstance(res, list) else []:
        urn = str(x.get("urn") or "")
        if float(x.get("score") or 0) < KB_SPEC_MIN or not urn.startswith("spec:"):
            continue
        text = str(x.get("text") or "")
        if not strong & _tokens(text[:1500]):
            continue
        out.append({"kind": "kb", "title": text.splitlines()[0][:160] if text else urn, "source": urn,
                    "quote": " ".join(text.splitlines()[1:])[:220], "trust": "related",
                    "note": f"knowledge-base search score {float(x.get('score') or 0):.2f}"})
        if len(out) >= KB_SPECS:
            break
    return out


_BRIEF_LINE = re.compile(r"^\[([^\]]+)\]\s+(.+)$")


def _kb_brief_refs(rid: str, f: dict) -> list[dict]:
    """When the spec search kept nothing: the knowledge base's own cited briefing for the failing check — each cited
    line ("[<urn>] <text>") kept only when it shares a protocol term with the incident (live 2026-10-21: for
    OFH lateness the briefing also offered 38.211 sequence tables; doctrine that does not fit is not evidence). So a
    RAN incident carries doctrine when the KB has some — not only TossiANAF's check (operator 2026-10-21: "is my
    knowledge base used for DU, CU?" — 19 RAN incidents, 0 KB references)."""
    from TossiANAF_core import knowledge
    q = f"{str(f.get('scope') or rid)}: {str(f.get('evidence') or '')[:300]}"
    try:
        md = knowledge.context(q, 1200) or ""
    except Exception:  # noqa: BLE001 — the knowledge base is best-effort: no briefing, nothing else lost
        return []
    strong = (_incident_words(rid, f) | _tokens(q)) - WEAK
    out = []
    for ln in md.splitlines():
        m = _BRIEF_LINE.match(ln.strip())
        if not m or not strong & _tokens(m.group(2)[:600]):
            continue
        text = m.group(2)
        out.append({"kind": "kb", "title": text[:160], "source": m.group(1)[:200], "quote": text[160:380],
                    "trust": "related", "note": "knowledge-base briefing for this check"})
        if len(out) >= KB_SPECS:
            break
    return out


def _pfcp_ref(texts: list[str]) -> dict | None:
    from TossiANAF_core import pfcp
    blob = "\n".join(texts)
    m = _PFCP_CAUSE.search(blob)
    code = int(m.group(1) or m.group(2)) if m else (72 if pfcp.NOT_ASSOCIATED.search(blob) else None)
    if code is None:
        return None
    return {"kind": "spec", "title": f"TS 29.244 Table 8.2.1-1, PFCP cause {code}: {pfcp.cause(code)}",
            "source": "3GPP TS 29.244 §8.2.1 (Cause IE)", "quote": f"Cause value {code} means: {pfcp.cause(code)}.",
            "trust": "spec"}


def _experience_ref(fault_id: str, agent: str) -> tuple[dict | None, list[dict]]:
    from TossiANAF_core import memory
    try:
        lrb = memory.get_learned_runbook(fault_id) if fault_id else None
    except Exception:  # noqa: BLE001
        lrb = None
    if not lrb:
        return None, []
    acts = ", ".join(str(s.get("action")) for s in lrb.get("steps") or [])
    last = time.strftime("%Y-%m-%d %H:%M", time.localtime(lrb["last_ok"])) if lrb.get("last_ok") else "unknown"
    ok = round(lrb.get("success_rate", 0) * lrb.get("n", 0))
    ref = {"kind": "experience", "title": f"Fixed before by {acts}", "source": f"learned fix of {fault_id}",
           "quote": f"verified {ok} of {lrb.get('n')} time(s), last on {last}", "trust": "past"}
    before = [r for r in ((lrb.get("context") or {}).get("references") or []) if isinstance(r, dict)]
    return ref, before


def compute(diag, domain, facts: list[dict]) -> list[dict]:
    """The incident's references, numbered R1.. (cached per root for TTL_S). Never raises: a missing source = fewer."""
    from TossiANAF_core import actgate
    rid = actgate.root_of(diag) or ""
    key = f"{domain.name}|{rid or diag.fault_id}"
    now = time.time()
    with _LOCK:
        hit = _CACHE.get(key)
        if hit and now - hit[0] < TTL_S:
            return hit[1]
    f = next((x for x in facts or [] if x.get("id") == rid), {}) if rid else {}
    refs: list[dict] = []
    if f:
        refs.append({"kind": "check", "title": f"{domain.name} check {rid}",
                     "source": str(f.get("source") or f.get("method") or "perception"),
                     "quote": str(f.get("evidence") or "")[:240], "trust": "measured"})
    try:
        r = _pfcp_ref([str(f.get("evidence") or "")] + [str(e) for e in diag.evidence or []])
        if r:
            refs.append(r)
    except Exception:  # noqa: BLE001
        pass
    if _scope(domain) in KB_DOMAINS and f:
        try:
            from TossiANAF_core import knowledge
            if knowledge.enabled():
                code = _code_refs(domain.name, rid, f)
                refs += code
                spec = _kb_spec_refs(rid, f, code)
                refs += spec or _kb_brief_refs(rid, f)
        except Exception as e:  # noqa: BLE001 — the KB is best-effort
            from TossiANAF_core import config
            config.log("REFS", f"{domain.name} {rid}: knowledge base skipped ({type(e).__name__}: {str(e)[:80]})")
    exp, before = _experience_ref(diag.fault_id or "", domain.name)
    if exp:
        refs.append(exp)
    seen = {(r["kind"], r["source"], r["title"]) for r in refs}
    words = _incident_words(rid, f) if f else set()
    # a remembered code reference must still be about this fault (live 2026-10-17: the first PLMN-drift fix was stored
    # with an unrelated startup line as 'confirmed' — before the relevance rule)
    before = [r for r in before if r.get("kind") != "code" or not words or _related(str(r.get("quote") or ""), words)]
    for r in before:                                  # what the learned fix was confirmed with, not found again now
        k = (r.get("kind"), r.get("source"), r.get("title"))
        if k in seen:
            for x in refs:
                if (x["kind"], x["source"], x["title"]) == k:
                    x["confirmed_before"] = True
        elif r.get("kind") != "check":
            refs.append({**{k2: r.get(k2) for k2 in ("kind", "title", "source", "quote", "trust", "note")},
                         "confirmed_before": True})
    with _LOCK:
        refs = _numbered(key, refs, now)
        _CACHE[key] = (now, refs)
    return refs


_IDS: dict[str, dict] = {}          # incident key -> {"at", "next", "ids": {(kind, source, title): id}, "refs": {id: ref}}
FRESH_S = int(os.getenv("TOSSIANAF_REFS_FRESH_S", "1800"))     # quiet this long: a later failure is a new incident


def _ident(r: dict) -> tuple:
    return (r.get("kind"), r.get("source"), r.get("title"))


def _numbered(key: str, refs: list[dict], now: float) -> list[dict]:
    """Number references once per incident: a reference seen before keeps its id; a new one gets the next id; one not
    found again is kept (it was valid evidence when it was cited). Caller holds _LOCK."""
    book = _IDS.get(key)
    if not book or now - book["at"] > FRESH_S:
        book = _IDS[key] = {"at": now, "next": 1, "ids": {}, "refs": {}}
    book["at"] = now
    for r in refs:
        k = _ident(r)
        rid = book["ids"].get(k)
        if rid is None:
            if len(book["ids"]) >= MAX_REFS:
                continue
            rid = book["ids"][k] = f"R{book['next']}"
            book["next"] += 1
        book["refs"][rid] = {**book["refs"].get(rid, {}), **r, "id": rid}
    for k in [k for k, b in _IDS.items() if now - b["at"] > 3 * FRESH_S]:
        _IDS.pop(k, None)
    return sorted(book["refs"].values(), key=lambda r: int(r["id"][1:]))


_REPORTED: dict[str, str] = {}


def changed(agent: str, diag, refs: list[dict]) -> bool:
    """True when this incident's references differ from what was last reported (report only changes)."""
    sig = "|".join(f"{r['id']}={r.get('kind')}:{r.get('source')}:{r.get('title')}" for r in refs or [])
    k = _key(agent, diag)
    if _REPORTED.get(k) == sig:
        return False
    _REPORTED[k] = sig
    return True


def block(refs: list[dict]) -> str:
    """The references for a prompt: numbered, cited as (R1). Parentheses, never brackets (brackets are fact ids)."""
    if not refs:
        return ""
    rows = []
    for r in refs:
        line = f"(R{r['id'][1:]}) {KIND_LABEL.get(r['kind'], r['kind'])}: {r['title']} — {r['source']}"
        if r.get("quote"):
            line += f"\n      {r['quote']}"
        if r.get("trust") in ("proposed", "related"):
            line += f"\n      ({'machine-derived, not reviewed' if r['trust'] == 'proposed' else 'related by search, may not apply'})"
        rows.append(line.replace("[", "(").replace("]", ")"))
    return ("REFERENCES for this incident (which check measured it, the spec and code it relates to, past fixes). "
            "Reason WITH them; they are not live facts. Cite each one you rely on as (R1), (R2) ... in your reason:\n"
            + "\n".join(rows) + "\n")


def cited(text: str, refs: list[dict]) -> list[str]:
    """The reference ids a model's text cites, in order, that exist."""
    have = {r["id"] for r in refs or []}
    out = []
    for n in re.findall(r"\bR(\d{1,2})\b", str(text or "")):
        rid = f"R{n}"
        if rid in have and rid not in out:
            out.append(rid)
    return out


def public(refs: list[dict], ids: list[str] | None = None) -> list[dict]:
    """Compact references for a report / the console (only `ids` when given)."""
    keep = ("id", "kind", "title", "source", "quote", "trust", "note", "confirmed_before")
    return [{k: r[k] for k in keep if r.get(k) not in (None, "")} for r in refs or [] if ids is None or r["id"] in ids]


def confirmed(refs: list[dict], cited_ids: list[str], replayed: bool = False) -> list[str]:
    """What a VERIFIED fix confirms: the measured check (it reads healthy again), every reference the fix's reason
    cited, and — for a replayed learned fix — that past fix and the spec it rested on."""
    ids = [r["id"] for r in refs if r["kind"] == "check"] + list(cited_ids or [])
    if replayed:
        ids += [r["id"] for r in refs if r["kind"] == "experience" or r.get("confirmed_before")]
    out = []
    for i in ids:
        if i not in out:
            out.append(i)
    return out


# ── what a repair rested on: the reasons it cited, a replayed fix — read when it is verified ─────────────────────────
_CITED: dict[str, list[str]] = {}
_REPLAYED: dict[str, float] = {}


def _key(agent: str, diag) -> str:
    from TossiANAF_core import actgate
    return f"{agent}|{actgate.root_of(diag) or diag.fault_id}"


def cached(agent: str, diag) -> list[dict]:
    """The references already computed for this incident ([] when none — never computes)."""
    with _LOCK:
        hit = _CACHE.get(_key(agent, diag))
    return hit[1] if hit else []


def note_cited(fault_id: str | None, ids: list[str]) -> None:
    if fault_id and ids:
        cur = _CITED.setdefault(fault_id, [])
        cur += [i for i in ids if i not in cur]


def note_replayed(fault_id: str | None) -> None:
    if fault_id:
        _REPLAYED[fault_id] = time.time()


def outcome(agent: str, diag) -> list[dict]:
    """The references a verified repair of this incident confirms (compact), and forget what it cited."""
    rf = cached(agent, diag)
    fid = diag.fault_id or ""
    ids = confirmed(rf, _CITED.pop(fid, []), replayed=time.time() - _REPLAYED.pop(fid, 0) < 3600)
    return public(rf, ids)
