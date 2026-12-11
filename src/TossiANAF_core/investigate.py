# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
investigate.py — diagnosis stage 3: PROVE why the root failure happened, by running read-only checks.

Stage 2 (diagnose_llm) proposes hypotheses from the facts it already has; on its own it stops at "the best
guess + a check someone should run". This stage runs that check, and the next, until the cause is proven:

  round:  LLM gets every piece of evidence (facts, check outputs — each with an id), the hypothesis ledger and
          the read-only check catalog (checks.py) -> returns the ledger, each claim backed by a QUOTE, plus the
          ONE check that best separates the hypotheses still open.
  verify: every quote must be an exact substring of the evidence it cites (the code checks, not the LLM); an
          unverifiable quote does not count. A failure outside the root's chain can never support a cause.
  run:    the requested check (typed, validated, read-only) -> new evidence `check:N`.
  stop:   PROVEN (one hypothesis supported by >=2 verified pieces of evidence incl. a check, every alternative
          contradicted by a verified quote) | no further check to run | round limit -> PROBABLE / UNDETERMINED.

The verdict is computed from the VERIFIED ledger — the LLM proposes, the evidence decides. Each finished
investigation is stored (SQLite `diagnoses` + Milvus incident) so the next occurrence starts from it.
Runs in its own thread, once per occurrence of a root; the agent loop reads its state every cycle.
"""
from __future__ import annotations

import contextvars
import copy
import hashlib
import json
import os
import re
import threading
import time

from TossiANAF_core import checks, config, memory, playbooks, prompts, semantic
from TossiANAF_core import target as _target
from TossiANAF_core.names import CP_AGENT, UPF_AGENT

ENABLED = os.getenv("AGENT_INVESTIGATE", "on").lower() in ("on", "1", "true", "yes")
# bounded (operator 2026-10-15 "very slow"): an unknown fault gets a few short rounds, then its best finding goes to
# the operator — measured live: 8 rounds x ~40 s, 400-600 s per investigation, mostly ending undetermined
MAX_ROUNDS = int(os.getenv("AGENT_INVESTIGATE_ROUNDS", "3"))
# the evidence standard a stored diagnosis was proven under; diagnoses from an older, weaker standard are not
# offered to later investigations (bump when the verifier gets stricter)
VERIFIER = "v9-falsified"
REINVESTIGATE_S = int(os.getenv("AGENT_REINVESTIGATE_S", "120"))   # iterate until proven, not park the fault
REINVESTIGATE_MAX_S = int(os.getenv("AGENT_REINVESTIGATE_MAX_S", "1800"))


def retry_after(st: dict) -> float:
    """How long an unproven investigation waits before it is taken up again: 2, 4, 8, 16 min, then every 30 min.
    A flat 2 min kept every agent re-investigating the same unprovable faults with both models at once and held
    all four LLM slots (2026-09-28: the operator's intent timed out waiting behind them). A NEW occurrence of the
    fault, or a fix that failed, is investigated at once."""
    return min(REINVESTIGATE_MAX_S, REINVESTIGATE_S * 2 ** max(0, int(st.get("attempt") or 1) - 1))
MAX_PUSHBACKS = 2
# candidates given: rule them in/out — live, the LLM sometimes needs a 4th/5th round to cite the decisive check
SEEDED_ROUNDS = int(os.getenv("AGENT_INVESTIGATE_SEEDED_ROUNDS", "3"))
TOOL_FAIL_BLOCK = 3             # a check that failed this many times is withdrawn for this investigation
NEAR_DUP = 0.6                  # same tool + target and this similar in its other args = a repeat               # times a "no further check" is sent back while the ledger is not proven
# inventories run before round 1 (cheap, citable): names the LLM would otherwise spend rounds guessing
INVENTORY = {CP_AGENT: ["pods", "mongo_collections"]}   # (live 2026-09-29: the collection that held the
                                                                 # answer was known only to a round that thought to ask)
# HOW to investigate (method, not answers): generic for any fault of that shape
METHOD = (
    "- A CRASH: read the crashed instance's log (previous_log) for the signal and the BACKTRACE (frame 0 = the "
    "function that crashed). Then find WHO invoked it at that moment: pod_timeline of the crashed pod around the "
    "crash second shows every container — the caller is the one whose request failed (EOF/Unavailable) at that "
    "second. Then check whether that coincidence holds for EVERY crash (log_search in the caller's log: its "
    "failure times vs the crash times). Then find WHAT enables that code path (configmap). OOM is refuted by the "
    "termination reason (container_status). To link the caller's request to the crashing frame, show the "
    "called object's type (bess_modules lists name::Class).\n"
    "- MISSING DATA (subscriber/profile/record): find the collection with mongo_collections, query it by the "
    "field the documents really use, and run the SAME query for a known-working identity as a CONTROL — an "
    "empty result proves absence only when the control is found — take the control identity from the evidence "
    "(e.g. a ue: fact that registered), never a guessed one; cite BOTH (the empty result and the found "
    "control) as support. 'Deleted' vs 'never provisioned': a delete leaves an entry in local.oplog.rs "
    "(op \"d\" on that namespace); provisioning leaves one in the webui log.\n"
    "- A DISCONNECT/REJECT: the log of BOTH ends around the first failure (log_window), then how often (log_search).\n"
    "- A CALL TO AN ADDRESS NOTHING HAS (a dead peer): the URL path and port say what kind of call it is and whose "
    "endpoint it is — read them before the IP. Then find WHERE the caller takes that address from: every stored "
    "record that holds the EXACT target (mongo_where the URL with host:port and path; then the bare address, which "
    "also finds other components' copies), the caller's configmap, and in its log when it first learned it "
    "(log_search).\n")
MIN_QUOTE = 8
FACT_TEXT = 900                 # chars of a fact's evidence shown (and quotable)
CONTEXT_MAX, CONTEXT_TEXT = 90, 320
CHECK_HEAD, CHECK_TAIL = 1400, 2600
_runs: dict[str, dict] = {}
_lock = threading.Lock()

_SCHEMA = ('{"finding":{"id":"<the LATEST check id>","shows":"<what it shows, one sentence>",'
           '"quote":"<exact substring of it>"} or null,'
           '"hypotheses":[{"id":"H1","cause":"<one concrete UNDERLYING cause of the root>",'
           '"kind":"<stored-record | cached-state | configuration | network-addressing | process>",'
           '"supported_by":[{"id":"<evidence id>","quote":"<exact substring of that evidence>"}],'
           '"contradicted_by":[{"id":"<evidence id>","quote":"<exact substring>"}],'
           '"merged_into":"<optional: id of the hypothesis it cannot be told apart from>","merge_why":"..."}],'
           '"best":"<hypothesis id>",'
           '<CHECK_FIELD>,'
           '"conclusion":"<2-4 sentences: underlying cause -> root -> effects, citing [evidence ids]>"}')


def _schema() -> str:
    one = '"check":{"tool":"<check name>","args":{},"expect":"<which result supports / refutes which H>"} or null'
    many = ('"checks":[{"tool":"<check name>","args":{},"expect":"<which result supports / refutes which H>"}] '
            f'(0-{MAX_CHECKS_PER_ROUND} checks; [] when none can help)')
    return _SCHEMA.replace("<CHECK_FIELD>", many if MAX_CHECKS_PER_ROUND > 1 else one)


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", checks._ANSI.sub("", str(s))).strip().lower()


# ---- the NOTEBOOK: what every earlier attempt on this fault established -----------------------------------------
# The next attempt starts from it: the hypotheses already tried and exactly why each failed, the checks already run and
# what they found — not earlier GUESSES handed over to "re-verify" (live 2026-09-29: ten attempts re-proposed the same
# wrong cause). Saved after every round. The attempts alternate models (Qwen, then TelecomGPT with Qwen's notebook,
# then Qwen again); when attempts stop making progress the fault is marked STUCK: no more model time on it, one
# notice to the operator, taken up again only when what is observed changes (or after STUCK_RETRY_S).
NB_MAX_TRIED, NB_MAX_CHECKS = 12, 20
STUCK_AFTER = int(os.getenv("AGENT_STUCK_AFTER", "2"))            # attempts in a row without progress
METHOD_VERSION = "m2-first-reading"   # bump when HOW an investigation reasons changes: older attempts stop counting
STUCK_RETRY_S = int(os.getenv("AGENT_STUCK_RETRY_S", "21600"))    # a stuck fault is tried again after 6 h anyway
_STOPWORDS = {"the", "a", "an", "of", "to", "in", "is", "its", "it", "for", "on", "at", "and", "or", "by", "with",
              "from", "that", "this", "as", "be", "was", "not", "no", "but", "has", "have", "which", "while"}


def _words(t) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]+", str(t).lower()) if w not in _STOPWORDS and len(w) > 2}


def same_cause(a: str, b: str) -> bool:
    """Two hypotheses name the same cause (word overlap): a reworded retry of a failed idea is still that idea."""
    wa, wb = _words(a), _words(b)
    return bool(wa and wb) and len(wa & wb) / len(wa | wb) >= 0.5


def _ev_sig(root: dict) -> str:
    """The fault as observed, numbers stripped: when THIS changes, a stuck fault is worth a new attempt."""
    return hashlib.md5(re.sub(r"\d+", "", str(root["fact"].get("evidence", "")))[:300].encode()).hexdigest()[:12]


def _why_failed(h: dict) -> str:
    if h.get("against"):
        return "contradicted by " + "; ".join(f"[{c['id']}] {str(c.get('quote'))[:120]!r}" for c in h["against"][:2])
    if h.get("merged_into"):
        return f"same as {h['merged_into']}"
    if not h.get("support"):
        return "no verified support"
    ids = {c["id"] for c in h["support"]}
    return (f"support too thin ({len(ids)} evidence id(s): {sorted(ids)[:3]}; a proof needs >= 2 incl. an executed "
            f"check, and every alternative refuted)")


def notebook_update(agent: str, root: dict, hyps: list[dict], done: list[dict], ev: dict, verdict: str,
                    best: dict | None, attempt: int, model: str) -> dict:
    """Merge this round into the fault's notebook and save it (progress survives a restart)."""
    rid = root["fact"]["id"]
    book = memory.load_notebook(agent, rid)
    tried = book.setdefault("tried", [])
    for h in hyps:
        if best is not None and h is best and verdict == "proven":
            continue
        entry = {"cause": str(h.get("cause"))[:300], "why": _why_failed(h)[:320], "attempt": attempt, "model": model,
                 "status": f"best so far ({verdict})" if best is not None and h is best else "not proven",
                 **({"kind": h["kind"]} if h.get("kind") else {})}
        cur = next((t for t in tried if same_cause(t["cause"], entry["cause"])), None)
        if cur:
            cur.update(entry)
        else:
            tried.append(entry)
    del tried[:-NB_MAX_TRIED]
    checks = book.setdefault("checks", [])
    for d in done:
        sig = f"{d['tool']} {json.dumps(d['args'], sort_keys=True)}"
        if not any(c["check"] == sig for c in checks):
            checks.append({"check": sig, "found": str(ev.get(f"check:{d['n']}", {}).get("text", ""))[:240],
                           "attempt": attempt})
    del checks[:-NB_MAX_CHECKS]
    book["updated"] = time.time()
    try:
        memory.save_notebook(agent, rid, book)
    except Exception as e:  # noqa: BLE001 — memory is a help, the investigation goes on
        config.log("INVESTIGATE", f"{agent} notebook not saved: {e}")
    return book


def notebook_for_prompt(book: dict) -> dict | None:
    if not book or not (book.get("tried") or book.get("checks")):
        return None
    return {"attempts_so_far": book.get("attempts", 0), "models_used": book.get("models", []),
            "best_so_far": book.get("best"),
            "HYPOTHESES_ALREADY_TRIED_AND_NOT_PROVEN — do NOT propose one again unless you cite NEW evidence that "
            "answers why it failed; look for a DIFFERENT mechanism": [{"cause": t["cause"], "why_it_failed": t["why"],
                                                                      "attempt": t["attempt"],
                                                                      **({"kind": t["kind"]} if t.get("kind") else {})}
                                                                     for t in book.get("tried") or []],
            "KINDS_OF_CAUSE_NOT_YET_TRIED": [k for k in KINDS
                                             if not any(t.get("kind") == k for t in book.get("tried") or [])],
            "CHECKS_ALREADY_RUN — their results; do not run them again": [
                {"check": c["check"], "found": c["found"]} for c in book.get("checks", [])]}


def repeats_of_failed(hyps: list[dict], book: dict) -> list[str]:
    """Hypotheses that re-propose an already failed cause without NEW check evidence for them."""
    out = []
    for h in hyps:
        if any(str(c.get("id", "")).startswith("check:") for c in h.get("support") or []):
            continue                                     # it brings evidence from a check of THIS attempt
        t = next((t for t in (book or {}).get("tried") or [] if same_cause(t["cause"], str(h.get("cause")))), None)
        if t and t.get("status") == "not proven":
            out.append(f"{h['id']} repeats a cause already tried in attempt {t['attempt']} and not proven "
                       f"({t['why'][:140]}) — bring NEW evidence that answers that, or drop it for a different mechanism")
    return out


def occurrence(agent: str, f: dict) -> str:
    """One investigation per OCCURRENCE of a root: a crash at 06:55 and one at 07:40 are two occurrences (an event's
    finished_at); a fault that stays failing is ONE occurrence from its onset (first_failed_at) until it clears.
    Never a sliding timestamp: `last_at` (the latest failing call) and `since` (the oldest call still inside a
    window) move every cycle — keyed on them, a fault that never cleared was a "new" fault every minute (live
    2026-09-29: sbi-dead-peer re-investigated from scratch ~every minute for an hour, always attempt 1, so it never
    backed off, never saw the previous attempt's findings and never reached the two-model retry)."""
    t = f.get("finished_at") or f.get("first_failed_at")
    if t:
        return f"{agent}|{f['id']}|{int(float(t))}"
    ev = re.sub(r"\d+", "", str(f.get("evidence", "")))[:160]    # drop numbers: a count changing is the same fault
    return f"{agent}|{f['id']}|{hashlib.md5(ev.encode()).hexdigest()[:10]}"


# ---- evidence ---------------------------------------------------------------------------------------------
# a healthy restart:<container> fact is background only if that container terminated near the root's onset: history
# from days ago made CP investigations chase old bessd crashes (benchmark 2026-09-27). A restart causality links to
# the root is in its chain (kept); a crash-looping container is a failing fact (kept).
RESTART_RELEVANT_S = int(os.getenv("AGENT_RESTART_RELEVANT_S", "3600"))


def _onset(root: dict) -> float:
    f = root["fact"]
    t = f.get("first_failed_at") or f.get("since") or f.get("finished_at") or f.get("last_at")
    return float(t) if t else time.time()


def _stale_restart(f: dict, onset: float, root: dict) -> bool:
    """A restart that ended long before this fault began. Never for a crash investigation (the siblings' restart
    timing is its evidence), never for 'has never restarted' (informative, and no crash to chase)."""
    if not f["id"].startswith("restart:") or root["fact"]["id"].startswith("restart:"):
        return False
    t = f.get("finished_at")
    return bool(t) and float(t) < onset - RESTART_RELEVANT_S


def _evidence(domain_name: str, facts: list[dict], root: dict) -> dict[str, dict]:
    owner = {CP_AGENT: "cp", UPF_AGENT: "upf", "infra-agent": "infra"}.get(_target.role_of(domain_name), "")
    chain = {root["fact"]["id"], *root["explains"]}
    onset = _onset(root)
    ev: dict[str, dict] = {}
    for f in [root["fact"]] + facts:
        if f["id"] in ev:
            continue
        role = "chain" if f["id"] in chain else ("other" if f["status"] == "fail" else "context")
        if role == "context" and _stale_restart(f, onset, root):
            continue
        if role == "context" and f.get("owner") != owner and not f["id"].startswith("restart:"):
            continue
        seen = time.strftime("%H:%M:%S", time.gmtime(f.get("collected_at") or time.time()))
        at = f.get("finished_at") or f.get("last_at") or f.get("since")
        when = (f"EVENT AT {time.strftime('%H:%M:%S', time.gmtime(float(at)))}Z; " if at else "")
        ev[f["id"]] = {"kind": "fact", "role": role, "text": str(f.get("evidence", ""))[:FACT_TEXT],
                       "seen": f.get("collected_at") or time.time(), "window_s": f.get("window_s"),
                       "label": f"fact, {'PAST EVENT' if f.get('event') else f['status']}, "
                                f"{f.get('confidence')}, {f.get('source')}; SCOPE: {f.get('scope') or '?'}; "
                                f"{when}fact read at {seen}Z"}
    ctx = [k for k, v in ev.items() if v["role"] == "context"]
    for k in ctx[CONTEXT_MAX:]:                         # keep the prompt bounded
        ev.pop(k)
    for k in ctx[:CONTEXT_MAX]:
        ev[k]["text"] = ev[k]["text"][:CONTEXT_TEXT]
    return ev


def _show(eid: str, e: dict) -> str:
    t = e["text"]
    if e["kind"] == "check" and len(t) > CHECK_HEAD + CHECK_TAIL:
        t = t[:CHECK_HEAD] + f"\n... [{len(t) - CHECK_HEAD - CHECK_TAIL} chars omitted] ...\n" + t[-CHECK_TAIL:]
    return f"[{eid}] ({e['label']}):\n{t}"


# ---- verification -----------------------------------------------------------------------------------------
def _root_time(root: dict) -> float | None:
    f = root["fact"]
    t = f.get("finished_at") or f.get("last_at") or f.get("since")
    return float(t) if t else None


def _cite(c, ev: dict, support: bool, root_t: float | None = None) -> tuple[dict | None, str]:
    if not isinstance(c, dict):
        return None, f"citation {c!r} is not {{id, quote}}"
    eid, q = str(c.get("id", "")).strip().strip("[]"), str(c.get("quote", ""))
    if eid not in ev:
        return None, f"{eid!r} is not an evidence id"
    if support and ev[eid]["role"] == "other":
        return None, f"{eid} is an INDEPENDENT failure — it cannot support a cause of this root"
    if len(_norm(q)) < MIN_QUOTE:
        return None, f"quote for {eid} is shorter than {MIN_QUOTE} chars"
    if _norm(q) not in _norm(ev[eid]["text"]):
        return None, f"quote {q[:80]!r} does not appear in {eid}"
    w = ev[eid].get("window_s")
    if w and root_t and root_t < ev[eid]["seen"] - w - 30:
        return None, (f"{eid} only covers the last {int(w) // 60} min (since "
                      f"{time.strftime('%H:%M', time.gmtime(ev[eid]['seen'] - w))}Z); the root happened at "
                      f"{time.strftime('%H:%M:%S', time.gmtime(root_t))}Z — it says nothing about that moment")
    return {"id": eid, "quote": q[:300]}, ""


def _vkey(hid: str, key: str, c: dict) -> tuple:
    return hid, key, c["id"], _norm(c["quote"])


def verify(out: dict, ev: dict, prev: list[dict] | None = None, root_t: float | None = None,
           vetoed: dict | None = None) -> tuple[list[dict], list[str]]:
    """-> (hypotheses with ONLY verified citations, rejected-citation reasons). A hypothesis the LLM dropped
    since the last round is carried forward unchanged: an alternative leaves the ledger only by refutation."""
    hyps, rejected = [], []
    for i, h in enumerate((out or {}).get("hypotheses") or []):
        if not isinstance(h, dict) or not str(h.get("cause", "")).strip():
            continue
        hid = str(h.get("id") or f"H{i + 1}")
        sup, ag = [], []
        for key, cites, into in (("support", h.get("supported_by"), sup), ("against", h.get("contradicted_by"), ag)):
            for c in cites or []:
                v, why = _cite(c, ev, key == "support", root_t)
                if v and vetoed and _vkey(hid, key, v) in vetoed:   # the proof review already rejected it
                    v, why = None, f"[{v['id']}] was rejected by the proof review — {vetoed[_vkey(hid, key, v)]}"
                (into.append(v) if v else rejected.append(f"{hid}: {why}"))
        kind = str(h.get("kind") or "").strip().lower()
        hyps.append({"id": hid, "cause": str(h["cause"])[:300], "support": sup, "against": ag,
                     **({"kind": kind} if kind in KINDS else {}),
                     **({"predicts": str(h["predicts"])[:300]} if h.get("predicts") else {}),
                     **({"merged_into": str(h["merged_into"]), "merge_why": str(h.get("merge_why", ""))[:200]}
                        if h.get("merged_into") else {})})
    before = {h["id"]: h for h in prev or []}
    raw = {str(h.get("id")): h for h in (out or {}).get("hypotheses") or [] if isinstance(h, dict)}
    for h in hyps:                                        # delta mode: the ledger persists between rounds (the model
        old = before.get(h["id"])                         # sends only what is new): earlier verified citations stay...
        for k in ("kind", "predicts"):                    # what a hypothesis IS survives a terser restatement of it
            if old and old.get(k) and not h.get(k):
                h[k] = old[k]
        if old and LEDGER_DELTA:
            gone = {(str(c.get("id", "")).strip("[]"), _norm(str(c.get("quote", ""))))
                    for c in (raw.get(h["id"]) or {}).get("retract") or [] if isinstance(c, dict)}
            for key in ("support", "against"):             # ...unless the model retracts one explicitly
                h[key] += [c for c in old[key] if c not in h[key] and (c["id"], _norm(c["quote"])) not in gone]
                h[key] = [c for c in h[key] if (c["id"], _norm(c["quote"])) not in gone]
        if old and _norm(old["cause"]) != _norm(h["cause"]) and _drifted(old["cause"], h["cause"]):
            rejected.append(f"{h['id']}: its cause was changed to a different one — a hypothesis id keeps its meaning; "
                            f"give a new cause a NEW id (kept: {old['cause'][:80]!r})")
            h["cause"] = old["cause"]
    ids_now = {h["id"] for h in hyps}
    for h in hyps:                                        # a merge must name another live hypothesis
        if h.get("merged_into") and (h["merged_into"] not in ids_now or h["merged_into"] == h["id"]):
            rejected.append(f"{h['id']}: merged_into {h.pop('merged_into')!r} is not another hypothesis")
    have = {h["id"] for h in hyps}
    hyps += [h for h in prev or [] if h["id"] not in have]
    return hyps[:MAX_HYPS], rejected


def _drifted(a: str, b: str) -> bool:
    """A reworded hypothesis keeps most of its content words; a replaced one does not."""
    wa, wb = set(re.findall(r"[a-z][a-z0-9_:]{3,}", a.lower())), set(re.findall(r"[a-z][a-z0-9_:]{3,}", b.lower()))
    return bool(wa and wb) and len(wa & wb) / min(len(wa), len(wb)) < 0.5


def status(hyps: list[dict], llm_best: str = "") -> tuple[str, dict | None, str]:
    """PROVEN only if exactly one hypothesis stands (verified support, no verified contradiction), backed by
    >= 2 distinct pieces of evidence incl. at least one executed check, and every alternative (there must be
    one) is contradicted by a verified quote. PROBABLE: one stands but alternatives remain open or the proof
    is thin. UNDETERMINED: nothing stands."""
    live = [h for h in hyps if h["support"] and not h["against"] and not h.get("merged_into")]
    if not live:
        return "undetermined", None, "no hypothesis has verified support without a verified contradiction"
    def strength(h):
        ids = {c["id"] for c in h["support"]}
        return (sum(i.startswith("check:") for i in ids), len(ids), h["id"] == llm_best)
    best = max(live, key=strength)
    ids = {c["id"] for c in best["support"]}
    others = [h for h in hyps if h is not best and h.get("merged_into") != best["id"]]
    open_ = [h["id"] for h in others if not h["against"]]
    if len(live) == 1 and others and not open_ and len(ids) >= 2 and any(i.startswith("check:") for i in ids):
        return "proven", best, f"{best['id']} supported by {sorted(ids)}; every alternative contradicted"
    why = []
    if open_:
        why.append(f"alternatives not ruled out: {open_}")
    if not others:
        why.append("no alternative was considered and ruled out")
    if len(ids) < 2 or not any(i.startswith("check:") for i in ids):
        why.append(f"support is thin ({sorted(ids)}; needs >= 2 incl. an executed check)")
    return "probable", best, "; ".join(why)


# ---- FIRST READING: the root alone, read literally, then one cause per KIND, each with the check that tests it ------
# live 2026-09-29, the NRF logged 'Notify fail: Post "https://10.42.0.73:29518/namf-callback/v1/nf-status-notify"'.
# Asked plainly, both models answered in seconds: "the NRF is notifying an AMF that subscribed and is gone — its
# subscription is still stored". Inside the ledger prompt (10k+ tokens, the SMF's errors next to it) the same models
# read the address as the SMF's and proposed four variants of ONE idea (a stale NF profile) — all refuted, and the
# collection that held the answer (aether.Subscriptions) was listed but never queried. So an investigation without a
# playbook now starts the way the plain question did: the root observation alone, read literally; then causes of
# DIFFERENT kinds; and the check of each runs before round 1 — every possibility gets looked at, not only the first.
FIRST_READING = os.getenv("AGENT_FIRST_READING", "on").lower() in ("on", "1", "true", "yes")
KINDS = ("stored-record", "cached-state", "configuration", "network-addressing", "process")
READING_HYPS = 6                # hypotheses the first reading may add to the ledger
READING_CHECKS = int(os.getenv("AGENT_READING_CHECKS", "5"))   # of their checks, run before round 1 (read-only, fast)
MAX_HYPS = 8                    # the ledger: the reading's six + what the checks turn up


def _reading_prompt(agent: str, root: dict, inventory: str) -> str:
    # the root ALONE: no other failure, and not the causes earlier attempts tried — live 2026-09-29 the notebook's list
    # of refuted SMF ideas pulled Qwen back to "the SMF" on this very line (refuted causes are filtered after, by code)
    f = root["fact"]
    return (
        f"You are a 5G core engineer (TossiCore: its own NFs, BESS UPF, Kubernetes). Before any theory, READ THIS ONE OBSERVATION "
        f"LITERALLY — it is the root of a fault the {agent} agent must explain.\n{prompts.DATA_RULE}\n\n"
        f"OBSERVATION [{f['id']}] ({f.get('source')}; scope {f.get('scope') or '?'})"
        + (f"; it explains {root['explains']}" if root.get("explains") else "") + ":\n"
        f"{prompts.data(str(f.get('evidence', ''))[:FACT_TEXT])}\n\n"
        + (f"WHAT RUNS AND WHAT IS STORED NOW (use these exact names in check args):\n{prompts.data(inventory[:2400])}\n\n"
           if inventory else "")
        + f"READ-ONLY CHECKS (exactly these names and args):\n{checks.catalog(agent)}\n\n"
        "Answer in STRICT JSON only:\n"
        '{"literally":"<what it says: which component does what operation, to which target, in which direction>",'
        '"target_owner":"<whose endpoint that target is: an SBI URL path names the NF that serves it (/n<nf>-<service>/'
        '...), a port names a service — say it from the path and port, not from which NF you expect>",'
        '"procedure":"<which protocol procedure / service operation this is, and through which EARLIER procedure or '
        'record the caller got this target (a registration, a subscription, a configured value, a discovery)>",'
        '"depends_on":"<where the caller keeps that target now — a database collection (use the names above), its '
        'memory, a config file>",'
        '"hypotheses":[{"cause":"<one concrete mechanism, as claims a check can observe>","kind":"'
        + " | ".join(KINDS) + '","predicts":"<what the check shows if it is true, and what if it is false>",'
        '"check":{"tool":"<a check name above>","args":{}}}]}\n'
        f"Give 4 to {READING_HYPS} hypotheses of DIFFERENT kinds (two of one kind only when a check tells them apart), "
        "most likely first. Each one must explain the operation you read — and its check must be able to confirm OR "
        "refute it. ONE claim per hypothesis: it names ONE place the target is kept (one collection and field, one "
        "cache, one setting) and no second condition ('X and Y' is two hypotheses — live, a true 'the subscription "
        "still holds it' was refuted together with a false 'and the pod crashed' joined to it). A check that searches "
        "stored state searches the MOST SPECIFIC form of the target the observation shows (the URL with host:port and "
        "path — not only the IP): the place holding that exact target is where the caller reads it.")


def _first_reading(agent: str, root: dict, inventory: str) -> dict | None:
    """-> {literally, depends_on, hypotheses: [{cause, kind, predicts, check}]} or None (the loop goes on without it)."""
    out, err = _ask(_reading_prompt(agent, root, inventory))
    if not out:
        config.log("INVESTIGATE", f"{agent} {root['fact']['id']} first reading unusable: {err}")
        return None
    hs = []
    for h in out.get("hypotheses") or []:
        if not isinstance(h, dict) or not str(h.get("cause") or "").strip():
            continue
        kind = str(h.get("kind") or "").strip().lower()
        hs.append({"cause": str(h["cause"])[:300], "kind": kind if kind in KINDS else "other",
                   "predicts": str(h.get("predicts") or "")[:300],
                   "check": h["check"] if isinstance(h.get("check"), dict) else None})
    if not hs:
        return None
    said = {k: str(out.get(k) or "").strip() for k in ("literally", "target_owner", "procedure", "depends_on")}
    return {"literally": " | ".join(said[k] for k in ("literally", "target_owner", "procedure") if said[k])[:900],
            "depends_on": said["depends_on"][:400], "hypotheses": hs[:READING_HYPS]}


# ---- EVIDENCE LINKING: where the caller takes a DEAD target from — the code matches strings, the LLM judges ---------
# live 2026-09-29: both local models read the NRF line right and ran the search that found the answer
# ('aether.Subscriptions: 28 records; field nfStatusNotificationUri: "https://10.42.0.73:29518/namf-callback/..."'),
# then pinned the cause on the SMF's session records, which hold only the bare IP. Matching a stored value to the
# root's exact target is string equality — the code does it without fail; the models do not. So for a root whose
# target no pod or service owns (the fact names those `peers`), the code searches every store for the MOST SPECIFIC
# form of the target it logged and states each store that holds it as a hypothesis. No fix, no named collection: the
# evidence names the place; the rounds, the review and the falsifier still have to prove or refute it.
LINK_MAX = 2


def _dead_targets(root: dict) -> list[str]:
    """The root's dead target, most specific first: host:port/path from a logged URL, then host:port, then the host."""
    f = root["fact"]
    peers = [str(p) for p in f.get("peers") or [] if str(p).strip()]
    text, out = str(f.get("evidence") or ""), []
    for m in re.finditer(r"https?://([^\s\"'<>]+)", text):
        t = m.group(1).rstrip('".,;:)')
        if any(t.startswith(p) for p in peers) and "/" in t and t not in out:
            out.append(t)
    for p in peers:
        hp = re.search(re.escape(p) + r":\d+", text)
        out += [t for t in ([hp.group()] if hp else []) + [p] if t not in out]
    return out[:4]


_WHERE_LINE = re.compile(r"([^.\s>]+)\.(\S+): (\d+) of \d+ record\(s\)(?: \(scan capped\))?; field ([^:]+): (.*)$")


def _link_dead_target(agent: str, root: dict, do) -> list[dict]:
    """-> hypotheses naming each store that holds the root's dead target exactly (the most specific form any store
    holds), each citing the search that found it."""
    if "mongo_where" not in checks.available(agent):
        return []
    who = ", ".join(root["fact"].get("callers") or []) or "the caller"
    for target in _dead_targets(root):
        if len(target) < 3:
            continue
        ok, txt = do("mongo_where", {"value": target[:120]},
                     f"where the root's dead target '{target[:80]}' is stored (the exact form it was called with)")
        found = [m.groups() for m in map(_WHERE_LINE.search, txt.splitlines()) if m] if ok else []
        if found:
            lines = {m.group(1) + "." + m.group(2): ln.strip() for ln in txt.splitlines()
                     for m in [_WHERE_LINE.search(ln)] if m}
            return [{"cite_line": lines.get(f"{db}.{coll}", "")[:280], "target": target[:120],
                     "cause": f"{who} takes the dead target from stored records: {db}.{coll} (field {field.strip()}) — "
                              f"{n} record(s) still hold '{target[:90]}', an address no pod or service has, so {who} "
                              f"keeps calling it",
                     "kind": "stored-record",
                     "predicts": f"the search for '{target[:60]}' lists {db}.{coll}; {who}'s failing calls go to "
                                 f"exactly that stored target"} for db, coll, n, field, _v in found[:LINK_MAX]]
    return []


def _failed_here(cause: str, book: dict) -> bool:
    """A cause THIS occurrence already tried and refuted: not re-added (an earlier occurrence's may be true now)."""
    return any(same_cause(cause, t["cause"]) and t.get("status") == "not proven" and not t.get("earlier_occurrence")
               and str(t.get("why", "")).startswith("contradicted") for t in (book or {}).get("tried") or [])


def _seed_reading(reading: dict, hyps: list[dict], book: dict) -> list[dict]:
    """The reading's hypotheses into the ledger (new ids, NOT wording-locked: the rounds may sharpen them) — except a
    duplicate or a cause already refuted in this occurrence. -> the ones added, each with its proposed check."""
    added = []
    n = max([int(m.group(1)) for h in hyps for m in [re.match(r"H(\d+)$", str(h["id"]))] if m] or [0])
    for h in reading["hypotheses"]:
        if len(hyps) >= MAX_HYPS - 1:                    # room for one cause the checks turn up
            break
        if any(same_cause(h["cause"], x["cause"]) for x in hyps) or _failed_here(h["cause"], book):
            continue
        n += 1
        hyps.append({"id": f"H{n}", "cause": h["cause"], "kind": h["kind"], "support": [], "against": [],
                     **({"predicts": h["predicts"]} if h["predicts"] else {})})
        added.append({**h, "id": f"H{n}"})
    return added


# ---- the loop -----------------------------------------------------------------------------------------------
LEDGER_DELTA = os.getenv("AGENT_LEDGER_DELTA", "off").lower() in ("1", "on", "true", "yes")   # send only what is new
PROMPT_REMINDER = os.getenv("AGENT_PROMPT_REMINDER", "on").lower() in ("1", "on", "true", "yes")
PROMPT_LAYOUT = os.getenv("AGENT_PROMPT_LAYOUT", "classic").lower()                      # classic | cached
PROMPT_BUDGET_TOKENS = int(os.getenv("AGENT_PROMPT_BUDGET_TOKENS", "30000"))   # cached: trimming rewrote the prefix


def _prompt(agent: str, root: dict, ev: dict, hyps: list[dict], seed: dict, past: list, done: list[dict],
            note: str, verdict_note: str = "", latest: str = "", focus: bool = False) -> str:
    """One round's prompt within the token budget: prefill time grows with every token (the server reads ~600
    tokens/s), so the least decisive evidence shrinks first — healthy context facts, then the older checks' bodies
    — never the root's chain, the latest check or the ledger."""
    ctx_keep, check_keep = None, None
    for _ in range(8):
        p = _prompt_once(agent, root, ev, hyps, seed, past, done, note, verdict_note, latest, ctx_keep, check_keep,
                         focus)
        if prompts.tokens(p) <= PROMPT_BUDGET_TOKENS:
            return p
        n_ctx = sum(1 for v in ev.values() if v["role"] == "context")
        if ctx_keep is None or ctx_keep > 5:
            ctx_keep = max(5, (n_ctx if ctx_keep is None else ctx_keep) // 2)
        else:
            check_keep = 2 if check_keep is None else max(1, check_keep - 1)
    config.log("INVESTIGATE", f"{agent} prompt still ~{prompts.tokens(p)} tokens after trimming (budget "
                              f"{PROMPT_BUDGET_TOKENS})")
    return p


def _prompt_once(agent: str, root: dict, ev: dict, hyps: list[dict], seed: dict, past: list, done: list[dict],
                 note: str, verdict_note: str, latest: str, ctx_keep: int | None, check_keep: int | None,
                 focus: bool = False) -> str:
    rid = root["fact"]["id"]
    checks_by_age = [k for k, v in ev.items() if v["role"] == "check"]
    short = set(checks_by_age[:-check_keep]) - {latest} if check_keep else set()

    def show(role):
        items = [(k, v) for k, v in ev.items() if v["role"] == role]
        if role == "context" and ctx_keep is not None:
            items = items[:ctx_keep]
        out = [(_show(k, v) if k not in short else f"[{k}] {v.get('label', '')} (older check — body trimmed for "
                                                    f"length; cite it only from what you already read)")
               for k, v in items]
        return "\n\n".join(out) or "none"
    # two layouts, same content. CLASSIC (default): evidence first, the rules right before the answer — the one
    # benchmarked best (7/10). CACHED: instructions first so the server can reuse the prefix — it cost accuracy
    # (4/10: rules far from the answer were followed less) and, under live load, 4 slots shared by every agent
    # evict each other's caches anyway (benchmark 2026-09-28). AGENT_PROMPT_LAYOUT=cached to try it again.
    header = (f"You are the INVESTIGATION stage of the {agent} agent in an autonomous 5G core (TossiCore: its own NFs, BESS UPF, "
              f"Kubernetes namespace of the core). The ROOT failure is [{rid}]"
              + (" — a PAST EVENT whose damage persists" if root["fact"].get("event") else "")
              + f"; it explains {root['explains'] or 'nothing else'}. Your job: find WHY the root happened (its "
              f"UNDERLYING cause — not a restatement of the root) and PROVE it. You can change nothing; you may only "
              f"request READ-ONLY checks.\n\n{prompts.DATA_RULE}\n\n")
    catalog = f"READ-ONLY CHECKS YOU MAY REQUEST (exactly these names/args):\n{checks.catalog(agent)}\n\n"
    try:                  # the incident's references (spec, code, past fix): doctrine to form hypotheses WITH, never evidence
        from TossiANAF_core import refs as _refs
        rb = _refs.block(seed.get("references") or [])
    except Exception:  # noqa: BLE001
        rb = ""
    if rb:
        catalog += (rb + "References are NOT evidence: never put one in supported_by / contradicted_by. A hypothesis "
                    "that rests on one names it in its text, e.g. '... (R2)'.\n\n")
    reading = seed.get("first_reading")
    broad = bool(reading)                    # no playbook: the breadth rule (a playbook brings its own differential)
    first = ""
    if reading:
        seen = f"it says: {reading.get('literally', '')}\nits target comes from: {reading.get('depends_on', '')}"
        first = ("FIRST READING OF THE ROOT (made from the root observation alone — a lead to test, NOT evidence; "
                 f"never cite it):\n{prompts.data(seen)}\n\n")
    rules = ("RULES:\n"
        "0. Start from the LATEST CHECK RESULT: state in `finding` what it shows, with a verbatim quote. If it points "
        "to a cause (a process, a call, a setting) that no hypothesis names, ADD a new hypothesis for it — do not "
        "bend an old one to fit.\n"
        + ("1. Read the ROOT observation literally first: which component does what operation, to which target (the "
           "URL path and the port say whose target it is), and where that operation takes its target from — every "
           "hypothesis must explain THAT operation. Keep 4-6 competing hypotheses of DIFFERENT kinds (a stored record "
           "in a database, state cached in a running process, a configuration setting, network/addressing, the process "
           "itself) until a quote rules that kind out; variants of one idea are ONE hypothesis, and ONE claim per "
           "hypothesis ('X and Y' is two: refuting X must not take Y with it). Stable ids (H1, H2, "
           "...); keep every earlier hypothesis: one leaves the ledger only by being contradicted with a quote.\n"
           if broad else
           "1. Keep 2-5 competing hypotheses with stable ids (H1, H2, ...). Keep every earlier hypothesis: one leaves "
           "the ledger only by being contradicted with a quote.\n")
        + "2. Every supported_by / contradicted_by entry is {\"id\", \"quote\"}: the quote must be copied EXACTLY "
        "(verbatim, >= 8 chars) from that evidence's text in the EVIDENCE sections. The code checks every quote; a "
        "quote that is not found is thrown away. Never cite anything not listed. A missing log line or a healthy fact "
        "can contradict.\n"
        + ("3. If more than one hypothesis still stands, request the check(s) whose results best separate them — up "
           f"to {MAX_CHECKS_PER_ROUND} at once when each tells different hypotheses apart — and say in `expect` what "
           "result would support / refute which hypothesis. Name pods/containers exactly as the evidence shows them.\n"
           if MAX_CHECKS_PER_ROUND > 1 else
           "3. If more than one hypothesis still stands, request the ONE check whose result best separates them and "
           "say in `expect` what result would support / refute which hypothesis. Name pods/containers exactly as the "
           "evidence shows them.\n")
        + ("7. The ledger is KEPT between rounds (every verified citation stays): send only what is NEW — new "
           "hypotheses, new citations, and `\"retract\": [{\"id\", \"quote\"}]` in a hypothesis to withdraw one of its "
           "citations. Quote the SHORTEST exact substring that shows the point (8-120 chars).\n" if LEDGER_DELTA else "")
        + "5. Evidence ids are the bracketed ids in the EVIDENCE sections ([check:3], [restart:bessd]) — never a tool "
        "or collection name. A fact only speaks for its SCOPE and time: a 'last 5 min' log fact says nothing about a "
        "crash an hour ago, so it cannot contradict a hypothesis about that moment.\n"
        "6. Hypotheses must be separable by OBSERVATION. Write each as ONLY observable claims — which component, "
        "which call or record, which setting, when — nothing a check cannot show (no 'race', 'uninitialized state', "
        "'memory corruption inside the function'): a proof covers the whole hypothesis, so an untestable clause "
        "makes it unprovable. Put the untestable remainder in the conclusion. Variants that differ only in such "
        "detail are merged (\"merged_into\").\n"
        "4. PROOF (computed by the code from your verified quotes): one hypothesis supported by >= 2 different "
        "evidence ids, at least one a CHECK result, and every other hypothesis contradicted by a quote. Prefer "
        "quoting the raw check output over restating a fact. Until that holds, request the next check; set "
        + ('\"checks\": []' if MAX_CHECKS_PER_ROUND > 1 else '\"check\": null')
        + " only when proof holds or no available check could possibly separate the hypotheses "
        "(then say which check is missing in the conclusion). A hypothesis must be a concrete mechanism that a "
        "check could confirm — not 'an inconsistent internal state'.\n"
        + f"\nHOW TO INVESTIGATE:\n{METHOD}")
    history = ((f"PREVIOUS ATTEMPT ON THIS OCCURRENCE — it did NOT solve the problem (unproven, or the fix it led to "
                f"failed): treat its cause as a hypothesis to re-test, not a fact:\n"
                f"{prompts.data(json.dumps(seed['prior_attempt'], default=str))}\n" if seed.get("prior_attempt") else "")
               + (f"THE NOTEBOOK — WHAT EARLIER ATTEMPTS ON THIS FAULT ESTABLISHED (start from here):\n"
                  f"{prompts.data(json.dumps(seed['notebook'], default=str)[:3500])}\n" if seed.get("notebook") else "")
               + f"EARLIER OCCURRENCES OF THIS ROOT THAT WERE PROVEN (re-verify for THIS occurrence; do not assume): "
               f"{json.dumps(past)[:1500] if past else 'none'}\n"
               f"STORED FIX / SIMILAR PAST INCIDENTS: {json.dumps({'known_fix': seed.get('known_fix'), 'similar': seed.get('similar')})[:1200]}\n"
               f"INITIAL HYPOTHESES (explanation stage, unverified): "
               f"{json.dumps([h.get('cause') for h in seed.get('hypotheses') or []])[:900]}\n")
    chain = f"=== EVIDENCE: THE ROOT AND ITS CHAIN ===\n{prompts.data(show('chain'))}\n\n"
    context = f"=== EVIDENCE: CONTEXT (healthy facts; may support or contradict) ===\n{prompts.data(show('context'))}\n\n"
    checks_ev = f"=== EVIDENCE: CHECK RESULTS ===\n{prompts.data(show('check'))}\n\n"
    other = f"=== OTHER FAILURES — independent roots; NEVER cite them as support ===\n{prompts.data(show('other'))}\n\n"
    ledger = (f"CURRENT LEDGER (only verified citations kept"
              + ("; keep every id and its wording, evaluate EACH with quotes, add a new id only for a cause none of them "
                 "names" if hyps else "")
              + f"): {json.dumps(hyps)[:3500] if hyps else 'empty'}\n"
              + (f"\n=== LATEST CHECK RESULT — read this first ===\n{prompts.data(_show(latest, ev[latest]))}\n"
                 if latest and latest in ev else "")
              + f"\nCHECKS ALREADY RUN (never repeat one): "
              f"{json.dumps([{'tool': d['tool'], 'args': d['args']} for d in done])}\n")
    notes = ((f"\nVERIFIER ON THE LEDGER SO FAR: {verdict_note}\n" if verdict_note else "")
             + (f"\nYOUR PREVIOUS ANSWER WAS NOT USABLE: {note}\n" if note else ""))
    if focus:
        # round 1 after the first reading: the root, its chain and what the checks found — nothing else yet (live
        # 2026-09-29: with the whole evidence, the SMF's unrelated errors and the notebook's old SMF ideas made the model
        # pin the dead AMF address found in TWO collections on the SMF's one, not on the NRF's subscriptions)
        return (header + first + chain + checks_ev + ledger + "\n" + catalog + rules
                + "\nTHIS FIRST ROUND sees ONLY the root, its chain and what the checks found (the rest of the evidence "
                  "comes next round). For EACH check result say in `findings` what it shows about the root's operation, "
                  "with a verbatim quote: [{\"id\", \"shows\", \"quote\"}]. When a result shows WHERE the root's "
                  "target (its address / URL / id) is stored, configured or cached, a hypothesis must name EXACTLY that "
                  "place (database.collection and field, the setting, the process) and explain how the ROOT'S caller "
                  "gets the target from it — cite that result; add it as a NEW hypothesis if none names that place, "
                  "even when a broader idea of its kind was refuted. A place the root's caller does not read does not "
                  "explain the root. When the target turns up in SEVERAL places, the one holding it EXACTLY as the root "
                  "shows it (the URL with its path and port, not only the IP) is where the caller reads it; a store "
                  "named after ANOTHER component (its database or collection name) belongs to that component — the same "
                  "stale address there is a separate finding, not this root's cause.\n"
                + notes + f"\nReturn STRICT JSON only:\n{_schema()}")
    if PROMPT_LAYOUT == "cached":
        return (header + catalog + rules + f"\nANSWER FORMAT — STRICT JSON only:\n{_schema()}\n\n" + first + history + "\n"
                + chain + context + other + checks_ev + "=== THIS ROUND ===\n" + ledger + notes
                + ("\nREMINDER (the RULES above): quote EXACT substrings (>= 8 chars) of the evidence text, citing its "
                   "bracketed id; support a hypothesis with what it predicts, contradict it only with an observation "
                   "that shows it false; PROOF = one hypothesis with >= 2 different evidence ids incl. a CHECK result, "
                   "every other hypothesis contradicted; if not proven, request the ONE check that best separates "
                   "them.\n" if PROMPT_REMINDER else "")
                + "\nReturn STRICT JSON only, in the ANSWER FORMAT above.")
    return (header + first + chain + context + checks_ev + other + history + ledger + "\n" + catalog + rules + notes
            + f"\nReturn STRICT JSON only:\n{_schema()}")


def _todo(verdict: str, why: str, best: dict | None, hyps: list[dict], rej: list[str]) -> str:
    """What the verifier still needs, per hypothesis — so the next round works on the gap, not around it."""
    out = [f"{verdict.upper()} — {why}."]
    if best:
        ids = {c["id"] for c in best["support"]}
        if not any(i.startswith("check:") for i in ids):
            out.append(f"{best['id']} has NO quote from a check result: quote the raw check output that shows it "
                       f"(or run the check that would).")
        if len(ids) < 2:
            out.append(f"{best['id']} needs support from a SECOND, different evidence id.")
    for h in hyps:
        if h is not best and not h["against"] and not (best and h.get("merged_into") == best["id"]):
            out.append(f"{h['id']} is still OPEN: contradict it with a quote, request the check that can, or — if "
                       f"no available check could ever tell it apart from another hypothesis — merge it "
                       f"(\"merged_into\": that id, \"merge_why\").")
    merged = [h["id"] for h in hyps if best and h.get("merged_into") == best["id"]]
    if best and merged and not any(h is not best and h["against"] for h in hyps):
        out.append(f"Every alternative ({merged}) was MERGED, none refuted — proof needs at least one competing "
                   f"hypothesis refuted by a quote. Merge only variants NO check could separate; if a control query, "
                   f"a log search or a config read could tell one apart, un-merge it and run that check.")
    if rej:
        out.append(f"Citations thrown away last round: {rej[:8]}.")
    return " ".join(out)


def _review(root: dict, ev: dict, hyps: list[dict], vetoed: dict | None = None) -> tuple[list[dict], list[str], bool]:
    """Adversarial pass over EVERY citation of a ledger that claims proof: does the quote, read with its scope
    and time, really support / contradict that hypothesis? Invalid citations are removed. -> (hyps, removals,
    reviewed). The code verified that each quote EXISTS; this checks that it MEANS what is claimed."""
    items = [(h, key, c) for h in hyps for key in ("support", "against") for c in h[key]]
    if not items:
        return hyps, [], True
    rt = _root_time(root)
    lines = "\n".join(
        f'{n}. [{c["id"]}] ({ev.get(c["id"], {}).get("label", "?")}) is claimed to '
        f'{"SUPPORT" if key == "support" else "CONTRADICT"} {h["id"]}: quote "{c["quote"]}"'
        for n, (h, key, c) in enumerate(items, 1))
    all_h = "\n".join(f'{h["id"]}: {h["cause"]}' for h in hyps if not h.get("merged_into"))
    prompt = (
        "You are a STRICT, adversarial reviewer of a root-cause proof for an autonomous 5G core. A proof is only as "
        f"good as its weakest citation. ROOT: [{root['fact']['id']}]"
        + (f", which happened at {time.strftime('%H:%M:%S', time.gmtime(rt))}Z" if rt else "") + ".\n"
        f"THE COMPETING HYPOTHESES:\n{all_h}\n\n"
        "For EACH numbered citation decide whether the quoted evidence, read with its label (source, scope, time, "
        "PURPOSE), really does what is claimed. Evidence logic:\n"
        "- SUPPORT is valid when the observation is what the hypothesis predicts and it covers the hypothesis's claims "
        "(all of them — a hypothesis with a claim no evidence shows is not supported by a quote about another part).\n"
        "- CONTRADICT is valid when the hypothesis predicts an observation (a trace, a record, a log line, a setting) "
        "and the evidence shows it is ABSENT or different where it would have to be. An absent trace refutes the "
        "hypothesis that predicts that trace (e.g. 'it was deleted' predicts a delete entry; none -> contradicted).\n"
        "- A CONTROL (PURPOSE says CONTROL: the same query/search for a known-good identity) supports an absence "
        "claim: it proves the query or log WOULD have found the record. It is not 'about the wrong identity'.\n"
        "- INVALID: a different time/object/component than the claim; 'no errors' in a window that does not cover "
        "the event; a mere time correlation used to refute; evidence equally consistent with the refuted hypothesis; "
        "a restatement of the hypothesis instead of an observation.\n"
        f"{prompts.DATA_RULE}\nCITATIONS:\n{prompts.data(lines)}\n\n"
        'Return STRICT JSON only: {"verdicts":[{"n":1,"valid":true,"why":"<one sentence>"}]} — one verdict per '
        "citation, every n.")
    out, err = _ask(prompt)
    if out is None:
        return hyps, [f"review unavailable: {err}"], False
    got = {}
    for v in out.get("verdicts") or []:
        if isinstance(v, dict) and str(v.get("n", "")).isdigit():
            got[int(v["n"])] = v
    if set(got) < set(range(1, len(items) + 1)):
        return hyps, [f"review incomplete: verdicts for {sorted(got)} of {len(items)} citations"], False
    removals = []
    for n, (h, key, c) in enumerate(items, 1):
        if got[n].get("valid") is False:
            h[key].remove(c)
            if vetoed is not None:
                vetoed[_vkey(h["id"], key, c)] = str(got[n].get("why", ""))[:180]
            removals.append(f"review: {h['id']} [{c['id']}] {'support' if key == 'support' else 'contradiction'} "
                            f"rejected — {str(got[n].get('why', ''))[:180]}")
    return hyps, removals, True


def _review_citations(root: dict, ev: dict, hyps: list[dict], hid: str, key: str, cites: list[dict],
                      vetoed: dict | None) -> tuple[list[dict], list[str], bool]:
    """The adversarial review on ONLY these citations of one hypothesis (the other hypotheses give it context).
    -> (the citations it found valid, removal notes, whether a review happened)."""
    tmp = [{"id": h["id"], "cause": h["cause"], "support": [], "against": [],
            **({"merged_into": h["merged_into"]} if h.get("merged_into") else {})} for h in hyps]
    t = next(h for h in tmp if h["id"] == hid)
    t[key] = [dict(c) for c in cites]
    _, removals, reviewed = _review(root, ev, tmp, vetoed)
    return t[key], removals, reviewed


def _adjudicate(root: dict, ev: dict, h: dict, c: dict, review_why: str, falsifier_why: str) -> bool | None:
    """The proof review judged a refutation VALID; the falsifier judged it INVALID. Neither blind judgement is
    trusted over the other (benchmark 2026-09-27: the review was wrong on gtppsc, the falsifier on the route case):
    a focused third call sees the hypothesis, the evidence item in full and BOTH arguments, and decides.
    -> True (the refutation stands), False (it does not), None (no answer)."""
    e = ev.get(c["id"], {})
    prompt = (
        "You ADJUDICATE one disputed refutation in a root-cause proof for an autonomous 5G core (TossiCore: its own NFs, BESS "
        f"UPF). ROOT: [{root['fact']['id']}]\nHYPOTHESIS {h['id']}: {h['cause']}\n"
        f"REFUTATION: [{c['id']}] \"{c['quote']}\"\n"
        f"THE WHOLE EVIDENCE ITEM:\n{prompts.data(_show(c['id'], e) if e else '(missing)')}\n\n"
        f"ARGUMENT THAT IT IS VALID (a reviewer): {review_why or 'it shows the hypothesis false'}\n"
        f"ARGUMENT THAT IT IS INVALID (a falsifier): {falsifier_why}\n\n"
        "Decide on the evidence alone: does this observation show the hypothesis FALSE? It does when the hypothesis "
        "requires something (a state, record, setting, event) that the observation shows is not so. It does NOT when "
        "the observation is what the hypothesis predicts, is about another object or time, or is merely unrelated.\n"
        f"{prompts.DATA_RULE}\n"
        'Return STRICT JSON only: {"valid": true|false, "why": "<one sentence>"}')
    out, _err = _ask(prompt)
    if not isinstance(out, dict) or not isinstance(out.get("valid"), bool):
        return None
    return out["valid"]


# ---- falsification: a proof must survive an attempt to break it, over ALL the evidence ----------------------
# The prover picks its own quotes and the review judges only those, so evidence the prover did not cite was never
# read by anyone (benchmark 2026-09-27: "the session is not programmed" was proven while the same check output
# showed the session's rule installed). The falsifier reads every fact and check output, splits the winning
# hypothesis into its claims and looks for any observation that shows one false; it also asks whether the support
# would look the same under a competing hypothesis (then it proves nothing). It runs on the second model when one is
# configured (errors of two models are less correlated), else on the primary with an adversarial frame. A proof
# that could not be falsification-tested is not a proof.
FALSIFIER = os.getenv("AGENT_FALSIFIER_MODEL", "second").lower()      # second | primary | off


def _falsify(root: dict, ev: dict, hyps: list[dict], best: dict,
             vetoed: dict | None = None) -> tuple[list[dict], dict]:
    """-> (verified contradictions of `best` found anywhere in the evidence, report). report["ran"] False = no
    falsifier answered; report["discriminating"] False = every support is also expected under an alternative;
    report["revived"] = alternatives whose refutation the falsifier found invalid (removed: they are open again)."""
    others = [h for h in hyps if h is not best and not h.get("merged_into")]
    refs = [(h, c) for h in others for c in h["against"]]
    evidence = "\n\n".join(_show(k, v) for k, v in ev.items())
    prompt = (
        "You are the FALSIFIER of a root-cause proof in an autonomous 5G core (TossiCore: its own NFs, BESS UPF). Another "
        "model claims the proof below; if it is wrong, an agent will change the network for the wrong reason. Your "
        "only job is to BREAK it. Read ALL the evidence — every fact and every check output, not only what the proof "
        f"quotes.\n\nROOT: [{root['fact']['id']}]\nCLAIMED CAUSE ({best['id']}): {best['cause']}\n"
        f"WHAT IT PREDICTS: {best.get('predicts') or '(not stated)'}\n"
        f"ITS SUPPORT: {json.dumps(best['support'])[:1500]}\n"
        f"COMPETING HYPOTHESES: {json.dumps([{'id': h['id'], 'cause': h['cause'], 'predicts': h.get('predicts', '')} for h in others])[:2000]}\n"
        "HOW EACH COMPETING HYPOTHESIS WAS REFUTED:\n"
        + "\n".join(f"R{n}. {h['id']} refuted by [{c['id']}]: \"{c['quote'][:300]}\"" for n, (h, c) in enumerate(refs, 1))
        + "\n\n"
        f"{prompts.DATA_RULE}\n=== ALL EVIDENCE ===\n{prompts.data(evidence)}\n\n"
        "Do this:\n"
        "1. Split the claimed cause into its separate factual claims (what component, which record/rule/route/"
        "setting, present or absent, when). For EACH claim search the whole evidence for an observation that shows "
        "it FALSE: a record or rule the claim says is absent but is listed, a setting with another value, a route "
        "via another interface, a log line that could not exist if the claim were true. Quote it EXACTLY (verbatim, "
        ">= 8 chars) with its evidence id. Mark a claim \"shown\" only when an observation directly shows it, "
        "\"not_shown\" when nothing does.\n"
        "2. For EACH support citation: would the same observation also be expected if one of the competing "
        "hypotheses were the cause? If so, name those hypothesis ids — that citation does not tell them apart.\n"
        "3. For EACH refutation R1..Rn: does the quoted observation really show that hypothesis FALSE, given what that "
        "hypothesis predicts? A value the hypothesis predicts (e.g. a setting it says is off, shown off) SUPPORTS it — "
        "it is not a refutation. Say valid=false for any refutation that does not show the hypothesis false.\n"
        "Never invent evidence; a quote the code cannot find is discarded.\n"
        'Return STRICT JSON only: {"claims":[{"claim":"...","verdict":"contradicted|shown|not_shown",'
        '"id":"<evidence id or null>","quote":"<exact substring or null>","why":"<one sentence>"}],'
        '"support":[{"id":"<cited evidence id>","also_expected_under":["H2"],"why":"<one sentence>"}],'
        '"refutations":[{"r":1,"valid":true,"why":"<one sentence>"}]}')
    report: dict = {"ran": False, "model": None, "claims": [], "contradicted": [], "discriminating": True}
    roles = (["second", "primary"] if FALSIFIER == "second" and config.DIAG_LLM_BASE_URL else ["primary"])
    if _MODEL.get() == "second" and config.DIAG_LLM_BASE_URL:
        roles = ["primary", "second"]            # the investigator was the RCA model: the other one tests its proof
    out = None
    for role in roles:
        tok = _MODEL.set(role)
        try:
            out, err = _ask(prompt)
        finally:
            _MODEL.reset(tok)
        if out is not None:
            report.update(ran=True, model=role)
            break
        report["error"] = err
    if out is None:
        return [], report
    found = []
    for c in out.get("claims") or []:
        if not isinstance(c, dict):
            continue
        report["claims"].append({k: str(c.get(k) or "")[:300] for k in ("claim", "verdict", "id", "why")})
        if str(c.get("verdict")) != "contradicted":
            continue
        v, why = _cite({"id": c.get("id"), "quote": c.get("quote")}, ev, False, _root_time(root))
        if v:
            found.append({**v, "by": "falsifier", "claim": str(c.get("claim") or "")[:200]})
        else:
            report.setdefault("discarded", []).append(why)
    live_ids = {h["id"] for h in others}
    sup_ids = {x["id"] for x in best["support"]}
    shared = {str(x.get("id")): [i for i in x.get("also_expected_under") or [] if i in live_ids]
              for x in out.get("support") or [] if isinstance(x, dict)}
    judged = {i for i in sup_ids if i in shared}
    report["support"] = shared
    # circular proof: every support citation was judged, and each one is also what an alternative predicts
    report["discriminating"] = not (judged == sup_ids and sup_ids and all(shared[i] for i in sup_ids))
    report["contradicted"] = [f"{x['id']}: {x['quote'][:160]}" for x in found]
    verdicts = {int(r["r"]): r for r in out.get("refutations") or []
                if isinstance(r, dict) and str(r.get("r", "")).isdigit()}
    report["revived"], report["adjudicated"] = [], []
    for n, (h, c) in enumerate(refs, 1):
        v = verdicts.get(n)
        if not (v and v.get("valid") is False):
            continue
        # the review found this refutation valid, the falsifier does not: adjudicate with both arguments
        ruling = _adjudicate(root, ev, h, c, "", str(v.get("why", "")))
        report["adjudicated"].append({"hypothesis": h["id"], "id": c["id"], "stands": ruling})
        if ruling is True:
            continue
        h["against"].remove(c)                             # invalid (or no ruling): the alternative is open again
        report.setdefault("_revived", []).append((h["id"], dict(c), ruling, str(v.get("why", ""))[:160]))
        if vetoed is not None and ruling is False:
            vetoed[_vkey(h["id"], "against", c)] = f"falsifier + adjudication: {str(v.get('why', ''))[:160]}"
        report["revived"].append(f"{h['id']} (refutation [{c['id']}] "
                                 f"{'invalid' if ruling is False else 'disputed, no ruling'}: {str(v.get('why', ''))[:150]})")
    return found, report


import concurrent.futures as _cf  # noqa: E402
_POOL = _cf.ThreadPoolExecutor(max_workers=4, thread_name_prefix="falsify")


def _apply_revivals(hyps: list[dict], fal: dict, vetoed: dict | None) -> None:
    """A falsifier that ran on a COPY of the ledger (in parallel with the review): its invalid refutations are
    removed from the real ledger too (those the review already removed are gone anyway)."""
    for hid, c, ruling, why in fal.get("_revived") or []:
        h = next((x for x in hyps if x["id"] == hid), None)
        if h and c in h["against"]:
            h["against"].remove(c)
            if vetoed is not None and ruling is False:
                vetoed[_vkey(hid, "against", c)] = f"falsifier + adjudication: {why}"


# which model this investigation thread uses: the primary (Qwen) or the second opinion (the RCA model) — see
# start(): the first attempt uses the primary alone; a RETRY runs both in parallel (operator 2026-09-26)
_MODEL: contextvars.ContextVar[str] = contextvars.ContextVar("investigate_model", default="primary")
SECOND_OPINION = os.getenv("AGENT_SECOND_OPINION", "on").lower() in ("on", "1", "true", "yes")
_THINK = re.compile(r"<think>.*?</think>", re.S)


def _second_up() -> bool:
    """The second model is configured and its server is not known down (its circuit is closed)."""
    return bool(config.DIAG_LLM_BASE_URL) and config.llm_available(config.DIAG_LLM_BASE_URL)[0]


_USED = contextvars.ContextVar("tossi_anaf_investigation_model", default="")   # the model a round really ran on


def _endpoint() -> tuple[str, str, str, bool]:
    # a second model that is down never ends a round 'undetermined': the primary takes its turn (live 2026-10-15:
    # TelecomGPT refused connections for a day and every second-opinion round failed in 3 s); a primary whose slots are
    # all taken hands the round to a free RCA model instead of waiting (config.route)
    return config.route("investigate", second_first=_MODEL.get() == "second")


def _ask(prompt: str) -> tuple[dict | None, str]:
    try:
        base, model, key, second = _endpoint()
        _USED.set(model)
        txt = config.chat(base, model, key, prompt, timeout=300 if second else 180)
        txt = _THINK.sub("", txt)                        # a reasoning model thinks before it answers
        return config.json_object(txt), ""
    except Exception as e:  # noqa: BLE001
        return None, f"not a JSON object ({type(e).__name__}: {str(e)[:120]})"


_WINDOW_ARGS = ("before_s", "after_s", "tail", "limit")


def _finding_ok(f, latest: str, ev: dict) -> bool:
    """The LLM read the newest evidence: its `finding` quotes the latest check verbatim."""
    return isinstance(f, dict) and str(f.get("id", "")).strip("[]") == latest and \
        len(_norm(f.get("quote", ""))) >= MIN_QUOTE and _norm(f.get("quote", "")) in _norm(ev[latest]["text"])


def _near_dup(tool: str, args: dict, d: dict) -> bool:
    """Same tool on the same target (pod/container/db/collection/configmap) with nearly the same filter —
    re-grepping a log with one more alternative, or a wider window, is not a new look (research: OpenDerisk's
    doom-loop detector)."""
    if tool != d["tool"]:
        return False
    target = ("pod", "container", "db", "collection", "name")
    if any(str(args.get(k)) != str(d["args"].get(k)) for k in target):
        return False
    tok = lambda a: set(re.findall(r"[a-z0-9_]+", json.dumps(  # noqa: E731
        {k: v for k, v in a.items() if k not in target + _WINDOW_ARGS}, sort_keys=True, default=str).lower()))
    x, y = tok(args), tok(d["args"])
    return bool(x and y) and len(x & y) / len(x | y) >= NEAR_DUP


MAX_REPEATS = 2                 # consecutive rounds that only asked for a check already run, before stopping
STALL_ROUNDS = int(os.getenv("AGENT_INVESTIGATE_STALL_ROUNDS", "3"))   # rounds with an unchanged ledger = stuck
# a hard wall-clock budget: the investigation ends with its best result so far (published at once); an unproven
# end is taken up again by the retry loop with this attempt as context — nobody waits on an open-ended loop
TIME_BUDGET_S = int(os.getenv("AGENT_INVESTIGATE_BUDGET_S", "180"))
# the budget never cuts an investigation before its second round: with a slow model one round can take 5 min, and a
# right but thin first finding then ended "probable" every attempt, never confirmed (live 12-11, three: a UDR with a
# wrong nrfUri, the config named as the cause in round 1 of three attempts, never proven, never repaired)
MIN_ROUNDS = int(os.getenv("AGENT_INVESTIGATE_MIN_ROUNDS", "2"))


def _ledger_sig(verdict: str, hyps: list[dict]) -> tuple:
    """What the investigation has established: which hypotheses stand, with which support and refutations. The
    same for STALL_ROUNDS rounds in a row = the checks it runs no longer tell it anything (benchmark 2026-09-28:
    mongo case, rounds 2-8 identical)."""
    return (verdict, tuple(sorted((h["id"], tuple(sorted(c["id"] for c in h["support"])),
                                   tuple(sorted(c["id"] for c in h["against"])), bool(h.get("merged_into")))
                                  for h in hyps)))


def _is_repeat(cerr: str) -> bool:
    return "near-repeat" in cerr or "repeats one already run" in cerr


def _check_sig(tool: str, args: dict) -> str:
    """Identity of a check without its window/size knobs: re-reading the same place wider is not a new check."""
    return json.dumps([tool, {k: v for k, v in (args or {}).items() if k not in _WINDOW_ARGS}], sort_keys=True,
                      default=str)


# prover-output switches — both OFF by default: the benchmark of 2026-09-28 lost accuracy with them on (the prover
# reasons differently when its own output format changes); the cache order + parallel stages do not change its task
MAX_CHECKS_PER_ROUND = max(1, int(os.getenv("AGENT_MAX_CHECKS_PER_ROUND", "1")))


def _checks_of(out: dict, agent: str, done: list[dict]) -> tuple[list[dict], str]:
    """The checks a round asks for ("checks": up to 3, or the older single "check"): the valid, non-repeating ones.
    -> (checks, the first problem when none is usable)."""
    cands = (out or {}).get("checks")
    cands = cands if isinstance(cands, list) and cands else [(out or {}).get("check")]
    valid, first_err = [], ""
    for c in cands[:MAX_CHECKS_PER_ROUND]:
        chk, err = _check_of({"check": c}, agent, done + [{"tool": v["tool"], "args": v["args"]} for v in valid])
        if chk:
            valid.append(chk)
        elif err and not first_err:
            first_err = err
    return valid, ("" if valid else first_err)


def _check_of(out: dict, agent: str, done: list[dict]) -> tuple[dict | None, str]:
    c = (out or {}).get("check")
    if not c:
        return None, ""
    if not isinstance(c, dict) or c.get("tool") not in checks.available(agent):
        return None, f"check {c!r} is not one of the available checks"
    args = c.get("args") if isinstance(c.get("args"), dict) else {}
    sig = _check_sig(c["tool"], args)
    fails = sum(1 for d in done if d["tool"] == c["tool"] and not d.get("ok", True))
    if fails >= TOOL_FAIL_BLOCK:
        return None, f"check {c['tool']} failed {fails} times in this investigation and is withdrawn — use another"
    near = next((d for d in done if _near_dup(c["tool"], args, d)), None)
    if near:
        return None, (f"check {c['tool']} {args} is a near-repeat of check:{near.get('n', '?')} {near['args']} (same target, "
                      f"almost the same filter) — it cannot show anything new; look elsewhere or conclude")
    if any(_check_sig(d["tool"], d["args"]) == sig for d in done):
        return None, (f"check {c['tool']} {args} repeats one already run (same target and filter; only the window "
                      f"or size differs) — look somewhere else (another container, pod_timeline, log_search, "
                      f"configmap) or conclude")
    return {"tool": c["tool"], "args": args, "expect": str(c.get("expect", ""))[:300]}, ""


def master_context(agent: str, root: dict) -> dict[str, dict]:
    """What the master knows around this fault that this agent alone cannot see, as citable evidence: the recent
    changes (by any agent or operator intent) that touched the same part of the core — and when, relative to the
    fault's onset — and what the other agents observe about what those changes touched. Evidence, not a verdict."""
    try:
        from TossiANAF_core import actgate, psop_driver
        r = psop_driver.call(actgate.MASTER_AGENT, "incident-context",
                             {"root": root["fact"]["id"], "from": agent,
                              "onset": root["fact"].get("finished_at") or root["fact"].get("first_failed_at")},
                             timeout_s=10) or {}
    except Exception:  # noqa: BLE001 — no master: investigate with what this agent sees
        return {}
    out: dict[str, dict] = {}
    for c in r.get("related_changes") or []:
        dt = int(c.get("seconds_before_fault") or 0)
        when = (f"{dt} s BEFORE this fault began" if dt >= 0 else f"it finished {-dt} s after this fault's onset "
                                                                   f"(the fault began while it ran)")
        out[f"master:change:{c.get('id')}"] = {
            "kind": "fact", "role": "chain",
            "text": (f"CHANGE {c.get('id')} at {c.get('at')} by {c.get('by')}: {c.get('action')} {c.get('target')} — "
                     f"touched {', '.join(c.get('touches') or []) or '?'}; result: {str(c.get('detail'))[:200]} — "
                     f"{when}" + (f"; undo: {json.dumps(c.get('undo'))[:120]}" if c.get("undo") else "")),
            "label": "a change the master's journal relates to this fault (same part of the core, just before it)"}
    for p in r.get("peer_evidence") or []:
        out[f"master:peer:{p.get('fact')}"] = {
            "kind": "fact", "role": "context",
            "text": f"{p.get('fact')} {p.get('status')}: {p.get('evidence')}",
            "label": f"what the {p.get('owner')} agent observes about what that change touched (via the master)"}
    return out


def _run(st: dict, domain, facts: list[dict], root: dict, fid: str, seed: dict) -> None:
    agent, t0 = domain.name, time.time()
    ev = _evidence(agent, facts, root)
    from TossiANAF_core import curate          # #3: ranked by causal distance — shadow (recorded, not used) by default
    ev = curate.apply(agent, root, ev, facts,
                      {CP_AGENT: "cp", UPF_AGENT: "upf", "infra-agent": "infra"}.get(_target.role_of(agent), ""))
    ctx = master_context(agent, root)
    if ctx:
        ev.update(ctx)
        config.log("INVESTIGATE", f"{agent} {root['fact']['id']}: the master relates "
                                  f"{sum(k.startswith('master:change:') for k in ctx)} recent change(s) to this fault")
    past = [p for p in memory.past_diagnoses(agent, root["fact"]["id"], verifier=VERIFIER) if p.get("status") == "proven"]
    book = memory.load_notebook(agent, root["fact"]["id"])
    seed = {**seed, "notebook": notebook_for_prompt(book)}
    attempt, model = int(st.get("attempt") or 1), _MODEL.get()
    done: list[dict] = []
    def do(tool: str, args: dict, why: str) -> tuple[bool, str]:
        """Run one read-only check and record it as citable evidence check:N (once per distinct check)."""
        if any(_check_sig(d["tool"], d["args"]) == _check_sig(tool, args) for d in done):
            prev = next(d for d in done if _check_sig(d["tool"], d["args"]) == _check_sig(tool, args))
            return prev["ok"], ev.get(f"check:{prev['n']}", {}).get("text", "")
        st.update(phase=f"running check {tool}")
        n = len(done)
        run_args = args
        if tool == "analyze" and isinstance(args.get("inputs"), list):     # #6: the evidence it names, as already read
            run_args = {**args, "inputs": {str(i): ev[str(i)]["text"] for i in args["inputs"] if str(i) in ev}}
        ok, txt = checks.run(agent, tool, run_args)
        ev[f"check:{n}"] = {"kind": "check", "role": "check", "text": txt,
                            "label": f"check {tool} {json.dumps(args)}{'' if ok else ' — FAILED/REFUSED'}"
                                     + (f"; PURPOSE: {why}" if why else "")}
        done.append({"n": n, "tool": tool, "args": args, "ok": ok, "expect": why})
        config.log("INVESTIGATE", f"{agent} check:{n} {tool} {args} -> {'ok' if ok else txt[:120]}")
        return ok, txt

    for tool in INVENTORY.get(agent, ["pods"]):          # inventory: names + counts, citable
        do(tool, {}, "inventory")
    pb = playbooks.for_root(root)
    seeded: list[dict] = []
    if pb:                                               # EVIDENCE FIRST: the standard evidence for this fault shape
        st.update(phase="collecting evidence (playbook)")
        try:
            seeded = pb(agent, root, facts, do) or []
        except Exception as e:  # noqa: BLE001 — a playbook step failing leaves the LLM loop to continue
            config.log("INVESTIGATE", f"{agent} playbook stopped: {type(e).__name__}: {e}")
    # the differential from the evidence playbook: ids and wording fixed (id lock), the LLM evaluates each
    hyps: list[dict] = [{"id": h["id"], "cause": h["cause"], "support": [], "against": []} for h in seeded]
    seeded_cause = {h["id"]: h["cause"] for h in seeded}
    st["benign_ids"] = [h["id"] for h in seeded if h.get("benign")]
    verdict_note, pushbacks, vetoed, latest, repeats = "", 0, {}, "", 0
    last_sig, stalled = None, 0
    refuted: dict[str, list[dict]] = {}                    # falsifier contradictions, kept across rounds
    verdict, best, reason, conclusion, rejected = "undetermined", None, "not started", "", []
    focused = False                                      # round 1 sees only the root, its chain and the reading's checks
    pinned: dict[str, list[dict]] = {}                   # code-verified support of linked hypotheses, kept every round
    if FIRST_READING and pb is None:                     # a fault no playbook knows: read the root alone first, then
                                                         # try every kind (a playbook brings its own, benchmarked path)
        st.update(phase="reading the root observation (first reading)")
        inventory = "\n".join(ev.get(f"check:{d['n']}", {}).get("text", "") for d in done if d.get("expect") == "inventory")
        reading = _first_reading(agent, root, inventory)
        st.update(phase="linking the dead target to where it is stored")
        linked = _link_dead_target(agent, root, do)      # the code matched the strings; the rounds judge
        link_check = f"check:{done[-1]['n']}" if linked else ""
        for h in linked:                                 # stated from the evidence: wording locked, like a playbook's
            hid = f"H{len(hyps) + 1}"
            hyps.append({"id": hid, "cause": h["cause"], "kind": h["kind"], "predicts": h["predicts"],
                         "support": [], "against": []})
            seeded_cause[hid] = h["cause"]
            # what the CODE matched is support the model cannot lose between rounds (live 2026-09-29: the linked
            # cause led five rounds on one quote, the model never cited the root's own callback URL, and a
            # restatement of the symptom took the lead) — still reviewed and still open to the falsifier
            cites = [_cite({"id": link_check, "quote": h.get("cite_line")}, ev, True, _root_time(root))[0],
                     _cite({"id": root["fact"]["id"], "quote": h.get("target")}, ev, True, _root_time(root))[0]]
            pinned[hid] = [c for c in cites if c]
            hyps[-1]["support"] = list(pinned[hid])
        added = _seed_reading(reading, hyps, book) if reading else []
        if reading:
            seed = {**seed, "first_reading": {k: reading[k] for k in ("literally", "depends_on")}}
            config.log("INVESTIGATE", f"{agent} {root['fact']['id']} first reading: {reading['literally'][:160]} | "
                                      f"{len(added)} hypotheses: {sorted({h['kind'] for h in added})}")
        if reading or linked:
            st["first_reading"] = {**seed.get("first_reading", {}),
                                   "linked": [{"id": h["id"], "cause": h["cause"]} for h in hyps if h["id"] in seeded_cause
                                              and h["cause"] in {x["cause"] for x in linked}],
                                   "hypotheses": [{k: h.get(k) for k in ("id", "kind", "cause", "check")} for h in added]}
        if linked:
            config.log("INVESTIGATE", f"{agent} {root['fact']['id']} dead target found stored in "
                                      f"{len(linked)} place(s) [{link_check}]: {linked[0]['cause'][:160]}")
        tested = [f"[{link_check}] shows where the dead target is stored ({[h['id'] for h in hyps if h['cause'] in {x['cause'] for x in linked}]})"] if linked else []
        for h in added:                                  # EVERY possibility gets its check before round 1
            if len(tested) >= READING_CHECKS + bool(linked):
                break
            chk, _err = _check_of({"check": h.get("check")}, agent, done)
            if chk:
                st.update(phase=f"first reading: checking {h['id']} ({h['kind']})")
                do(chk["tool"], chk["args"], f"tests {h['id']} ({h['kind']}): {h['predicts'][:200]}")
                tested.append(f"[check:{done[-1]['n']}] tests {h['id']}")
        focused = bool(tested)
        if reading or linked:
            verdict_note = (f"Hypotheses to evaluate: {[h['id'] for h in hyps]}"
                            + (f"; their checks already ran: {', '.join(tested)}" if tested else "")
                            + ". Evaluate EVERY hypothesis against these results with verbatim quotes — support, or "
                              "contradict — then request the check that separates what is still open.")
    max_rounds = SEEDED_ROUNDS if seeded else MAX_ROUNDS
    for rnd in range(1, max_rounds + 1):
        if rnd > MIN_ROUNDS and time.time() - t0 > TIME_BUDGET_S:
            reason += f"; stopped: the {TIME_BUDGET_S}s time budget is spent (best result so far kept)"
            break
        if rnd > 1 and _cleared(root["fact"]["id"], t0):
            st["cleared"] = True
            reason += "; stopped: the fault cleared while it was investigated — no more model time on it"
            config.log("INVESTIGATE", f"{agent} {root['fact']['id']}: cleared after round {rnd - 1} — stopping")
            break
        if rnd > 1:
            why_yield = _renew_permit(agent, root["fact"]["id"], int(st.get("priority") or 1))
            if why_yield:
                st["yielded"] = why_yield
                reason += f"; paused: {why_yield}"
                config.log("INVESTIGATE", f"{agent} {root['fact']['id']} paused after round {rnd - 1}: {why_yield}")
                break
        st.update(round=rnd, phase="asking the LLM")
        note, out, chk, chks, round_rej, repeat = "", None, None, [], [], ""
        for _attempt in range(2):                          # one self-correction per round
            out, err = _ask(_prompt(agent, root, ev, hyps, seed, past, done, note, verdict_note, latest,
                                    focus=focused and rnd == 1))
            if out is None:
                note = err
                continue
            st["answered"] = True                          # a model answered in this attempt
            new, rej = verify(out, ev, hyps, _root_time(root), vetoed)
            if latest and not _finding_ok(out.get("finding"), latest, ev):
                rej = rej + [f"finding: no verbatim quote from the latest check {latest} — read it and quote what it shows"]
            chks, cerr = _checks_of(out, agent, done)
            chk = chks[0] if chks else None
            if not new:
                note = "no hypothesis with a cause was returned"
                continue
            if cerr and _is_repeat(cerr):
                # the reasoning is usable; only the next check repeats one already run: keep the round, ask for
                # another check next round (it used to end the investigation: "last LLM answer unusable")
                hyps, rejected, note, round_rej, repeat = new, rejected + rej, "", rej, cerr
                break
            if cerr:
                note = cerr + (f"; rejected citations: {rej[:4]}" if rej else "")
                hyps, rejected = new, rejected + rej
                continue
            hyps, rejected, note, round_rej = new, rejected + rej, "", rej
            break
        if out is None:
            reason = f"LLM unavailable: {note}"
            st["llm_down"] = not st.get("answered")         # no model answered at all: this attempt did not happen
            break
        if note:                                            # still unusable after the self-correction
            reason = f"last LLM answer unusable: {note}"
        conclusion = str(out.get("conclusion", ""))[:900]
        llm_best = str(out.get("best", ""))
        for h in hyps:
            if h["id"] in seeded_cause and h["cause"] != seeded_cause[h["id"]]:
                # a seeded hypothesis keeps its wording, prediction included: a rewording dropped "(predicts: the
                # listed rules do not include that TEID)" and made the claim unrefutable (benchmark 2026-09-28)
                h["cause"] = seeded_cause[h["id"]]
            h["against"] += [c for c in refuted.get(h["id"], []) if c not in h["against"]]   # falsified stays so
            h["support"] += [c for c in pinned.get(h["id"], []) if c not in h["support"]]
        verdict, best, why = status(hyps, llm_best)
        review_note: list[str] = []
        if verdict != "proven":
            # a candidate with check-backed support killed only by contradictions: review those
            # contradictions — the review otherwise runs only on claimed proofs, so ONE misread quote could block the
            # right answer forever (benchmark 2026-09-27: "routectl is programming BESS" killed the true route cause)
            killed = [h for h in hyps if not h.get("merged_into") and h["against"]
                      and any(c["id"].startswith("check:") for c in h["support"])      # check-backed support
                      and any(c.get("by") != "falsifier" for c in h["against"])]
            if killed:
                k = max(killed, key=lambda h: len({c["id"] for c in h["support"]}))
                mine = [c for c in k["against"] if c.get("by") != "falsifier"]
                st.update(phase="reviewing what killed the strongest candidate")
                valid, notes, done_review = _review_citations(root, ev, hyps, k["id"], "against", mine, vetoed)
                if done_review:
                    k["against"] = [c for c in k["against"] if c.get("by") == "falsifier" or c in valid]
                    rejected += notes
                    review_note += notes
                    verdict, best, why = status(hyps, llm_best)
        pending = None
        if verdict == "proven":                             # a claimed proof is reviewed before it is believed
            st.update(phase="reviewing the proof (the falsifier reads all the evidence at the same time)")
            if FALSIFIER != "off":                          # independent reads of the same claim: in parallel
                shadow = copy.deepcopy(hyps)
                sbest = next(h for h in shadow if h["id"] == best["id"])
                pending = (sbest["id"], _POOL.submit(contextvars.copy_context().run, _falsify, root, ev, shadow,
                                                     sbest, None))
            hyps, review_note, reviewed = _review(root, ev, hyps, vetoed)
            rejected += review_note
            verdict, best, why = status(hyps, llm_best)
            if verdict == "proven" and not reviewed:
                verdict, why = "probable", f"proof could not be reviewed ({review_note[-1] if review_note else '?'})"
            st["reviewed"] = verdict == "proven"
            config.log("INVESTIGATE", f"{agent} proof review: {len(review_note)} citation(s) rejected -> {verdict}"
                                      + (f" | {review_note[:2]}" if review_note else ""))
        if verdict == "proven" and FALSIFIER != "off":      # then: can it be broken with ANY of the evidence?
            st.update(phase="falsifying the proof")
            if pending and pending[0] == best["id"]:        # it ran alongside the review, on the same claim
                found, fal = pending[1].result()
                _apply_revivals(hyps, fal, vetoed)
            else:
                found, fal = _falsify(root, ev, hyps, best, vetoed)
            fal.pop("_revived", None)
            st["falsification"] = fal
            from TossiANAF_core import metrics
            unconfirmed = False
            if found:                                       # a break needs a second, independent judgement
                confirmed, cnotes, creviewed = _review_citations(root, ev, hyps, best["id"], "against", found, vetoed)
                fal["confirmed_by_review"] = creviewed
                if not creviewed:
                    unconfirmed, found = True, []
                else:
                    fal["rejected_by_review"] = cnotes
                    found = [x for x in found if x in confirmed]
                    rejected += [f"falsifier contradiction not confirmed — {n}" for n in cnotes]
            claimed, fal_notes = best, []
            if found:                                       # the claim shown false: it stays false next rounds
                refuted.setdefault(claimed["id"], []).extend(found)
                claimed["against"] += found
                fal_notes += [f"falsifier: {claimed['id']} contradicted — [{x['id']}] {x['quote'][:120]!r} "
                              f"shows false: {x['claim'][:100]}" for x in found]
            fal_notes += [f"falsifier: refutation of {x}" for x in fal.get("revived") or []]
            review_note += fal_notes                        # sent back to the prover next round
            rejected += fal_notes                           # and kept in the record
            if found or fal.get("revived"):
                verdict, best, why = status(hyps, llm_best)
            if not fal["ran"]:
                verdict, why = "probable", f"proof could not be falsification-tested ({fal.get('error', '?')})"
                outcome = "unavailable"
            elif unconfirmed:
                verdict, why = "probable", "the falsifier contradicted the proof and no review could confirm or reject it"
                outcome = "unconfirmed"
            elif found:
                outcome = "broken"
            elif verdict != "proven":
                outcome = "alternative-revived"
            else:
                # shared support is kept in the report, not the rule: a proof already needs every alternative refuted,
                # and the falsifier re-checks each refutation — support shared with an alternative misleads only when
                # that alternative's refutation is bogus, which is caught above (benchmark 2026-09-27: the rule as a
                # gate downgraded the true subscriber proof twice)
                outcome = "survived"
            st["reviewed"] = verdict == "proven"
            fal["outcome"] = outcome                        # the one-line answer the portal shows
            metrics.inc("tossi_anaf_falsifications_total", outcome=outcome, model=str(fal.get("model")))
            config.log("INVESTIGATE", f"{agent} falsification ({fal.get('model')}): {outcome} -> {verdict}"
                                      + (f" | {fal['contradicted'][:2]}" if fal["contradicted"] else ""))
        reason = f"{why}; {reason}" if note else why
        st.update(hypotheses=hyps, status_now=verdict, reason=reason, conclusion=conclusion,
                  rejected_citations=rejected[-10:])
        verdict_note = _todo(verdict, why, best, hyps, round_rej + review_note)
        again = repeats_of_failed(hyps, book)
        if again and verdict != "proven":
            verdict_note += " REPEATED IDEAS: " + " | ".join(again)
            rejected += [f"repeat: {a}" for a in again]
        book = notebook_update(agent, root, hyps, done, ev, verdict, best, attempt, model)
        config.log("INVESTIGATE", f"{agent} {root['fact']['id']} round {rnd}: {verdict} "
                                  f"({best['id'] + ' ' + best['cause'][:90] if best else '-'}) | {reason[:120]}")
        sig = _ledger_sig(verdict, hyps)
        stalled = stalled + 1 if sig == last_sig else 0
        last_sig = sig
        if verdict != "proven" and (chk or repeat) and stalled >= STALL_ROUNDS - 1:
            reason += f"; stopped: the ledger did not change in {STALL_ROUNDS} rounds (the checks add nothing new)"
            break
        if repeat and verdict != "proven" and repeats < MAX_REPEATS and rnd < max_rounds:
            repeats += 1
            verdict_note += (f" Your requested check REPEATS one already run ({repeat.split(' — ')[0]}): its result is "
                             f"in the evidence above — read it there. Request a DIFFERENT check (another container or "
                             f"pod, the other end of the link, a ConfigMap, events, a log search with another pattern) "
                             f"or conclude.")
            continue
        if chk:
            repeats = 0
        if not chk and verdict != "proven" and not note and pushbacks < MAX_PUSHBACKS and rnd < max_rounds:
            # it wants to stop short of proof: send the exact gap back instead of accepting the guess
            pushbacks += 1
            verdict_note += (" You set \"check\": null but the ledger is NOT proven. Request the check that closes "
                             "the gap above; only if no available check could possibly do it, set null again and "
                             "name the missing capability in the conclusion.")
            continue
        if verdict == "proven" or not chk:
            if not chk and verdict != "proven" and not note:
                reason += "; the LLM has no further check that could separate the hypotheses"
            break
        if rnd == max_rounds:                               # no round left to evaluate another check
            reason += f"; stopped after {max_rounds} rounds (next check {chk['tool']} {chk['args']} not run)"
            break
        for c in chks:                                      # up to 3 separating checks in one round
            do(c["tool"], c["args"], c.get("expect", ""))
        latest = f"check:{len(done) - 1}"
    _finish(st, agent, fid, root, ev, hyps, verdict, best, reason, conclusion, done, rejected, t0)


def _tell_master_stuck(agent: str, rid: str, summary: str) -> None:
    def go():
        try:
            from TossiANAF_core import actgate, psop_driver
            psop_driver.call(actgate.MASTER_AGENT, "incident-event",
                             {"root": rid, "kind": "stuck", "from": agent, "detail": summary[:600]}, timeout_s=15)
        except Exception:  # noqa: BLE001
            pass
    threading.Thread(target=go, daemon=True).start()


def _notebook_close(st: dict, agent: str, root: dict, verdict: str, best: dict | None) -> None:
    """An attempt ended: count it, judge whether it made progress (a proof, a better verdict, or a cause no earlier
    attempt had), and mark the fault STUCK when attempts — TelecomGPT's among them — stop moving."""
    rid = root["fact"]["id"]
    book = memory.load_notebook(agent, rid)
    attempt, model = int(st.get("attempt") or 1), _MODEL.get()
    before = [t for t in book.get("tried") or [] if int(t.get("attempt") or 0) < attempt]
    prev = book.get("best") or {}
    cause = (best or {}).get("cause") or ""
    # progress = a proof, or a CAUSE that is better than or different from what earlier attempts had. An attempt that
    # ends with no cause at all is no progress (it was counted as progress: undetermined outranked "nothing yet")
    progress = bool(verdict == "proven" or (cause and (_RANK.get(verdict, 0) > _RANK.get(prev.get("status"), 0)
                                                       or not any(same_cause(cause, t["cause"]) for t in before))))
    book["attempts"] = max(int(book.get("attempts") or 0), attempt)
    book["models"] = sorted(set(book.get("models") or []) | {model})
    book["method"] = METHOD_VERSION
    book["no_progress"] = 0 if progress else int(book.get("no_progress") or 0) + 1
    if cause and _RANK.get(verdict, 0) >= _RANK.get(prev.get("status"), 0):
        book["best"] = {"cause": cause[:300], "status": verdict, "attempt": attempt, "model": model}
    book["ev_sig"] = _ev_sig(root)
    ladder_done = "second" in book["models"] or not (SECOND_OPINION and config.DIAG_LLM_BASE_URL)
    if verdict == "proven":
        book.update(stuck=False, no_progress=0)
    elif book["no_progress"] >= STUCK_AFTER and ladder_done and not book.get("stuck"):
        b = book.get("best") or {}
        summary = (f"no progress in {book['attempts']} attempts by {' + '.join(book['models'])}; best so far: "
                   f"{b.get('cause') or 'none'} ({b.get('status') or '-'}); {len(book.get('tried') or [])} causes "
                   f"tried and not proven, {len(book.get('checks') or [])} checks run")
        book.update(stuck=True, stuck_at=time.time(), stuck_summary=summary)
        st["stuck"] = summary
        config.log("INVESTIGATE", f"{agent} {rid} STUCK — {summary}; no more model time until what is observed "
                                  f"changes")
        _tell_master_stuck(agent, rid, summary)
    memory.save_notebook(agent, rid, book)


def _finish(st, agent, fid, root, ev, hyps, verdict, best, reason, conclusion, done, rejected, t0) -> None:
    try:
        if st.get("llm_down"):
            # no model answered (2026-10-19: both model servers down; two such "attempts" marked faults STUCK — "no
            # more model time" — so nothing was retried when the models came back). Not counted: tried again later
            config.log("INVESTIGATE", f"{agent} {root['fact']['id']}: no model answered — not counted as an attempt; "
                                      f"investigated again once a model answers")
        elif not st.get("yielded"):                      # a pause for a more urgent fault is not a failed attempt
            _notebook_close(st, agent, root, verdict, best)
    except Exception as e:  # noqa: BLE001
        config.log("INVESTIGATE", f"{agent} notebook not closed: {e}")
    brief = [{"n": d["n"], "tool": d["tool"], "args": d["args"], "ok": d["ok"], "expect": d.get("expect", ""),
              "excerpt": ev.get(f"check:{d['n']}", {}).get("text", "")[:400]} for d in done]
    proof = [f"{c['id']}: {c['quote']}" for c in (best or {}).get("support", [])]
    ruled_out = [{"id": h["id"], "cause": h["cause"], "by": [f"{c['id']}: {c['quote']}" for c in h["against"]]}
                 for h in hyps if h is not best and h["against"]]
    merged = [{"id": h["id"], "cause": h["cause"], "into": h["merged_into"], "why": h.get("merge_why", "")}
              for h in hyps if h is not best and h.get("merged_into") and not h["against"]]
    open_ = [{"id": h["id"], "cause": h["cause"]} for h in hyps
             if h is not best and not h["against"] and not h.get("merged_into")]
    st.update(status=verdict, phase="finished", finished=time.time(), seconds=round(time.time() - t0, 1),
              cause=(best or {}).get("cause"), best=(best or {}).get("id"), proof=proof, ruled_out=ruled_out,
              open=open_, indistinguishable=merged, reason=reason, conclusion=conclusion, checks=brief, hypotheses=hyps,
              rejected_citations=rejected[-10:], model=_MODEL.get(), model_name=_USED.get() or config.LLM_MODEL)
    if st.get("yielded"):
        config.log("INVESTIGATE", f"{agent} {root['fact']['id']} PAUSED after {st['seconds']}s ({st['yielded']}); "
                                  f"the notebook keeps its {len(done)} checks — it resumes when the budget allows")
        return
    if best and best["id"] in (st.get("benign_ids") or []) and verdict == "proven" \
            and root["fact"]["id"].startswith("log-anomaly:"):
        # the LLM showed this pattern is normal: remember it, so triage never sends it to an LLM again
        memory.remember_benign(root["fact"]["id"].split(":", 1)[1], f"{verdict}: {conclusion[:300]}")
        st["benign"] = True
    record = {"status": verdict, "cause": st["cause"], "conclusion": conclusion, "proof": proof, "method": METHOD_VERSION,
              "ruled_out": ruled_out, "open": open_, "indistinguishable": merged, "reason": reason,
              "verifier": VERIFIER, "reviewed": bool(st.get("reviewed")), "falsification": st.get("falsification"),
              "checks_brief": [{"tool": b["tool"], "args": b["args"], "ok": b["ok"]} for b in brief]}
    try:
        memory.save_diagnosis(agent, fid, root["fact"]["id"], st["key"], verdict, st["cause"] or "", record)
        st["stored"] = ["sqlite:diagnoses"]
    except Exception as e:  # noqa: BLE001
        st["stored_error"] = f"sqlite: {e}"
    semantic.remember_incident(
        agent, fid, {"probableCause": st["cause"] or "undetermined", "eventType": "diagnosis"},
        [f"{root['fact']['id']}: {str(root['fact'].get('evidence', ''))[:300]}", *proof[:5]],
        f"DIAGNOSIS {verdict.upper()} [verifier {VERIFIER}]: {st['cause'] or 'cause not determined'}. {conclusion[:250]} "
        f"(diagnosis only — no fix applied)", False)
    st.setdefault("stored", []).append("milvus:incident (worked=false)")
    config.log("INVESTIGATE", f"{agent} {root['fact']['id']} FINISHED {verdict.upper()} in {st['seconds']}s: "
                              f"{st['cause']} | {reason[:160]}")


def _safe_run(st, *a) -> None:
    try:
        with config.correlation(st.get("key")):          # every LLM call of this investigation carries its id
            _run(st, *a)
    except Exception as e:  # noqa: BLE001 — never leave an investigation "running" forever
        st.update(status="undetermined", phase="finished", finished=time.time(),
                  reason=f"investigation crashed: {type(e).__name__}: {e}")
        config.log("INVESTIGATE", f"crashed: {type(e).__name__}: {e}")
    finally:
        from TossiANAF_core import metrics
        role = _MODEL.get()
        metrics.inc("tossi_anaf_investigations_total", status=st.get("status") or "unknown", model=role)
        metrics.observe("tossi_anaf_investigation_seconds",
                        float(st.get("finished") or time.time()) - float(st.get("started") or time.time()), model=role)


# the MASTER owns the budget of background investigations (one agent per fault system-wide, a few at once, the
# most urgent first — master_agent/llm_budget.py): an investigation starts only with its permit
BUDGET = os.getenv("TOSSIANAF_LLM_BUDGET", "on").lower() in ("on", "1", "true", "yes")
_HELD: set[str] = set()              # roots this agent holds a permit for
_WAIT_SAID: dict[str, str] = {}      # last "waiting" reason logged per occurrence (log changes, not every cycle)


# priority classes of background investigations (the operator's order, 2026-09-30): what hits a LIVE gNB / UE first;
# the operator's intents never queue at all (their own LLM lane); then a broken core function; then other faults; last
# the log anomalies and old-crash post-mortems — they run only when nothing else waits
LIVE, CORE_FN, NEW, RETRY, BACKGROUND, IDLE = 4, 3, 2, 1, 0, -1   # IDLE: a WARN pattern — only on a free place
LIVE_MAX = 7                      # LIVE .. LIVE_MAX: severity by how many live UE / datapath facts the fault breaks
_LIVE_FACTS = ("ue:", "ue-journey:", "ue-service:", "pdu:", "ng-setup", "hop:", "bess-session:", "bess-uplink:",
               "bess-downlink:", "upf-route-to-gnb", "host-ue-return:")


def _priority(facts: list[dict], rid: str, retry: bool, seed: dict | None = None) -> int:
    """LIVE = a gNB is connected and the fault IS or explains a failing UE/gNB service (or it is the user-plane
    datapath those UEs use); CORE_FN = it breaks a core function; NEW / RETRY otherwise; BACKGROUND = a log anomaly
    or a post-mortem of an old crash."""
    if (seed or {}).get("idle"):
        return IDLE
    if rid.startswith("log-anomaly:") or (seed or {}).get("triage") or (seed or {}).get("postmortem"):
        return BACKGROUND
    try:
        from TossiANAF_core import actgate, causality
        ca = causality.analyze(facts)
        fx = actgate._effects(ca, rid) | {rid}
        failing = {f["id"] for f in facts if f.get("status") == "fail"}
        live = gnb_connected(facts)
        if live is None:          # the gNB read lags a cycle after a restart: a UE with a session IS live traffic
            live = any((f.get("id") == "smf-sessions" and f.get("ue_ips")) or
                       (str(f.get("id", "")).startswith("ue:") and f.get("status") == "ok") for f in facts)
        hits = sum(1 for x in fx if x in failing and (x.startswith(_LIVE_FACTS) or x.startswith(USER_PLANE)))
        if live and hits:
            # severity INSIDE the live class: the more of the live UEs' facts it breaks, the higher (live 2026-09-30:
            # the fault behind a UE's two dead return paths waited first-come-first-served behind two lesser ones)
            return LIVE + min(LIVE_MAX - LIVE, hits - 1)
        hit = {f["id"] for f in actgate.service_failures(facts)}
        if hit & fx:
            return CORE_FN
    except Exception:  # noqa: BLE001
        pass
    return RETRY if retry else NEW


NOISE_GATE = os.getenv("TOSSIANAF_NOISE_GATE", "on").lower() in ("on", "1", "true", "yes")


NOISE_MIN_AGE_S = int(os.getenv("TOSSIANAF_NOISE_MIN_AGE_S", "60"))


def _not_worth_the_model(facts: list[dict], rid: str, seed: dict | None) -> str:
    """'' = investigate; else why this root gets no model time: it breaks no live UE / gNB service and no core function
    (a side issue — noticed, not investigated), or every live fact it breaks is also broken by a cause perception
    MEASURED (a sibling symptom: that cause is repaired first, and this one is judged again after)."""
    if not NOISE_GATE or (seed or {}).get("hypotheses") or (seed or {}).get("operator"):
        return ""
    prio = _priority(facts, rid, False, seed)
    if prio < CORE_FN:
        return ("noticed, not investigated: it breaks no live UE / gNB service and no core function — no model time "
                "for a side issue (it is investigated if it starts to)")
    root = next((f for f in facts if f.get("id") == rid), {})
    age = time.time() - float(root.get("first_failed_at") or time.time())
    if prio < LIVE and age < NOISE_MIN_AGE_S:
        # live 2026-10-16: an image pull that failed for seconds during a roll got a full LLM investigation; a fault
        # that breaks no live service is investigated once it has lasted (a transient clears itself first)
        return (f"noticed, not investigated yet: failing for {age:.0f}s and no live service is down — model time once "
                f"it has lasted {NOISE_MIN_AGE_S}s")
    try:
        from TossiANAF_core import actgate, causality
        ca = causality.analyze(facts)
        failing = {f["id"] for f in facts if f.get("status") == "fail"}
        mine = {x for x in actgate._effects(ca, rid) if x in failing and x.startswith(_LIVE_FACTS)}
        measured = [r["fact"]["id"] for r in ca["roots"] if r["fact"].get("cause_measured")
                    and r["fact"]["id"] != rid and r["fact"].get("status") == "fail"]
        for m in measured:
            if mine and mine <= (actgate._effects(ca, m) | {m}):
                return (f"noticed, not investigated: every live fact it breaks ({sorted(mine)[:4]}) is also broken by "
                        f"{m}, whose cause is measured — that is repaired first")
    except Exception:  # noqa: BLE001 — never block an investigation on this check
        return ""
    return ""


def _permit(domain, rid: str, fid: str, prio: int) -> tuple[bool, str]:
    if not BUDGET:
        return True, ""
    try:
        from TossiANAF_core import actgate, psop_driver
        r = psop_driver.call(actgate.MASTER_AGENT, "investigation-lease",
                             {"op": "acquire", "holder": domain.name, "root": rid, "fault": fid, "priority": prio},
                             timeout_s=10)
    except Exception:  # noqa: BLE001 — no A2A-T client: the same as an unreachable master
        r = None
    if r is None:                    # the master unreachable: never stall diagnosis — one local investigation at a time
        busy = any(x.get("phase") != "finished" for x in _runs.values())
        return (not busy), "the master is unreachable — one investigation at a time on this agent"
    if r.get("granted"):
        _HELD.add(rid)
    _attributed(domain.name, rid, r)
    return bool(r.get("granted")), str(r.get("reason") or "")


_ATTR_SAID: dict[str, str] = {}


def _attributed(agent: str, rid: str, r: dict) -> None:
    """The master found this root to be a consequence of a failing root elsewhere (causality over every agent's facts):
    say so once — the cross-domain attribution — and keep the model for causes."""
    ups = r.get("explained_by") or []
    if not ups:
        _ATTR_SAID.pop(rid, None)
        return
    sig = ",".join(sorted(str(u.get("id")) for u in ups))
    if _ATTR_SAID.get(rid) != sig:
        _ATTR_SAID[rid] = sig
        config.log("CROSS-DOMAIN", f"{agent} {rid} is a consequence of " + "; ".join(
            f"{u.get('id')} (owner {u.get('owner')}): {str(u.get('evidence') or '')[:140]}" for u in ups[:2])
            + " — no model time spent here; the cause's owner heals it")


def _cleared(fid: str, since: float) -> bool:
    from TossiANAF_core import perception
    return perception.cleared_since(fid, since)


def _renew_permit(agent: str, rid: str, prio: int) -> str:
    """Between two rounds: keep the permit, or give it up to a MORE urgent fault the master has waiting (-> why).
    The master unreachable: go on (the permit expires on its own)."""
    if not BUDGET or rid not in _HELD:
        return ""
    try:
        from TossiANAF_core import actgate, psop_driver
        r = psop_driver.call(actgate.MASTER_AGENT, "investigation-lease",
                             {"op": "acquire", "holder": agent, "root": rid, "priority": prio}, timeout_s=10)
    except Exception:  # noqa: BLE001
        return ""
    if r:
        _attributed(agent, rid, r)
    if r and r.get("yield"):
        _HELD.discard(rid)                               # the master already took it back
        return str(r.get("reason") or "a more urgent fault is waiting")
    return ""


def _release_permit(domain, rid: str) -> None:
    if not BUDGET or rid not in _HELD:
        return
    _HELD.discard(rid)
    from TossiANAF_core import actgate, psop_driver
    threading.Thread(target=psop_driver.call, daemon=True,
                     args=(actgate.MASTER_AGENT, "investigation-lease",
                           {"op": "release", "holder": domain.name, "root": rid})).start()


def _run_then_release(st, domain, *a) -> None:
    try:
        _safe_run(st, domain, *a)
    finally:
        _release_permit(domain, st["root"])


# ---- what only live traffic can verify -------------------------------------------------------------------------------
# the operator's rule (2026-09-29): a fault in the user-plane DATAPATH (routes, BESS rules, per-hop forwarding) gets no
# model time and no action while no gNB is connected — whether a fix there is right can only be verified with a UE
# passing packets. The model's time goes to what already shows in KPIs / logs and breaks FUTURE connections (the NRF,
# the SMF): live, the UPF agent spent 8 min on a night-old bessd crash while the NRF fault waited. An empty BESS
# pipeline or a PFCP association is NOT in this set: those show on N4 now.
USER_PLANE = ("routectl-connected", "bess-access-routes", "bess-core-routes", "bess-session:", "bess-uplink:",
              "bess-downlink:", "bess-drops", "bess-view", "hop:", "upf-route-to-gnb", "upf-next-hops",
              "host-upf-route-", "l2-adjacency-", "host-neighbor-", "host-ue-pool-", "host-ue-return:", "host-ip-forward")
_DATAPATH_EVENTS = ("restart:bessd", "restart:routectl")
_DATAPATH_CONTAINERS = ("bessd", "routectl")


def gnb_connected(facts: list[dict]) -> bool | None:
    f = next((f for f in facts if f.get("id") == "gnb-n2"), None)
    return None if f is None or f.get("status") not in ("ok", "fail") else f["status"] == "ok"


def needs_live_traffic(root: dict, facts: list[dict]) -> str:
    """'' — or why this root waits for a gNB: it is a user-plane datapath fault and none is connected."""
    if gnb_connected(facts) is not False:
        return ""
    f = root["fact"]
    rid, fx = f["id"], list(root.get("explains") or [])
    datapath = (rid.startswith(USER_PLANE)
                or (rid.startswith(_DATAPATH_EVENTS) and all(e.startswith(USER_PLANE) for e in fx))
                or (rid.startswith("log-anomaly:") and str(f.get("container") or "") in _DATAPATH_CONTAINERS))
    if not datapath:
        return ""
    return (f"{rid} is a user-plane datapath fault and no gNB is connected: a fix there can only be verified with a UE "
            f"passing packets — deferred until a gNB connects (no model time, no action)")


def _model_for(attempt: int) -> str:
    """THE LADDER: Qwen first; an attempt that did not prove the cause is taken up by the RCA model (TelecomGPT) with
    Qwen's notebook; then Qwen again with both notebooks, and so on."""
    return "second" if attempt % 2 == 0 and SECOND_OPINION and _second_up() else "primary"


def _run_as(model: str, st: dict, domain, *a) -> None:
    _MODEL.set(model)
    _with_references(domain, a)
    with config.live_lane(int(st.get("priority") or 0) >= CORE_FN):   # a live / core fault: the pool's live lane
        _run_then_release(st, domain, *a)


def _with_references(domain, a: tuple) -> None:
    """The investigation's references, computed in its own thread (the knowledge base may be slow): seed['references'].
    a = (facts, root, fid, seed)."""
    try:
        facts, root, fid, seed = a[0], a[1], a[2], a[3]
        if not isinstance(seed, dict) or seed.get("references"):
            return
        import types
        from TossiANAF_core import refs
        f = root["fact"]
        d = types.SimpleNamespace(fault_id=fid or f"fact:{f['id']}", rca_struct={},
                                  evidence=[f"{f['id']} FAILED [{f.get('severity') or 'high'}]: {f.get('evidence') or ''}"])
        seed["references"] = refs.compute(d, domain, facts)
    except Exception as e:  # noqa: BLE001 — references never block an investigation
        config.log("REFS", f"investigation references skipped ({type(e).__name__}: {str(e)[:100]})")


def _open_notebook(agent: str, root: dict, key: str) -> dict:
    """This occurrence's notebook. A NEW occurrence of the root (it cleared and failed again) starts a fresh one —
    its cause may differ — keeping only the earlier best result as a hint."""
    rid = root["fact"]["id"]
    book = memory.load_notebook(agent, rid)
    if book.get("occurrence") != key:
        # what was tried and WHY it failed stays useful for the same fault (the model may still propose it again with
        # NEW evidence); the attempt count, the stuck mark and old check results (the state may have changed) reset
        book = {"occurrence": key,
                "tried": [{**t, "earlier_occurrence": True} for t in book.get("tried") or []][-NB_MAX_TRIED:],
                **({"earlier_occurrence_best": book.get("best")} if book.get("best") else {})}
        memory.save_notebook(agent, rid, book)
    return book


def _fix_pending(fid: str) -> bool:
    """This fault was handed to the executor (its fix proposed / waiting for the operator's approval) within the
    hand-off window: investigating it again would spend a model slot on a question already answered (live 2026-09-30:
    the stale SMF registration was re-investigated while its deregistration waited for approval, and the UE's
    internet fault waited for that slot)."""
    try:
        from TossiANAF_core import remediation
        return time.time() - float(remediation._HANDOFFS.get(fid, 0)) < 900
    except Exception:  # noqa: BLE001
        return False


def _restored(key: str, rid: str, fid: str, attempt: int) -> dict | None:
    """This occurrence's FINISHED investigation from the diagnoses store, after an agent restart: it stands (a probable
    or proven cause is not re-investigated because the process restarted — live 2026-09-30 a redeploy cost a finished
    ue-ip-pool diagnosis 6 more minutes of the model). Same evidence standard only; the retry timing still applies."""
    try:
        got = memory.diagnosis_of(key)
    except Exception:  # noqa: BLE001
        return None
    rec = (got or {}).get("record") or {}
    if (not got or rec.get("verifier") != VERIFIER or rec.get("method", METHOD_VERSION) != METHOD_VERSION
            or got.get("status") not in ("proven", "probable", "undetermined")):
        return None
    return {"key": key, "root": rid, "fault_id": fid, "status": got["status"], "phase": "finished",
            "cause": got.get("cause") or rec.get("cause"), "proof": rec.get("proof") or [],
            "ruled_out": rec.get("ruled_out") or [], "open": rec.get("open") or [],
            "conclusion": rec.get("conclusion") or "", "reason": rec.get("reason") or "",
            "reviewed": rec.get("reviewed"), "started": got["ts"], "finished": got["ts"], "attempt": attempt,
            "restored": True}


def start(domain, facts: list[dict], root: dict, fid: str, seed: dict) -> dict:
    """Start (once per occurrence) or return the investigation of this root. Never blocks for long: a start needs
    the master's permit (the shared model's budget); without it the answer is 'waiting' and why. A STUCK fault (its
    attempts, TelecomGPT's among them, stopped making progress) gets no more model time until what is observed
    changes."""
    key, rid = occurrence(domain.name, root["fact"]), root["fact"]["id"]
    rf = root["fact"]
    if rf.get("cause_measured") and rf.get("status") == "fail" and not rf.get("event"):
        # a check that MEASURES its own cause completely (numbers + the missing piece, re-checked after any fix): there
        # is nothing deeper to find — live 2026-09-30 the MSS check was investigated for 370 s, twice, ending
        # 'undetermined' while its evidence already said everything. The fix is still chosen by the model and verified
        with _lock:
            st = _runs.get(key)
            if st and st.get("measured"):
                return st
            ev = str(rf.get("evidence") or "")
            st = _runs[key] = {"key": key, "root": rid, "fault_id": fid, "status": "proven", "phase": "finished",
                               "measured": True, "cause": ev[:400], "proof": [f"{rid}: {ev[:300]}"],
                               "conclusion": f"measured by perception ({rf.get('source')}): {ev[:500]}",
                               "reason": "the perception check measured this cause itself — no investigation needed",
                               "reviewed": True, "started": time.time(), "finished": time.time(), "attempt": 1,
                               "priority": _priority(facts, rid, False, seed)}
        config.log("INVESTIGATE", f"{domain.name} {rid}: cause measured by perception — proven without the model")
        return st
    quiet = _not_worth_the_model(facts, rid, seed)
    if quiet:
        # NOISE vs IMPORTANT (operator 2026-10-15: "it diagnoses unnecessary things"; measured: 304 model rounds in 6 h on
        # one agent's side issues): the model is spent on what breaks a live UE / gNB or a core function, and not on a
        # sibling symptom of a cause already measured. The fault stays visible; it is not investigated.
        if _WAIT_SAID.get(key) != quiet:
            _WAIT_SAID[key] = quiet
            config.log("INVESTIGATE", f"{domain.name} {rid}: {quiet}")
        return {"key": key, "root": rid, "fault_id": fid, "status": "noticed", "phase": "waiting", "reason": quiet,
                "deferred": True, "noticed": True, "started": time.time()}
    defer = needs_live_traffic(root, facts)
    if defer:
        if _WAIT_SAID.get(key) != defer:
            _WAIT_SAID[key] = defer
            config.log("INVESTIGATE", f"{domain.name} {rid}: {defer}")
        return {"key": key, "root": rid, "fault_id": fid, "status": "deferred", "phase": "waiting", "reason": defer,
                "deferred": True, "started": time.time()}
    try:
        book = _open_notebook(domain.name, root, key)
    except Exception:  # noqa: BLE001 — no memory: investigate without a notebook
        book = {}
    same_method = book.get("method") == METHOD_VERSION      # a stored result counts only under the current method
    if book.get("method") != METHOD_VERSION and (book.get("attempts") or book.get("stuck")):
        # the attempts so far ran an older investigation method: they say nothing about what this one can do — the
        # ladder starts over (what they refuted, and why, stays in the notebook)
        book.update(stuck=False, no_progress=0, models=[], method=METHOD_VERSION)
        try:
            memory.save_notebook(domain.name, rid, book)
        except Exception:  # noqa: BLE001
            pass
        config.log("INVESTIGATE", f"{domain.name} {rid}: the investigation method changed ({METHOD_VERSION}) — "
                                  f"its {book.get('attempts')} earlier attempt(s) no longer count toward STUCK")
    # STUCK needs attempts that did something: a book with no check, no cause tried and no best cause never had a model
    # answer (the models were down) — it was never investigated, so it is not stuck
    worked = bool(book.get("checks") or book.get("tried") or (book.get("best") or {}).get("cause"))
    stuck = (bool(book.get("stuck")) and worked and book.get("ev_sig") == _ev_sig(root)
             and time.time() - float(book.get("stuck_at") or 0) < STUCK_RETRY_S)
    if book.get("stuck") and not stuck:              # what is observed changed (or long enough): try again
        book.update(stuck=False, no_progress=0)
        memory.save_notebook(domain.name, rid, book)
        config.log("INVESTIGATE", f"{domain.name} {rid}: was stuck — the observation changed, taking it up again")
    attempt = int(book.get("attempts") or 0) + 1
    with _lock:
        prev = _runs.get(key)
        if prev is None and same_method:
            prev = _restored(key, rid, fid, max(1, attempt - 1))
            if prev:
                _runs[key] = prev
        if stuck:
            summary = book.get("stuck_summary") or "no progress in the last attempts"
            if prev and prev.get("phase") == "finished":
                prev.update(stuck=summary)
                return prev
            best = book.get("best") or {}
            return {"key": key, "root": rid, "fault_id": fid, "status": best.get("status") or "undetermined",
                    "phase": "finished", "stuck": summary, "cause": best.get("cause"), "attempt": attempt - 1,
                    "reason": f"STUCK — {summary}; waiting for new evidence or the operator", "started": time.time(),
                    "finished": time.time()}
        # an investigation that ended without PROOF, or whose fix FAILED, is taken up again (the feedback loop) —
        # a fix that keeps failing, like an unprovable fault, waits longer each time (never a loop on the shared model)
        since = time.time() - float((prev or {}).get("finished") or (prev or {}).get("started") or 0)
        retry = bool(prev and prev.get("phase") == "finished"
                     and (prev.get("yielded")
                          or (prev.get("fix_failed") and (int(prev.get("attempt") or 1) <= 1 or since > retry_after(prev)))
                          or (prev.get("status") != "proven" and since > retry_after(prev))))
        if prev and not retry:
            return prev
        if prev and _fix_pending(fid) and not prev.get("fix_failed"):
            return prev                   # its fix is with the executor / waiting for the operator: no second look now
    if not ENABLED or not config.llm_enabled():
        with _lock:
            st = _runs[key] = {"key": key, "root": rid, "fault_id": fid, "status": "undetermined", "phase": "finished",
                               "started": time.time(), "finished": time.time(),
                               "reason": "investigation disabled" if not ENABLED else "no LLM configured"}
        return st
    prio = _priority(facts, rid, retry, seed)
    ok, why = _permit(domain, rid, fid, prio)
    if not ok:
        if _WAIT_SAID.get(key) != why:
            _WAIT_SAID[key] = why
            config.log("INVESTIGATE", f"{domain.name} {rid}: waiting — {why}")
        return {"key": key, "root": rid, "fault_id": fid, "status": "waiting", "phase": "waiting", "reason": why,
                "started": time.time(), "attempt": attempt}
    _WAIT_SAID.pop(key, None)
    model = _model_for(attempt)
    with _lock:
        cur = _runs.get(key)
        if cur is not None and cur is not prev and cur.get("phase") != "finished":
            return cur                   # started by another thread meanwhile (it releases the permit when done)
        st = _runs[key] = {"key": key, "root": rid, "fault_id": fid, "status": "running",
                           "phase": "starting", "round": 0, "started": time.time(), "attempt": attempt,
                           "model": model, "priority": prio}
        for k in sorted(_runs, key=lambda k: _runs[k]["started"])[:-20]:
            _runs.pop(k, None)
    seed = dict(seed or {})
    if retry and prev.get("fix_failed"):             # a PROVEN cause whose fix failed: re-test it (the notebook holds
        seed["prior_attempt"] = {"attempt": prev.get("attempt", 1), "status": prev.get("status"),   # the rest)
                                 "cause": prev.get("cause"), "conclusion": str(prev.get("conclusion") or "")[:600],
                                 "fix_failed": prev.get("fix_failed")}
    if attempt > 1:
        config.log("INVESTIGATE", f"{domain.name} {rid}: attempt {attempt} by the "
                                  f"{'RCA model (TelecomGPT)' if model == 'second' else 'primary model'}, starting "
                                  f"from the notebook ({len(book.get('tried') or [])} causes already tried)")
    threading.Thread(target=_run_as, args=(model, st, domain, copy.deepcopy(facts), copy.deepcopy(root), fid, seed),
                     daemon=True, name=f"investigate:{key}").start()
    return st


_RESULT = ("status", "cause", "best", "proof", "ruled_out", "open", "indistinguishable", "reviewed", "benign",
           "conclusion", "checks", "hypotheses", "rejected_citations", "reason", "seconds", "stored", "finished")
_RANK = {"proven": 3, "probable": 2, "undetermined": 1}


def mark_failed_fix(key: str, detail: str) -> None:
    """The fix a proven cause led to did not solve it: the next cycle re-investigates (both models), with this."""
    st = _runs.get(key)
    if st:
        st["fix_failed"] = str(detail)[:400]


POSTMORTEM_WINDOW_S = int(os.getenv("AGENT_POSTMORTEM_WINDOW_S", "86400"))


def postmortems(domain, facts: list[dict]) -> list[dict]:
    """Every NF crash is an incident of its own: investigate each crash (restart:<x> with a termination time) of
    this agent ONCE under the current evidence standard — even after the damage is over and it is no longer a
    root of anything. One at a time. -> briefs of this agent's post-mortems (running or finished)."""
    owner = {CP_AGENT: "cp", UPF_AGENT: "upf", "infra-agent": "infra"}.get(_target.role_of(domain.name), "")
    now = time.time()
    busy = any(st.get("postmortem") and st.get("phase") != "finished" for st in _runs.values())
    for f in facts:
        t = f.get("finished_at")
        if not (f["id"].startswith("restart:") and f.get("owner") == owner and t and now - float(t) <= POSTMORTEM_WINDOW_S):
            continue
        key = occurrence(domain.name, f)
        if busy or (key in _runs and not _runs[key].get("yielded")) or memory.diagnosed(key, VERIFIER):
            continue
        st = start(domain, facts, {"fact": {**f, "event": f["status"] != "fail"}, "explains": []}, f"fact:{f['id']}",
                   {"postmortem": True})
        st["postmortem"] = True
        busy = True
    return [{"root": st.get("root"), **brief(st)} for st in _runs.values()
            if st.get("postmortem") and st.get("key", "").startswith(domain.name + "|")]


def brief(st: dict) -> dict:
    keys = ("status", "phase", "round", "reason", "cause", "best", "proof", "ruled_out", "open", "indistinguishable",
            "reviewed", "benign", "triage", "root",
            "conclusion",
            "checks", "hypotheses", "rejected_citations", "seconds", "stored", "stored_error", "key", "status_now",
            "attempt", "model", "model_name", "second_opinion", "fix_failed",      # which try, which model proved it
            "priority",                                                            # live / core / background
            "falsification",                                                       # what tried to break the proof
            "first_reading",                                                       # the root read alone, every kind
            "yielded",                                                             # paused for a more urgent fault
            "stuck")                                                               # no progress: no more model time
    return {k: st[k] for k in keys if k in st}
