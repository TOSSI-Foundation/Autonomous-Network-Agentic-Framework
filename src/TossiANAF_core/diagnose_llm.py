# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
diagnose_llm.py — diagnosis stage 2: WHY did the root cause happen, from perception's facts + what the system
already knows (stored fixes, past incidents in RAG, earlier research) + an LLM, with every claim checked.

Input : the causal root (causality.py) and the failed facts it explains, each with its own evidence.
Knowledge: the engineered/operator/learned runbook for this fault (a stored solution), similar past incidents
           (Milvus RAG), the last research conclusion for this fault (memory).
Output: {why, hypotheses[{cause, supported_by, contradicted_by, likelihood}], best, confidence,
         known_fix_applies, next_check, owner} — rejected unless every fact id it cites was given to it.
Runs once per NEW root (cached by fingerprint), not every perception cycle.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time

from TossiANAF_core import config, knowledge, memory, prompts, semantic, skillrag

CACHE_TTL_S = int(os.getenv("AGENT_DIAG_LLM_TTL_S", "1800"))
USE_DEEP = os.getenv("AGENT_DIAG_LLM_DEEP", "off").lower() in ("on", "1", "true", "yes")
_cache: dict[str, tuple[float, dict]] = {}
# a root whose explanation FAILED (model unreachable / unusable answer) is not asked again at once: 2, 4, 8 … up to
# 30 min. Before this, a failure was not remembered and the same prompt went out every cycle (live 2026-10-13:
# one prompt 7,123 times while the model server refused connections).
FAIL_MIN_S, FAIL_MAX_S = int(os.getenv("AGENT_DIAG_LLM_FAIL_MIN_S", "120")), int(os.getenv("AGENT_DIAG_LLM_FAIL_MAX_S", "1800"))
_failed: dict[str, dict] = {}

_SCHEMA = ('{"why":"<the mechanism in 2-4 sentences; cite fact ids in [brackets]>",'
           '"hypotheses":[{"cause":"<one concrete cause>","supported_by":["<fact id>"],'
           '"contradicted_by":["<fact id>"],"likelihood":<0..1>}],'
           '"best":<index into hypotheses>,"confidence":<0..1>,'
           '"known_fix_applies":<true|false|null>,'
           '"next_check":"<ONE read-only observation that would confirm or refute the best hypothesis>",'
           '"owner":"cp|upf|infra|ran|external"}')


def _compact(f: dict) -> dict:
    out = {"id": f["id"], "status": f["status"], "owner": f.get("owner"), "source": f.get("source"),
           "evidence": str(f.get("evidence", ""))[:360]}
    if f.get("doctrine"):                          # what the TossiKB says about its FAPI / L1 log lines (not evidence)
        from TossiANAF_core import knowledge
        out["doctrine"] = knowledge.doctrine_text(f, 500)
    return out


def _fingerprint(root: dict, effects: list[str]) -> str:
    ev = re.sub(r"\d", "#", str(root["fact"].get("evidence", "")))[:200]
    return hashlib.md5(f"{root['fact']['id']}|{sorted(effects)}|{ev}".encode()).hexdigest()


def _prompt(domain_name: str, root: dict, facts: list[dict], known: dict | None, similar: list,
            prior: dict | None, skills: str = "") -> str:
    rid = root["fact"]["id"]
    fx = set(root["explains"])
    chain = [_compact(root["fact"])] + [_compact(f) for f in facts if f["id"] in fx]
    other = [_compact(f) for f in facts if f["status"] == "fail" and f["id"] != rid and f["id"] not in fx][:8]
    known_txt = (f"A STORED FIX exists for this fault ({known.get('name') or known.get('fault_id')}, source "
                 f"{known.get('source')}): steps {known.get('steps')}. Say whether the evidence fits it.") if known \
        else "No stored fix exists for this fault."
    return (
        f"You are the diagnosis stage of the {domain_name} agent of an autonomous 5G network (TossiANAF).\n"
        f"Perception already established these FACTS (each is a live, checked observation). The deterministic "
        f"root-cause stage found ROOT = {rid}"
        + (" — a PAST EVENT whose damage persists" if root["fact"].get("event") else "")
        + f", which explains {sorted(fx) or 'nothing else'}.\n\n"
        f"{prompts.DATA_RULE}\n\n"
        f"THIS ROOT'S CHAIN (the root and what it explains):\n{prompts.data(json.dumps(chain, indent=1))}\n\n"
        f"OTHER FAILURES — INDEPENDENT roots, NOT caused by this root; never attribute them to it (you may cite "
        f"them only as contradicting evidence):\n{prompts.data(json.dumps(other, indent=1)) if other else 'none'}\n\n{known_txt}\n"
        f"SIMILAR PAST INCIDENTS (RAG; hints, not truth): {prompts.data(json.dumps(similar)[:1500]) if similar else 'none'}\n"
        f"EARLIER RESEARCH ON THIS FAULT: {prompts.data(json.dumps(prior)[:800]) if prior else 'none'}\n"
        + (f"\n{prompts.data(skills)}\n"
           "(The spec/vendor context above is doctrine to reason WITH; it is not a live fact of this system. "
           "Cite a clause inline as e.g. TS 38.321 §5.4 — in parentheses or prose, NEVER in [brackets]; "
           "[brackets] are reserved for the fact ids above. Cite a TossiKB reference (spec:, fapi:, sbi:, "
           "ngap:, nas:, pfcp:, gtpu:, tlv:, bind:, map:, quirk:, code:, log: or repo:path:line) in parentheses EXACTLY as printed above — never "
           "compose or shorten one — and say 'proposed, unreviewed' when a cause rests on a binding or quirk.)\n"
           if skills else "")
        + "\nExplain WHY the root happened and what it means for service. Give 1-3 competing hypotheses for the "
        "underlying cause; for each, list the fact ids that SUPPORT it and those that CONTRADICT it. Use ONLY the "
        "fact ids given above — never invent a fact, a value, a log line or a fix. If the facts cannot tell the "
        "hypotheses apart, say so, lower the confidence, and name the one read-only observation that would.\n"
        f"Return STRICT JSON only:\n{_SCHEMA}")


def _ids(v) -> set[str]:
    return {x.strip() for x in (v if isinstance(v, list) else [v]) for x in str(x).split(",") if x.strip()}


def _validate(out: dict, fact_ids: set[str], chain: set[str] | None = None, kb_seen: str | None = None) -> str:
    """'' when valid, else why the answer is rejected: a cited fact that does not exist, a causal claim
    ("why" / supported_by) about a fact OUTSIDE this root's chain — the root does not explain it — or a TossiKB
    reference the KB did not return in this run (invented)."""
    if not isinstance(out, dict) or not out.get("hypotheses"):
        return "no hypotheses"
    if kb_seen is not None:
        from TossiANAF_core import knowledge
        bad = knowledge.ungrounded(json.dumps(out), kb_seen)
        if bad:
            return f"cites knowledge-base references the KB did not return: {bad[:4]}"
    # a fact outside the chain may be named in "why" only in a sentence that says it is independent/unrelated
    why = set()
    for sent in re.split(r"(?<=[.;])\s+", str(out.get("why", ""))):
        ids = set().union(*[_ids(m) for m in re.findall(r"\[([^\[\]]+)\]", sent)] or [set()])
        if chain is not None and re.search(r"independent|unrelated|not caused|separate|not related", sent, re.I):
            ids &= chain
        why |= ids
    sup = set().union(*[_ids(h.get("supported_by") or []) for h in out["hypotheses"]])
    con = set().union(*[_ids(h.get("contradicted_by") or []) for h in out["hypotheses"]])
    unknown = sorted(c for c in why | sup | con if c not in fact_ids)
    if unknown:
        return f"cites facts that do not exist: {unknown[:5]}"
    outside = sorted(c for c in why | sup if chain is not None and c not in chain)
    if outside:
        return f"attributes facts outside this root's causal chain to it: {outside[:5]}"
    if not any(h.get("supported_by") for h in out["hypotheses"]):
        return "no hypothesis is supported by any fact"
    try:
        c = float(out.get("confidence", -1))
    except (TypeError, ValueError):
        return "confidence is not a number"
    return "" if 0 <= c <= 1 else "confidence out of range"


def explain(domain, facts: list[dict], root: dict, fault_id: str) -> dict:
    """Stage-2 diagnosis for one root. Always returns a dict; `valid` says whether the LLM's answer stands."""
    fp = _fingerprint(root, root["explains"])
    hit = _cache.get(fp)
    if hit and time.time() - hit[0] <= CACHE_TTL_S:
        return {**hit[1], "cached": True}
    base, model, key = ((config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL, config.DIAG_LLM_KEY)
                        if USE_DEEP and config.diag_llm_enabled() else
                        (config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY))
    brief = {"root": root["fact"]["id"], "fault_id": fault_id, "valid": False, "model": None, "cached": True}
    nf = _failed.get(fp)
    if nf and time.time() < nf["retry_at"]:         # failed recently: no prompt, no embedding, no memory reads
        return {**brief, "rejected": f"{nf['why']} — not asked again for {int(nf['retry_at'] - time.time())}s"}
    up, why_not = config.llm_available(base)
    if config.llm_enabled() and not up:             # the model server is known down: don't even build the prompt
        return {**brief, "rejected": why_not}
    known = None
    rb = domain.runbooks.get(fault_id)
    if rb:
        known = {"name": rb.name, "source": rb.source, "steps": [st.action + str(st.args) for st in rb.steps]}
    else:
        lrb = memory.get_learned_runbook(fault_id)
        if lrb:
            known = {"fault_id": fault_id, "source": "learned", "steps": lrb.get("steps")}
    query = f"{root['fact']['id']} {root['fact'].get('evidence', '')} effects: {' '.join(root['explains'])}"
    from TossiANAF_core.investigate import VERIFIER
    similar = [s for s in semantic.recall_similar(query[:1500], k=6) if s.get("fault_id") not in (None, "dbg")
               and not (str(s.get("resolution", "")).startswith("DIAGNOSIS")
                        and f"[verifier {VERIFIER}]" not in str(s.get("resolution", "")))][:4]
    prior = memory.load_research(f"{domain.name}:{fault_id}")
    past = memory.past_diagnoses(domain.name, root["fact"]["id"], verifier=VERIFIER)
    if past:
        prior = {"research": prior, "past_investigations": past}
    # spec/vendor doctrine for THIS root, scoped to the agent's skills (skillrag filters by domain.rag_scope)
    # — so cp pulls core-CP skills, the RAN-L1 agent pulls ran/l1 (+its vendor). Empty when the corpus is
    # unpopulated or the embedder/Milvus is down (the prompt is then exactly as before).
    skills_ctx = ""
    try:
        skills_ctx = skillrag.context_block(query[:1500], k=4, **(getattr(domain, "rag_scope", {}) or {}))
    except Exception:  # noqa: BLE001 — skills are best-effort grounding, never fatal
        skills_ctx = ""
    result = {"root": root["fact"]["id"], "fault_id": fault_id, "known_fix": known, "similar": similar,
              "skills_grounded": bool(skills_ctx),
              "prior_research": ((prior or {}).get("trail") or [None])[-1] if isinstance(prior, dict) else None,
              "valid": False, "model": None}
    if not config.llm_enabled():
        result["rejected"] = "no LLM configured"
        return result
    prompt = _prompt(domain.name, root, facts, known, similar, prior, skills_ctx)
    t0 = time.time()
    try:
        txt = config.chat(base, model, key, prompt, timeout=120)
        out = config.json_object(txt)
    except Exception as e:  # noqa: BLE001
        n = (_failed.get(fp) or {}).get("n", 0) + 1
        result["rejected"] = f"LLM unavailable or not JSON ({type(e).__name__})"
        _failed[fp] = {"n": n, "why": result["rejected"],
                       "retry_at": time.time() + min(FAIL_MAX_S, FAIL_MIN_S * 2 ** (n - 1))}
        config.log("DIAGNOSE:LLM", f"{domain.name}: {result['rejected']} — this root is not asked again for "
                                   f"{int(_failed[fp]['retry_at'] - time.time())}s")
        return result
    _failed.pop(fp, None)
    # what the TossiKB returned for this run (its briefing + the facts' doctrine): a KB reference the answer cites
    # must be in it — fact ids are added so a fact named like a URN is never mistaken for an invented one
    doctrine = [f.get("doctrine") for f in facts if f.get("doctrine")]
    kb_seen = (skills_ctx + json.dumps(doctrine) + " " + " ".join(f["id"] for f in facts)) \
        if (knowledge.LABEL in skills_ctx or doctrine) else None
    why_bad = _validate(out, {f["id"] for f in facts} | {root["fact"]["id"]},
                        {root["fact"]["id"], *root["explains"]}, kb_seen)
    result.update(out, model=model, seconds=round(time.time() - t0, 1), valid=not why_bad)
    if why_bad:
        result["rejected"] = why_bad
    config.log("DIAGNOSE:LLM", f"{domain.name}: root {root['fact']['id']} -> "
                               + (f"REJECTED ({why_bad})" if why_bad else
                                  f"conf {out.get('confidence')} | {str(out.get('why', ''))[:220]}"))
    _cache[fp] = (time.time(), result)
    return result
