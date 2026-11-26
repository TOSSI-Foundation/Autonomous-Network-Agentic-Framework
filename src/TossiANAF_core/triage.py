# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
triage.py — every ERROR/WARN an NF logs reaches diagnosis.

Perception mines every line of every NF into patterns (logpatterns.py) and follows each UE's procedure across
the NFs (ue-journey facts). Triage decides, per signal, what diagnosis does with it:

  benign   the LLM investigated this pattern before and proved it normal behaviour -> skip (memory)
  known    it was diagnosed before (SQLite diagnoses under the current evidence standard) or a proven past
           incident matches it closely (Milvus RAG) -> reuse, no LLM
  unknown  anything else -> an LLM investigation (investigate.py): the LLM asks perception for more (logs
           around a moment, the crashed instance's log, a pod timeline, config, DB...) until it can prove a
           cause or prove it benign; the result is stored, so the next occurrence is known.

Bounded: one triage investigation at a time per agent, each pattern once per REPEAT_S, at most
MAX_PER_HOUR per hour, most severe and newest first.
"""
from __future__ import annotations

import hashlib
import os
import time

from TossiANAF_core import config, logpatterns, memory, semantic, target
from TossiANAF_core.model import fact
from TossiANAF_core.names import CP_AGENT, UPF_AGENT

REPEAT_S = int(os.getenv("AGENT_TRIAGE_REPEAT_S", "21600"))
MAX_PER_HOUR = int(os.getenv("AGENT_TRIAGE_MAX_PER_HOUR", "6"))
RAG_KNOWN = float(os.getenv("AGENT_TRIAGE_RAG_KNOWN", "0.88"))
_seen: dict[str, float] = {}          # fingerprint -> when it was last sent to an LLM investigation
_started: list[float] = []
_OWNER = {CP_AGENT: "cp", UPF_AGENT: "upf", "infra-agent": "infra"}


def fingerprint(nf: str, template: str) -> str:
    return hashlib.md5(f"{nf}|{template}".encode()).hexdigest()[:12]


def signals(facts: list[dict], owner: str) -> list[dict]:
    """Every WARN/ERROR/FATAL pattern anomaly and every failing UE journey this agent perceived."""
    out = []
    for f in facts:
        if f.get("owner") != owner:
            continue
        if f["id"].startswith("log:"):
            nf = f["id"].split(":", 1)[1]
            if f.get("status") != "fail":               # none of its anomalies is tied to a failing service
                continue
            # only the anomalies relevance TIED to a failing service (same moment / same UE-IP-TEID) or crash-level —
            # never every WARN (live 2026-09-30: a phone toggling in and out made ~20 WARN/ERROR patterns, each queued
            # for its own LLM investigation, while the fault that kept the UE off the internet was never looked at)
            for a in f.get("anomalies") or []:
                # WARN too — but IDLE: it uses the model only while nothing else waits, and gives its place up to
                # any new request at its next round (its notebook keeps what it found; it resumes later)
                if a["level"] in ("WARN", "ERROR", "FATAL") or a["kind"] == "silence":
                    out.append({"kind": "log", "nf": nf, "anomaly": a, "fact": f, "fp": fingerprint(nf, a["template"]),
                                "sev": logpatterns._RANK.get(a["level"], 0), "t": a["to"]})
        elif f["id"].startswith("ue-journey:") and f["status"] == "fail":
            first = f.get("first_error") or {}
            tpl = logpatterns.mask(str(first.get("msg", "")))
            out.append({"kind": "ue", "nf": first.get("nf", "?"), "fact": f, "fp": fingerprint("ue", tpl),
                        "sev": 3, "t": float(f.get("since") or time.time()), "template": tpl})
    out.sort(key=lambda x: (x["sev"], x["t"]), reverse=True)
    return out


def classify(agent: str, sig: dict) -> tuple[str, str]:
    fp = sig["fp"]
    b = memory.is_known_benign(fp)
    if b:
        return "benign", b
    from TossiANAF_core.investigate import VERIFIER
    past = memory.past_diagnoses(agent, f"log-anomaly:{fp}", verifier=VERIFIER)
    if any(p["status"] in ("proven", "probable") for p in past):
        return "known", f"diagnosed before: {past[0]['cause']}"
    text = sig.get("template") or sig["anomaly"]["template"]
    for s in semantic.recall_similar(f"{sig['nf']} {text}", k=2):
        if s.get("similarity", 0) >= RAG_KNOWN and str(s.get("resolution", "")).startswith("DIAGNOSIS PROVEN"):
            return "known", f"matches a proven past incident ({s['similarity']}): {str(s.get('resolution'))[:160]}"
    return "unknown", ""


def root_of(sig: dict, owner: str) -> dict:
    """The investigation root for a signal: the anomaly (or the UE's journey) as a failed fact, with the pod
    and container it came from so the playbook and the LLM can ask for more of that log."""
    if sig["kind"] == "ue":
        f = dict(sig["fact"])
        f["id"] = f"log-anomaly:{sig['fp']}"
        return {"fact": {**f, "journey": True}, "explains": []}
    a, lf = sig["anomaly"], sig["fact"]
    ev = f"{logpatterns.describe(a)} | latest line: {a['example'][:260]}"
    return {"fact": fact(f"log-anomaly:{sig['fp']}", False, owner, ev, source=lf.get("source", f"{sig['nf']} log"),
                         scope=lf.get("pod_scope") or lf.get("scope", ""), confidence="medium", since=a["from"],
                         nf=sig["nf"], template=a["template"], kind=a["kind"], level=a["level"],
                         pod=lf.get("pod"), container=lf.get("container")), "explains": []}


def _effect_of(facts: list[dict], sig: dict) -> str:
    """The root fault a log signal is an EFFECT of (causality over this agent's facts): its errors are that fault's
    evidence, investigated with it — not a new unknown of their own."""
    if sig["kind"] != "log":
        return ""
    from TossiANAF_core import causality
    ca = causality.analyze(facts)
    causes = [c for c in (ca.get("explained") or {}).get(sig["fact"]["id"]) or [] if not c.startswith("log")]
    return causes[0] if causes else ""


def _paused(fp: str) -> bool:
    """An investigation of this pattern was paused for a more urgent fault: it resumes (its notebook kept what it found)
    instead of counting as done — a paused run stored no diagnosis, so the pattern looked new the next time."""
    from TossiANAF_core import investigate
    return any(st.get("fp") == fp and st.get("yielded") for st in investigate._runs.values())


def run(domain, facts: list[dict]) -> list[dict]:
    """Start (at most one) LLM investigation for the most severe unknown signal; return the triage view. At most ONE
    request waits for the model per agent — the most severe, newest signal; the rest are not queued at all."""
    from TossiANAF_core import investigate
    owner = _OWNER.get(target.role_of(domain.name), domain.name)
    now = time.time()
    del _started[:-50]
    busy = any(st.get("triage") and st.get("phase") != "finished" for st in investigate._runs.values())
    budget = MAX_PER_HOUR - sum(1 for t in _started if now - t <= 3600)
    view, waiting = [], False
    for sig in signals(facts, owner):
        if now - _seen.get(sig["fp"], 0) < REPEAT_S and not _paused(sig["fp"]):
            view.append({"fp": sig["fp"], "nf": sig["nf"], "triage": "investigated recently"})
            continue
        root_fault = _effect_of(facts, sig)
        if root_fault:
            view.append({"fp": sig["fp"], "nf": sig["nf"], "triage": f"effect of {root_fault}",
                         "pattern": (sig.get("template") or sig["anomaly"]["template"])[:160]})
            continue
        verdict, why = classify(domain.name, sig)
        view.append({"fp": sig["fp"], "nf": sig["nf"], "triage": verdict, "why": why[:200],
                     "pattern": (sig.get("template") or sig["anomaly"]["template"])[:160]})
        if verdict != "unknown" or busy or budget <= 0 or waiting:
            continue
        root = root_of(sig, owner)
        warn = sig["kind"] == "log" and sig["anomaly"]["level"] == "WARN" and sig["anomaly"]["kind"] != "silence"
        st = investigate.start(domain, facts, root, root["fact"]["id"], {"hypotheses": [], "triage": True, "idle": warn})
        if st.get("phase") == "waiting":        # no permit yet (the model is busy with more urgent faults): ask again
            view[-1]["triage"] = f"waiting: {st.get('reason')}"                        # next cycle, not in REPEAT_S
            waiting = True                      # the newest, most severe one waits — no second request is queued
            continue
        st["triage"], st["fp"] = True, sig["fp"]
        _seen[sig["fp"]], busy, budget = now, True, budget - 1
        _started.append(now)
        config.log("TRIAGE", f"{domain.name}: unknown {sig['kind']} pattern from {sig['nf']} -> LLM investigation "
                             f"({view[-1]['pattern'][:120]})")
    return view[:20]
