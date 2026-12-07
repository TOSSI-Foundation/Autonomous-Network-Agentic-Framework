# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
understand.py — the understanding gate in front of every operator intent (operator 2026-10-17, after "change my du
into 8 split with n310 config" was planned blind as "deploy 8 DU instances").

Before anything is planned, the intent is READ against the live network: the facts of the agents that own what it is
about (the DU agent's declared split and radio, the core's slices ...) and those agents' own descriptions. The reading
is a structured restatement — which live objects, what changes from what to what, what the operator mentioned that is
already so, what is missing — and code checks it before anyone sees it:

  * a new value must quote the operator's own words (else it is a question, never a guess);
  * a number is a COUNT only when the operator's words state a count (a number that names a configuration — split 8,
    band 3, 5QI 9 — is a value of that configuration);
  * targets must exist in the live facts; a "from" value is checked against the fact it cites;
  * something already so is a keep, not a change.

One repair round with the checker's findings; what still fails becomes a question. A change is planned only after the
operator confirms the reading (and answers its questions); a pure question runs at once. The Orchestration Center then
plans from the confirmed, unambiguous restatement — never from the raw sentence.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid

from TossiANAF_core import config
from TossiANAF_core.names import NS

ENABLED = os.getenv("TOSSIANAF_INTENT_UNDERSTAND", "on").lower() in ("on", "1", "true", "yes")
# primary: the fast model first (live 2026-10-18: the telecom R1 model took 45-67 s per reading, three readings per
# intent; the primary ~10 s) | rca: the telecom model first. The other one is the fallback either way.
MODEL = os.getenv("TOSSIANAF_UNDERSTAND_MODEL", "primary").lower()
TIMEOUT_S = int(os.getenv("TOSSIANAF_UNDERSTAND_TIMEOUT_S", "150"))
KEEP_S = int(os.getenv("TOSSIANAF_UNDERSTAND_KEEP_S", "900"))        # a reading goes stale with the live state
MAX_FACTS = int(os.getenv("TOSSIANAF_UNDERSTAND_FACTS", "28"))
INVESTIGATE = os.getenv("TOSSIANAF_INTENT_INVESTIGATE", "on").lower() in ("on", "1", "true", "yes")
INVESTIGATE_TIMEOUT_S = int(os.getenv("TOSSIANAF_INVESTIGATE_TIMEOUT_S", "900"))
# the operator's time (2026-10-28: "ask within 30 s, a change done in 1-2 min"): a look-up for a question gets a few
# seconds and two rounds, a change's investigation under a minute and three — then it concludes with what it has
QUICK_PRESETS_S = float(os.getenv("TOSSIANAF_QUICK_PRESETS_S", "6"))
LOOKUP_BUDGET_S = int(os.getenv("TOSSIANAF_LOOKUP_BUDGET_S", "12"))
LOOKUP_STEPS = int(os.getenv("TOSSIANAF_LOOKUP_STEPS", "2"))
CHANGE_BUDGET_S = int(os.getenv("TOSSIANAF_CHANGE_INVESTIGATE_BUDGET_S", "40"))
CHANGE_STEPS = int(os.getenv("TOSSIANAF_CHANGE_INVESTIGATE_STEPS", "3"))
KB_DOMAINS = {x.strip() for x in os.getenv("TOSSIANAF_REFS_KB_DOMAINS", "ran,core").split(",") if x.strip()}
_RAN_AGENTS = {"ran-layers-agent", "du-agent", "cu-agent"}
_CORE_AGENTS = {"tossicore-cp-agent", "tossicore-upf-agent"}

_LOCK = threading.Lock()
_READINGS: dict[str, dict] = {}

_STOP = set("""a an the and or but of on in into to from for with without by at as is are was were be been being it its
this that these those my our your their me we you i us he she they them can could would should will shall may might must
do does did done please make set get put let now right just also only then than so very much more most some any all each
every what which who whom whose why how where when there here want wants need needs like probably currently current
change changed changes changing""".split())
_COUNT_THING = re.compile(r"\b(count|instances?|replicas?|copies|number of|scale[ds]?|scaling)\b", re.I)
_COUNT_WORDS = re.compile(r"\b(instances?|replicas?|copies|more|fewer|less|times|scale[ds]?|scaling|count|another|"
                          r"additional|extra)\b|\b\d+\s*x\b|\bx\s*\d+\b|\b\d+\s*(du|dus|cu|cus|upf|upfs|ue|ues|"
                          r"gnbs?|nodes?|pods?|cells?|smfs?|amfs?)\b", re.I)


# ---- text helpers ---------------------------------------------------------------------------------------------------
def _norm(s: object) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9.\-/ ]+", " ", str(s or "").lower())).strip()


def tokens(s: object) -> set[str]:
    out = set()
    for t in re.findall(r"[a-z0-9]+(?:[.\-/][a-z0-9]+)*", str(s or "").lower()):
        out.add(t)
        out.update(p for p in re.split(r"[.\-/]", t) if p)
    return {t for t in out if t not in _STOP and (len(t) > 1 or t.isdigit())}


def _digits(s: object) -> set[str]:
    return set(re.findall(r"\d+", str(s or "")))


def similar(a: object, b: object) -> bool:
    """Two question subjects that are the same question in other words ("N310 hardware availability" / "N310
    hardware connectivity status"): equal, or most of the shorter one's content words are in the other."""
    ta, tb = tokens(a), tokens(b)
    if not ta or not tb:
        return _norm(a) == _norm(b)
    shared = ta & tb
    return _norm(a) == _norm(b) or (len(shared) >= 2 and len(shared) / min(len(ta), len(tb)) >= 0.6)


def in_words(words: str, intent: str) -> bool:
    w = _norm(words)
    return bool(w) and w in _norm(intent)


# ---- the live context -----------------------------------------------------------------------------------------------
def _facts_by_agent(now: float) -> dict[str, list[dict]]:
    from master_agent import judge, status_api
    out = {}
    for agent, rec in status_api.facts_store().items():
        if now - float(rec.get("ts") or 0) <= judge.STALE_S:
            out[agent] = [f for f in rec.get("facts") or [] if isinstance(f, dict) and f.get("id")]
    return out


def objects_of(by_agent: dict[str, list[dict]]) -> dict[str, set[str]]:
    """Live object name -> the agents whose facts name it (the part after the family in a fact id, and the fields
    that name an NF / DU / CU)."""
    objs: dict[str, set[str]] = {}
    for agent, facts in by_agent.items():
        for f in facts:
            # a kpi:<name> fact names a metric, never a live object (live 2026-10-21: "change our DU to split 7.2"
            # became "switch du_cpu_percent to preset ofh-liteon")
            # the object is the LAST part of a fact id ("host:cpu-governor:ocudu-du" is about ocudu-du — live
            # 2026-10-21: "cpu-governor:ocudu-du" was taken for the DU an intent named)
            names = [f["id"].rsplit(":", 1)[1]] if ":" in f["id"] and not f["id"].startswith("kpi:") else []
            names += [str(f[k]) for k in ("du", "cu", "nf", "ue", "upf", "slice", "device_group") if f.get(k)]
            for n in names:
                if n and len(n) <= 80:
                    objs.setdefault(n, set()).add(agent)
    return objs


def _fact_text(f: dict) -> str:
    return f"{f.get('id', '')} {f.get('scope', '')} {str(f.get('evidence', ''))[:700]}"


def relevant(intent: str, by_agent: dict[str, list[dict]], limit: int = MAX_FACTS) -> tuple[list[tuple[str, dict]],
                                                                                             list[str]]:
    """The facts the intent is about (shared words, object names count double) and the agents that own them, most
    relevant first."""
    it = tokens(intent)
    objs = objects_of(by_agent)
    named = {o for o in objs if tokens(o) & it}
    scored = []
    seen = set()
    for agent, facts in by_agent.items():
        for f in facts:
            if f["id"] in seen:
                continue
            ft = tokens(_fact_text(f))
            hit = it & ft
            score = len(hit) + sum(1 for o in named if o in f["id"])
            if score:
                seen.add(f["id"])
                scored.append((score, agent, f))
    scored.sort(key=lambda x: (-x[0], x[2]["id"]))
    top = scored[:limit]
    weight: dict[str, int] = {}
    for s, a, _ in top:
        weight[a] = weight.get(a, 0) + s
    best = max(weight.values(), default=0)
    owners = sorted((a for a, w in weight.items() if w >= best * 0.5), key=lambda a: -weight[a])[:3]
    return [(a, f) for _, a, f in top], owners


_CARDS: dict = {"at": 0.0, "cards": {}}


def cards() -> dict[str, str]:
    """Agent name -> its card description (registry), cached 10 min; {} when the registry is unreachable."""
    if time.time() - _CARDS["at"] < 600 and _CARDS["cards"]:
        return _CARDS["cards"]
    import urllib.request
    try:
        from common.registry_client import registry_auth_headers
        base = (f"http://{os.getenv('REGISTRY_CENTER_HOST', f'tossi-anaf-registry.{NS}')}"
                f":{os.getenv('REGISTRY_CENTER_PORT', '5000')}")
        req = urllib.request.Request(f"{base}/rest/v1/registry-center/agent-cards", headers=registry_auth_headers())
        with urllib.request.urlopen(req, timeout=8) as r:
            raw = json.load(r).get("agentCards") or []
        out = {}
        for c in raw:
            c = c.get("agentCard", c) if isinstance(c, dict) else {}
            if c.get("name"):
                out[c["name"]] = str(c.get("description") or "")
        _CARDS.update(at=time.time(), cards=out)
    except Exception:  # noqa: BLE001
        pass
    return _CARDS["cards"]


def _kb_lines(intent: str, owners: list[str]) -> list[str]:
    """Cited core / RAN doctrine that shares at least two of the intent's words (the KB answers loosely; anything else
    is noise), for an intent about the core or the RAN (TOSSIANAF_REFS_KB_DOMAINS)."""
    from TossiANAF_core import target as _tg
    roles = {_tg.role_of(o) for o in owners}               # an instance of a further stack is known by its role
    if not (("ran" in KB_DOMAINS and roles & _RAN_AGENTS) or ("core" in KB_DOMAINS and roles & _CORE_AGENTS)):
        return []
    try:
        from TossiANAF_core import knowledge
        if not knowledge.enabled():
            return []
        text = knowledge.context(intent, 900)
    except Exception:  # noqa: BLE001
        return []
    it = tokens(intent)
    return [ln.strip()[:300] for ln in text.splitlines() if ln.startswith("[") and len(tokens(ln) & it) >= 2][:6]


# ---- the reading ----------------------------------------------------------------------------------------------------
SYSTEM = ("You restate a 5G network operator's request precisely before anything is planned. You never plan, never "
          "execute and never invent a value. You answer with one JSON object and nothing else.")


def _board_chars(intent: str) -> int:
    """The whole status board for a question (it may be about "all" of something); a change needs only a glance — every
    character is model time (live 2026-10-28: a change's reading carried ~8k tokens of evidence, ~50 s a call)."""
    return 1500 if _CHANGE_VERB.search(intent or "") else 12000


def prompt(intent: str, facts: list[tuple[str, dict]], descs: dict[str, str], kb: list[str],
           findings: list[str] | None = None, previous: dict | None = None, profiles: list[dict] | None = None,
           chosen: list[dict] | None = None, evidence: dict | None = None) -> str:
    rows = [f"- [{f['id']}] ({a}) {str(f.get('scope') or '')[:80]}: {str(f.get('evidence') or '')[:260]}"
            for a, f in facts]
    who = [f"- {a}: {d[:400]}" for a, d in descs.items()]          # every token is the operator's wait
    parts = [f'The operator wrote: "{intent}"', "",
             "The live network (facts published by the agents that own these parts; use the names exactly as written):",
             *(rows or ["- (no live fact matches the request)"])]
    if who:
        parts += ["", "What these agents manage:", *who]
    if kb:
        parts += ["", "Background from the knowledge base (cited, may not apply):", *kb]
    if evidence and evidence.get("steps"):
        parts += ["", "What TossiANAF found by investigating, read-only (cite these as \"evidence\": [\"E<n>\"]):",
                  f"Summary: {evidence.get('summary') or '-'}",
                  *[f"Finding: {f.get('what')}: {f.get('value')} ({', '.join(f.get('evidence') or [])})"
                    for f in evidence.get("findings") or []],
                  *[f"E{i + 1} = {st['tool']}({json.dumps(st['args'])}) -> "
                    f"{str(st['out'])[:_board_chars(intent) if st.get('tool') == 'status-board' else 500]}"
                    for i, st in enumerate(evidence["steps"])
                    # a repeated look-up adds nothing but tokens the model must read
                    if not str(st.get("out") or "").startswith("(already done")]]
    parts += ["", "Profiles the operator gave (named equipment configurations; the ONLY source of equipment values):",
              *([f"- {x['name']}: {x.get('summary', '')[:200]}" for x in profiles] or ["- (none yet)"])]
    for c in chosen or []:                                  # what the operator chose: its exact values, to use
        import yaml
        parts += ["", f"The profile the operator chose, {c['name']} (from {c.get('source', '?')}) — its exact values; "
                      f"state the change with them, never ask for them:",
                  yaml.safe_dump(c.get("sections") or {}, sort_keys=False)[:2500]]
    parts += ["", """Answer with this JSON object:
{"kind": "question" | "change",
 "reading": "<one sentence: what the operator wants, in precise network terms, with the live names>",
 "targets": ["<live object names this is about, exactly as in the facts>"],
 "changes": [{"target": "<live name>", "what": "<the property that changes>",
              "from": "<its current value, from a fact>", "from_fact": "<that fact's id>",
              "to": "<the new value in a few words; when it comes from a file or profile, name it, e.g. 'N310 using the
                     radio settings of <file>' — the exact parameters are worked out from that file later>",
              "words": "<the operator's exact words it comes from>",
              "evidence": ["E<n>: what the investigation found that gives the value, if not the words"]}],
 "keep": [{"target": "<live name>", "what": "<a property the operator mentioned that is ALREADY so>",
           "value": "<value>", "fact": "<fact id>"}],
 "unknowns": [{"what": "<a value needed to do this that the operator did not give>", "question": "<what to ask>"}],
 "answer": "<kind question only: the full answer IF the facts / what TossiANAF found above contain it, written as rule 13
            says; otherwise empty>",
 "lookup": "<what you still need FROM THE LIVE SYSTEM (a question without an answer, or a change missing a current
            value, a live name, an address): what and where it is kept (which configuration, Kubernetes object, Helm
            values, database, log or file) — TossiANAF reads it next, before the operator is asked anything>",
 "risks": ["<a doubt you found about the network or the equipment, e.g. something that may not answer>"],
 "assumptions": ["<anything you assumed>"]}
Rules:
1. Every new value ("to") comes from the operator's words (copy them into "words") or from what the investigation
   found (cite it in "evidence"). A value neither gives goes into "unknowns" with a question. Never guess one, and
   never ask for something the investigation shows.
2. A number is a count of things (instances, replicas, DUs, UPFs, slices) only when the operator's words say it is a
   count ("2 UPFs", "3 more DUs", "scale to 4"). A number that names a configuration value (a functional split option,
   a band, a PCI, a 5QI, a bandwidth) is that configuration's value, not a count.
3. Something the operator asks for that the facts show is ALREADY so — and that stays so after the change — goes into
   "keep", not into "changes". Never "keep" what the change replaces.
4. Targets are live names from the facts. If the operator names something that does not exist, ask in "unknowns".
5. A request that only asks or checks has kind "question" and no changes.
6. If the operator's words fit more than one live object (e.g. "my du" when several DUs exist) and do not say "all"
   or "both", ask which one in "unknowns".
7. Values specific to a piece of equipment or a vendor (a radio model's addresses, MACs, VLANs, port ids, timing,
   device arguments) come ONLY from a profile, a configuration file the investigation found, or the operator — never
   from general knowledge. When the investigation found several fitting files, that choice is the operator's.
8. A profile named in the operator's answers ("profile:<name>") supplies ALL the equipment values: never ask for them
   again; the change is to use that profile. An object the operator named in an answer is THE target.
9. "unknowns" are ONLY choices the operator must make: a target value neither the words nor the network give, or one
   of several options. A FACT about the network — a live name, an address, where something runs, a current setting —
   is never asked: it goes into "lookup" (TossiANAF reads it). Ask only what the change cannot be planned without. Never ask whether to do what the operator asked, whether to
   proceed, or whether to stay as things are: a doubt (an address that may not answer, a closed port) goes into
   "risks" — every change is checked against the live network before anything is written, and stopped if it fails.
10. When several files the investigation found fit, ask which one with the files as the choice — one question, never
   a free-text one.
11. A question is answered from what is above, or looked up: never answer that something "is not exposed", "not in
   the telemetry" or needs new monitoring — the network's configuration, objects, databases and logs can be READ by
   TossiANAF; say in "lookup" where it is. Only what the live system holds nowhere is "unknown".
12. Presets (tool "presets" in what TossiANAF found) are the operator's own validated configurations. When what the
   operator asks for is what a preset provides, the change's "to" is exactly "preset:<name>" (cite that evidence) —
   never ask for files or values a preset already holds.
13. Write "answer" for a person reading a console, in Markdown, like a careful engineer would:
   - first line: the direct answer in one plain sentence (e.g. "All 11 core NFs and the CU/DU are running.");
   - then ONE LINE PER ITEM the question is about — a "- **name** — state (one short detail)" list, or a Markdown table
     when several items share the same columns — and EVERY item the question covers: for "all" / "every" / "which",
     list each one the status board shows, never a sample;
   - say plainly what is NOT fine, first; never guess causes ("likely due to ...") — state only what the facts show;
   - no fact ids inside sentences: end with one line "Sources: <fact ids>"; at most ~12 lines before it."""]
    if findings:
        parts += ["", "Your previous answer was checked against the operator's words and the live facts and has these "
                      "problems; fix them (move what you cannot tie to the operator's words into \"unknowns\"):",
                  *[f"- {x}" for x in findings], "Previous answer:", json.dumps(previous or {})[:2500]]
    return "\n".join(parts)


def parse(text: str) -> dict | None:
    from TossiANAF_core.change.planner import parse_json
    return parse_json(text)


def _evidence_text(ids, steps: list[dict]) -> str:
    out = []
    for e in ids or []:
        m = re.fullmatch(r"E(\d+)", str(e).split(":")[0].strip())
        if m and 0 < int(m.group(1)) <= len(steps):
            out.append(str(steps[int(m.group(1)) - 1].get("out") or ""))
    return " ".join(out).lower()


def check(r: dict, intent: str, facts: dict[str, dict], objects: dict[str, set[str]],
          steps: list[dict] | None = None) -> tuple[dict, list[str]]:
    """The reading as code can stand behind it, and what is wrong with it. Pure. A new value is the operator's words
    or shown by the investigation output it cites."""
    errs: list[str] = []
    out = {"kind": "question", "reading": str(r.get("reading") or "").strip()[:600], "targets": [], "changes": [],
           "keep": [], "unknowns": [], "assumptions": [str(x)[:300] for x in r.get("assumptions") or []][:8],
           "risks": [str(x)[:300] for x in r.get("risks") or [] if str(x).strip()][:6]}
    for t in r.get("targets") or []:
        if str(t) in objects:
            out["targets"].append(str(t))
        else:
            errs.append(f"target '{t}' is not a live object (known: {', '.join(sorted(objects)[:20])})")
    for c in r.get("changes") or []:
        if not isinstance(c, dict):
            continue
        ev = [str(x).split(":")[0].strip() for x in c.get("evidence") or [] if str(x).strip()]
        c = {k: str(c.get(k) or "").strip()[:300] for k in ("target", "what", "from", "from_fact", "to", "words")}
        if c["target"] not in objects:
            errs.append(f"change of '{c['what']}': target '{c['target']}' is not a live object")
            continue
        if not c["to"]:
            errs.append(f"change of '{c['what']}' has no new value")
            continue
        seen = _evidence_text(ev, steps or [])
        tt = tokens(c["to"])
        share = len(tt & tokens(seen)) / len(tt) if tt and seen else 0.0
        from_words = in_words(c["words"], intent) and not (_digits(c["to"]) - _digits(c["words"]))
        from_evidence = share >= 0.6 and not (_digits(c["to"]) - _digits(seen))
        if _COUNT_THING.search(f"{c['what']} {c['to']}") and not (
                (from_words and _COUNT_WORDS.search(c["words"])) or from_evidence):
            errs.append(f"change of '{c['what']}' to '{c['to']}' is a count nobody stated (a number naming a "
                        f"configuration is that configuration's value)")   # never an invented count
            continue
        # where the value comes from, said honestly: the operator's words, what TossiANAF found, or to be worked out from
        # the files by the planner (and checked by the chart and the NF's own validator before anything is written)
        c["source"] = "words" if from_words else "found" if from_evidence else "derived"
        c["evidence"] = ev if seen else []
        # a fact that MEASURED the value this setting should take (e.g. the CU fact: "to point it at the core, set
        # cu_cp.amf.addrs to <the core's measured N2 address>") wins over the model's value, unless the operator's own
        # words gave that value (live 2026-10-28: a reading set the CU's AMF to 192.168.1.113 — the CU's own server)
        sug = next((f["suggest"] for f in facts.values() if isinstance(f.get("suggest"), dict)
                    and f["suggest"].get("target") == c["target"] and f["suggest"].get("what") == c["what"]), None)
        if sug and str(sug.get("to") or "") and _norm(c["to"]) != _norm(str(sug["to"])) and not from_words:
            errs_note = (f"change of '{c['what']}': the model said '{c['to']}', the network measured '{sug['to']}' "
                         f"({sug.get('why') or 'a fact'}) — the measured value is used")
            out.setdefault("corrected", []).append(errs_note)
            c["to"], c["source"] = str(sug["to"]), "found"
        f = facts.get(c["from_fact"])
        c["from_verified"] = bool(f and c["from"] and tokens(c["from"]) <= tokens(_fact_text(f)))
        if c["from"] and _norm(c["from"]) == _norm(c["to"]):
            out["keep"].append({"target": c["target"], "what": c["what"], "value": c["to"], "fact": c["from_fact"]})
            continue
        out["changes"].append(c)
    for k in r.get("keep") or []:
        if isinstance(k, dict) and str(k.get("target") or "") in objects:
            out["keep"].append({x: str(k.get(x) or "")[:200] for x in ("target", "what", "value", "fact")})
    for u in r.get("unknowns") or []:
        if isinstance(u, dict) and (u.get("question") or u.get("what")):
            q = {"what": str(u.get("what") or "")[:200], "question": str(u.get("question") or u.get("what"))[:300]}
            if _PROCEED_Q.search(q["question"]):          # "proceed, or stay as it is?" is a doubt, not a question
                out["risks"].append(q["question"])
                continue
            out["unknowns"].append(q)
    named = [*out["changes"], *({"target": t} for t in out["targets"]
                                if t not in {c["target"] for c in out["changes"]})]
    which = ambiguous(named, intent, facts, objects, out["unknowns"])   # "my du" with two DUs: ask which, once
    for w in which:                                   # the model's own "which DU?" is the same question, as free text
        opts = [o for o in w["options"] if o in objects]
        out["unknowns"] = [u for u in out["unknowns"] if sum(
            1 for o in opts if re.search(rf"(?<![a-z0-9-]){re.escape(o.lower())}(?![a-z0-9-])",
                                         f"{u['what']} {u['question']}".lower())) < 2]
    out["unknowns"] += which
    if out["changes"] or str(r.get("kind")) == "change":
        out["kind"] = "change"
    for c in out["changes"]:
        if c["target"] not in out["targets"]:
            out["targets"].append(c["target"])
    return out, errs


_ALL = re.compile(r"\b(all|both|every|each)\b", re.I)
_PROCEED_Q = re.compile(r"\b(should (we|i|tossi-anaf) (still )?(proceed|continue|go ahead)|do you (still )?want to "
                        r"(proceed|continue|go ahead|use)|proceed (with|anyway)|or (stay|keep|remain) (with|on|as)|"
                        r"fix\b.{0,60}\bfirst)\b", re.I)
_CONF_PATH = re.compile(r"(?<![\w/])(/[A-Za-z0-9._/-]+\.(?:ya?ml|json|conf|cfg))(?![\w.])")


def ambiguous(changes: list[dict], intent: str, facts: dict[str, dict], objects: dict[str, set[str]],
              asked: list[dict]) -> list[dict]:
    """Targets the operator did not name while siblings of the same kind exist ("my du" with two DUs): ask which.
    Siblings = live objects that have facts of the same families as the target."""
    if _ALL.search(intent):
        return []
    fam: dict[str, set[str]] = {}
    for fid in facts:
        if ":" in fid:
            f, name = fid.split(":", 1)
            fam.setdefault(name, set()).add(f)
    said = _norm(intent)
    out, seen = [], set()
    for c in changes:
        t = c["target"]
        if re.search(rf"(?<![a-z0-9-]){re.escape(_norm(t))}(?![a-z0-9-])", said):
            continue
        mine = fam.get(t) or set()
        sib = sorted(o for o in objects if o != t and o not in seen and mine and fam.get(o)
                     and len(fam[o] & mine) >= 2 and len(fam[o] & mine) / len(fam[o] | mine) >= 0.5)
        if not sib:
            continue
        group = sorted({t, *sib})
        seen.update(group)
        q = f"Which one did you mean: {', '.join(group)}, or all of them?"
        if not any(q == a.get("question") for a in asked):
            out.append({"what": "the object meant", "question": q, "options": [*group, "all of them"]})
    return out


def profiles() -> list[dict]:
    """The operator's named equipment profiles (radio configurations given as a file or values), for the reading."""
    try:
        from master_agent import profiles as pr
        return pr.listing()
    except Exception:  # noqa: BLE001
        return []


def _ask(text: str) -> str:
    """The telecom model first (it knows the vocabulary), the primary model when it is down or does not answer."""
    prim = (config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY)
    order = [prim]
    if config.DIAG_LLM_BASE_URL:
        rca = (config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL or config.LLM_MODEL, config.DIAG_LLM_KEY)
        order = [rca, prim] if MODEL == "rca" else [prim, rca]
    last = None
    for base, model, key in order:
        if not base:
            continue
        # an answer that is not JSON is asked again of the SAME model, briefly: the other model is the fallback for a
        # model that is down, not for a malformed reply (live 2026-10-28: a reasoning model took 121 s to redo it)
        for nudge in ("", "\n\nAnswer with ONE JSON object only, nothing before or after it."):
            try:
                with config.operator_lane(True):
                    out = config.chat(base, model, key, text + nudge, TIMEOUT_S, system=SYSTEM,
                                      purpose="understand-intent")
                if parse(out):
                    return out
                last = ValueError("no JSON in the answer")
            except Exception as e:  # noqa: BLE001
                last = e
                break                                    # unreachable / failing: the next model, not the same again
        if isinstance(last, ValueError) and order.index((base, model, key)) == 0 and len(order) > 1:
            break                                        # the primary answers, only badly: no slow fallback either
    raise RuntimeError(f"no model could read the intent: {last}")


def read(intent: str, by_agent: dict[str, list[dict]] | None = None, ask=None,
         chosen: list[dict] | None = None, evidence: dict | None = None) -> dict:
    """Intent -> a checked reading {kind, reading, targets, changes, keep, unknowns, assumptions, owners, facts,
    findings}. `ask(prompt) -> text` is the model (tests pass a stub)."""
    ask = ask or _ask
    by_agent = by_agent if by_agent is not None else _facts_by_agent(time.time())
    facts, owners = relevant(intent, by_agent)
    descs = {a: d for a, d in cards().items() if a in owners}
    kb = _kb_lines(intent, owners)
    objs = objects_of(by_agent)
    by_id = {f["id"]: f for fs in by_agent.values() for f in fs}
    prof = profiles()
    steps = (evidence or {}).get("steps") or []
    raw = parse(ask(prompt(intent, facts, descs, kb, profiles=prof, chosen=chosen, evidence=evidence)))
    if raw is None:
        raise RuntimeError("the model's reading was not JSON")
    reading, errs = check(raw, intent, by_id, objs, steps)
    # a preset the words name is a hint for a CHANGE only — a question is never turned into one (live 2026-10-21: "my
    # du is in 7.2 split or 8 split with which sdr configured?" matched 'sdr' of n310-sdr and became "switch
    # du_cpu_percent to preset n310-sdr-20mhz"); several presets fitting is the model's (or the operator's) choice
    fits = named_presets(intent, steps) if _CHANGE_VERB.search(intent or "") else []
    named = fits if len(fits) == 1 else []
    if len(fits) > 1 and not any("preset:" in str(c.get("to") or "") for c in reading["changes"]):
        errs.append(f"the operator's words fit presets {', '.join('preset:' + n for n in fits)} — if the change is one "
                    f"of them, state it as \"to\": \"preset:<name>\"; if the words do not tell which, ask which")
    if named and not reading["changes"]:   # the operator's words name a preset: that IS the change (live 2026-10-18:
        errs.append(f"the operator's words name preset:{named[0]} — state the change with \"to\": "  # the model hedged)
                    f"\"preset:{named[0]}\" for the object meant (if several fit, name one: TossiANAF asks which); never "
                    f"ask what the facts show")
    last = raw
    if errs:
        again = parse(ask(prompt(intent, facts, descs, kb, findings=errs, previous=raw, profiles=prof, chosen=chosen,
                                 evidence=evidence)))
        if again is not None:
            r2, e2 = check(again, intent, by_id, objs, steps)
            reading, errs, last = r2, e2, again
        # what the checker still doubts stays TossiANAF's problem: kept in "findings", never asked of the operator
        if reading["unknowns"]:
            reading["kind"] = "change" if reading["changes"] or raw.get("kind") == "change" else reading["kind"]
    if named and not any("preset:" in str(c.get("to") or "") for c in reading["changes"]):
        # the words name a preset: that IS the change, whatever the model wrote instead (live 2026-10-18: "switch
        # ocudu-du-2 back to zmq" from the N310 came back as 9 field edits, one wiring DU-2 to DU-1's soft UE)
        reading, errs = check(_preset_reading(named[0], intent, objs, facts, steps), intent, by_id, objs, steps)
    for d in (evidence or {}).get("decisions") or []:      # the investigation's real choices, as one click each
        opts = [str(o) for o in d.get("options") or [] if str(o).strip()][:8]
        if len(opts) >= 2 and not any(u.get("options") == opts for u in reading["unknowns"]):
            reading["unknowns"].append({"what": str(d.get("what") or "choice")[:200], "options": opts,
                                        "files": all(o.startswith("/") for o in opts),
                                        "question": f"{d.get('what')}: which one?"[:300],
                                        "evidence": d.get("evidence") or []})
    if any("preset:" in str(c.get("to") or "") for c in reading["changes"]):   # a preset holds every value
        reading["unknowns"] = [u for u in reading["unknowns"] if not u.get("files")
                               and not _EQUIPMENT_Q.search(f"{u.get('what')} {u.get('question')}")]
    else:
        file_choices(reading, steps)
    held_note(reading, (evidence or {}).get("held") or {})
    if reading["unknowns"] and (reading["changes"] or (raw or {}).get("kind") == "change"):
        reading["kind"] = "change"
    if reading["kind"] == "question" and _CHANGE_VERB.match((intent or "").strip()):
        # "Connect the CU ...", "Set the band ..." — an order, not a question (live 2026-10-28: read as a question with
        # the operator asked for the CU's names); what it still needs is looked up
        reading["kind"] = "change"
    reading.update(owners=owners, facts=[f["id"] for _, f in facts[:12]], findings=errs, kb=kb)
    q = reading["kind"] == "question" and not reading["changes"]
    reading["answer"] = str((last or {}).get("answer") or "").strip() if q else ""
    reading["lookup"] = str((last or {}).get("lookup") or "").strip() if not reading["answer"] else ""
    return reading


# an "unknown" that asks the operator for a fact about the network (a live name, a current setting, where something
# runs) is a look-up, not a choice (live 2026-10-28: "What are the exact live names of the CU ...?", "What is the current
# AMF endpoint configuration of the CU?" were put to the operator)
_FACT_ASK = re.compile(r"\b(current(ly)?|live names?|exact names?|existing|presently|right now|is (it )?(running|"
                       r"deployed|configured)|where (is|does)|what is the .{0,40}(configur|address|endpoint|name|setting))",
                       re.I)


# a CHOICE asks what the operator wants (should, want, prefer, or offers options "3 or 78"); any other question about
# the network is a fact to read (live 2026-10-28: "What PLMN, TAC and slices does the AMF serve?" was asked)
_CHOICE_ASK = re.compile(r"\b(should|want|wish|prefer|would you|do you|choose|pick|which one|desired|intend|new value|"
                         r"to what|or|mean|meant|refers?|referring)\b", re.I)     # what the operator's words mean is theirs


# a question that already offers the options ("ocudu-du or ocudu-du-2?") can be asked at once; one about what the
# operator's words refer to is looked into first, so it can be asked with the real options
_OPTIONS_ASK = re.compile(r"\bor\b|\bwhich one\b", re.I)


def _is_fact_ask(u: dict) -> bool:
    text = str(u.get("question") or "") + " " + str(u.get("what") or "")
    return bool(_FACT_ASK.search(text)) or not _CHOICE_ASK.search(text)


def lookups(reading: dict) -> str:
    """What to read from the live system before the operator is asked anything: the model's lookup plus every
    'unknown' that is a fact about the network, not a choice."""
    asks = [str(u.get("question") or u.get("what") or "") for u in reading.get("unknowns") or [] if _is_fact_ask(u)]
    return "; ".join(x for x in [str(reading.get("lookup") or ""), *asks] if x.strip())[:600]


def _paths_in(steps: list[dict]) -> dict[str, str]:
    """file name -> full path of every configuration file the investigation saw (found or read), in the order seen."""
    out: dict[str, str] = {}
    for st in steps:
        for p in _CONF_PATH.findall(f"{json.dumps(st.get('args'), default=str)} {st.get('out')}"):
            out.setdefault(os.path.basename(p).lower(), p)
    return out


def file_choices(reading: dict, steps: list[dict]) -> None:
    """Which file is the operator's, as ONE click among the files TossiANAF found (live 2026-10-18: it came as a free-text
    question naming three files, after two other rounds): a question naming two or more of them becomes that choice;
    a change worked out from two or more files TossiANAF read gets it too."""
    paths = _paths_in(steps)
    have = any(u.get("files") for u in reading["unknowns"])
    kept = []
    for u in reading["unknowns"]:
        text = f"{u.get('what')} {u.get('question')}".lower()
        hit = [p for b, p in paths.items() if b in text]
        if u.get("options") or len(hit) < 2:
            kept.append(u)
        elif not have:
            kept.append({**u, "options": hit[:8], "files": True})
            have = True
    reading["unknowns"] = kept
    if have:
        return
    cited: list[str] = []
    for c in reading["changes"]:
        for e in c.get("evidence") or []:
            m = re.fullmatch(r"E(\d+)", str(e))
            st = steps[int(m.group(1)) - 1] if m and 0 < int(m.group(1)) <= len(steps) else {}
            path = str((st.get("args") or {}).get("path") or "")
            if st.get("tool") == "read_file" and path and path not in cited:
                cited.append(path)
    if len(cited) >= 2:
        reading["unknowns"].append({"what": "the configuration file to use", "options": cited[:8], "files": True,
                                    "question": f"The change can be worked out from {len(cited)} files TossiANAF read. "
                                                f"Which one is yours?"})


def held_note(reading: dict, held: dict) -> None:
    """Before the operator picks an object: which of them the Change Engine can change here (an adapter holds its
    configuration) — one that no adapter holds goes to the Orchestration Center instead."""
    for u in reading["unknowns"]:
        opts = [o for o in u.get("options") or [] if o in held]
        can, cannot = [o for o in opts if held[o]], [o for o in opts if not held[o]]
        if can and cannot:
            u["held"] = {o: held[o] for o in opts}
            u["question"] = (f"{u['question']} TossiANAF can change {', '.join(can)} itself; no adapter holds "
                             f"{', '.join(cannot)} yet, so a change to it goes to the Orchestration Center.")


HISTORY_S = int(os.getenv("TOSSIANAF_UNDERSTAND_HISTORY_S", str(24 * 3600)))
HISTORY_INCIDENTS, HISTORY_CHANGES = 12, 10
HISTORY_WINDOWS_H = (1, 2, 6, 24)


def _utc(t) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(float(t)))


def _ago(t, now: float) -> str:
    """How long ago, worked out here: the model is never left to subtract timestamps (live 2026-10-31: asked about the
    last 2 hours it called an incident 'over 1 hour 26 minutes ago' and said none happened in the last 2 hours)."""
    m = max(0, int((now - float(t)) // 60))
    return "under 1 min ago" if m < 1 else f"{m} min ago" if m < 120 else f"{m // 60} h {m % 60:02d} min ago"


def history(now: float | None = None) -> dict | None:
    """What happened lately, from the master's own record — every incident of the window with each occurrence (when,
    how long) and the changes the agents made for it — so a question about the PAST is answered from the record, not
    from today's facts (live 2026-10-31: 'what went wrong in the last hour, and what did you fix?' missed the five NAT
    outages the agents had fixed 15 minutes before and called yesterday's event 'the last hour'). NOW is stated, so
    'the last hour' / 'last night' can be measured against it."""
    from master_agent import incidents, journal
    now = now or time.time()
    try:                              # the record itself, under its lock: not snapshot(), which looks up every incident's
        with incidents._LOCK:         # server (the fleet, the registry) — nothing this needs, on every reading
            incidents._load()
            incs = sorted((dict(v) for v in incidents._STATE["incidents"].values()),
                          key=lambda i: -float(i.get("opened") or 0))
        changes = journal.recent(HISTORY_S)
    except Exception:  # noqa: BLE001 — the record is a help; a reading never fails on it
        return None
    lines, by_window = [], {w: [] for w in HISTORY_WINDOWS_H}
    for inc in incs:
        occ = [o for o in [*(inc.get("past") or []), {"opened": inc.get("opened"), "closed": inc.get("closed")}]
               if o.get("opened") and now - float(o["opened"]) <= HISTORY_S]
        if not occ:
            continue
        root = str(inc.get("root") or "")
        fixes = [c for c in changes if root and root in str(c.get("fault") or "")]
        for w in HISTORY_WINDOWS_H:               # counted here, per window: the model only reads the answer
            n = sum(1 for o in occ if now - float(o["opened"]) <= w * 3600)
            if n:
                by_window[w].append(f"{inc.get('id')} x{n} ({root}"
                                    + (f", fixed by {sorted({c['action'] for c in fixes})})" if fixes else ")"))
        spans = "; ".join(f"{_utc(o['opened'])} ({_ago(o['opened'], now)}) -> "
                          + (f"{_utc(o['closed'])} (lasted {int(float(o['closed']) - float(o['opened']))} s)"
                             if o.get("closed") else "still open") for o in occ[-6:])
        lines.append(f"- {inc.get('id')} root {root} ({inc.get('agent') or inc.get('owner') or '?'}), now "
                     f"{inc.get('status')}: {len(occ)} occurrence(s): {spans}"
                     + (f"; fixed by {sorted({c['action'] for c in fixes})} ({len(fixes)} change(s))" if fixes
                        else "; no change made for it"))
    ch = [f"- {c['id']} {_utc(c['ts'])} ({_ago(c['ts'], now)}) {c['by']}: {c['action']} {c.get('target') or ''} "
          f"(for {c.get('fault') or '?'})"
          for c in sorted(changes, key=lambda c: -float(c["ts"]))[:HISTORY_CHANGES]]
    window = f"{HISTORY_S // 3600} h"
    summary = " | ".join(f"last {w} h: " + (", ".join(by_window[w]) or "none") for w in HISTORY_WINDOWS_H)
    return {"tool": "history", "args": {"window": window},
            "out": f"NOW {_utc(now)}. INCIDENTS BY WINDOW (counted from the record, use these as they are): {summary}\n"
                   f"INCIDENTS of the last {window} (the master's record, newest first):\n"
                   + ("\n".join(lines[:HISTORY_INCIDENTS]) or "none")
                   + f"\nCHANGES THE AGENTS MADE in the last {window} (newest first):\n" + ("\n".join(ch) or "none")}


def seed_for(intent: str, by_agent: dict[str, list[dict]]) -> list[dict]:
    """What the agents already know, as the investigation's first evidence: their live facts relevant to the request
    and their own descriptions of what they manage (an engineer looks at these before anything else)."""
    facts, owners = relevant(intent, by_agent)
    out = [{"tool": "facts", "args": {"about": intent[:80]},
            "out": "\n".join(f"[{f['id']}] ({a}) {f.get('status')}: {str(f.get('evidence') or '')[:260]}"
                             for a, f in facts[:14]) or "no fact matches"}]
    descs = {a: d for a, d in cards().items() if a in owners}
    if descs:
        out.append({"tool": "agents", "args": {"owners": owners},
                    "out": "\n".join(f"{a}: {d[:900]}" for a, d in descs.items())})
    out.append(status_board(by_agent))
    h = history()                         # what happened lately: a question may be about the past
    if h:
        out.append(h)
    m = site_map()
    return ([m] if m else []) + out


def site_map() -> dict | None:
    """Where every stack runs — its server, address and namespaces, watched or only found — so a look-up starts from the
    map instead of searching for it (live 2026-10-28: "point the CU at the AMF" spent 3 min looking in 'tossicore' and
    in three's old core; TossiCore runs in tossi-core on one)."""
    try:
        from master_agent import servers_api
        from TossiANAF_core import servers
        reg, disc = servers_api.fleet_view()
    except Exception:  # noqa: BLE001 — no map is no worse than before
        return None
    lines = []
    for name, rec in sorted(reg.items()):
        watched = set(rec.get("watch_stacks") or [])
        for st in servers.stacks(disc.get(name) or {}):
            lines.append(f"{st.get('label') or st['id']} ({'watched' if st['id'] in watched else 'found, not watched'}): "
                         f"server {name} at {rec.get('address')}" + (" — the TossiANAF host" if rec.get("self") else "")
                         + f"; namespace(s) {', '.join(st.get('where') or []) or '-'}; {st.get('running', '?')} running")
    return {"tool": "site-map", "args": {}, "out": "\n".join(lines)} if lines else None


def status_board(by_agent: dict[str, list[dict]]) -> dict:
    """Every check in the network with its state, one compact line per agent — so a question about "all" of something
    (every NF, every UE, every link) can list each one, not only the few facts whose words matched (live 2026-10-22:
    "show me all core NFs running" got a paragraph about the CU and DU and no core NF)."""
    seen, lines = set(), []
    for agent, facts in sorted(by_agent.items()):
        row = []
        for f in sorted(facts, key=lambda x: x["id"]):
            if f["id"] in seen:
                continue
            seen.add(f["id"])
            row.append(f"{f['id']}={f.get('status')}")
        if row:
            lines.append(f"{agent}: " + ", ".join(row))
    return {"tool": "status-board", "args": {}, "out": "\n".join(lines)[:12000] or "no agent is reporting"}


def _preset_reading(name: str, intent: str, objs: dict, facts: list, steps: list[dict]) -> dict:
    """The change the operator's words state when the model will not (live 2026-10-18, 1.47: "switch ocudu-du-2 back
    to zmq" was read as "which DU?" twice): the preset they name, for the live object they name — or, when they say
    a kind ("my du"), the live objects whose names hold that word (the 'which one' choice is added by check)."""
    low = intent.lower()
    exact = sorted((o for o in objs if re.search(rf"(?<![a-z0-9-]){re.escape(o.lower())}(?![a-z0-9-])", low)),
                   key=len, reverse=True)
    said = tokens(intent)
    kind = [o for o in sorted(objs) if o not in exact and (tokens(o) - {o.lower()} - _digits(o)) & said]
    # a workload the agents name in their facts' du / cu / nf fields comes first: that is what holds a configuration
    nfs = {str(f.get(k)) for _, f in facts for k in ("du", "cu", "nf") if f.get(k)}
    kind.sort(key=lambda o: (o not in nfs, o))
    target = (exact or kind or [""])[0]
    words = " ".join(p for p in re.split(r"[-_.]", name) if p in low) or name
    fact = next((f["id"] for _, f in facts if f["id"].split(":", 1)[-1] == target), "")
    ev = [f"E{i + 1}" for i, st in enumerate(steps) if st.get("tool") == "presets"]
    return {"kind": "change", "reading": f"Switch {target} to the operator's preset {name}.", "targets": [target],
            "changes": [{"target": target, "what": "configuration", "from": "", "from_fact": fact,
                         "to": f"preset:{name}", "words": words, "evidence": ev}], "unknowns": []}


def named_presets(intent: str, steps: list[dict]) -> list[str]:
    """Presets (from the evidence) whose distinguishing name parts the operator's words contain ('n310' -> n310-sdr)."""
    from TossiANAF_core.change import reference
    said = reference.words_of(intent)
    out = []
    for st in steps:
        if st.get("tool") != "presets":
            continue
        for name in re.findall(r"preset:([a-z0-9][a-z0-9._-]*)", str(st.get("out") or "")):
            parts = {p for p in re.split(r"[-_.]", name) if len(p) >= 3} - {"split", "config", "preset"}
            if parts & said:
                out.append(name)
    out = list(dict.fromkeys(out))
    full = [n for n in out if re.search(rf"(?<![a-z0-9-]){re.escape(n)}(?![a-z0-9-])", (intent or "").lower())]
    return full or out                    # the preset named in full wins over ones that only share a word


_CHANGE_VERB = re.compile(r"\b(change|switch|set|make|move|add|remove|delete|scale|enable|disable|configure|upgrade|"
                          r"restart|deploy|create|update|increase|decrease|raise|lower|apply|use|put|turn|start|stop|"
                          r"provision|install|replace|rename|reset|migrate|attach|detach|"
                          # live 2026-10-28: "connect the CU ... point it at the AMF" was read as a question
                          r"connect|disconnect|point|repoint|redirect|join|link|assign)\b", re.I)


def is_question(intent: str, reading: dict) -> bool:
    """Only a question is run at once. The model's own label is not enough (live: "can you switch my du to 8 split" came
    back as kind=question because the model had questions of its own): no change read, and no change verb said."""
    return not reading.get("changes") and reading.get("kind") != "change" and not _CHANGE_VERB.search(intent or "")


def _quick_evidence(intent: str) -> dict | None:
    """What the agents know (their facts, their descriptions) and the site's presets from every server that has any,
    as evidence — no model calls. Never None: a server without presets still has its agents' facts (live 2026-10-20:
    "show me the pdu session qos" is about five, which has no presets — the fast path was skipped and the question
    waited 10 minutes for a full investigation it did not need)."""
    import concurrent.futures

    from TossiANAF_core import psop_driver
    by_agent = _facts_by_agent(time.time())
    exes = executors([a for a, _ in relevant(intent, by_agent)[0]])
    rows: list[dict] = []
    if exes:
        # every server at once, and only for QUICK_PRESETS_S: a slow server's presets are not worth the operator's wait
        # (live 2026-10-28: this "no model call" step took 146 s of a change's reading)
        ex = concurrent.futures.ThreadPoolExecutor(min(4, len(exes)))
        futs = [ex.submit(psop_driver.call, e, "list-presets", {}, timeout_s=QUICK_PRESETS_S) for e in exes]
        done, _late = concurrent.futures.wait(futs, timeout=QUICK_PRESETS_S)
        ex.shutdown(wait=False, cancel_futures=True)
        outs = [f.result() for f in done if not f.exception()]
        for out in outs:
            for p in (out or {}).get("presets") or []:
                if all(p.get("name") != r.get("name") for r in rows):
                    rows.append(p)
    steps = seed_for(intent, by_agent)
    if rows:
        steps.append({"tool": "presets", "args": {}, "out": "the operator's validated configurations:\n" + "\n".join(
            f"preset:{p['name']} ({p['chart']}) — {p['description']}" for p in rows)})
    return {"steps": steps, "findings": [], "decisions": [], "summary": "",
            "stopped": "quick: facts" + (" + presets" if rows else ""), "files": {}, "held": {}}


# telecom vocabulary: the words a question uses -> the words configurations use for the same thing (general, never answers)
_CFG_SYN = {
    "qos": ("qos", "5qi", "qci", "arp", "ambr", "mbr", "gbr", "traffic-class", "pdb", "pelr"),
    "5qi": ("5qi", "qci"), "qci": ("5qi", "qci"), "ambr": ("ambr", "mbr"), "bitrate": ("ambr", "mbr", "bitrate"),
    "pool": ("ue-ip-pool", "pool", "subnet"), "subnet": ("subnet", "ue-ip-pool"), "plmn": ("plmn", "mcc", "mnc"),
    "mcc": ("mcc",), "mnc": ("mnc",), "slice": ("slice", "sst", "snssai"), "sst": ("sst",), "nssai": ("snssai", "sst"),
    "dnn": ("dnn", "apn"), "apn": ("dnn", "apn"), "tac": ("tac", "tai"), "mtu": ("mtu",), "dns": ("dns",),
    "band": ("band", "arfcn"), "arfcn": ("arfcn",), "pci": ("pci",), "bandwidth": ("bandwidth", "bw"),
    "frequency": ("arfcn", "freq"), "amf": ("amf",), "upf": ("upf",), "subscriber": ("imsi",), "imsi": ("imsi",),
}


def config_terms(intent: str) -> list[str]:
    """The configuration words a question's vocabulary maps to ([] = not a configuration question)."""
    words = set(re.findall(r"[a-z0-9]+", (intent or "").lower()))
    return sorted({t for w in words for t in _CFG_SYN.get(w, ())})


def config_search(intent: str, agents: list[str] | None = None) -> list[dict]:
    """Every server greps its cluster's ConfigMaps for the question's configuration words AT ONCE (~2-3 s): the lines
    are evidence for ONE reading — no exploration rounds (live 2026-10-21: "what is my qos" explored 300 s and never
    opened the subscriber config that holds it)."""
    terms = config_terms(intent)
    if not terms:
        return []
    import concurrent.futures

    from TossiANAF_core import psop_driver
    exes = executors(agents)[:3]
    with concurrent.futures.ThreadPoolExecutor(max(1, len(exes))) as ex:
        outs = list(ex.map(lambda e: (e, psop_driver.call(e, "config-search", {"terms": terms}, timeout_s=45)), exes))
    return [{"tool": f"config_search@{e.replace('infra-agent-', '')}", "args": {"terms": terms},
             "out": "\n---\n".join((o or {}).get("hits") or [])[:3500] or "no match"}
            for e, o in outs if o is not None]


def _await_view(limit_s: float = 20) -> None:
    """Right after the master starts, the fleet and the agents' facts arrive within a cycle: an intent sent then waits
    for them (bounded) instead of reading a network it cannot see (live 2026-10-28: sent seconds after an agents
    update — 0 look-ups, no server to ask, and the operator was asked for names TossiANAF knows)."""
    from master_agent import status_api, supervisor
    if status_api.STARTED_AT is None or time.time() - status_api.STARTED_AT > 180:
        return                                   # not a master that just started: nothing is still arriving
    end = time.time() + max(limit_s, 45)
    # every agent the fleet runs has reported once — a reading of half the network misses the fact it needed (live
    # 2026-10-28: sent 30 s after an update, the CU's facts were not in; 1 call became 3 and a full look-up)
    while time.time() < end:
        inst, have = supervisor.instances(), _facts_by_agent(time.time())
        if inst and have and all(a in have for a in inst):
            return
        time.sleep(1)


def executors(agents: list[str] | None = None) -> list[str]:
    """The executors to ask, the one on the server of the agents the intent is about first (§16): each server's infra
    agent knows only its own host and cluster. With no fleet (one cluster), the configured executors."""
    from master_agent import supervisor
    inst, fleet_exe = supervisor.instances(), sorted(supervisor.executors())
    if not fleet_exe:
        return sorted(config.EXECUTORS)
    infra_of = {s["server"]: a for a, s in inst.items() if s["role"] == "infra-agent"}
    first = [infra_of[inst[a]["server"]] for a in agents or [] if a in inst and inst[a]["server"] in infra_of]
    return list(dict.fromkeys([*first, *fleet_exe]))


def _investigate(intent: str, hints: str = "", rid: str = "") -> dict | None:
    """The executor with host access looks at everything the intent needs (read-only skill investigate-intent),
    starting from what the agents already know; each step lands on the reading record as it is taken."""
    from TossiANAF_core import psop_driver
    by_agent = _facts_by_agent(time.time())
    seed = seed_for(intent, by_agent)
    facts, _ = relevant(intent, by_agent)
    objs = list(dict.fromkeys(f["id"].split(":", 1)[1] for _, f in facts if ":" in f["id"]))[:8]
    exes = executors([a for a, _ in facts])[:3]
    budget, rounds = (LOOKUP_BUDGET_S, LOOKUP_STEPS) if hints else (CHANGE_BUDGET_S, CHANGE_STEPS)
    # its rounds + the concluding answer, which on a busy model can take a minute or two — waiting less threw the
    # whole look-up away (live 2026-10-28: 10 steps lost at 100 s, the next reading started from nothing)
    wait_s = min(INVESTIGATE_TIMEOUT_S, budget + 150)
    if hints and len(exes) > 1:
        # a LOOK-UP for a question: every server looks at once and what they read is merged — the first server alone
        # (live 2026-10-21: the QoS question was explored on three, the RAN; the QoS lives on five, the core)
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(len(exes)) as ex:
            outs = list(ex.map(lambda e: (e, psop_driver.call(e, "investigate-intent", {
                "intent": intent, "hints": hints, "seed": seed, "reading_id": rid, "objects": objs,
                "budget_s": budget, "max_steps": rounds}, timeout_s=wait_s)), exes))
        got = [(e, o) for e, o in outs if o is not None and o.get("steps") is not None]
        if got:
            merged = {"steps": [], "findings": [], "decisions": [], "files": {}, "held": {},
                      "summary": " ".join(f"[{e}] {o.get('summary') or ''}" for e, o in got).strip(),
                      "stopped": "; ".join(f"{e}: {o.get('stopped') or ''}" for e, o in got)}
            for e, o in got:
                merged["steps"] += [{**s_, "tool": f"{s_['tool']}@{e.replace('infra-agent-', '')}"} for s_ in o["steps"]]
                merged["findings"] += o.get("findings") or []
                merged["decisions"] += o.get("decisions") or []
                merged["files"].update(o.get("files") or {})
            return merged
        return None
    for attempt in range(3):
        t0 = time.time()
        for exe in exes:
            out = psop_driver.call(exe, "investigate-intent", {"intent": intent, "hints": hints, "seed": seed,
                                                               "reading_id": rid, "objects": objs,
                                                               "budget_s": budget, "max_steps": rounds},
                                   timeout_s=wait_s)
            if out is not None and out.get("steps") is not None:
                return out
        if time.time() - t0 > 3:
            break            # they answered (and found nothing usable): no point asking again
        # every executor refused at once — just restarted, not listening yet (live 2026-10-28: 0 steps in 0.0 s
        # seconds after an agents update): a few seconds more, then ask again
        time.sleep(5)
    return None


def restate(rec: dict, answers: dict | None = None) -> str:
    """The confirmed reading as the instruction the planner gets: exact, with the answers, and what NOT to do."""
    r = rec["reading"]
    lines = [r.get("reading") or rec["intent"]]
    if r.get("changes"):
        lines.append("Exactly these changes, confirmed by the operator:")
        lines += [f"- {c['target']}: {c['what']}: {c['from'] or '?'} -> {c['to']}" for c in r["changes"]]
    if r.get("keep"):
        lines.append("Keep as it is (already so): " + "; ".join(f"{k['target']} {k['what']} {k['value']}"
                                                                for k in r["keep"]))
    ans = [(u, str((answers or {}).get(str(i)) or (answers or {}).get(u["what"]) or "").strip())
           for i, u in enumerate(r.get("unknowns") or [])]
    if any(a for _, a in ans):
        lines.append("The operator's answers: " + "; ".join(f"{u['what']}: {a}" for u, a in ans if a))
    elif rec.get("answered_pairs"):                          # read again with the answers: say them as given
        lines.append("The operator's answers: " + "; ".join(f"{w}: {a}" for w, a in rec["answered_pairs"]))
    if r.get("kind") == "change":
        lines.append("Change nothing else: do not add, scale, create or delete anything that is not listed above.")
    lines.append(f'(The operator\'s own words: "{rec["intent"]}")')
    return "\n".join(lines)


# ---- records (the portal follows one by id) -------------------------------------------------------------------------
def _prune(now: float) -> None:
    for k in [k for k, v in _READINGS.items() if now - float(v.get("created") or 0) > 6 * KEEP_S]:
        _READINGS.pop(k, None)


def _shown(inv: dict) -> dict:
    """The investigation as the portal shows it: what was looked at and what came back (short)."""
    return {"summary": inv.get("summary"), "stopped": inv.get("stopped"), "findings": inv.get("findings") or [],
            "steps": [{"tool": st["tool"], "args": st["args"], "out": str(st["out"])[:400]} for st in inv["steps"]],
            "full": inv.get("steps"), "seconds": inv.get("seconds"), "held": inv.get("held") or {}}


def step(rid: str, st: dict) -> bool:
    """One investigation step, as the executor takes it (the portal shows the investigation live)."""
    with _LOCK:
        rec = _READINGS.get(rid)
        if not rec or rec.get("status") not in ("understanding", "planning"):
            return False
        live = rec.setdefault("live", [])
        if len(live) < 40:
            live.append({"tool": str(st.get("tool") or "")[:40], "args": st.get("args") if isinstance(
                st.get("args"), dict) else {}, "out": str(st.get("out") or "")[:400], "at": st.get("at")})
        rec["updated"] = time.time()
        return True


PENDING = ("understanding", "confirm", "questions", "planning", "ready")


def pending() -> list[dict]:
    """The readings still in progress or waiting for the operator, newest first — so the Ask TossiANAF tab shows one typed
    in another browser or sent to the API, not only its own (live 2026-10-20: an intent sent to the API waited for a
    confirmation the operator could not see)."""
    with _LOCK:
        recs = [dict(v) for v in _READINGS.values() if v.get("status") in PENDING]
    recs.sort(key=lambda v: -float(v.get("created") or 0))
    return [{"id": v["id"], "intent": v.get("intent"), "status": v.get("status"), "by": v.get("by"),
             "created": v.get("created")} for v in recs]


def start(intent: str, by: str, context: dict, on_ready) -> dict:
    """Read in the background; `on_ready(rec)` runs a pure question at once (it returns the run's fields)."""
    rid = f"IR-{uuid.uuid4().hex[:10]}"
    now = time.time()
    rec = {"id": rid, "intent": intent, "by": by, "context": context, "status": "understanding", "created": now,
           "updated": now, "reading": None, "error": None, "execution_id": None,
           "phase": "reading", "phase_at": now, "live": []}
    with _LOCK:
        _prune(now)
        _READINGS[rid] = rec
    try:                                       # the operator waits: background model work yields until it is answered
        from master_agent import llm_budget
        llm_budget.operator_waiting(rid, True)
    except Exception:  # noqa: BLE001
        pass

    def _run():
        try:
            with config.correlation(rid):
                _await_view()
                # fast path (operator 2026-10-18: "do you really think any client will wait that much"): read the intent
                # against what the agents know and the site's presets first; when a preset is what it asks for, there is
                # nothing to investigate — every value is in the preset
                t_q = time.time()
                quick = _quick_evidence(intent)
                config.log("INTENT", f"{rid} quick evidence in {time.time() - t_q:.1f} s")
                reading, inv = None, None
                if quick is not None:
                    if not _CHANGE_VERB.search(intent or ""):
                        found = config_search(intent, [a for a, _ in relevant(intent, _facts_by_agent(time.time()))[0]])
                        if found:
                            quick = {**quick, "steps": list(quick.get("steps") or []) + found}
                    mark(rid, phase="reading", investigation=_shown(quick))
                    reading = read(intent, evidence=quick)
                    # facts first: a question (the agents answer it), a preset change, or a change the facts already
                    # make COMPLETE — every change with its new value, nothing left to read — needs no investigation
                    # (one model call; live 2026-10-28: "point the CU at the AMF" took 8 calls and 4 min)
                    # a model's extra "lookup" to double-check is not a gap: every change is verified against the
                    # live network before anything is written (live 2026-10-28: a complete, correct reading in 27 s was
                    # set aside for a "kubectl get configmap" re-read — 4 min instead)
                    complete = bool(reading["changes"]) and all(
                        str(c.get("to") or "").strip() for c in reading["changes"]) and not any(
                        _is_fact_ask(u) for u in reading["unknowns"])
                    # what only the operator can say (which one, what they meant) is asked now — an investigation
                    # cannot answer it; what the network holds is looked up first
                    choices_only = bool(reading["unknowns"]) and not lookups(reading) and all(
                        _OPTIONS_ASK.search(str(u.get("question") or "")) for u in reading["unknowns"])
                    if not is_question(intent, reading) and not complete and not choices_only and \
                            not any("preset:" in str(c.get("to") or "") for c in reading["changes"]):
                        reading = None
                if reading is None:
                    mark(rid, phase="investigating", phase_at=time.time())
                    t_i = time.time()
                    inv = _investigate(intent, rid=rid) if INVESTIGATE else None
                    config.log("INTENT", f"{rid} investigated in {time.time() - t_i:.1f} s "
                                         f"({len((inv or {}).get('steps') or [])} steps, {(inv or {}).get('stopped')})")
                    if inv is not None:
                        mark(rid, investigation=_shown(inv), inv_files=inv.get("files") or {})
                    mark(rid, phase="reading")
                    reading = read(intent, evidence=inv)
            done_change = bool(reading["changes"]) and all(str(c.get("to") or "").strip() for c in reading["changes"])
            if not is_question(intent, reading) and INVESTIGATE and lookups(reading) and not (
                    done_change and not any(_is_fact_ask(u) for u in reading["unknowns"])):
                # a fact the change needs — a live name, a current setting, an address — is READ, never asked: the
                # operator only answers choices (operator 2026-10-28: "why is it asking me things? it should check those
                # things itself")
                mark(rid, phase="looking it up", phase_at=time.time())
                t_l = time.time()
                more = _investigate(intent, hints=lookups(reading), rid=rid)
                config.log("INTENT", f"{rid} looked up what the change needs in {time.time() - t_l:.1f} s "
                                     f"({len((more or {}).get('steps') or [])} steps)")
                if more is not None and more.get("steps"):
                    both = {**more, "steps": list((inv or {}).get("steps") or []) + list(more["steps"]),
                            "findings": list((inv or {}).get("findings") or []) + list(more.get("findings") or []),
                            "summary": " ".join(x for x in ((inv or {}).get("summary"), more.get("summary")) if x)}
                    mark(rid, investigation=_shown(both), inv_files={**((inv or {}).get("files") or {}),
                                                                     **(more.get("files") or {})})
                    mark(rid, phase="reading")
                    reading = read(intent, evidence=both)
            if is_question(intent, reading) and not reading.get("answer") and reading.get("lookup") and INVESTIGATE:
                # the facts do not hold it: the executor of that server LOOKS IT UP read-only with its tools (configs,
                # Kubernetes objects, Helm values, files, KB) — never "the telemetry does not contain it" (live
                # 2026-10-21: "what is my qos of pdu session" ran a 4-step plan for 6 min and answered nothing)
                mark(rid, phase="looking it up", phase_at=time.time())
                inv = _investigate(intent, hints=reading["lookup"], rid=rid)
                if inv is not None and inv.get("steps"):
                    mark(rid, investigation=_shown(inv), inv_files=inv.get("files") or {})
                    looked = read(intent, evidence=inv)
                    if looked.get("answer"):
                        reading = {**looked, "looked_up": [f"{s_['tool']}({json.dumps(s_['args'])[:80]})"
                                                           for s_ in inv["steps"]][:8]}
            if is_question(intent, reading) and reading.get("answer"):
                local = _answer_locally(rec, reading)       # answered from facts / what was read: no plan to run
                with _LOCK:
                    rec.update(reading=reading, updated=time.time(), status="running", execution_id=local)
                config.log("INTENT", f"{rid} answered directly ({local}): {reading['answer'][:160]}")
                return
            if is_question(intent, reading):       # a question is answered at once: nothing to choose or confirm
                reading = {**reading, "assumptions": list(reading.get("assumptions") or []) + [
                    q.get("question") for q in reading["unknowns"] if q.get("question")][:8], "unknowns": []}
            with _LOCK:
                rec.update(reading=reading, updated=time.time(),
                           status="confirm" if reading["kind"] == "change" or reading["unknowns"] else "ready")
            config.log("INTENT", f"{rid} read as [{reading['kind']}] {reading['reading'][:160]} — "
                                 f"{len(reading['changes'])} change(s), {len(reading['unknowns'])} question(s)")
            if rec["status"] == "ready":                 # a question: nothing to confirm, run it now
                out = on_ready(rec, restate(rec))
                with _LOCK:
                    rec.update(status="running" if out.get("ok") else "failed", execution_id=out.get("execution_id"),
                               error=None if out.get("ok") else out.get("error"), run=out, updated=time.time())
        except Exception as e:  # noqa: BLE001
            with _LOCK:
                rec.update(status="failed", error=f"could not read the intent: {e}", updated=time.time())
            config.log("INTENT", f"{rid} could not be read: {e}")
    threading.Thread(target=_run, name=f"understand-{rid}", daemon=True).start()
    return {"ok": True, "status": "understanding", "reading_id": rid}


_LOCAL_RUNS: dict[str, dict] = {}


def _answer_locally(rec: dict, reading: dict) -> str:
    """A question the master answered itself (from the live facts, or from what an executor read): kept as a run the
    portal shows like any other — what was understood, how it was found, the answer."""
    try:
        from master_agent import llm_budget
        llm_budget.operator_waiting(rec.get("id") or "", False)
    except Exception:  # noqa: BLE001
        pass
    eid = f"local-{uuid.uuid4().hex[:12]}"
    steps = [{"step": "s1", "index": 0, "skill": "Read the live facts", "agent": "master-agent", "status": "done",
              "description": "what the agents publish now", "answer": ", ".join(reading.get("facts") or [])[:300]}]
    if reading.get("looked_up"):
        steps.append({"step": "s2", "index": 0, "skill": "Look it up (read-only)", "agent": "executor", "status": "done",
                      "description": "read where it is kept", "answer": "; ".join(reading["looked_up"])})
    _LOCAL_RUNS[eid] = {"ok": True, "execution_id": eid, "intent": rec["intent"], "status": "success",
                        "understood": reading.get("reading"), "reading_id": rec["id"], "steps": steps,
                        "outcome": "answered", "answer": reading["answer"], "started_at": rec["created"],
                        "completed_at": time.time()}
    for k in list(_LOCAL_RUNS)[:-50]:
        _LOCAL_RUNS.pop(k, None)
    return eid


def local_run(eid: str) -> dict | None:
    return _LOCAL_RUNS.get(eid)


def get(rid: str) -> dict | None:
    with _LOCK:
        rec = _READINGS.get(rid)
        return dict(rec) if rec else None


def confirm(rid: str, answers: dict | None, by: str) -> tuple[dict | None, str]:
    """(record, '') when the operator's confirmation may proceed; (None, why not) otherwise."""
    with _LOCK:
        rec = _READINGS.get(rid)
        if rec is None:
            return None, "no such reading (it may have expired): send the intent again"
        if rec["status"] != "confirm":
            return None, f"this reading is {rec['status']}, not waiting for a confirmation"
        if time.time() - float(rec["updated"]) > KEEP_S:
            rec["status"] = "expired"
            return None, "the reading is older than the live state it was made from: send the intent again"
        missing = [u["question"] for i, u in enumerate(rec["reading"].get("unknowns") or [])
                   if not str((answers or {}).get(str(i)) or (answers or {}).get(u["what"]) or "").strip()]
        bad = [u["question"] for i, u in enumerate(rec["reading"].get("unknowns") or []) if u.get("options")
               and str((answers or {}).get(str(i)) or "").strip() not in u["options"]]
        missing += [f"{q} (choose one of the listed files)" for q in bad]
        if missing:
            return None, "answer first: " + " | ".join(missing)
        rec.update(status="confirmed", confirmed_by=by, answers=dict(answers or {}), updated=time.time())
        return dict(rec), ""


def finish(rid: str, out: dict) -> None:
    with _LOCK:
        rec = _READINGS.get(rid)
        if rec:
            rec.update(status="running" if out.get("ok") else "failed", execution_id=out.get("execution_id"),
                       error=None if out.get("ok") else out.get("error"), run=out, updated=time.time())


# ---- the operator's answers -----------------------------------------------------------------------------------------
def _slug(name: str) -> str:
    base = re.sub(r"\.(ya?ml|json)(\..*)?$", "", name, flags=re.I).lower()
    return re.sub(r"[^a-z0-9]+", "-", base).strip("-")[:40] or "reference"


def _read_reference(path: str, words: list[str]) -> dict:
    """The executor with host access reads the operator's folder (read-only skill read-reference)."""
    from TossiANAF_core import psop_driver
    last = None
    for exe in executors():                         # the folder is on one of the servers: the one that has it answers
        out = psop_driver.call(exe, "read-reference", {"path": path, "words": words}, timeout_s=90)
        if out is not None and out.get("ok", True):
            return out
        last = out or last
    return last or {"ok": False, "error": "no executor answered", "files": [], "texts": {}}


def _profile_from(fname: str, text: str, who: str, path: str, read_ref=None) -> tuple[str, str]:
    """A reference file -> a saved profile (its name, a note or '') or ('', why not). A file that is not an OCUDU
    configuration but names one (live 2026-10-18: three-n310-split8.yaml is a charm config whose header says "Values
    follow ... <the OCUDU configs folder>/gnb_n310.yml") is followed there, once, and the operator is told."""
    from master_agent import profiles
    name = _slug(fname)
    have = profiles.get(name)
    if have and have.get("source") == f"file:{path}/{fname}":
        return name, ""
    if profiles.parse(text)[0] is None:
        hop = _follow(text, read_ref)
        if hop:
            to, body = hop
            n2, why = _profile_from(os.path.basename(to), body, who, os.path.dirname(to), read_ref)
            return (n2, f"{fname} is not an OCUDU configuration; it says its values follow {to}, so that file was "
                        f"used") if n2 else ("", why)
    out = profiles.put(name, text, who, source=f"file:{path}/{fname}",
                       notes="taken from the folder the operator named in an intent")
    return (name, "") if out.get("ok") else ("", out.get("error") or "not saved")


def cited_profile(rec: dict, who: str, read_ref=None) -> tuple[str, str]:
    """No profile chosen, and the confirmed reading's changes take their values from exactly ONE configuration file
    TossiANAF found (cited as evidence or named in the new value): that file is the profile, and the operator is told.
    Several: that is the operator's choice (file_choices asks it). Live 2026-10-18: with no profile the planner asked
    the operator for the N310's IP address, which the files on the host already had."""
    vals = [str(v) for v in (rec.get("answers") or {}).values()] + [str(a) for _, a in rec.get("answered_pairs") or []]
    vals += [str(c.get("to") or "") for c in (rec.get("reading") or {}).get("changes") or []]
    if any(v.startswith("profile:") or "preset:" in v for v in vals):
        return "", ""
    steps = (rec.get("investigation") or {}).get("full") or []
    files = rec.get("inv_files") or {}
    cited: list[str] = []
    for c in (rec.get("reading") or {}).get("changes") or []:
        for e in c.get("evidence") or []:
            m = re.fullmatch(r"E(\d+)", str(e).split(":")[0].strip())
            st = steps[int(m.group(1)) - 1] if m and 0 < int(m.group(1)) <= len(steps) else {}
            if st.get("tool") == "read_file" and (st.get("args") or {}).get("path"):
                cited.append(str(st["args"]["path"]))
        cited += _CONF_PATH.findall(str(c.get("to") or ""))
    cited = list(dict.fromkeys(cited))
    if len(cited) != 1:
        return "", ""
    path = cited[0]
    text = files.get(path) or _file_text(path, read_ref)
    if not text:
        return "", ""
    name, why = _profile_from(os.path.basename(path), text, who, os.path.dirname(path), read_ref)
    if not name:
        return "", ""
    return name, f"{path} (found by TossiANAF, cited by the reading you confirmed) is the radio profile {name}" + \
        (f"; {why}" if why else "")


def _follow(text: str, read_ref=None) -> tuple[str, str] | None:
    """The first configuration file a text names (an absolute path, also as host:/path) that IS an OCUDU
    configuration: (its path, its text)."""
    from master_agent import profiles
    for p in list(dict.fromkeys(_CONF_PATH.findall(str(text or ""))))[:4]:
        body = _file_text(p, read_ref)
        if body and profiles.parse(body)[0] is not None:
            return p, body
    return None


def after_answers(rid: str, who: str, read_ref=None, ask=None) -> str:
    """The operator answered the reading's questions: a folder named in an answer is read (the configurations matching
    the operator's words; one -> a saved profile, several -> a choice), then the intent is read AGAIN with the answers,
    so it becomes a concrete change (or a new, exact question). -> 'confirm' (back to the operator) | 'ready'."""
    from master_agent import profiles
    from TossiANAF_core.change import reference
    rec = get(rid)
    r, answers = rec["reading"], dict(rec.get("answers") or {})
    unknowns = r.get("unknowns") or []
    notes, ask_again, texts = [], [], dict(rec.get("ref_texts") or {})
    for i, u in enumerate(unknowns):
        a = str(answers.get(str(i)) or "").strip()
        if u.get("files"):                                    # the operator picked a file the investigation found
            text = (rec.get("inv_files") or {}).get(a) or _file_text(a, read_ref)
            if text:
                name, why = _profile_from(os.path.basename(a), text, who, os.path.dirname(a), read_ref)
                answers[str(i)] = f"profile:{name}" if name else a
                notes.append(f"{a} saved as profile {name}" + (f" ({why})" if why else "") if name else f"{a}: {why}")
            continue
        if u.get("options") and u.get("ref_path"):            # the operator picked one of the matching files
            if a in texts:
                name, why = _profile_from(a, texts[a], who, u["ref_path"], read_ref)
                answers[str(i)] = f"profile:{name}" if name else a
                notes.append(f"{u['ref_path']}/{a} saved as profile {name}" + (f" ({why})" if why else "")
                             if name else f"{a}: {why}")
            continue
        path = reference.path_in(a).rstrip("/") or ("/" if reference.path_in(a) else "")
        if not path:
            continue
        res = (read_ref or _read_reference)(path, sorted(reference.words_of(rec["intent"], a)))
        files = [f for f in res.get("files") or []
                 if profiles.parse(str((res.get("texts") or {}).get(f["name"], "")))[0] is not None]
        if not files:                    # none is an OCUDU configuration: one that a file there names, if any
            hop = next((h for h in (_follow(t, read_ref) for t in (res.get("texts") or {}).values()) if h), None)
            if hop:
                name, why = _profile_from(os.path.basename(hop[0]), hop[1], who, os.path.dirname(hop[0]), read_ref)
                if name:
                    answers[str(i)] = f"profile:{name}"
                    notes.append(f"{path} is not an OCUDU configuration; it names {hop[0]}, saved as profile {name}")
                    continue
            notes.append(f"{path}: {res.get('error') or 'no configuration there has a radio section'}")
            continue
        primary = sorted([f for f in files if not f.get("backup")] or files,
                         key=lambda f: -float(f.get("mtime") or 0))           # not a backup, newest first
        if len(primary) == 1:
            f = primary[0]
            name, why = _profile_from(f["name"], res["texts"][f["name"]], who, path, read_ref)
            if name:
                answers[str(i)] = f"profile:{name}"
                notes.append(f"{path}/{f['name']} saved as profile {name}")
            continue
        hits = sorted({w for f in primary for w in f.get("hits") or []})
        texts.update({f["name"]: res["texts"][f["name"]] for f in primary[:8]})
        ask_again.append({"what": f"reference file in {path}", "ref_path": path,
                          "options": [f["name"] for f in primary[:8]],
                          "question": f"{len(primary)} configurations in {path} mention {', '.join(hits)}. "
                                      f"Which one is yours for this change?"})
    # every answer so far, as "subject: answer" (never the question text: it lists alternatives the operator rejected)
    pairs = list(rec.get("answered_pairs") or []) + [
        [u.get("what") or "answer", answers[str(i)] if not (u.get("ref_path") is None and reference.path_in(
            str(answers[str(i)]))) else f"reference folder {reference.path_in(str(answers[str(i)])).rstrip('/')}"]
        for i, u in enumerate(unknowns) if str(answers.get(str(i)) or "").strip()]
    done = set(rec.get("answered_whats") or []) | {_norm(u.get("what")) for i, u in enumerate(unknowns)
                                                     if str(answers.get(str(i)) or "").strip()}
    if ask_again:
        mark(rid, status="confirm", answers={}, ref_texts=texts, notes=notes, answered_pairs=pairs,
             answered_whats=sorted(done), reading={**r, "unknowns": ask_again},
             candidates=sorted(set(rec.get("candidates") or []) | {str(o) for u in unknowns
                                                                   for o in u.get("options") or []}))
        return "confirm"
    qa = "; ".join(f"{w}: {a}" for w, a in pairs)
    text = f"{rec['intent']}\nThe operator's answers: {qa}" if qa else rec["intent"]
    chosen = [p for p in (profiles.get(str(a)[len("profile:"):]) for _, a in pairs if str(a).startswith("profile:"))
              if p]
    inv = rec.get("investigation") or {}
    evidence = {"steps": inv.get("full") or [], "findings": inv.get("findings") or [],
                "summary": inv.get("summary")} if inv.get("full") else None
    group = sorted({str(o) for i, u in enumerate(unknowns) if _ALL.search(str(answers.get(str(i)) or ""))
                    for o in u.get("options") or [] if not _ALL.search(str(o))})
    mark(rid, phase="reading your answers")
    reading = read(text, ask=ask, chosen=chosen, evidence={**evidence, "held": inv.get("held") or {}}
                   if evidence else None)
    if group:                                 # "all of them": each offered object gets the same change
        reading["targets"] = sorted(set(reading.get("targets") or []) | set(group))
        for c in list(reading.get("changes") or []):
            if c.get("target") in group:
                reading["changes"] += [{**c, "target": o} for o in group
                                       if not any(x.get("target") == o and x.get("what") == c.get("what")
                                                  for x in reading["changes"])]
    reading["read_with_answers"] = bool(qa)
    reading["unknowns"] = [x for x in reading["unknowns"]                 # never asked twice, in any words
                           if not any(similar(x.get("what"), d) for d in done)]
    if any(str(a).startswith("profile:") for _, a in pairs):  # the profile holds the equipment values
        reading["unknowns"] = [x for x in reading["unknowns"]
                               if not _EQUIPMENT_Q.search(f"{x.get('what')} {x.get('question')}")]
    # the objects an answer can name: what was offered or read as a target, and what the intent's facts are about
    # (live 2026-10-18: "use first one" bound the server named "one" as a second target)
    cands = (set(rec.get("candidates") or []) | {str(o) for u in unknowns for o in u.get("options") or []}
             | set(r.get("targets") or []) | set(reading.get("targets") or []) | set(inv.get("held") or {})
             | {str(a) for w, a in pairs if w == "the object meant"})         # a click on the offered objects
    _bind_targets(reading, pairs, cands)
    status = "confirm" if reading["unknowns"] else "ready"
    mark(rid, reading=reading, answers=answers if status == "ready" else {}, notes=notes, answered=text,
         answered_pairs=pairs, status=status, answered_whats=sorted(done), candidates=sorted(cands))
    return status


def _file_text(path: str, read_ref=None) -> str:
    """A file the investigation found but did not read: read now (same allowed folders, configuration files only)."""
    from TossiANAF_core.change import reference
    if not reference.path_in(path) or reference.allowed(os.path.dirname(path)):
        return ""
    res = (read_ref or _read_reference)(os.path.dirname(path), sorted(reference.words_of(os.path.basename(path))))
    return str((res.get("texts") or {}).get(os.path.basename(path)) or "")


_EQUIPMENT_Q = re.compile(r"\b(config(uration)?s?|settings?|values?|parameters?|profile|reference|file|device|"
                          r"radio|sdr|ru_\w+|cell_cfg)\b", re.I)


def _bind_targets(reading: dict, pairs: list, candidates: set[str] | None = None) -> None:
    """Live objects the operator named in an answer are THE targets (live 2026-10-18: answered "ocudu-du", read back as
    ocudu-du-2 because the question had listed both). One named object: changes and keeps aimed at another move to it;
    several: only those stay. "all of them" / "both" keeps the reading as it is."""
    said = " ".join(str(a) for _, a in pairs).lower()
    if _ALL.search(said):
        return
    objs = objects_of(_facts_by_agent(time.time()))
    if candidates is not None:
        objs = {o: v for o, v in objs.items() if o in candidates}
    named = sorted(o for o in objs if re.search(rf"(?<![a-z0-9-]){re.escape(o.lower())}(?![a-z0-9-])", said))
    if not named:
        return
    moved = set()
    for group in ("changes", "keep"):
        kept = []
        for c in reading.get(group) or []:
            if c.get("target") in named:
                kept.append(c)
            elif len(named) == 1:
                moved.add(c.get("target"))
                kept.append({**c, "target": named[0]})
        reading[group] = kept
    reading["targets"] = named
    for wrong in moved:
        if wrong and len(named) == 1:
            reading["reading"] = re.sub(rf"(?<![a-z0-9-]){re.escape(wrong)}(?![a-z0-9-])", named[0],
                                        reading.get("reading") or "")
    if moved:
        reading.setdefault("assumptions", []).append(f"the target is {named[0]}, as you answered")


def mark(rid: str, **fields) -> None:
    with _LOCK:
        rec = _READINGS.get(rid)
        if rec:
            if "phase" in fields and fields["phase"] != rec.get("phase"):
                fields["phase_at"] = time.time()          # the portal counts the seconds of what it is doing now
            rec.update(updated=time.time(), **fields)


def finish_planned(rid: str, out: dict) -> None:
    """The change was planned by an executor's Change Engine: the plan is on the Changes tab."""
    mark(rid, status="planned", plan_id=out.get("plan_id"), executor=out.get("executor"),
         plan_state=out.get("state"), plan_answer=out.get("answer"), error=None)


def cancel(rid: str) -> bool:
    with _LOCK:
        rec = _READINGS.get(rid)
        if rec and rec["status"] in ("understanding", "confirm"):
            rec.update(status="cancelled", updated=time.time())
            return True
        return False
