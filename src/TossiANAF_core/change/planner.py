# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
planner.py — a CONFIRMED reading becomes typed changes (design §8). Runs in the executor, next to the adapters.

  1. resources: each live object of the reading ("ocudu-du") is resolved by the adapters to the resource that holds its
     configuration (a Helm release, a webui object ...). None found -> not handled here (the caller falls back).
  2. profiles: an operator profile named in the answers ("profile:<name>") is mapped into the values by the adapter
     (the chart's profile_map) — deterministic, no model.
  3. the model proposes the REST as patches on the resource's writable values only, from the confirmed change, the
     answers and the profile; equipment- or site-specific values it does not have become questions, never guesses.
  4. the engine plans it (validation: chart render, the NF's own --dryrun, host requirements); a refusal goes back to
     the model for at most PLAN_REPAIR_ROUNDS repairs, with the validator's exact words.
"""
from __future__ import annotations

import json
import os
import re

from TossiANAF_core import config
from TossiANAF_core.change import site
from TossiANAF_core.change.model import (
    JSON,
    Change,
    ChangeError,
    ChangePlan,
    Expectation,
    NoAdapter,
    Op,
    PatchOp,
    ResourceRef,
    decode,
    local_target,
)

# the planner's own loop: propose -> the engine checks (chart, the NF's validator, preconditions) -> the refusal goes
# back -> propose again, remembering every attempt (operator 2026-10-18: "why is it not using recursive techniques?")
PLAN_REPAIR_ROUNDS = int(os.getenv("TOSSIANAF_PLAN_REPAIR_ROUNDS", "4"))
TIMEOUT_S = int(os.getenv("TOSSIANAF_PLANNER_TIMEOUT_S", "150"))
_PROFILE = re.compile(r"^\s*profile:\s*([a-z0-9][a-z0-9-]*)\s*$", re.I)

SYSTEM = ("You turn a confirmed change to a 5G network into exact JSON patches on configuration values. You never "
          "invent a value: what you do not have is a question. You answer with one JSON object and nothing else.")


def resources_for(reading: dict, registry, stacks: list[str]) -> dict[str, ResourceRef]:
    """Live object -> the resource holding its configuration, asked of every adapter that can say."""
    out: dict[str, ResourceRef] = {}
    for obj in reading.get("targets") or []:
        for name in registry.names():
            for stack in stacks:
                try:
                    ad = registry.adapter(name, local_target(stack))
                except NoAdapter:
                    continue
                find = getattr(ad, "resource_of", None)
                if find is None:
                    continue
                try:
                    ref = find(obj)
                except Exception:  # noqa: BLE001
                    ref = None
                if ref is not None:
                    out[obj] = ref
                    break
            if obj in out:
                break
    return out


def chosen_profiles(answers: dict, reading: dict, profiles: dict[str, dict]) -> list[dict]:
    """Profiles the operator chose in an answer ("profile:<name>") or named in the intent."""
    names = []
    for v in (answers or {}).values():
        m = _PROFILE.match(str(v))
        if m:
            names.append(m.group(1).lower())
    words = (reading.get("intent") or "").lower()
    names += [n for n in profiles if re.search(rf"(?<![a-z0-9-]){re.escape(n)}(?![a-z0-9-])", words)]
    return [profiles[n] for n in dict.fromkeys(names) if n in profiles]


_PRESET = re.compile(r"preset:\s*([a-z0-9][a-z0-9._-]*)", re.I)


def chosen_preset(reading: dict, answers: dict) -> str:
    """'preset:<name>' in a confirmed change's new value or in an answer."""
    said = [str(c.get("to") or "") for c in reading.get("changes") or []] + [str(v) for v in (answers or {}).values()]
    for t in said:
        m = _PRESET.search(t)
        if m:
            return m.group(1).lower()
    return ""


def prompt(restated: str, res: dict[str, dict], fixed: list[dict], answers: dict, findings: str = "",
           previous: dict | None = None, site_text: str = "", tried: list[dict] | None = None) -> str:
    parts = ["The confirmed change (the operator confirmed exactly this):", restated, ""]
    if site_text:
        parts += ["What this site has, measured now (use it to connect the change to the site — never ask what it "
                  "answers):", site_text, ""]
    for key, r in res.items():
        parts += [f"Resource {key} ({r['kind']}). Values you may change (JSON pointer -> current value; "
                  f"\"<secret>\" is a "
                  f"credential: never touch it):", json.dumps(r["writable"], indent=1)[:6000],
                  "What these values mean:", *[f"- {p}: {d}" for p, d in r["docs"].items()], ""]
    if fixed:
        parts += ["Already decided from the operator's profile (do not repeat or change these):",
                  json.dumps(fixed, indent=1)[:4000], ""]
    if answers:
        parts += ["The operator's answers:", json.dumps(answers)[:1500], ""]
    parts += ["""Answer with this JSON object:
{"patches": [{"ref": "<resource key>", "op": "add" | "replace" | "remove", "path": "<JSON pointer under a value above>",
              "value": <new value>}],
 "questions": [{"id": "<short id>", "text": "<what you need from the operator>"}],
 "notes": "<one sentence: what the patches do>"}
Rules:
1. Patch only what the confirmed change needs; keep everything else exactly as it is.
2. Every value comes from the confirmed change, the operator's answers or the profile. Values specific to a site or a
   piece of equipment (addresses, MACs, VLANs, network names, device arguments, timing) that you do not have are
   questions — never invent them.
3. Settings the values' meaning says a mode REQUIRES (e.g. a mode that needs a peer to be off, or a pod setting it
   needs) belong in the patches when the meaning states them; when only the site can say, ask.
4. Paths are JSON pointers under the values listed for that resource.
5. Work out what the site facts answer: e.g. a workload that must reach an address goes on the network (or the host
   network) whose host NIC holds that address. Ask only what no site fact, profile or answer settles.
6. One radio (one device address) serves one DU. If the change would give the same radio to several targets, ask
   which one gets it instead of patching them all."""]
    for i, t in enumerate(tried or []):                    # every earlier attempt and why it was refused
        parts += ["", f"Attempt {i + 1} was checked and REFUSED: {t['why'][:900]}",
                  f"Attempt {i + 1}'s patches: {json.dumps(t['patches'])[:1500]}"]
    if tried:
        parts += ["Fix the cause the refusal names (it is the chart's / the NF's own words); do not repeat a refused "
                  "attempt. If the refusal cannot be fixed with the values you have, ask."]
    elif findings:
        parts += ["", "Your previous patches were checked and refused with this finding; fix them (or ask):", findings,
                  "Previous answer:", json.dumps(previous or {})[:3000]]
    return "\n".join(parts)


def parse_json(text: str) -> dict | None:
    """One JSON object from a model's answer: <think> blocks and code fences removed; None when there is none."""
    t = re.sub(r"(?s)<think>.*?</think>", "", text or "").strip()
    t = re.sub(r"^```(?:json)?|```$", "", t.strip(), flags=re.M).strip()
    i, j = t.find("{"), t.rfind("}")
    if i < 0 or j <= i:
        return None
    body = t[i:j + 1]
    # a model's small slips, repaired one at a time before giving up (live 2026-11-28: qwen3-coder ended an otherwise
    # right reading with `..."]"}` — a stray quote — and the operator's intent failed "no JSON in the answer")
    tries = [
        body,
        re.sub(r'([\]}])"(\s*[}\]])', r"\1\2", body),                     # a stray quote after ] or } before } or ]
        re.sub(r",\s*([}\]])", r"\1", body),                                # trailing commas
    ]
    tries.append(re.sub(r",\s*([}\]])", r"\1", tries[1]))                     # both
    for cand in tries:
        try:
            out = json.loads(cand)
            return out if isinstance(out, dict) else None
        except ValueError:
            continue
    try:                                                                     # text after the first whole object
        out, _ = json.JSONDecoder().raw_decode(t[i:])
        return out if isinstance(out, dict) else None
    except ValueError:
        return None


def _ask(text: str) -> dict | None:
    parse = parse_json
    order = [(config.LLM_BASE_URL, config.LLM_MODEL, config.LLM_KEY)]
    if config.DIAG_LLM_BASE_URL:
        order.append((config.DIAG_LLM_BASE_URL, config.DIAG_LLM_MODEL or config.LLM_MODEL, config.DIAG_LLM_KEY))
    for base, model, key in order:
        if not base:
            continue
        try:
            with config.operator_lane(True):
                out = parse(config.chat(base, model, key, text, TIMEOUT_S, system=SYSTEM, purpose="plan-change"))
            if out is not None:
                return out
        except Exception:  # noqa: BLE001
            continue
    return None


def plan(engine, restated: str, reading: dict, answers: dict, operator: str, profiles: dict[str, dict],
         stacks: list[str], ask=None, site_ctx=None) -> tuple[ChangePlan | None, str]:
    """(plan, '') or (None, why this executor cannot plan it — the caller falls back)."""
    ask = ask or _ask
    refs = resources_for(reading, engine.registry, stacks)
    missing = [o for o in reading.get("targets") or [] if o not in refs]
    if not refs:
        return None, f"no adapter here holds the configuration of {', '.join(missing) or 'the targets'}"
    by_key = {r.key(): r for r in refs.values()}
    res: dict[str, dict] = {}
    for key, ref in by_key.items():
        schema = engine.registry.schema(ref)
        cur = engine.registry.adapter(ref.adapter, ref.target).read(ref)
        if cur is None:
            return None, f"{ref.short()} cannot be read"
        from TossiANAF_core.change import resolve
        res[key] = {"kind": ref.kind, "docs": schema.docs,
                    "writable": {w: resolve.get(cur.spec, w, None) for w in schema.writable}}
    fixed: list[dict] = []
    notes: list[str] = [f"not included: {', '.join(missing)} — no adapter here holds their configuration yet, so "
                        f"TossiANAF does not change them"] if missing else []
    for prof in chosen_profiles(answers, reading, profiles):
        for key, ref in by_key.items():
            ad = engine.registry.adapter(ref.adapter, ref.target)
            if not hasattr(ad, "profile_patches"):
                continue
            pats, unmapped = ad.profile_patches(ref, prof)
            fixed += [{"ref": key, "op": p.op, "path": p.path, "value": p.value} for p in pats]
            if unmapped:
                notes.append(f"profile {prof['name']}: sections {unmapped} have no place in {ref.kind}")
    chosen = chosen_profiles(answers, reading, profiles)
    addrs = [a for p in chosen for a in site.addresses_in(p.get("sections") or {})]
    site_text = ""
    if addrs:
        try:
            site_text = site.text(site_ctx(addrs) if site_ctx else site.context(addrs))
        except Exception as e:  # noqa: BLE001 — without site facts the planner asks instead of working it out
            notes.append(f"the site's networks could not be read ({type(e).__name__})")
    preset = chosen_preset(reading, answers)
    if preset:                         # the operator's validated configuration: applied exactly, no model patches
        pre, missing_p = [], []
        for key, ref in by_key.items():
            ad = engine.registry.adapter(ref.adapter, ref.target)
            got = next((p for p in getattr(ad, "presets", lambda r: [])(ref) if p["name"] == preset), None)
            if got is None:
                missing_p.append(ref.short())
                continue
            cur = ad.read(ref)
            try:
                pre += [{"ref": key, "op": p.op, "path": p.path, "value": p.value}
                        for p in ad.preset_patches(ref, got, cur.spec if cur else {})]
            except ValueError as e:      # the preset cannot be placed here (no fronthaul port for its radio ...)
                return None, f"preset {preset}: {e}"
            notes.append(f"preset {preset} ({got['description'][:160]})")
            notes += list(getattr(ad, "notes", None) or [])     # what was measured to place it (fronthaul port ...)
        if missing_p or not pre:
            return None, f"no preset '{preset}' here for {', '.join(missing_p) or 'the targets'}"
        last = engine.plan(restated, operator, _changes(pre, by_key, reading), references=[
            {"kind": "planner", "restated": restated, "reading": reading, "answers": answers,
             "text": reading.get("reading", "")[:400], "preset": preset},
            *({"kind": "note", "text": n} for n in notes)])
        return last, ""
    guard = {key: (set(getattr(engine.registry.adapter(r.adapter, r.target), "identity", lambda x: [])(r)),
                   {f["path"] for f in fixed if f["ref"] == key}) for key, r in by_key.items()}
    asked_for = " ".join(f"{c.get('what')} {c.get('to')}" for c in reading.get("changes") or []).lower()
    findings, previous, last = "", None, None
    tried: list[dict] = []
    for _ in range(PLAN_REPAIR_ROUNDS + 1):
        out = ask(prompt(restated, res, fixed, answers, findings, previous, site_text, tried))
        if out is None:
            return None, "the model could not propose the patches"
        questions = [q for q in out.get("questions") or [] if isinstance(q, dict) and q.get("text")]
        mine, dropped = [], []
        for p in out.get("patches") or []:        # never over the profile / preset, never the object's identity
            if not isinstance(p, dict):
                continue
            ident, fx = guard.get(str(p.get("ref")), (set(), set()))
            path = str(p.get("path") or "")
            over = any(f == path or f.startswith(path.rstrip("/") + "/") for f in fx) and p.get("op") != "add"
            idt = any(path == i or i.startswith(path.rstrip("/") + "/") or path.startswith(i + "/") for i in ident) \
                and not any(i.rsplit("/", 1)[-1].lower() in asked_for for i in ident)
            (dropped if over or idt else mine).append(p)
        if dropped:
            gone = "; ".join(f"{p.get('op')} {p.get('path')}" for p in dropped)[:300]
            notes.append("not used from the model: " + gone
                         + " (it would override the chosen profile or the object's identity)")
        patches = fixed + mine
        try:
            changes = _changes(patches, by_key, reading)
        except (ChangeError, ValueError, KeyError) as e:
            findings, previous = f"the patches are not well formed: {e}", out
            tried.append({"why": findings, "patches": out.get("patches") or []})
            continue
        missing_to = _new_values_missing(reading, patches, known=set(profiles or {}))
        if missing_to:
            # every new value the operator confirmed is IN the patches — else the plan does something else, or nothing
            # (live 2026-10-28: "point the CU at 192.168.1.111" became replace /amf/address = "192.168.1.115", the OLD
            # value: a plan that would have succeeded and changed nothing)
            findings, previous = ("the patches do not set the new value(s) the operator confirmed: " + "; ".join(
                f"{w} -> {t}" for w, t in missing_to) + " — set each to exactly that value (the 'to' of the reading, "
                "never its 'from')"), out
            tried.append({"why": findings, "patches": out.get("patches") or []})
            last = None
            continue
        last = engine.plan(restated, operator, changes, questions=[{"id": str(q.get("id") or i), "kind": "text",
                                                                   "text": str(q["text"])[:400]}
                                                                  for i, q in enumerate(questions)],
                           references=[{"kind": "planner", "restated": restated, "reading": reading,
                                        "answers": answers, "text": reading.get("reading", "")[:400]},
                                       *({"kind": "note", "text": n} for n in notes)])
        if last.verdict != "refused" or last.refusal.get("reason") not in ("validation", "precondition"):
            return last, ""
        findings, previous = last.refusal.get("message", ""), out        # the validator's words go back
        why = "; ".join(str(e.get("message") or "") for e in last.refusal.get("errors") or []) or findings
        tried.append({"why": why, "patches": out.get("patches") or []})
    if last is None:
        return None, f"the model could not propose valid patches: {findings[:300]}"
    return last, ""


def _new_values_missing(reading: dict, patches: list[dict], known: set | None = None) -> list[tuple[str, str]]:
    """(what, to) of every confirmed change whose new value no patch sets (presets / profiles are applied whole)."""
    import json as _json
    text = " ".join(_json.dumps(p.get("value"), default=str) for p in patches if p.get("op") in ("add", "replace"))
    out = []
    for c in reading.get("changes") or []:
        to = str(c.get("to") or "").strip()
        # a concrete value only (an address, a number, a name — one token): a described target ("an SDR radio", "uhd
        # type=n3xx", "profile lab-radio") is worked out into values by the planner, not copied
        if not to or to.startswith(("preset:", "profile:")) or len(to) > 120 or re.search(r"\s", to) \
                or to in (known or set()) or not re.search(r"\d", to):
            continue                            # a name (a profile, a mode) is worked into values; a literal is not
        if to not in text and to.strip("\"'") not in text:
            out.append((str(c.get("what") or "?"), to))
    return out


def _changes(patches: list[dict], by_key: dict[str, ResourceRef], reading: dict) -> list[Change]:
    """Patches grouped per resource into UPDATE changes (the reading's words as the reason)."""
    grouped: dict[str, list[PatchOp]] = {}
    for p in patches:
        key = str(p.get("ref") or "")
        if key not in by_key:
            raise ValueError(f"unknown resource {key!r} (known: {', '.join(by_key)})")
        if p.get("op") not in ("add", "replace", "remove") or not str(p.get("path") or "").startswith("/"):
            raise ValueError(f"bad patch {p}")
        grouped.setdefault(key, []).append(PatchOp(p["op"], p["path"], p.get("value")))
    if not grouped:
        raise ValueError("no patch at all")
    return [Change(by_key[k], Op.UPDATE, patch=ops, reason=reading.get("reading", "")[:300]) for k, ops in
            grouped.items()]


def expectations_from(raw: list[JSON]) -> list[Expectation]:
    return [decode(Expectation, e) for e in raw or []]
