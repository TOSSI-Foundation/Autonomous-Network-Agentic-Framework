# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
skillrag.py — the KNOWLEDGE-RAG seam: retrieval over the 3GPP / vendor "skills" corpus.

This is NOT semantic.py. semantic.py is EXPERIENCE memory — it recalls this stack's own past
incidents and the fix that worked. skillrag is DOCTRINE — the 3GPP specs and the vendor L1 guides
(NVIDIA Aerial, FlexRAN, OCUDU-L1, OAI-L1), authored as markdown "skills" by the skills/RAG owner
(Madhav), embedded with bge-m3 and stored in Milvus so an agent can ground a diagnosis in what the
spec/vendor actually SAYS. The two are complementary: recall a similar past incident AND the clause
that governs it.

Contract (the interface the skills/RAG owner fills — see the "ask Madhav" list):
  * one Milvus collection for the skills corpus (default `<tag>_skills`, names.TAG), separate from incidents;
  * each chunk carries metadata: domain, layer, vendor, spec, skill_name, source_path, version, text;
  * retrieve(query, domain=, layer=, vendor=, spec=) embeds the query with bge-m3 and returns the
    nearest chunks WHOSE METADATA MATCHES the scope — that scope filter is how "which skills are
    THIS agent's" is answered: the RAN-L1 agent only ever asks for domain=ran, layer=l1 (+ its vendor).

Degrades to empty: if the corpus is unpopulated or the embedder/Milvus is unreachable, every call
returns [] and the agent falls back to its own evidence + the LLM. Skills NEVER gate or block a heal.
Swapping skills over time is a pure data operation on the collection — this module and the agent are
untouched.
"""
from __future__ import annotations

import json
import os
import urllib.request
from TossiANAF_core.names import NS, TAG

# same infra as semantic.py (one TEI bge-m3 + one Milvus in the agents' namespace) — reuse, don't fork.
EMBED_URL = os.getenv("EMBED_URL", f"http://tei-embed.{NS}:80")
MILVUS_URI = os.getenv("MILVUS_URI", f"http://milvus.{NS}:19530")
COLLECTION = os.getenv("TOSSIANAF_SKILLS_COLLECTION", f"{TAG.replace('-', '_')}_skills")
DIM = int(os.getenv("TOSSIANAF_EMBED_DIM", "1024"))                 # bge-m3 = 1024
ENABLED = os.getenv("TOSSIANAF_SKILLS_RAG", "on").lower() in ("on", "1", "true", "yes")
# minimum COSINE similarity for a chunk to count as relevant — below this it's "closest available",
# not "about this", so we don't surface it as spec grounding.
SIM_FLOOR = float(os.getenv("TOSSIANAF_SKILLS_SIM_FLOOR", "0.55"))

# the metadata fields a chunk may be scoped by (MUST match the schema the skills/RAG owner writes).
# A retrieve() call filters on whichever of these the caller pins — that is the skill→agent routing.
SCOPE_FIELDS = ("domain", "layer", "vendor", "spec", "skill_name")

_client = None
_client_tried = False


def enabled() -> bool:
    return ENABLED


def _embed(text: str) -> list[float] | None:
    """Embed one string via TEI (bge-m3). None if unavailable (best-effort)."""
    if not ENABLED or not text:
        return None
    from TossiANAF_core import semantic                  # one TEI client for the agent: cached, the text's head only
    return semantic.tei_embed(text)


def _milvus():
    """Connect to Milvus if the skills collection already EXISTS. Unlike semantic.py we do NOT create
    it — the corpus is owned/populated by the skills/RAG side; an empty or missing collection just
    means 'no skills yet', and retrieval returns []."""
    global _client, _client_tried
    if _client is not None or _client_tried:
        return _client
    _client_tried = True
    try:
        from TossiANAF_core.semantic import _store
        c = _store()
        _client = c if c.has_collection(COLLECTION) else None
    except Exception:  # noqa: BLE001
        _client = None
    return _client


def _q(v) -> str:
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _scope_filter(scope: dict) -> str:
    """A Milvus boolean filter from the pinned scope fields — the skill→agent routing. Only fields in
    SCOPE_FIELDS with a non-empty value are used; a list value becomes an `in [...]` (e.g. vendor in
    the deployed vendor + 'generic')."""
    terms = []
    for k in SCOPE_FIELDS:
        v = scope.get(k)
        if v in (None, "", [], ()):
            continue
        if isinstance(v, (list, tuple, set)):
            vals = ", ".join(_q(x) for x in v if x not in (None, ""))
            if vals:
                terms.append(f"{k} in [{vals}]")
        else:
            terms.append(f"{k} == {_q(v)}")
    return " and ".join(terms)


def retrieve(query: str, *, k: int = 6, floor: float | None = None, **scope) -> list[dict]:
    """Top-k skill chunks whose bge-m3 embedding is >= floor cosine-similar to `query` AND whose
    metadata matches `scope` (domain=, layer=, vendor=, spec=, skill_name=; a list = any-of). Returns
    [{text, similarity, skill_name, spec, source_path, domain, layer, vendor, version}], best first.
    Empty when the corpus is unpopulated or the embedder/Milvus is down."""
    if not ENABLED:
        return []
    vec = _embed(query)
    c = _milvus()
    if not vec or not c:
        return []
    fl = SIM_FLOOR if floor is None else floor
    try:
        res = c.search(COLLECTION, data=[vec], limit=max(k * 2, k),
                       filter=_scope_filter(scope),
                       output_fields=["text", "skill_name", "spec", "source_path",
                                      "domain", "layer", "vendor", "version"])
        out: list[dict] = []
        for hit in (res[0] if res else []):
            e = hit.get("entity", hit)
            sim = round(hit.get("distance", 0.0), 3)
            if sim < fl:
                continue
            out.append({"text": e.get("text", ""), "similarity": sim,
                        "skill_name": e.get("skill_name", ""), "spec": e.get("spec", ""),
                        "source_path": e.get("source_path", ""), "domain": e.get("domain", ""),
                        "layer": e.get("layer", ""), "vendor": e.get("vendor", ""),
                        "version": e.get("version", "")})
            if len(out) >= k:
                break
        return out
    except Exception:  # noqa: BLE001
        return []


def context_block(query: str, *, k: int = 4, **scope) -> str:
    """The retrieved chunks rendered as a citable grounding block for an LLM prompt — '' when nothing
    relevant (so the prompt is unchanged when the corpus is empty). Each chunk is tagged with its
    skill/spec/version so a diagnosis can cite the clause it relied on. A core or RAN scope also gets TossiKB's
    cited briefing (the specs, how each stack implements them, quirks, code) when TossiKB is on for this site."""
    kb = ""
    if scope.get("domain") in ("ran", "core"):
        from TossiANAF_core import knowledge
        if knowledge.enabled():
            md = knowledge.context(query)
            if md:
                kb = (f"{knowledge.LABEL} (cited doctrine, not a live fact of this system; bindings and quirks are "
                      "machine-derived and 'proposed' — unreviewed — unless marked reviewed):\n" + md[:6000])
    hits = retrieve(query, k=k, **scope)
    if not hits:
        return kb
    lines = []
    for h in hits:
        tag = " · ".join(x for x in (h.get("spec"), h.get("skill_name"),
                                     (f"v{h['version']}" if h.get("version") else "")) if x)
        # parentheses, NOT [brackets]: the diagnosis validator treats [bracketed] tokens as fact-id
        # citations and rejects any that is not a known fact — a spec clause must never look like one.
        lines.append(f"({tag or 'skill'} ~{h['similarity']}) {h['text'][:800]}")
    block = "SKILLS / SPEC CONTEXT (3GPP + vendor doctrine; grounding, not live facts):\n" + "\n\n".join(lines)
    return f"{kb}\n\n{block}" if kb else block
