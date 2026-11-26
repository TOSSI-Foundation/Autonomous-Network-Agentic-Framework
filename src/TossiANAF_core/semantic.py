# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
semantic.py — optional RAG / semantic memory for the agents.

Embeds incident evidence with bge-m3 (served by TEI on our server, CPU) and stores/searches it
in Milvus, so a NOVEL fault can recall the most-similar PAST incident (and its verified fix) even
when the exact fault-signature has never been seen. This complements — does not replace — the
deterministic ontology + exact-signature skill-hub (memory.py):

    diagnose  : recalled similar incidents are added as RAG context for the LLM disambiguation.
    remediate : when no exact runbook exists, a similar past VERIFIED fix can seed a candidate.

Runs entirely on our infra, CPU-only (tei-embed + Milvus in the agents' namespace). Degrades gracefully:
if the embed endpoint or Milvus is unreachable, every call returns empty and the agent falls back
to the deterministic path. Embeddings NEVER gate or block a heal.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import threading
import time
import urllib.request
from collections import OrderedDict
from TossiANAF_core.names import NS, TAG

EMBED_URL = os.getenv("EMBED_URL", f"http://tei-embed.{NS}:80")
MILVUS_URI = os.getenv("MILVUS_URI", f"http://milvus.{NS}:19530")
COLLECTION = os.getenv("TOSSIANAF_INCIDENT_COLLECTION", f"{TAG.replace('-', '_')}_incidents")
DIM = int(os.getenv("TOSSIANAF_EMBED_DIM", "1024"))          # bge-m3 = 1024 (matches Registry KG)
ENABLED = os.getenv("AGENT_SEMANTIC_MEMORY", "on").lower() in ("on", "1", "true", "yes")

_client = None
_client_tried = False


# the agents embed the same incident texts every cycle; on a CPU-only TEI each long text costs seconds on every core
# (live 2026-10-30: TEI at ~18 of 48 cores, the server's load 75). The head of a text is what retrieval matches on.
EMBED_CHARS = int(os.getenv("TOSSIANAF_EMBED_CHARS", "2000"))
EMBED_CACHE_N = int(os.getenv("TOSSIANAF_EMBED_CACHE", "512"))
_CACHE: OrderedDict = OrderedDict()
_CACHE_LOCK = threading.Lock()


def tei_embed(text: str) -> list[float] | None:
    """One string through TEI (bge-m3), the same text answered from memory. None if unavailable (best-effort)."""
    if not text:
        return None
    text = text[:EMBED_CHARS]
    key = hashlib.sha1(text.encode()).hexdigest()
    with _CACHE_LOCK:
        if key in _CACHE:
            _CACHE.move_to_end(key)
            return _CACHE[key]
    try:
        req = urllib.request.Request(EMBED_URL + "/embed", json.dumps({"inputs": text}).encode(),
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            v = json.loads(r.read())
        v = v[0] if (isinstance(v, list) and v and isinstance(v[0], list)) else v
    except Exception:  # noqa: BLE001 — embeddings are best-effort
        return None
    if isinstance(v, list) and v:
        with _CACHE_LOCK:
            _CACHE[key] = v
            while len(_CACHE) > EMBED_CACHE_N:
                _CACHE.popitem(last=False)
    return v


def embed(text: str) -> list[float] | None:
    """Embed one string via TEI (bge-m3). Returns a 1024-float vector or None if unavailable."""
    if not ENABLED or not text:
        return None
    return tei_embed(text)


VECTOR_STORE = os.getenv("TOSSIANAF_VECTOR_STORE", "sqlite")   # sqlite (the agents' shared file) | milvus


def _store():
    """The vector store: the agents' SQLite file (operator decision 2026-10-28), or Milvus when chosen."""
    if VECTOR_STORE == "milvus":
        from pymilvus import MilvusClient  # type: ignore
        return MilvusClient(uri=MILVUS_URI)
    from TossiANAF_core import vecstore
    c = vecstore.client()
    if c is None:
        raise RuntimeError(f"vector store {vecstore.PATH} cannot be opened")
    return c


def _milvus():
    """Lazily connect to Milvus + ensure the incident collection exists. None if unavailable."""
    global _client, _client_tried
    if _client is not None or _client_tried:
        return _client
    _client_tried = True
    try:
        c = _store()
        if not c.has_collection(COLLECTION):
            c.create_collection(COLLECTION, dimension=DIM, auto_id=True, metric_type="COSINE")
        _client = c
    except Exception:  # noqa: BLE001
        _client = None
    return _client


def _incident_text(agent: str, fault_id: str, alarm: dict, evidence: list[str]) -> str:
    return (f"{agent} {fault_id}: {alarm.get('probableCause', '')} "
            f"{alarm.get('eventType', '')} | " + " | ".join(evidence[:8]))


# the same incident again (same agent, fault, outcome and resolution, near-identical evidence) is COUNTED, not stored
# again: 1,579 rows held 108 distinct incidents (one escalation 252 times), so top-k recall returned copies of one
# row. Rows expire: an unresolved one after 30 days, a verified fix after 180 (the stack changes; old fixes rot).
DEDUP_SIM = float(os.getenv("TOSSIANAF_DEDUP_SIM", "0.97"))
TTL_FAILED_S = float(os.getenv("TOSSIANAF_FAILED_INCIDENT_TTL_DAYS", "30")) * 86400
TTL_WORKED_S = float(os.getenv("TOSSIANAF_INCIDENT_TTL_DAYS", "180")) * 86400
PRUNE_EVERY_S = 3600
_pruned = {"t": 0.0}


def _q(v) -> str:
    """A string literal for a Milvus filter expression."""
    return '"' + str(v).replace("\\", "\\\\").replace('"', '\\"') + '"'


def id_time(pk) -> float:
    """Milvus auto ids are hybrid timestamps ((physical ms << 18) | logical): the insert time of a row without ts."""
    try:
        return (int(pk) >> 18) / 1000.0
    except (TypeError, ValueError):
        return 0.0


def _duplicate(c, vec: list[float], agent: str, fault_id: str, worked: bool, resolution: str) -> dict | None:
    flt = (f"agent == {_q(agent)} and fault_id == {_q(fault_id)} and worked == {'true' if worked else 'false'} "
           f"and resolution == {_q(resolution)}")
    res = c.search(COLLECTION, data=[vec], limit=1, filter=flt, output_fields=["seen", "first_seen"])
    hit = (res[0][0] if res and res[0] else None)
    if not hit or hit.get("distance", 0) < DEDUP_SIM:
        return None
    return {"id": hit.get("id"), **(hit.get("entity") or {})}


def _prune(c, now: float) -> None:
    """Expired incidents go (at most once an hour per agent)."""
    if now - _pruned["t"] < PRUNE_EVERY_S:
        return
    _pruned["t"] = now
    c.delete(COLLECTION, filter=f"worked == false and ts < {now - TTL_FAILED_S}")
    c.delete(COLLECTION, filter=f"worked == true and ts < {now - TTL_WORKED_S}")


def remember_incident(agent: str, fault_id: str, alarm: dict, evidence: list[str],
                      resolution: str, worked: bool) -> None:
    """Store a resolved (or escalated) incident so similar future faults can recall it — once: a repeat of the same
    incident raises its `seen` count instead of adding a copy."""
    if not ENABLED:
        return
    text = _incident_text(agent, fault_id, alarm, evidence)
    vec = embed(text)
    c = _milvus()
    if not vec or not c:
        return
    now, fid, res = time.time(), fault_id or "unknown", resolution[:500]
    try:
        dup = _duplicate(c, vec, agent, fid, bool(worked), res)
        seen = int((dup or {}).get("seen") or 1) + 1 if dup else 1
        first = float((dup or {}).get("first_seen") or id_time((dup or {}).get("id")) or now) if dup else now
        c.insert(COLLECTION, [{"vector": vec, "agent": agent, "fault_id": fid, "resolution": res,
                               "worked": bool(worked), "text": text[:2000], "ts": now, "first_seen": first,
                               "seen": seen}])
        if dup:                               # after the insert: the incident is never missing in between
            c.delete(COLLECTION, ids=[dup["id"]])
        c.flush(COLLECTION)   # seal the segment so the incident is immediately recall-able
        _prune(c, now)
    except Exception:  # noqa: BLE001
        pass


def _cos(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def compact(dry_run: bool = True, backup_path: str = "") -> dict:
    """One-off clean-up of the rows stored before dedup: within each (agent, fault, outcome, resolution) group, rows
    whose vectors are >= DEDUP_SIM alike become ONE row (the newest, with seen = how many, first_seen / ts from the
    ids' insert times). Every row (with its vector) is written to backup_path first; nothing changes on dry_run."""
    c = _milvus()
    if not c:
        return {"error": "milvus unavailable"}
    rows = list(c.query(COLLECTION, filter="id > 0", limit=16384,
                        output_fields=["vector", "agent", "fault_id", "resolution", "worked", "text", "ts",
                                       "first_seen", "seen"]))
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r.get("agent"), r.get("fault_id"), bool(r.get("worked")), r.get("resolution")), []).append(r)
    merged = []
    for key, members in groups.items():
        clusters: list[list[dict]] = []
        for r in sorted(members, key=lambda x: int(x["id"]), reverse=True):     # newest first = representative
            home = next((cl for cl in clusters if _cos(cl[0]["vector"], r["vector"]) >= DEDUP_SIM), None)
            (home.append(r) if home else clusters.append([r]))
        merged.extend(clusters)
    stats = {"rows": len(rows), "after": len(merged), "removed": len(rows) - len(merged), "groups": len(groups)}
    if dry_run:
        return stats
    if not backup_path:
        return {**stats, "error": "a backup path is required"}
    with open(backup_path, "w") as fh:
        for r in rows:
            fh.write(json.dumps({**r, "id": int(r["id"])}, default=float) + "\n")
    for cl in merged:
        if len(cl) == 1 and "ts" in cl[0]:
            continue
        rep = cl[0]
        times = [float(x.get("first_seen") or id_time(x["id"])) for x in cl]
        row = {k: rep.get(k) for k in ("vector", "agent", "fault_id", "resolution", "worked", "text")}
        row.update(ts=float(rep.get("ts") or id_time(rep["id"])), first_seen=min(times),
                   seen=sum(int(x.get("seen") or 1) for x in cl))
        c.insert(COLLECTION, [row])
        c.delete(COLLECTION, ids=[int(x["id"]) for x in cl])
    c.flush(COLLECTION)
    return {**stats, "backup": backup_path}


def restore_backup(backup_path: str) -> dict:
    """Undo a compaction: the collection becomes exactly the rows of its backup again (vectors included)."""
    c = _milvus()
    if not c:
        return {"error": "milvus unavailable"}
    rows = [json.loads(x) for x in open(backup_path) if x.strip()]
    if not rows:
        return {"error": f"{backup_path} holds no rows"}
    c.delete(COLLECTION, filter="id > 0")
    for i in range(0, len(rows), 200):
        c.insert(COLLECTION, [{k: v for k, v in r.items() if k != "id"} for r in rows[i:i + 200]])
    c.flush(COLLECTION)
    return {"restored": len(rows), "from": backup_path}


# minimum COSINE similarity for a past incident to count as "similar" — below this the match is too
# weak to trust, so we DON'T surface it (avoids "closest available" masquerading as "relevant").
SIM_FLOOR = float(os.getenv("TOSSIANAF_SIM_FLOOR", "0.72"))


def recall_similar(query_text: str, k: int = 3, worked_only: bool = False) -> list[dict]:
    """Top-k past incidents whose bge-m3 embedding is at least SIM_FLOOR cosine-similar to the query.
    'Similar' = cosine(query_embedding, incident_embedding) >= SIM_FLOOR (1.0 = identical). Weaker
    matches are dropped, so a recall is genuinely relevant, not just the nearest row. Empty if the
    embedder/Milvus is down."""
    if not ENABLED:
        return []
    vec = embed(query_text)
    c = _milvus()
    if not vec or not c:
        return []
    try:
        flt = "worked == true" if worked_only else ""
        res = c.search(COLLECTION, data=[vec], limit=k * 3, filter=flt,
                       output_fields=["agent", "fault_id", "resolution", "worked", "text", "seen", "ts"])
        out, kept = [], set()
        for hit in (res[0] if res else []):
            e = hit.get("entity", hit)
            sim = round(hit.get("distance", 0), 3)
            if sim < SIM_FLOOR:          # too weak a match -> not actually "similar", skip it
                continue
            key = (e.get("fault_id"), e.get("resolution"))
            if key in kept:              # distinct past incidents only (a copy tells the model nothing new)
                continue
            kept.add(key)
            out.append({"fault_id": e.get("fault_id"), "resolution": e.get("resolution"), "agent": e.get("agent"),
                        "worked": e.get("worked"), "similarity": sim, "text": e.get("text"),
                        "seen": int(e.get("seen") or 1),
                        "last_seen": time.strftime("%Y-%m-%d", time.gmtime(float(e.get("ts") or id_time(hit.get("id")))))})
            if len(out) >= k:
                break
        return out
    except Exception:  # noqa: BLE001
        return []
