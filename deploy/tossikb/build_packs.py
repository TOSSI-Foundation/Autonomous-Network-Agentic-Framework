#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Build the TossiKB packs (the publisher's side): the knowledge base cut by stack (packs.yaml), each pack one
.tar.gz with its checksum in packs.json, laid out as a Hugging Face dataset repository is served
(<out>/datasets/tossi/tossikb/resolve/<version>/...), so the same files go to huggingface.co unchanged.

  build_packs.py --qdrant http://127.0.0.1:16434 --collection kb_bge_m3 --dump telco_kb.dump --zoekt zoekt.tar --out DIR

A pack's tar holds:
  base:  telco_kb.dump (TossiKB's database, pg_dump -Fc), zoekt-bin/ (the code-search programs), collection.json
  other: points.jsonl.gz (the index pieces: id, vectors, payload, as Qdrant takes them back), zoekt/ (its repos' shards)
A piece or a repository no rule names goes in every pack but base (never lost); the counts are printed.
Nothing secret is in a pack: TossiKB's API keys are made on the server that runs it.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import time
import urllib.request

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))


def load_rules(path: str = os.path.join(HERE, "packs.yaml")) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


def stack_packs(rules: dict) -> list[str]:
    return [n for n, p in rules["packs"].items() if not p.get("always")]


def source_of(urn: str) -> str:
    """A piece's source as the rules name it: 'spec:3gpp/38.133/19.6.0#t' -> 'spec:38.133/19.6.0#t', 'spec:scf/222/...'
    -> 'spec:222/...'; any other urn as it is ('sbi:29.503/...', 'code:ocudu/...')."""
    if urn.startswith("spec:") and "/" in urn:
        return "spec:" + urn[len("spec:"):].split("/", 1)[1]
    return urn


def packs_of_urn(urn: str, rules: dict) -> set[str]:
    """The packs a piece goes in, by its source; every non-base pack when no rule names it."""
    src = source_of(urn)
    got = {n for n in stack_packs(rules) if any(src.startswith(x) for x in rules["packs"][n].get("urn") or [])}
    return got or set(stack_packs(rules))


def repo_of(member: str) -> str:
    """'zoekt/free5gc%2Fsmf_v16.00000.zoekt' or 'zoekt/meta/free5gc__smf.meta.json' -> 'free5gc/smf'."""
    base = member.split("/")[-1]
    base = re.sub(r"_v\d+\.\d+\.zoekt$", "", base)
    base = re.sub(r"\.meta\.json$", "", base)
    return base.replace("%2F", "/").replace("__", "/", 1)


def packs_of_repo(repo: str, rules: dict) -> set[str]:
    got = {n for n in stack_packs(rules) if any(repo.startswith(x) for x in rules["packs"][n].get("repos") or [])}
    return got or set(stack_packs(rules))


def _post(url: str, body: dict) -> dict:
    req = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


def points(qdrant: str, coll: str, page: int = 2000):
    """Every piece of the collection, with its vectors and payload, in pages."""
    off = None
    while True:
        r = _post(f"{qdrant}/collections/{coll}/points/scroll",
                  {"limit": page, "with_payload": True, "with_vector": True, **({"offset": off} if off is not None else {})})
        r = r["result"]
        yield from r["points"]
        off = r.get("next_page_offset")
        if off is None:
            return


def _add_bytes(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    ti = tarfile.TarInfo(name)
    ti.size, ti.mtime, ti.mode = len(data), int(time.time()), 0o644
    tar.addfile(ti, io.BytesIO(data))


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def build(qdrant: str, coll: str, dump: str, zoekt: str, out: str, rules: dict) -> dict:
    ver = str(rules["version"])
    dest = os.path.join(out, "datasets", "tossi", "tossikb", "resolve", ver)
    os.makedirs(dest, exist_ok=True)
    names = list(rules["packs"])
    with urllib.request.urlopen(f"{qdrant}/collections/{coll}", timeout=60) as r:
        cfg = json.loads(r.read())["result"]["config"]["params"]
    collection = {"vectors": cfg.get("vectors"), "sparse_vectors": cfg.get("sparse_vectors")}
    # the index pieces, one gzip stream per stack pack
    tmp = {n: open(os.path.join(dest, f".{n}.points.jsonl.gz"), "wb") for n in stack_packs(rules)}
    gz = {n: gzip.GzipFile(fileobj=tmp[n], mode="wb", compresslevel=6) for n in tmp}
    counts = {n: 0 for n in names}
    unruled = 0
    for p in points(qdrant, coll):
        urn = str((p.get("payload") or {}).get("urn") or "")
        to = packs_of_urn(urn, rules)
        unruled += len(to) == len(tmp) and not any(source_of(urn).startswith(x) for n in tmp
                                                   for x in rules["packs"][n].get("urn") or [])
        line = (json.dumps({"id": p["id"], "vector": p.get("vector"), "payload": p.get("payload")}) + "\n").encode()
        for n in to:
            gz[n].write(line)
            counts[n] += 1
    for n in tmp:
        gz[n].close()
        tmp[n].close()
    # the tars
    tars = {n: tarfile.open(os.path.join(dest, f"tossikb-{n}-{ver}.tar.gz"), "w:gz") for n in names}
    for n in stack_packs(rules):
        tars[n].add(os.path.join(dest, f".{n}.points.jsonl.gz"), arcname="points.jsonl.gz")
        os.remove(os.path.join(dest, f".{n}.points.jsonl.gz"))
    base = next(n for n in names if rules["packs"][n].get("always"))
    tars[base].add(dump, arcname="telco_kb.dump")
    _add_bytes(tars[base], "collection.json", json.dumps(collection, indent=1).encode())
    repos = {n: set() for n in names}
    with tarfile.open(zoekt) as zt:
        for m in zt:
            if not m.isfile():
                continue
            if m.name.startswith("toolchain/bin/"):
                to, arc = {base}, "zoekt-bin/" + m.name.split("/")[-1]
            elif m.name.startswith("zoekt/"):
                repo = repo_of(m.name)
                to, arc = packs_of_repo(repo, rules), m.name
                for n in to:
                    repos[n].add(repo)
            else:
                continue
            data = zt.extractfile(m).read()
            for n in to:
                ti = tarfile.TarInfo(arc)
                ti.size, ti.mtime, ti.mode = len(data), m.mtime, m.mode
                tars[n].addfile(ti, io.BytesIO(data))
    for t in tars.values():
        t.close()
    manifest = {"version": ver, "embedding": "BAAI/bge-m3", "built": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "packs": {}}
    for n in names:
        f = os.path.join(dest, f"tossikb-{n}-{ver}.tar.gz")
        p = rules["packs"][n]
        manifest["packs"][n] = {"file": os.path.basename(f), "sha256": sha256(f), "bytes": os.path.getsize(f),
                                "always": bool(p.get("always")), "stacks": p.get("stacks") or [],
                                "pieces": counts.get(n, 0), "repos": len(repos[n]), "about": p.get("about", "")}
    with open(os.path.join(dest, "packs.json"), "w") as f:
        json.dump(manifest, f, indent=1)
    print(f"pieces with no rule (in every stack pack): {unruled}")
    return manifest


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--qdrant", required=True)
    ap.add_argument("--collection", required=True)
    ap.add_argument("--dump", required=True)
    ap.add_argument("--zoekt", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    m = build(a.qdrant, a.collection, a.dump, a.zoekt, a.out, load_rules())
    for n, p in m["packs"].items():
        print(f"{n}: {p['file']} {p['bytes'] / 1e6:.0f} MB, {p['pieces']} pieces, {p['repos']} repos")
    sys.exit(0)
