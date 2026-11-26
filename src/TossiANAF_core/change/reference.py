# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
reference.py — the operator's reference configurations on the host (operator 2026-10-18: "take reference from
/home/three/ocudu/configs/, there you will find multiple n310 configs").

Read-only. A folder the operator names is listed (one level, configuration files only, size-bounded) and the files
that match the operator's own words — in the file name or the content — are returned with their text, best first:
non-backup before backup, then most recently edited. Nothing here knows a radio or a vendor: "n310" matches because
the operator said it and the file says it. Runs on the executor with host access (node_tools.node_exec).
"""
from __future__ import annotations

import os
import re
import shlex

ROOTS = tuple(x.strip().rstrip("/") for x in os.getenv("TOSSIANAF_REFERENCE_ROOTS", "/home,/opt,/srv,/data").split(",")
              if x.strip())
MAX_FILES = int(os.getenv("TOSSIANAF_REFERENCE_MAX_FILES", "200"))
MAX_BYTES = int(os.getenv("TOSSIANAF_REFERENCE_MAX_BYTES", str(128 * 1024)))
_PATH = re.compile(r"^/[A-Za-z0-9._/-]{1,250}$")
_CONFIG = re.compile(r"\.(ya?ml|json)(\.[A-Za-z0-9._-]+)?$", re.I)
_BACKUP = re.compile(r"\.(bak|orig|old)\b|\.ya?ml\.|~$", re.I)
_GENERIC = set("""du dus cu split config configs configuration configurations file files reference references take from
there here find many multiple related folder directory path use with and the for any all one ocudu gnb radio you can
your will want please make change switch into its now right probably this that what which them they then also only
yes not but are was were has have had get give gave""".split())


def path_in(text: str) -> str:
    """The first absolute path the operator wrote ('' when none)."""
    m = re.search(r"(?<![\w/])(/[A-Za-z0-9._/-]{2,250})", text or "")
    return m.group(1).rstrip(".,;:") if m else ""


def words_of(*texts: str) -> set[str]:
    """The operator's distinguishing words (equipment names, bands ...): what a reference file must mention."""
    out = set()
    for t in texts:
        t = re.sub(r"(?<![\w/])/[A-Za-z0-9._/-]+", " ", str(t or ""))     # a folder named is where, not what
        for w in re.findall(r"[a-z0-9]+(?:[-_][a-z0-9]+)*", t.lower()):
            for part in re.split(r"[-_]", w) + [w]:
                if len(part) >= 3 and part not in _GENERIC and not part.isdigit():
                    out.add(part)
    return out


def allowed(path: str) -> str:
    """'' when TossiANAF may read this folder, else why not."""
    if not _PATH.match(path or "") or ".." in path.split("/"):
        return f"not a plain absolute path: {path!r}"
    p = path.rstrip("/")
    if not any(p == r or p.startswith(r + "/") for r in ROOTS):
        return f"{path} is outside the folders TossiANAF may read references from ({', '.join(ROOTS)})"
    return ""


def read(path: str, words: set[str], run=None) -> dict:
    """{ok, path, files: [{name, size, mtime, backup, hits}], texts: {name: text}, error}. `run(cmd) -> output`."""
    why = allowed(path)
    if why:
        return {"ok": False, "error": why, "files": [], "texts": {}}
    if run is None:
        from TossiANAF_core import node_tools
        run = lambda cmd: node_tools.node_exec(cmd, timeout=30)          # noqa: E731
    d = path.rstrip("/")
    named = ""
    if _CONFIG.search(os.path.basename(d)):        # a FILE was named: read that one (it is wanted, whatever it says)
        d, named = os.path.dirname(d), os.path.basename(d)
    sel = f"-name {shlex.quote(named)} " if named else ""
    out = run(f"find {shlex.quote(d)} -maxdepth 1 -type f {sel}-printf '%f\\t%s\\t%T@\\n' 2>/dev/null | "
              f"head -n {MAX_FILES}")
    if out.startswith("[node-exec-error]"):
        return {"ok": False, "error": out[:200], "files": [], "texts": {}}
    rows = []
    for ln in out.splitlines():
        parts = ln.split("\t")
        if len(parts) == 3 and _CONFIG.search(parts[0]) and parts[1].isdigit() and int(parts[1]) <= MAX_BYTES:
            rows.append({"name": parts[0], "size": int(parts[1]), "mtime": float(parts[2] or 0),
                         "backup": bool(_BACKUP.search(parts[0]))})
    if not rows:
        return {"ok": True, "path": d, "files": [], "texts": {}, "error": "no configuration files in that folder"}
    texts, hits = {}, []
    for r in rows:
        text = run(f"cat {shlex.quote(d + '/' + r['name'])}")
        if text.startswith("[node-exec-error]") or "[stderr]" in text[-200:]:
            continue
        low = (r["name"] + "\n" + text).lower()
        r["hits"] = sorted(w for w in words if w in low) or (["named"] if named else [])
        if r["hits"]:
            texts[r["name"]] = text
            hits.append(r)
    hits.sort(key=lambda r: (r["backup"], -len(r["hits"]), -r["mtime"]))
    return {"ok": True, "path": d, "files": hits, "texts": texts,
            "error": "" if hits else f"none of the {len(rows)} configuration files mentions {sorted(words)}"}
