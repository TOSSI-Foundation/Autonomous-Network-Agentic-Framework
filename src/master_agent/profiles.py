# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
profiles.py — the operator's named equipment profiles (operator 2026-10-17: "how can it know our specific LiteON
configuration? ... it can ask user input, maybe a reference file or exact values").

TossiANAF never fills equipment- or vendor-specific values (radio addresses, MACs, VLANs, eAxC ids, compression, timing,
device arguments) from general knowledge. The operator gives them once — a reference file (a working OCUDU du.yml,
or just its radio sections) or the values — under a name ("liteon-lab"); TossiANAF keeps the sections as given, shows them,
and offers the profile when an intent names it. Profiles are data, never code: a new radio is a new profile.

What a profile holds is decided by its content, not by a vendor list: the OCUDU configuration sections it contains
(ru_ofh / ru_sdr / ru_zmq for the radio, and the sections a radio setup carries with it: hal, expert_execution,
cell_cfg, cells). The radio mode follows from which ru_* section is there.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time

_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}[a-z0-9]$")
# the DU configuration sections a radio setup is made of (OCUDU du.yml keys)
RADIO_SECTIONS = ("ru_ofh", "ru_sdr", "ru_zmq")
WITH_RADIO = ("hal", "expert_execution", "cell_cfg", "cells", "fapi")
MODE_OF = {"ru_ofh": "ofh", "ru_sdr": "sdr", "ru_zmq": "zmq"}
MAX_BYTES = 256 * 1024

_LOCK = threading.Lock()
_STATE: dict = {"profiles": {}}
_LOADED = {"done": False}


def _path() -> str:
    from TossiANAF_core import config
    return os.path.join(os.path.dirname(config.MEMORY_PATH) or ".", "profiles.json")


def _load() -> None:
    if _LOADED["done"]:
        return
    _LOADED["done"] = True
    try:
        with open(_path()) as fh:
            _STATE.update(json.load(fh))
    except (OSError, ValueError):
        pass


def _save() -> None:
    tmp = f"{_path()}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w") as fh:
            json.dump(_STATE, fh, default=str)
        os.replace(tmp, _path())
    except OSError:
        pass


def parse(content: str) -> tuple[dict | None, str]:
    """A reference file (YAML or JSON) -> (the radio-relevant sections, '') or (None, why not)."""
    if len(content.encode()) > MAX_BYTES:
        return None, f"the file is larger than {MAX_BYTES // 1024} KiB"
    try:
        import yaml
        doc = yaml.safe_load(content)
    except Exception as e:  # noqa: BLE001
        try:
            doc = json.loads(content)
        except ValueError:
            return None, f"not YAML or JSON: {str(e).splitlines()[0][:160]}"
    if not isinstance(doc, dict):
        return None, "expected a configuration (key: value sections), not a list or a single value"
    radio = [k for k in RADIO_SECTIONS if isinstance(doc.get(k), dict)]
    if len(radio) > 1:
        return None, f"it has more than one radio section ({', '.join(radio)}): give the one this profile is for"
    if not radio:
        return None, ("no radio section found: a profile is an OCUDU DU configuration with one of "
                      f"{', '.join(RADIO_SECTIONS)} (a whole du.yml is fine)")
    out = {k: doc[k] for k in (*radio, *WITH_RADIO) if k in doc}
    return out, ""


def summary(p: dict) -> str:
    sec = p["sections"]
    radio = next((k for k in RADIO_SECTIONS if k in sec), "")
    keys = sorted((sec.get(radio) or {}).keys())[:12]
    extra = [k for k in WITH_RADIO if k in sec]
    more = " …" if len(sec.get(radio) or {}) > 12 else ""
    return (f"{MODE_OF.get(radio, '?')} radio ({radio}: {', '.join(keys)}{more})"
            + (f"; also {', '.join(extra)}" if extra else "") + f"; from {p['source']}, given by {p['by']}")


def put(name: str, content: str, by: str, source: str = "values", notes: str = "") -> dict:
    name = str(name or "").strip().lower()
    if not _NAME.match(name):
        return {"ok": False, "error": "name: lowercase letters, digits and '-' (e.g. 'liteon-lab')"}
    sections, why = parse(content)
    if sections is None:
        return {"ok": False, "error": why}
    radio = next(k for k in RADIO_SECTIONS if k in sections)
    p = {"name": name, "mode": MODE_OF[radio], "sections": sections, "source": source[:120], "by": by,
         "at": time.time(), "notes": str(notes)[:500]}
    p["summary"] = summary(p)
    with _LOCK:
        _load()
        replaced = name in _STATE["profiles"]
        _STATE["profiles"][name] = p
        _save()
    return {"ok": True, "profile": p, "replaced": replaced}


def get(name: str) -> dict | None:
    with _LOCK:
        _load()
        p = _STATE["profiles"].get(str(name).strip().lower())
        return json.loads(json.dumps(p)) if p else None


def listing() -> list[dict]:
    with _LOCK:
        _load()
        return [{k: p[k] for k in ("name", "mode", "summary", "by", "at", "notes", "source")}
                for p in sorted(_STATE["profiles"].values(), key=lambda x: x["name"])]


def delete(name: str) -> bool:
    with _LOCK:
        _load()
        gone = _STATE["profiles"].pop(str(name).strip().lower(), None) is not None
        if gone:
            _save()
        return gone
