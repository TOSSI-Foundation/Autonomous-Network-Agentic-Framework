# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
subscribers.py — who may attach to the new core, asked once during `tossi-core deploy`: enter your own SIMs, pick a
public test SIM, import the SIM vendor's CSV, or skip. Keys are typed without echo and never printed or logged.
"""
from __future__ import annotations

import csv
import getpass
import re

SQN = "000000000020"


def check(s: dict, plmn: dict | None = None) -> str:
    """'' when the subscriber can be written, else what is wrong (never echoing a key)."""
    if not re.fullmatch(r"\d{14,15}", s.get("imsi", "")):
        return "the IMSI must be 14 or 15 digits"
    for k, name in (("key", "K"), ("opc", "OPc")):
        if not re.fullmatch(r"[0-9a-fA-F]{32}", s.get(k, "")):
            return f"{name} must be 32 hex characters"
    if not re.fullmatch(r"[0-9a-fA-F]{12}", s.get("sqn", SQN)):
        return "SQN must be 12 hex characters"
    if plmn and not s["imsi"].startswith(f"{plmn['mcc']}{plmn['mnc']}"):
        return (f"IMSI {s['imsi']} is not in this core's PLMN {plmn['mcc']}/{plmn['mnc']} — set network.plmn in your "
                "site file to the SIMs' PLMN")
    return ""


def from_csv(path: str) -> list[dict]:
    """imsi,key,opc[,sqn] per line (a header line is skipped)."""
    out = []
    with open(path, newline="") as fh:
        for row in csv.reader(fh):
            row = [c.strip() for c in row]
            if not row or not row[0] or not row[0].isdigit():
                continue
            out.append({"imsi": row[0], "key": row[1] if len(row) > 1 else "", "opc": row[2] if len(row) > 2 else "",
                        "sqn": row[3] if len(row) > 3 and row[3] else SQN, "source": "csv"})
    return out


def from_preset(name: str, presets: dict) -> dict:
    p = presets[name]
    return {"imsi": str(p["imsi"]), "key": str(p["key"]), "opc": str(p["opc"]), "sqn": str(p.get("sqn") or SQN),
            "source": f"preset:{name}"}


def _resolved(b: dict) -> dict:
    """A block that names a preset ({preset, first_imsi?, count}) gets the preset's keys here, on the server: the NMS
    never holds a key. first_imsi defaults to the preset's own IMSI."""
    from deploy_agent import blueprint
    p = blueprint.presets().get(b.get("preset") or "")
    if not p:
        return b
    return {**b, "first_imsi": b.get("first_imsi") or str(p["imsi"]), "key": str(p["key"]), "opc": str(p["opc"]),
            "sqn": b.get("sqn") or str(p.get("sqn") or SQN)}


def _block_imsis(b: dict) -> tuple[int, int, int]:
    """(first, last, width) of a block: the IMSI's last digits count up, its width stays the same."""
    first = str(b.get("first_imsi") or "")
    return int(first), int(first) + int(b.get("count") or 0) - 1, len(first)


def problems(spec: dict, plmn: str) -> list[str]:
    """Every problem with a subscriber spec {blocks: [{first_imsi, count, key, opc, sqn} | {preset, first_imsi?,
    count}], custom: [{imsi, key, opc,
    sqn}] (at most MAX_CUSTOM), vendor: [{imsi, key, opc, sqn}] (the SIM vendor's file), preset: name | None} for this
    PLMN — never echoing a key."""
    from deploy_agent import blueprint
    from deploy_agent.questions import MAX_CUSTOM, MAX_SUBSCRIBERS
    errs: list[str] = []
    pm = {"mcc": plmn[:3], "mnc": plmn[3:]}
    blocks, custom = list(spec.get("blocks") or []), list(spec.get("custom") or [])
    total = 0
    spans = []
    for i, b in enumerate(blocks, 1):
        if b.get("preset") and b["preset"] not in blueprint.presets():
            errs.append(f"block {i}: no preset '{b['preset']}' — one of: {', '.join(blueprint.presets())}")
            continue
        b = _resolved(b)
        first, cnt = str(b.get("first_imsi") or ""), b.get("count")
        try:
            cnt = int(cnt)
        except (TypeError, ValueError):
            errs.append(f"block {i}: how many SIMs must be a number")
            continue
        if not 1 <= cnt <= MAX_SUBSCRIBERS:
            errs.append(f"block {i}: between 1 and {MAX_SUBSCRIBERS} SIMs")
            continue
        why = check({"imsi": first, "key": b.get("key", ""), "opc": b.get("opc", ""), "sqn": b.get("sqn") or SQN}, pm)
        if why:
            errs.append(f"block {i}: {why}")
            continue
        lo, hi, w = _block_imsis({**b, "count": cnt})
        if len(str(hi)) > w or not str(hi).zfill(w).startswith(plmn):
            errs.append(f"block {i}: {cnt} SIMs from {first} run past the end of the IMSI's digits "
                        f"(the last would be {str(hi).zfill(w)}) — start lower or ask for fewer")
            continue
        spans.append((lo, hi, f"block {i}"))
        total += cnt
    for j, c in enumerate(custom, 1):
        why = check({**c, "sqn": c.get("sqn") or SQN}, pm)
        if why:
            errs.append(f"SIM {j}: {why}")
            continue
        spans.append((int(c["imsi"]), int(c["imsi"]), f"SIM {j} ({c['imsi']})"))
        total += 1
    for k, v in enumerate(spec.get("vendor") or [], 1):           # the SIM vendor's file: each SIM its own keys
        why = check({**v, "sqn": v.get("sqn") or SQN}, pm)
        if why:
            errs.append(f"vendor file line {k}: {why}")
            continue
        spans.append((int(v["imsi"]), int(v["imsi"]), f"vendor file line {k} ({v['imsi']})"))
        total += 1
    if len(custom) > MAX_CUSTOM:
        errs.append(f"at most {MAX_CUSTOM} SIMs with their own keys — put more in a block or the vendor's file")
    if spec.get("preset"):
        pre = blueprint.presets().get(spec["preset"])
        if not pre:
            errs.append(f"no preset '{spec['preset']}' — one of: {', '.join(blueprint.presets())}")
        elif not str(pre["imsi"]).startswith(plmn):
            errs.append(f"the {pre.get('label', spec['preset'])} is in PLMN {str(pre['imsi'])[:5]}, not {plmn} — "
                        f"choose PLMN {str(pre['imsi'])[:5]} or another SIM")
        else:
            spans.append((int(pre["imsi"]), int(pre["imsi"]), pre.get("label", spec["preset"])))
            total += 1
    spans.sort()
    for (a_lo, a_hi, a), (b_lo, b_hi, b) in zip(spans, spans[1:]):
        if b_lo <= a_hi:
            errs.append(f"{a} and {b} overlap — every IMSI can be used once")
    if total > MAX_SUBSCRIBERS:
        errs.append(f"{total} SIMs in all — at most {MAX_SUBSCRIBERS}")
    return errs


def expand(spec: dict) -> list[dict]:
    """The subscribers a (valid) spec means, in increasing IMSI order: every SIM of every block, the custom SIMs, the
    preset."""
    from deploy_agent import blueprint
    out = []
    for b in map(_resolved, spec.get("blocks") or []):
        lo, hi, w = _block_imsis(b)
        out += [{"imsi": str(n).zfill(w), "key": b["key"], "opc": b["opc"], "sqn": b.get("sqn") or SQN, "source": "block"}
                for n in range(lo, hi + 1)]
    out += [{"imsi": c["imsi"], "key": c["key"], "opc": c["opc"], "sqn": c.get("sqn") or SQN, "source": "custom"}
            for c in spec.get("custom") or []]
    out += [{"imsi": v["imsi"], "key": v["key"], "opc": v["opc"], "sqn": v.get("sqn") or SQN, "source": "vendor"}
            for v in spec.get("vendor") or []]
    if spec.get("preset"):
        out.append(from_preset(spec["preset"], blueprint.presets()))
    return sorted(out, key=lambda x: int(x["imsi"]))


def ask(presets: dict, plmn: dict, ask=input, secret=getpass.getpass, say=print) -> dict:
    """The subscriber question of the wizard -> a spec for expand(). Keys are typed without echo, never shown."""
    from deploy_agent.questions import MAX_CUSTOM, MAX_SUBSCRIBERS
    code = f"{plmn['mcc']}{plmn['mnc']}"
    spec: dict = {"blocks": [], "custom": [], "preset": None}
    say("\nSubscribers — the SIMs that may use this network:")
    opts = [("block", f"A batch of SIMs that share K and OPc (first IMSI + how many, up to {MAX_SUBSCRIBERS})")]
    opts += [(f"preset:{k}", f"{p.get('label', k)} — IMSI {p['imsi']} (public test keys: labs only)")
             for k, p in presets.items() if str(p["imsi"]).startswith(code)]
    opts += [("csv", "The SIM vendor's file (CSV: imsi,key,opc[,sqn])"), ("none", "None now — add them later in the NMS")]
    for i, (_, label) in enumerate(opts, 1):
        say(f"  {i}) {label}")
    pick = ""
    while not pick:
        c = ask(f"Choose 1-{len(opts)} [{len(opts)}]: ").strip() or str(len(opts))
        pick = opts[int(c) - 1][0] if c.isdigit() and 1 <= int(c) <= len(opts) else ""
        if not pick:
            say("  please type one of the numbers")
    if pick == "block":
        while True:
            b = {"first_imsi": ask(f"  First IMSI (starts with {code}): ").strip(),
                 "count": ask(f"  How many SIMs (1-{MAX_SUBSCRIBERS}) [1]: ").strip() or "1",
                 "key": secret("  K (hidden): ").strip(), "opc": secret("  OPc (hidden): ").strip(),
                 "sqn": ask(f"  SQN [{SQN}]: ").strip() or SQN}
            errs = problems({"blocks": [b]}, code)
            if not errs:
                spec["blocks"].append({**b, "count": int(b["count"])})
                say(f"  {b['count']} SIM(s): {b['first_imsi']} … "
                    f"{str(int(b['first_imsi']) + int(b['count']) - 1).zfill(len(b['first_imsi']))}")
                break
            say("  " + "; ".join(errs))
    elif pick == "csv":
        try:
            spec["vendor"] = from_csv(ask("  CSV file: ").strip())
        except OSError as e:
            say(f"  cannot read it: {e.strerror}")
    elif pick.startswith("preset:"):
        spec["preset"] = pick.split(":", 1)[1]
    if pick != "none":
        n = ask(f"SIMs with their own keys as well? How many (0-{MAX_CUSTOM}) [0]: ").strip() or "0"
        for j in range(1, min(int(n) if n.isdigit() else 0, MAX_CUSTOM) + 1):
            while True:
                c = {"imsi": ask(f"  SIM {j} IMSI: ").strip(), "key": secret(f"  SIM {j} K (hidden): ").strip(),
                     "opc": secret(f"  SIM {j} OPc (hidden): ").strip(), "sqn": SQN}
                errs = problems({**spec, "custom": spec["custom"] + [c]}, code)
                if not errs:
                    spec["custom"].append(c)
                    break
                say("  " + "; ".join(errs))
    return spec
