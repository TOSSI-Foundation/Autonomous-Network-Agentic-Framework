# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import calendar
import shlex
import time

from . import aif, unms

DOCKER_PS = ("docker ps -a --format '{{.Names}}|{{.State}}|{{.Status}}|{{.Label \"com.docker.compose.project\"}}|"
             "{{.Label \"com.docker.compose.project.working_dir\"}}' 2>/dev/null")
UNITS_CMD = ("for u in unms-backend unms-frontend; do systemctl cat $u >/dev/null 2>&1 && "
             "echo \"$u $(systemctl is-active $u 2>/dev/null) $(systemctl is-enabled $u 2>/dev/null)\"; done; true")
EXPIRES_SCRIPT = """import calendar, collections, glob, json, os, re, time
home = %r
ends = []
for d in glob.glob(home + "/agents/provisioned/*/"):
    try:
        j = json.load(open(d + "agent.json"))
        start = calendar.timegm(time.strptime(j["provisioned_at"], "%%Y-%%m-%%dT%%H:%%M:%%SZ"))
        ends.append(start + 3600 * int(j["delegation_expires_hours"]))
    except Exception:
        try:
            ends.append(os.stat(d + "agent.env").st_mtime + 720 * 3600)
        except OSError:
            pass
if ends:
    print("expires", int(min(ends)))
hours = []
for f in glob.glob(home + "/agents/*.yaml"):
    m = re.search(r"^delegation_expires_hours:\\s*(\\d+)", open(f).read(), re.M)
    if m and not os.path.basename(f).startswith("_"):
        hours.append(int(m.group(1)))
if hours:
    print("hours", collections.Counter(hours).most_common(1)[0][0])
""" % aif.HOME
EXPIRES_CMD = "python3 -c " + shlex.quote(EXPIRES_SCRIPT) + " 2>/dev/null"
GROUPS = {"agent-identity-fabric": "service", "network": "fabric"}


def under(home: str, folder: str) -> bool:
    return bool(folder) and (folder == home or folder.startswith(home.rstrip("/") + "/"))


def containers(out: str) -> list[dict]:
    rows = []
    for line in out.splitlines():
        f = line.split("|")
        if len(f) == 5 and f[0]:
            rows.append({"name": f[0], "state": f[1], "status": f[2], "project": f[3], "dir": f[4]})
    return rows


def aif_rows(rows: list[dict], home: str) -> list[dict]:
    mine = [r for r in rows if r["project"] == "agent-identity-fabric" and under(home, r["dir"])]
    if not mine:
        return []
    net = [r for r in rows if r["project"] == "network" and under(home.rstrip("/") + "/network", r["dir"])]
    return mine + net


def _num(text: str | None) -> float | None:
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def aif_info(pods: list[dict], expires_out: str, home: str = aif.HOME) -> dict:
    """The NMS's AIF: its pods on Kubernetes (aif.pods: name, state, status, group)."""
    installed = bool(pods)
    keep = pods
    found = dict(l.split(None, 1) for l in expires_out.splitlines() if len(l.split(None, 1)) == 2)
    exp, hours = (_num(found.get(k)) for k in ("expires", "hours"))
    return {"home": home, "installed": installed, "expires": exp, "hours": None if hours is None else int(hours),
            "containers": [{k: r[k] for k in ("name", "state", "status", "group")} for r in keep]}


def outside_aif(rows: list[dict], installed: bool, home: str = aif.HOME) -> dict | None:
    """An AIF in Docker on this server: one installed outside the NMS, or the NMS's own from before AIF moved to
    Kubernetes (2026-12-10). Either is replaced the same way (its volumes backed up first)."""
    heads = [r for r in rows if r["project"] == "agent-identity-fabric"]
    if not heads:
        return None
    base = heads[0]["dir"]
    old = aif_rows(rows, base)
    pool = old + ([] if installed else [r for r in rows if r["name"].startswith("dev-peer")])
    return {"home": base, "running": sum(1 for r in pool if r["state"] == "running"), "total": len(pool)}


def units(out: str) -> list[dict]:
    res = []
    for line in out.splitlines():
        f = line.split()
        if f and f[0] in ("unms-backend", "unms-frontend"):
            res.append({"name": f[0], "active": len(f) > 1 and f[1] == "active", "enabled": len(f) > 2 and f[2] == "enabled"})
    return res


def parse_time(text: str) -> float | None:
    try:
        return float(calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ")))
    except (ValueError, TypeError):
        return None


def pod_view(out: str) -> dict | None:
    import json
    try:
        items = json.loads(out).get("items", []) if out.strip().startswith("{") else []
    except ValueError:
        return None
    live = [i for i in items if str(i.get("metadata", {}).get("name", "")).startswith(unms.RELEASE)
            and not i["metadata"].get("deletionTimestamp") and i.get("status", {}).get("phase") != "Failed"]
    p = max(live, key=lambda i: i["metadata"].get("creationTimestamp", ""), default=None)
    if not p:
        return None
    sts = p.get("status", {}).get("containerStatuses") or []
    reason = ""
    for c in sts:
        st = c.get("state") or {}
        reason = (st.get("waiting") or st.get("terminated") or {}).get("reason", "") or reason
    return {"name": p["metadata"]["name"], "phase": p.get("status", {}).get("phase", ""),
            "ready": bool(sts) and all(c.get("ready") for c in sts), "restarts": sum(int(c.get("restartCount", 0)) for c in sts),
            "reason": reason, "since": parse_time(p.get("status", {}).get("startTime", ""))}
