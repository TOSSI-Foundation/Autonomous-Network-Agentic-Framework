# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
cmdrisk.py — how dangerous a command the model proposes is, and how sure TossiANAF is that it should run it.

The operator's rule (2026-10-28): the models propose the commands (they get the whole context of the site); the agents
run them — for intents and for self-repairs. Dangerous commands go to the operator; every command carries a confidence
score; a learned fix (a command that already worked for this fault, verified) runs without asking. And the score must
not drift on its own, so not every fault ends up waiting for an approval.

So the score is computed from things that do not change at random:
  CLASS        what the command DOES, decided by rules here — never the model's own word:
                 read       — looks only (get, describe, logs, ip route show, cat ...)
                 scoped     — changes one object the fault/intent names, in a way that can be put back (a patch / set /
                              scale / rollout of one workload, a helm upgrade of one release, one route, one sysctl)
                 dangerous  — deletes, node-wide or host-wide changes, protected objects (databases, the NRF, the agents'
                              own spine), wildcards (--all, -A on a write), anything with no way back
  PROOF        the cause is measured / proven (or it is the operator's confirmed intent)
  DRY RUN      Kubernetes / Helm accepted the command in a dry run first
  RECORD       this KIND of command's own record (kubectl patch configmap, helm upgrade ...): each verified success adds a
               little, a failure of THIS kind takes some off — a failure of another kind never touches it
Decision: a learned fix runs; a dangerous command waits for the operator; else it runs at >= AUTO_MIN, waits below.
"""
from __future__ import annotations

import os
import re
import shlex
import time

READ, SCOPED, DANGER = "read", "scoped", "dangerous"
AUTO_MIN = float(os.getenv("TOSSIANAF_CMD_AUTO_MIN", "0.85"))   # a scoped change runs on its own only with a proven cause
_BASE = {READ: 1.0, SCOPED: 0.70, DANGER: 0.35}
PROTECTED = [p.strip().lower() for p in os.getenv(
    "AGENT_PROTECTED", "mongodb,mongo,nrf,etcd,tossi-anaf-registry,tossi-anaf-orchestration").split(",") if p.strip()]

# --- kubectl ------------------------------------------------------------------------------------------------------------
_K_SCOPED = {"patch", "set", "scale", "annotate", "label", "apply", "create", "rollout", "autoscale"}
_K_DANGER = {"delete", "drain", "cordon", "uncordon", "taint", "replace", "edit", "cp", "proxy", "port-forward",
             "attach", "run", "certificate"}
_K_WIDE_KINDS = re.compile(r"^(ns|namespaces?|nodes?|no|pv|persistentvolumes?|pvc|persistentvolumeclaims?|crds?|"
                           r"customresourcedefinitions?|clusterroles?|clusterrolebindings?|storageclass(es)?|sc|"
                           r"mutatingwebhookconfigurations?|validatingwebhookconfigurations?)(\.|/|$)", re.I)
_K_FLAGS_WITH_VALUE = {"-n", "--namespace", "-l", "--selector", "-o", "--output", "-c", "--container", "--context",
                       "--kubeconfig", "-f", "--filename", "-p", "--patch", "--type", "--field-selector", "--timeout"}

# --- shell on the host --------------------------------------------------------------------------------------------------
_SH_NEVER = re.compile(r"\b(reboot|shutdown|poweroff|halt|mkfs\S*|dd\s+if=|wipefs|fdisk|parted)\b|\brm\s+-[a-z]*r[a-z]*f|"
                       r"\brm\s+-[a-z]*f[a-z]*r|iptables\s+-(F|X|P)\b|nft\s+flush|ip\s+(route|r)\s+flush|"
                       r"ip\s+link\s+(del|delete)\b|:\(\)\s*\{|curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh", re.I)
_SH_SERVICE_NEVER = re.compile(r"systemctl\s+(stop|restart|disable|mask|kill)\s+\S*(kubelet|rke2|k3s|containerd|docker|"
                               r"sshd?|networking|NetworkManager|systemd-networkd|tailscaled|wg-quick|microk8s)", re.I)
_SH_SCOPED = [re.compile(p, re.I) for p in (
    r"^ip\s+(route|r)\s+(add|replace|change)\s+\S+",            # one route (put back from what was there)
    r"^sysctl\s+(-w\s+)?[\w.]+=\S+$",                             # one kernel setting (its old value kept)
    r"^systemctl\s+(restart|start|reload)\s+[\w@.-]+$",          # one service (the never-list above wins)
    r"^(ctr|crictl|docker)\b.*\b(import|tag|pull|load)\b",       # adds an image
    r"^helm\s+(upgrade|rollback)\s+\S+",                          # one release (helm rollback puts it back)
    r"^ethtool\s+-[GCK]\s+\S+",                                   # one NIC's ring / coalescing / offload setting
)]


def _argv(args) -> list[str]:
    if isinstance(args, dict):
        a = args.get("args") if args.get("args") is not None else args.get("cmd")
    else:
        a = args
    if isinstance(a, str):
        try:
            return shlex.split(a)
        except ValueError:
            return a.split()
    return [str(x) for x in a or []]


def _shell_parts(cmd: str) -> list[str]:
    return [p.strip() for p in re.split(r"\s*(?:&&|\|\||;|\|)\s*", cmd or "") if p.strip()]


def _protected(text: str) -> str:
    t = text.lower()
    return next((p for p in PROTECTED if re.search(rf"(?<![\w-]){re.escape(p)}(?![\w])", t)), "")


def _kubectl(argv: list[str]) -> tuple[str, str]:
    from TossiANAF_core.remediation import _kubectl_verb
    verb = _kubectl_verb(argv)
    words, skip = [], False
    for a in argv:
        if skip:
            skip = False
            continue
        if a in _K_FLAGS_WITH_VALUE:
            skip = True
            continue
        if not a.startswith("-"):
            words.append(a)
    obj = words[1:] if words and words[0] == verb else words
    if verb in _K_DANGER:
        return DANGER, f"kubectl {verb} cannot be put back automatically"
    if any(a in ("--all", "-A", "--all-namespaces", "--force", "--prune") or a.startswith("--grace-period=0")
           for a in argv):
        return DANGER, "it acts on everything at once (--all / -A / --force / --prune)"
    if obj and _K_WIDE_KINDS.match(obj[0]):
        return DANGER, f"it changes a cluster-wide object ({obj[0]})"
    p = _protected(" ".join(obj))
    if p:
        return DANGER, f"it touches a protected object ({p})"
    if verb in _K_SCOPED:
        if verb == "rollout" and obj and obj[0] not in ("restart", "undo", "resume", "pause", "status", "history"):
            return DANGER, f"kubectl rollout {obj[0]}"
        return SCOPED, f"kubectl {verb} on one object"
    return DANGER, f"kubectl {verb or '?'} is not a change TossiANAF knows how to put back"


def _shell(cmd: str) -> tuple[str, str]:
    if _SH_NEVER.search(cmd or ""):
        return DANGER, "it can destroy data, the disk, the network or the server"
    if _SH_SERVICE_NEVER.search(cmd or ""):
        return DANGER, "it stops or restarts what the cluster or remote access runs on"
    if re.search(r"(^|[^2])>{1,2}\s*(?!/dev/null|/tmp/)\S", cmd or "") or re.search(r"\btee\s+(?!/tmp/)\S", cmd or ""):
        return DANGER, "it writes a file outside /tmp"
    worst, why = READ, "it only reads"
    from TossiANAF_core.remediation import _host_readonly
    for part in _shell_parts(cmd):
        if _host_readonly(part):
            continue
        p = _protected(part)
        if p:
            return DANGER, f"it touches a protected object ({p})"
        if any(rx.search(part) for rx in _SH_SCOPED):
            worst, why = SCOPED, f"one reversible change: {part[:60]}"
            continue
        return DANGER, f"a host change TossiANAF cannot put back: {part[:60]}"
    return worst, why


def classify(tool: str, args) -> tuple[str, str]:
    """(read | scoped | dangerous, why) — by what the command does."""
    from TossiANAF_core.model import Step
    from TossiANAF_core.remediation import _destructive, _norm_args
    a = _norm_args(args) if not isinstance(args, (list, str)) else {"args": args} if tool == "kubectl" else {"cmd": args}
    if not _destructive(Step(tool, a or {}, "", "")):
        return READ, "it only reads"
    if tool == "kubectl":
        argv = _argv(a)
        if "exec" in argv and "--" in argv:
            return _shell(" ".join(argv[argv.index("--") + 1:]))
        return _kubectl(argv)
    if tool in ("node", "host", "shell", "exec"):
        return _shell(str((a or {}).get("cmd") or " ".join(_argv(a))))
    if tool == "sbi":
        return (DANGER, "an SBI DELETE") if str((a or {}).get("method") or "").upper() == "DELETE" else \
            (SCOPED, f"an SBI {str((a or {}).get('method') or '').upper()} on one resource")
    if tool == "bessctl":
        return DANGER, "a BESS pipeline change drops the sessions it carries"
    from TossiANAF_core import toolbox
    e = toolbox.entry(tool) or {}
    if e.get("needs_approval"):
        return DANGER, "the action itself asks for approval"
    return SCOPED, "a typed action (checks its preconditions, keeps its undo)"


def shape(tool: str, args) -> str:
    """The KIND of command, for its record: 'kubectl patch configmap', 'helm upgrade', 'node ip-route-replace'."""
    argv = _argv(args if not isinstance(args, dict) else args)
    if tool == "kubectl":
        from TossiANAF_core.remediation import _kubectl_verb
        verb = _kubectl_verb(argv)
        rest = [x for x in argv if not x.startswith("-")]
        i = rest.index(verb) if verb in rest else -1
        kind = rest[i + 1].split("/")[0].lower() if 0 <= i < len(rest) - 1 else ""
        return f"kubectl {verb} {kind}".strip()
    if tool in ("node", "host", "shell", "exec"):
        cmd = str((args or {}).get("cmd") if isinstance(args, dict) else " ".join(argv))
        first = (_shell_parts(cmd) or [""])[0].split()
        words = "-".join(w for w in first[:3] if not w.startswith("-") and not re.search(r"[\d/=]", w))
        return f"{tool} {words}"                        # no backslash inside an f-string: Python 3.10 hosts load this
    return tool


# --- the record of each kind (persistent, per agent) ------------------------------------------------------------------
_RECORD = None
RECORD_WINDOW_S = 30 * 86400


def _rec() -> dict:
    global _RECORD
    if _RECORD is None:
        from TossiANAF_core.state import PersistentDict
        _RECORD = PersistentDict("cmd-record")
    return _RECORD


def record(tool: str, args, ok: bool) -> None:
    """A verified outcome of a command of this kind (ok = it did what it was for)."""
    k = shape(tool, args)
    r = dict(_rec().get(k) or {"ok": 0, "fail": []})
    now = time.time()
    if ok:
        r["ok"] = int(r.get("ok") or 0) + 1
    else:
        r["fail"] = [t for t in (r.get("fail") or []) if now - t < RECORD_WINDOW_S] + [now]
    _rec()[k] = r


def confidence(tool: str, args, *, proven: bool, dry_ok: bool | None) -> tuple[float, dict]:
    """(score 0..1, its parts) — the same inputs give the same score."""
    cls, why = classify(tool, args)
    r = _rec().get(shape(tool, args)) or {}
    fails = [t for t in r.get("fail") or [] if time.time() - t < RECORD_WINDOW_S]
    parts = {"class": cls, "why": why, "base": _BASE[cls],
             "proof": 0.15 if proven else 0.0, "dry_run": 0.10 if dry_ok else 0.0,
             "record": round(min(0.10, 0.025 * int(r.get("ok") or 0)) - 0.15 * min(len(fails), 3), 3)}
    score = 1.0 if cls == READ else max(0.0, min(1.0, parts["base"] + parts["proof"] + parts["dry_run"] +
                                                       parts["record"]))
    return round(score, 2), parts


def decide(tool: str, args, *, proven: bool, dry_ok: bool | None, learned: bool = False,
           approved: bool = False) -> tuple[str, float, str]:
    """('run' | 'approve', score, why). A learned fix and an operator-approved command run; a dangerous one waits for
    the operator; else it runs at AUTO_MIN or more."""
    score, p = confidence(tool, args, proven=proven, dry_ok=dry_ok)
    if approved:
        return "run", score, "the operator approved this exact command"
    if learned:
        return "run", score, "a learned fix: this command cleared this fault before (verified)"
    if p["class"] == DANGER:
        return "approve", score, f"dangerous — {p['why']}"
    if score >= AUTO_MIN:
        return "run", score, f"{p['class']} ({p['why']}), confidence {score:.2f}"
    return "approve", score, (f"confidence {score:.2f} below {AUTO_MIN:.2f} ({p['class']}: {p['why']}"
                              + ("" if proven else "; the cause is not proven yet")
                              + ("" if dry_ok else "; no dry run") + ")")


# --- the way back -------------------------------------------------------------------------------------------------------
def dry_run_argv(tool: str, args) -> list[str] | None:
    """The same kubectl write, server-side dry run (None: no dry run for this command)."""
    if tool != "kubectl":
        return None
    argv = _argv(args)
    from TossiANAF_core.remediation import _kubectl_verb
    if _kubectl_verb(argv) not in ("patch", "set", "scale", "annotate", "label", "apply", "create"):
        return None
    return argv + ["--dry-run=server"]


def snapshot_undo(tool: str, args, get) -> dict | None:
    """How to put a scoped change back, read BEFORE it runs: the object as it is (kubectl writes on one object), or the
    release's current revision (helm upgrade). `get(argv) -> (rc, out)` runs a kubectl read. None: no way back."""
    argv = _argv(args)
    if tool == "kubectl":
        from TossiANAF_core.remediation import _kubectl_verb
        verb = _kubectl_verb(argv)
        if verb not in ("patch", "set", "scale", "annotate", "label", "apply"):
            return None
        ns = next((argv[i + 1] for i, a in enumerate(argv[:-1]) if a in ("-n", "--namespace")), "")
        rest = [a for i, a in enumerate(argv) if not a.startswith("-") and (i == 0 or argv[i - 1] not in _K_FLAGS_WITH_VALUE)]
        i = rest.index(verb) if verb in rest else -1
        objs = rest[i + 1:] if i >= 0 else []
        if verb == "set" and objs:
            objs = objs[1:]                          # kubectl set image|env|resources <kind/name>
        if not objs:
            return None
        target = objs[0] if "/" in objs[0] else (f"{objs[0]}/{objs[1]}" if len(objs) > 1 else "")
        if not target:
            return None
        rc, out = get(["get", target, *(["-n", ns] if ns else []), "-o", "yaml"])
        if rc != 0 or not out.strip():
            return None
        return {"action": "restore-object", "args": {"yaml": _clean_yaml(out)}, "about": f"{target} as it was"}
    if tool in ("node", "host"):
        cmd = str((args or {}).get("cmd") if isinstance(args, dict) else " ".join(argv))
        m = re.match(r"^\s*helm\s+upgrade\s+(\S+).*?(?:-n|--namespace)\s+(\S+)", cmd)
        if m:
            rc, out = get(["__helm_revision__", m.group(1), m.group(2)])
            if rc == 0 and out.strip().isdigit():
                return {"action": tool, "args": {"cmd": f"helm rollback {m.group(1)} {out.strip()} -n {m.group(2)}"},
                        "about": f"release {m.group(1)} back to revision {out.strip()}"}
    return None


def _clean_yaml(text: str) -> str:
    """The object without what the server owns (status, resourceVersion, uid ...) — fit to apply back."""
    import yaml
    try:
        d = yaml.safe_load(text) or {}
    except Exception:  # noqa: BLE001
        return text
    md = d.get("metadata") or {}
    for k in ("resourceVersion", "uid", "creationTimestamp", "generation", "managedFields", "selfLink"):
        md.pop(k, None)
    (md.get("annotations") or {}).pop("kubectl.kubernetes.io/last-applied-configuration", None)
    d.pop("status", None)
    return yaml.safe_dump(d, sort_keys=False)
