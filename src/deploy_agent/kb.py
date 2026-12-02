# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
kb.py — the agents' TossiKB setting kept across a reinstall.

TossiKB (the KB team's knowledge base) is a separate project: the NMS Knowledge base page connects the agents to it by
its address and key, and keeps that in the agents' Secret tossi-anaf-kb. The install never asks about it and never runs
it. Before the platform is removed (which takes the Secret), the NMS's setting is kept in ANSWER (root only); the next
install's Ansible step gives it back to the agents, so a reinstall keeps the operator's choice.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import tempfile

ANSWER = os.getenv("TOSSI_KB_ANSWER", "/etc/tossi/kb.json")
NAMESPACE = os.getenv("TOSSIANAF_NAMESPACE", "tossi-anaf")
SECRET = "tossi-anaf-kb"
MODES = ("off", "local", "online")


def keep(answer: dict) -> None:
    """The setting, root only, written whole or not at all (a temporary file renamed over it)."""
    folder = os.path.dirname(ANSWER) or "."
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".kb-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({k: answer.get(k, "") for k in ("mode", "url", "key")} | {"replaces": False}, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, ANSWER)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _kubectl(kube: list[str], *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([*kube, "-n", NAMESPACE, *args], capture_output=True, text=True, timeout=20)


def keep_from_cluster(kube: list[str]) -> bool:
    """Before the platform is removed: the NMS's TossiKB setting kept, so the next install gives the agents the same
    one. False when there is none."""
    try:
        r = _kubectl(kube, "get", "secret", SECRET, "-o", "json")
        if r.returncode != 0:
            return False
        d = {k: base64.b64decode(v).decode() for k, v in (json.loads(r.stdout).get("data") or {}).items()}
    except (OSError, subprocess.SubprocessError, ValueError, UnicodeDecodeError):
        return False
    mode = d.get("TOSSIANAF_KB_MODE", "off")
    keep({"mode": mode if mode in MODES else "off", "url": d.get("TOSSIANAF_KB_URL", ""), "key": d.get("TOSSIANAF_KB_TOKEN", "")})
    return True
