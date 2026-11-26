# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
kb.py — TossiKB at install: the one question, its answer kept for the platform step, and the NMS's choice kept before
the platform is removed.

TossiKB (the agents' knowledge base) is optional. `tossi-core platform` (run by ./tossi install) asks once, on a
terminal: off, local (a TossiKB on the operator's own network) or online (one run for them over the internet). The
answer is kept in ANSWER (root only); the platform's Ansible step makes it the agents' Secret tossi-anaf-kb when there is
none yet, so the NMS Knowledge base page owns it after the first install. `--kb off|local|online [--kb-url ADDRESS]` (the key
from TOSSI_KB_KEY: a key on a command line is seen by every user of the server) answers without asking and replaces
the NMS's choice — only with one that works: a wrong address or key changes nothing. Without a terminal and without
--kb nothing is asked and nothing changes. Nothing here ever stops the install.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
from typing import Callable

ANSWER = os.getenv("TOSSI_KB_ANSWER", "/etc/tossi/kb.json")
NAMESPACE = os.getenv("TOSSIANAF_NAMESPACE", "tossi-anaf")
SECRET = "tossi-anaf-kb"
MODES = ("off", "local", "online")
_ADDRESS = re.compile(r"^https?://[A-Za-z0-9._:-]+(/[A-Za-z0-9._/-]*)?$")
ABOUT = ("  TossiKB: the agents' knowledge base for the 5G core and RAN (3GPP specs, how the core and RAN software\n"
         "  implement them, their code and logs).\n"
         "    off     not used (you can turn it on later on the NMS Knowledge base page)\n"
         "    local   a TossiKB on your own network: its address and key\n"
         "    online  a TossiKB run for you, reached over the internet: its address and key")


def address(u: str) -> str:
    """'100.64.0.5:16080' or 'http://100.64.0.5:16080/' -> 'http://100.64.0.5:16080'."""
    u = re.sub(r"\s", "", u or "").rstrip("/")
    return u if not u or "://" in u else "http://" + u


def probe(url: str, key: str, timeout: float = 8) -> str:
    """'' when a TossiKB answers at url and takes key, else why not."""
    try:
        with urllib.request.urlopen(f"{url}/openapi.json", timeout=timeout) as r:     # its API list: no key needed
            paths = (json.loads(r.read() or b"{}") or {}).get("paths") or {}
    except (urllib.error.HTTPError, ValueError):
        paths = {}                                   # something answers there, but not with a TossiKB's API list
    except (urllib.error.URLError, OSError):
        return f"no TossiKB answers at {url}"
    if "/context_pack" not in paths:
        return f"{url} answers, but it is not a TossiKB"
    req = urllib.request.Request(f"{url}/search?q=TossiKB&limit=1", headers={"Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout):
            return ""
    except urllib.error.HTTPError as e:
        return f"TossiKB at {url} refused the key" if e.code in (401, 403) else f"TossiKB at {url} answered HTTP {e.code}"
    except (urllib.error.URLError, OSError):
        return f"no TossiKB answers at {url}"


def choose(mode: str, url: str, key: str, *, tty: bool, ask: Callable[[str], str], ask_secret: Callable[[str], str],
           have_secret: Callable[[], bool], say: Callable[[str], None],
           check: Callable[[str, str], str] = probe) -> dict | None:
    """The answer to keep ({mode, url, key, replaces}), or None: nothing to keep, the agents keep what they have."""
    replaces = bool((mode or "").strip())               # said on the command line: it replaces the NMS's choice
    if not replaces:
        if os.path.exists(ANSWER) or not tty or have_secret():
            return None                                 # asked before / no one to ask / set on the NMS already
        say(ABOUT)
        mode = ask("  TossiKB [off/local/online] (off): ")
    mode = (mode or "off").strip().lower()
    url, why = address(url), ""
    if mode not in MODES:
        why, mode = f"'{mode}' is not off, local or online", "off"
    elif mode != "off":
        if not url and tty:
            url = address(ask("  TossiKB address (for example 100.64.0.5:16080): "))
        if not key and tty:
            key = ask_secret("  TossiKB key (not shown): ")
        key = (key or "").strip()
        if not url or not key:
            why = "no address or key given"
        elif not _ADDRESS.match(url):
            why, url = f"'{url}' is not an address", ""
        else:
            why = check(url, key)
    if why and replaces:
        say(f"  WARN TossiKB: {why}. Nothing changed: the agents keep their TossiKB setting (the NMS Knowledge base page shows it)")
        return None
    if why:
        say(f"  WARN TossiKB: {why}. It stays off: set it on the NMS Knowledge base page")
        return {"mode": "off", "url": url, "key": "", "replaces": False}
    if mode != "off":
        say(f"  OK   TossiKB ({mode}) at {url}")
    return {"mode": mode, "url": url, "key": key if mode != "off" else "", "replaces": replaces}


def keep(answer: dict) -> None:
    """The answer, root only, written whole or not at all (a temporary file renamed over it)."""
    folder = os.path.dirname(ANSWER) or "."
    os.makedirs(folder, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".kb-")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump({k: answer.get(k, "") for k in ("mode", "url", "key")} | {"replaces": bool(answer.get("replaces"))}, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, ANSWER)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def settled() -> None:
    """After a platform step that worked: the Secret holds the answer, so a later install no longer replaces the NMS's
    choice with it."""
    try:
        with open(ANSWER) as f:
            a = json.load(f)
    except (OSError, ValueError):
        return
    if a.get("replaces"):
        keep({**a, "replaces": False})


def _kubectl(kube: list[str], *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([*kube, "-n", NAMESPACE, *args], capture_output=True, text=True, timeout=20)


def have_secret(kube: list[str]) -> bool:
    try:
        return _kubectl(kube, "get", "secret", SECRET, "-o", "name").returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False                                    # no cluster yet: a first install


def keep_from_cluster(kube: list[str]) -> bool:
    """Before the platform is removed (which takes the Secret): the NMS's choice kept, so the next install gives the
    agents the same one. False when there is none."""
    try:
        r = _kubectl(kube, "get", "secret", SECRET, "-o", "json")
        if r.returncode != 0:
            return False
        import base64
        d = {k: base64.b64decode(v).decode() for k, v in (json.loads(r.stdout).get("data") or {}).items()}
    except (OSError, subprocess.SubprocessError, ValueError, UnicodeDecodeError):
        return False
    mode = d.get("TOSSIANAF_KB_MODE", "off")
    keep({"mode": mode if mode in MODES else "off", "url": d.get("TOSSIANAF_KB_URL", ""),
          "key": d.get("TOSSIANAF_KB_TOKEN", ""), "replaces": False})
    return True
