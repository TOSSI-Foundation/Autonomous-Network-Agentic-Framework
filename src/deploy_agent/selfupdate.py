# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
selfupdate.py — the deploy agent follows its release. The release folder's bundle/tossi-deploy-agent.tar.gz is the
deploy agent of that release: when it differs from the one running, it is installed and the agent starts again on it.
A new release (its folder updated) brings its deploy agent with it: nothing is run by hand.

Never a broken agent: the new code must import in a separate process before it replaces the running one (the old one
stays beside it, deploy_agent.prev), and nothing is swapped while a deploy runs (the callers check).
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

BUNDLE = os.path.join("bundle", "tossi-deploy-agent.tar.gz")
PACKAGE = "deploy_agent"
# set by install() for the process it starts again: that process never installs the same bundle a second time, whatever
# the digests say (live 2026-11-13: they disagreed, and the agent installed itself 237 times in 20 minutes)
JUST_INSTALLED = "TOSSI_DEPLOY_AGENT_JUST_INSTALLED"


def install_dir() -> str:
    """The folder holding the running package (its parent: /opt/tossi/deploy-agent on a server)."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _keep(rel: str) -> bool:
    parts = rel.split("/")
    return parts[0] == PACKAGE and "__pycache__" not in parts and not rel.endswith(".pyc")


def digest_dir(root: str) -> str:
    """What the package in root/deploy_agent is: its files' names and contents (compiled files left out), in the order
    of their full names, as digest_bundle takes them. (Walking folder by folder put defaults/ after every top-level file
    while the bundle's order put it between cli.py and engine.py: the same package never matched.)"""
    h = hashlib.sha256()
    base = os.path.join(root, PACKAGE)
    rels = []
    for d, _, files in os.walk(base):
        for f in files:
            rel = os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/")
            if _keep(rel):
                rels.append(rel)
    for rel in sorted(rels):
        with open(os.path.join(root, *rel.split("/")), "rb") as fh:
            h.update(rel.encode() + b"\0" + fh.read() + b"\0")
    return h.hexdigest()


def digest_bundle(path: str) -> str:
    """What the package in a bundle is, the same way (its regular files only)."""
    h = hashlib.sha256()
    with tarfile.open(path) as t:
        members = sorted((m for m in t.getmembers() if m.isfile() and _keep(m.name.lstrip("./"))),
                         key=lambda m: m.name.lstrip("./"))
        for m in members:
            h.update(m.name.lstrip("./").encode() + b"\0" + t.extractfile(m).read() + b"\0")
    return h.hexdigest()


def pending(release_dir: str | None, root: str | None = None) -> bool:
    """Whether the release's deploy agent differs from the one in root (the running one by default)."""
    bundle = os.path.join(release_dir or "", BUNDLE)
    if not release_dir or not os.path.isfile(bundle):
        return False
    try:
        new = digest_bundle(bundle)
        if new == os.environ.get(JUST_INSTALLED):
            return False                               # this process started on this very bundle: never again
        return new != digest_dir(root or install_dir())
    except (OSError, tarfile.TarError):
        return False


def _safe_members(t: tarfile.TarFile) -> list[tarfile.TarInfo]:
    out = []
    for m in t.getmembers():
        name = m.name.lstrip("./")
        if not name.startswith(PACKAGE + "/") and name != PACKAGE:
            continue                                   # only the package
        if os.path.isabs(m.name) or ".." in name.split("/") or not (m.isfile() or m.isdir()):
            raise ValueError(f"the bundle holds {m.name!r}: not a plain file of the package")
        out.append(m)
    return out


def install(release_dir: str, root: str | None = None, python: str = sys.executable) -> str:
    """Installs the release's deploy agent into root (the running one's folder by default); returns what was done.
    The new package must import (a separate process) before it replaces the old one, which is kept as .prev."""
    root = root or install_dir()
    bundle = os.path.join(release_dir, BUNDLE)
    tmp = tempfile.mkdtemp(prefix=".new-", dir=root)
    try:
        with tarfile.open(bundle) as t:
            t.extractall(tmp, members=_safe_members(t))  # noqa: S202 — members checked just above
        new = os.path.join(tmp, PACKAGE)
        check = subprocess.run([python, "-I", "-c", f"import sys; sys.path.insert(0, {tmp!r}); "
                                f"import {PACKAGE}.cli, {PACKAGE}.api, {PACKAGE}.engine"],
                               capture_output=True, text=True, timeout=120)
        if check.returncode != 0:
            last = (check.stderr.strip().splitlines() or ["?"])[-1][:300]
            raise RuntimeError(f"the release's deploy agent does not start ({last}): the running one is kept")
        cur, prev = os.path.join(root, PACKAGE), os.path.join(root, PACKAGE + ".prev")
        shutil.rmtree(prev, ignore_errors=True)
        if os.path.isdir(cur):
            os.rename(cur, prev)
        os.rename(new, cur)
        os.environ[JUST_INSTALLED] = digest_bundle(bundle)   # the restarted process inherits it
        return f"deploy agent updated from the release ({digest_dir(root)[:12]}); the earlier one is {prev}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def deploy_running(state_dir: str) -> bool:
    """Whether a deploy holds the engine's lock (state_dir/lock) now: code is never swapped under a running deploy."""
    import fcntl
    try:
        fh = open(os.path.join(state_dir, "lock"), "a+")
    except OSError:
        return False
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fh, fcntl.LOCK_UN)
        return False
    except OSError:
        return True
    finally:
        fh.close()


def enabled() -> bool:
    return os.getenv("TOSSI_NO_SELF_UPDATE", "") in ("", "0", "false")


def restart(module_args: list[str]) -> None:
    """Starts this process again on the installed code (same PID, environment and arguments)."""
    os.execv(sys.executable, [sys.executable, "-m", *module_args])
