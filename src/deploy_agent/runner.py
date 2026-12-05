# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
runner.py — where the deploy's commands run: this server (Local) or another one over SSH (Ssh). A command is a bash
string; the answer is (exit code, output). Nothing else in the deploy agent touches a shell.
"""
from __future__ import annotations

import os
import shlex
import signal
import subprocess
import threading
import time

# The operator's Stop (the NMS's Stop button, Ctrl+C): no further step starts, and the command that runs now ends with
# its children (an Ansible run starts many), as Ctrl+C in a terminal does. What is done stays (Q260, 2026-12-05).
STOP = threading.Event()
_GROUPS: set[int] = set()
_GLOCK = threading.Lock()
STOPPED_RC = 130


def stop_all(grace: float = 5.0, wait: bool = False) -> int:
    """End every command running now, each with its children: SIGTERM, then SIGKILL after `grace` s for what is left.
    -> how many commands were running. wait=False: the SIGKILL comes from a thread (an API answer never waits)."""
    with _GLOCK:
        groups = list(_GROUPS)
    for g in groups:
        try:
            os.killpg(g, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass

    def finish():
        end = time.time() + grace
        while time.time() < end:
            with _GLOCK:
                if not _GROUPS & set(groups):
                    return
            time.sleep(0.2)
        for g in groups:
            try:
                os.killpg(g, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
    if groups:
        if wait:
            finish()
        else:
            threading.Thread(target=finish, daemon=True).start()
    return len(groups)


def _stream(argv: list[str], timeout: int, on_line, stdin: str | None = None) -> tuple[int, str]:
    """Runs argv and hands every output line to on_line as it comes (the CLI shows what is happening); the whole
    output is returned too. Past `timeout` the command is stopped: exit 124. The operator's Stop: exit 130."""
    if STOP.is_set():
        return STOPPED_RC, "stopped by the operator"
    # its own process group, so a Stop ends its children too (and a Ctrl+C reaches it only through stop_all)
    p = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
                         start_new_session=True)
    with _GLOCK:
        _GROUPS.add(p.pid)
    late = threading.Event()
    timer = threading.Timer(timeout, lambda: (late.set(), p.kill()))
    timer.start()
    out: list[str] = []
    try:
        if stdin is not None:
            p.stdin.write(stdin)
            p.stdin.close()
        for line in p.stdout:
            out.append(line)
            try:
                on_line(line.rstrip("\n"))
            except Exception:                      # showing progress never stops the command
                pass
        rc = p.wait()
    finally:
        timer.cancel()
        with _GLOCK:
            _GROUPS.discard(p.pid)
    if STOP.is_set():
        return STOPPED_RC, "".join(out) + "\nstopped by the operator"
    if late.is_set():
        return 124, "".join(out) + f"\ntimed out after {timeout} s"
    return rc, "".join(out)


class Local:
    where = "this server"

    def __call__(self, cmd: str, timeout: int = 600, on_line=None) -> tuple[int, str]:
        if on_line:
            return _stream(["bash", "-c", cmd], timeout, on_line)
        try:
            p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
            return p.returncode, (p.stdout + p.stderr)
        except subprocess.TimeoutExpired:
            return 124, f"timed out after {timeout} s"


class Ssh(Local):
    """Runs on `target` (user@host) with key-based SSH; the command goes over stdin, never into a process list. A user
    other than root runs it through `sudo -n` (passwordless sudo; without it the command fails at once, it never waits
    for a password)."""

    def __init__(self, target: str, key: str | None = None, port: int = 22, known_hosts: str | None = None):
        self.target, self.where = target, target
        self.base = (["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-p", str(int(port or 22))]
                     + (["-i", key] if key else [])
                     + (["-o", f"UserKnownHostsFile={known_hosts}", "-o", "StrictHostKeyChecking=accept-new"]
                        if known_hosts else []) + [target])
        self.shell = "bash -s" if "@" not in target or target.split("@", 1)[0] == "root" else "sudo -n bash -s"

    def __call__(self, cmd: str, timeout: int = 600, on_line=None) -> tuple[int, str]:
        if on_line:
            return _stream(self.base + [self.shell], timeout, on_line, stdin=cmd)
        try:
            p = subprocess.run(self.base + [self.shell], input=cmd, capture_output=True, text=True, timeout=timeout)
            return p.returncode, (p.stdout + p.stderr)
        except subprocess.TimeoutExpired:
            return 124, f"timed out after {timeout} s on {self.target}"


def quote(s: str) -> str:
    return shlex.quote(s)
