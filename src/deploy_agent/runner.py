# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
runner.py — where the deploy's commands run: this server (Local) or another one over SSH (Ssh). A command is a bash
string; the answer is (exit code, output). Nothing else in the deploy agent touches a shell.
"""
from __future__ import annotations

import shlex
import subprocess
import threading


def _stream(argv: list[str], timeout: int, on_line, stdin: str | None = None) -> tuple[int, str]:
    """Runs argv and hands every output line to on_line as it comes (the CLI shows what is happening); the whole
    output is returned too. Past `timeout` the command is stopped: exit 124."""
    p = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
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
