# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Files on the TARGET (this server or another one), through the commands the agent runs there. The agent never opens a file of the
target directly: it reads and writes them with `cat` and `base64` over the same runner as everything else."""
from __future__ import annotations

import base64
import posixpath
import shlex


class CommandFs:
    """sh(cmd, timeout) -> (exit code, output), run on the target."""

    def __init__(self, sh):
        self.sh = sh

    def read(self, path: str) -> str:
        rc, out = self.sh(f"cat {shlex.quote(path)}", 30)
        if rc != 0:
            raise ValueError(f"{path} could not be read on the target: {out.strip()[:200]}")
        return out

    def write(self, path: str, text: str, mode: str = "0644") -> None:
        b64 = base64.b64encode(text.encode()).decode()
        p = shlex.quote(path)
        rc, out = self.sh(f"mkdir -p {shlex.quote(posixpath.dirname(path))} && printf %s {b64} | base64 -d > {p}.tmp && chmod {mode} {p}.tmp && mv -f {p}.tmp {p}", 60)
        if rc != 0:
            raise ValueError(f"{path} could not be written on the target: {out.strip()[:200]}")
