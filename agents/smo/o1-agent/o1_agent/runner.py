# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Runs the bash commands of a deploy: output streamed line by line to the job's log, a timeout, and a way to stop it."""
from __future__ import annotations

import os
import signal
import subprocess
import threading


class Runner:
    def __init__(self, env: dict | None = None):
        self.env = {**os.environ, **(env or {})}
        self.proc: subprocess.Popen | None = None
        self.cancelled = False
        self._lock = threading.Lock()

    def run(self, cmd: str, timeout: int = 600, on_line=None, cwd: str | None = None) -> tuple[int, str]:
        """-> (exit code, output). Past `timeout` the command is stopped: exit 124. Cancelled: exit 130."""
        if self.cancelled:
            return 130, "cancelled"
        with self._lock:
            self.proc = subprocess.Popen(["bash", "-c", cmd], cwd=cwd, env=self.env, stdin=subprocess.DEVNULL,
                                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
                                         start_new_session=True)
        p = self.proc
        late = threading.Event()

        def stop():
            late.set()
            self._kill(p)
        timer = threading.Timer(timeout, stop)
        timer.start()
        out: list[str] = []
        try:
            for line in p.stdout:
                out.append(line)
                if on_line:
                    try:
                        on_line(line.rstrip("\n"))
                    except Exception:  # noqa: BLE001 - showing progress never stops the command
                        pass
            rc = p.wait()
        finally:
            timer.cancel()
            self.proc = None
            p.stdout.close()
        if late.is_set():
            return 124, "".join(out) + f"\ntimed out after {timeout} s"
        if self.cancelled:
            return 130, "".join(out)
        return rc, "".join(out)

    @staticmethod
    def _kill(p: subprocess.Popen) -> None:
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass

    def cancel(self) -> None:
        self.cancelled = True
        p = self.proc
        if p:
            self._kill(p)
