# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
sandbox.py — addition #6: a read-only analysis sandbox. An investigation can ask for a small Python program to be run
over data it has ALREADY read (a check's output, a fact's evidence: a capture decode, a log search, counters) — to
count, decode, compute a rate — instead of the model guessing at numbers in long text (live 2026-10-30 the GTP
captures and XDP counters were decoded and compared by hand).

Two halves in one module:
  * serve()   — runs in its own pod (tossi-anaf-sandbox): no network (a NetworkPolicy lets in only the agents and lets
                nothing out), no cluster token, read-only root filesystem, non-root, 1 CPU / 1 GB. Each job: the
                standard library only (python -I -S), CPU 20 s, memory 512 MB, no new processes, 4 MB of writes, a
                cleared environment, its own empty folder; one job at a time.
  * analyze() — what the agents call (the check "analyze"), only when TOSSIANAF_SANDBOX_URL is set: off by default.
The program receives the inputs as INPUTS = {evidence id: text}; what it prints is the result.
"""
from __future__ import annotations

import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

URL = os.getenv("TOSSIANAF_SANDBOX_URL", "").rstrip("/")
PORT = int(os.getenv("TOSSIANAF_SANDBOX_PORT", "8099"))
CPU_S, WALL_S = 20, 25
MEM_BYTES = 512 * 1024 * 1024
WRITE_BYTES = 4 * 1024 * 1024
CODE_MAX, INPUT_MAX, OUT_MAX = 20_000, 2_000_000, 8_000
_JOB = threading.Lock()                      # one job at a time


def enabled() -> bool:
    return bool(URL)


def _limits() -> None:                       # in the child, before it runs the program
    resource.setrlimit(resource.RLIMIT_CPU, (CPU_S, CPU_S))
    resource.setrlimit(resource.RLIMIT_AS, (MEM_BYTES, MEM_BYTES))
    resource.setrlimit(resource.RLIMIT_FSIZE, (WRITE_BYTES, WRITE_BYTES))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))           # it cannot start another process
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run(code: str, inputs: dict[str, str]) -> dict:
    """Run one program over `inputs` -> {"exit", "out", "err", "took_s"}; refused when too big or another job runs."""
    if not isinstance(code, str) or not code.strip() or len(code) > CODE_MAX:
        return {"exit": -1, "out": "", "err": f"refused: the program must be text of at most {CODE_MAX} chars"}
    if not isinstance(inputs, dict) or sum(len(str(v)) for v in inputs.values()) > INPUT_MAX:
        return {"exit": -1, "out": "", "err": f"refused: inputs must be {{id: text}} of at most {INPUT_MAX} chars"}
    if not _JOB.acquire(blocking=False):
        return {"exit": -1, "out": "", "err": "busy: another analysis is running — try again shortly"}
    work = tempfile.mkdtemp(prefix="job-")
    t0 = time.time()
    try:
        with open(os.path.join(work, "inputs.json"), "w") as fh:
            json.dump({str(k): str(v) for k, v in inputs.items()}, fh)
        with open(os.path.join(work, "job.py"), "w") as fh:
            fh.write("import json as _j\nwith open('inputs.json') as _f:\n    INPUTS = _j.load(_f)\ndel _j, _f\n" + code)
        p = subprocess.Popen([sys.executable, "-I", "-S", "-B", "job.py"], cwd=work, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=_limits,
                             env={"PATH": "/usr/bin:/bin", "HOME": work, "LANG": "C.UTF-8"}, start_new_session=True)
        try:
            out, err = p.communicate(timeout=WALL_S)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            out, err = p.communicate()
            err = (err or b"") + f"\nkilled: ran longer than {WALL_S} s".encode()
        return {"exit": p.returncode, "out": out.decode(errors="replace")[:OUT_MAX],
                "err": err.decode(errors="replace")[-2000:], "took_s": round(time.time() - t0, 2)}
    finally:
        shutil.rmtree(work, ignore_errors=True)
        _JOB.release()


def serve(port: int = PORT) -> None:
    """The sandbox pod's server: POST /run {code, inputs} -> run()'s answer; GET /health."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def _send(self, code: int, body: dict) -> None:
            b = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

        def do_GET(self):  # noqa: N802
            self._send(200, {"ok": True}) if self.path == "/health" else self._send(404, {"ok": False})

        def do_POST(self):  # noqa: N802
            if self.path != "/run":
                return self._send(404, {"ok": False})
            n = int(self.headers.get("Content-Length") or 0)
            if n > CODE_MAX + INPUT_MAX + 10_000:
                return self._send(413, {"exit": -1, "out": "", "err": "refused: the request is too big"})
            try:
                req = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self._send(400, {"exit": -1, "out": "", "err": "refused: not JSON"})
            self._send(200, run(req.get("code"), req.get("inputs") or {}))

        def log_message(self, *a) -> None:
            pass

    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()


def analyze(code: str, inputs: dict[str, str]) -> str:
    """What the check 'analyze' gives back: the program's output, with `[stderr] ...` when it failed (as every check
    marks a failed read, so the model sees why and can fix its program)."""
    body = json.dumps({"code": code, "inputs": inputs}).encode()
    req = urllib.request.Request(f"{URL}/run", data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=WALL_S + 10) as r:
            res = json.loads(r.read())
    except Exception as e:  # noqa: BLE001
        return f"[tool-error] the sandbox did not answer: {type(e).__name__}: {str(e)[:160]}"
    out = (res.get("out") or "").rstrip()
    if res.get("exit") != 0:
        return f"{out}\n[stderr] exit {res.get('exit')}: {(res.get('err') or '').strip()[-600:]}"
    return out or "(the program printed nothing)"


if __name__ == "__main__" and sys.argv[1:2] == ["serve"]:
    serve()
