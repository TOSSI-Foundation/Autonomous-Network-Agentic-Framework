# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
livelog.py — live analysis of every NF's own log, owned by the agent that owns the NF.

Each source (one NF container) is followed incrementally with `kubectl logs --timestamps`: the runtime
prefixes every line with an RFC3339 time whatever the NF's own format (zap, python logging, glog), so
ordering, de-duplication and `--since-time` work the same for all. A new pod means the old pod's state is
gone, so its state is reset. Coverage (the first line we saw) is kept: a rotated log cannot prove the past.

Generic for every NF: error lines (zap ERROR/FATAL/DPANIC, glog E/F, python ERROR, `panic:`) and SBI
access lines (`| 404 | peer | GET | /path |`) in a sliding window. NF-specific lifecycle parsers
(registrations, sessions, heartbeats, ARP...) are plugged in by the domain as `handlers`.
"""
from __future__ import annotations

import re
import time
from collections import deque
from typing import Callable

from TossiANAF_core import logpatterns, nflog, tools
from TossiANAF_core.model import fact

WINDOW_S = 300
_RT = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z) ?(.*)$")
# zap (the upstream JSON shape) and TossiCore level columns, glog E/F, a plain ERROR, Go panics
_ERR = re.compile(r"\t(ERROR|FATAL|DPANIC|PANIC)\t|^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}  \S+\s+\S+\s+(ERROR|PANIC|FATAL)  |"
                  r"^[EF]\d{4} \d\d:\d\d:\d\d|\bERROR\b(?! *\|)|^panic:|\bpanic\(")


def epoch(rt: str) -> float:
    import datetime as dt
    try:
        return dt.datetime.fromisoformat(rt[:26].rstrip("Z") + "+00:00").timestamp()
    except ValueError:
        return 0.0


_DIAL = re.compile(r"dial tcp (\d{1,3}(?:\.\d{1,3}){3}):(\d+)")

class Source:
    """One NF container's log, followed incrementally, with its generic windows and custom state."""

    def __init__(self, name: str, resolve: Callable[[], str | None], container: str | None = None,
                 handler: Callable[["Source", float, str], None] | None = None, sbi: bool = True,
                 not_errors: str = "", ns: str | None = None):
        self.name, self.resolve, self.container, self.handler, self.has_sbi = name, resolve, container, handler, sbi
        self.ns = ns                                 # None = the agent's own namespace
        # lines this NF logs at ERROR level as part of normal operation (explicit, per NF, never a blanket filter)
        self.not_errors = re.compile(not_errors) if not_errors else None
        self.pod: str | None = None        # "<name>/<uid>/<restarts>": a recreated or restarted container
                                            # (StatefulSet pods keep their name) is a NEW instance
        self.last_rt, self.first_rt, self.error = "", None, ""
        self._at_last: set[str] = set()
        self.errors: deque = deque(maxlen=200)       # (t, line)
        self.sbi: deque = deque(maxlen=2000)         # (t, status, method, path)
        self.patterns = logpatterns.Tracker()        # EVERY line, as templates: what changed in what it says
        self.state: dict = {}                        # NF-specific lifecycle state (handler-owned)

    def poll(self) -> None:
        pod = self.resolve()
        if not pod:
            self.error = f"no pod for {self.name}"
            return
        sel = f'[?(@.name=="{self.container}")]' if self.container else "[0]"
        ident = f"{pod}/" + tools.kubectl_in(self.ns, ["get", "pod", pod, "-o",
                                                       f"jsonpath={{.metadata.uid}}/{{.status.containerStatuses{sel}.restartCount}}"]).strip()
        reset = ident != self.pod
        args = ["logs", pod, *(["-c", self.container] if self.container else []), "--timestamps"]
        args += ["--tail=-1"] if reset or not self.last_rt else [f"--since-time={self.last_rt}"]
        out = tools.kubectl_in(self.ns, args, timeout=60)
        if out.startswith("[tool-error]") or "\n[stderr]" in out or out.startswith("[stderr]"):
            self.error = out.strip()[-200:]
            return
        self.error = ""
        if reset:                                     # a new pod/container has none of the old one's state
            self.pod, self.last_rt, self.first_rt, self._at_last = ident, "", None, set()
            self.errors.clear(); self.sbi.clear(); self.state.clear()
            self.patterns = logpatterns.Tracker()
        for raw in out.splitlines():
            m = _RT.match(raw)
            if not m:
                continue
            rt, line = m.groups()
            if rt < self.last_rt or (rt == self.last_rt and raw in self._at_last):
                continue                              # --since-time repeats the boundary second
            if rt != self.last_rt:
                self.last_rt, self._at_last = rt, set()
            self._at_last.add(raw)
            self.first_rt = self.first_rt or rt
            t = epoch(rt)
            s = nflog.sbi(line)
            if s and self.has_sbi:
                self.sbi.append((t, s.status, s.method, s.path))
            elif _ERR.search(line) and not (self.not_errors and self.not_errors.search(line)):
                self.errors.append((t, line.strip()[:300]))
            self.patterns.add(t, line)
            dl = _DIAL.search(line)
            if dl:                                    # a call to a peer that failed at TCP: remember the address
                self.state.setdefault("dials", []).append((t, dl.group(1), int(dl.group(2)), line.strip()[:200]))
                del self.state["dials"][:-200]
            if self.handler:
                self.handler(self, t, line)

    # ---- generic facts every NF gets ----------------------------------------------------------------
    def facts(self, owner: str, window_s: int = WINDOW_S) -> list[dict]:
        scope = f"{self.name} log, last {window_s // 60} min"
        if self.error:
            return [fact(f"log:{self.name}", None, owner, f"cannot read the log: {self.error}",
                         source=f"{self.name} log", scope=scope)]
        now = time.time()
        errs = [ln for t, ln in self.errors if now - t <= window_s]
        # every line as a template: new / spiking / silenced patterns against this NF's own history
        an = self.patterns.anomalies(now)
        cover = f"{self.patterns.size()} patterns learned from its log since {self.first_rt}"
        out = [fact(f"log:{self.name}", not an, owner,
                    f"{len(an)} anomalous pattern(s): " + " | ".join(logpatterns.describe(a) for a in an[:3])
                    if an else f"no new, spiking or silenced pattern ({cover})",
                    source=f"{self.name} log (every line, as templates)", scope=f"{self.name} log since {self.first_rt}",
                    confidence="low", error_lines=errs[-5:], anomalies=an[:8],
                    pod=(self.pod or "").split("/")[0], container=self.container or self.name,
                    **({"since": min(a["from"] for a in an)} if an else {}))]
        if self.has_sbi:
            reqs = [(st, m, p) for t, st, m, p in self.sbi if now - t <= window_s]
            bad = [(st, m, p) for st, m, p in reqs if st >= 500]
            rej = [(st, m, p) for st, m, p in reqs if 400 <= st < 500]
            ev = (f"{len(reqs)} SBI request(s), {len(bad)} 5xx, {len(rej)} 4xx"
                  + (f"; 5xx: {bad[-3:]}" if bad else "") + (f"; 4xx: {rej[-3:]}" if rej else ""))
            out.append(fact(f"sbi:{self.name}", not bad, owner, ev, source=f"{self.name} SBI access log",
                            scope=scope, confidence="medium", na="" if reqs else "no SBI requests in the window",
                            window_s=window_s))
        return out


def _rec_t(x):
    """The time of a state record: a dict's 't', or a (t, ...) tuple's first number; None for anything else."""
    if isinstance(x, dict) and isinstance(x.get("t"), (int, float)):
        return x["t"]
    if isinstance(x, (tuple, list)) and x and isinstance(x[0], (int, float)) and not isinstance(x[0], bool):
        return x[0]
    return None


def _merge(a, b):
    """Two replicas' lifecycle state as one NF's: maps merge key by key; for the same key the NEWEST record wins (a
    UE that moved to the other replica is where it is now); time-stamped lists are combined in time order; numbers
    keep the larger (a last-seen time, a count); anything else is the later replica's."""
    if isinstance(a, dict) and isinstance(b, dict):
        ta, tb = _rec_t(a), _rec_t(b)
        if ta is not None and tb is not None:
            return b if tb >= ta else a
        out = dict(a)
        for k, v in b.items():
            out[k] = _merge(out[k], v) if k in out else v
        return out
    if isinstance(a, list) and isinstance(b, list):
        both = a + b
        if both and all(_rec_t(x) is not None for x in both):
            both.sort(key=_rec_t)
        return both
    if isinstance(a, tuple) and isinstance(b, tuple) and a and b and isinstance(a[-1], (int, float)) \
            and isinstance(b[-1], (int, float)):
        return b if b[-1] >= a[-1] else a           # (status, t) records: the newest
    if isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool):
        return max(a, b)
    return b


class Group:
    """EVERY pod of one NF, each followed by its own Source, seen as one NF (operator 2026-10-14: an agent supervises
    every instance it owns — two AMF replicas each hold their own UEs). With one pod it IS that pod's Source: the
    same state, facts and evidence as before."""

    def __init__(self, name: str, resolve_all: Callable[[], list[str]], container: str | None = None,
                 handler: Callable[["Source", float, str], None] | None = None, sbi: bool = True,
                 not_errors: str = ""):
        self.name, self._resolve_all = name, resolve_all
        self.container, self.handler, self.has_sbi = container, handler, sbi
        self._kw = {"container": container, "handler": handler, "sbi": sbi, "not_errors": not_errors}
        self.sources: dict[str, Source] = {}
        self._merged: dict | None = None
        self._resolved = False

    def poll(self) -> None:
        pods = self._resolve_all() or []
        self._resolved = True
        for p in pods:
            if p not in self.sources:
                self.sources[p] = Source(self.name, (lambda p=p: p), **self._kw)
        for p in [p for p in self.sources if p not in pods]:
            del self.sources[p]                       # a replica that is gone takes its state with it
        for s in self.sources.values():
            s.poll()
        self._merged = None

    def _one(self) -> Source | None:
        return next(iter(self.sources.values())) if len(self.sources) == 1 else None

    @property
    def error(self) -> str:
        if not self.sources:
            return f"no pod for {self.name}" if self._resolved else ""
        if self._one():
            return self._one().error
        errs = [f"{p}: {s.error}" for p, s in self.sources.items() if s.error]
        return "; ".join(errs) if len(errs) == len(self.sources) else ""

    @property
    def state(self) -> dict:
        if self._one():
            return self._one().state
        if self._merged is None:
            m: dict = {}
            for s in self.sources.values():
                if not s.error:
                    m = _merge(m, s.state)
            self._merged = m
        return self._merged

    @property
    def errors(self):
        return sorted((x for s in self.sources.values() for x in s.errors), key=lambda x: x[0])

    @property
    def sbi(self):
        return sorted((x for s in self.sources.values() for x in s.sbi), key=lambda x: x[0])

    @property
    def first_rt(self):
        rts = [s.first_rt for s in self.sources.values() if s.first_rt]
        return min(rts) if rts else None

    @property
    def last_rt(self) -> str:
        return max((s.last_rt for s in self.sources.values()), default="")

    @property
    def pod(self) -> str | None:
        return self._one().pod if self._one() else ",".join(s.pod or p for p, s in self.sources.items()) or None

    @property
    def patterns(self):
        return self._one().patterns if self._one() else None

    def facts(self, owner: str, window_s: int = WINDOW_S) -> list[dict]:
        if self._one():
            return self._one().facts(owner, window_s)
        if not self.sources:
            return [fact(f"log:{self.name}", None, owner, f"cannot read the log: {self.error or 'no pod'}",
                         source=f"{self.name} log", scope=f"{self.name} log, last {window_s // 60} min")]
        per = {p: {f["id"]: f for f in s.facts(owner, window_s)} for p, s in self.sources.items()}
        logs = [(p, fs[f"log:{self.name}"]) for p, fs in per.items() if f"log:{self.name}" in fs]
        st = [f["ok"] for _, f in logs]
        ok = False if False in st else (None if None in st else True)
        an = [dict(a, pod=p) for p, f in logs for a in f.get("anomalies") or []]
        out = [fact(f"log:{self.name}", ok, owner, " | ".join(f"[{p}] {f['evidence']}" for p, f in logs)[:1500],
                    source=f"{self.name} log of each of its {len(self.sources)} replicas (every line, as templates)",
                    scope=f"{self.name} logs ({len(self.sources)} pods)", confidence="low",
                    error_lines=[f"[{p}] {ln}" for p, f in logs for ln in f.get("error_lines") or []][-8:],
                    anomalies=an[:8], pods=list(self.sources), container=self.container or self.name,
                    **({"since": min(a["from"] for a in an if "from" in a)} if any("from" in a for a in an) else {}))]
        if self.has_sbi:
            now = time.time()
            reqs = [(st_, m, p_) for t, st_, m, p_ in self.sbi if now - t <= window_s]
            bad = [(st_, m, p_) for st_, m, p_ in reqs if st_ >= 500]
            rej = [(st_, m, p_) for st_, m, p_ in reqs if 400 <= st_ < 500]
            ev = (f"{len(reqs)} SBI request(s) across {len(self.sources)} replicas, {len(bad)} 5xx, {len(rej)} 4xx"
                  + (f"; 5xx: {bad[-3:]}" if bad else "") + (f"; 4xx: {rej[-3:]}" if rej else ""))
            out.append(fact(f"sbi:{self.name}", not bad, owner, ev, source=f"{self.name} SBI access logs",
                            scope=f"{self.name} logs, last {window_s // 60} min", confidence="medium",
                            na="" if reqs else "no SBI requests in the window", window_s=window_s))
        return out


def pod_of(nf: str) -> Callable[[], str | None]:
    return lambda: tools.pod_name(nf)


def pods_of(nf: str) -> Callable[[], list[str]]:
    return lambda: tools.pods_of(nf)


def pod_with(container: str, substr: str) -> Callable[[], str | None]:
    return lambda: tools.pod_with_container(container, substr)
