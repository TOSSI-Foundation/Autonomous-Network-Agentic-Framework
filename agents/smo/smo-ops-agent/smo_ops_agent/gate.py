# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""How the ops agent keeps out of the deploy agent's way.

The deploy agent (smo-agent) owns the install: during the FIRST deployment it heals by itself (clean-up and install again,
`max_cycles` times) and a person may be choosing "keep" or "reinstall". Anything the ops agent did meanwhile would fight it
(it would repair pods the clean-up is about to remove, or touch a namespace being deleted). So the ops agent acts only when
ALL of these hold, read from the deploy agent's own files:

  - no deploy, reinstall or stop job runs: the deploy agent holds an exclusive flock on <deploy_dir>/lock for the whole job
  - state.json says the SMO was installed by the deploy agent (`installed`), unless adopting was switched on
  - the phase is healthy, degraded or partial-and-accepted, never idle, deploying or an unsettled failing
  - the first deployment is settled: it was healthy once (`healthy_once`) or a person kept it as it is (`accepted`)
  - no job ended in the last `deploy_quiet_s` (the deploy agent's own watcher needs a few looks to settle)

Every change the ops agent makes is made while it holds the same flock, so a deploy asked for at that moment is refused with
"another deploy is running" and the other way round: the two can never run at once.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import time
from dataclasses import dataclass
from pathlib import Path

from .config import Config


class Held(Exception):
    """The deploy agent is working (or the SMO is not in a state the ops agent may change)."""


@dataclass
class Gate:
    may_act: bool
    why: str            # in words, for the dashboard
    phase: str = ""
    kubeconfig: str = ""
    quiet: bool = False     # the deploy agent is at work or the first deploy is unsettled: no incident is opened, nothing is said

    def view(self) -> dict:
        return {"may_act": self.may_act, "why": self.why, "deploy_phase": self.phase, "quiet": self.quiet}


def _state(cfg: Config) -> dict | None:
    try:
        return json.loads((cfg.deploy_dir / "state.json").read_text())
    except (OSError, ValueError):
        return None


def kubeconfig_of(cfg: Config) -> str:
    """The cluster the deploy agent works on: its own kubeconfig when it made the cluster."""
    if cfg.kubeconfig:
        return cfg.kubeconfig
    return str((_state(cfg) or {}).get("kubeconfig") or "")


def _job_running(cfg: Config) -> bool:
    p = cfg.deploy_dir / "lock"
    try:
        f = open(p, "a+")
    except OSError:
        return False
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(f, fcntl.LOCK_UN)
        return False
    except OSError:
        return True
    finally:
        f.close()


def _last_job_end(cfg: Config) -> float:
    last = 0.0
    for f in (cfg.deploy_dir / "jobs").glob("*/job.json"):
        try:
            end = json.loads(f.read_text()).get("ended")
        except (OSError, ValueError):
            continue
        if isinstance(end, (int, float)):
            last = max(last, float(end))
    return last


def check(cfg: Config, now: float | None = None, locked: bool = False) -> Gate:
    """`locked`: the caller already holds the deploy lock (so a held lock is not the deploy agent's)."""
    now = time.time() if now is None else now
    st = _state(cfg)
    kc = kubeconfig_of(cfg)
    if st is None:
        if cfg.adopt:
            return Gate(True, "adopted: no deploy agent state here", "", kc)
        return Gate(False, "the deploy agent has not installed an SMO here, so the ops agent only watches", "", kc)
    phase = str(st.get("phase", "idle"))
    if (not locked and _job_running(cfg)) or phase == "deploying":
        return Gate(False, "the deploy agent is deploying, reinstalling or removing the SMO: the ops agent waits until it has finished", phase, kc, True)
    if not st.get("installed") and not cfg.adopt:
        return Gate(False, "this SMO was not installed by the deploy agent, so the ops agent only watches it", phase, kc)
    if phase == "idle":
        return Gate(False, "no SMO is deployed", phase, kc, True)
    if not (st.get("healthy_once") or st.get("accepted")):
        return Gate(False, "the first deployment has not settled (the SMO was never fully up and nobody kept it as it is): "
                           "the deploy agent and the operator decide that, the ops agent waits", phase, kc, True)
    if phase not in ("healthy", "degraded", "partial", "failing"):
        return Gate(False, f"the deploy agent is in phase '{phase}'", phase, kc)
    ended = _last_job_end(cfg)
    if ended and now - ended < cfg.deploy_quiet_s:
        return Gate(False, f"a deploy job ended {int(now - ended)} s ago: waiting {cfg.deploy_quiet_s} s for the SMO to settle", phase, kc, True)
    return Gate(True, "the deploy agent is idle and the SMO has been up before", phase, kc)


@contextlib.contextmanager
def deploy_lock(cfg: Config):
    """Held while the ops agent changes anything. Raises Held if the deploy agent has the lock, or the state no longer allows."""
    p = cfg.deploy_dir / "lock"
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        f = open(p, "a+")
    except OSError as e:
        raise Held(f"the deploy agent's lock cannot be opened ({e})") from e
    try:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Held("the deploy agent is working") from None
        g = check(cfg, locked=True)   # read again under the lock: a deploy may have started since the last look
        if not g.may_act:
            raise Held(g.why)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(f, fcntl.LOCK_UN)
        f.close()
