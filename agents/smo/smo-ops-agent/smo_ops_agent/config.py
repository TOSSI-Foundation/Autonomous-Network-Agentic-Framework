# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Settings of the SMO ops agent: every one has a default and can be set in the environment (the systemd unit)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class Config:
    state_dir: Path = Path("/var/lib/tossi/smo-ops-agent")
    # the SMO deploy agent's state folder: its state.json says what it is doing, its `lock` file is held during a deploy
    deploy_dir: Path = Path("/var/lib/tossi/smo-agent")
    # only these namespaces are ever looked at or touched (the SMO's own; the operators and kube-system are not)
    namespaces: tuple = ("onap", "nonrtric", "smo")
    kubeconfig: str = ""            # empty: the deploy agent's (its state.json), else the environment's
    scan_s: int = 30                # between two looks at the pods
    grace_s: int = 600              # a known issue's notice stands this long for the operator; then the fix proceeds
    young_s: int = 300              # a pod that is not ready is only a problem after this long (start-up takes time)
    settle_s: int = 120             # after a fix the workload must stay ready this long to count as resolved
    cooldown_s: int = 900           # no second automatic fix of the same workload within this
    max_attempts: int = 2           # automatic fixes of one workload per hour; then a person is asked
    deploy_quiet_s: int = 300       # after a deploy job ends the ops agent waits this long before it acts
    rollout_wait_s: int = 120
    emptydir_max_mi: int = 4096     # the most the agent will raise an emptyDir limit to
    session_turns: int = 24         # a recovery (read, act, check, act again) may take more turns than a diagnosis
    use_logins: bool = False        # read the ONAP API users' Secrets for an authenticated GET (TOSSI_OPS_SMO_LOGINS=1)
    probe_fails: int = 3            # failed API probes in a row before it is a finding
    adopt: bool = False             # act on an SMO the deploy agent did not install (off: it only watches and says so)
    default_autonomy: str = "L1"
    # the model's own settings (the NMS AI model page is the fallback); see llm.py
    llm_turns: int = 10
    llm_wall_s: int = 600

    @classmethod
    def from_env(cls) -> "Config":
        e = os.environ
        c = cls()
        c.state_dir = Path(e.get("TOSSI_OPS_VAR", c.state_dir))
        c.deploy_dir = Path(e.get("TOSSI_SMO_VAR", c.deploy_dir))
        c.kubeconfig = e.get("TOSSI_OPS_KUBECONFIG", c.kubeconfig)
        c.scan_s = _int("TOSSI_OPS_SCAN_S", c.scan_s)
        c.grace_s = _int("TOSSI_OPS_GRACE_S", c.grace_s)
        c.young_s = _int("TOSSI_OPS_YOUNG_S", c.young_s)
        c.settle_s = _int("TOSSI_OPS_SETTLE_S", c.settle_s)
        c.cooldown_s = _int("TOSSI_OPS_COOLDOWN_S", c.cooldown_s)
        c.max_attempts = _int("TOSSI_OPS_MAX_ATTEMPTS", c.max_attempts)
        c.deploy_quiet_s = _int("TOSSI_OPS_DEPLOY_QUIET_S", c.deploy_quiet_s)
        c.rollout_wait_s = _int("TOSSI_OPS_ROLLOUT_S", c.rollout_wait_s)
        c.adopt = e.get("TOSSI_OPS_ADOPT", "") == "1"
        c.use_logins = e.get("TOSSI_OPS_SMO_LOGINS", "") == "1"
        c.probe_fails = _int("TOSSI_OPS_PROBE_FAILS", c.probe_fails)
        a = e.get("TOSSI_OPS_AUTONOMY", c.default_autonomy)
        c.default_autonomy = a if a in ("L0", "L1", "L2", "L3") else "L1"
        return c
