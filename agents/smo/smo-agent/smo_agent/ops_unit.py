# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SMO ops agent follows the SMO (operator 2026-11-28: "each stack its own agents ... when I run its stack its agents
come"): ./tossi install only lays it down (its unit, not started); this deploy agent starts it when its SMO is up on this
host's cluster, points it at that cluster, and stops it when the SMO is gone. Only its systemd unit is touched."""
from __future__ import annotations

import subprocess
from pathlib import Path

UNITS = Path("/etc/systemd/system")
DROPINS = Path("/run/systemd/system")        # runtime: gone at reboot, when the deploy agent says it again


def _run(argv: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def follow(unit: str, on: bool, kubeconfig: str = "", run=_run, units: Path = UNITS, dropins: Path = DROPINS,
           what: str = "SMO") -> str:
    """Start (on) or stop an ops agent's unit. -> what was done, in words ("" when nothing was needed, or not installed)."""
    if not unit or not (units / f"{unit}.service").exists():
        return ""
    active = run(["systemctl", "is-active", "--quiet", unit])[0] == 0
    if not on:
        if not active:
            return ""
        rc, out = run(["systemctl", "stop", unit])
        return f"the {what} ops agent stopped (no {what} here)" if rc == 0 else f"the {what} ops agent did not stop: {out[:200]}"
    d = dropins / f"{unit}.service.d"
    conf = d / "stack.conf"
    want = "[Service]\n" + (f"Environment=KUBECONFIG={kubeconfig}\n" if kubeconfig else "")
    changed = not conf.exists() or conf.read_text() != want
    if changed:
        d.mkdir(parents=True, exist_ok=True)
        conf.write_text(want)
        run(["systemctl", "daemon-reload"])
    if active and not changed:
        return ""
    rc, out = run(["systemctl", "restart" if active else "start", unit])
    return (f"the {what} ops agent " + ("restarted" if active else "started") + f" for this {what}") if rc == 0 else \
        f"the {what} ops agent did not start: {out[:200]}"
