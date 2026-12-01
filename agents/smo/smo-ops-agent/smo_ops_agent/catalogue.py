# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The known issues: a cause the kubelet itself names, and the one fix that is safe for it. Everything else is unknown: the
model investigates and the operator is asked. A fix is added here only when it is harmless for the cause it answers, or when
the operator approved it and it was verified (learned.py).

Proposal classes:
  safe      removes only what holds nothing: dead pods (phase Failed: every container has terminated); never touches a Running or Pending pod.
            Dead pods are NOT a known fix: they go to the model to find why and how to recover; the cleanup is a last step the operator chooses
  guarded   deletes or restarts a live workload; only on a cause that was read, never on a workload with a data volume
            unless the operator says so
  manual    something a person must do (change a chart value, free a disk): the agent explains and cannot do it
  none      nothing to do now (the cause clears by itself, or nobody can fix it from here)
"""
from __future__ import annotations

import re

MISSING = re.compile(r"not ?found|manifest unknown|no such manifest|\b404\b|does not exist", re.I)
EMPTYDIR = re.compile(r'EmptyDir volume "([^"]+)" exceeds the limit "([^"]+)"', re.I)
NODE_PRESSURE = re.compile(r"low on resource: ([\w-]+)", re.I)


def dead_pods(finding: dict) -> dict:
    """What the rules know about dead pods: a hint for the model, and the cleanup the operator may choose when no model is available.
    A dead pod cannot be revived (Kubernetes recovers a workload by a NEW pod), so this is never applied on its own."""
    ns, name, kind = finding["namespace"], finding["workload"], finding["kind"]
    detail = " ".join(p["detail"] for p in finding["pods"])
    note = ""
    m = EMPTYDIR.search(detail)
    if m:
        note = (f"The pods were evicted because the emptyDir volume '{m.group(1)}' passed its limit ({m.group(2)}). A replacement pod will pass the limit "
                f"again; the limit is a chart value for a person to raise.")
    elif NODE_PRESSURE.search(detail):
        note = f"The node was low on {NODE_PRESSURE.search(detail).group(1)}: free it, or the pods will be evicted again."
    return {"action": "clear_failed_pods", "cls": "safe", "ask_first": True, "namespace": ns, "workload": name, "kind": kind,
            "label": f"remove {len(finding['pods'])} dead pod(s) of {name} in {ns} (cleanup only: it recovers nothing)",
            "why": "These pods are dead (phase Failed: every container in them has terminated and will not run again). Removing them only tidies the list; "
                   "the workload recovers by its replacement pod. Their reason and last log lines are saved to the audit log first.",
            "note": note, "hint": detail[:400]}


def known(finding: dict, events_text: str = "") -> dict | None:
    """-> a proposal for a known issue, or None (unknown). The proposal: {action, label, cls, why, note?}."""
    cause = finding["cause"]
    ns, name, kind = finding["namespace"], finding["workload"], finding["kind"]
    if cause == "crash-loop":                    # events_text carries the pod's previous log here (engine._classify)
        from . import keycloak
        return keycloak.proposal(finding, events_text)
    if cause == "image-pull":
        text = f"{finding['detail']} {events_text}"
        if MISSING.search(text):
            return {"action": "none", "cls": "none", "namespace": ns, "workload": name, "kind": kind,
                    "label": f"{name}: its image does not exist in the registry",
                    "why": "The image the chart names cannot be found in its registry (it was removed or the tag is wrong). No restart can fix it.",
                    "note": "A person must change the image reference in the chart values, or restore the image in the registry."}
        return {"action": "none", "cls": "none", "namespace": ns, "workload": name, "kind": kind,
                "label": f"{name}: its image cannot be pulled right now",
                "why": "The image could not be pulled (registry or network). Kubernetes retries by itself; the notice clears when it succeeds.",
                "note": ""}
    return None


# what the ops agent's typed actions are (the only things it can do), and what each needs
ACTIONS = {
    "clear_failed_pods": {"cls": "safe", "needs_logs": False},
    "delete_pod": {"cls": "guarded", "needs_logs": True},
    "restart_workload": {"cls": "guarded", "needs_logs": True},
    "set_emptydir_limit": {"cls": "guarded", "needs_logs": True},
    "clear_rapp_leftovers": {"cls": "guarded", "needs_logs": False},      # its footprint and the logs are REQUIRED reads instead
    "release_acm_instance": {"cls": "guarded", "needs_logs": False},
    # Keycloak lost its realms (Q139): the install's own keycloak-init Job made again, after the live evidence is read (keycloak.py)
    "restore_keycloak_realms": {"cls": "guarded", "needs_logs": True},
}
