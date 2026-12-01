# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The three things the ops agent can change, and every guard in front of them. No source of a proposal (the catalogue, a
learned fix, the model) gets round these: they are checked here, against the live cluster, at the moment of the change.

  clear_failed_pods   delete the dead pods (phase Failed only) of one workload; a Running or Pending pod is never touched
  delete_pod          delete one live pod that a controller will recreate
  restart_workload    rollout restart of one Deployment or StatefulSet, then wait for it
  set_emptydir_limit  raise (never lower) the sizeLimit of one emptyDir volume of a Deployment or StatefulSet, up to emptydir_max_mi;
                      the pods roll. A pod evicted for passing that limit is otherwise evicted again. Helm will put the chart's own
                      value back at its next upgrade: the result says so, and the chart value is for a person to change.

Never: helm uninstall, any PVC / PV / namespace / Secret / ConfigMap, anything outside the three SMO namespaces, a DaemonSet,
a Job, a pod nobody recreates, a pod that mounts a data volume (unless the operator approved that very action).
"""
from __future__ import annotations

import time

from . import perceive
from .catalogue import ACTIONS
from .config import Config
from .kube import Kube, KubeError

MAX_CLEAR = 30


class Refused(Exception):
    """A guard said no. The words are for the operator."""


def to_mi(size) -> float | None:
    """'500Mi' / '1Gi' / '2G' -> mebibytes, or None if it is not a size."""
    import re
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|K|M|G|T)?", str(size or "").strip())
    if not m:
        return None
    mult = {"Ki": 1 / 1024, "Mi": 1, "Gi": 1024, "Ti": 1024 * 1024, "K": 1000 / 1048576, "M": 1e6 / 1048576, "G": 1e9 / 1048576, "T": 1e12 / 1048576, None: 1 / 1048576}
    return float(m.group(1)) * mult[m.group(2)]


def _recent(history: list[dict], key: str, window_s: int, now: float) -> list[dict]:
    return [h for h in history if h.get("key") == key and now - h.get("at", 0) < window_s]


def check_rate(cfg: Config, history: list[dict], key: str, now: float) -> None:
    mine = _recent(history, key, 3600, now)
    if len(mine) >= cfg.max_attempts:
        raise Refused(f"{len(mine)} automatic fixes of this workload in the last hour did not hold: a person decides now")
    if mine and now - mine[-1]["at"] < cfg.cooldown_s:
        raise Refused(f"the last fix of this workload was {int(now - mine[-1]['at'])} s ago; waiting {cfg.cooldown_s} s between fixes")


def ready_now(cfg: Config, kube: Kube, ns: str, kind: str, name: str, exclude: str = "", sleep=time.sleep) -> str:
    """After a change: wait (up to rollout_wait_s) for a ready pod of the workload, and say what is there. This is the verdict the
    model reads, as the dashboard's restart tool says CONVERGED or not."""
    ready, total = 0, 0
    for _ in range(max(1, cfg.rollout_wait_s // 3)):
        pods = [p for p in kube.pods() if p["metadata"]["namespace"] == ns and perceive.owner(p) == (kind, name) and p["metadata"]["name"] != exclude
                and (p.get("status") or {}).get("phase") != "Failed" and not p["metadata"].get("deletionTimestamp")]   # not the ones on their way out
        total = len(pods)
        ready = sum(1 for p in pods if perceive.classify(p, time.time(), cfg.young_s)["state"] == "ok")
        if ready:
            break
        sleep(3)
    return (f"VERDICT: {ready} of {total} pod(s) of {kind} {name} are running and ready." if ready
            else f"VERDICT: NOT recovered: none of the {total} pod(s) of {kind} {name} is ready after {cfg.rollout_wait_s} s.")


def execute(cfg: Config, kube: Kube, proposal: dict, *, operator_approved: bool, logs_read: bool, history: list[dict],
            key: str, now: float | None = None, keep=None, sleep=time.sleep) -> dict:
    """Run one typed action. -> {ok, did, detail}. Raises Refused for a guard, KubeError for a kubectl failure."""
    now = time.time() if now is None else now
    action = proposal.get("action")
    if action not in ACTIONS:
        raise Refused(f"'{action}' is not an action the ops agent has")
    ns, name, kind = proposal.get("namespace", ""), proposal.get("workload", ""), proposal.get("kind", "")
    if ns not in cfg.namespaces:
        raise Refused(f"namespace '{ns}' is not one of the SMO's ({', '.join(cfg.namespaces)})")
    if ACTIONS[action]["needs_logs"] and not logs_read:
        raise Refused("the logs of the pod were not read first: a restart is never applied to a cause nobody read")
    if action != "clear_failed_pods":
        check_rate(cfg, history, key, now)
    if action in ("clear_rapp_leftovers", "release_acm_instance"):
        return _rapp_change(cfg, kube, proposal, sleep)
    if action == "restore_keycloak_realms":
        from . import keycloak
        try:
            return keycloak.restore(cfg, kube, proposal, sleep=sleep)
        except ValueError as e:
            raise Refused(str(e)) from None
    pods = [p for p in kube.pods() if (p.get("metadata") or {}).get("namespace") == ns and perceive.owner(p) == (kind, name)]
    if not pods:
        raise Refused(f"no pod of {kind} {name} exists in {ns} any more")

    if action == "clear_failed_pods":
        dead = [p for p in pods if (p.get("status") or {}).get("phase") == "Failed"]
        if not dead:
            return {"ok": True, "did": "nothing", "detail": "no dead pod is left: it cleared on its own"}
        if kind not in ("deployment", "statefulset") and not operator_approved:
            raise Refused(f"{name} is a {kind}: nothing recreates it, and somebody may have made it by hand; the operator must approve removing it")
        serving = any(perceive.classify(p, now, cfg.young_s)["state"] == "ok" for p in pods)
        if not serving and not operator_approved:
            raise Refused(f"no pod of {name} is serving: the dead pods are the only trace of what went wrong, so the operator must approve removing them")
        gone = []
        for p in dead[:MAX_CLEAR]:
            n = p["metadata"]["name"]
            if keep:
                keep(p)                    # what the pod says about its end is saved before it goes
            kube.delete_pod(ns, n)
            gone.append(n)
        return {"ok": True, "did": f"removed {len(gone)} dead pod(s)", "detail": ", ".join(gone), "pods": gone}

    if kind not in ("deployment", "statefulset"):
        raise Refused(f"a {kind} is not restarted by the ops agent (only a Deployment or a StatefulSet)")
    data = any(perceive.uses_volume_claim(p) for p in pods)
    if data and not operator_approved:
        raise Refused(f"{name} mounts a data volume: it is never restarted unless the operator approves exactly that")
    if action == "delete_pod":
        pod = proposal.get("pod", "")
        target = next((p for p in pods if p["metadata"]["name"] == pod), None)
        if not target:
            raise Refused(f"pod {pod} is not a pod of {name}")
        if (target.get("status") or {}).get("phase") in ("Succeeded",):
            raise Refused("that pod has finished: there is nothing to delete")
        kube.delete_pod(ns, pod)
        return {"ok": True, "did": f"deleted pod {pod}", "detail": ready_now(cfg, kube, ns, kind, name, exclude=pod, sleep=sleep)}
    if action == "set_emptydir_limit":
        vol, new = str(proposal.get("volume", "")), str(proposal.get("size", ""))
        new_mi = to_mi(new)
        if new_mi is None or new_mi > cfg.emptydir_max_mi:
            raise Refused(f"'{new}' is not a size between the current limit and {cfg.emptydir_max_mi}Mi")
        spec_vols = ((kube.workload(ns, kind, name).get("spec") or {}).get("template") or {}).get("spec", {}).get("volumes") or []
        cur = next((v for v in spec_vols if v.get("name") == vol and "emptyDir" in v), None)
        if cur is None:
            raise Refused(f"{name} has no emptyDir volume '{vol}'")
        old = (cur["emptyDir"] or {}).get("sizeLimit")
        old_mi = to_mi(old) if old else None
        if old_mi is not None and new_mi <= old_mi:
            raise Refused(f"the limit is {old} already; the agent only raises it")
        out = kube.set_emptydir_limit(ns, kind, name, vol, new)
        return {"ok": True, "did": f"raised the emptyDir '{vol}' limit of {kind} {name} from {old or 'none'} to {new}",
                "detail": out + " " + ready_now(cfg, kube, ns, kind, name, sleep=sleep) + " Helm sets the chart's own value again at its next upgrade: the chart value must be changed by a person for this to last.",
                "undo": {"action": "set_emptydir_limit", "namespace": ns, "kind": kind, "workload": name, "volume": vol, "was": old, "now": new}}
    out = kube.restart(ns, kind, name)
    return {"ok": True, "did": f"restarted {kind} {name}", "detail": out + " " + ready_now(cfg, kube, ns, kind, name, sleep=sleep)}


def _rapp_change(cfg: Config, kube: Kube, proposal: dict, sleep) -> dict:
    from . import rapps as R
    r = R.Rapps(kube, cfg)
    try:
        if proposal["action"] == "release_acm_instance":
            iid = str(proposal.get("instance_id", ""))
            row = next((x for x in r.acm_rows() if x["instanceId"] == iid), None)
            if not row:
                return {"ok": True, "did": "nothing", "detail": f"ACM instance {iid} is already gone"}
            owners = [n for n in (str(x.get("name")) for x in r.rapps()) if iid in {a["instanceId"] for a in r.footprint(n)["acm"]}]
            if owners:
                raise Refused(f"ACM instance {iid[:8]} belongs to rApp {owners[0]}: clear it through that rApp's footprint, never on its own")
            ok, why = r.release_row(row, sleep)
            return {"ok": ok, "did": f"{'removed' if ok else 'did NOT remove'} ACM instance {row['name']}", "detail": "VERDICT: " + why}
        app = proposal["workload"]
        fp = r.footprint(app)
        if fp["verdict"]["state"] in ("clean", "in-use"):
            return {"ok": True, "did": "nothing", "detail": f"VERDICT: the footprint of {app} is {fp['verdict']['state']}: {' '.join(fp['verdict']['advice'])}"}
        if fp["running"] and proposal.get("sme"):
            raise Refused(f"{app} is running: its SME registrations are never removed while it runs")
        done = []
        if proposal.get("acm", True):
            go, keep = R.plan(fp)
            for row in go:
                ok, why = r.release_row(row, sleep)
                done.append(f"ACM {row['name']} ({row['deployState']}): {why if ok else 'NOT removed: ' + why}")
            done += [f"ACM {row['name']}: kept, {why}" for row, why in keep]
        if proposal.get("sme"):
            gone = r.clear_sme(fp)
            done.append(f"removed {', '.join(gone)}" if gone else "no SME registration of it was left")
        after = r.footprint(app)["verdict"]
        return {"ok": True, "did": f"cleared leftovers of rApp {app}", "detail": " | ".join(done) + f" VERDICT: its footprint is now {after['state']}: {' '.join(after['advice'])}"}
    except PermissionError as e:
        raise Refused(str(e)) from e


def revert(cfg: Config, kube: Kube, applied: dict) -> dict:
    """Undo a change that can be undone: today the emptyDir limit (back to what it was, or no limit). A restart or a deleted pod
    cannot be undone (there is nothing to put back), and the dead pods' records are in the audit log."""
    u = (applied or {}).get("undo")
    if not u or u.get("action") != "set_emptydir_limit":
        raise Refused("this change cannot be undone (a restart or a removed pod leaves nothing to put back)")
    ns, kind, name, vol = u["namespace"], u["kind"], u["workload"], u["volume"]
    if ns not in cfg.namespaces:
        raise Refused(f"namespace '{ns}' is not one of the SMO's")
    spec_vols = ((kube.workload(ns, kind, name).get("spec") or {}).get("template") or {}).get("spec", {}).get("volumes") or []
    cur = next((v for v in spec_vols if v.get("name") == vol and "emptyDir" in v), None)
    if cur is None:
        raise Refused(f"{name} has no emptyDir volume '{vol}' any more")
    if (cur["emptyDir"] or {}).get("sizeLimit") != u["now"]:
        raise Refused(f"the limit is {(cur['emptyDir'] or {}).get('sizeLimit')} now, not the {u['now']} the agent set: somebody changed it since, so it is left alone")
    out = kube.set_emptydir_limit(ns, kind, name, vol, u["was"])
    return {"ok": True, "did": f"put the emptyDir '{vol}' limit of {kind} {name} back to {u['was'] or 'no limit'}", "detail": out}


def verify(findings: dict, inc: dict) -> tuple[bool, str]:
    """After a fix: does the finding still exist, and is the workload ready? -> (resolved, words)."""
    for f in findings["findings"]:
        if f["key"] == inc["key"]:
            return False, f"still there: {f['detail'] or f['cause']}"
    return True, "the cause is gone and the workload has no pod in that state"
