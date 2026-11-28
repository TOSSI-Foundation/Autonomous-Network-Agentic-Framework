"""Agents started / stopped / restarted from the NMS, through the deploy agent: only the agents' Deployments and the
tossi-* services, never the deploy agent's own stop (operator 2026-11-28)."""
import json
from deploy_agent import agent_control as ac

DEPLOYS = {"items": [
    {"kind": "Deployment", "metadata": {"name": "master-agent"}, "spec": {"replicas": 1, "template": {"spec": {"containers": [{"image": "x/tossi-anaf-agents:1"}]}}}, "status": {"readyReplicas": 1}},
    {"kind": "Deployment", "metadata": {"name": "cu-agent"}, "spec": {"replicas": 1}, "status": {}},
    {"kind": "Pod", "metadata": {"name": "cu-agent-5f8-abc"}, "status": {"phase": "Running", "containerStatuses": [{"state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}},
]}
UNITS = "tossi-deploy.service loaded active running X\ntossi-smo-deploy.service loaded failed failed Y\n"


def fake(calls):
    def run(argv, timeout=30):
        calls.append(argv)
        if "get" in argv:
            return 0, json.dumps(DEPLOYS)
        if argv[:2] == ["systemctl", "list-units"]:
            return 0, UNITS
        return 0, "done"
    return run


def test_listing_says_why(monkeypatch):
    monkeypatch.setattr(ac, "_run", fake([]))
    out = ac.listing()
    cu = next(a for a in out["agents"] if a["name"] == "cu-agent")
    assert cu["state"] == "starting" and cu["why"] == "CrashLoopBackOff"
    assert [s["name"] for s in out["services"]] == ["tossi-deploy.service", "tossi-smo-deploy.service"]


def test_actions(monkeypatch):
    calls = []
    monkeypatch.setattr(ac, "_run", fake(calls))
    assert ac.act("cu-agent", "stop")[0] == 200 and calls[-1][-1] == "--replicas=0"
    assert ac.act("master-agent", "restart")[0] == 200 and "rollout" in calls[-1]
    assert ac.act("tossi-smo-deploy.service", "start")[0] == 200 and calls[-1] == ["systemctl", "start", "tossi-smo-deploy.service"]


def test_refusals(monkeypatch):
    monkeypatch.setattr(ac, "_run", fake([]))
    assert ac.act("tossi-deploy.service", "stop")[0] == 400
    assert ac.act("kube-apiserver", "stop")[0] == 404
    assert ac.act("cu-agent", "delete")[0] == 400


def test_start_of_what_runs_changes_nothing(monkeypatch):
    """idempotent (2026-11-28): a running agent is never scaled (2 replicas stay 2), a running service never restarted"""
    calls = []
    monkeypatch.setattr(ac, "_run", fake(calls))
    code, out = ac.act("master-agent", "start")
    assert code == 200 and out["changed"] is False and not any("scale" in c for c in calls)
    code, out = ac.act("tossi-deploy.service", "start")
    assert code == 200 and out["changed"] is False and not any(c[:2] == ["systemctl", "start"] for c in calls)
    assert ac.act("tossi-smo-deploy.service", "start")[0] == 200 and calls[-1] == ["systemctl", "start", "tossi-smo-deploy.service"]
