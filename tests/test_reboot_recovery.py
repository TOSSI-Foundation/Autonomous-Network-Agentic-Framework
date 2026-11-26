# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A server restart is brought back by TossiANAF alone, fast, and shown on the console while it happens (operator 2026-10-21:
"tossi-anaf should fix this completely, nothing manual, and latency is a factor"; "my dashboard should show these things
when it's doing this").

Live 2026-10-21 (three rebooted): rke2 stuck 'activating' 7 min ("no current running pod found" while its API server
answered ready — the boot-time clock step), the DU in crash back-off for a DNS failure that was long gone, every NIC
reported 'does not exist' while the server was down, the unreachable server escalated "needs you" after 80 s, and the
idle-UE hold kept 'served' true so every incident was hidden as 'degraded while the service works'.
"""
from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import known_good_restore as kgr  # noqa: E402
from TossiANAF_core import service_truth  # noqa: E402

BOOT, NOW = 1_000_000.0, 1_000_400.0
class Host:
    def __init__(self, cluster="active", for_s=300, not_synced=0, api="ok", up=True):
        self.cluster, self.for_s, self.not_synced, self.api, self.up, self.cmds = cluster, for_s, not_synced, api, up, []

    def __call__(self, cmd):
        self.cmds.append(cmd)
        if "@@CL" not in cmd:
            return ""
        if not self.up:
            return "[stderr] ssh: connect to host 192.168.1.113 port 22: Connection refused"
        # the host's clock reads right (time.time()); how long in its state is on the monotonic clock (uptime 400 s)
        out = (f"@@CLK {time.time():.3f} {NOW - BOOT} -\n@@BOOT {int(BOOT)} {int(NOW)}\n@@CL rke2-server enabled "
               f"{self.cluster} StateChangeTimestampMonotonic={int((NOW - BOOT - self.for_s) * 1e6)} NRestarts=0 "
               f"ActiveEnterTimestampMonotonic={150000000 if self.cluster == 'active' else 0} \n")
        if self.cluster == "activating":
            out += f"@@CLX rke2-server {self.not_synced} {self.api}\n"
        else:
            out += "@@U rke2-server.service active 150000000\n"                     # active 150 s after boot
        out += ("@@U tossi-anaf-vfs-enp175s0f1.service active 30000000\n@@U tossi-anaf-ptp4l-enp175s0f1.service active 52000000\n"
                "@@U tossi-anaf-phc2sys-enp175s0f1.service active 61000000\n@@NIC core up 1500 192.168.250.1/24,\n"
                "@@PTP ptp4l ./ptp4l -i enp175s0f1\n@@PTP phc2sys ./phc2sys -w -s enp175s0f1\n")
        return out


# what the dependency survey reports once the boot units brought them back (tests/test_stackdeps.py derives them)
DEPS = [{"kind": "vfs", "key": "enp175s0f1", "ok": True, "evidence": "2 VFs as recorded", "dep": {"kind": "vfs"},
         "unit": "tossi-anaf-vfs-enp175s0f1.service"},
        {"kind": "timing", "key": "ptp4l-enp175s0f1", "ok": True, "evidence": "ptp4l runs, locked",
         "dep": {"kind": "timing", "daemon": "ptp4l", "iface": "enp175s0f1"}, "unit": "tossi-anaf-ptp4l-enp175s0f1.service"},
        {"kind": "timing", "key": "phc2sys-enp175s0f1", "ok": True, "evidence": "phc2sys runs, locked",
         "dep": {"kind": "timing", "daemon": "phc2sys", "iface": "enp175s0f1"}, "unit": "tossi-anaf-phc2sys-enp175s0f1.service"},
        {"kind": "nic", "key": "core", "ok": True, "evidence": "core up", "dep": {"kind": "nic"}}]


def _drift(h, pods=None):
    return {f"{d['kind']}:{d['key']}": d for d in kgr.drift(h, pods, deps=lambda: DEPS)}


def test_an_unreachable_server_is_never_reported_as_drifted():
    assert kgr.drift(Host(up=False), deps=lambda: DEPS) == []


def test_rke2_stuck_on_its_static_pod_check_is_restarted_after_a_minute_not_four():
    stuck = _drift(Host("activating", 75, not_synced=3, api="ok"))["cluster:rke2-server"]
    assert not stuck["ok"] and stuck["restart"] and "no current running pod found" in stuck["evidence"]
    assert _drift(Host("activating", 75, not_synced=0, api="ok"))["cluster:rke2-server"]["ok"]      # normal start
    assert _drift(Host("activating", 75, not_synced=3, api=""))["cluster:rke2-server"]["ok"]        # API not up yet
    assert not _drift(Host("activating", 250))["cluster:rke2-server"]["ok"]                           # any cluster


def _pod(name, waiting=None, last=None, ready=False, ready_at=None):
    return {"ns": "ocudu", "name": name, "phase": "Running", "ready": ready, "ready_at": ready_at, "waiting": waiting,
            "restarts": 4, "last_finished": last}


def test_a_pod_that_crashed_before_kubernetes_was_ready_is_restarted_out_of_its_back_off(monkeypatch):
    monkeypatch.setattr(kgr.time, "sleep", lambda s: None)
    ready = BOOT + 150
    pods = lambda: [_pod("ocudu-du-1", "CrashLoopBackOff", ready - 40), _pod("ocudu-cu-1", ready=True,     # noqa: E731
                                                                             ready_at=ready + 20),
                    _pod("ocudu-x-1", "CrashLoopBackOff", ready + 120)]        # crashed with the cluster up: its own
    d = _drift(Host(), pods)
    assert set(k for k in d if k.startswith("pod:")) == {"pod:ocudu/ocudu-du-1"}
    h = Host()
    ok, msg = kgr.restore(h, lambda items, dry: (True, [], []), pods=pods, deps=lambda: DEPS)
    assert "restarted pod ocudu/ocudu-du-1" in msg
    assert any("-n ocudu delete pod ocudu-du-1 --wait=false" in c for c in h.cmds)


def test_the_restart_is_laid_out_as_steps_with_their_times_after_boot():
    kgr._ACTED.clear()
    pods = lambda: [_pod("ocudu-du-1", ready=True, ready_at=BOOT + 210)]        # noqa: E731
    kgr.drift(Host(), pods, deps=lambda: DEPS)
    rv = kgr.recovery({"serving": True, "evidence": "UE 7488 data both ways", "since": BOOT + 260})
    by = {s["key"]: s for s in rv["steps"]}
    assert by["vfs:enp175s0f1"]["after_boot_s"] == 30 and "boot unit tossi-anaf-vfs-enp175s0f1" in by["vfs:enp175s0f1"]["how"]
    assert by["timing:ptp4l-enp175s0f1"]["after_boot_s"] == 52 and by["timing:phc2sys-enp175s0f1"]["after_boot_s"] == 61
    assert by["timing:ptp4l-enp175s0f1"]["title"] == "PTP locked (ptp4l on enp175s0f1)"
    assert [s["key"] for s in rv["steps"]][:4] == ["boot", "vfs:enp175s0f1", "timing:ptp4l-enp175s0f1",
                                                   "timing:phc2sys-enp175s0f1"]
    assert by["cluster"]["after_boot_s"] == 150 and "after the PTP lock" in by["cluster"]["how"]
    assert by["pods"]["after_boot_s"] == 210 and by["service"]["after_boot_s"] == 260
    assert rv["done"] and rv["done_at"] == BOOT + 260
    # it served just before the restart: the recovery waits until a UE's data crosses again
    rv = kgr.recovery({"serving": False, "evidence": "no registered UE", "last_served": BOOT - 120})
    assert not rv["done"] and by["service"]["key"] == "service"
    assert [s for s in rv["steps"] if not s["ok"]][0]["waiting"] == "no registered UE"
    # no UE had data before the restart (live 2026-10-31): nothing to bring back — the stack being back is the end
    rv = kgr.recovery({"serving": False, "evidence": "no registered UE", "last_served": BOOT - 3 * 3600})
    svc = next(s for s in rv["steps"] if s["key"] == "service")
    assert rv["done"] and svc["title"] == "No service to bring back" and "before the restart" in svc["how"]


def test_the_idle_ue_hold_ends_when_a_server_is_down_or_still_recovering():
    service_truth._DATA_SEEN.clear()
    base = [{"id": "ue:7488", "status": "ok"}, {"id": "pdu:7488", "status": "ok"},
            {"id": "hop:uplink-on-wire", "status": "ok"}, {"id": "hop:downlink-to-gnb", "status": "ok"}]
    assert service_truth.serving(base, now=100)[0]
    idle = base[:2]
    assert service_truth.serving(idle, now=200)[0]                              # idle within the hold: served
    down = idle + [{"id": "server:192-168-1-113", "status": None, "down_since": 150}]
    ok, why = service_truth.serving(down, now=210)
    assert not ok and "192-168-1-113 is down" in why
    assert not service_truth.serving(idle, now=220)[0]                           # the hold does not come back by itself
    rec = idle + [{"id": "recovery:192-168-1-113", "status": "ok", "recovery": {"done": False}}]
    assert not service_truth.serving(rec, now=230)[0]


def test_the_master_shows_one_restart_incident_from_down_to_service_back(tmp_path, monkeypatch):
    monkeypatch.setenv("TOSSIANAF_STATE_DIR", str(tmp_path))
    from master_agent import incidents
    monkeypatch.setattr(incidents, "_path", lambda: str(tmp_path / "incidents.json"))
    incidents._STATE.clear()
    incidents._STATE.update({"incidents": {}, "leases": {}, "settle": {}, "lease": None, "last_change": 0.0, "seq": 0})
    monkeypatch.setattr(incidents, "_load", lambda: None)
    monkeypatch.setattr(incidents, "_save", lambda: None)
    n = "192-168-1-113"
    incidents._recovery_pass({f"server:{n}": {"id": f"server:{n}", "status": None, "down_since": BOOT - 30}})
    inc = incidents._STATE["incidents"][f"recovery:{n}"]
    assert inc["status"] == "open" and "waiting for it to come back" in inc["events"][0]["detail"]
    steps = [{"key": "boot", "title": "Server booted", "ok": True, "at": BOOT, "after_boot_s": 0, "how": "the host started"},
             {"key": "cluster", "title": "Kubernetes ready", "ok": True, "at": BOOT + 150, "after_boot_s": 150,
              "how": "restarted by TossiANAF at 00:00:00 — systemctl restart --no-block rke2-server.service"},
             {"key": "service", "title": "Service delivered (UE data both ways)", "ok": False, "at": None,
              "waiting": "no registered UE"}]
    rf = {"id": f"recovery:{n}", "status": "ok", "agent": f"infra-agent-{n}",
          "recovery": {"booted_at": BOOT, "steps": steps, "done": False}}
    incidents._recovery_pass({f"server:{n}": {"status": "ok"}, f"recovery:{n}": rf})
    row = [r for r in incidents.problems({}) if r["root"] == f"recovery:{n}"][0]
    assert row["status"] == "fixing" and not row["noise"] and "2/3 back; waiting: Service delivered" in row["problem"]
    assert row["steps"]["fixed"]["action"] == "restore-known-good"
    assert [t["title"] for t in row["timeline"]] == ["Server down", "Server booted", "Kubernetes ready"]
    steps[2].update(ok=True, at=BOOT + 260, after_boot_s=260, how="UE 7488 data both ways")
    rf["recovery"].update(done=True, done_at=BOOT + 260)
    incidents._recovery_pass({f"server:{n}": {"status": "ok"}, f"recovery:{n}": rf})
    row = [r for r in incidents.problems({}) if r["root"] == f"recovery:{n}"][0]
    assert row["status"] == "fixed" and row["time_to_fix_s"] == 290.0
    assert "back 260 s after boot (290 s after it went down)" in row["problem"]
    incidents._recovery_pass({f"server:{n}": {"status": "ok"}, f"recovery:{n}": rf})        # told once
    assert len([e for e in inc["events"] if e["kind"] == "resolved"]) <= 1


def test_a_stale_trace_or_a_cut_link_is_not_service():
    """Live 2026-10-21: the LAN between the RAN (three) and the core (five) was cut at 08:51:38; a user-plane trace from
    08:51:16 kept 'data both ways' for minutes, then the idle hold — every incident, the cut link too, was 'noise'."""
    service_truth._DATA_SEEN.clear()
    now = 10_000.0
    hops = lambda t: [{"id": "hop:uplink-on-wire", "status": "ok", "collected_at": t},           # noqa: E731
                      {"id": "hop:downlink-to-gnb", "status": "ok", "collected_at": t}]
    ue = [{"id": "ue:7488", "status": "ok"}, {"id": "pdu:7488", "status": "ok"}]
    assert service_truth.serving(ue + hops(now - 10), now=now)[0]                         # a fresh trace: served
    service_truth._DATA_SEEN.clear()
    ok, why = service_truth.serving(ue + hops(now - 120), now=now)                         # a 2-min-old trace only
    assert not ok
    service_truth.serving(ue + hops(now - 10), now=now)                                    # seen 10 s ago ...
    link = [{"id": "site-link:192-168-1-113~192-168-1-115", "status": "fail", "evidence": "100% loss"}]
    ok, why = service_truth.serving(ue + link, now=now + 30)                               # ... then the link is cut
    assert not ok and "192-168-1-113 <-> 192-168-1-115 is broken" in why
    service_truth.serving(ue + hops(now + 40), now=now + 40)
    ok, why = service_truth.serving(ue + [{"id": "cu-n2:ocudu-cu", "status": "fail"}], now=now + 50)
    assert not ok and "ocudu-cu holds no N2" in why
