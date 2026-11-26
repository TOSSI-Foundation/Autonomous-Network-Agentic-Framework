# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
A server's time, checked as it runs (live 2026-10-22, after a power cut): the grandmaster came back without GPS time
("foreign master not using PTP timescale"), three's PTP clock followed it and phc2sys copied 1970 into the system clock;
the grandmaster then found GPS and the PTP clock moved to 2026 — but phc2sys steps only when it starts, so it slewed at
its maximum rate (offset -1792649637385035328 ns, freq -100000000 ppb) while reporting s2. rke2 exited 800 times with
"server time isn't set properly: 1970-01-01"; the DU and CU could not be read; a second ptp4l and phc2sys had been
started by hand. TossiANAF saw none of it: no PTP check without Kubernetes, a wall-clock timer that read "activating for
1s", "unknown" readings with no reason, and "no config found" where the API refused the connection.

The fake hosts answer with what three answered that day; the code under test never sees a site value except through them.
"""
from __future__ import annotations

import os
import shlex
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from TossiANAF_core import causality, known_good_restore as kgr, stackdeps  # noqa: E402
from test_stackdeps import Cluster, Host, _fresh, _proc, three, three_cluster  # noqa: E402

NOW = time.time()
OFF_1970 = -1792649637385035328                       # what phc2sys on three logged (ns)
GM = "000580.fffe.083765"


class Three(Host):
    """three as it answered: each daemon's journal and pmc as given; process ages (@@TPA)."""

    def __init__(self, journal=None, pmc=None, **kw):
        h = three(**kw)
        self.__dict__.update(h.__dict__)
        self.journal = journal or {}
        self.pmc = pmc or {}

    def probe(self, s):
        out = super().probe(s)
        return out + "".join(f"\n@@TPA {p['pid']} {p.get('age', 4400)}" for p in self.procs)

    def __call__(self, cmd):
        s = shlex.split(cmd)[2] if cmd.startswith("bash -c ") else cmd
        if "journalctl -q _PID=" in s:
            import re
            pid = int(re.search(r"_PID=(\d+)", s).group(1))
            p = next(x for x in self.procs if x["pid"] == pid)
            j = self.journal.get(p["comm"]) or (["phc2sys[1.0]: CLOCK_REALTIME phc offset 3 s2 freq +7827 delay 1134"] * 3
                                                 if p["comm"] == "phc2sys" else
                                                 ["ptp4l[1.0]: rms 4 max 6 freq +1407 +/- 6 delay 332"])
            self.cmds.append(cmd)
            cfg = "".join(ln + "\n" for ln in super().__call__(cmd).splitlines() if ln.startswith("@@CFG "))
            return "".join(f"@@J {x}\n" for x in j) + cfg                  # its config file, as the base host serves it
        if "GET PORT_DATA_SET" in s:
            self.cmds.append(cmd)
            pm = {"portState": "SLAVE", "master_offset": "4", "gmPresent": "true", "gmIdentity": GM,
                  "ingress_time": str(int((time.time() + 37) * 1e9)), "currentUtcOffset": "37", "ptpTimescale": "1",
                  "timeSource": "0x20", "gm.ClockClass": "6", "grandmasterIdentity": GM, **self.pmc}
            return "".join(f"@@PMC \t\t{k}    {v}\n" for k, v in pm.items())
        return super().__call__(cmd)


STUCK = [f"phc2sys[4462.{i}]: CLOCK_REALTIME phc offset {OFF_1970 - i * 6000000} s2 freq -100000000 delay 1222"
         for i in range(5)]


def _units(h):
    return {"tossi-anaf-ptp4l-enp175s0f1.service", "tossi-anaf-phc2sys-enp175s0f1.service"}


def three_after_power_cut(**kw):
    """The boot units' daemons, plus a ptp4l and a phc2sys started by hand 7 min ago (no service)."""
    procs = [dict(_proc("ptp4l", "enp175s0f1", "tossi-anaf-ptp4l-enp175s0f1.service", pid=1966), age=4401),
             dict(_proc("phc2sys", "enp175s0f1", "tossi-anaf-phc2sys-enp175s0f1.service", pid=2568), age=4397),
             dict(_proc("phc2sys", "enp175s0f1", "", pid=91570), age=432),
             dict(_proc("ptp4l", "enp175s0f1", "", pid=91994), age=407)]
    return Three(journal={"phc2sys": STUCK}, procs=procs, **kw)


def _items(res):
    return {(i["kind"], i["key"]): i for i in res["items"]}


# --- the timing daemons ------------------------------------------------------------------------------------------- #
def test_a_phc2sys_that_can_never_slew_its_offset_away_is_not_locked_and_says_so():
    lk = stackdeps.lock_state("phc2sys", {"journal": STUCK, "step_s": 0})
    assert lk["locked"] is False and lk["state"] == "s2"           # s2 is NOT locked when the offset is 56 years
    assert lk["converge_s"] > 1e9 and lk["self_steps"] is False


def test_with_kubernetes_down_and_no_record_the_running_timing_daemons_are_still_checked(monkeypatch):
    _fresh(monkeypatch)
    h = three_after_power_cut()
    cl = three_cluster()
    cl.down = True                                                    # rke2 never came up
    res = stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None)
    it = _items(res)
    assert set(it) == {("timing", "ptp4l-enp175s0f1"), ("timing", "phc2sys-enp175s0f1")}
    p4, p2 = it[("timing", "ptp4l-enp175s0f1")], it[("timing", "phc2sys-enp175s0f1")]
    assert p4["ok"] is False and "2 copies of ptp4l on enp175s0f1" in p4["evidence"]
    assert "pid 91994 (under no service, up 6 min 47 s)" in p4["evidence"]
    assert p2["ok"] is False and "2 copies of phc2sys on enp175s0f1" in p2["evidence"]
    lock = {f["id"]: f for f in res["facts"]}
    assert lock["ptp-lock:phc2sys-enp175s0f1"]["status"] == "fail"


def test_what_is_measured_is_said_and_no_repair_is_decided_here(monkeypatch):
    """Operator 2026-10-22: "remove hardcoding things. what is autonomous in this if it is hardcoded" — copies of a
    daemon and a daemon that cannot lock are measured facts; the restore has nothing to put back for them, diagnosis
    decides what to do."""
    _fresh(monkeypatch)
    h = three_after_power_cut()
    cl = three_cluster()
    cl.down = True
    items = stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None)["items"]
    assert all(i["ok"] is False and i["fixable"] is False and not i.get("outside") for i in items)
    assert not any(k in i for i in items for k in ("restart", "extra", "keep_unit", "keep_pid"))
    h.cmds.clear()
    assert stackdeps.restore(items, h, lambda pf, d: (True, "")) == (True, [], [])
    assert h.cmds == []


def test_a_stuck_phc2sys_says_how_far_off_how_long_slewing_takes_and_that_it_steps_only_at_start(monkeypatch):
    _fresh(monkeypatch)
    h = Three(journal={"phc2sys": STUCK})
    cl = three_cluster()
    cl.down = True
    it = _items(stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None))
    p2 = it[("timing", "phc2sys-enp175s0f1")]
    assert p2["ok"] is False and p2["fixable"] is False
    assert "= 56 years" in p2["evidence"] and "would take 568 years" in p2["evidence"]
    assert "its config steps the clock only once: at the first update after the daemon starts it steps whenever the " \
           "offset is LARGER than its first_step_threshold (not set — the daemon default)" in p2["evidence"]
    assert "this run started 1 h 13 min ago" in p2["evidence"]          # when it last could step
    # what a new run does, in the same terms (live 2026-11-03: the model read "never steps" as a broken config)
    assert "a new run of tossi-anaf-phc2sys-enp175s0f1.service takes that one step again at its first update" \
        in p2["evidence"]
    assert it[("timing", "ptp4l-enp175s0f1")]["ok"] is True


def test_a_ptp4l_left_behind_by_its_grandmaster_is_not_locked_and_the_grandmaster_time_is_right(monkeypatch):
    """Live 2026-10-22, second boot: the grandmaster served its own 1970 count at boot, then GPS time; ptp4l's
    hardware clock stayed 56 years behind (master_offset -1792657629065672491, freq -900000000 at its limit)."""
    _fresh(monkeypatch)
    off = -1792657629065672491
    rms = [f"ptp4l[457.{i}]: rms {abs(off) - i} max {abs(off)} freq -900000000 +/-   0 delay -13555366 +/- 2712846"
           for i in range(4)]
    h = Three(journal={"ptp4l": rms, "phc2sys": STUCK},
              pmc={"master_offset": str(off), "ingress_time": str(int((time.time() + 37) * 1e9) + off)})
    cl = three_cluster()
    cl.down = True
    it = _items(stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None))
    p4 = it[("timing", "ptp4l-enp175s0f1")]
    assert p4["ok"] is False and p4["fixable"] is False and not p4.get("outside")
    assert "NOT locked (SLAVE, offset -1792657629065672491 ns = 56 years" in p4["evidence"]
    assert "-900000000 ppb" in p4["evidence"] and "steps the clock only once" in p4["evidence"]
    assert "its grandmaster's time" in p4["evidence"] and "matches TossiANAF's clock" in p4["evidence"]
    p2 = it[("timing", "phc2sys-enp175s0f1")]
    assert "the clock it copies is wrong" in p2["evidence"]
    # the value its config file sets is what the evidence says (live three: first_step_threshold 0.00002)
    from test_stackdeps import CFGF
    h.files[CFGF] += "first_step_threshold\t0.00002\nstep_threshold\t0.0\n"
    _fresh(monkeypatch)
    it = _items(stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None))
    assert "LARGER than its first_step_threshold (0.00002 s); after that it never steps" in it[("timing", "ptp4l-enp175s0f1")]["evidence"]


def test_a_grandmaster_serving_the_wrong_time_is_named_and_left_to_the_operator(monkeypatch):
    _fresh(monkeypatch)
    # back from a power cut without GPS: arbitrary timescale, its free-running count from 0 (1970)
    h = Three(journal={"phc2sys": STUCK}, pmc={"ptpTimescale": "0", "ingress_time": str(int(3000 * 1e9)),
                                                "gm.ClockClass": "248"})
    cl = three_cluster()
    cl.down = True
    it = _items(stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None))
    p4, p2 = it[("timing", "ptp4l-enp175s0f1")], it[("timing", "phc2sys-enp175s0f1")]
    assert p4["ok"] is False and p4["fixable"] is False and p4["outside"] is True     # the operator is told
    assert f"the grandmaster {GM} (MAC 00:05:80:08:37:65)" in p4["evidence"] and "1970-01-01" in p4["evidence"]
    assert "ARB" in p4["evidence"] and "outside TossiANAF's reach" in p4["evidence"]
    assert p2["ok"] is False and p2["fixable"] is False and not p2.get("outside")


def test_a_daemon_with_a_step_threshold_steps_by_itself_and_is_left_alone():
    lk = stackdeps.lock_state("phc2sys", {"journal": STUCK, "step_s": 1.0})
    assert lk["self_steps"] is True


def test_one_daemon_locked_with_the_right_time_is_fine(monkeypatch):
    _fresh(monkeypatch)
    h = Three()
    cl = three_cluster()
    cl.down = True
    it = _items(stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None))
    assert all(i["ok"] for i in it.values())
    assert "grandmaster time" in it[("timing", "ptp4l-enp175s0f1")]["evidence"]


# --- the clock and the cluster ------------------------------------------------------------------------------------ #
def _live(clock_now, rtc=None, cluster="", ptp=("phc2sys", "enp175s0f1")):
    def run(cmd):
        up = 4161.36
        out = [f"@@CLK {clock_now:.6f} {up} {int(rtc) if rtc else '-'}",
               f"@@BOOT {int(clock_now - up)} {int(clock_now)}", cluster,
               "@@NIC eno1 up 1500 192.168.1.113/24,",
               f"@@PTP {ptp[0]} /home/three/linuxptp/{ptp[0]} -w -m -s {ptp[1]} -R 8"]
        return "\n".join(x for x in out if x)
    return run


CRASHING = ("@@CL rke2-server enabled activating StateChangeTimestampMonotonic=4159515979 NRestarts=793 "
            "ActiveEnterTimestampMonotonic=0 \n@@CLF rke2-server time=\"1970-01-01T01:57:43Z\" level=fatal "
            "msg=\"server time isn't set properly: 1970-01-01 01:57:43.383008523 +0000 UTC m=+0.047772234\"")


def test_a_server_clock_56_years_behind_TossiANAFs_is_a_failure_with_its_rtc_and_its_setter():
    live = kgr._live(_live(7026.0, rtc=time.time()))
    ck = kgr._clock_item(live)
    assert ck["ok"] is False and ck["fixable"] is False and ck["skew_s"] < -1.7e9
    assert ck["evidence"].startswith("the system clock reads 1970-01-01 01:57:06 UTC — 56 years behind TossiANAF's clock")
    assert "hardware clock (RTC) has the right time" in ck["evidence"]
    assert "set by phc2sys on enp175s0f1" in ck["evidence"]
    assert kgr._clock_item(kgr._live(_live(time.time())))["ok"] is True


def test_a_cluster_service_in_a_restart_loop_is_down_with_its_own_last_words_not_activating_for_1s():
    live = kgr._live(_live(7026.0, cluster=CRASHING))
    c = kgr._cluster_item(live["cluster"][0])
    assert c["ok"] is False and c["fixable"] is False and c["restart"] is False       # systemd already restarts it
    assert c["evidence"].startswith("rke2-server cannot start — its last run ended: \"time=")
    assert "server time isn't set properly" in c["evidence"] and "793 restarts, never up since boot" in c["evidence"]
    assert live["cluster"][0]["for_s"] == 1                       # monotonic: uptime 4161.36 - 4159.5 s


def test_a_cluster_stuck_activating_is_timed_on_the_monotonic_clock():
    stuck = ("@@CL rke2-server enabled activating StateChangeTimestampMonotonic=3800000000 NRestarts=0 "
             "ActiveEnterTimestampMonotonic=0 ")
    c = kgr._cluster_item(kgr._live(_live(time.time(), cluster=stuck))["cluster"][0])
    assert c["for_s"] == 361 and c["ok"] is False and c["restart"] is True


# --- causality: one root, the chain below it ---------------------------------------------------------------------- #
def _f(fid, owner="infra", server="192-168-1-113", **kw):
    return {"id": fid, "status": "fail", "owner": owner, "server": server, "evidence": fid, **kw}


def test_the_stuck_daemon_is_the_root_of_the_clock_kubernetes_and_the_ran_it_hides():
    facts = [_f("known-good:timing:phc2sys-enp175s0f1", fix="restore-known-good"),
             _f("ptp-lock:phc2sys-enp175s0f1"),
             _f("known-good:clock:system"),
             _f("known-good:cluster:rke2-server"),
             _f("kube-api:192-168-1-113", owner="cu"), _f("kube-api:192-168-1-113", owner="du"),
             _f("nf-ready:ocudu-cu", owner="cu", server=None),
             _f("gnb-n2", owner="tossicore-cp", server=None)]
    a = causality.analyze(facts)
    roots = {r["fact"]["id"]: r["explains"] for r in a["roots"]}
    assert list(roots) == ["known-good:timing:phc2sys-enp175s0f1"]
    assert {"ptp-lock:phc2sys-enp175s0f1", "known-good:clock:system", "known-good:cluster:rke2-server",
            "kube-api:192-168-1-113", "nf-ready:ocudu-cu", "gnb-n2"} <= set(roots["known-good:timing:phc2sys-enp175s0f1"])
    # another server's clock / cluster is never explained by this server's time
    assert not causality._explains(facts[0], _f("known-good:clock:system", server="192-168-1-115"))
    assert not causality._explains(facts[2], _f("known-good:cluster:rke2-server", server="192-168-1-115"))


def test_the_merged_view_keeps_a_servers_failing_host_fact_over_another_servers_healthy_one():
    from TossiANAF_core.model import prefer
    three_down = _f("known-good:cluster:rke2-server", collected_at=1.0)
    five_ok = {**_f("known-good:cluster:rke2-server", server="192-168-1-115", collected_at=2.0), "status": "ok"}
    assert prefer(three_down, five_ok) and not prefer(five_ok, three_down)
    newer = {**_f("gnb-n2", server=None, collected_at=3.0), "status": "ok"}     # same thing, two observers: newest
    assert prefer(newer, _f("gnb-n2", server=None, collected_at=1.0))


def test_ptp4l_explains_the_phc2sys_that_follows_it_never_the_reverse():
    p4, p2 = _f("known-good:timing:ptp4l-enp175s0f1"), _f("known-good:timing:phc2sys-enp175s0f1")
    assert causality._explains(p4, p2) and not causality._explains(p2, p4)
    assert not causality._explains(p4, _f("known-good:timing:phc2sys-eno1"))


def test_kubernetes_unreachable_explains_only_the_facts_of_the_agent_that_could_not_read_it():
    api = _f("kube-api:192-168-1-113", owner="cu")
    assert causality._explains(api, _f("nf-ready:ocudu-cu", owner="cu", server=None))
    assert not causality._explains(api, _f("nf-ready:amf", owner="tossicore-cp", server=None))


# --- the RAN agents say why they cannot read ---------------------------------------------------------------------- #
def test_the_kube_api_fact_carries_the_apis_own_answer(monkeypatch):
    from TossiANAF_core import kubeapi, target, tools
    kubeapi._C.clear()
    monkeypatch.setattr(target, "here", lambda: "192-168-1-113")
    monkeypatch.setattr(tools, "_kubectl", lambda args, timeout=30: (
        "\n[stderr] The connection to the server 192.168.1.113:6443 was refused - did you specify the right host or "
        "port?"))
    f = kubeapi.fact_for("ocudu-du")
    assert f["id"] == "kube-api:192-168-1-113" and f["status"] == "fail" and f["server"] == "192-168-1-113"
    assert "cannot read Kubernetes on 192-168-1-113 (192.168.1.113:6443): The connection to the server" in f["evidence"]
    kubeapi._C.clear()
    monkeypatch.setattr(tools, "_kubectl", lambda args, timeout=30: "ok")
    assert kubeapi.fact_for("ocudu-du")["status"] == "ok"


def test_a_kubectl_error_is_never_taken_for_a_pod_name(monkeypatch):
    from TossiANAF_core import tools
    monkeypatch.setattr(tools.shutil, "which", lambda x: "/usr/bin/kubectl")
    monkeypatch.setattr(tools, "_kubectl", lambda args, timeout=30: (
        "\n[stderr] The connection to the server 192.168.1.113:6443 was refused"))
    assert tools.pod_name("ocudu-du") is None


def test_the_host_primitive_of_an_executor_bound_to_another_server_runs_on_that_server(monkeypatch):
    """Diagnosis acts with the general 'host' primitive; three's executor ran it inside its own pod on the TossiANAF host."""
    from TossiANAF_core import config, node_tools, target, tools
    seen = []
    monkeypatch.setattr(target, "HOST_SERVER", "192-168-1-113")
    monkeypatch.setattr(config, "HOST_SSH", "")
    monkeypatch.setattr(node_tools, "node_exec", lambda cmd, timeout=30: seen.append(cmd) or "active")
    assert tools.host_exec("systemctl is-active tossi-anaf-ptp4l-enp175s0f1.service") == "active"
    assert seen == ["systemctl is-active tossi-anaf-ptp4l-enp175s0f1.service"]



def test_the_ran_agents_cannot_read_kubernetes_follows_from_the_down_cluster_with_their_real_owner_names():
    """Live 2026-10-22: the RAN rule refused any non-RAN cause of a cu/du-owned fact — "cannot read Kubernetes" showed
    as its own problem next to the stuck PTP that caused it."""
    cl = _f("known-good:cluster:rke2-server")
    for owner in ("cu", "du"):
        assert causality._explains(cl, _f("kube-api:192-168-1-113", owner=owner))


def test_a_restore_with_nothing_it_may_put_back_is_never_a_success_while_something_fails(monkeypatch):
    """Live 2026-10-22: 'no-op: this server matches the state its stack served with' — twice, counted as a fix applied,
    while ptp4l was 56 years off; diagnosis never tried anything else."""
    monkeypatch.setattr(kgr.time, "sleep", lambda s: None)
    stuck = {"kind": "timing", "key": "ptp4l-enp175s0f1", "ok": False, "fixable": False, "dep": {"kind": "timing"},
             "evidence": "ptp4l on enp175s0f1 runs but is NOT locked (SLAVE, offset -1792655387648736502 ns = 56 years)"}
    ok, msg = kgr.restore(_live(time.time()), lambda i, dry: (True, [], []), deps=lambda: [stuck])
    assert ok is False and msg.startswith("nothing to put back") and "56 years" in msg
    ok, msg = kgr.restore(_live(time.time()), lambda i, dry: (True, [], []), deps=lambda: [])
    assert ok is True and msg.startswith("no-op")


def test_restart_host_service_acts_only_on_a_service_a_failing_check_names_and_verifies_it(monkeypatch):
    """A general primitive the model decides to use — no fault is named in it. Live 2026-10-22: the infra agent proved
    'ptp4l 56 years behind, steps only at start' four times and had no typed action that could act on a host daemon."""
    import time as _time
    from infra_agent import domain as infra
    from TossiANAF_core import config, toolgateway

    class GW:
        allowed, decision, reason = True, "allow", "ok"
    pid = {"tossi-anaf-ptp4l-enp175s0f1.service": "1966"}
    ran = []

    def node_exec(cmd, timeout=40):
        ran.append(cmd)
        u = cmd.split()[-1].strip("'")
        if cmd.startswith("systemctl show -p LoadState"):
            return "LoadState=loaded" if u in pid else "LoadState=not-found"
        if cmd.startswith("systemctl show -p MainPID"):
            return pid.get(u, "0")
        if cmd.startswith("systemctl restart"):
            pid[u] = "2493"
            return ""
        if cmd.startswith("systemctl is-active"):
            return "activating"
        return ""
    monkeypatch.setattr(infra.node_tools, "node_exec", node_exec)
    monkeypatch.setattr(infra, "_deps_survey", lambda: {"items": [
        {"kind": "timing", "key": "ptp4l-enp175s0f1", "ok": False, "unit": "tossi-anaf-ptp4l-enp175s0f1.service"}],
        "facts": [{"id": "ptp-lock:phc2sys-enp175s0f1", "status": "fail",
                   "evidence": "phc2sys NOT locked; run by tossi-anaf-phc2sys-enp175s0f1.service"}]})
    monkeypatch.setattr(toolgateway, "check", lambda **k: GW())
    monkeypatch.setattr(toolgateway, "report_outcome", lambda *a, **k: None)
    monkeypatch.setattr(config, "report_action", lambda *a, **k: None)
    monkeypatch.setattr(_time, "sleep", lambda s: None)
    r = infra._restart_host_service({"unit": "rke2-server"}, True, False)
    assert not r.ok and "not restarted this way" in r.detail
    r = infra._restart_host_service({"unit": "sshd.service"}, True, False)
    assert not r.ok
    r = infra._restart_host_service({"unit": "cron.service"}, True, False)
    assert not r.ok and "no failing check of this server names cron.service" in r.detail
    r = infra._restart_host_service({"unit": "tossi-anaf-ptp4l-enp175s0f1"}, False, False)
    assert not r.ok and "authz" in r.detail
    r = infra._restart_host_service({"unit": "tossi-anaf-ptp4l-enp175s0f1"}, True, False)
    assert r.ok and "main pid 1966 -> 2493" in r.detail and "named by timing:ptp4l-enp175s0f1" in r.detail
    assert "systemctl restart --no-block tossi-anaf-ptp4l-enp175s0f1.service" in ran
    # a unit only a failing reading names ("run by ...") is allowed too; one that does not exist on the host is not
    r = infra._restart_host_service({"unit": "tossi-anaf-phc2sys-enp175s0f1.service"}, True, False)
    assert not r.ok and "does not exist" in r.detail


def _units(active="inactive", enabled="enabled"):
    lp = "/home/three/linuxptp"
    return [{"unit": "tossi-anaf-ptp4l-enp175s0f1.service", "enabled": enabled, "active": active, "cwd": lp,
             "cmd": [f"{lp}/ptp4l", "-i", "enp175s0f1", "-m", "-H", "-2", "-s", "-f", "configs/mod_c1_e810.cfg"]},
            {"unit": "tossi-anaf-phc2sys-enp175s0f1.service", "enabled": enabled, "active": active, "cwd": lp,
             "cmd": [f"{lp}/phc2sys", "-w", "-m", "-s", "enp175s0f1", "-R", "8", "-f", "configs/mod_c1_e810.cfg"]},
            {"unit": "ptp4l.service", "enabled": "enabled", "active": "inactive", "cwd": "-",      # another NIC's
             "cmd": ["/usr/sbin/ptp4l", "-i", "enp24s0f1", "-m", "-H", "-2"]}]


def test_ptp_stopped_under_a_7_2_du_is_perceived_from_its_services_without_any_record(monkeypatch):
    """Live 2026-10-23: the operator stopped ptp4l and phc2sys under the running 7.2 DU; TossiANAF reported 17 facts, none
    failing — the timing dependency came only from RUNNING daemons and the DU had never served long enough for a record."""
    _fresh(monkeypatch)
    h = three(procs=[])
    h.tunits = _units()
    cl = three_cluster()
    res = stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None)
    lock = {f["id"]: f for f in res["facts"] if f["id"].startswith("ptp-lock:")}
    assert set(lock) == {"ptp-lock:ptp4l-enp175s0f1", "ptp-lock:phc2sys-enp175s0f1"}     # not the other NIC's unit
    p4 = lock["ptp-lock:ptp4l-enp175s0f1"]
    assert p4["status"] == "fail" and p4["cause_measured"]
    assert "ptp4l on enp175s0f1 is not running — its service tossi-anaf-ptp4l-enp175s0f1.service is enabled but " \
           "inactive" in p4["evidence"]
    du_ofh = {"id": "du-ofh:1", "status": "fail", "owner": "du", "evidence": "UL packets 84% early"}
    assert causality._explains(p4, du_ofh)                                 # the fronthaul fails BECAUSE of it


def test_a_disabled_ptp_service_and_no_daemon_names_no_dependency(monkeypatch):
    """Nothing claims that clock: no service meant to keep it, no daemon — no PTP dependency is invented."""
    _fresh(monkeypatch)
    h = three(procs=[])
    h.tunits = _units(enabled="disabled")
    cl = three_cluster()
    res = stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None)
    assert not [f for f in res["facts"] if f["id"].startswith("ptp-lock:")]


def test_the_gate_acts_on_stopped_ptp_that_breaks_the_du_fronthaul_seen_by_the_du_agent():
    """Live 2026-10-23: ptp-lock failing on three, du-ofh:1 failing in the DU agent's facts — refused: 'no live service
    is failing'. A RAN function another agent sees broken, explained by this root, is a reason to act."""
    from TossiANAF_core import actgate
    from TossiANAF_core.model import Diagnosis
    p4 = {"id": "ptp-lock:ptp4l-enp175s0f1", "status": "fail", "ok": False, "owner": "infra", "server": "192-168-1-113",
          "cause_measured": True, "evidence": "ptp4l on enp175s0f1 is not running — its service ... is enabled but inactive"}
    ofh = {"id": "du-ofh:1", "status": "fail", "ok": False, "owner": "du", "evidence": "UL packets 84% early"}
    d = Diagnosis("fact:ptp-lock:ptp4l-enp175s0f1", "x", 0.95, ["ptp-lock:ptp4l-enp175s0f1 FAILED: x"])
    actgate._XI.update(t=time.time(), facts=[dict(p4), dict(ofh)])
    try:
        assert actgate.cross_impact(p4["id"], [p4]) == ["du-ofh:1"]
        assert actgate.check(d, [p4]) == ""
        actgate._XI.update(t=time.time(), facts=[dict(p4), {**ofh, "status": "ok", "ok": True}])
        assert actgate.check(d, [p4]) != ""                     # the fronthaul works: nothing to act for
    finally:
        actgate._XI.update(t=0.0, facts=None)


def test_a_phc2sys_run_older_than_its_ptp4l_says_its_one_step_came_before_ptp4l_set_the_clock(monkeypatch):
    """Live 2026-11-03: phc2sys up 13 h (started at boot, when the NIC clock was 1970 too: nothing to step); the agent
    restarted ptp4l 3 h ago and it locked; phc2sys stayed 56 years behind and the model asked the operator to set the
    clock by hand before a restart."""
    _fresh(monkeypatch)
    procs = [dict(_proc("ptp4l", "enp175s0f1", "tossi-anaf-ptp4l-enp175s0f1.service", pid=3384582), age=10800),
             dict(_proc("phc2sys", "enp175s0f1", "tossi-anaf-phc2sys-enp175s0f1.service", pid=2852), age=47000)]
    h = Three(journal={"phc2sys": STUCK}, procs=procs)
    cl = three_cluster()
    cl.down = True
    it = _items(stackdeps.survey("three", [cl.ns], cl, h, lambda pf: None, None))
    ev = it[("timing", "phc2sys-enp175s0f1")]["evidence"]
    assert "this run began before ptp4l's current run on enp175s0f1 (ptp4l up 3 h 0 min, this run up 13 h 3 min)" in ev
    assert "its one step came before ptp4l set the clock it copies" in ev
    assert "a new run of tossi-anaf-phc2sys-enp175s0f1.service takes that one step again at its first update" in ev
