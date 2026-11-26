# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
What runs in a known-good stack comes back at boot (operator 2026-10-21: "if my server got restarted ... ptp in tmux,
vfs, dpdk binding ... tossi-anaf should bring it back, very fast").
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import ptp_persist  # noqa: E402
from TossiANAF_core.change.adapters import host as hostad  # noqa: E402

LIVE = ("@@P ptp4l /home/three/linuxptp/ptp4l /home/three/linuxptp 0 ./ptp4l\x01-i\x01enp175s0f1\x01-m\x01-H\x01-2\x01-s"
        "\x01-f\x01configs/mod_c1_e810.cfg\x01\n"
        "@@P phc2sys /home/three/linuxptp/phc2sys /home/three/linuxptp 0 ./phc2sys\x01-w\x01-m\x01-s\x01enp175s0f1\x01-R"
        "\x018\x01-f\x01configs/mod_c1_e810.cfg\x01\n")


class Host:
    def __init__(self):
        self.cmds, self.files = [], {}

    def __call__(self, cmd):
        self.cmds.append(cmd)
        if "pgrep -x ptp4l" in cmd:
            return LIVE
        if "cmp -s" in cmd:
            return "@@OK"
        return ""


def test_the_operators_running_ptp_becomes_boot_services_without_touching_it_now():
    h = Host()
    done = ptp_persist.persist(h)
    assert done == ["tossi-anaf-ptp4l-enp175s0f1.service: enabled for boot", "tossi-anaf-phc2sys-enp175s0f1.service: enabled for boot"]
    name, text = ptp_persist.unit_text(ptp_persist.live(h)[0])
    assert "ExecStart=/home/three/linuxptp/ptp4l -i enp175s0f1 -m -H -2 -s -f configs/mod_c1_e810.cfg" in text
    assert "WorkingDirectory=/home/three/linuxptp" in text and "After=network.target tossi-anaf-vfs-enp175s0f1.service" in text
    assert "ExecStartPost=/usr/local/sbin/tossi-anaf-ptp-wait-lock tossi-anaf-ptp4l-enp175s0f1.service 60" in text   # locked first
    assert any("tossi-anaf-ptp-wait-lock" in c and "SLAVE" in c for c in h.cmds)
    assert not any("systemctl start" in c or "--now" in c or "restart" in c for c in h.cmds)   # never started now
    ph = ptp_persist.unit_text(ptp_persist.live(h)[1])[1]
    assert "After=network.target tossi-anaf-ptp4l-enp175s0f1.service" in ph and "-s enp175s0f1" in ph


def test_live_vfs_are_persisted_as_they_are_without_resetting_them():
    class VFHost:
        def __init__(self):
            self.cmds = []

        def __call__(self, script):
            self.cmds.append(script)
            if "@@PF" in script and "sriov_totalvfs" in script:
                return ('@@PF 0000:af:00.1 2 64 1500 up 0 0\n@@VF 0 0000:af:0a.0 vfio-pci\n@@VF 1 0000:af:0a.1 vfio-pci\n'
                        '@@IP [{"vfinfo_list": [{"vf": 0, "address": "00:11:22:33:44:55", "vlan_list": [{"vlan": 564, "qos": 0}],'
                        ' "spoofchk": false, "trust": false}, {"vf": 1, "address": "00:11:22:33:44:56", "vlan_list": '
                        '[{"vlan": 564, "qos": 0}], "spoofchk": false, "trust": false}]}]\n@@UNIT enabled stale\n@@IOMMU 168')
            return "@@OK"
    h = VFHost()
    msg = hostad.persist_only("enp175s0f1", h)
    assert "00:11:22:33:44:55, 00:11:22:33:44:56" in msg
    write = next(c for c in h.cmds if "tossi-anaf-vfs-enp175s0f1.sh" in c)
    assert "vf 0 mac 00:11:22:33:44:55 vlan 564 qos 0 spoofchk off" in write and "systemctl enable" in write
    assert not any(c.startswith("bash -c") or "ip link set dev" in c.split("printf")[0] for c in h.cmds)  # not re-applied


def test_kubernetes_starts_at_boot_after_ptp_only_on_7_2():
    class K:
        def __init__(self, enabled="disabled"):
            self.cmds, self.enabled = [], enabled

        def __call__(self, cmd):
            self.cmds.append(cmd)
            if "systemctl is-enabled rke2-server" in cmd:
                return f"{self.enabled}\n|\nactive"
            if "is-enabled" in cmd:
                return "\n|\ninactive"
            return "@@OK"
    k = K()
    out = ptp_persist.cluster_at_boot(k, after_ptp=["enp175s0f1"])
    # after phc2sys has stepped and locked the clock (live 2026-10-21: the step at rke2's start hung it for 7 min)
    assert "rke2-server: starts after PTP locks (tossi-anaf-phc2sys-enp175s0f1.service)" in out
    assert "rke2-server: enabled at boot (was disabled)" in out
    assert not any("--now" in c or "systemctl start" in c or "restart" in c for c in k.cmds)
    k2 = K("enabled")
    out2 = ptp_persist.cluster_at_boot(k2, after_ptp=[])                     # split 8: no PTP ordering
    assert out2 == ["rke2-server: already starts at boot"] and any("rm -f" in c for c in k2.cmds)


def test_phc2sys_counts_as_started_only_once_the_clock_is_locked():
    h = Host()
    ph = ptp_persist.unit_text(ptp_persist.live(h)[1])[1]
    assert "ExecStartPost=/usr/local/sbin/tossi-anaf-ptp-wait-lock tossi-anaf-phc2sys-enp175s0f1.service 60" in ph
    assert "s2 " in ptp_persist._WAIT_SCRIPT and "to SLAVE on" in ptp_persist._WAIT_SCRIPT


def test_TossiANAFs_own_ptp_units_are_kept_current_but_others_are_left_alone():
    """Live 2026-10-21: after the reboot PTP ran FROM TossiANAF's own units, so 1.82's new wait never reached them."""
    class Own(Host):
        def __call__(self, cmd):
            if "pgrep -x ptp4l" in cmd:
                return LIVE.replace("linuxptp 0 ./ptp4l", "linuxptp tossi-anaf-ptp4l-enp175s0f1.service ./ptp4l") \
                           .replace("linuxptp 0 ./phc2sys", "linuxptp chrony-ish.service ./phc2sys")
            return super().__call__(cmd)
    done = ptp_persist.persist(Own())
    assert done[0] == "tossi-anaf-ptp4l-enp175s0f1.service: enabled for boot"
    assert done[1] == "phc2sys on enp175s0f1: run by chrony-ish.service — left alone"


def test_the_lock_wait_holds_kubernetes_only_as_long_as_there_is_something_to_wait_for():
    ph = ptp_persist.unit_text(ptp_persist.live(Host())[1])[1]
    assert ("ExecStartPost=/usr/local/sbin/tossi-anaf-ptp-wait-lock tossi-anaf-phc2sys-enp175s0f1.service 60 enp175s0f1 "
            "tossi-anaf-ptp4l-enp175s0f1.service") in ph
    w = ptp_persist._WAIT_SCRIPT
    assert "_SYSTEMD_INVOCATION_ID" in w and "/carrier" in w      # this start only; no link = nothing to wait for


# --- a grandmaster that serves 1970 at power-up (live 2026-10-22, 11-02, 11-17 on three) -------------------------- #
def test_both_daemons_step_a_gross_offset_at_any_time_not_only_at_their_first_update():
    h = Host()
    p4 = ptp_persist.unit_text(ptp_persist.live(h)[0])[1]
    ph = ptp_persist.unit_text(ptp_persist.live(h)[1])[1]
    assert "-f configs/mod_c1_e810.cfg --step_threshold 1.0\n" in p4          # beats the file's step_threshold 0.0
    assert "-R 8 -f configs/mod_c1_e810.cfg -S 1.0\n" in ph
    # the operator's own threshold is kept, never doubled
    assert ptp_persist.boot_args("ptp4l", ["-i", "x", "--step_threshold", "0.5"]) == ["-i", "x", "--step_threshold", "0.5"]
    assert ptp_persist.boot_args("phc2sys", ["-s", "x", "-S", "2"]) == ["-s", "x", "-S", "2"]
    # what the agents read from the running daemon says it now steps (stackdeps' clock fact)
    from TossiANAF_core import stackdeps
    args = ptp_persist.boot_args("ptp4l", ["-f", "c.cfg"])
    assert stackdeps._cfg_value("step_threshold\t\t0.0\n", args, "step_threshold") == "1.0"


def test_phc2sys_never_copies_a_ptp_clock_without_real_time_to_the_system_clock():
    h = Host()
    ph = ptp_persist.unit_text(ptp_persist.live(h)[1])[1]
    assert "ExecStartPre=/usr/local/sbin/tossi-anaf-ptp-sane-phc enp175s0f1 25 /home/three/linuxptp/phc_ctl\n" in ph
    assert ph.index("ExecStartPre=") < ph.index("ExecStart=") and "TimeoutStartSec=150" in ph
    assert "ExecStartPre" not in ptp_persist.unit_text(ptp_persist.live(h)[0])[1]       # ptp4l itself is not held
    s = ptp_persist._SANE_SCRIPT
    assert "clock time is" in s and "1577836800" in s and "exit 1" in s and '[ -x "$ctl" ] || exit 0' in s
    ptp_persist.persist(h)
    assert any("tossi-anaf-ptp-sane-phc" in c and "clock time is" in c for c in h.cmds)    # installed with the units
    assert not any("systemctl start" in c or "--now" in c or "restart" in c for c in h.cmds)   # never started now


def test_the_real_time_guard_runs_waits_on_1970_and_passes_on_real_time(tmp_path):
    import subprocess
    guard = tmp_path / "guard"
    guard.write_text(ptp_persist._SANE_SCRIPT)
    guard.chmod(0o755)
    for when, rc in (("22769.632229570 or Thu Jan  1 06:19:29 1970", 1), ("1794890000.5 or Tue Nov 17 2026", 0)):
        ctl = tmp_path / "phc_ctl"
        ctl.write_text(f"#!/bin/bash\necho 'phc_ctl[1.0]: clock time is {when}'\n")
        ctl.chmod(0o755)
        r = subprocess.run([str(guard), "enp175s0f1", "1", str(ctl)], capture_output=True, text=True, timeout=20)
        assert r.returncode == rc, (when, r.stdout)
    r = subprocess.run([str(guard), "enp175s0f1", "1", str(tmp_path / "none")], capture_output=True, timeout=20)
    assert r.returncode == 0                                       # no phc_ctl there: phc2sys starts as before
