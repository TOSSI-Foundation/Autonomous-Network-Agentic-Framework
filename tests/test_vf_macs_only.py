# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Its own two VFs with other MACs: only the MACs are put back, the UPF is not stopped and no VF is re-made
(live 2026-11-27: an image-only core redeploy stopped the UPF and re-made whole VFs)."""
from deploy_agent import netplan


def nic(numvfs, macs):
    return {"name": "enp101s0f0", "numvfs": numvfs, "vf_macs": macs, "own_upf": True, "in_upf": False, "ipv4": 0}


def test_two_vfs_wrong_macs_only_macs():
    r = netplan._vf_plan(nic(2, ["02:00:00:00:00:aa", "02:00:00:00:00:bb"]), [], lambda x: None)
    cmds = [c for st in r["prepare"] for c in st["cmds"]]
    assert all(c.startswith("ip link set enp101s0f0 vf ") for c in cmds) and len(cmds) == 2
    assert not any("sriov_numvfs" in c or "scale" in c or "unbind" in c for c in cmds)
    assert "02:00:00:00:00:aa" in r["prepare"][0]["does"]


def test_own_vfs_as_made_nothing_to_do():
    good = [netplan.vf_mac("enp101s0f0", 0), netplan.vf_mac("enp101s0f0", 1)]
    assert netplan._vf_plan(nic(2, good), [], lambda x: None)["prepare"] == []


def test_half_made_still_cleared():
    r = netplan._vf_plan(nic(1, ["02:00:00:00:00:aa"]), [], lambda x: None)
    cmds = [c for st in r["prepare"] for c in st["cmds"]]
    assert any("echo 0 > /sys/class/net/enp101s0f0/device/sriov_numvfs" in c for c in cmds)
