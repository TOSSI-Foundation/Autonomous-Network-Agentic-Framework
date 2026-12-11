# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The UPF's VF ports, judged and kept up (live 12-11, three: after a power cut the UPF's VFs followed a port with no
cable, BESS showed Link DOWN, the UE had no data and no fact named the cause)."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import datapath, layers, toolbox  # noqa: E402
from deploy_agent import netplan  # noqa: E402
from master_agent import incidents  # noqa: E402

N3, N6 = "02:93:af:e6:19:00", "02:2b:f0:82:33:01"


def links(state="auto", carrier=False):
    return json.dumps([{"ifname": "enp175s0f0", "flags": (["BROADCAST", "UP"] if carrier else ["NO-CARRIER", "UP"]),
                        "operstate": "UP" if carrier else "DOWN",
                        "vfinfo_list": [{"vf": 0, "address": N3, "link_state": state},
                                        {"vf": 1, "address": N6, "link_state": state}]},
                       {"ifname": "eno1", "flags": ["UP", "LOWER_UP"], "operstate": "UP"}])


class VfLink(unittest.TestCase):
    def test_a_vf_following_a_dead_port_is_a_measured_datapath_fault(self):
        vf = datapath.vfs_by_mac(links())[N3]
        f = datapath.vf_link_fact("n3", "192.168.252.3", vf)
        self.assertEqual((f["status"], f["fix"], f["vf"]), ("fail", "fix-upf-vf-link", 0))
        self.assertEqual(layers.LAYERS[layers.layer(f["id"])][0], "host-datapath")
        self.assertEqual(incidents._repair_priority(f["id"]), 3)

    def test_kept_up_or_with_a_cable_is_ok(self):
        for state, carrier in (("enable", False), ("auto", True)):
            vf = datapath.vfs_by_mac(links(state, carrier))[N6]
            self.assertEqual(datapath.vf_link_fact("n6", "192.168.250.3", vf)["status"], "ok")

    def test_the_fixer_sets_only_the_upfs_vfs(self):
        cmds = []
        with mock.patch.object(datapath, "upf_facts", return_value={"n3_mac": N3, "n6_mac": N6}), \
                mock.patch.object(datapath, "_node", return_value=links()), \
                mock.patch.object(datapath, "_apply", side_effect=lambda c, dry: cmds.extend(c) or c):
            ok, detail = datapath.fix_upf_vf_link(dry=True)
        self.assertTrue(ok)
        self.assertEqual(sorted(cmds), ["ip link set enp175s0f0 vf 0 state enable",
                                        "ip link set enp175s0f0 vf 1 state enable"])

    def test_the_fixer_is_a_noop_when_up(self):
        with mock.patch.object(datapath, "upf_facts", return_value={"n3_mac": N3, "n6_mac": N6}), \
                mock.patch.object(datapath, "_node", return_value=links("enable")):
            self.assertEqual(datapath.fix_upf_vf_link(dry=True), (True, "the UPF's VFs are up already (no-op)"))

    def test_it_is_a_typed_action(self):
        self.assertIn("fix-upf-vf-link", datapath.FIXERS)
        self.assertIn("fix-upf-vf-link", toolbox.TOOLS if hasattr(toolbox, "TOOLS") else str(vars(toolbox)))

    def test_install_and_boot_keep_the_vfs_up(self):
        sh = netplan.script({"vfs_on": "enp175s0f0"})
        self.assertIn("ip link set enp175s0f0 vf 0 state enable", sh)
        self.assertIn("ip link set enp175s0f0 vf 1 state enable", sh)


if __name__ == "__main__":
    unittest.main()
