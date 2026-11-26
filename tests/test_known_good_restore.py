# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
After a reboot (or a wiped network) a server goes back to the state its stack served with, fast: the cluster service
first, then every recorded host dependency (TossiANAF_core.stackdeps decides what they are, from each workload's own spec
and config — tests/test_stackdeps.py), then pods in a back-off they no longer need (operator 2026-10-21).
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import known_good_restore as kgr  # noqa: E402


class Server:
    """A rebooted server: cluster stopped; the dependency survey reports what differs from the records."""

    def __init__(self):
        self.cluster, self.cmds = "inactive", []
        self.deps = [{"kind": "nic", "key": "gnbaccess", "ok": False, "fixable": True, "evidence": "interface gone",
                      "dep": {"kind": "nic"}},
                     {"kind": "vfs", "key": "enp175s0f1", "ok": False, "fixable": True, "evidence": "VFs none",
                      "dep": {"kind": "vfs"}, "unit": "tossi-anaf-vfs-enp175s0f1.service"},
                     {"kind": "nic", "key": "eno2", "ok": False, "fixable": False, "evidence": "no carrier",
                      "dep": {"kind": "nic"}}]

    def __call__(self, cmd):
        self.cmds.append(cmd)
        if "@@CL" in cmd:
            return f"@@CL rke2-server enabled {self.cluster}\n@@NIC eno1 up 1500 192.168.1.113/24,\n"
        if "systemctl start --no-block rke2-server" in cmd:
            self.cluster = "active"
        return ""


def test_a_rebooted_server_gets_its_cluster_then_its_recorded_dependencies_back(monkeypatch):
    monkeypatch.setattr(kgr.time, "sleep", lambda s: None)
    s = Server()
    bad = {f"{d['kind']}:{d['key']}" for d in kgr.drift(s, deps=lambda: s.deps) if not d["ok"]}
    assert bad == {"cluster:rke2-server", "nic:gnbaccess", "vfs:enp175s0f1", "nic:eno2"}
    seen = []

    def apply_deps(items, dry):
        seen.extend(f"{d['kind']}:{d['key']}" for d in items)
        for d in s.deps:
            if d["fixable"]:
                d["ok"] = True
        return True, ["gnbaccess put back", "VFs set"], [("nic", "gnbaccess", "ip link add ..."),
                                                          ("vfs", "enp175s0f1", "VFs as recorded")]
    ok, msg = kgr.restore(s, apply_deps, deps=lambda: s.deps)
    assert ok and "started rke2-server" in msg and "gnbaccess put back" in msg
    assert seen == ["nic:gnbaccess", "vfs:enp175s0f1"]                      # never what software cannot restore
    assert s.cmds.index("systemctl start --no-block rke2-server.service") < len(s.cmds)


def test_nothing_differs_nothing_is_done():
    s = Server()
    s.cluster, s.deps = "active", []
    assert kgr.restore(s, lambda i, d: (True, [], []), deps=lambda: []) == \
        (True, "no-op: this server matches the state its stack served with")


def test_a_cluster_stuck_activating_is_restarted_not_left_waiting(monkeypatch):
    """Live 2026-10-21: after the reboot rke2 sat 'activating' for 7 min (static-pod check broken by the boot-time clock
    step); a restart made it ready in 50 s."""
    monkeypatch.setattr(kgr.time, "sleep", lambda s: None)

    class Stuck(Server):
        def __call__(self, cmd):
            if "@@CL" in cmd and self.cluster != "active":
                self.cmds.append(cmd)
                # monotonic, as the host reports it: up 1000 s, activating since 580 s after boot
                return ("@@CLK 0 1000.0 -\n@@CL rke2-server enabled activating StateChangeTimestampMonotonic=580000000 "
                        "NRestarts=0 ActiveEnterTimestampMonotonic=0 \n@@NIC eno1 up 1500 192.168.1.113/24,\n")
            if "systemctl restart --no-block rke2-server" in cmd:
                self.cluster = "active"
            return super().__call__(cmd)
    s = Stuck()
    s.deps = []
    d = next(x for x in kgr.drift(s) if x["kind"] == "cluster")
    assert d["ok"] is False and d["restart"] and "activating for 420s" in d["evidence"]
    ok, msg = kgr.restore(s, lambda i, dry: (True, [], []))
    assert "restarted rke2-server (stuck activating)" in msg


def test_the_restore_code_holds_no_site_value():
    src = open(os.path.join(os.path.dirname(__file__), "..", "src", "TossiANAF_core", "known_good_restore.py")).read()
    for site in ("enp175", "Server_", "192.168", "ofh", "7.2", "fronthaul_pf", "linuxptp"):
        assert site not in src, site
