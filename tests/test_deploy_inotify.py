# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The file-watch limits (deploy_agent/preflight.py): low ones are raised and kept at boot, set-up ones are left alone,
unreadable ones never block an install.
Run:  python3 -m pytest tests/test_deploy_inotify.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from deploy_agent import preflight  # noqa: E402


def checks(inotify):
    def run(cmd):
        if cmd.startswith("sysctl -n fs.inotify"):
            return 0, inotify.get("instances" if "instances" in cmd else "watches", "")
        return 0, {"id -u": "0", "nproc": "12"}.get(cmd, "64")
    return {c["name"]: c for c in preflight.run({"preflight": {}}, run) if c["name"].startswith("fs.inotify")}


def test_ubuntu_defaults_are_raised_and_kept_at_boot():
    c = checks({"instances": "128", "watches": "121459"})
    i = c["fs.inotify.max_user_instances"]
    assert not i["ok"] and i["fixable"] and i["cmds"][0].startswith("sysctl -w fs.inotify.max_user_instances=512")
    assert any("/etc/sysctl.d/90-tossi-inotify.conf" in x for x in i["cmds"])
    assert not c["fs.inotify.max_user_watches"]["ok"]


def test_set_up_limits_are_left_alone():
    assert all(x["ok"] for x in checks({"instances": "8192", "watches": "1048576"}).values())


def test_unreadable_limits_never_block():
    assert all(x["ok"] for x in checks({}).values())


def test_raised_without_asking_or_a_line_and_never_stops_a_deploy():
    i = checks({"instances": "128", "watches": "121459"})["fs.inotify.max_user_instances"]
    assert i["auto"] and i["quiet"] and i["soft"]
    assert all(c.endswith("|| true") for c in i["cmds"])          # a kernel that refuses: no failed step
