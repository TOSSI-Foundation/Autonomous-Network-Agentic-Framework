# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""live 2026-11-30: the core step stopped at apt (the Ubuntu archive did not answer) before any UPF task; the agent
said af_xdp cannot run and switched to af_packet. A stop before the network functions is never the UPF mode's fault."""
from deploy_agent import engine


def _log(*tasks, fail):
    out = []
    for t in tasks:
        out += [f"TASK [{t}] ***", "ok: [node1]"]
    out += [f"TASK [{fail}] ***", "fatal: [node1]: FAILED! => {}"]
    return "\n".join(out)


APT = "preflight : install kubernetes.core python prerequisite (python3-kubernetes)"


def test_apt_stop_before_the_nfs_is_not_the_upf():
    log = _log("preflight : verify helm is available on master node", "preflight : check installed helm plugins", fail=APT)
    assert engine._before_nfs(log) == APT


def test_stop_at_the_deploy_can_be_the_upf():
    assert engine._before_nfs(_log("preflight : x", fail="core : deploy tossi 5gc")) == ""


def test_stop_after_the_deploy_can_be_the_upf():
    assert engine._before_nfs(_log("core : deploy tossi 5gc", fail="core : render something")) == ""


def test_stop_at_a_upf_task_is_the_upf():
    assert engine._before_nfs(_log("preflight : x", fail="core : attach the eUPF XDP program")) == ""


def test_no_failure_says_nothing():
    assert engine._before_nfs("TASK [core : x] ***\nok: [node1]") == ""
