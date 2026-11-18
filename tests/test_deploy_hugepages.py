# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Addition #2 C — host leftovers: the hugepages the deploy agent reserved for BESS DPDK / CNDP are given back once the
user plane in place does not use them, only after every step and the UPF's health passed (a fallback to DPDK needs them
until then), only its own, and never while in use. Live 2026-10-31, server one: its default hugepage size is 1 GB
(hugepagesz=1G hugepages=40 on the kernel command line, all free under eUPF) — vm.nr_hugepages IS that pool, so the
2 MB pool is always named by its own path, both to reserve and to give back."""
import base64
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from deploy_agent import upf_modes as um  # noqa: E402
from test_deploy_agent import SUB, Server, bp_with, deployer  # noqa: E402

ONE_GB_HOST = "@@DEFAULT_KB 1048576\n@@HP2M 0 0\n"                         # server one today: no 2 MB pages, not ours


def _read(own=("unit",), nr=1024, free=1024, default_kb=2048):
    return "".join(f"@@OWN {o}\n" for o in own) + f"@@DEFAULT_KB {default_kb}\n@@HP2M {nr} {free}\n"


def test_its_own_free_2mb_pages_are_given_back_when_the_user_plane_does_not_use_them():
    p = um.hugepage_leftovers(_read(), "eupf", "af_xdp")
    assert p["cmds"][-1] == f"echo 0 > {um.HP_2M}" and any("rm -f /etc/systemd/system/" in c for c in p["cmds"])
    assert "1024 x 2 MB" in p["says"] and "2.0 GB" in p["says"]
    assert um.hugepage_leftovers(_read(), "bess", "af_packet")["cmds"]       # BESS without DPDK / CNDP: not needed


def test_a_user_plane_that_uses_them_keeps_them():
    for t, mode in (("bess", "dpdk"), ("bess", "cndp")):
        assert um.hugepage_leftovers(_read(), t, mode) == {"cmds": [], "says": ""}


def test_pages_in_use_by_something_else_are_kept():
    p = um.hugepage_leftovers(_read(nr=1024, free=1000), "eupf", "af_xdp")
    assert p["cmds"] == [] and "24 of 1024 are in use" in p["says"]


def test_hugepages_it_did_not_reserve_are_never_touched():
    p = um.hugepage_leftovers(ONE_GB_HOST, "eupf", "af_xdp")                # the 40 x 1 GB boot pages: not ours
    assert p == {"cmds": [], "says": ""}
    every = " ".join(c for o in (("unit",), ("legacy",), ("unit", "legacy"))
                     for c in um.hugepage_leftovers(_read(own=o, default_kb=1048576), "eupf", "af_xdp")["cmds"])
    assert "vm.nr_hugepages" not in every and "1048576kB" not in every     # never the 1 GB / default pool


def test_the_former_sysctl_file_is_removed_and_its_pages_given_back_only_on_a_2mb_default():
    on_1g = um.hugepage_leftovers(_read(own=("legacy",), nr=0, free=0, default_kb=1048576), "eupf", "af_xdp")
    assert on_1g["cmds"] == [f"rm -f {um.HP_LEGACY}"]                        # it would set the 1 GB pool at boot
    on_2m = um.hugepage_leftovers(_read(own=("legacy",), default_kb=2048), "eupf", "af_xdp")
    assert on_2m["cmds"] == [f"rm -f {um.HP_LEGACY}", f"echo 0 > {um.HP_2M}"]


def test_reserving_names_the_2mb_pool_and_keeps_it_at_boot():
    cmds = um.reserve_2m(2048)
    assert cmds[0] == f"echo 2048 > {um.HP_2M}" and not any("vm.nr_hugepages" in c for c in cmds)
    unit = base64.b64decode(cmds[1].split()[1]).decode()
    assert f"ExecStart=/bin/sh -c 'echo 2048 > {um.HP_2M}'" in unit and f"systemctl enable {um.HP_UNIT}" in cmds[1]
    assert not any(ch in c for c in cmds for ch in "{}")                    # the deploy agent fills {placeholders}
    assert not any(ch in um.HP_READ for ch in "{}")


def test_the_check_reserves_through_the_2mb_pool():
    v = {"hp": {1048576: (0, 0), 2048: (0, 0)}, "mem_avail_kb": 64 * 1048576}
    c = um._hugepages(v, 4)
    assert c["auto"] and c["cmds"] == um.reserve_2m(2048)


# --- in a deploy: only after every step passed, and a leftover never fails it -------------------------------------
class Ours(Server):
    """A server where this agent reserved 2 MB pages for BESS and nothing uses them."""

    def __init__(self, read=None, fail_release=False, **kw):
        super().__init__(**kw)
        self.read, self.fail_release = read if read is not None else _read(), fail_release

    def __call__(self, cmd, timeout=600):
        if "@@OWN" in cmd:
            self.cmds.append(cmd)
            return 0, self.read
        if cmd.startswith("echo 0 >") and self.fail_release:
            self.cmds.append(cmd)
            return 1, "Permission denied"
        return super().__call__(cmd, timeout)


def _eupf_bp():
    bp = bp_with()
    bp["upf"].update(type="eupf", mode="af_xdp")
    return bp


def test_a_deploy_gives_them_back_after_the_core_is_healthy():
    srv = Ours()
    d, _ = deployer(_eupf_bp(), srv)
    r = d.apply([SUB])
    assert r["ok"]
    i_core, i_back = srv.cmds.index("health core"), srv.cmds.index(f"echo 0 > {um.HP_2M}")
    assert i_core < i_back                                                    # never before the UPF is healthy
    step = next(s for s in r["steps"] if s["step"] == "hugepages")
    assert step["result"] == "removed" and "1024 x 2 MB" in step["detail"]


def test_a_failed_deploy_gives_nothing_back():
    srv = Ours(fail={"core"})
    d, _ = deployer(_eupf_bp(), srv)
    assert not d.apply([SUB])["ok"]
    assert not any(c.startswith("echo 0 >") for c in srv.cmds)               # a fallback may need them


def test_a_release_that_fails_never_fails_the_deploy():
    srv = Ours(fail_release=True)
    d, _ = deployer(_eupf_bp(), srv)
    r = d.apply([SUB])
    assert r["ok"]
    assert "could not give the hugepages back" in next(s for s in r["steps"] if s["step"] == "hugepages")["detail"]
