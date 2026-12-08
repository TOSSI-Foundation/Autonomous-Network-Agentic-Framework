# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""kubectl and sudo kubectl work after ./tossi install, with nothing to run by hand (operator 2026-12-05 four)."""
import os

from deploy_agent import kubectl_access


def _setup(tmp_path):
    admin = tmp_path / "admin.conf"
    admin.write_text("apiVersion: v1\nclusters: []\n")
    home, root = tmp_path / "home", tmp_path / "root"
    home.mkdir()
    root.mkdir()
    return str(admin), str(home), str(root)


def test_both_get_a_kubeconfig_and_a_second_run_changes_nothing(tmp_path):
    admin, home, root = _setup(tmp_path)
    me = (os.getuid(), os.getgid())
    assert kubectl_access.ensure(home, admin, (root, *me)) == [home, root]
    for h in (home, root):
        f = os.path.join(h, ".kube", "config")
        assert open(f).read() == open(admin).read() and oct(os.stat(f).st_mode & 0o777) == "0o600"
    assert kubectl_access.ensure(home, admin, (root, *me)) == []


def test_a_wrong_mode_is_repaired(tmp_path):
    admin, home, root = _setup(tmp_path)
    me = (os.getuid(), os.getgid())
    kubectl_access.ensure(home, admin, (root, *me))
    os.chmod(os.path.join(home, ".kube", "config"), 0o644)
    assert kubectl_access.ensure(home, admin, (root, *me)) == [home]


def test_someones_own_kubeconfig_is_never_replaced(tmp_path):
    admin, home, root = _setup(tmp_path)
    os.makedirs(os.path.join(home, ".kube"))
    own = os.path.join(home, ".kube", "config")
    with open(own, "w") as fh:
        fh.write("another cluster")
    kubectl_access.ensure(home, admin, (root, os.getuid(), os.getgid()))
    assert open(own).read() == "another cluster"


def test_no_cluster_nothing_done(tmp_path):
    _, home, root = _setup(tmp_path)
    assert kubectl_access.ensure(home, str(tmp_path / "none"), (root, os.getuid(), os.getgid())) == []
