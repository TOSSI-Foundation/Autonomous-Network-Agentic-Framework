# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
kubectl_access.py — kubectl and sudo kubectl work right after ./tossi install, with no command to run by hand
(operator 2026-12-05 four: "no user wants to do this, they directly want to run sudo kubectl get pods or kubectl get
pods"). The install runs as root with the person's HOME (sudo -E), so an earlier install left ~/.kube/config owned by
root (unreadable for the person) and root without one. Run at the end of every install: a server installed before this
is repaired too.

Only this cluster's kubeconfig is touched: a missing one is made, one with the same content gets the right owner; a
kubeconfig with other content (the person's own, for another cluster) is left as it is.
"""
from __future__ import annotations

import os
import shutil

ADMIN = "/etc/kubernetes/admin.conf"


def _same(a: str, b: str) -> bool:
    try:
        with open(a, "rb") as x, open(b, "rb") as y:
            return x.read() == y.read()
    except OSError:
        return False


def ensure(home: str | None, admin: str = ADMIN, root: tuple[str, int, int] = ("/root", 0, 0)) -> list[str]:
    """-> who got kubectl now (their home folders), [] when nothing changed or there is no cluster here."""
    if not os.path.isfile(admin):
        return []
    want: list[tuple[str, int, int]] = []
    if home and os.path.isdir(home):
        st = os.stat(home)
        want.append((home, st.st_uid, st.st_gid))      # whoever owns that home folder
    if not home or os.path.realpath(home) != os.path.realpath(root[0]):
        want.append(root)
    done = []
    for h, uid, gid in want:
        d, f = os.path.join(h, ".kube"), os.path.join(h, ".kube", "config")
        try:
            if os.path.exists(f) and not _same(f, admin):
                continue                               # someone's own kubeconfig: never replaced
            changed = False
            if not os.path.isdir(d):
                os.makedirs(d, mode=0o700)
                changed = True
            if not os.path.exists(f):
                shutil.copyfile(admin, f)
                changed = True
            for p, mode in ((d, 0o700), (f, 0o600)):
                st = os.stat(p)
                if (st.st_uid, st.st_gid) != (uid, gid):
                    os.chown(p, uid, gid)
                    changed = True
                if st.st_mode & 0o777 != mode:
                    os.chmod(p, mode)
                    changed = True
            if changed:
                done.append(h)
        except OSError:
            continue                                   # one home that cannot be written: the other still works
    return done
