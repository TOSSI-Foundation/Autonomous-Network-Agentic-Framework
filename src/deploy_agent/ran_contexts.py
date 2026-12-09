# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
ran_contexts.py — every server the deploy agent reaches that runs Kubernetes is a context of its own in the TOSSI RAN
deploy agent's kubeconfig (deps/ran), named as the server is on the NMS Servers page: the TossiRAN Deploy tab can then
deploy a RAN on any of them, while the RAN deploy agent itself runs once, with the platform.

The server's own admin kubeconfig (kubeadm, RKE2 or K3s) is read over the deploy agent's SSH (root): a cluster address of 127.0.0.1 or
localhost becomes the server's address (the API certificate of a kubeadm cluster names its node address); any other
address is kept as the cluster says it. A server that cannot be read is left out and said, never half written.
"""
from __future__ import annotations

import os
import tempfile
from urllib.parse import urlsplit, urlunsplit

import yaml

KUBECONFIG = "/var/lib/tossi/ran-agent/kubeconfig"
# a server's admin kubeconfig, wherever its Kubernetes keeps it: kubeadm (the release's Kubernetes step), RKE2, K3s
ADMINS = ("/etc/kubernetes/admin.conf", "/etc/rancher/rke2/rke2.yaml", "/etc/rancher/k3s/k3s.yaml")
READ_ADMIN = "for f in " + " ".join(ADMINS) + '; do [ -s "$f" ] && exec cat "$f"; done; exit 3'



def from_server(text: str, name: str, address: str) -> dict:
    """A server's admin kubeconfig as one context named `name` (its cluster and user named the same)."""
    doc = yaml.safe_load(text) or {}
    ctx_name = doc.get("current-context") or ((doc.get("contexts") or [{}])[0].get("name"))
    ctx = next((c for c in doc.get("contexts") or [] if c.get("name") == ctx_name), None)
    if not ctx:
        raise ValueError("no context in its kubeconfig")
    cl = next((c for c in doc.get("clusters") or [] if c.get("name") == ctx["context"].get("cluster")), None)
    us = next((u for u in doc.get("users") or [] if u.get("name") == ctx["context"].get("user")), None)
    if not cl or not us:
        raise ValueError("its kubeconfig names a cluster or user it does not hold")
    cluster = dict(cl["cluster"])
    parts = urlsplit(str(cluster.get("server") or ""))
    if parts.hostname in ("127.0.0.1", "localhost", "::1") and address:
        port = f":{parts.port}" if parts.port else ""
        cluster["server"] = urlunsplit((parts.scheme or "https", f"{address}{port}", parts.path, "", ""))
    return {"clusters": [{"name": name, "cluster": cluster}], "users": [{"name": name, "user": dict(us["user"])}],
            "contexts": [{"name": name, "context": {"cluster": name, "user": name}}]}


def forget(path: str, name: str) -> bool:
    """Takes the context `name` (its cluster and user) out of the kubeconfig at path. -> whether it was there."""
    try:
        with open(path) as fh:
            doc = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        return False
    if not any(c.get("name") == name for c in doc.get("contexts") or []):
        return False
    for key in ("clusters", "users", "contexts"):
        doc[key] = [x for x in doc.get(key) or [] if x.get("name") != name]
    if doc.get("current-context") == name:
        doc["current-context"] = (doc["contexts"][0]["name"] if doc.get("contexts") else "")
    _write(path, doc)
    return True


def merge(path: str, one: dict) -> None:
    """Puts one server's context into the kubeconfig at path (replacing an earlier one of the same name)."""
    try:
        with open(path) as fh:
            doc = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        doc = {}
    doc.setdefault("apiVersion", "v1")
    doc.setdefault("kind", "Config")
    name = one["contexts"][0]["name"]
    for key in ("clusters", "users", "contexts"):
        doc[key] = [x for x in doc.get(key) or [] if x.get("name") != name] + one[key]
    doc.setdefault("current-context", name)
    _write(path, doc)


def _write(path: str, doc: dict) -> None:
    """The kubeconfig written whole or not at all (a temporary file renamed over it), readable by its owner only."""
    d = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".kubeconfig-")
    try:
        with os.fdopen(fd, "w") as fh:
            yaml.safe_dump(doc, fh, sort_keys=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def names(path: str) -> list[str]:
    """The contexts of the kubeconfig at path ([] when there is none)."""
    try:
        with open(path) as fh:
            doc = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        return []
    return [str(c.get("name")) for c in doc.get("contexts") or [] if c.get("name")]


def refresh(listing: list[dict], run_for, path: str = KUBECONFIG, known: set[str] | None = None) -> list[str]:
    """Every reachable server that runs Kubernetes, as a context of the RAN deploy agent (when it is installed here):
    -> what was done, one line per server ("five: added", "seven: not added (why)").
    `known`: every server name the Servers page has now. A context of a server not in it is taken out (operator
    2026-12-09: a server stayed on RAN Deploy after it left the Servers page). None (the NMS did not answer): nothing is
    taken out on a guess. A server still on the page but not connected keeps its context; the NMS shows it greyed out."""
    if not os.path.isdir(os.path.dirname(path)):
        return []                                   # the RAN deploy agent is not installed here
    out = []
    for t in listing:
        if t.get("host") or not t.get("connected"):
            continue                                # this server is "host" (the platform's step); unreached ones wait
        try:
            rc, text = run_for(t)(READ_ADMIN, 30)
            if "a password is required" in text or "a terminal is required" in text:
                # a login other than root runs every command through sudo -n (runner.Ssh): without passwordless sudo
                # nothing can be read there, Kubernetes or not
                out.append(f"{t['name']}: not added ({t.get('user') or 'its SSH user'} needs passwordless sudo there)")
                continue
            if rc != 0 or not text.strip():
                # exit 3 = the server answered and has no admin kubeconfig at all: an entry of it from before (its
                # Kubernetes removed, live 2026-11-18: three's RKE2 uninstalled) is taken out, so TossiRAN offers to
                # install Kubernetes there instead of a server it cannot reach. An SSH failure removes nothing
                if rc == 3 and forget(path, t["name"]):
                    out.append(f"{t['name']}: removed (no Kubernetes there any more)")
                out.append(f"{t['name']}: no Kubernetes there yet")
                continue
            merge(path, from_server(text, t["name"], str(t.get("address") or "")))
            out.append(f"{t['name']}: added")
        except Exception as e:  # noqa: BLE001 — that server is left out; the others go on
            out.append(f"{t['name']}: not added ({type(e).__name__})")
    if known is not None:
        for name in names(path):
            if name != "host" and name not in known and forget(path, name):
                out.append(f"{name}: removed (no longer on the Servers page)")
    return out
