# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
fleet.py — the stack catalog, and the access TossiANAF gets on the cluster of a stack it watches (design §16.4-16.5).

When the operator watches a stack on a server, the infra agent on the TossiANAF host sets up that cluster ONCE over SSH,
with the server's own admin kubectl: a namespace `<tag>-access` with one ServiceAccount per agent role, bound to the
rules the stack catalog gives that role on the stack's namespaces. It then mints a short-lived token per role
(rotated before expiry) and hands the master a kubeconfig for it; the master keeps it in a Secret that only that agent
instance mounts. TossiANAF never uses the server's admin kubeconfig after this, and no token is ever logged.
"""
from __future__ import annotations

import json
import os
import re
import shlex

import yaml
from TossiANAF_core.names import CORE, TAG

CATALOG_PATH = os.getenv("TOSSIANAF_STACK_CATALOG") or os.path.join(os.path.dirname(__file__), "stack_catalog.yaml")
ACCESS_NS = os.getenv("TOSSIANAF_ACCESS_NS", f"{TAG}-access")
TOKEN_S = int(os.getenv("TOSSIANAF_ACCESS_TOKEN_S", str(24 * 3600)))
INFRA = "infra-agent"
_CAT: dict = {"mtime": None, "data": {}}


def catalog() -> dict:
    try:
        mtime = os.stat(CATALOG_PATH).st_mtime
    except OSError:
        return _CAT["data"]
    if mtime != _CAT["mtime"]:
        with open(CATALOG_PATH) as f:
            _CAT.update(mtime=mtime, data=yaml.safe_load(f.read().replace("{core}", CORE)) or {})
    return _CAT["data"]


def stack_spec(stack: str) -> dict | None:
    """The catalog entry of a stack, or None when TossiANAF has no agents for it yet."""
    return (catalog().get("stacks") or {}).get(stack)


def roles_for(stack: str) -> list[str]:
    return list((stack_spec(stack) or {}).get("roles") or [])


def sa_name(role: str) -> str:
    return f"{TAG}-{role}"


def secret_name(server: str, role: str) -> str:
    """The Secret (in TossiANAF's namespace) holding one role's kubeconfig for one server's cluster."""
    return f"{TAG}-access-{server}-{role}"[:253]


def fill(value: str, namespaces: list[str], infra: str) -> str:
    return (str(value).replace("{namespace}", namespaces[0] if namespaces else "")
            .replace("{namespaces}", ",".join(namespaces)).replace("{infra}", infra))


# --- the target cluster's side ---------------------------------------------------------------------------------- #
def rbac_manifest(stacks: dict[str, list[str]], infra_extra: tuple[str, ...] = ()) -> str:
    """The access objects for the watched stacks of one server ({stack: its namespaces}): one ServiceAccount per role of
    those stacks plus the infra agent (the server's executor, on every watched namespace), each bound to its catalog
    rules. Applied with the server's admin kubectl; idempotent."""
    acc = catalog().get("access") or {}
    roles: dict[str, list[str]] = {}
    for stack, nss in stacks.items():
        for role in roles_for(stack):
            roles.setdefault(role, []).extend(nss)
    # the infra agent changes what TossiANAF repairs; a stack whose own ops agent repairs it (catalog `infra: read`: the SMO,
    # the Near-RT RIC) is only watched by it, so two agents never repair the same pod
    read = {ns for st, nss in stacks.items() if (stack_spec(st) or {}).get("infra") == "read" for ns in nss}
    write = {ns for st, nss in stacks.items() if (stack_spec(st) or {}).get("infra") != "read" for ns in nss}
    roles[INFRA] = sorted(write | set(infra_extra))   # + TossiANAF's own, on its host
    docs: list[dict] = [{"apiVersion": "v1", "kind": "Namespace",
                         "metadata": {"name": ACCESS_NS, "labels": {"app.kubernetes.io/managed-by": TAG}}}]
    lab = {"app.kubernetes.io/managed-by": TAG}
    for role, nss in sorted(roles.items()):
        rules = acc.get(role) or {}
        sa = sa_name(role)
        docs.append({"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": sa, "namespace": ACCESS_NS,
                                                                                 "labels": lab}})
        subj = [{"kind": "ServiceAccount", "name": sa, "namespace": ACCESS_NS}]
        for ns in sorted(set(nss)):
            if rules.get("namespaced"):
                docs += [{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                          "metadata": {"name": sa, "namespace": ns, "labels": lab}, "rules": rules["namespaced"]},
                         {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                          "metadata": {"name": sa, "namespace": ns, "labels": lab}, "subjects": subj,
                          "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": sa}}]
        if rules.get("cluster"):
            name = f"{ACCESS_NS}-{role}"
            docs += [{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                      "metadata": {"name": name, "labels": lab}, "rules": rules["cluster"]},
                     {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                      "metadata": {"name": name, "labels": lab}, "subjects": subj,
                      "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": name}}]
    ro = (acc.get(INFRA + "-read") or {}).get("namespaced")
    if ro:
        sa = sa_name(INFRA)
        subj = [{"kind": "ServiceAccount", "name": sa, "namespace": ACCESS_NS}]
        for ns in sorted(read - write - set(infra_extra)):
            docs += [{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                      "metadata": {"name": sa, "namespace": ns, "labels": lab}, "rules": ro},
                     {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                      "metadata": {"name": sa, "namespace": ns, "labels": lab}, "subjects": subj,
                      "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": sa}}]
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": docs})


# the admin kubectl of the server, found the way discovery finds it (servers.DISCOVER_SCRIPT)
_FIND_KUBECTL = r"""
K=""; for c in "/var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml" "k3s kubectl" \
    "microk8s kubectl" "kubectl --kubeconfig /etc/kubernetes/admin.conf" "kubectl"; do
  set -- $c; command -v $1 >/dev/null 2>&1 || [ -x "$1" ] || continue
  if $c get nodes >/dev/null 2>&1; then K="$c"; elif sudo -n $c get nodes >/dev/null 2>&1; then K="sudo -n $c"; fi
  [ -n "$K" ] && break; done
[ -n "$K" ] || { echo "@@ERR no kubectl on this server can administer its cluster"; exit 0; }
"""


def bootstrap_script(roles: list[str]) -> str:
    """Run on the server (over SSH) with rbac_manifest() on stdin: apply it, then print the API's CA and port and one
    fresh token per role. The tokens leave only on this command's stdout, to the infra agent."""
    toks = "\n".join(f'echo "@@TOKEN {r} $($K -n {ACCESS_NS} create token {shlex.quote(sa_name(r))} '
                     f'--duration={TOKEN_S}s)"' for r in roles if re.fullmatch(r"[a-z0-9-]+", r))
    return (_FIND_KUBECTL +
            '$K apply -f - >/tmp/tossi-anaf-access.out 2>&1 || '
            '{ echo "@@ERR apply: $(tail -c 400 /tmp/tossi-anaf-access.out)"; rm -f /tmp/tossi-anaf-access.out; exit 0; }\n'
            'rm -f /tmp/tossi-anaf-access.out\n'
            'echo "@@CA $($K config view --raw --minify -o '
            'jsonpath=\'{.clusters[0].cluster.certificate-authority-data}\')"\n'
            'echo "@@API $($K config view --minify -o jsonpath=\'{.clusters[0].cluster.server}\')"\n' + toks + "\n")


def revoke_script(foreign: bool = False) -> str:
    """Run on a server TossiANAF stops watching: everything the bootstrap created there goes (and every token with it).
    foreign: run from another install's host; a server whose own TOSSI Agents run keeps everything (it is theirs)."""
    own = (f"if $K -n {TAG} get deploy master-agent >/dev/null 2>&1; then echo @@REVOKED; echo @@OWN_AGENTS; exit 0; fi; "
           if foreign else "")
    return (_FIND_KUBECTL + own + f"$K delete ns {ACCESS_NS} --wait=false >/dev/null 2>&1; "
            f"$K delete clusterrolebinding,clusterrole -l app.kubernetes.io/managed-by={TAG} >/dev/null 2>&1; "
            f"for ns in $($K get rolebinding -A -l app.kubernetes.io/managed-by={TAG} -o jsonpath='{{range .items[*]}}"
            f"{{.metadata.namespace}} {{end}}'); do "
            f"$K -n $ns delete rolebinding,role -l app.kubernetes.io/managed-by={TAG} >/dev/null 2>&1; done; "
            f"echo @@REVOKED\n")


def parse_bootstrap(out: str) -> dict:
    """{ca, port, tokens: {role: token}} or {error}."""
    err = re.search(r"^@@ERR (.*)$", out, re.M)
    if err:
        return {"error": err.group(1).strip()[:400]}
    ca = re.search(r"^@@CA (\S+)\s*$", out, re.M)
    api = re.search(r"^@@API (\S+)\s*$", out, re.M)
    toks = {m.group(1): m.group(2) for m in re.finditer(r"^@@TOKEN (\S+) (\S+)\s*$", out, re.M)}
    if not ca or not toks:
        tail = re.sub(r"eyJ[\w.-]+", "<token>", out.strip())[-300:]          # never echo a token, even a partial one
        return {"error": f"the server did not return its CA / tokens: {tail or 'no output'}"}
    port = re.search(r":(\d+)/?$", api.group(1)) if api else None
    return {"ca": ca.group(1), "port": int(port.group(1)) if port else 6443, "tokens": toks}


def kubeconfig(server: str, address: str, port: int, ca: str, token: str, namespace: str) -> str:
    """One role's kubeconfig for a server's cluster: its API by the address TossiANAF reaches the server at, its own CA,
    the role's token. tls-server-name 'kubernetes' is in every API certificate, whatever address reaches it."""
    host = f"[{address}]" if ":" in address else address
    return yaml.safe_dump({
        "apiVersion": "v1", "kind": "Config", "current-context": server,
        "clusters": [{"name": server, "cluster": {"server": f"https://{host}:{int(port)}",
                                                  "certificate-authority-data": ca, "tls-server-name": "kubernetes"}}],
        "users": [{"name": TAG, "user": {"token": token}}],
        "contexts": [{"name": server, "context": {"cluster": server, "user": TAG, "namespace": namespace}}]},
        sort_keys=False)
