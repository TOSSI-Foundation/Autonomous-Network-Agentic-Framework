# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A fake world for the deploy tests: kubectl, helm, sudo, curl, git, df ... are scripts that log what they were asked and answer
from files; the ric-dep checkout is a folder whose bin/install behaves as the scenario says. Nothing real is touched: the fake
`sudo` never runs what it is given, the fake `helm` and `kubectl` never reach a cluster, and the chart repository's server is a
`sleep`. The fake `ssh` records how it was called and runs the remote command HERE, in the fake world, with its stdin: so a deploy
on "another server" goes through the real RemoteRunner (its wrapper, its prelude, its script on stdin) end to end."""
from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from pathlib import Path

from ric_agent import images
from ric_agent.images import DEFAULT_HUB

# What a fake world's PATH may reach besides its own fakes: plain coreutils, never git, helm, curl, kubectl or sudo of the real host
# (a server "without git" must really have none, and a test must never run the host's real tools)
SYSTEM_TOOLS = ("base64", "chmod", "seq", "bash", "sh", "env", "python3", "cat", "sleep", "grep", "wc", "awk", "cut", "rev", "touch", "rm", "cp", "mkdir", "dirname", "basename",
                "tail", "head", "sed", "uname", "date", "ls", "mktemp", "tr", "sort", "tee", "readlink", "true", "false", "test", "mv", "ln", "kill")

M_RECIPE = """common:
  releasePrefix: r1
extsvcplt:
  ricip: "10.0.0.1"
  auxip: "10.0.0.1"
prometheus:
  enabled: true
a1mediator:
  image:
    registry: "nexus3.o-ran-sc.org:10002/o-ran-sc"
    name: ric-plt-a1
    tag: 3.2.3
o1mediator:
  image:
    registry: "nexus3.o-ran-sc.org:10002/o-ran-sc"
    name: ric-plt-o1
    tag: 0.6.4
"""


def _script(path: Path, body: str, shebang: str = "#!/bin/bash\n") -> None:
    path.write_text(shebang + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def dns_pod() -> dict:
    """The cluster's DNS, which any real cluster has."""
    return {"metadata": {"namespace": "kube-system", "name": "coredns-1"}, "spec": {"containers": [{"name": "c"}]},
            "status": {"phase": "Running", "containerStatuses": [{"name": "c", "ready": True, "restartCount": 0, "state": {"running": {}}}]}}


def pod(ns: str, name: str, ok: bool = True, reason: str = "CrashLoopBackOff", job: str | None = None, phase: str | None = None) -> dict:
    st = ({"phase": "Running", "containerStatuses": [{"name": "c", "ready": True, "restartCount": 0, "state": {"running": {}}}]} if ok else
          {"phase": "Running", "containerStatuses": [{"name": "c", "ready": False, "restartCount": 5, "state": {"waiting": {"reason": reason}}}]})
    md = {"namespace": ns, "name": name}
    if job:
        md["ownerReferences"] = [{"kind": "Job", "name": job}]
        st = {"phase": phase or "Succeeded"}
    return {"metadata": md, "spec": {"containers": [{"name": "c"}]}, "status": st}


class World:
    def __init__(self, scenario: str = "ok", k8s: str = "v1.32.8", missing: tuple = (), no_cluster: bool = False):
        from ric_agent import preflight as _pf
        _pf._HUB_OK.clear()          # each world asks Docker Hub afresh: the agent's 10-minute memory of found images is per run
        self.root = Path(tempfile.mkdtemp(prefix="ric-test-"))
        self.remote, self.itdep = self.root / "remote", self.root / "it-dep"
        self.bin, self.fake, self.dep, self.state = self.root / "bin", self.root / "fake", self.root / "ric-dep", self.root / "state"
        for d in (self.bin, self.fake, self.fake / "stash"):
            d.mkdir()
        (self.fake / "scenario").write_text(scenario)          # per attempt: ok | crash | pullfail, comma separated
        (self.fake / "attempt").write_text("0")
        (self.fake / "pods.json").write_text(json.dumps({"items": []}))
        (self.fake / "pvs.json").write_text(json.dumps({"items": [
            {"metadata": {"name": "pv-ricplt-e2term-alpha"}, "spec": {"storageClassName": "local-storage", "claimRef": {"namespace": "ricplt"}}},
            {"metadata": {"name": "smo-pv-1"}, "spec": {"storageClassName": "smo-storage", "claimRef": {"namespace": "nonrtric"}}},
            {"metadata": {"name": "other-pv"}, "spec": {"storageClassName": "local", "claimRef": {"namespace": "tossi-core"}}}]}))
        (self.fake / "curl-map.json").write_text(json.dumps([{"sub": "/a1mediator/A1-P/v2/policytypes", "code": 200, "body": "[]"}]))
        # the fake Docker Hub: it holds the 18 images of the RIC under the default hub, same tags as their sources, and nothing else
        (self.fake / "hub-images.json").write_text(json.dumps([f"{n}:{tg}" for n, tg in images.hub_images(DEFAULT_HUB)]))
        self.k8s = k8s
        (self.root / "sys").mkdir()
        for tool in SYSTEM_TOOLS:
            real = shutil.which(tool, path="/usr/bin:/bin")
            if real:
                (self.root / "sys" / tool).symlink_to(real)
        self._fakes()
        self._dep()
        self._itdep()
        if no_cluster:                                     # an empty server: kubectl reaches no cluster until setup_k8s.sh makes one
            (self.fake / "late-bin").mkdir()
            (self.bin / "kubectl").rename(self.fake / "late-bin" / "kubectl")
            _script(self.bin / "kubectl", 'echo "The connection to the server was refused" >&2; exit 1\n')
        for t in missing:                                      # a tool the server lacks: the fake `sudo apt-get install` brings it back
            (self.bin / t).rename(self.fake / "stash" / t)
        self.env = {"PATH": f"{self.bin}:{self.root / 'sys'}", "FAKE": str(self.fake), "TOSSI_RIC_EXTRA_PATH": str(self.bin), "TOSSI_RIC_RETRY_S": "0"}      # no real folder of the host, and no empty PATH element

    # ---- what the tests look at
    def calls(self, name: str = "kubectl") -> list[str]:
        p = self.fake / f"{name}.log"
        return p.read_text().splitlines() if p.exists() else []

    def ran(self, marker: str) -> int:
        p = self.fake / "markers"
        return sum(1 for x in (p.read_text().splitlines() if p.exists() else []) if x == marker)

    def markers(self) -> list[str]:
        p = self.fake / "markers"
        return p.read_text().splitlines() if p.exists() else []

    def ssh_calls(self) -> list[str]:
        return self.calls("ssh")

    def set_pods(self, items: list[dict]) -> None:
        (self.fake / "pods.json").write_text(json.dumps({"items": items}))

    def hub_holds(self, *refs: str) -> None:
        """The fake Docker Hub holds exactly these "<namespace>/<name>:<tag>" (the admin team has pushed only those)."""
        (self.fake / "hub-images.json").write_text(json.dumps(list(refs)))

    def hub_drops(self, *refs: str) -> None:
        held = json.loads((self.fake / "hub-images.json").read_text())
        (self.fake / "hub-images.json").write_text(json.dumps([r for r in held if r not in refs]))

    def route(self, sub: str, code: int, body: str = "", fail_first: int = 0) -> None:
        """What curl answers for a URL containing `sub` (code 0 = no answer at all); the first `fail_first` calls get a 404."""
        m = json.loads((self.fake / "curl-map.json").read_text())
        m.insert(0, {"sub": sub, "code": code, "body": body, "fail_first": fail_first})
        (self.fake / "curl-map.json").write_text(json.dumps(m))

    def svc(self, ns: str, name: str, node_port: int) -> None:
        p = self.fake / "svc.json"
        items = json.loads(p.read_text())["items"] if p.exists() else []
        items.append({"metadata": {"namespace": ns, "name": name}, "spec": {"type": "NodePort", "ports": [{"port": 80, "nodePort": node_port}]}})
        p.write_text(json.dumps({"items": items}))

    def namespaces(self, *names: str, phase: str = "Active") -> None:
        (self.fake / "ns.json").write_text(json.dumps({"items": [{"metadata": {"name": n}, "status": {"phase": phase}} for n in names]}))

    def units(self, *names: str) -> None:
        """The systemd units this fake server has (`systemctl cat <unit>` succeeds for them only)."""
        (self.fake / "units").write_text("\n".join(names) + "\n")

    def processes(self, *names: str) -> None:
        (self.fake / "ps.txt").write_text("\n".join(names) + "\n")

    def helm_charts(self, *charts: str) -> None:
        """The Helm releases of the fake cluster, by chart ("tossi-ptp-0.1.0")."""
        (self.fake / "helm_list.json").write_text(json.dumps([{"name": f"rel{i}", "namespace": "default", "revision": "1", "status": "deployed", "chart": c,
                                                                 "app_version": "1"} for i, c in enumerate(charts)], separators=(",", ":")))

    def deployments(self, *refs: str) -> None:
        """The Deployments of the fake cluster as "namespace/name"."""
        (self.fake / "deploys.txt").write_text("\n".join(refs) + "\n")

    def ingressclasses(self, *names: str) -> None:
        (self.fake / "ic.json").write_text(json.dumps({"items": [{"metadata": {"name": n}} for n in names]}))

    # ---- the fake commands
    def _fakes(self) -> None:
        b, f = self.bin, '"$FAKE"'
        node = {"items": [{"metadata": {"name": "n1"}, "spec": {}, "status": {"conditions": [{"type": "Ready", "status": "True"}],
                                                                              "addresses": [{"type": "InternalIP", "address": "10.9.9.9"}],
                                                                              "allocatable": {"cpu": "64", "memory": "262144000Ki", "pods": "110"}}}]}
        (self.fake / "nodes.json").write_text(json.dumps(node))
        (self.fake / "ns.json").write_text(json.dumps({"items": []}))
        (self.fake / "dns.json").write_text(json.dumps(dns_pod()))
        _script(b / "kubectl", f'''echo "$*" >> {f}/kubectl.log
case "$*" in
  "config current-context") echo fake-ctx;;
  "config get-contexts -o name") echo fake-ctx; echo other-ctx;;
  "config view --minify -o jsonpath={{.clusters[0].cluster.server}}") echo "https://10.9.9.9:6443";;
  "version -o json") echo '{{"serverVersion":{{"gitVersion":"{self.k8s}"}}}}';;
  "get nodes -o json") cat {f}/nodes.json;;
  "get pods -A -o json") python3 -c "import json;d=json.load(open('$FAKE/pods.json'));d['items'].insert(0,json.load(open('$FAKE/dns.json')));print(json.dumps(d))";;
  auth\\ can-i*) cat {f}/rights 2>/dev/null || echo yes;;
  "get crd -o name") cat {f}/crd.txt 2>/dev/null;;
  "get clusterrole -o name") cat {f}/clusterrole.txt 2>/dev/null;;
  "get clusterrolebinding -o name") cat {f}/clusterrolebinding.txt 2>/dev/null;;
  "get validatingwebhookconfiguration -o name") cat {f}/webhook.txt 2>/dev/null;;
  "get nodes") echo "n1 Ready";;
  "get ns -o json") cat {f}/ns.json;;
  get\\ ns\\ *\\ -o\\ name) grep -q "\\"name\\": \\"$3\\"" {f}/ns.json && echo "namespace/$3" || exit 1;;
  get\\ deploy\\ *\\ -o\\ name) grep -qx "$5/$3" {f}/deploys.txt 2>/dev/null && echo "deployment.apps/$3" || exit 1;;
  "get ns kube-system -o jsonpath={{.metadata.uid}}") echo "uid-kube-system-1";;
  "get svc -A -o json") cat {f}/svc.json 2>/dev/null || echo '{{"items": []}}';;
  "get ingressclass -o json") cat {f}/ic.json 2>/dev/null || echo '{{"items": []}}';;
  get\\ events\\ *) cat {f}/events.json 2>/dev/null || echo '{{"items": []}}';;
  "get pv -o json") cat {f}/pvs.json;;
  get\\ ns\\ *--no-headers*) ;;
  delete\\ ns\\ *) echo '{{"items": []}}' > {f}/ns.json; echo '{{"items": []}}' > {f}/pods.json; echo "namespaces-deleted" >> {f}/markers;;
  *) ;;
esac
exit 0
''')
        _script(b / "helm", f'''echo "$HELM_CONFIG_HOME|$*" >> {f}/helm.log
case "$*" in
  version*) if [ -f {f}/helm_version ]; then cat {f}/helm_version; else echo v3.18.6; fi;;
  "repo add local "*) touch {f}/repo_local;;
  "repo remove local") rm -f {f}/repo_local;;
  "search repo local/ric-common") [ -f {f}/repo_local ] && echo "local/ric-common 3.3.2";;
  "list -A -o json") cat {f}/helm_list.json 2>/dev/null || echo '[]';;
  delete\\ *) echo "helm-delete $*" >> {f}/markers;;
esac
exit 0
''')
        _script(b / "sudo", f'''echo "sudo $*" >> {f}/sudo.log
[ "$*" = "-n true" ] && [ -f {f}/nosudo ] && exit 1
case "$*" in
  *"apt-get install"*) for t in "$@"; do [ -f {f}/stash/$t ] && cp {f}/stash/$t {b}/$t; done; echo "apt-installed $*" >> {f}/markers;;
  *get.helm.sh*) [ -f {f}/stash/helm ] && cp {f}/stash/helm {b}/helm; echo "helm-installed" >> {f}/markers;;
esac
exit 0
''')          # never runs what it is given: it records it, and "installs" a tool by putting its fake back
        _script(b / "curl", r'''
import json, os, sys
a = sys.argv[1:]
fake = os.environ["FAKE"]
url = next((x for x in a if x.startswith("http")), "")
open(fake + "/curl.log", "a").write(url + "\n")
m = json.load(open(fake + "/curl-map.json"))
counts_p = fake + "/curl-counts.json"
counts = json.load(open(counts_p)) if os.path.exists(counts_p) else {}
code, body = 200, ""
if "auth.docker.io" in url:
    body = '{"token":"t"}'
matched = False
if "registry-1.docker.io/v2/" in url and "/manifests/" in url:
    # the fake Docker Hub: it holds the images in hub-images.json ("<namespace>/<name>:<tag>"), nothing else
    held = set(json.load(open(fake + "/hub-images.json"))) if os.path.exists(fake + "/hub-images.json") else None
    ref = url.split("/v2/", 1)[1].replace("/manifests/", ":")
    if held is not None and ref not in held:
        # what the real Docker Hub does (seen 2026-11-20): a repository that does not exist (or is private) answers 401 to an anonymous
        # pull; a missing tag in a repository that is there answers 404
        code = 404 if ref.rsplit(":", 1)[0] in {h.rsplit(":", 1)[0] for h in held} else 401
for e in m:
    if e["sub"] in url:
        code, body = e["code"], e.get("body", "")
        n = counts.get(e["sub"], 0)
        counts[e["sub"]] = n + 1
        if n < e.get("fail_first", 0):
            code, body = 404, ""
        break
json.dump(counts, open(counts_p, "w"))
if code == 0:
    sys.exit(7)
quiet = "-o" in a and a[a.index("-o") + 1] == "/dev/null"
out = "" if quiet else body
if "-w" in a:
    out += a[a.index("-w") + 1].replace("%{http_code}", str(code)).replace("\\n", "\n")
sys.stdout.write(out)
''', "#!/usr/bin/env python3\n")
        _script(b / "df", 'printf "Filesystem 1G-blocks Used Available Use%% Mounted on\\n/dev/x 900G 20G 780G 3%% /\\n"; exit 0\n')
        _script(b / "id", f'if [ "$1" = "-u" ]; then cat {f}/uid 2>/dev/null || echo 0; else /usr/bin/id "$@"; fi\n')
        # ssh: records how it was called, then runs the remote command here, in the fake world (stdin passes through). A file `ssh_fail`
        # makes it fail the way ssh does (exit 255 and its message).
        _script(b / "ssh", f'''echo "ssh $*" >> {f}/ssh.log
[ -s {f}/ssh_fail ] && {{ cat {f}/ssh_fail >&2; exit 255; }}
cmd="${{@: -1}}"
eval "$cmd"
''')
        _script(b / "nproc", "echo 64\n")
        _script(b / "free", 'printf "              total        used\\nMem:            251           6\\n"\n')
        _script(b / "ip", 'echo "1.1.1.1 via 192.168.1.1 dev eno1 src 10.9.9.9 uid 1000"\n')
        _script(b / "apt-get", f'cat {f}/autoremove 2>/dev/null; exit 0\n')          # `apt-get -s autoremove`: a file lists what it would remove
        _script(b / "systemctl", f'''echo "systemctl $*" >> {f}/systemctl.log
[ "$1" = "cat" ] && {{ grep -qx "$2" {f}/units 2>/dev/null; exit $?; }}
exit 0
''')     # never touches the real services; `cat <unit>` is true only for the units the scenario lists
        _script(b / "ps", f'echo COMMAND; cat {f}/ps.txt 2>/dev/null; exit 0\n')            # `ps -eo comm`: the processes the scenario lists
        _script(b / "hostname", '[ "$1" = "-I" ] && echo "10.9.9.9 172.16.0.1" || echo ric-host\nexit 0\n')
        _script(b / "git", f'''echo "git $*" >> {f}/git.log
case "$*" in
  *rev-parse*) cat {f}/head 2>/dev/null;;
  *"apply --reverse --check"*) [ -f {f}/applied ] || exit 1;;
  *"apply --check"*) [ ! -f {f}/applied ] || exit 1;;
  *" apply "*) touch {f}/applied; echo "patch-applied" >> {f}/markers;;
esac
exit 0
''')

    def _itdep(self) -> None:
        k = self.itdep / "tools" / "setup_k8s" / "scripts"
        k.mkdir(parents=True)
        (self.itdep / ".git").mkdir()
        # the real one asks "remove any existing cluster? (y/N)" and wants SUDO_USER; this one records both, then "installs" kubectl
        _script(k / "setup_k8s.sh", f'''read ans
echo "k8s $* user=$SUDO_USER answer=$ans" >> "$FAKE/markers"
[ -f "$FAKE/late-bin/kubectl" ] && cp "$FAKE/late-bin/kubectl" "{self.bin}/kubectl"
exit 0
''')

    def _dep(self) -> None:
        d = self.dep
        (d / ".git").mkdir(parents=True)
        (d / "RECIPE_EXAMPLE").mkdir()
        (d / "RECIPE_EXAMPLE" / "example_recipe_oran_m_release.yaml").write_text(M_RECIPE)
        (d / "ric-common" / "Common-Template" / "helm" / "ric-common").mkdir(parents=True)
        (d / "bin").mkdir()
        f = '"$FAKE"'
        _script(d / "bin" / "install", f'''echo "install" >> {f}/markers
echo "install-env HELM_CONFIG_HOME=$HELM_CONFIG_HOME" >> {f}/markers
[ -f {f}/repo_local ] && echo "install-repo-up" >> {f}/markers
[ "$1" = "-f" ] && [ -f "$2" ] && echo "install-recipe $2" >> {f}/markers
n=$(( $(cat {f}/attempt) + 1 )); echo $n > {f}/attempt
res=$(cat {f}/scenario | cut -d, -f$n); [ -z "$res" ] && res=$(cat {f}/scenario | rev | cut -d, -f1 | rev)
python3 - "$res" "$FAKE" <<'PY'
import json, sys
res, fake = sys.argv[1], sys.argv[2]
def pod(ns, name, ok=True, reason="CrashLoopBackOff"):
    st = ({{"phase": "Running", "containerStatuses": [{{"name": "c", "ready": True, "restartCount": 0, "state": {{"running": {{}}}}}}]}} if ok else
          {{"phase": "Running", "containerStatuses": [{{"name": "c", "ready": False, "restartCount": 5, "state": {{"waiting": {{"reason": reason}}}}}}]}})
    return {{"metadata": {{"namespace": ns, "name": name}}, "spec": {{"containers": [{{"name": "c"}}]}}, "status": st}}
items = [pod("ricplt", "deployment-ricplt-a1mediator-7d9f8c6b5-abcde", res != "crash"),
         pod("ricplt", "deployment-ricplt-appmgr-6c8d9f7b4-abcde", res != "pullfail", "ImagePullBackOff"),
         pod("ricplt", "r4-infrastructure-kong-56b8744ff9-krxpf"), pod("ricplt", "deployment-ricplt-e2mgr-7d9f845865-228zp"),
         pod("ricinfra", "deployment-tiller-ricxapp-84b87b8c64-xv7zh"),
         {{"metadata": {{"namespace": "ricinfra", "name": "tiller-secret-generator-np5hs", "ownerReferences": [{{"kind": "Job", "name": "tiller-secret-generator"}}]}},
           "status": {{"phase": "Succeeded"}}}}]
if res == "down":      # every pod of the RIC in an error state
    items = [pod(i["metadata"]["namespace"], i["metadata"]["name"], False) for i in items if "ownerReferences" not in i["metadata"]]
if res == "none":      # the install script deployed nothing
    items = []
try:
    extra = int(open(fake + "/extra").read())
except OSError:
    extra = 0
items += [pod("ricplt", "up-5d8c9f7b%d-abcde" % i) for i in range(extra)]
open(fake + "/pods.json", "w").write(json.dumps({{"items": items}}))
PY
[ -f {f}/install_exit ] && exit $(cat {f}/install_exit)
exit 0
''')
