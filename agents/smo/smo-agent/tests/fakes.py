# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A fake world for the deploy tests: kubectl, helm, sudo, curl, df and git are scripts that log what they were asked and
answer from files; the it/dep checkout is a folder of scripts that behave as the scenario says. Nothing real is touched:
the fake `sudo` never runs what it is given."""
from __future__ import annotations

import json
import os
import stat
import tempfile
from pathlib import Path


ORIG_PATH = os.environ["PATH"]      # each world starts from the real PATH, never from an earlier world's


def _script(path: Path, body: str) -> None:
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def dns_pod() -> dict:
    """The cluster's DNS, which any real cluster has."""
    return {"metadata": {"namespace": "kube-system", "name": "coredns-1"}, "spec": {"containers": [{"name": "c"}]},
            "status": {"phase": "Running", "containerStatuses": [{"name": "c", "ready": True, "restartCount": 0, "state": {"running": {}}}]}}


def pod(ns: str, name: str, ok: bool, cpu: str = "100m") -> dict:
    st = ({"phase": "Running", "containerStatuses": [{"name": "c", "ready": True, "restartCount": 0, "state": {"running": {}}}]} if ok else
          {"phase": "Running", "containerStatuses": [{"name": "c", "ready": False, "restartCount": 5,
                                                      "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]})
    return {"metadata": {"namespace": ns, "name": name}, "spec": {"containers": [{"name": "c", "resources": {"requests": {"cpu": cpu, "memory": "128Mi"}}}]}, "status": st}


class World:
    def __init__(self, scenario: str = "ok", k8s: str = "v1.36.1", no_cluster: bool = False):
        self.root = Path(tempfile.mkdtemp(prefix="smo-test-"))
        self.bin, self.fake, self.dep, self.state = self.root / "bin", self.root / "fake", self.root / "it-dep", self.root / "state"
        for d in (self.bin, self.fake):
            d.mkdir()
        (self.fake / "scenario").write_text(scenario)          # per attempt: "ok" or "fail", comma separated
        (self.fake / "attempt").write_text("0")
        (self.fake / "pods.json").write_text(json.dumps({"items": []}))
        (self.fake / "dns.json").write_text(json.dumps(dns_pod()))
        (self.fake / "pvs.json").write_text(json.dumps({"items": [
            {"metadata": {"name": "smo-pv-1"}, "spec": {"storageClassName": "smo-storage", "claimRef": {"namespace": "nonrtric"}}},
            {"metadata": {"name": "other-pv"}, "spec": {"storageClassName": "local", "claimRef": {"namespace": "tossi-core"}}}]}))
        self.k8s = k8s
        (self.fake / "cmpush_ok").write_text("")          # the cm-push plugin runs (a macOS build would not)
        self._fakes()
        self._pmsfake()
        self._dep()
        if no_cluster:                                     # an empty server: kubectl cannot reach a cluster until the install script makes one
            (self.fake / "late-bin").mkdir()
            (self.bin / "kubectl").rename(self.fake / "late-bin" / "kubectl")
            _script(self.bin / "kubectl", 'echo "The connection to the server was refused" >&2; exit 1\n')
        self.env = {"PATH": f"{self.bin}:{ORIG_PATH}", "FAKE": str(self.fake), "TOSSI_HUB_RETRY_S": "0", "TOSSI_SMO_RETRY_S": "0", "TOSSI_PULL_WAITS": "0 0 0 0"}

    def ssh_scripts(self) -> str:
        """Everything that was sent to a server over ssh (the scripts on stdin)."""
        p = self.fake / "ssh-stdin.log"
        return p.read_text() if p.exists() else ""

    def ssh_calls(self) -> list[str]:
        return self.calls("ssh")

    def calls(self, name: str = "kubectl") -> list[str]:
        p = self.fake / f"{name}.log"
        return p.read_text().splitlines() if p.exists() else []

    def route(self, sub: str, code: int, body: str = "") -> None:
        """What curl prints for a URL that contains `sub` (the target's own curl: the agent asks the PMS and the registries through it)."""
        with (self.fake / "curl_routes").open("a") as fh:
            fh.write(sub + "\t" + body.replace("\n", " ") + "\n")

    def ran(self, marker: str) -> int:
        p = self.fake / "markers"
        return sum(1 for x in (p.read_text().splitlines() if p.exists() else []) if x == marker)

    # ---- the Policy Management Service the chart installs (its two ConfigMaps, its StatefulSet and its pod)
    PMS_BASE = {"config": {"controller": [{"name": "controller1", "baseUrl": "http://sdnc.onap:8282", "userName": "admin", "password": "x"}],
                           "ric": [{"name": "ric1", "baseUrl": "http://a1-sim-osc-0.nonrtric:8085", "controller": "controller1", "managedElementIds": ["kista_1"]},
                                   {"name": "ric2", "baseUrl": "http://a1-sim-std-0.nonrtric:8085", "controller": "controller1", "managedElementIds": ["kista_1"]}],
                           "streams_publishes": {}, "streams_subscribes": {}}}
    PMS_YML = ("app:\n  config-file-schema-path: /application_configuration_schema.json\n  database-enabled: false\n"
               "  filepath: /opt/app/policy-agent/data/application_configuration.json\n  vardata-directory: /var/policy-management-service\n")

    def install_pms(self, uid: str = "uid-smo") -> None:
        """What the PMS chart leaves on the cluster: application.yml pointing at a file that is not there, the data ConfigMap, the pod."""
        def cm(name, data):
            return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": "nonrtric"}, "data": data}
        f = self.fake
        (f / "cm-policymanagementservice-data-configmap.json").write_text(json.dumps(cm("policymanagementservice-data-configmap",
                                                                                      {"application_configuration.json": json.dumps(self.PMS_BASE)})))
        (f / "cm-policymanagementservice-application-configmap.json").write_text(json.dumps(cm("policymanagementservice-application-configmap",
                                                                                              {"application.yml": self.PMS_YML})))
        (f / "sts.json").write_text(json.dumps({"metadata": {"name": "policymanagementservice", "namespace": "nonrtric"}, "spec": {"template": {"spec": {
            "initContainers": [{"name": "copy"}], "containers": [{"name": "container-policymanagementservice"}]}}}}))
        (f / "pod.json").write_text(json.dumps({"metadata": {"name": "policymanagementservice-0", "uid": "uid-pod-1"},
                                                "status": {"phase": "Running", "containerStatuses": [{"name": "container-policymanagementservice", "ready": True}]}}))
        (f / "pmsfile").write_text(json.dumps(self.PMS_BASE))          # the init container's copy of the chart's file, on the volume
        (f / "cluster-uid").write_text(uid)

    def pms_cm(self, which: str = "data") -> dict:
        return json.loads((self.fake / f"cm-policymanagementservice-{which}-configmap.json").read_text())["data"]

    def pms_file(self) -> dict:
        return json.loads((self.fake / "pmsfile").read_text())

    def pms_events(self, kind: str) -> int:
        p = self.fake / "pmsevents"
        return sum(1 for x in (p.read_text().splitlines() if p.exists() else []) if x.split(" ")[0] == kind)

    # ---- what a server looks like to the RAN check (a world is NOT a RAN server until a test says so)
    def install_unit(self, unit: str) -> None:
        with (self.fake / "units").open("a") as fh:
            fh.write(unit + "\n")

    def run_process(self, comm: str) -> None:
        with (self.fake / "ps").open("a") as fh:
            fh.write(comm + "\n")

    def helm_releases(self, *charts: str) -> None:
        (self.fake / "helm-list.json").write_text(json.dumps([{"name": c.rsplit("-", 1)[0], "namespace": "default", "chart": c, "status": "deployed"} for c in charts]))

    def running_pods(self, ns: str, *names: str, phase: str = "Running") -> None:
        """Pods in `ns` (added to the cluster's pods), Running unless `phase` says otherwise."""
        p = self.fake / "pods.json"
        d = json.loads(p.read_text())
        for n in names:
            d["items"].append({"metadata": {"namespace": ns, "name": n}, "spec": {"containers": [{"name": "c"}]}, "status": {"phase": phase}})
        p.write_text(json.dumps(d))

    def namespaces(self, *names: str) -> None:
        (self.fake / "ns.json").write_text(json.dumps({"items": [{"metadata": {"name": n}, "status": {"phase": "Active"}} for n in names]}))

    def deployments(self, *pairs: tuple) -> None:
        (self.fake / "deploy.json").write_text(json.dumps({"items": [{"metadata": {"namespace": ns, "name": n}} for ns, n in pairs]}))

    def set_pods(self, ok: bool) -> None:
        (self.fake / "pods.json").write_text(json.dumps({"items": [pod("nonrtric", "pms-0", ok), pod("smo", "dfc-0", True)]}))

    # ---- the fake commands
    def _fakes(self) -> None:
        b, f = self.bin, '"$FAKE"'
        node = {"items": [{"metadata": {"name": "n1"}, "spec": {}, "status": {"conditions": [{"type": "Ready", "status": "True"}],
                                                                              "addresses": [{"type": "InternalIP", "address": "10.9.9.9"}],
                                                                              "allocatable": {"cpu": "64", "memory": "262144000Ki", "pods": "110"}}}]}
        (self.fake / "nodes.json").write_text(json.dumps(node))
        (self.fake / "ns.json").write_text(json.dumps({"items": []}))
        _script(b / "kubectl", f'''echo "$*" >> {f}/kubectl.log
case "$*" in
  "config current-context") echo fake-ctx;;
  "config get-contexts -o name") echo fake-ctx; echo other-ctx;;
  "version -o json") echo '{{"serverVersion":{{"gitVersion":"{self.k8s}"}}}}';;
  "get --raw /version") cat {f}/version.json 2>/dev/null || echo '{{"major":"1","minor":"32","gitVersion":"{self.k8s}","platform":"linux/amd64"}}';;
  "get nodes -o json") cat {f}/nodes.json;;
  "get nodes") echo "n1 Ready";;
  "get pods -A -o json") python3 -c "import json;d=json.load(open('$FAKE/pods.json'));d['items'].insert(0,json.load(open('$FAKE/dns.json')));print(json.dumps(d))";;
  "get ns -o json") cat {f}/ns.json;;
  "get deploy -A -o json") cat {f}/deploy.json 2>/dev/null || echo '{{"items": []}}';;
  "get svc -A -o json") cat {f}/svc.json 2>/dev/null || echo '{{"items": []}}';;
  get\\ events\\ *) cat {f}/events.json 2>/dev/null || echo '{{"items": []}}';;
  "get pv -o json") cat {f}/pvs.json;;
  auth\\ can-i*) cat {f}/rights 2>/dev/null || echo yes;;
  "get crd -o name") cat {f}/crd.txt 2>/dev/null;;
  "get deploy -A -o name") cat {f}/deploy-names.txt 2>/dev/null;;
  "get sc -o name") cat {f}/sc.txt 2>/dev/null;;
  get\\ ns\\ *--no-headers*) ;;
  get\\ cm\\ *|get\\ sts\\ *|get\\ pod\\ *|patch\\ cm\\ *|exec\\ *|delete\\ pod\\ *|get\\ ns\\ kube-system*) python3 {f}/pmsfake.py "$@"; exit $?;;
  *) ;;
esac
exit 0
''')
        _script(b / "helm", f'''echo "$*" >> {f}/helm.log
case "$*" in
  version*) echo v3.12.3;;
  "plugin list") printf 'NAME VERSION DESCRIPTION\\ndeploy 1.0 x\\nundeploy 1.0 x\\ncm-push 0.11.1 x\\n';;
  "list -A -o json") cat {f}/helm-list.json 2>/dev/null || echo '[]';;
  "cm-push --help") [ -f {f}/cmpush_ok ] || exit 1;;
  "plugin remove cm-push") rm -f {f}/cmpush_ok;;
  "plugin install https://github.com/chartmuseum/helm-push --version v0.11.1") touch {f}/cmpush_ok;;
esac
exit 0
''')
        _script(b / "sudo", f'''echo "sudo $*" >> {f}/sudo.log
[ "$*" = "-n ufw status verbose" ] && cat {f}/ufw 2>/dev/null
exit 0
''')          # never runs what it is given: it only answers the firewall question from a file
        # curl: a host named in the file `curl_fail` cannot be reached; a URL part in `curl_routes` (key TAB body) answers that body. Docker Hub
        # answers for every image by default (the admin team has pushed them); a test lists the ones that are not: a file `hub-missing` (one
        # `repo:tag` per line: 404), `hub-private` (401: the repository is not there yet, or private), or `hub-down` (no answer)
        _script(b / "curl", f'''echo "curl $*" >> {f}/curl.log
for w in $(cat {f}/curl_fail 2>/dev/null); do case "$*" in *"$w"*) echo "curl: (28) timed out" >&2; exit 28;; esac; done
while read -r w n; do [ -n "$w" ] || continue; case "$*" in *"$w"*) c=$(cat {f}/flaky-$w 2>/dev/null || echo 0); echo $((c+1)) > {f}/flaky-$w
  [ "$c" -lt "$n" ] && {{ echo "curl: (28) timed out" >&2; exit 28; }};; esac; done < <(cat {f}/curl_flaky 2>/dev/null)
if [ -f {f}/curl_routes ]; then while IFS="$(printf '\\t')" read -r k v; do case "$*" in *"$k"*) printf '%s' "$v"; exit 0;; esac; done < {f}/curl_routes; fi
for u; do :; done
case "$u" in
  *auth.docker.io/token*) [ -e {f}/hub-down ] && exit 7; echo '{{"token":"fake-token"}}';;
  *registry-1.docker.io/v2/*/manifests/*)
    [ -e {f}/hub-down ] && exit 7
    r=${{u#*/v2/}}; ref="${{r%/manifests/*}}:${{r##*/}}"
    if grep -qxF "$ref" {f}/hub-missing 2>/dev/null; then echo 404; elif grep -qxF "$ref" {f}/hub-private 2>/dev/null; then echo 401; else echo 200; fi;;
  *) echo 200;;
esac
exit 0
''')
        # crictl: every image is here unless a test lists it in `crictl-missing`; a pull of one listed in `crictl-slow`
        # ("<ref> <n>") answers 429 n times first; one in `crictl-bad` is not on the hub
        _script(b / "crictl", f'''echo "crictl $*" >> {f}/crictl.log
ref="${{@: -1}}"; ref="${{ref#docker.io/}}"
case "$1" in
  inspecti) ! grep -qxF "$ref" {f}/crictl-missing 2>/dev/null;;
  pull)
    if grep -qxF "$ref" {f}/crictl-bad 2>/dev/null; then echo "rpc error: failed to resolve reference: $ref: not found"; exit 1; fi
    n=$(sed -n "s|^$ref ||p" {f}/crictl-slow 2>/dev/null); c=$(cat "{f}/slow-$(echo $ref | tr '/:' '__')" 2>/dev/null || echo 0)
    if [ -n "$n" ] && [ "$c" -lt "$n" ]; then echo $((c+1)) > "{f}/slow-$(echo $ref | tr '/:' '__')"; echo "unexpected status from POST request to https://auth.docker.io/token: 429 Too Many Requests"; exit 1; fi
    grep -vxF "$ref" {f}/crictl-missing > {f}/crictl-missing.new 2>/dev/null; mv {f}/crictl-missing.new {f}/crictl-missing 2>/dev/null
    echo "Image is up to date for sha256:0000";;
esac
''')
        # ssh: records how it was called, then runs the remote command here, in the fake world (stdin passes through). A file `ssh_fail`
        # makes it fail the way ssh does (exit 255 and its message).
        _script(b / "ssh", f'''echo "ssh $*" >> {f}/ssh.log
[ -s {f}/ssh_fail ] && {{ cat {f}/ssh_fail >&2; exit 255; }}
cmd="${{@: -1}}"
tee -a {f}/ssh-stdin.log | {{ eval "$cmd"; }}
''')                                   # the script that goes to the server on stdin is kept too: what ran THERE can be asserted
        _script(b / "df", 'printf "Filesystem 1G-blocks Used Available Use%% Mounted on\\n/dev/x 900G 20G 780G 3%% /\\n"; exit 0\n')
        _script(b / "id", f'if [ "$1" = "-u" ]; then cat {f}/uid 2>/dev/null || echo 0; else /usr/bin/id "$@"; fi\n')
        _script(b / "ip", 'echo "1.1.1.1 via 192.168.1.1 dev eno1 src 192.168.1.114 uid 1000"\n')
        _script(b / "nproc", "echo 64\n")
        _script(b / "apt-get", f'cat {f}/autoremove 2>/dev/null; exit 0\n')          # `apt-get -s autoremove`: a file lists what it would remove
        _script(b / "free", 'printf "              total        used\\nMem:            251           6\\n"\n')
        # never touches the real services; `cat UNIT` succeeds only for the units a test installs (a file `units`, one per line)
        _script(b / "systemctl", f'echo "systemctl $*" >> {f}/systemctl.log\n[ "$1" = cat ] && {{ grep -qx "$2" {f}/units 2>/dev/null; exit $?; }}\nexit 0\n')
        _script(b / "ps", f'cat {f}/ps 2>/dev/null; exit 0\n')          # `ps -eo comm`: the process names a test lists in a file `ps`
        _script(b / "hostname", '[ "$1" = "-I" ] && echo "10.9.9.9 172.16.0.1" || echo smo-host\nexit 0\n')
        for t in ("make", "yq", "jq"):
            _script(b / t, f'echo "{t} $*" >> {f}/{t}.log; exit 0\n')
        # git: logs what it was asked; `git apply` is stateful (a file `git-applied` holds the hash of the patch that is on the tree):
        # --reverse --check passes only for the patch that is applied, --check (forward) only when none is, apply/--reverse change the file
        _script(b / "git", f'''echo "git $*" >> {f}/git.log
case " $* " in
  *" apply "*)
    for last; do :; done
    rev=0; chk=0
    case " $* " in *" --reverse "*) rev=1;; esac
    case " $* " in *" --check "*) chk=1;; esac
    h=$(sha1sum "$last" 2>/dev/null | cut -c1-40); st=$(cat {f}/git-applied 2>/dev/null)
    if [ $rev = 1 ] && [ $chk = 1 ]; then [ -n "$h" ] && [ "$st" = "$h" ]; exit $?; fi
    if [ $rev = 1 ]; then : > {f}/git-applied; exit 0; fi
    if [ $chk = 1 ]; then [ -z "$st" ]; exit $?; fi
    echo "$h" > {f}/git-applied; exit 0;;
esac
exit 0
''')

    def _pmsfake(self) -> None:
        """The stateful part of the fake kubectl: what the Policy Management Service objects hold, and what was done to them."""
        (self.fake / "pmsfake.py").write_text('''import json, os, sys, uuid
F = os.environ["FAKE"]
a = sys.argv[1:]
def log(x):
    open(F + "/pmsevents", "a").write(x + "\\n")
def cat(name):
    try:
        sys.stdout.write(open(F + "/" + name).read())
    except OSError:
        print('Error from server (NotFound): not found', file=sys.stderr); sys.exit(1)
if a[:3] == ["get", "ns", "kube-system"]:
    sys.stdout.write(open(F + "/cluster-uid").read() if os.path.exists(F + "/cluster-uid") else "")
elif a[0] == "get" and a[1] == "cm":
    cat("cm-" + a[2] + ".json")
elif a[0] == "get" and a[1] == "sts":
    cat("sts.json")
elif a[0] == "get" and a[1] == "pod":
    left = int(open(F + "/notready").read()) if os.path.exists(F + "/notready") else 0
    pod = json.load(open(F + "/pod.json"))
    if left > 0:
        open(F + "/notready", "w").write(str(left - 1))
        pod["status"]["containerStatuses"][0]["ready"] = False
    print(json.dumps(pod))
elif a[0] == "patch" and a[1] == "cm":
    path = F + "/cm-" + a[2] + ".json"
    if not os.path.exists(path):
        print("Error from server (NotFound)", file=sys.stderr); sys.exit(1)
    cm = json.load(open(path)); cm["data"].update(json.loads(a[a.index("-p") + 1]).get("data", {}))
    json.dump(cm, open(path, "w")); log("patch " + a[2])
elif a[0] == "exec":
    i = a.index("--")
    if a[i + 1:i + 3] == ["sh", "-c"]:                       # kubectl exec -i ... -- sh -c 'cat > FILE': stdin is the new file
        if os.path.exists(F + "/exec-fails"):
            print("error: unable to upgrade connection", file=sys.stderr); sys.exit(1)
        open(F + "/pmsfile", "w").write(sys.stdin.read()); log("write " + a[i + 3])
    elif a[i + 1] == "cat":
        cat("pmsfile")
elif a[0] == "delete" and a[1] == "pod":
    pod = json.load(open(F + "/pod.json")); pod["metadata"]["uid"] = "uid-" + uuid.uuid4().hex[:6]
    json.dump(pod, open(F + "/pod.json", "w")); log("restart " + a[2])
''')

    def _dep(self) -> None:
        s = self.dep / "smo-install" / "scripts"
        for d in ("layer-0", "layer-2", "sub-scripts", "packages/pre-configuration"):
            (s / d).mkdir(parents=True)
        (self.dep / "smo-install" / "helm-override" / "standalone-nonrtric").mkdir(parents=True)
        (self.dep / "smo-install" / "helm-override" / "standalone-nonrtric" / "onap-flavour-config.yaml").write_text(
            "cps:\n  enabled: false\nstrimzi:\n  enabled: false\n")
        (s / "packages/pre-configuration/smo-sc.yaml").write_text("kind: StorageClass\n")
        k = self.dep / "tools" / "setup_k8s" / "scripts"
        k.mkdir(parents=True)
        # the real one asks "remove any existing cluster? (y/N)" and wants SUDO_USER; this one records both, then "installs" kubectl
        _script(k / "setup_k8s.sh", f'''read ans
echo "k8s $* user=$SUDO_USER answer=$ans" >> "$FAKE/markers"
ln -sf "$FAKE/late-bin/kubectl" "{self.bin}/kubectl"
exit 0
''')
        f = '"$FAKE"'
        _script(s / "layer-0/0-setup-helm3.sh", f'echo setup >> {f}/markers; exit 0\n')
        _script(s / "layer-2/2-install-oran.sh", f'''echo "install $*" >> {f}/markers
n=$(( $(cat {f}/attempt) + 1 )); echo $n > {f}/attempt
res=$(cat {f}/scenario | cut -d, -f$n); [ -z "$res" ] && res=$(cat {f}/scenario | rev | cut -d, -f1 | rev)
python3 - "$res" "$FAKE" <<'PY'
import json, sys
res, fake = sys.argv[1], sys.argv[2]
def pod(ns, name, ok, reason="CrashLoopBackOff"):
    st = ({{"phase": "Running", "containerStatuses": [{{"name": "c", "ready": True, "restartCount": 0, "state": {{"running": {{}}}}}}]}} if ok else
          {{"phase": "Running", "containerStatuses": [{{"name": "c", "ready": False, "restartCount": 5, "state": {{"waiting": {{"reason": reason}}}}}}]}})
    return {{"metadata": {{"namespace": ns, "name": name}}, "spec": {{"containers": [{{"name": "c"}}]}}, "status": st}}
try:
    extra = int(open(fake + "/extra").read())
except OSError:
    extra = 0
items = [pod("nonrtric", "pms-0", res == "ok", "ImagePullBackOff" if res == "pullfail" else "CrashLoopBackOff"), pod("smo", "dfc-0", True)]
items += [pod("onap", "up-5d8c9f7b%d-abcde" % i, True) for i in range(extra)]
open(fake + "/pods.json", "w").write(json.dumps({{"items": items}}))
# the umbrella releases the real install leaves (Helm), next to any the test put there
try:
    rel = json.load(open(fake + "/helm-list.json"))
except (OSError, ValueError):
    rel = []
have = {{r["name"] for r in rel}}
rel += [{{"name": n, "namespace": ns, "chart": n + "-1.0.0", "status": "deployed"}}
        for n, ns in (("oran-nonrtric", "nonrtric"), ("oran-smo", "smo"), ("onap", "onap")) if n not in have]
open(fake + "/helm-list.json", "w").write(json.dumps(rel))
PY
exit 0
''')
        for n in ("uninstall-onap", "uninstall-nonrtric", "uninstall-smo", "uninstall-simulators", "uninstall-cicd"):
            _script(s / "sub-scripts" / f"{n}.sh", f'echo "{n}" >> {f}/markers; echo \'{{"items": []}}\' > {f}/pods.json; rm -f {f}/helm-list.json; exit 0\n')
        _script(s / "uninstall-all.sh", f'echo "uninstall-all" >> {f}/markers; echo \'{{"items": []}}\' > {f}/pods.json; rm -f {f}/helm-list.json; exit 0\n')
