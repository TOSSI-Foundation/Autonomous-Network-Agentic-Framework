# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
engine.py — one-click deploy of TossiCore: preflight, then the blueprint's steps in order. A step whose `check` passes is
skipped, so deploying an already deployed core changes nothing; a run that stopped half-way resumes where it stopped.
No model is involved: the same blueprint always does the same thing.

State (one JSON file in state_dir, plus a log per step and run): which steps this agent applied, the blueprint
fingerprint, the subscribers it added, every run's outcome — what `status` shows and what the NMS reads.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import time
from contextlib import contextmanager

from deploy_agent import blueprint as bpmod
from deploy_agent import nms as nmsmod
from deploy_agent import k8s_other, netplan, preflight, upf_modes
from deploy_agent import report as reportmod
from deploy_agent import runner

STOPPED_WHY = "stopped by the operator: what was done stays; Deploy again goes on from here"


class Busy(Exception):
    pass


_TASK = re.compile(r"^TASK \[(?:[^:\]]+ : )?(.+?)\] \*")
_ITEM = re.compile(r"^(?:ok|changed): \[[^\]]+\] => \(item=(.+?)\)\s*$")       # a loop's item done
_SKIPPED = re.compile(r"^skipping: \[[^\]]+\]\s*$")                                 # a task its `when` passed over
# fatal: [h]: FAILED! => {..}   and a loop's   failed: [h] (item=x) => {..}
_FAIL = re.compile(r"^(?:fatal|failed): \[[^\]]+\](?: \(item=[^)]*\))?:? (?:FAILED! )?=> (\{.*\})\s*$")


def _takes_lines(run) -> bool:
    """Can this runner hand over its output line by line (on_line)? A runner without it runs as before."""
    import inspect
    try:
        return "on_line" in inspect.signature(run).parameters
    except (TypeError, ValueError):
        return False


def _joined(lines: list[str]) -> list[str]:
    """Ansible prints a failed task's result over several lines (`=> {` ... `}`) when it is long: one line again, so its
    msg is read (live 11-30: the IMS step said only "make: Error 2", its own words were in the log)."""
    out, i = [], 0
    while i < len(lines):
        x = lines[i]
        if re.match(r"^(?:fatal|failed): \[[^\]]+\].*=> \{\s*$", x):
            j = i + 1
            while j < len(lines) and lines[j].rstrip() != "}":
                j += 1
            out.append(x.rstrip() + " ".join(l.strip() for l in lines[i + 1:j]) + " }")
            i = j + 1
            continue
        out.append(x)
        i += 1
    return out


# a task of the user plane (its mode, NICs, XDP, DPDK): only a failure in one of these is the UPF mode's fault
_UPF_TASK = re.compile(r"upf|bess|xdp|dpdk|cndp|sriov|sr-iov|\bvfs?\b|hugepage|multus|user plane|\bn[36]\b", re.I)


# the tasks that put the network functions (the UPF among them) in and wait for them: a stop at or after one of these
# can be the UPF's even when the task's name does not say so
# the pod waits ("running and ready", a rollout): Ansible prints a workload only when it is up, so a long image download
# looked like a hang (operator 2026-12-14: "say this image is pulling, this one is running"). While such a task runs, the
# namespace's pods are read every POD_WATCH_S and each pod's state is said when it changes.
_POD_WAIT = re.compile(r"running and ready|rollout|wait for", re.I)
POD_WATCH_S = 8
_POD_SUFFIX = re.compile(r"-[a-z0-9]{8,10}-[a-z0-9]{5}$|-[a-z0-9]{5}$|-\d+$")


def pod_states(pods: dict, events: dict) -> dict[str, str]:
    """{workload: what it is doing} from `kubectl get pods -o json` and `get events -o json`: pulling <image>, image
    pulled (time), cannot pull <image>, restarting, waiting for <reason>, running. Pure: no cluster needed."""
    last: dict[str, tuple[str, str, str]] = {}             # pod -> (time, reason, message) of its newest pull event
    for e in (events or {}).get("items") or []:
        obj = e.get("involvedObject") or {}
        if obj.get("kind") != "Pod" or e.get("reason") not in ("Pulling", "Pulled", "Failed", "BackOff"):
            continue
        t = e.get("lastTimestamp") or e.get("eventTime") or (e.get("metadata") or {}).get("creationTimestamp") or ""
        if obj.get("name") and t >= last.get(obj["name"], ("",))[0]:
            last[obj["name"]] = (t, e.get("reason") or "", e.get("message") or "")
    out: dict[str, str] = {}
    for pod in (pods or {}).get("items") or []:
        name = (pod.get("metadata") or {}).get("name") or ""
        if (pod.get("metadata") or {}).get("deletionTimestamp"):
            continue                                       # an old pod going away: its replacement is the one said
        st = pod.get("status") or {}
        cs = (st.get("initContainerStatuses") or []) + (st.get("containerStatuses") or [])
        short = _POD_SUFFIX.sub("", name)
        waits = [(c.get("state") or {}).get("waiting") or {} for c in cs]
        reasons = [w.get("reason") for w in waits if w.get("reason")]
        image = next((c.get("image") for c, w in zip(cs, waits) if w.get("reason")), "") or \
            next((c.get("image") for c in (pod.get("spec") or {}).get("containers") or []), "")
        ev = last.get(name)
        if any(r in ("ErrImagePull", "ImagePullBackOff", "InvalidImageName") for r in reasons):
            why = next((w.get("message") for w in waits if w.get("reason") in ("ErrImagePull", "ImagePullBackOff")), "")
            text = f"cannot pull {image}" + (f": {why[:120]}" if why else "")
        elif "CrashLoopBackOff" in reasons:
            text = "restarting (crash loop)"
        elif cs and all(c.get("ready") for c in (st.get("containerStatuses") or [])) and st.get("phase") == "Running":
            text = "running"
        elif ev and ev[1] == "Pulling":
            text = "pulling " + (re.search(r'"([^"]+)"', ev[2]) or re.search(r"(\S+)$", ev[2]) or [None, image])[1]
        elif ev and ev[1] == "Pulled":
            m = re.search(r" in ([0-9.]+m?s)", ev[2])
            text = "image pulled" + (f" in {m.group(1)}" if m else "") + ", starting"
        elif reasons:
            text = f"waiting ({reasons[0]})"
        else:
            text = (st.get("phase") or "pending").lower()
        if short not in out or text != "running":          # several pods of one workload: the one not running is said
            out[short] = text
    return out


class _PodWatch:
    """Says each pod's state change while a pod wait runs (a thread; stop() ends it)."""

    def __init__(self, run, kube: str, ns: str, say, clock=time.monotonic, sleep=time.sleep):
        import threading
        self.run, self.kube, self.ns, self.say, self.sleep = run, kube, ns, say, sleep
        self.seen: dict[str, str] = {}
        self.stopped = threading.Event()
        self.t = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> "_PodWatch":
        self.t.start()
        return self

    def stop(self) -> None:
        self.stopped.set()

    def tick(self) -> None:
        rc, out = self.run(f"{self.kube} -n {self.ns} get pods -o json; echo @@EVENTS@@; "
                           f"{self.kube} -n {self.ns} get events -o json", timeout=30)
        if rc != 0 or "@@EVENTS@@" not in out:
            return
        a, b = out.split("@@EVENTS@@", 1)
        try:
            now = pod_states(json.loads(a), json.loads(b))
        except ValueError:
            return
        for pod, text in sorted(now.items()):
            if self.seen.get(pod) != text:
                self.seen[pod] = text
                self.say(f"{pod}: {text}")

    def _loop(self) -> None:
        while not self.stopped.is_set():
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - only a progress line is lost; the deploy goes on
                pass
            self.stopped.wait(POD_WATCH_S)


_NF_TASK = re.compile(r"deploy tossi|running and ready|replace the pods|rollout|wait for", re.I)


def _before_nfs(text: str) -> str:
    """The task the playbook stopped at, when it stopped before any network function (UPF included) was put in; else ''.
    Such a stop (a package list, a kubeconfig, a chart dependency) is never the UPF mode's fault."""
    stopped = _failed_task(text)
    if not stopped or _UPF_TASK.search(stopped) or _NF_TASK.search(stopped):
        return ""
    ran = [m.group(1) for m in re.finditer(r"^TASK \[(.+?)\]", text, re.M)]
    return "" if any(_UPF_TASK.search(t) or _NF_TASK.search(t) for t in ran) else stopped


def _failed_task(text: str) -> str:
    """The Ansible task the playbook stopped at ('' when no task failed): the TASK [..] line before its last fatal."""
    lines = text.splitlines()
    for i in range(len(lines) - 1, -1, -1):
        if lines[i].startswith("fatal:"):
            for j in range(i - 1, -1, -1):
                m = re.match(r"TASK \[(.+?)\]", lines[j])
                if m:
                    return m.group(1).strip()
            return ""
    return ""


def _reason(out: str, rc: int) -> str:
    """Why a step's command failed, for a person: Ansible's own words (the failing task's message, or its command's
    last lines), not the last line of make; else the command's last line."""
    lines = _joined((out or "").splitlines())
    fails = [i for i, x in enumerate(lines) if _FAIL.match(x)]
    if fails:
        # the failing task's first failure: in a loop, the items after it often only failed because of it
        top = max((i for i in range(fails[-1]) if _TASK.match(lines[i])), default=-1)
        try:
            r = json.loads(_FAIL.match(lines[next(i for i in fails if i > top)]).group(1))
        except ValueError:
            r = None
        if isinstance(r, dict):
            msg = str(r.get("msg") or "").strip()
            tail = [x for x in (r.get("stdout_lines") or []) + (r.get("stderr_lines") or []) if x.strip()][-12:]
            if tail and (not msg or "non-zero return code" in msg):
                return "\n  " + "\n  ".join(tail)
            return msg[:600] if msg else "\n  " + "\n  ".join(tail)
    tail = [x for x in (out or "").strip().splitlines() if x.strip()]
    return f"exit {rc}" + (f": {tail[-1][:300]}" if tail else "")


UPF_STEP = "core"                  # the step whose workloads include the UPF
UPF_RECOVERS = 3                   # at most this many re-runs of it for the UPF (memory twice, then AF_PACKET)
DEFAULT_BESS_GIB = 4               # bessd's memory in DPDK / CNDP mode (the core values' core.upf.bess_memory default)


def _gib(v) -> int:
    """'8Gi' -> 8 (0 when not set or not in Gi)."""
    m = re.fullmatch(r"(\d+)Gi", str(v or ""))
    return int(m.group(1)) if m else 0


def _plan_key(p: dict) -> tuple:
    """What makes two host networks for the UPF different plans: the mode's kind, its ports, the PF with its VFs."""
    return (p.get("kind"), tuple(p.get("ports") or []), p.get("vfs_on") or "")


def _upf_check(c: dict) -> bool:
    """A preflight check of the chosen user-plane mode (preflight names them 'upf <mode>: …' and 'upf-mode')."""
    return c.get("name") == "upf-mode" or str(c.get("name") or "").startswith("upf ")


def _upf_why(cs: list[dict]) -> str:
    """The user-plane checks that failed, in words: their own reasons, else the mode's verdict."""
    whys = [c["why"] for c in cs if c.get("name") != "upf-mode" and c.get("why")]
    return "; ".join(whys) or "; ".join(str(c.get("summary") or c.get("found") or c.get("name")) for c in cs)



def kept_answers(answers: dict | None) -> dict | None:
    """What of a deploy's answers is kept for the next one: everything but the subscribers (they can carry SIM keys,
    and the NMS keeps the subscribers anyway). None when there were none."""
    if answers is None:
        return None
    return {k: v for k, v in answers.items() if k not in ("subscribers", "remove_dnns")}


def dropped_dnns(record: dict | None, answers: dict) -> list[str]:
    """The data networks the deployed core runs that these answers leave out without naming them in remove_dnns. A
    deploy never drops a running data network by omission (an older or stale form, a file missing one): phones on it
    would lose service. Empty when nothing is deployed or nothing is dropped."""
    r = record or {}
    running = [str(d.get("dnn")) for d in (r.get("dnns") or ([{"dnn": r["dnn"]}] if r.get("dnn") else []))]
    given = {str(d.get("dnn")) for d in (answers.get("dnns") or [])} or {str(answers.get("dnn"))}
    meant = {str(x) for x in (answers.get("remove_dnns") or [])}
    return [n for n in running if n not in given and n not in meant]


def keep_running(answers: dict, record: dict | None, live: dict | None) -> tuple[dict, list[str], list[str]]:
    """The answers with every data network the core runs kept, as it runs (its pool and QoS from the deployed answers),
    unless named in remove_dnns: an older or stale form, or a file, that leaves one out never cuts phones off.
    -> (answers, the networks kept this way, the ones that could not be: their running settings unknown)."""
    missing = dropped_dnns(record, answers)
    if not missing:
        return answers, [], []
    running = {str(d.get("dnn")): d for d in (live or {}).get("dnns") or []}
    keep = [dict(running[n]) for n in missing if n in running]
    lost = [n for n in missing if n not in running]
    if keep:
        given = list(answers.get("dnns") or [{k: answers.get(s) for k, s in (
            ("dnn", "dnn"), ("ue_pool", "ue_pool"), ("five_qi", "five_qi"), ("arp", "arp"),
            ("ambr_dl_mbps", "ambr_dl_mbps"), ("ambr_ul_mbps", "ambr_ul_mbps"))}])
        answers = {**answers, "dnns": given + keep}
    return answers, [str(d["dnn"]) for d in keep], lost


def dropped_says(names: list[str]) -> str:
    return (f"this deploy would remove the data network{'s' if len(names) > 1 else ''} {', '.join(names)} the core "
            "runs now (phones on it lose service): keep it, or untick it on purpose on the Deploy page "
            "(remove_dnns in an answers file)")


def saved_answers(state: dict) -> dict | None:
    """The answers the deploy that went through last was made from (None before the deploy agent kept them)."""
    return ((state or {}).get("answers") or {}).get("values")


WHOLE_PORT_MODES = ("af_xdp", "cndp")      # the UPF takes whole NICs: its core gateway is an answer of its own


def derived_answers(record: dict, read, device_group: str) -> dict | None:
    """The answers a core deployed before they were kept was made from, read back: its record (PLMN, slice, UPF, data
    networks and pools) and what the deploy wrote in the NMS (each data network's QoS in its device group, the TAC in
    the slice). `read(path)` reads an NMS object (None when missing). None when any part cannot be read: never a
    guess, which would deploy a different core."""
    r = record or {}
    mcc, _, mnc = str(r.get("plmn") or "").partition("/")
    dnns = list(r.get("dnns") or ([{"dnn": r.get("dnn"), "ue_pool": r.get("ue_pool")}] if r.get("dnn") else []))
    if not (mcc and mnc and dnns and r.get("upf_mode")) or str(r.get("upf_mode")) in WHOLE_PORT_MODES:
        return None                                   # (a whole-port UPF's core gateway is not in the record)
    out = []
    for i, d in enumerate(dnns):
        name = device_group if i == 0 else f"{device_group}-{d.get('dnn')}"     # as nms.desired names them
        g = read(f"/config/v1/device-group/{name}") or {}
        ip = g.get("ip-domain-expanded") or {}
        q = ip.get("ue-dnn-qos") or {}
        tc = q.get("traffic-class") or {}
        if ip.get("dnn") != d.get("dnn") or not tc.get("qci") or not q.get("dnn-mbr-uplink"):
            return None
        out.append({"dnn": str(d["dnn"]), "ue_pool": str(d.get("ue_pool") or ip.get("ue-ip-pool")),
                    "five_qi": int(tc["qci"]), "arp": int(tc.get("arp") or 0),
                    "ambr_ul_mbps": int(q["dnn-mbr-uplink"]) // 1_000_000,
                    "ambr_dl_mbps": int(q.get("dnn-mbr-downlink") or 0) // 1_000_000})
    sl = read(f"/config/v1/network-slice/{(r.get('slice') or {}).get('name')}") or {}
    gnbs = ((sl.get("site-info") or {}).get("gNodeBs") or [])
    if not gnbs or not gnbs[0].get("tac"):
        return None
    first = out[0]
    return {"plmn": mcc + mnc, "tac": int(gnbs[0]["tac"]), "upf_type": str(r.get("upf_type") or "bess"),
            "upf_mode": str(r["upf_mode"]), "ran": "no", "core_gateway": "",
            "dnn": first["dnn"], "ue_pool": first["ue_pool"], "five_qi": first["five_qi"], "arp": first["arp"],
            "ambr_dl_mbps": first["ambr_dl_mbps"], "ambr_ul_mbps": first["ambr_ul_mbps"], "dnns": out}

# the steps a server needs for a cluster of its own (Deployer.kubernetes): the release's inventory for it, then kubeadm
KUBERNETES_STEPS = ("target", "kubernetes")



_NOTE = re.compile(r'"msg": "TOSSI-NOTE: (.*)"\s*$')


def notes(out: str) -> list[str]:
    """What a step's playbook says for the deploy's page: its `TOSSI-NOTE: ...` messages (a part that is not ready yet
    but does not stop the deploy, live 2026-12-05 seven: Kafka's image still downloading)."""
    found = []
    for line in (out or "").splitlines():
        m = _NOTE.search(line)
        if m:
            n = m.group(1).replace('\\"', '"')
            if n not in found:
                found.append(n)
    return found

class Deployer:
    def __init__(self, bp: dict, run, state_dir: str, nms_factory=None, say=print,
                 sleep=time.sleep, clock=time.time, report=None, confirm=None, host_run=None, progress=None,
                 answers: dict | None = None):
        self.raw, self.run, self.dir, self.say = bp, run, state_dir, say
        # the answers this deploy is made from: kept when it goes through, so the next deploy without answers makes
        # the same core (never the defaults over a core deployed otherwise)
        self.answers = kept_answers(answers)
        # what a long step is doing now, (step title, its current task): the CLI shows it as it happens
        self.progress = progress
        # steps marked `run_on: host` (the release's playbooks, which reach the target themselves) run on the deploy
        # agent's own server; the rest on the target (`run`)
        self.host_run = host_run or run
        self.nms_factory = nms_factory or (lambda b: nmsmod.Nms.from_blueprint(b))
        self.sleep, self.clock = sleep, clock
        self.report = report or reportmod.post
        # the user's yes to preparing the host (load a module, reserve hugepages, bring a NIC up); none = never asked = no
        self.confirm = confirm or (lambda steps: False)
        self.ask_k8s = None        # another Kubernetes here: the operator's use/replace/stop (k8s_other), on a terminal
        self._k8s_mode = ""       # decided once per run: '' not yet, 'none', 'use' or 'replace'
        self._relinks = 0
        self._recovers = 0                             # times the core step was run again for its UPF (_upf_recover)
        os.makedirs(os.path.join(state_dir, "logs"), mode=0o700, exist_ok=True)
        self.bp = bpmod.resolved(bp, run)
        self.where = getattr(run, "where", "this server")
        self.fp = bpmod.fingerprint(self.bp)
        # the PF this deploy agent made the UPF's VFs on (its record): its own in any state, for the host probe
        if (self.state().get("netplan") or {}).get("vfs_on"):
            self.bp.setdefault("upf", {})["own_vfs_on"] = self.state()["netplan"]["vfs_on"]
        self.bp.setdefault("upf", {}).update(upf_modes.own_from_record(self.state().get("netplan") or {},
                                                                        self.state().get("record")))
        self.bp["upf"]["proven_ports"] = upf_modes.proven_ports(self.state())   # cabled: earlier deploys used them

    # --- state ------------------------------------------------------------------------------------------------- #
    @property
    def _state_path(self) -> str:
        return os.path.join(self.dir, "state.json")

    def state(self) -> dict:
        try:
            with open(self._state_path) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {"steps": {}, "subscribers": [], "runs": []}

    def _save(self, st: dict) -> None:
        tmp = self._state_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(st, fh, indent=1)
        os.replace(tmp, self._state_path)

    @contextmanager
    def _lock(self):
        fh = open(os.path.join(self.dir, "lock"), "a+")
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.seek(0)
            raise Busy(f"another deploy is running on this server ({fh.read().strip() or 'pid unknown'})") from None
        fh.seek(0), fh.truncate(), fh.write(f"pid {os.getpid()} since {time.strftime('%H:%M:%S')}"), fh.flush()
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)
            fh.close()

    # --- steps --------------------------------------------------------------------------------------------------- #
    def _cmd(self, tpl: str) -> str:
        extra = {"fingerprint": self.fp, "state_dir": self.dir}
        if "{senf_stamp}" in tpl:
            extra["senf_stamp"] = bpmod.senf_stamp(self.bp)
        if "{release_vars}" in tpl:
            extra["release_vars"] = json.dumps(bpmod.release_vars(self.bp), separators=(",", ":"))
        addr = str((self.bp.get("nms") or {}).get("address") or "")
        if "{address_setup}" in tpl or "{address_undo}" in tpl:
            extra.update(address_setup=netplan.address_setup(addr), address_undo=netplan.address_undo(addr))
        # {image.<name>}: the image the release pins under that name ('' when it pins none), so a step's check can ask
        # "does it run the pinned image?" (live 2026-11-18: the NEF step checked only that a NEF existed, and a newly
        # pinned NEF image was never rolled out)
        names = re.findall(r"\{image\.([\w-]+)\}", tpl)
        if names:
            pinned = bpmod.release_images(self.bp)
            extra.update({f"image.{n}": str(pinned.get(n) or "") for n in names})
        return bpmod.render(tpl, self.bp, extra)

    def _sh(self, tpl: str, log: str, timeout: int = 600, on: str | None = None, task=None) -> tuple[int, str]:
        """Runs a step's command and keeps its output in logs/<log>. With `task`, the output is written as it comes
        (the log can be followed) and every Ansible task it starts is passed on: task(name)."""
        cmd = self._cmd(tpl)
        run = self.host_run if on == "host" else self.run
        fd = os.open(os.path.join(self.dir, "logs", log), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as fh:
            fh.write(f"$ {cmd}\n")
            if task and _takes_lines(run):
                now = [""]                                 # the task running, for its loop's items
                watch: list = [None]                       # the pod watch of a pod-wait task

                def line(text):
                    fh.write(text + "\n")
                    fh.flush()
                    m = _TASK.match(text)
                    if m:
                        now[0] = re.sub(r"\s*\(.*\)$", "", m.group(1))
                        if watch[0]:
                            watch[0].stop()
                            watch[0] = None
                        if re.fullmatch(r"[\w.]+", now[0]):  # an unnamed task: Ansible shows its module (set_fact)
                            now[0] = ""
                        else:
                            task(now[0])
                            if _POD_WAIT.search(now[0]):
                                watch[0] = _PodWatch(run, self.bp.get("kube") or "kubectl",
                                                     self.bp.get("namespace") or "tossi-core",
                                                     lambda t, w=now[0]: task(f"{w}: {t}")).start()
                    elif now[0] and _SKIPPED.match(text):
                        task("")                           # it did not run: taken back off what is shown
                        now[0] = ""
                    elif now[0] and (m := _ITEM.match(text)):
                        task(f"{now[0]}: {m.group(1)}")
                try:
                    rc, out = run(cmd, timeout=timeout, on_line=line)
                finally:
                    if watch[0]:
                        watch[0].stop()
            else:
                rc, out = run(cmd, timeout=timeout)
                fh.write(f"{out}\n")
            fh.write(f"[exit {rc}]\n")
        return rc, out

    def _done(self, step: dict, tag: str) -> bool:
        if step.get("builtin"):
            return False                                   # the seed compares value by value itself
        return bool(step.get("check")) and self._sh(step["check"], f"{tag}-{step['name']}.log", 60,
                                                    step.get("check_on"))[0] == 0

    def _wanted(self, step: dict) -> bool:
        """A step with `when: a.b` runs only when that blueprint value is true (e.g. the RAN agents)."""
        path = step.get("when")
        if not path:
            return True
        cur = self.bp
        for part in str(path).split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        return bool(cur)

    def plan(self) -> list[dict]:
        """What a deploy would do now — nothing is changed."""
        tag = time.strftime("%Y%m%d-%H%M%S") + "-plan"
        out = []
        for s in self.bp.get("steps") or []:
            if not self._wanted(s):
                out.append({"step": s["name"], "title": s.get("title"), "status": "not-wanted"})
                continue
            if s.get("builtin") == "netplan":
                out.append({"step": s["name"], "title": s.get("title"),
                            "status": "done" if self._netplan_in_place(tag) else "will-run"})
                continue
            if s.get("builtin") == "carry":
                out.append({"step": s["name"], "title": s.get("title"), "status": "compare",
                            "detail": "only while the core still has its own NMS"})
            elif s.get("builtin") == "seed":
                out.append({"step": s["name"], "title": s.get("title"), "status": "compare",
                            "detail": "written through the NMS API — only what differs"})
            elif self._done(s, tag):
                out.append({"step": s["name"], "title": s.get("title"), "status": "done"})
            elif not s.get("apply"):
                out.append({"step": s["name"], "title": s.get("title"), "status": "not-configured",
                            "detail": f"steps.{s['name']}.apply is not set yet"})
            else:
                out.append({"step": s["name"], "title": s.get("title"), "status": "will-run"})
        return out

    def apply(self, subs: list[dict] | None = None) -> dict:
        """Deploy. -> {ok, changed, stopped_at, why, steps}. Safe to run again at any point."""
        errs = bpmod.validate(self.bp)
        if errs:
            return {"ok": False, "changed": False, "why": "the blueprint is not valid: " + "; ".join(errs), "steps": []}
        with self._lock():
            tag, t0 = time.strftime("%Y%m%d-%H%M%S"), self.clock()
            st = self.state()
            run = {"at": t0, "action": "deploy", "fingerprint": self.fp, "steps": []}
            self.report("deploy", f"deploy of TossiCore started on {self.where}",
                        {"deployment": reportmod.summary(self.bp, self.fp, self.where), "phase": "started"})
            self.bp.setdefault("network", {})["sims"] = len(subs or [])    # the NWDAF's slice capacity (release_vars)
            self._window(True)                             # from here the host and the core may change
            pre, stop = self._preflight(tag)
            run["preflight"] = pre
            if stop:
                return self._end(st, run, False, "preflight", stop)
            applied_now: list[str] = []                     # what a failure takes back: steps NEW in this run only
            # in place before this run: an upgrade that fails never takes them down (live 2026-11-13: a platform update
            # that failed at its last step undid the NMS and the agents that had run for weeks)
            had = set(st.get("steps") or {})
            carried: list[str] = []                         # IMSIs moved from the core's earlier NMS (carry step)
            # `until`: this run ends after that step (the install waits only for the NMS; the rest goes on in a second
            # run in the background, operator 2026-12-03: "max 2-3 min")
            until, partial = str(self.bp.get("until") or ""), False
            # `later`: steps this run leaves for a later one (the install: the learning memory, its 2.3 GB model; the
            # agents use it only when it is there - operator 2026-12-03: "if agents didnt start nothing will deploy")
            later, pending = set(self.bp.get("later") or []), []
            for s in self.bp.get("steps") or []:
                name = s["name"]
                if runner.STOP.is_set():                 # the operator's Stop: no further step, what is done stays
                    return self._end(st, run, False, name, STOPPED_WHY)
                if partial and until:
                    break
                if until and name == until:
                    partial = True
                if name in later and self._wanted(s):
                    # already in place: nothing for the background (live 2026-12-03: a second install said the learning
                    # memory was downloading when it ran for an hour already)
                    if self._done(s, tag):
                        run["steps"].append({"step": name, "result": "already done"})
                        continue
                    run["steps"].append({"step": name, "result": "later"})
                    pending.append(s.get("title") or name)
                    partial = True
                    continue
                if not self._wanted(s):
                    run["steps"].append({"step": name, "result": "not wanted"})
                    continue
                if s.get("builtin") == "netplan":
                    why = self._netplan(st, run, tag)
                    # the user plane's network cannot be made for this mode: AF_PACKET instead, never a deploy that
                    # stops with the UPF down (live 2026-10-29: stopped here on a router question, UPF at 0 replicas)
                    if why and self._upf_fallback(f"its host network could not be set up: {why}"):
                        _pre, pwhy = self._preflight(tag)
                        why = pwhy or self._netplan(st, run, tag)
                    if why:
                        return self._end(st, run, False, name, why, undo=applied_now)
                    continue
                if s.get("builtin") == "carry":
                    try:
                        moved, carried = self._carry()
                    except nmsmod.NmsError as e:
                        return self._end(st, run, False, name, str(e), undo=applied_now)
                    run["steps"].append({"step": name, "result": "written" if moved else "unchanged", "detail": moved})
                    self.say(f"  {name:16} " + ("; ".join(moved) if moved else "nothing to move"))
                    continue
                if s.get("builtin") == "seed":
                    try:
                        nms = self.nms_factory(self.bp)
                        wrote = nmsmod.seed(nms, self.bp, subs or [], keep_imsis=carried)
                    except nmsmod.NmsError as e:
                        return self._end(st, run, False, name, str(e))
                    st["subscribers"] = sorted(set(st.get("subscribers") or [])
                                               | {x["imsi"] for x in subs or []
                                                  if f"subscriber {x['imsi']} added" in wrote})
                    run["steps"].append({"step": name, "result": "written" if [w for w in wrote if "kept" not in w]
                                         else "unchanged", "detail": wrote})
                    self.say(f"  {name:16} " + ("; ".join(wrote) if wrote else "already as the blueprint says"))
                    if any("kept" not in w for w in wrote):
                        st["steps"][name] = {"at": self.clock(), "by": "deploy-agent"}
                    continue
                if self._done(s, tag):
                    run["steps"].append({"step": name, "result": "already done"})
                    if not s.get("quiet"):
                        self.say(f"  {s.get('title') or name}: already in place")
                    continue
                if not s.get("apply"):
                    return self._end(st, run, False, name, f"{s.get('title') or name} is not in place and this "
                                     f"blueprint has no command for it yet (steps.{name}.apply)")
                if not s.get("quiet"):
                    self.say(f"  {s.get('title') or name} …")
                title = s.get("title") or name
                failed = self._apply_step(s, tag, title)
                # the UPF did not start: make it start (more memory) or run the mode every server runs, and go again
                while failed and name == UPF_STEP:
                    fix = self._upf_recover(tag)
                    if not fix:
                        break
                    if fix == "network":
                        why = self._netplan(st, run, tag)
                        if why:
                            return self._end(st, run, False, "upf-network", why, undo=applied_now)
                    self.say(f"  {title} …")
                    failed = self._apply_step(s, tag, title)
                if failed and s.get("optional"):
                    # an extra the rest does not need (the TOSSI RAN services): said, never a stop or a rollback of
                    # what works; the next run tries it again
                    # its reason, not the "<step> failed:" heading the reason starts under (live 2026-11-13: "not ready
                    # (ran-services failed: )" said nothing)
                    first = next((x.strip() for x in failed.splitlines()
                                  if x.strip() and not x.strip().endswith("failed:")), failed.strip() or "?")[:200]
                    run["steps"].append({"step": name, "result": "failed (optional)", "detail": failed[-600:]})
                    run.setdefault("warnings", []).append(f"{title}: {first}")
                    # a core deploy's extra (IMS, MCX) is the core's: deployed again from the NMS, never by ./tossi
                    # install, and not a failure of the core (live 2026-12-05 seven: "FAILED ... ./tossi install tries
                    # it again" for the IMS while TossiCore was deployed)
                    if self.bp.get("kind") == "platform":
                        self.say(f"  {title}: not ready ({first}). The rest goes on; ./tossi install tries it again")
                    else:
                        self.say(f"  {title}: not up yet ({first}). TossiCore runs without it; deploy again to finish it")
                    continue
                if failed:
                    return self._end(st, run, False, name, failed, undo=applied_now)
                if s.get("record"):
                    self._sh(s["record"], f"{tag}-{name}.log", on=s.get("run_on"))
                st["steps"][name] = {"at": self.clock(), "by": "deploy-agent", "fingerprint": self.fp}
                if name not in had:
                    applied_now.append(name)
                run["steps"].append({"step": name, "result": "applied"})
                if not s.get("quiet"):
                    self.say(f"  {s.get('title') or name}: done")
            if partial:
                run["partial"] = until or ",".join(sorted(later))   # not the whole blueprint: no fingerprint, no record yet
                if pending:
                    self.say(f"  In the background: {', '.join(pending)} (a few minutes; the NMS shows each one)")
                return self._end(st, run, True, None, "")
            st["fingerprint"] = self.fp
            if self.answers is not None:
                st["answers"] = {"at": self.clock(), "values": self.answers}
            self._hugepage_leftovers(run, tag)
            self._record(st, run, subs or [], tag)
            return self._end(st, run, True, None, "")

    def remove_step(self, name: str) -> dict:
        """One step taken away alone, by its own undo (TossiCore MCX turned off on the NMS, operator 2026-11-28): the rest
        of the core is not touched. -> {ok, changed, why}."""
        s = next((x for x in self.bp.get("steps") or [] if x.get("name") == name), None)
        if s is None or not s.get("undo"):
            return {"ok": False, "changed": False, "why": f"this core has no way to remove {name}"}
        with self._lock():
            st = self.state()
            title = s.get("title") or name
            self.say(f"  {title}: removing …")
            rc, out = self._sh(s["undo"], f"remove-{name}.log", on=s.get("run_on"))
            if rc != 0:
                last = next((x.strip() for x in reversed((out or "").splitlines()) if x.strip()), f"exit {rc}")
                self.say(f"  {title}: not removed ({last[:200]})")
                return {"ok": False, "changed": False, "why": last[:300]}
            st.setdefault("steps", {}).pop(name, None)
            self._save(st)
            self.say(f"  {title}: removed")
            return {"ok": True, "changed": True, "why": ""}

    def apply_step(self, name: str, force: bool = False) -> dict:
        """One step of the blueprint alone (the SenF after its settings change on the NMS, operator 2026-11-28: "why do
        I deploy my core again, by hand?"): checked, applied when it is not in place, recorded. No host check, no other
        step: what runs stays as it is. force: applied even when its check passes (the NMS redeploying TOSSI Agents that
        are down, operator 2026-12-07). -> {ok, changed, why}."""
        s = next((x for x in self.bp.get("steps") or [] if x.get("name") == name), None)
        if s is None or not self._wanted(s):
            return {"ok": False, "changed": False, "why": f"this core has no {name} step"}
        with self._lock():
            tag = time.strftime("%Y%m%d-%H%M%S")
            title = s.get("title") or name
            if not force and self._done(s, tag):
                self.say(f"  {title}: already in place")
                return {"ok": True, "changed": False, "why": ""}
            self.say(f"  {title} …")
            failed = self._apply_step(s, tag, title)
            if failed:
                first = next((x.strip() for x in failed.splitlines() if x.strip() and not x.strip().endswith("failed:")), "?")
                self.say(f"  {title}: not done ({first[:200]})")
                return {"ok": False, "changed": False, "why": first[:300]}
            st = self.state()
            st.setdefault("steps", {})[name] = {"at": self.clock(), "by": "deploy-agent", "fingerprint": self.fp}
            self._save(st)
            self.say(f"  {title}: done")
            return {"ok": True, "changed": True, "why": ""}

    def kubernetes(self) -> dict:
        """Kubernetes only, on this server (operator 2026-11-17: a server TOSSI RAN cannot use because it has no cluster
        gets one, "like our core agent"): the TossiCore deploy's own checks, the operator's yes and its steps up to the
        cluster (KUBERNETES_STEPS) — nothing of the core is deployed or recorded. -> {ok, changed, stopped_at, why, steps}"""
        with self._lock():
            tag, t0 = time.strftime("%Y%m%d-%H%M%S"), self.clock()
            st = self.state()
            run = {"at": t0, "action": "kubernetes", "fingerprint": self.fp, "steps": []}
            self._window(True)
            pre, stop = self._preflight(tag)
            run["preflight"] = pre
            if stop:
                return self._end(st, run, False, "preflight", stop)
            for s in self.bp.get("steps") or []:
                name, title = s["name"], s.get("title") or s["name"]
                if name not in KUBERNETES_STEPS:
                    continue
                if self._done(s, tag):
                    run["steps"].append({"step": name, "result": "already done"})
                    self.say(f"  {title}: already in place")
                    continue
                self.say(f"  {title} …")
                failed = self._apply_step(s, tag, title)
                if failed:
                    return self._end(st, run, False, name, failed)
                st.setdefault("steps", {})[name] = {"at": self.clock(), "by": "deploy-agent", "fingerprint": self.fp}
                run["steps"].append({"step": name, "result": "applied"})
                self.say(f"  {title}: done")
            return self._end(st, run, True, None, "")

    def _give_core(self, p: dict) -> None:
        """What the core step takes from the host plan, given whether the plan is applied now or was already in place:
        the UPF's ports, and on whole ports the gateways' MAC its pod pins (a plan in place changed nothing on the host,
        so the step before skipped this — live 2026-11-11: a redeploy in AF_XDP left the UPF without it)."""
        u = self.bp.setdefault("upf", {})
        if p.get("addressing"):                        # Q194: the subnets this server's network leaves free
            u["addressing"] = p["addressing"]
        if p.get("ports"):
            u["ports"] = ",".join(p["ports"])
        if p.get("upf_gateway_mac"):
            u["gateway_mac"] = p["upf_gateway_mac"]
        else:
            u.pop("gateway_mac", None)

    def _netplan_in_place(self, tag: str) -> bool:
        """The recorded network plan is the one this host and blueprint give now, and it is on the host."""
        import hashlib
        prev = (self.state().get("steps") or {}).get("upf-network") or {}
        if not prev.get("script_sha"):
            return False
        u = self.bp.get("upf") or {}
        p = netplan.plan(u.get("mode") or "af_packet", upf_modes.probe_for(self.bp, self.run), self.bp,
                         {"core_gateway": u.get("core_gateway")})
        ok = p["ok"] and hashlib.sha256(netplan.script(p).encode()).hexdigest()[:16] == prev["script_sha"] and \
            all(self._sh(c, f"{tag}-upf-network.log", 30)[0] == 0 for c in netplan.verify(p))
        if ok:
            self._give_core(p)
        return ok

    def _netplan(self, st: dict, run: dict, tag: str) -> str:
        """The UPF's host network: plan it from the host, write the idempotent script on the server, run it, install
        the boot unit, verify. Unchanged plan + verified = nothing done. -> '' or why it stopped."""
        import base64
        import hashlib
        u = self.bp.get("upf") or {}
        p = netplan.plan(u.get("mode") or "af_packet", upf_modes.probe_for(self.bp, self.run), self.bp,
                         {"core_gateway": u.get("core_gateway")})
        if not p["ok"]:
            return p["why"]
        if p.get("pending_l2"):                        # never applied half-known: the ports should be up by now
            return (f"the UPF takes {', '.join(p['ports'])} whole and they are still down after preparing: their "
                    "network cannot be measured")
        sh = netplan.script(p)
        sha = hashlib.sha256(sh.encode()).hexdigest()[:16]
        prev = (st.get("steps") or {}).get("upf-network") or {}
        if prev.get("script_sha") == sha and all(self._sh(c, f"{tag}-upf-network.log", 30)[0] == 0
                                                 for c in netplan.verify(p)):
            self._give_core(p)
            run["steps"].append({"step": "upf-network", "result": "already done"})
            self.say(f"  {'upf-network':16} already as planned")
            return ""
        old = st.get("netplan") or {}
        if old.get("kind") and _plan_key(old) != _plan_key(p):
            # two plans side by side give the UPF's addresses to two interfaces and route its UE pool to the one with
            # no UPF (live 2026-10-29: DPDK put on top of AF_PACKET, the phone lost its data path)
            if old.get("vfs_on"):                      # its VFs are held by the running UPF: stopped first
                self._sh(netplan.STOP_UPF, f"{tag}-upf-network.log", 240, "host")
            undo = base64.b64encode(netplan.undo_script(old).encode()).decode()
            rc, out = self._sh(f"echo {undo} | base64 -d | sh", f"{tag}-upf-network.log", 120)
            self.say(f"  {'upf-network':16} the {old.get('kind')} network on {', '.join(old.get('ports') or [])} "
                     f"taken back first" + ("" if rc == 0 else f" (exit {rc}: {out.strip()[-160:]})"))
        path = p["persist"]["script"]
        b64 = base64.b64encode(sh.encode()).decode()
        unit = base64.b64encode(netplan.UNIT.format(script=path).encode()).decode()
        for cmd in (f"mkdir -p {os.path.dirname(path)} && echo {b64} | base64 -d > {path} && chmod 700 {path}",
                    f"sh {path}",
                    f"echo {unit} | base64 -d > /etc/systemd/system/{p['persist']['unit']} && systemctl daemon-reload "
                    f"&& systemctl enable {p['persist']['unit']}"):
            rc, out = self._sh(cmd, f"{tag}-upf-network.log", 120)
            if rc != 0:
                return f"setting up the UPF's host network failed (exit {rc}): {out.strip()[-300:]}"
        bad = [c for c in netplan.verify(p) if self._sh(c, f"{tag}-upf-network.log", 30)[0] != 0]
        if bad:
            return f"the UPF's host network is not in place after setting it up: {bad[0]}"
        st.setdefault("steps", {})["upf-network"] = {"at": self.clock(), "by": "deploy-agent", "script_sha": sha}
        prev_host = ((st.get("netplan") or {}).get("host") or {})
        st["netplan"] = {k: p.get(k) for k in ("kind", "ports", "parent", "upf_addresses", "host", "routes", "nat",
                                               "forward", "mss", "neighbours", "vfs_on", "upf_core_gateway", "warn",
                                               "drivers", "upf_gateway_mac", "addressing")}
        # a gateway address of the plan before that this plan no longer has (its subnet moved, Q194): taken off the host
        now = {(h or {}).get("ip") for h in (p.get("host") or {}).values()} if isinstance(p.get("host"), dict) else set()
        for h in (prev_host.values() if isinstance(prev_host, dict) else []):
            if isinstance(h, dict) and h.get("ip") and h["ip"] not in now and h.get("on"):
                self._sh(f"ip addr del {h['ip']} dev {h['on']} 2>/dev/null || true", f"{tag}-upf-network.log", 30)
        if p.get("addressing_said"):
            self.say(f"  {'upf-network':16} {p['addressing_said']}")
        self._give_core(p)                             # what the core step is given: ports, the gateways' MAC
        run["steps"].append({"step": "upf-network", "result": "applied"})
        self.say(f"  {'upf-network':16} {p['kind']} on {', '.join(p['ports'])} — gateways, route, NAT; kept at boot")
        return ""

    # the user plane every Linux server runs: the UPF shares one of its NICs (macvlan), nothing to prepare
    FALLBACK_UPF_MODE = "af_packet"

    def fallback_said(self) -> str:
        """The user plane this deploy runs when it is not the one chosen, said for the end of the run ('' when it is the
        chosen one): a fallback never hides behind "done" (live 2026-11-04: DPDK was chosen, AF_PACKET deployed, and the
        run ended with a bare "done" — its one line about it scrolled away long before)."""
        u = self.bp.get("upf") or {}
        f = u.get("fallback") or {}
        if not f:
            return ""
        name = {"bess": "BESS", "eupf": "eUPF"}.get(bpmod.upf_type(u), bpmod.upf_type(u))
        return (f"the user plane runs {name} {u.get('mode') or self.FALLBACK_UPF_MODE}, not the {f.get('wanted')} "
                f"chosen: {str(f.get('why') or '')[:300]}")

    def _upf_fallback(self, why: str) -> bool:
        """The chosen user-plane mode cannot run on this server — it lacks what the mode needs, or preparing it failed
        (no port with link, a step that failed): deploy AF_PACKET instead, said in one line and kept in the record
        (operator 2026-10-29: "if it can't do anything, give the clear reason and fall back to af_packet").
        False when the mode is AF_PACKET already: nothing to fall back to, the deploy stops with the reason."""
        u = self.bp.setdefault("upf", {})
        mode = str(u.get("mode") or self.FALLBACK_UPF_MODE)
        kind = bpmod.upf_type(u)
        if mode == self.FALLBACK_UPF_MODE and kind == "bess":
            return False                           # BESS AF_PACKET: the floor, nothing under it
        if mode == self.FALLBACK_UPF_MODE:         # the eUPF cannot run even with generic XDP: BESS AF_PACKET
            u.update(type="bess", fallback={"wanted": f"eupf {mode}", "why": why})
            u.pop("nic", None)
            self._relinks = 0
            self.say(f"  the eUPF cannot run on {self.where}: {why} — deploying BESS {self.FALLBACK_UPF_MODE} instead")
            return True
        u["type"] = kind                           # an eUPF stays an eUPF (its AF_PACKET attach is generic XDP)
        u.update(mode=self.FALLBACK_UPF_MODE, fallback={"wanted": mode, "why": why})
        u.pop("nic", None)                         # a port named for the chosen mode: AF_PACKET picks its own
        self._relinks = 0
        self.say(f"  {mode} cannot run on {self.where}: {why} — deploying {self.FALLBACK_UPF_MODE} instead")
        return True

    def _apply_step(self, s: dict, tag: str, title: str) -> str:
        """Run one step's command and its health check. -> '' when it is in place, else why not."""
        name = s["name"]
        rc, out = self._sh(s["apply"], f"{tag}-{name}.log", int(s.get("timeout_s", 1800)), s.get("run_on"),
                           task=(lambda t, title=title: self.progress(title, t)) if self.progress else None)
        if rc != 0:
            return f"{name} failed: {_reason(out, rc)}"
        for note in notes(out):
            self.say(f"  {note}")
        if s.get("health") and not self._healthy(s, tag):
            return f"{name} was applied but is not healthy after {s.get('wait_s', 300)} s (log: logs/{tag}-{name}.log)"
        return ""

    def _upf_state(self, tag: str) -> dict | None:
        """Why the UPF pod is not running, read from the cluster: {why, oom, container}; None when it runs (the core
        step failed for another reason) or cannot be read."""
        # the pods of the user plane this deploy put in: BESS's StatefulSet, or the eUPF's Deployment
        bess = bpmod.upf_type(self.bp.get("upf") or {}) == "bess"
        sel = "app=upf" if bess else "app.kubernetes.io/name=eupf"
        rc, out = self._sh(f"{{kube}} -n {{namespace}} get pods -l {sel} -o json", f"{tag}-upf-state.log", 60, "host")
        rc2, revs = self._sh("{kube} -n {namespace} get sts -l app=upf -o jsonpath='{{.items[*].status.updateRevision}}'",
                             f"{tag}-upf-state.log", 60, "host") if bess else (1, "")
        try:
            pods = (json.loads(out).get("items") or []) if rc == 0 else []
        except ValueError:
            return None
        current = set(revs.split()) if rc2 == 0 else set()
        for pod in pods:
            st = pod.get("status") or {}
            rev = ((pod.get("metadata") or {}).get("labels") or {}).get("controller-revision-hash")
            if current and rev and rev not in current:
                # it still runs the spec from before this deploy: its state says nothing of the new one (the core step
                # replaces such a pod — a StatefulSet's rollout never does while it is not Ready)
                return {"container": "", "oom": False, "stale": True,
                        "why": f"the UPF pod still runs its previous spec ({rev})"}
            for c in st.get("containerStatuses") or []:
                last = (c.get("lastState") or {}).get("terminated") or {}
                now = c.get("state") or {}
                if c.get("ready") and not last:
                    continue
                reason = last.get("reason") or (now.get("waiting") or {}).get("reason") or \
                    (now.get("terminated") or {}).get("reason")
                if not reason:
                    continue
                spec = next((x for x in (pod.get("spec") or {}).get("containers") or [] if x.get("name") == c.get("name")),
                            {})
                return {"container": c.get("name"), "oom": "OOMKilled" in (last.get("reason"), reason),
                        "limit": ((spec.get("resources") or {}).get("limits") or {}).get("memory"),
                        "why": f"{c.get('name')} {reason}" + (f" (exit {last['exitCode']})" if last.get("exitCode")
                                                              else "")}
            if st.get("phase") == "Pending":
                cond = next((x for x in st.get("conditions") or [] if x.get("status") == "False"), {})
                return {"container": "", "oom": False,
                        "why": f"the UPF pod cannot start: {cond.get('message') or cond.get('reason') or 'pending'}"}
        if not bess:
            # an eUPF that runs without its XDP program on an interface forwards nothing: the core step's own check
            # (tossi-deploy eupf.yml) says which
            try:
                with open(os.path.join(self.dir, "logs", f"{tag}-{UPF_STEP}.log")) as fh:
                    miss = [m.group(1) for ln in fh for m in [re.search(r"no XDP program on ([\w.-]+)", ln)] if m]
            except OSError:
                miss = []
            if miss:
                return {"container": "eupf", "oom": False, "why": f"the eUPF's XDP program is not on {miss[-1]}"}
        if rc == 0 and not pods:
            # no UPF at all: the core step stopped after the old user plane was taken out and before the new one ran
            # (live 2026-10-30: CNDP -> eUPF, the eUPF's tasks did not load; the deploy stopped with no user plane)
            return {"container": "", "oom": False, "why": "no UPF pod runs after the core step (the user plane is down)"}
        return None

    def _upf_recover(self, tag: str) -> str | None:
        """The core step failed: if the UPF is why, make it start. OOM-killed: twice the memory, while the server has
        it free (live 2026-10-29: DPDK's bessd at the chart's 2Gi); anything else, or no memory to give: AF_PACKET,
        the mode every server runs, with the reason. -> 'retry' (run the core step again), 'network' (put the
        fallback's host network in place first, then the core step), None (not the UPF, or nothing left to try)."""
        if self._recovers >= UPF_RECOVERS:
            return None
        # the playbook stopped at a task that is not the user plane's (live 2026-11-30: apt's package list could not
        # be read, before any UPF task ran): no UPF pod is then no fault of the UPF mode, and the mode is kept
        try:
            with open(os.path.join(self.dir, "logs", f"{tag}-{UPF_STEP}.log"), errors="replace") as fh:
                stopped = _before_nfs(fh.read())
        except OSError:
            stopped = ""
        if stopped:
            self.say(f"  the core step stopped at \"{stopped}\", before the user plane: the UPF mode is kept")
            return None
        state = self._upf_state(tag)
        if not state:
            return None
        self._recovers += 1
        if state.get("stale"):
            self.say(f"  {state['why']}: it is replaced from the new one, deploying again")
            return "retry"
        u = self.bp.setdefault("upf", {})
        mode = str(u.get("mode") or self.FALLBACK_UPF_MODE)
        if state["oom"] and mode in ("dpdk", "cndp"):
            cur = _gib(u.get("bess_memory")) or DEFAULT_BESS_GIB
            free = (upf_modes.probe_for(self.bp, self.run).get("mem_avail_kb") or 0) / 1048576
            if cur * 2 + 2 <= free:                    # 2 GiB left over for everything else on the server
                u["bess_memory"] = f"{cur * 2}Gi"
                self.say(f"  the UPF ran out of memory ({state['why']} at {state.get('limit') or f'{cur}Gi'}): it gets "
                         f"{cur * 2}Gi, deploying again")
                return "retry"
            state["why"] += f"; this server has {free:.0f} GiB free, not the {cur * 2} GiB it would need next"
        if self._upf_fallback(f"its UPF did not start: {state['why']}"):
            return "network"
        return None

    def _preflight(self, tag: str) -> tuple[list[dict], str]:
        """Check the host; let the deploy agent make the safe fixes it found (after the user's yes), check again.
        -> (checks, why it stops — '' to go on). A fix with no commands is done by a later step (e.g. the Kubernetes
        step installs the container runtime): it does not block."""
        k8s = next((s for s in self.bp.get("steps") or [] if s["name"] == "kubernetes"), None)
        # is there a cluster at all (its `present` probe): not the same as fully configured (its check), which can fail
        # on a running cluster that only lacks a setting a newer release adds
        if k8s and not self._k8s_mode:
            # another Kubernetes running here (not kubeadm): asked once, only then (operator 2026-12-02); 'use' takes
            # it as it is, so the step checks what TOSSI needs on any cluster, not its own kubeadm/Calico setup
            self._k8s_mode, why = k8s_other.decide(self.run, str(self.bp.get("k8s_choice") or ""), self.ask_k8s, self.say)
            if why:
                return [], why
        if k8s and self._k8s_mode == "use":
            k8s["check"] = k8s_other.USE_CHECK
            k8s.pop("present", None)
        probe = (k8s.get("present") or k8s.get("check")) if k8s else None
        present = True if (k8s and self._k8s_mode == "use") else (
            (self._sh(probe, f"{tag}-kubernetes-present.log", 60, k8s.get("check_on"))[0] == 0) if probe else None)
        pre = preflight.run(self.bp, self.run, k8s_present=present)

        def blocking(cs):
            return [c for c in cs if not c["ok"] and not (c.get("fixable") and not c.get("cmds"))]
        hard = [c for c in blocking(pre) if not c.get("fixable")]
        if any(_upf_check(c) for c in hard) and self._upf_fallback(_upf_why([c for c in hard if _upf_check(c)])):
            return self._preflight(tag)
        if hard:
            return pre, "this server cannot take this deploy: " + "; ".join(
                f"{c['name']}: found {c['found']}, needs {c['need']}" + (f" — {c['why']}" if c.get("why") else "")
                for c in hard)
        # preparing can show the next step (live 2026-10-30: the UPF stopped, its ports came back down, so "bring them up"
        # appeared only then and one round read as "preparing failed"): rounds until nothing new is left, never a
        # step twice
        done_steps: set[str] = set()
        todo = [c for c in blocking(pre) if c.get("fixable")]
        for _round in range(4):
            todo = [c for c in todo if c["does"] not in done_steps]
            if not todo:
                break
            # what the chosen user plane itself implies on its own ports, VFs and memory (bring a port up, stop the UPF
            # to switch, make VFs, vfio-pci, hugepages) the deploy agent just does — one click (operator 2026-10-30:
            # "that's the work of the deploy agent"); a yes is asked only to touch what is not this deploy's own
            # (another setup's VFs, an earlier core's network, the host's swap / kernel settings)
            steps = [c["does"] for c in todo if not c.get("auto")]
            if steps and not self.confirm(steps):
                return pre, ("the server needs these steps first, and they were not confirmed: " + "; ".join(steps)
                             + " — run again and confirm (or pass --yes)")
            auto = [c["does"] for c in todo if c.get("auto") and not c.get("quiet")]
            if auto:
                self.say("  preparing: " + "; ".join(auto))
            for c in todo:
                for cmd in c.get("cmds") or []:
                    rc, out = self._sh(cmd, f"{tag}-prepare.log", 120)
                    dead = re.search(r"no link on (\S+)", out or "")
                    if rc != 0 and dead and self._relinks < 4:
                        # a NIC brought up has no carrier (no cable, or the other end is down): it is put back down,
                        # remembered, and the next candidate is planned — the deploy only stops when none has link
                        self._relinks += 1
                        self.bp.setdefault("upf", {}).setdefault("no_link", []).append(dead.group(1))
                        self.say(f"  {dead.group(1)} has no link — trying the next NIC")
                        return self._preflight(tag)
                    if rc != 0:
                        if _upf_check(c) and self._upf_fallback(
                                f"preparing it failed at '{c['does']}': {(out or '').strip()[-200:]}"):
                            return self._preflight(tag)
                        return pre, f"preparing the server failed at '{c['does']}' (exit {rc}): {out.strip()[-200:]}"
                done_steps.add(c["does"])
                if not c.get("quiet"):
                    self.say(f"  {c['does'][:1].upper()}{c['does'][1:]}: done")
            pre = preflight.run(self.bp, self.run, k8s_present=present)
            todo = [c for c in blocking(pre) if c.get("fixable")]
        if done_steps:
            left = [c for c in blocking(pre) if not c.get("soft")]   # a soft one never stops the deploy
            if any(_upf_check(c) for c in left) and self._upf_fallback(
                    "it is still not ready after preparing: " + _upf_why([c for c in left if _upf_check(c)])):
                return self._preflight(tag)
            if left:
                return pre, "the server is still not ready after preparing it: " + "; ".join(
                    f"{c['name']} — {c.get('why') or 'found ' + str(c['found'])}" for c in left)
        um = next((c for c in pre if c["name"] == "upf-mode"), {})
        self.bp.setdefault("upf", {})["ports"] = ",".join(um.get("ports") or [])
        if um.get("summary"):
            self.say(f"Preflight: ok — {um['summary']}")
        return pre, ""

    # Before there was one NMS, every core had its own NMS (the webui) on this port of its server
    OLD_CORE_NMS_PORT = 5002

    def _carry(self) -> tuple[list[str], list[str]]:
        """The core's earlier NMS, if it still answers: what it keeps and this NMS lacks is moved here (nms.carry).
        It does not answer (it never ran, or the switch to one NMS removed it): nothing to move."""
        t = self.bp.get("target") or {}
        url = f"http://{'127.0.0.1' if t.get('host', True) else t.get('address')}:{self.OLD_CORE_NMS_PORT}"
        old = self.nms_factory({**self.bp, "nms": {**(self.bp.get("nms") or {}), "url": url}})
        try:
            old.login()
        except nmsmod.NmsError as e:
            if "does not answer" in str(e):
                return [], []
            raise
        return nmsmod.carry(old, self.nms_factory(self.bp), self.bp["network"]["device_group"])

    def _tell_agents(self, on: bool) -> None:
        """The master watches the stack this deployed (its agents start), or stops watching what this removed."""
        t = self.bp.get("target") or {}
        stack = (self.bp.get("release") or {}).get("stack") or "tossicore"
        why = reportmod.deployed(t.get("server") or "host", stack, on, this_host=t.get("name") in (None, "host"))
        if why:
            self.say(f"  TOSSI Agents were not told ({why}): " + ("watch it on the Servers page" if on
                                                                    else "stop watching it on the Servers page"))

    def _hugepage_leftovers(self, run: dict, tag: str) -> None:
        """Give back the hugepages this agent reserved for BESS once the user plane in place does not use them. Only
        here, after every step and the UPF's health passed: a fallback to DPDK needs them until then. A leftover is
        never a reason to fail a deploy that worked."""
        if not any(s.get("name") == UPF_STEP for s in self.bp.get("steps") or []):
            return
        u = self.bp.get("upf") or {}
        try:
            _, out = self._sh(upf_modes.HP_READ, f"{tag}-hugepages.log", 30)
            plan = upf_modes.hugepage_leftovers(out, u.get("type") or "bess", u.get("mode") or "")
            for cmd in plan["cmds"]:
                rc, o = self._sh(cmd, f"{tag}-hugepages.log", 60)
                if rc != 0:
                    plan["says"] = f"could not give the hugepages back (exit {rc}): {(o or '').strip()[-160:]}"
                    break
            if plan["says"]:
                run["steps"].append({"step": "hugepages", "result": "removed" if plan["cmds"] else "kept",
                                     "detail": plan["says"]})
                self.say(f"  hugepages: {plan['says']}")
        except Exception as e:  # noqa: BLE001
            run["steps"].append({"step": "hugepages", "result": "kept", "detail": f"not checked: {e}"})

    def _record(self, st: dict, run: dict, subs: list[dict], tag: str) -> None:
        """What was deployed, durable, for the agents to diagnose with (never a key): in the state, in the cluster
        (ConfigMap tossi-deploy, beside the fingerprint the core step checks) and to the master."""
        um = next((c for c in run.get("preflight") or [] if c["name"] == "upf-mode"), {})
        # a run that changed nothing keeps the time of the deploy that did: after a deploy the agents start their
        # investigations afresh (what they saw is gone) — after a run that only found everything in place, nothing is
        prev = st.get("record") or {}
        changed = any(x.get("result") in ("applied", "written") for x in run["steps"])
        at = self.clock() if changed or not prev.get("deployed_at") else prev["deployed_at"]
        rec = {**reportmod.summary(self.bp, self.fp, self.where), "deployed_at": at,
               "upf_ports": (self.bp.get("upf") or {}).get("ports"), "host_upf_verdict": um.get("summary"),
               "subscribers": len(subs), "steps": [{"step": x.get("step"), "result": x.get("result")}
                                                   for x in run["steps"]]}
        st["record"] = rec
        path = os.path.join(self.dir, "record.json")
        with open(path, "w") as fh:
            json.dump(rec, fh, indent=1)
        kube, ns = self.bp.get("kube") or "kubectl", self.bp.get("namespace") or "tossi-core"
        import base64
        b64 = base64.b64encode(json.dumps(rec).encode()).decode()     # the record travels in the command: any target
        if any(s.get("name") == "core" for s in self.bp.get("steps") or []):
            self._sh(f"f=$(mktemp) && echo {b64} | base64 -d > $f && {kube} -n {ns} create configmap tossi-deploy "
                     f"--from-literal=blueprint={self.fp} --from-file=record=$f --dry-run=client -o yaml | {kube} apply -f -; "
                     f"rm -f $f", f"{tag}-record.log", 60)
            self._tell_agents(True)
        run["record"] = rec

    def _healthy(self, s: dict, tag: str) -> bool:
        end = self.clock() + int(s.get("wait_s", 300))
        while True:
            if self._sh(s["health"], f"{tag}-{s['name']}.log", 60, s.get("check_on"))[0] == 0:
                return True
            if self.clock() >= end:
                return False
            self.sleep(10)

    def _window(self, on: bool) -> None:
        """Tell the agents this deploy is changing the core (ConfigMap tossi-deploy, key `changing`), and when it is done:
        no repair runs on a half-changed environment (live 2026-10-30: between the new host network and the new UPF, an
        agent pinned the old UPF's MAC for the new one's address — no uplink after the switch). Best effort: a first
        deploy has no ConfigMap and no agents yet."""
        if not any(s.get("name") == "core" for s in self.bp.get("steps") or []):
            return
        val = json.dumps({"since": round(time.time()), "by": "deploy-agent", "where": self.where}) if on else None
        p = json.dumps({"data": {"changing": val}}).replace("'", "")
        tpl = ("{kube} -n {namespace} patch configmap tossi-deploy --type merge -p '"
               + p.replace("{", "{{").replace("}", "}}") + "' >/dev/null 2>&1 || true")
        try:
            self._sh(tpl, "change-window.log", 30, "host")
        except Exception:  # noqa: BLE001 — telling the agents never stops a deploy
            pass

    def _end(self, st: dict, run: dict, ok: bool, stopped: str | None, why: str, undo: list[str] | None = None) -> dict:
        self._window(False)
        if runner.STOP.is_set() and not ok:
            # stopped by the operator (the NMS's Stop, Ctrl+C): what is done stays, as a Ctrl+C in a terminal leaves it
            undo, why = None, STOPPED_WHY
        # the platform keeps what works when a later step fails (live 2026-12-03 .62: the agents' image was slow, and the
        # background run took Metrics down on its way out); a core deploy still takes back a first install that stopped
        if undo and not ok and self.bp.get("rollback", True):
            # a FIRST install that fails half-way takes back what this run put in, newest first; an upgrade keeps
            # what ran before (its own undo would remove a working core): `undo` holds only the steps new in this run
            by = {s["name"]: s for s in self.bp.get("steps") or []}
            for name in reversed(undo):
                u = by[name].get("undo")
                if u and by[name].get("owned"):
                    rc, _ = self._sh(u, f"undo-{name}.log")
                    run.setdefault("undone", []).append({"step": name, "ok": rc == 0})
                    st["steps"].pop(name, None)
        run.update(ok=ok, stopped_at=stopped, why=why, took_s=round(self.clock() - run["at"], 1))
        st.setdefault("runs", []).append(run)
        st["runs"] = st["runs"][-50:]
        st["last"] = {k: run.get(k) for k in ("action", "ok", "stopped_at", "why", "at", "took_s", "fingerprint")}
        st["last"]["upf_fallback"] = (self.bp.get("upf") or {}).get("fallback")
        self._save(st)
        fb = self.fallback_said() if ok else ""
        what = "Kubernetes" if run["action"] == "kubernetes" else f"{run['action']} of TossiCore"
        self.report(run["action"], f"{what} on {self.where}: "
                    + ((f"done, but {fb}" if fb else "done") if ok else f"stopped at {stopped} — {why}")[:400],
                    {"deployment": reportmod.summary(self.bp, self.fp, self.where), "phase": "ended", "ok": ok,
                     "stopped_at": stopped, "why": why[:1000], "took_s": run.get("took_s"),
                     "steps": [{"step": x.get("step"), "result": x.get("result")} for x in run["steps"]]})
        changed = any(x.get("result") in ("applied", "written") for x in run["steps"])
        return {"ok": ok, "changed": changed, "stopped_at": stopped, "why": why, "steps": run["steps"],
                "preflight": run.get("preflight", [])}

    def workloads(self) -> dict:
        """The core's pods on its server now, for the NMS: each network function, ready or not, its restarts, since
        when, its version. Read-only; only these fields leave (never a pod's spec or environment)."""
        ns = self.bp.get("namespace") or "tossi-core"
        rc, out = self.run(self._cmd("{kube} -n {namespace} get pods -o json"), timeout=20)
        items = None
        if rc == 0:
            try:
                items = json.loads(out).get("items") or []
            except ValueError:
                pass
        if items is None:
            last = [x for x in (out or "").strip().splitlines() if x.strip()]
            return {"ok": False, "namespace": ns, "why": last[-1][:200] if last else f"exit {rc}", "nfs": []}
        nfs = []
        for p in items:
            md, sp, ss = p.get("metadata") or {}, p.get("spec") or {}, p.get("status") or {}
            cs = ss.get("containerStatuses") or []
            name = str(md.get("name") or "")
            img = str(((sp.get("containers") or [{}])[0]).get("image") or "").rsplit("/", 1)[-1]
            waiting = next((str(c["state"]["waiting"].get("reason") or "") for c in cs
                            if (c.get("state") or {}).get("waiting")), "")
            nfs.append({"nf": re.sub(r"-[a-z0-9]{8,10}-[a-z0-9]{5}$|-\d+$", "", name), "pod": name,
                        "ready": sum(1 for c in cs if c.get("ready")), "containers": len(cs) or len(sp.get("containers") or []),
                        "phase": str(ss.get("phase") or ""), "reason": waiting,
                        "restarts": sum(int(c.get("restartCount") or 0) for c in cs), "since": ss.get("startTime"),
                        "version": img.split(":", 1)[1].split("@")[0] if ":" in img else "", "image": img.split(":", 1)[0]})
        # our IMS runs beside the core in its own namespace (Q270, live 2026-12-03 .62: the panel never showed it)
        if (self.bp.get("ims") or {}).get("enabled"):
            rc, out = self.run(self._cmd("{kube} -n tossi-ims get pods -o json"), timeout=20)
            try:
                for p in (json.loads(out).get("items") or []) if rc == 0 else []:
                    md, sp, ss = p.get("metadata") or {}, p.get("spec") or {}, p.get("status") or {}
                    cs = ss.get("containerStatuses") or []
                    name = str(md.get("name") or "")
                    img = str(((sp.get("containers") or [{}])[0]).get("image") or "").rsplit("/", 1)[-1]
                    waiting = next((str(c["state"]["waiting"].get("reason") or "") for c in cs
                                    if (c.get("state") or {}).get("waiting")), "")
                    nfs.append({"nf": re.sub(r"-[a-z0-9]{8,10}-[a-z0-9]{5}$|-\d+$", "", name), "pod": name,
                                "ready": sum(1 for c in cs if c.get("ready")),
                                "containers": len(cs) or len(sp.get("containers") or []),
                                "phase": str(ss.get("phase") or ""), "reason": waiting,
                                "restarts": sum(int(c.get("restartCount") or 0) for c in cs), "since": ss.get("startTime"),
                                "version": img.split(":", 1)[1].split("@")[0] if ":" in img else "", "image": img.split(":", 1)[0],
                                "group": "ims"})
            except ValueError:
                pass
        return {"ok": True, "namespace": ns, "nfs": sorted(nfs, key=lambda x: (x.get("group", ""), x["pod"]))}

    def deployed_answers(self) -> dict | None:
        """The answers the deployed core was made from: kept by the deploy that went through last, else read back from
        its record and the NMS (a core deployed before they were kept). None when not deployed or not readable."""
        st = self.state()
        if saved_answers(st):
            return saved_answers(st)
        if not st.get("record"):
            return None
        try:
            nms = self.nms_factory(self.bp)
            nms.login()
            return derived_answers(st["record"], nms._get, str((self.bp.get("network") or {}).get("device_group")
                                                               or "tossi-dg"))
        except Exception:  # noqa: BLE001 — an NMS that cannot be read: unknown, never a guess
            return None

    def status(self, plan: bool = True) -> dict:
        """plan=False: without running every step's check (a deploy running beside it says where it is itself)."""
        st = self.state()
        return {"fingerprint_now": self.fp, "deployed_fingerprint": st.get("fingerprint"), "last": st.get("last"),
                "steps": st.get("steps") or {}, "subscribers_added": len(st.get("subscribers") or []),
                "answers": saved_answers(st), "plan": self.plan() if plan else None}

    def destroy(self, dry: bool = True) -> dict:
        """Remove what this agent deployed — never the cluster, the NMS or the agents. dry=True lists it only."""
        owned = [s for s in self.bp.get("steps") or [] if s.get("owned") and self._wanted(s)]
        st = self.state()
        what = [f"{s['name']}: " + ("removed through the NMS (slice, device group, "
                                    f"{len(st.get('subscribers') or [])} subscriber(s) it added)"
                                    if s.get("builtin") == "seed" else (s.get("title") or "")
                                    + ("" if s.get("undo") else " — no undo command set: left in place"))
                for s in reversed(owned)]
        if dry:
            return {"ok": True, "dry": True, "would_remove": what}
        with self._lock():
            run = {"at": self.clock(), "action": "destroy", "fingerprint": self.fp, "steps": []}
            self.report("destroy", f"destroy of TossiCore started on {self.where}",
                        {"deployment": reportmod.summary(self.bp, self.fp, self.where), "phase": "started"})
            # every step says what it removes, as a deploy says what it does (live 2026-11-14: a destroy of 1 minute
            # showed only "destroying" and "done")
            for s in reversed(owned):
                title = s.get("title") or s["name"]
                if s.get("builtin") == "seed":
                    self.say(f"  {title}: removing through the NMS …")
                    try:
                        nms = self.nms_factory(self.bp)
                        bk = os.path.join(self.dir, f"backup-{time.strftime('%Y%m%d-%H%M%S')}.json")
                        n = nmsmod.backup(nms, self.bp, bk)
                        gone = nmsmod.remove(nms, self.bp, st.get("subscribers") or [])
                    except nmsmod.NmsError as e:
                        self.say(f"  {title}: not removed ({str(e)[:200]})")
                        return self._end(st, run, False, s["name"], str(e))
                    run["steps"].append({"step": s["name"], "result": "removed", "detail": gone,
                                         "backup": f"{bk} ({n} subscribers)"})
                    self.say(f"  {title}: removed — " + ("; ".join(gone) if gone else "nothing of this deploy was left")
                             + f" (a copy of its {n} subscriber(s) is kept on the server)")
                    st["subscribers"] = []
                elif s.get("builtin") == "netplan":
                    if st.get("netplan"):
                        import base64
                        self.say(f"  {title} …")
                        b64 = base64.b64encode(netplan.undo_script(st["netplan"]).encode()).decode()
                        self._sh(f"echo {b64} | base64 -d | sh", f"destroy-{s['name']}.log")
                        st.pop("netplan", None)
                        self.say(f"  {title}: removed")
                    run["steps"].append({"step": s["name"], "result": "removed"})
                elif s.get("undo"):
                    self.say(f"  {title} …")
                    rc, out = self._sh(s["undo"], f"destroy-{s['name']}.log", on=s.get("run_on"),
                                       task=(lambda t, title=title: self.progress(title, t)) if self.progress else None)
                    if rc != 0:
                        self.say(f"  {title}: not removed (exit {rc}; its log: logs/destroy-{s['name']}.log)")
                        return self._end(st, run, False, s["name"], f"{s['name']} undo failed (exit {rc})")
                    run["steps"].append({"step": s["name"], "result": "removed"})
                    self.say(f"  {title}: removed")
                else:
                    run["steps"].append({"step": s["name"], "result": "left (no undo command)"})
                    self.say(f"  {title}: left in place (this release has no command to remove it)")
                st["steps"].pop(s["name"], None)
            st.pop("fingerprint", None)
            import glob
            for f in glob.glob(os.path.join(self.dir, "*.done")):  # a later deploy checks every step again
                os.remove(f)
            if any(s.get("name") == "core" for s in self.bp.get("steps") or []):
                self._tell_agents(False)
            return self._end(st, run, True, None, "")


def platform_deployer(site: str | None, state_root: str, run, **kw) -> "Deployer | None":
    """The platform this deploy agent installed on this server (the NMS, the agents, their metrics and learning memory:
    `tossi-core platform`), as its release pins it now. None when it did not install one here (its state is not there):
    a platform installed otherwise is never touched."""
    d = os.path.join(state_root, "platform")
    if not os.path.isfile(os.path.join(d, "state.json")):
        return None
    from deploy_agent import targets as _targets
    bp = bpmod.for_target(bpmod.load(site, kind="platform"), dict(_targets.HOST))
    return Deployer(bp, run, d, host_run=run, **kw)


def platform_due(p: "Deployer | None") -> list[str]:
    """What of the platform a deploy brings up to its release first (the steps a changed release makes run)."""
    if p is None:
        return []
    return [str(x.get("title") or x.get("step")) for x in p.plan() if x.get("status") == "will-run"]
