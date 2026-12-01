# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The checks along the data path of one RAN, in order. The first broken link is what the operator is told.

  ran      the gNB answers on its remote-control WebSocket and sends metrics      (ground truth, asked of the gNB)
  pod      the O1 pod (NETCONF server + adapter) is running on the RAN's cluster
  adapter  the adapter is connected to its NETCONF server and to the gNB          (the adapter's own /status)
  mount    SDNC has the RAN's node, connected, with its 3GPP modules              (SDNC's own answer)
  cm       the RAN's configuration is readable through SDNC; deep: a change written through SDNC reaches the gNB and is put back
  fm       the VES collector accepted the adapter's registration
  pm       the PM job is set and the adapter delivers to the consumer the admin named (no consumer: a warning, not a fault)

A hop is ok | warn | problem | unknown (the agent cannot see) | skipped (a link it needs is broken, so it was not checked).
Each carries found / expected / evidence / cause / fix / who, so a failure explains itself.
"""
from __future__ import annotations

import json
import time
from datetime import datetime

from . import diagnose as dg
from .config import Config

ORDER = ["ran", "pod", "adapter", "mount", "cm", "fm", "pm"]
# what each check truly needs: the mount needs only the NETCONF server (the pod), not the gNB; a configuration round trip needs the adapter
# (it acknowledges through it); PM needs the mount (the job is set through SDNC) and the gNB (it is the source of the metrics)
NEEDS = {"ran": [], "pod": [], "adapter": ["pod"], "mount": ["pod"], "cm": ["mount", "adapter"], "fm": ["pod"], "pm": ["mount", "ran"]}
TITLES = {"ran": "RAN (gNB)", "pod": "O1 pod on the RAN", "adapter": "O1 adapter", "mount": "Registration in SDNC",
          "cm": "Configuration (CM)", "fm": "Faults and registration (FM, VES)", "pm": "Performance data (PM)"}

TOPO = "/rests/data/network-topology:network-topology/topology=topology-netconf"


def node_url(cfg: Config, node: str, query: str = "") -> str:
    return f"{cfg.sdnc_url}{TOPO}/node={node}{query}"


def mount_url(cfg: Config, node: str, path: str, query: str = "") -> str:
    return f"{cfg.sdnc_url}{TOPO}/node={node}/yang-ext:mount/{path}{query}"


def dn(ran: dict) -> dict:
    d = {"me": "ran1", "du": "du1", "cell": "nrcelldu1", "policy": "rrm_policy1", "cucp": "cucp1", "job": "defaulttrace"}
    d.update(ran.get("dn") or {})
    return d


def policy_path(ran: dict) -> str:
    d = dn(ran)
    return (f"_3gpp-common-managed-element:ManagedElement={d['me']}/_3gpp-nr-nrm-gnbdufunction:GNBDUFunction={d['du']}/"
            f"_3gpp-nr-nrm-nrcelldu:NRCellDU={d['cell']}/_3gpp-nr-nrm-rrmpolicy:RRMPolicyRatio={d['policy']}")


def job_path(ran: dict) -> str:
    d = dn(ran)
    return (f"_3gpp-common-managed-element:ManagedElement={d['me']}/_3gpp-nr-nrm-gnbcucpfunction:GNBCUCPFunction={d['cucp']}/"
            f"PerfMetricJob={d['job']}")


def hop(id_: str, state: str, found: str = "", expected: str = "", evidence: str = "", diag: dict | None = None, note: str = "") -> dict:
    h = {"id": id_, "title": TITLES[id_], "state": state, "found": found, "expected": expected, "evidence": evidence, "note": note,
         "cause": "", "fix": "", "who": ""}
    if diag:
        h.update({k: diag[k] for k in ("cause", "fix", "who") if k in diag})
    if state == "unknown" and not h["cause"]:
        h.update(cause="The agent cannot see this link (its source did not answer), so it cannot say it works.",
                 fix="Look again; if it lasts, see the evidence and the support bundle.", who="admin")
    return h


class Look:
    """One look at a RAN: what each check needs, fetched once (the pod, the adapter's status, SDNC's node)."""

    def __init__(self, cfg: Config, world, ran: dict, sleep=time.sleep, clock=time.time):
        self.cfg, self.w, self.ran, self.sleep, self.clock = cfg, world, ran, sleep, clock
        self._pod = None
        self._ad = None
        self._node = None

    # ---- fetches --------------------------------------------------------------------------------------------------
    def pod(self) -> dict | None:
        if self._pod is None:
            rc, out = self.w.kubectl(self.ran, f"get pods -l tossi.org/ran={self.ran['name']} -o json", timeout=30)
            items = []
            if rc == 0:
                try:
                    items = json.loads(out).get("items") or []
                except ValueError:
                    items = []
            # a pod of an earlier run may still be shutting down: it is never "the pod"; of the others, the newest
            live = [p for p in items if not (p.get("metadata") or {}).get("deletionTimestamp")]
            live.sort(key=lambda p: (p.get("metadata") or {}).get("creationTimestamp", ""), reverse=True)
            self._pod = {"rc": rc, "out": out, "pod": live[0] if live else None}
        return self._pod

    def adapter(self) -> tuple[dict | None, str]:
        """The adapter's /status through the Kubernetes API (no port is opened for it) -> (status, why not)."""
        if self._ad is None:
            p = (self.pod() or {}).get("pod")
            if not p:
                self._ad = (None, "no pod")
            else:
                name = p["metadata"]["name"]
                rc, out = self.w.kubectl(self.ran, f"get --raw /api/v1/namespaces/{self.cfg.namespace}/pods/{name}:{self.cfg.health_port}/proxy/status", timeout=20)
                try:
                    self._ad = (json.loads(out), "") if rc == 0 else (None, dg.short(out))
                except ValueError:
                    self._ad = (None, dg.short(out))
        return self._ad

    def node(self) -> tuple[int, dict | None, str]:
        if self._node is None:
            st, text = self.w.http("GET", node_url(self.cfg, self.ran["name"], "?content=nonconfig"), self.cfg.sdnc_user, self.cfg.sdnc_password)
            node = None
            if st == 200:
                try:
                    node = json.loads(text)["network-topology:node"][0]
                except (ValueError, KeyError, IndexError):
                    node = None
            self._node = (st, node, text)
        return self._node

    def fresh_adapter(self) -> tuple[dict | None, str]:
        self._ad = None
        return self.adapter()


# ---- the checks -----------------------------------------------------------------------------------------------------
def check_ran(lk: Look) -> dict:
    res = lk.w.gnb(lk.ran["ws_host"], lk.ran["ws_port"])
    where = f"{lk.ran['ws_host']}:{lk.ran['ws_port']}"
    if res["ok"]:
        return hop("ran", "ok", f"the gNB at {where} sends metrics ({', '.join(res.get('keys') or [])}) after {res.get('first_frame_s')} s",
                   "the gNB answers and sends metrics")
    return hop("ran", "problem", f"{where}: {res.get('reason')}", "the gNB answers and sends metrics", evidence=res.get("reason", ""), diag=dg.gnb_ws(res))


def check_pod(lk: Look) -> dict:
    d = lk.pod()
    if d["rc"] != 0:
        return hop("pod", "unknown", "the agent cannot read the RAN's cluster", "the O1 pod is running", dg.short(d["out"]),
                   {"cause": "The agent's access to the RAN's cluster failed (kubeconfig, address, or the account's permissions).",
                    "fix": "Check the RAN's kubeconfig and that the API server is reachable from this server.", "who": "admin"})
    p = d["pod"]
    if not p:
        return hop("pod", "problem", "no O1 pod on the RAN's cluster", "the O1 pod is running", diag={"cause": "The O1 pod is not deployed.", "fix": "Deploy this RAN.", "who": "agent"})
    cs = (p.get("status") or {}).get("containerStatuses") or []
    ready = [c["name"] for c in cs if c.get("ready")]
    if (p.get("status") or {}).get("phase") == "Running" and len(ready) == 2:
        restarts = sum(c.get("restartCount", 0) for c in cs)
        return hop("pod", "ok", f"{p['metadata']['name']}: netconf and adapter ready" + (f" ({restarts} restarts)" if restarts else ""), "both containers ready")
    bad = next((c for c in cs if not c.get("ready")), None)
    waiting = ((bad or {}).get("state") or {}).get("waiting") or {}
    term = ((bad or {}).get("lastState") or {}).get("terminated") or {}
    reason = waiting.get("reason") or term.get("reason") or (p.get("status") or {}).get("phase", "Pending")
    message = waiting.get("message") or term.get("message") or ""
    logs = ""
    if bad and reason in ("CrashLoopBackOff", "Error"):
        rc, logs = lk.w.kubectl(lk.ran, f"logs {p['metadata']['name']} -c {bad['name']} --tail=30 --previous", timeout=20)
    cond = next((c for c in (p.get("status") or {}).get("conditions") or [] if c.get("status") == "False" and c.get("reason")), {})
    if not bad and cond.get("reason") == "Unschedulable":
        reason, message = "Unschedulable", cond.get("message", "")
    return hop("pod", "problem", f"{(bad or {}).get('name', 'pod')}: {reason}", "both containers ready", dg.short(f"{reason}: {message} {logs[-300:]}", 400), dg.pod(reason, message, logs))


def check_adapter(lk: Look, gnb_ok: bool) -> dict:
    st, why = lk.adapter()
    if st is None:
        return hop("adapter", "unknown", "the adapter's status cannot be read", "NETCONF and gNB connections up", why,
                   {"cause": "The pod is up but its health API does not answer through the Kubernetes API (the account may lack pods/proxy, or the adapter is starting).",
                    "fix": "Wait; if it lasts, check the account's permissions and the adapter's log.", "who": "admin"})
    if st.get("netconf_connected") and st.get("ws_connected"):
        ref = st.get("refused_changes") or []
        extra = ""
        if ref:
            last = ref[-1]
            what = ", ".join(sorted({k.split("']")[-2].split("['")[-1] if "']" in k else k for k in last.get("keys", [])}))[:80]
            extra = f"; {len(ref)} change(s) refused since it started, the last at {str(last.get('time'))[:19]} ({what})"
        return hop("adapter", "ok", "connected to its NETCONF server and to the gNB" + extra, "NETCONF and gNB connections up",
                   note=("History, not a fault now: a change needing a gNB restart was asked of the RAN and refused, because the gNB takes it only at "
                         "start-up. If it is still in the RAN's configuration, the RAN differs from it until the gNB is restarted with it.") if ref else "")
    return hop("adapter", "problem", f"netconf {'up' if st.get('netconf_connected') else 'DOWN'}, gNB {'up' if st.get('ws_connected') else 'DOWN'}",
               "NETCONF and gNB connections up", json.dumps({k: st.get(k) for k in ("netconf_connected", "ws_connected")}), dg.adapter_connections(st, gnb_ok))


def check_mount(lk: Look) -> dict:
    status, node, text = lk.node()
    if status != 200 or node is None:
        diag = dg.mount(status, node, text)
        state = "unknown" if status == 0 else "problem"
        return hop("mount", state, "SDNC does not answer" if status == 0 else f"SDNC answered {status}: the node is not there",
                   "the node is connected in SDNC", dg.short(text), diag)
    cs = node.get("netconf-node-topology:connection-status")
    if cs != "connected":
        return hop("mount", "problem", f"connection-status: {cs}", "connected", dg.short(json.dumps(node)[:300]), dg.mount(status, node, text))
    bad = dg.unavailable_capabilities(node)
    n_av = len((node.get("netconf-node-topology:available-capabilities") or {}).get("available-capability") or [])
    if bad:
        return hop("mount", "problem", f"connected, but SDNC could not use {len(bad)} module(s): {', '.join(bad[:4])}", "no unavailable module",
                   ", ".join(bad[:8]), dg.cm_read(404, ""))
    return hop("mount", "ok", f"connected, {n_av} capabilities available, none unusable", "connected, all modules usable")


def check_cm(lk: Look, deep: bool = False, restore: dict | None = None) -> dict:
    cfg, ran = lk.cfg, lk.ran
    st, text = lk.w.http("GET", mount_url(cfg, ran["name"], f"_3gpp-common-managed-element:ManagedElement={dn(ran)['me']}", "?content=config&depth=2"),
                         cfg.sdnc_user, cfg.sdnc_password, timeout=30)
    if st != 200:
        return hop("cm", "problem" if st else "unknown", f"reading ManagedElement={dn(ran)['me']}: {st or 'no answer'}", "the 3GPP tree is readable through SDNC",
                   dg.short(text), dg.cm_read(st, text))
    if not deep:
        return hop("cm", "ok", "the RAN's configuration is readable through SDNC", "readable")
    return roundtrip(lk)


def roundtrip(lk: Look) -> dict:
    """Write a value through SDNC, see the gNB acknowledge it, put it back. The value: the first slice policy's dedicated ratio."""
    cfg, ran = lk.cfg, lk.ran
    url = mount_url(cfg, ran["name"], policy_path(ran))
    st, text = lk.w.http("GET", url, cfg.sdnc_user, cfg.sdnc_password, timeout=30)
    if st != 200:
        return hop("cm", "warn", f"readable; no slice policy to test a write with ({st})", "a round trip", dg.short(text), note="The RAN has no RRMPolicyRatio at the usual place; only reading was checked.")
    try:
        v = int(json.loads(text)["_3gpp-nr-nrm-rrmpolicy:RRMPolicyRatio"][0]["attributes"]["rRMPolicyDedicatedRatio"])
    except (ValueError, KeyError, IndexError, TypeError):
        return hop("cm", "warn", "readable; the slice policy has no dedicated ratio to test a write with", "a round trip", dg.short(text))

    def put(value: int) -> tuple[int, str]:
        body = json.dumps({"_3gpp-nr-nrm-rrmpolicy:RRMPolicyRatio": [{"id": dn(ran)["policy"], "attributes": {"rRMPolicyDedicatedRatio": value}}]})
        return lk.w.http("PATCH", url, cfg.sdnc_user, cfg.sdnc_password, body, "application/yang-data+json", timeout=30)

    def acks() -> int:
        s, _ = lk.fresh_adapter()
        return ((s or {}).get("cm") or {}).get("gnb_acks", -1)

    def wait_ack(before: int) -> float | None:
        t0 = lk.clock()
        while lk.clock() - t0 < cfg.cm_s:
            if acks() > before:
                return round(lk.clock() - t0, 1)
            lk.sleep(1)
        return None

    temp = 1 if v != 1 else 2
    a0 = acks()
    s1, t1 = put(temp)
    if s1 >= 300 or s1 == 0:
        return hop("cm", "problem", f"writing through SDNC: {s1 or 'no answer'}", "SDNC accepts the change", dg.short(t1), dg.cm_roundtrip("write", t1))
    lag = wait_ack(a0)
    a1 = acks()
    s2, t2 = put(v)                      # put the value back whatever happened
    if s2 >= 300 or s2 == 0:
        return hop("cm", "problem", f"the test value {temp} could not be put back to {v}: {s2 or 'no answer'}", "the value is restored", dg.short(t2), dg.cm_roundtrip("restore", t2))
    back = wait_ack(a1)
    if lag is None:
        return hop("cm", "problem", f"the gNB did not acknowledge the change within {cfg.cm_s} s", "the gNB acknowledges a change through SDNC", f"wrote {temp}, restored {v}", dg.cm_roundtrip("ack"))
    return hop("cm", "ok", f"a change written through SDNC reached the gNB in {lag} s and was put back" + (f" ({back} s)" if back is not None else ""),
               "write, gNB acknowledges, restore")


def check_fm(lk: Look) -> dict:
    st, why = lk.adapter()
    if st is None:
        return hop("fm", "unknown", "the adapter's status cannot be read", "the collector accepted the registration", why)
    v = st.get("ves") or {}
    if v.get("registration") == "ok":
        return hop("fm", "ok", f"the VES collector accepted the PNF registration (last answer {v.get('last_status')}); {v.get('sent', 0)} event(s) delivered",
                   "the collector accepted the registration")
    if v.get("registration") is None and not v.get("failed"):
        return hop("fm", "unknown", "no registration was sent yet", "the collector accepted the registration", note="The adapter registers when it starts.")
    return hop("fm", "problem", f"the VES registration {v.get('registration') or 'not sent'}: {v.get('last_error') or 'HTTP ' + str(v.get('last_status'))}",
               "the collector accepted the registration", dg.short(json.dumps(v)), dg.ves(v))


FRESH_S = 15      # a PM stream with a 1 s period that has not delivered for this long has stopped


def age_s(stamp: str | None, now: str | None) -> float | None:
    """Seconds between two timestamps of the adapter's own clock (its /status carries "now"); None when either is missing."""
    try:
        return (datetime.fromisoformat(now) - datetime.fromisoformat(stamp)).total_seconds()
    except (TypeError, ValueError):
        return None


def check_pm(lk: Look, previous_sent: int | None = None) -> dict:
    ran, cfg = lk.ran, lk.cfg
    target = (ran.get("pm_target") or "").strip()
    if not target:
        return hop("pm", "warn", "no PM consumer is set", "a consumer address (an rApp's /pm endpoint)",
                   note="PM is not sent: the PM job stays locked. Set the consumer's address on the RAN's page.")
    st, why = lk.adapter()
    if st is None:
        return hop("pm", "unknown", "the adapter's status cannot be read", "PM delivered to the consumer", why)
    s, text = lk.w.http("GET", mount_url(cfg, ran["name"], job_path(ran)), cfg.sdnc_user, cfg.sdnc_password, timeout=20)
    job = {}
    if s == 200:
        try:
            job = json.loads(text)["_3gpp-nr-nrm-gnbcucpfunction:PerfMetricJob"][0]["attributes"]
        except (ValueError, KeyError, IndexError, TypeError):
            job = {}
    if job.get("administrativeState") != "UNLOCKED" or job.get("streamTarget") != target:
        return hop("pm", "problem", f"the PM job is {job.get('administrativeState', 'missing')} / target {job.get('streamTarget')}", f"UNLOCKED, target {target}",
                   dg.short(text), dg.pm_job_missing())
    pmst = st.get("pm") or {}
    age = age_s(pmst.get("last_ok"), st.get("now"))
    if age is not None and age <= FRESH_S:
        return hop("pm", "ok", f"{pmst.get('sent', 0)} envelope(s) delivered to {target}, the last {age:.0f} s ago", f"PM delivered to {target}")
    # not delivering now: why, from what the adapter says
    if pmst.get("last_error"):
        return hop("pm", "problem", f"{pmst.get('failed', 0)} delivery failure(s); " + (f"the last good one {age:.0f} s ago" if age is not None else "none delivered yet"),
                   f"PM delivered to {target}", dg.short(pmst.get("last_error")), dg.pm(pmst, target))
    if age is not None:
        return hop("pm", "problem", f"no delivery for {age:.0f} s, and no error", f"PM delivered to {target}", dg.short(json.dumps(pmst)),
                   {"cause": "The adapter has the job but nothing to send: the gNB reports no metrics for it.", "fix": "Check the RAN check (is the gNB's clock advancing?).", "who": "ran"})
    return hop("pm", "problem" if previous_sent is not None else "unknown", "nothing delivered yet", f"PM delivered to {target}", dg.short(json.dumps(pmst)),
               {"cause": "The job was just set, or the gNB reports no metrics for it.", "fix": "Wait one period and look again; if it lasts, check the gNB's metrics.", "who": "ran"})


def run(lk: Look, deep: bool = False, previous_sent: int | None = None) -> list[dict]:
    """Every check, in order. A check whose prerequisite is not ok is skipped: the operator sees the first broken link, not its fallout."""
    out: dict[str, dict] = {}
    for h in ORDER:
        broken = next((n for n in NEEDS[h] if out[n]["state"] in ("problem", "unknown")), None)
        if broken:
            out[h] = hop(h, "skipped", f"not checked: {TITLES[broken]} is not ok", note=f"depends on {TITLES[broken]}")
            continue
        if h == "ran":
            out[h] = check_ran(lk)
        elif h == "pod":
            out[h] = check_pod(lk)
        elif h == "adapter":
            out[h] = check_adapter(lk, out["ran"]["state"] == "ok")
        elif h == "mount":
            out[h] = check_mount(lk)
        elif h == "cm":
            out[h] = check_cm(lk, deep)
        elif h == "fm":
            out[h] = check_fm(lk)
        elif h == "pm":
            out[h] = check_pm(lk, previous_sent)
    return [out[h] for h in ORDER]


def first_problem(hops: list[dict]) -> dict | None:
    return next((h for h in hops if h["state"] == "problem"), None)


def first_not_ok(hops: list[dict]) -> dict | None:
    """A deploy passes only when every link is ok or only a warning: a link the agent cannot see is not a pass."""
    return next((h for h in hops if h["state"] in ("problem", "unknown")), None)
