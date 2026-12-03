# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""A fake world for the O1 agent: a RAN's cluster with its O1 pod, SDNC with a mount that connects in time, the gNB's WebSocket.

Time is simulated: the agent's sleep() advances it, so a deploy that waits minutes runs in milliseconds. Every failure the agent
must explain is a switch here (`gnb_up`, `image_error`, `mount_stuck`, `ves_error`, ...).
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

TOPO = "/rests/data/network-topology:network-topology/topology=topology-netconf"


class FakeWorld:
    def __init__(self):
        self.t = 1000.0
        # switches
        self.gnb_up = True
        self.gnb_stage = "connect"          # where the gNB probe stops when it is down
        self.gnb_reason = "refused: [Errno 111] Connection refused"
        self.cluster_ok = True
        self.rbac_deny: list[str] = []
        self.apply_error = ""
        self.image_error = ""               # "" | "manifest unknown" | "timeout"
        self.crash_logs = ""
        self.ready_after = 20.0
        self.adapter_unreadable = False
        self.adapter_ws_blocked = False     # the pod cannot reach the gNB although this server can
        self.sdnc_status = 200              # 200 | 0 | 401
        self.mount_after = 15.0
        self.mount_stuck = 0                # > 0: the mount never connects (an SDNC restart cures it, if restart_cures)
        self.restart_cures = True
        self.mount_unavailable = []         # modules SDNC cannot use
        self.cm_tree_status = 200
        self.cm_acks = True                 # the gNB acknowledges commands
        self.ves_error = ""                 # "" | "ssl" | "refused" | "401"
        self.pm_consumer_up = True
        self.pm_consumer_died_at: float | None = None   # the consumer worked until then
        self.ves_registered = True
        # state
        self.pod_applied_at: float | None = None
        self.manifests: list[dict] = []
        self.node: dict | None = None
        self.node_put_at = 0.0
        self.node_puts = 0
        self.job: dict | None = None
        self.policy = 0
        self.acks = 0
        self.pending_acks: list[float] = []
        self.pm_unlocked_at: float | None = None
        self.sdnc_restarts = 0
        self.calls: list[str] = []
        self.deleted_pods = 0
        self.linger_s = 0.0                 # a deleted pod stays listed (terminating) this long
        self.old_pod_until = 0.0

    # ---- time -----------------------------------------------------------------------------------------------------
    def clock(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s
        self._tick()

    def _tick(self) -> None:
        due = [x for x in self.pending_acks if x <= self.t]
        self.pending_acks = [x for x in self.pending_acks if x > self.t]
        if self.cm_acks:
            self.acks += len(due)

    # ---- the gNB --------------------------------------------------------------------------------------------------
    def gnb(self, host: str, port: int) -> dict:
        if self.gnb_up:
            return {"ok": True, "stage": "ok", "reason": "", "keys": ["du"], "first_frame_s": 0.9}
        return {"ok": False, "stage": self.gnb_stage, "reason": self.gnb_reason}

    # ---- the pod --------------------------------------------------------------------------------------------------
    def _pod_ready(self) -> bool:
        return self.pod_applied_at is not None and not self.image_error and self.t - self.pod_applied_at >= self.ready_after

    def _old_pod(self) -> list[dict]:
        if self.t < self.old_pod_until:
            cs = [{"name": n, "ready": True, "restartCount": 0, "state": {"running": {}}} for n in ("netconf", "adapter")]
            return [{"metadata": {"name": "o1-x-old", "deletionTimestamp": "2026-11-19T00:00:00Z", "creationTimestamp": "2026-11-19T00:00:00Z"},
                     "status": {"phase": "Running", "containerStatuses": cs}}]
        return []

    def _pod_json(self) -> dict:
        d = self._pod_json_new()
        d["items"] = self._old_pod() + d["items"]
        return d

    def _pod_json_new(self) -> dict:
        if self.pod_applied_at is None:
            return {"items": []}
        if self.image_error:
            msg = {"manifest unknown": "rpc error: manifest unknown: manifest unknown", "timeout": "dial tcp: i/o timeout"}[self.image_error]
            cs = [{"name": "netconf", "ready": False, "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff", "message": msg}}},
                  {"name": "adapter", "ready": False, "restartCount": 0, "state": {"waiting": {"reason": "ContainerCreating"}}}]
            return {"items": [{"metadata": {"name": "o1-x-abc"}, "status": {"phase": "Pending", "containerStatuses": cs}}]}
        ready = self._pod_ready()
        cs = [{"name": n, "ready": ready, "restartCount": 0, "state": {"running": {}} if ready else {"waiting": {"reason": "ContainerCreating"}}} for n in ("netconf", "adapter")]
        return {"items": [{"metadata": {"name": "o1-x-abc"}, "status": {"phase": "Running" if ready else "Pending", "containerStatuses": cs}}]}

    @staticmethod
    def _iso(t: float) -> str:
        return datetime.fromtimestamp(t, timezone.utc).isoformat()

    def _adapter_json(self) -> dict:
        pm_sent, failed, last_ok, last_error = 0, 0, None, None
        if self.pm_unlocked_at is not None:
            end = self.t
            if not self.pm_consumer_up:
                end = self.pm_consumer_died_at if self.pm_consumer_died_at is not None else self.pm_unlocked_at
            if self.pm_consumer_died_at is not None and self.pm_consumer_up:
                self.pm_consumer_up = True
            pm_sent = int(end - self.pm_unlocked_at)
            last_ok = self._iso(end) if pm_sent > 0 else None
            if not self.pm_consumer_up:
                failed = max(1, int(self.t - end))
                last_error = "ClientConnectorError: Cannot connect to host x:1 (Connection refused)"
        ves = {"sent": 1, "failed": 0, "last_status": 202, "last_ok": "now", "last_error": None, "registration": "ok"}
        if self.ves_error:
            err = {"ssl": "SSLError: wrong version number", "refused": "ConnectionError: Connection refused", "401": None}[self.ves_error]
            ves = {"sent": 0, "failed": 1, "last_status": 401 if self.ves_error == "401" else None, "last_ok": None, "last_error": err or "HTTP 401", "registration": "failed"}
        return {"success": "OK", "now": self._iso(self.t), "netconf_connected": True, "ws_connected": self.gnb_up and not self.adapter_ws_blocked, "restart_requested": False,
                "pm": {"sent": pm_sent, "failed": failed, "last_ok": last_ok, "last_error": last_error, "last_target": "x"},
                "ves": ves, "cm": {"live_changes": self.acks, "gnb_acks": self.acks, "last_gnb_ack": "now", "last_ack_cmd": "rrm_policy_ratio_set"}, "refused_changes": []}

    def kubectl(self, ran: dict, args: str, input_text: str | None = None, timeout: int = 60):
        self.calls.append("kubectl " + args)
        if not self.cluster_ok:
            return 1, "Unable to connect to the server: dial tcp 192.168.1.117:6443: connect: connection refused"
        if args.startswith("get deployments"):
            return 0, ""
        if args.startswith("auth can-i"):
            what = args[len("auth can-i "):]
            return 0, "no" if what in self.rbac_deny else "yes"
        if args.startswith("apply"):
            if self.apply_error:
                return 1, self.apply_error
            self.manifests = json.loads(input_text or "{}").get("items", [])
            self.pod_applied_at = self.t
            return 0, "deployment.apps/o1-x created\nservice/o1-x-netconf created"
        if args.startswith("get pods"):
            if "-o name" in args:
                return 0, "\n".join("pod/" + p["metadata"]["name"] for p in self._pod_json()["items"])
            return 0, json.dumps(self._pod_json())
        if args.startswith("get --raw"):
            if self.adapter_unreadable or not self._pod_ready():     # (the lingering old pod is never asked)
                return 1, "Error from server (ServiceUnavailable): the server is currently unable to handle the request"
            return 0, json.dumps(self._adapter_json())
        if args.startswith("logs"):
            return 0, self.crash_logs or "INFO started"
        if args.startswith("delete deployment"):
            self.pod_applied_at = None
            self.deleted_pods += 1
            self.old_pod_until = self.t + self.linger_s
            return 0, "deployment.apps deleted"
        if args.startswith("get events"):
            return 0, '{"items": []}'
        return 0, ""

    def smo_kubectl(self, args: str, timeout: int = 60):
        self.calls.append("smo " + args)
        if "delete pod" in args:
            self.sdnc_restarts += 1
            if self.restart_cures:
                self.mount_stuck = 0
            return 0, "pod deleted"
        if "get pod" in args:
            return 0, "true"
        return 0, ""

    # ---- HTTP: SDNC, VES ------------------------------------------------------------------------------------------
    def _node_status(self) -> str:
        if self.node is None:
            return ""
        if self.mount_stuck > 0:
            return "connecting"
        return "connected" if self.t - self.node_put_at >= self.mount_after else "connecting"

    def http(self, method: str, url: str, user=None, password=None, body=None, content_type="application/json", timeout=15):
        self.calls.append(f"{method} {url.split('8/', 1)[-1][:70]}")
        if "eventListener" in url:
            return 405, "method not allowed"
        if self.sdnc_status != 200:
            return self.sdnc_status, "Unauthorized" if self.sdnc_status == 401 else "ConnectionRefusedError: [Errno 111]"
        path = url.split(TOPO, 1)[-1] if TOPO in url else ""
        if path == "":
            return 200, '{"network-topology:topology":[{"topology-id":"topology-netconf"}]}'
        m = re.match(r"/node=([^/?]+)(/yang-ext:mount/(.*?))?(\?.*)?$", path)
        node, mount, sub = m.group(1), m.group(2), m.group(3) or ""
        if not mount:
            if method == "PUT":
                self.node = json.loads(body)["network-topology:node"][0]
                self.node_put_at = self.t
                self.node_puts += 1
                if self.mount_stuck > 0:
                    self.mount_stuck -= 0           # stays stuck until SDNC is restarted
                return 201, ""
            if method == "DELETE":
                existed = self.node is not None
                self.node = None
                return (204, "") if existed else (404, "")
            if self.node is None:
                return 404, '{"errors":{"error":[{"error-type":"protocol","error-tag":"data-missing"}]}}'
            cs = self._node_status()
            n = {"node-id": node, "netconf-node-topology:connection-status": cs}
            if cs == "connected":
                n["netconf-node-topology:available-capabilities"] = {"available-capability": [{"capability": f"c{i}"} for i in range(152)]}
                caps = [{"capability": "(urn:cesnet:netopeer-notifcations?revision=2026-01-05)netopeer-notifications"}] + [{"capability": c} for c in self.mount_unavailable]
                n["netconf-node-topology:unavailable-capabilities"] = {"unavailable-capability": caps}
            return 200, json.dumps({"network-topology:node": [n]})
        if self._node_status() != "connected":
            return 409, "node is not connected"
        if sub.startswith("_3gpp-common-managed-element:ManagedElement=ran1/_3gpp-nr-nrm-gnbcucpfunction"):      # the PM job
            if method == "PUT":
                self.job = json.loads(body)["_3gpp-nr-nrm-gnbcucpfunction:PerfMetricJob"][0]["attributes"]
                self.pm_unlocked_at = self.t if self.job["administrativeState"] == "UNLOCKED" else None
                return 204, ""
            if self.job is None:
                return 404, "{}"
            return 200, json.dumps({"_3gpp-nr-nrm-gnbcucpfunction:PerfMetricJob": [{"id": "defaulttrace", "attributes": self.job}]})
        if "RRMPolicyRatio" in sub:
            if method == "PATCH":
                self.policy = json.loads(body)["_3gpp-nr-nrm-rrmpolicy:RRMPolicyRatio"][0]["attributes"]["rRMPolicyDedicatedRatio"]
                self.pending_acks.append(self.t + 4)
                return 200, ""
            return 200, json.dumps({"_3gpp-nr-nrm-rrmpolicy:RRMPolicyRatio": [{"id": "rrm_policy1", "attributes": {"rRMPolicyDedicatedRatio": self.policy}}]})
        if sub.startswith("_3gpp-common-managed-element:ManagedElement=ran1"):
            if self.cm_tree_status != 200:
                return self.cm_tree_status, "{}"
            return 200, '{"_3gpp-common-managed-element:ManagedElement":[{"id":"ran1"}]}'
        return 404, "{}"
