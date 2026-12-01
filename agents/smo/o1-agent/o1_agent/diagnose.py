# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What a failure means: the known failures of this integration, each from a real one, as (cause, fix, who fixes it).

Every function takes raw evidence (an exception text, an HTTP code, a pod's waiting reason) and returns
{"cause", "fix", "who"}; who is "agent" (it heals this by itself), "ran" (the RAN's operator), "smo" or "admin".
Nothing here guesses beyond the evidence: an unknown failure says so, and keeps the evidence.
"""
from __future__ import annotations

import re

# modules a NETCONF node may leave unavailable in SDNC: NETCONF-server plumbing that carries no 3GPP data
HARMLESS_UNAVAILABLE = ("netopeer-notifications", "netopeer-notifcations")


def _r(cause: str, fix: str, who: str) -> dict:
    return {"cause": cause, "fix": fix, "who": who}


def gnb_ws(res: dict) -> dict:
    """The gNB's remote-control WebSocket did not answer as it should (wsprobe.probe)."""
    st, why = res.get("stage"), res.get("reason", "")
    if st == "connect" and "refused" in why:
        return _r("Nothing listens on the gNB's remote-control port: the gNB is not running, or remote_control is not enabled in its config.",
                  "Start the gNB, with `remote_control: enabled: true` (and `bind_addr` reachable from the RAN's cluster) in its config.", "ran")
    if st == "connect":
        return _r(f"The gNB's address cannot be reached from this server ({why}).",
                  "Check the address and port of the RAN, and the route or firewall between this server and the RAN.", "admin")
    if st == "handshake":
        return _r(f"That port answers, but it is not the gNB's remote-control WebSocket ({why}).",
                  "Check the port: the gNB's remote_control port is 8001 by default.", "admin")
    if st == "metrics":
        return _r("The gNB answers but sends no metrics. With a ZeroMQ radio and no UE the gNB's clock does not advance, so it reports nothing.",
                  "Attach a UE, or run the gNB with `ru_dummy` (a radio that free-runs) when there is no radio.", "ran")
    return _r("The gNB did not answer the metrics subscription.", "Look at the gNB's own log: is it started, and is its metrics enabled?", "ran")


def pod(waiting: str, message: str = "", logs: str = "") -> dict:
    """A container of the O1 pod that is not running: its waiting reason and message, and the last lines of its log."""
    m = f"{waiting} {message}".lower()
    if "imagepullbackoff" in m or "errimagepull" in m or "manifest unknown" in m or "not found" in m and "image" in m:
        if "manifest unknown" in m or "not found" in m:
            return _r(f"The image does not exist in its registry ({message[:140]}).",
                      "Push the image the release names (release.yaml), or correct its name or tag.", "admin")
        if "unauthorized" in m or "denied" in m or "authentication" in m:
            return _r("The registry refused the pull (not logged in, or a private image).", "Make the image public, or give the cluster an image pull secret.", "admin")
        return _r(f"The cluster cannot pull the image ({message[:140]}): no route to the registry, or a slow link.",
                  "Check the RAN's internet access (or a registry mirror) and try again; the first pull of the NETCONF image is large.", "admin")
    if "crashloopbackoff" in m or "error" in m:
        if "address already in use" in logs.lower() or "port 830" in logs.lower() and "bind" in logs.lower():
            return _r("The NETCONF server cannot bind port 830 in the pod.",
                      "The pod needs the sysctl net.ipv4.ip_unprivileged_port_start=0 (the agent's manifest sets it); the cluster may forbid it.", "admin")
        if "no such file" in logs.lower() or "unknown option" in logs.lower() or "unrecognized arguments" in logs.lower():
            return _r("The container refused its start arguments: the image and the agent are of different versions.",
                      "Use the image tags the release pins (release.yaml).", "admin")
        return _r("A container keeps crashing.", "Read the container's log in the support bundle.", "admin")
    if "createcontainerconfigerror" in m or "createcontainererror" in m:
        return _r(f"The container could not be created ({message[:140]}).", "Read the pod's events in the support bundle.", "admin")
    if "unschedulable" in m or "insufficient" in m:
        return _r("The pod cannot be placed on a node: not enough CPU or memory.", "Free resources on the RAN's cluster.", "admin")
    return _r(f"The pod is not ready ({waiting or 'pending'}).", "Wait a little; if it lasts, read the pod's events in the support bundle.", "admin")


def adapter_connections(st: dict, gnb_ok: bool) -> dict:
    """The adapter's /status shows a connection down."""
    if not st.get("ws_connected"):
        if gnb_ok:
            return _r("The adapter cannot reach the gNB's WebSocket, although this server can: the RAN's cluster has no route to it, "
                      "or the gNB listens on an address the pod cannot reach.",
                      "Point the RAN's WebSocket address at one the RAN's pods can reach (the node's address, not 127.0.0.1), and let remote_control bind it.", "ran")
        return _r("The adapter cannot reach the gNB's WebSocket, and the gNB is not answering either.", "Fix the gNB first (see the RAN check).", "ran")
    if not st.get("netconf_connected"):
        return _r("The adapter is not connected to its NETCONF server.", "The NETCONF server in the pod may be starting or loading its datastore; the agent waits, then restarts the pod.", "agent")
    return {}


def mount(status: int, node: dict | None, text: str = "") -> dict:
    """SDNC's view of the RAN's node."""
    if status == 0:
        return _r(f"SDNC does not answer ({text[:120]}).", "Check that SDNC (onap-sdnc-0) is running; the SMO deploy agent shows it.", "smo")
    if status == 401:
        return _r("SDNC refused the agent's login.", "Set the SDNC user and password the agent uses (TOSSI_O1_SDNC_USER, TOSSI_O1_SDNC_PASSWORD).", "admin")
    if status == 404 or node is None:
        return _r("The RAN is not registered in SDNC.", "Deploy it again: the agent mounts it.", "agent")
    cs = node.get("netconf-node-topology:connection-status")
    if cs == "connecting":
        return _r("SDNC is still connecting to the NETCONF server, or cannot: the NodePort is not reachable from SDNC, or SDNC could not build "
                  "the schema of the node (a YANG module its strict parser refuses).",
                  "The agent waits, re-registers, and as the last resort restarts SDNC. Check that the RAN's NodePort is open to this server.", "agent")
    if cs == "unable-to-connect":
        return _r("SDNC cannot connect to the NETCONF server (address, port or login).", "Check the RAN's node IP and NodePort, and the NETCONF login.", "agent")
    return _r(f"SDNC reports the node as {cs}.", "Look at SDNC's log for this node.", "smo")


def unavailable_capabilities(node: dict) -> list[str]:
    """The modules SDNC could not use, except the harmless ones."""
    caps = (node.get("netconf-node-topology:unavailable-capabilities") or {}).get("unavailable-capability") or []
    bad = []
    for c in caps:
        name = str(c.get("capability", ""))
        if not any(h in name for h in HARMLESS_UNAVAILABLE):
            bad.append(name)
    return bad


def cm_read(status: int, text: str) -> dict:
    if status == 0:
        return _r(f"SDNC does not answer ({text[:100]}).", "Check SDNC.", "smo")
    if status == 404:
        return _r("SDNC has the node, but not the 3GPP tree: modules SDNC could not load hide it.",
                  "Look at the node's unavailable capabilities in the support bundle; a YANG module the NETCONF server serves is refused by SDNC's strict parser.", "agent")
    if status in (401, 403):
        return _r("SDNC refused the read.", "Check the agent's SDNC login.", "admin")
    return _r(f"SDNC answered {status} to a read of the RAN's configuration.", "See the evidence.", "smo")


def cm_roundtrip(stage: str, detail: str = "") -> dict:
    if stage == "write":
        return _r(f"SDNC refused the test change ({detail[:120]}).", "Check the node's model, and the agent's SDNC login.", "smo")
    if stage == "ack":
        return _r("The change reached the datastore but the gNB did not acknowledge it in time: the adapter is slow or not subscribed to "
                  "the datastore's notifications (this happened after a fresh start).",
                  "The agent restarts the pod; if it lasts, read the adapter's log in the support bundle.", "agent")
    if stage == "restore":
        return _r("The test change was made but could not be put back: the RAN keeps a changed value.", "Restore the value by hand in SDNC (the evidence names it).", "admin")
    return _r("The configuration round trip failed.", "See the evidence.", "agent")


def ves(st: dict) -> dict:
    """The adapter's VES delivery (its /status "ves")."""
    err = str(st.get("last_error") or "")
    code = st.get("last_status")
    low = err.lower()
    if "wrong version number" in low or "ssl" in low and "http" in low:
        return _r("The adapter speaks https to a collector that speaks http (or the other way round).", "Set the VES scheme to match the collector.", "admin")
    if "refused" in low or "timed out" in low or "no route" in low or "name or service" in low or "unreachable" in low or "max retries" in low:
        return _r(f"The adapter cannot reach the VES collector ({err[:120]}).",
                  "Set the collector's address to one the RAN's cluster can route to (this server's LAN address), and check the collector's NodePort.", "admin")
    if code in (401, 403):
        return _r("The VES collector refused the adapter's login.", "Set the VES user and password (TOSSI_O1_VES_USER, TOSSI_O1_VES_PASSWORD).", "admin")
    if isinstance(code, int) and code >= 400:
        return _r(f"The VES collector refused the event (HTTP {code}).", "The collector validates events against a schema; see its log.", "smo")
    return _r("The VES registration did not go through.", "See the adapter's log in the support bundle.", "admin")


def pm(st: dict, target: str) -> dict:
    """The adapter's PM deliveries (its /status "pm") to the consumer the admin set."""
    err = str(st.get("last_error") or "").lower()
    if "refused" in err or "cannot connect" in err or "timeout" in err or "timed out" in err or "unreachable" in err or "no route" in err or "name or service" in err:
        return _r(f"The adapter cannot reach the PM consumer at {target}.",
                  "Check the address: it must be reachable from the RAN's cluster, and the consumer must be listening (for example an rApp's /pm endpoint).", "admin")
    if "http 4" in err or "http 5" in err:
        return _r(f"The PM consumer at {target} answered with an error ({st.get('last_error')}).", "Look at the consumer's log: it does not accept this envelope.", "admin")
    return _r("PM is not being delivered.", "See the adapter's PM counters in the support bundle.", "admin")


def pm_job_missing() -> dict:
    return _r("The PM job is not set or is locked in the RAN's configuration.", "The agent sets it from the consumer address; deploy again or use Verify.", "agent")


UNKNOWN = _r("The agent has no explanation for this; the evidence is kept.", "Download the support bundle.", "admin")


def short(text: str, n: int = 240) -> str:
    return re.sub(r"\s+", " ", str(text)).strip()[:n]
