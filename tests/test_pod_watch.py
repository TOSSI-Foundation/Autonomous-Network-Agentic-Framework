# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The pod states said while a deploy waits for its pods (operator 2026-12-14: a long image pull looked like a hang)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from deploy_agent import engine  # noqa: E402


def pod(name, waiting=None, ready=False, phase="Pending", image="docker.io/tossifoundation/amf:1.0.0", deleting=False):
    c = {"image": image, "ready": ready, "state": {"waiting": waiting} if waiting else {"running": {}}}
    md = {"name": name, **({"deletionTimestamp": "x"} if deleting else {})}
    return {"metadata": md, "spec": {"containers": [{"image": image}]}, "status": {"phase": phase, "containerStatuses": [c]}}


def ev(pod_name, reason, msg, t):
    return {"involvedObject": {"kind": "Pod", "name": pod_name}, "reason": reason, "message": msg, "lastTimestamp": t}


class PodStates(unittest.TestCase):
    def test_pulling_then_pulled_then_running(self):
        p = {"items": [pod("amf-6bd76877cd-fl42q", {"reason": "ContainerCreating"})]}
        e = {"items": [ev("amf-6bd76877cd-fl42q", "Pulling", 'Pulling image "docker.io/tossifoundation/amf:1.0.0"', "t1")]}
        self.assertEqual(engine.pod_states(p, e), {"amf": "pulling docker.io/tossifoundation/amf:1.0.0"})
        e["items"].append(ev("amf-6bd76877cd-fl42q", "Pulled", 'Successfully pulled image "x" in 32.1s (32.1s including waiting)', "t2"))
        self.assertEqual(engine.pod_states(p, e), {"amf": "image pulled in 32.1s, starting"})
        p = {"items": [pod("amf-6bd76877cd-fl42q", ready=True, phase="Running")]}
        self.assertEqual(engine.pod_states(p, e), {"amf": "running"})

    def test_pull_failure_says_image_and_why(self):
        p = {"items": [pod("smf-0", {"reason": "ImagePullBackOff", "message": "Back-off pulling image: not found"})]}
        self.assertEqual(engine.pod_states(p, {}), {"smf": "cannot pull docker.io/tossifoundation/amf:1.0.0: Back-off pulling image: not found"})

    def test_crash_loop_and_old_pod_ignored(self):
        p = {"items": [pod("nrf-7f9c8d6b5d-abcde", {"reason": "CrashLoopBackOff"}),
                       pod("nrf-55c4d9f7b8-zzzzz", ready=True, phase="Running", deleting=True)]}
        self.assertEqual(engine.pod_states(p, {}), {"nrf": "restarting (crash loop)"})


class Watch(unittest.TestCase):
    def test_says_only_changes(self):
        import json
        said, outs = [], []
        p1 = {"items": [pod("amf-6bd76877cd-fl42q", {"reason": "ContainerCreating"})]}
        e1 = {"items": [ev("amf-6bd76877cd-fl42q", "Pulling", 'Pulling image "img:1"', "t1")]}
        p2 = {"items": [pod("amf-6bd76877cd-fl42q", ready=True, phase="Running")]}
        outs += [json.dumps(p1) + "@@EVENTS@@" + json.dumps(e1)] * 2 + [json.dumps(p2) + "@@EVENTS@@" + json.dumps(e1)]
        w = engine._PodWatch(lambda cmd, timeout: (0, outs.pop(0)), "kubectl", "tossi-core", said.append)
        w.tick(); w.tick(); w.tick()
        self.assertEqual(said, ["amf: pulling img:1", "amf: running"])


if __name__ == "__main__":
    unittest.main()
