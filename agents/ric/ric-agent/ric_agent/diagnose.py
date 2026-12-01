# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""What a failed pod means, in words an operator can act on.

Only causes the kubelet's own messages show are named; anything else is left as the kubelet's reason, never guessed.
"""
from __future__ import annotations

import re

IMAGE = re.compile(r'(?:Failed to pull image|Back-off pulling image)\s+"([^"]+)"')
MISSING = re.compile(r"not ?found|manifest unknown|no such manifest|\b404\b", re.I)
PULL = re.compile(r"ErrImagePull|ImagePullBackOff|Failed to pull image", re.I)
VOLUME = re.compile(r"VolumeMismatch|storageClassName does not match|unbound immediate PersistentVolumeClaims", re.I)


def explain(why: str, events: str = "") -> dict:
    """-> {hint, reinstall_helps, image?}. `why` is the kubelet reason of the pod ("c: ImagePullBackOff"), `events` the
    messages of the pod's events."""
    text = f"{why}\n{events}"
    if PULL.search(text):
        m = IMAGE.search(text)
        image = m.group(1) if m else ""
        if MISSING.search(text):
            return {"hint": f"Its image {image or ''} does not exist in the registry (it was removed upstream). A reinstall cannot fix this.".replace("image  ", "image "),
                    "reinstall_helps": False, "image": image}
        return {"hint": f"Its image {image or ''} could not be pulled (the network or the registry). A reinstall may help once the registry answers.".replace("image  ", "image "),
                "reinstall_helps": True, "image": image}
    if VOLUME.search(text):
        return {"hint": "Its storage claim cannot bind to a volume (the e2term volume is a hostPath volume of class local-storage). Check the cluster's volumes.",
                "reinstall_helps": False}
    if "CrashLoopBackOff" in text:
        return {"hint": "It keeps restarting. If it waits for another component (the RIC's rtmgr waits for appmgr) it recovers when that one is up.",
                "reinstall_helps": True}
    return {"hint": "", "reinstall_helps": True}


def component_of(pod: str) -> str:
    """A pod's component: its name without the suffixes Kubernetes adds."""
    return re.sub(r"(-[a-f0-9]{8,10}-[a-z0-9]{5}|-\d+|-[a-z0-9]{5})$", "", pod)
