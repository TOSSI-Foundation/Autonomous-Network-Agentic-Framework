# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""A step's TOSSI-NOTE messages are said on the deploy's page (live 2026-12-05 seven: an add-on still downloading its
image must be said, not stop the deploy)."""
from deploy_agent import engine


def test_notes_are_read_from_the_playbook_output_once_each():
    out = """TASK [core : the add-ons not ready yet] ***
ok: [node1] => (item=kafka-controller) => {
    "msg": "TOSSI-NOTE: kafka-controller: still downloading \\"docker.io/bitnamilegacy/kafka:4.0.0\\" after 360 s (a slow line): Kubernetes goes on starting it"
}
    "msg": "TOSSI-NOTE: nwdaf: not ready after 360 s: Kubernetes goes on starting it"
    "msg": "TOSSI-NOTE: nwdaf: not ready after 360 s: Kubernetes goes on starting it"
    "msg": "the add-ons running and ready"
"""
    assert engine.notes(out) == [
        'kafka-controller: still downloading "docker.io/bitnamilegacy/kafka:4.0.0" after 360 s (a slow line): '
        "Kubernetes goes on starting it",
        "nwdaf: not ready after 360 s: Kubernetes goes on starting it",
    ]


def test_no_notes():
    assert engine.notes("") == [] and engine.notes(None) == []
