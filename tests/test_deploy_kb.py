# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
The agents' TossiKB setting across a reinstall (deploy_agent/kb.py), offline. The install never asks about TossiKB:
  * before the platform is removed, the NMS's setting is kept (root only, written whole) for the next install
  * no Secret: nothing kept
  * the install takes no --kb option and has no TossiKB question
Run:  python3 -m pytest tests/test_deploy_kb.py
"""
from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from deploy_agent import cli, kb  # noqa: E402

KEY = 'k-ok$1"x'


def _fresh(monkeypatch, tmp_path):
    monkeypatch.setattr(kb, "ANSWER", str(tmp_path / "tossi" / "kb.json"))


def test_the_nms_choice_is_kept_before_the_platform_goes(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path)
    data = {k: base64.b64encode(v.encode()).decode() for k, v in
            {"TOSSIANAF_KB_MODE": "local", "TOSSIANAF_KB_URL": "http://x:1", "TOSSIANAF_KB_TOKEN": KEY}.items()}
    monkeypatch.setattr(kb, "_kubectl", lambda kube, *a: subprocess.CompletedProcess(a, 0, json.dumps({"data": data}), ""))
    assert kb.keep_from_cluster(["kubectl"]) is True
    assert json.load(open(kb.ANSWER)) == {"mode": "local", "url": "http://x:1", "key": KEY, "replaces": False}
    assert stat.S_IMODE(os.stat(kb.ANSWER).st_mode) == 0o600


def test_no_secret_keeps_nothing(monkeypatch, tmp_path):
    _fresh(monkeypatch, tmp_path)
    monkeypatch.setattr(kb, "_kubectl", lambda kube, *a: subprocess.CompletedProcess(a, 1, "", "NotFound"))
    assert kb.keep_from_cluster(["kubectl"]) is False
    assert not os.path.exists(kb.ANSWER)


def test_the_install_never_asks_about_tossikb():
    src = open(cli.__file__).read()
    assert "--kb" not in src and "TossiKB [" not in src and "_kb_choice" not in src
    assert not hasattr(kb, "choose")
