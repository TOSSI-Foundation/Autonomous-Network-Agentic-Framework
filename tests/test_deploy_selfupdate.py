# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The deploy agent follows its release (deploy_agent/selfupdate.py): the release folder's bundle replaces the running
agent when it differs, never with code that does not start, never under a running deploy."""
from __future__ import annotations

import fcntl
import io
import os
import sys
import tarfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from deploy_agent import selfupdate  # noqa: E402

GOOD = {"__init__.py": "", "cli.py": "X = 1\n", "api.py": "X = 1\n", "engine.py": "X = 1\n"}


def package(root, files) -> None:
    os.makedirs(os.path.join(root, "deploy_agent"), exist_ok=True)
    for name, body in files.items():
        with open(os.path.join(root, "deploy_agent", name), "w") as fh:
            fh.write(body)


def release(tmp_path, files, extra: dict | None = None) -> str:
    rel = tmp_path / "release"
    (rel / "bundle").mkdir(parents=True)
    with tarfile.open(rel / selfupdate.BUNDLE, "w:gz") as t:
        for name, body in {**{f"deploy_agent/{k}": v for k, v in files.items()}, **(extra or {})}.items():
            data = body.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return str(rel)


def test_a_new_release_agent_is_installed_and_the_old_one_kept(tmp_path):
    root = tmp_path / "opt"
    package(root, {**GOOD, "cli.py": "X = 0\n"})                      # the running one, older
    rel = release(tmp_path, GOOD)
    assert selfupdate.pending(rel, str(root))
    said = selfupdate.install(rel, str(root))
    assert "updated" in said and not selfupdate.pending(rel, str(root))
    assert (root / "deploy_agent" / "cli.py").read_text() == "X = 1\n"
    assert (root / "deploy_agent.prev" / "cli.py").read_text() == "X = 0\n"
    assert not [p for p in os.listdir(root) if p.startswith(".new-")]  # no leftovers


def test_the_same_agent_is_not_pending_and_no_release_means_nothing(tmp_path):
    root = tmp_path / "opt"
    package(root, GOOD)
    os.makedirs(root / "deploy_agent" / "__pycache__")
    (root / "deploy_agent" / "__pycache__" / "cli.cpython-310.pyc").write_bytes(b"x")   # compiled files do not count
    assert not selfupdate.pending(release(tmp_path, GOOD), str(root))
    assert not selfupdate.pending(None, str(root)) and not selfupdate.pending(str(tmp_path / "none"), str(root))


def test_an_agent_that_does_not_start_never_replaces_the_running_one(tmp_path):
    root = tmp_path / "opt"
    package(root, GOOD)
    rel = release(tmp_path, {**GOOD, "api.py": "def broken(:\n"})
    with pytest.raises(RuntimeError, match="does not start"):
        selfupdate.install(rel, str(root))
    assert (root / "deploy_agent" / "api.py").read_text() == "X = 1\n" and not (root / "deploy_agent.prev").exists()


def test_a_bundle_writing_outside_its_package_is_refused(tmp_path):
    root = tmp_path / "opt"
    package(root, GOOD)
    rel = release(tmp_path, GOOD, extra={"deploy_agent/../../evil.py": "x"})
    with pytest.raises(ValueError):
        selfupdate.install(rel, str(root))
    assert not (tmp_path / "evil.py").exists() and (root / "deploy_agent" / "cli.py").read_text() == "X = 1\n"


def test_a_running_deploy_is_seen(tmp_path):
    assert not selfupdate.deploy_running(str(tmp_path))
    with open(tmp_path / "lock", "a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        assert selfupdate.deploy_running(str(tmp_path))


NESTED = {**GOOD, "defaults/platform.yaml": "steps: []\n", "defaults/tossi-core.yaml": "steps: []\n", "wizard.py": "X = 1\n"}


def nested_package(root, files) -> None:
    for name, body in files.items():
        path = os.path.join(root, "deploy_agent", *name.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(body)


def test_a_package_with_a_subfolder_matches_its_own_bundle(tmp_path, monkeypatch):
    """Live 2026-11-13: the release's agent (with defaults/) never matched once installed: it installed itself 237 times
    in 20 minutes. The folder and the bundle are read in the same order now."""
    monkeypatch.delenv(selfupdate.JUST_INSTALLED, raising=False)
    root = tmp_path / "opt"
    nested_package(root, {**NESTED, "cli.py": "X = 0\n"})
    rel = release(tmp_path, NESTED)
    assert selfupdate.pending(rel, str(root))
    selfupdate.install(rel, str(root))
    monkeypatch.delenv(selfupdate.JUST_INSTALLED, raising=False)       # a fresh start: only the digests decide
    assert not selfupdate.pending(rel, str(root))
    assert selfupdate.digest_dir(str(root)) == selfupdate.digest_bundle(os.path.join(rel, selfupdate.BUNDLE))


def test_the_agent_started_again_never_installs_the_same_bundle_twice(tmp_path, monkeypatch):
    monkeypatch.delenv(selfupdate.JUST_INSTALLED, raising=False)
    root = tmp_path / "opt"
    nested_package(root, NESTED)
    rel = release(tmp_path, {**NESTED, "api.py": "X = 2\n"})
    selfupdate.install(rel, str(root))
    (root / "deploy_agent" / "api.py").write_text("X = 3\n")          # whatever makes them disagree after it
    assert not selfupdate.pending(rel, str(root))                      # not again: the restarted process knows
    monkeypatch.setenv(selfupdate.JUST_INSTALLED, "another")           # a newer release later: installed as usual
    assert selfupdate.pending(rel, str(root))
