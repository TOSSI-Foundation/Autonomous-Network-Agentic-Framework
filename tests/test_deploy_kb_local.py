# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""TossiKB on this server (deploy_agent/kb_local): the packs a server needs follow its stacks; each pack's checksum
is checked before use; the agents' key is never shown; the packs address is Hugging Face unless the site names one.
The pack rules are the publisher's own (deploy/tossikb/packs.yaml), copied unchanged into the deploy agent."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import sys
import tarfile

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from deploy_agent import kb_local  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


def test_the_deploy_agent_has_the_publishers_pack_rules_unchanged():
    a = open(os.path.join(ROOT, "deploy", "tossikb", "packs.yaml")).read()
    b = open(os.path.join(ROOT, "src", "deploy_agent", "defaults", "tossikb-packs.yaml")).read()
    assert a == b


MANIFEST = {"version": "v1", "packs": {
    "base": {"file": "tossikb-base-v1.tar.gz", "always": True, "stacks": []},
    "core": {"file": "tossikb-core-v1.tar.gz", "stacks": ["tossicore", "tossicore"]},
    "ran": {"file": "tossikb-ran-v1.tar.gz", "stacks": ["tossiran", "ocudu"]}}}


def test_a_server_loads_base_and_the_packs_of_the_stacks_it_runs():
    assert kb_local.wanted(MANIFEST, {"tossicore"})[0] == ["base", "core"]
    assert kb_local.wanted(MANIFEST, {"ocudu", "tossicore"})[0] == ["base", "core", "ran"]
    names, why = kb_local.wanted(MANIFEST, set())
    assert names == ["base", "core", "ran"] and "no stack" in why            # never an empty knowledge base


def test_the_packs_address_is_hugging_face_unless_the_site_names_one(monkeypatch, tmp_path):
    monkeypatch.delenv("TOSSI_KB_PACKS_URL", raising=False)
    monkeypatch.setattr(kb_local, "SITE_URL_FILE", str(tmp_path / "none"))
    assert kb_local.packs_url() == "https://huggingface.co/datasets/tossi/tossikb/resolve"
    (tmp_path / "url").write_text("http://mirror.example:30881/datasets/tossi/tossikb/resolve/\n")
    monkeypatch.setattr(kb_local, "SITE_URL_FILE", str(tmp_path / "url"))
    assert kb_local.packs_url() == "http://mirror.example:30881/datasets/tossi/tossikb/resolve"
    monkeypatch.setenv("TOSSI_KB_PACKS_URL", "http://other/x")
    assert kb_local.packs_url() == "http://other/x"


def test_the_key_is_read_from_its_own_line_and_never_kept_in_the_lines():
    out = "xkb_abcDEF0123456789abcdef0123456789-_xyz\ntoken for 'tossi-agents-1': shown once, store it now\n"
    assert kb_local._token_of(out) == "xkb_abcDEF0123456789abcdef0123456789-_xyz"
    assert kb_local._token_of("no key here") == ""


def test_tossikbs_objects_run_on_the_control_plane_with_the_password_in_a_secret_only():
    y = kb_local.manifest_yaml("docker.io/tossi/tossikb:0.1.0-x", "pw123")
    objs = list(yaml.safe_load_all(y))
    kinds = {(o["kind"], o["metadata"]["name"]) for o in objs}
    assert {("Deployment", "kb-postgres"), ("Deployment", "kb-qdrant"), ("Deployment", "kb-zoekt"),
            ("Deployment", "kb-api"), ("Service", "kb-api"), ("Secret", "tossikb-db")} <= kinds
    api = next(o for o in objs if o["kind"] == "Deployment" and o["metadata"]["name"] == "kb-api")
    env = {e["name"]: e for e in api["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert "valueFrom" in env["TELCO_KB_PG_DSN"] and "pw123" not in json.dumps(api)      # the password: the Secret only
    assert env["TELCO_KB_EMBED_MODEL"]["value"] == "BAAI/bge-m3"


def _pack(path, files: dict[str, bytes]) -> str:
    with tarfile.open(path, "w:gz") as t:
        for n, data in files.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def test_a_pack_whose_checksum_is_wrong_is_never_used(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    pts = gzip.compress(b'{"id": 1, "vector": {}, "payload": {}}\n')
    sha_base = _pack(src / "tossikb-base-v1.tar.gz", {"telco_kb.dump": b"x", "collection.json": b"{}"})
    _pack(src / "tossikb-core-v1.tar.gz", {"points.jsonl.gz": pts})
    m = {"version": "v1", "packs": {
        "base": {"file": "tossikb-base-v1.tar.gz", "sha256": sha_base, "bytes": 1, "always": True, "stacks": []},
        "core": {"file": "tossikb-core-v1.tar.gz", "sha256": "0" * 64, "bytes": 1, "stacks": ["tossicore"]}}}

    def fetch(url, dest, say=None):
        if dest is None:
            return json.dumps(m)
        open(dest, "wb").write(open(src / url.rsplit("/", 1)[1], "rb").read())
        return dest
    ran = []
    kb = kb_local.KbLocal(lambda cmd, timeout=600: ran.append(cmd) or (0, ""), lambda: "img", lambda: {"tossicore"},
                          fetch=fetch, data=str(tmp_path / "kb"))
    with pytest.raises(RuntimeError, match="checksum"):
        kb.apply(lambda s: None)
    assert not ran                                                   # nothing started with a bad pack
    assert not os.path.exists(tmp_path / "kb" / "packs" / "tossikb-core-v1.tar.gz")
    assert os.path.exists(tmp_path / "kb" / "packs" / "tossikb-base-v1.tar.gz")      # the good one is kept


def test_no_tossikb_image_in_the_release_is_said_before_anything_is_fetched(tmp_path):
    fetched = []
    kb = kb_local.KbLocal(lambda cmd, timeout=600: (0, ""), lambda: "", lambda: set(),
                          fetch=lambda u, d, s=None: fetched.append(u), data=str(tmp_path))
    with pytest.raises(RuntimeError, match="no TossiKB image"):
        kb.apply(lambda s: None)
    assert not fetched



def test_the_operators_own_pack_choice_wins_and_base_is_always_added(tmp_path):
    seen = []
    kb = kb_local.KbLocal(lambda cmd, timeout=600: (0, ""), lambda: "img", lambda: {"ocudu"},
                          fetch=lambda u, d, s=None: json.dumps(MANIFEST) if d is None else seen.append(u),
                          data=str(tmp_path))
    assert kb.start([], threads=lambda **k: type("T", (), {"start": lambda self: None})())[0] == 400   # nothing picked
    assert kb.start(["base"], threads=lambda **k: type("T", (), {"start": lambda self: None})())[0] == 400
    lines = []
    with pytest.raises(Exception):
        kb.apply(lines.append, ["core"])               # stops at the download (no files here): the choice is said first
    assert "base, core (chosen on the page)" in lines[0] and "ran" not in lines[0]     # RAN not taken: not chosen
