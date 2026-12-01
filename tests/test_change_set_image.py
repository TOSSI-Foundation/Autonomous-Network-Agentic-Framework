# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""set-image: the release pin for one NF, checked, planned, written with apply, undone (operator 2026-11-28)."""
from deploy_agent import change

REL = """release:
  images:
    # the core
    amf: docker.io/adityagairola23/amf:1.0-a   # its note
    smf: docker.io/adityagairola23/smf:1.0-b
"""


def test_plan_then_apply_then_undo(tmp_path):
    (tmp_path / "release.yaml").write_text(REL)
    ok = lambda i: (True, "")  # noqa: E731
    code, out = change.set_image(str(tmp_path), str(tmp_path), "AMF", "adityagairola23/amf:2.0-c", False, check=ok)
    assert code == 200 and out["plan"]["from"].endswith("amf:1.0-a") and "confirm" in out
    assert "1.0-a" in (tmp_path / "release.yaml").read_text()
    code, out = change.set_image(str(tmp_path), str(tmp_path), "amf", "adityagairola23/amf:2.0-c", True, check=ok)
    t = (tmp_path / "release.yaml").read_text()
    assert code == 200 and "amf: docker.io/adityagairola23/amf:2.0-c   # its note" in t and "smf:1.0-b" in t
    code, out = change.undo(str(tmp_path), str(tmp_path))
    assert code == 200 and "amf: docker.io/adityagairola23/amf:1.0-a   # its note" in (tmp_path / "release.yaml").read_text()


def test_refusals(tmp_path):
    (tmp_path / "release.yaml").write_text(REL)
    assert change.set_image(str(tmp_path), str(tmp_path), "xyz", "a/b:c", False, check=lambda i: (True, ""))[0] == 400
    code, out = change.set_image(str(tmp_path), str(tmp_path), "amf", "a/amf:nope", False, check=lambda i: (False, "not on Docker Hub"))
    assert code == 400 and "Docker Hub" in out["why"]
