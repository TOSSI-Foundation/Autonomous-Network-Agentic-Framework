# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
from smo_agent import images


def test_ranpm_comes_from_the_teams_build():
    sel = {"ranpm": True, "nonrtric": True}
    tg = {r["target"] for r in images.required(sel, "tossifoundation")}
    assert "tossifoundation/nonrtric-plt-pmlog:1.2.0-tossi1" in tg
    assert "tossifoundation/nonrtric-plt-ranpm-pm-file-converter:1.2.1-tossi1" in tg
    assert not any(t.endswith("nonrtric-plt-pmlog:1.1.0") for t in tg)
    _, oran = images.overrides("tossifoundation")
    assert oran["ranpm"]["nrt-pm-log"]["image"]["pmlog"]["tag"] == "1.2.0-tossi1"
    assert oran["ranpm"]["nrt-kafka-producer-pm-xml2json"]["image"]["tag"] == "1.2.1-tossi1"
