# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SenF's area and AFs, set from the NMS, checked and kept for the next core deploy (2026-11-28)."""
from deploy_agent import senf_site


def test_save_and_load(tmp_path):
    code, out = senf_site.save(str(tmp_path), {"areas": [{"lat": 28.61, "lon": 77.23, "radius_m": 3000}],
                                               "afs": [{"afId": "utm-1", "sensingTypes": ["object_detection"], "areas": [0]}]})
    assert code == 200 and out["service_area"][0]["uncertainty"] == 3000.0
    v = senf_site.load(str(tmp_path))
    assert v["afs"][0]["sensingTypes"] == ["OBJECT_DETECTION"] and v["afs"][0]["allowedAreas"][0]["targetArea"]["point"]["lat"] == 28.61


def test_refusals(tmp_path):
    assert senf_site.save(str(tmp_path), {"areas": [{"lat": 91, "lon": 0, "radius_m": 10}]})[0] == 400
    assert senf_site.save(str(tmp_path), {"afs": [{"afId": "a", "sensingTypes": ["FLY"]}]})[0] == 400
    assert senf_site.load(str(tmp_path)) == {"service_area": [], "afs": []}


def test_only_the_types_the_senf_serves(tmp_path):
    assert senf_site.save(str(tmp_path), {"afs": [{"afId": "a", "sensingTypes": ["velocity_estimation"]}]})[0] == 400
    assert senf_site.save(str(tmp_path), {"afs": [{"afId": "a", "sensingTypes": ["object_tracking"]}]})[0] == 200
