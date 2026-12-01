# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SenF in the deploy agent's core blueprint: the deployed PLMN, the site's own area and AFs, a stamp that changes
with them (and with the pinned image) and nothing about a server."""
from deploy_agent import blueprint as bp


def base(**senf):
    return {"namespace": "tossi-core", "network": {"plmn": {"mcc": "999", "mnc": "70"}}, "senf": senf}


def test_the_core_plmn_and_no_example_areas():
    v = bp.senf_vars(base())
    assert v == {"enabled": True, "namespace": "tossi-core", "service_area": [], "afs": [],
                 "plmn": {"mcc": "999", "mnc": "70"}}


def test_the_site_area_and_afs_pass_through():
    area = [{"shape": "POINT_UNCERTAINTY_CIRCLE", "point": {"lat": 1.0, "lon": 2.0}, "uncertainty": 50}]
    afs = [{"afId": "af-1", "sensingTypes": ["OBJECT_DETECTION"]}]
    v = bp.senf_vars(base(service_area=area, afs=afs, enabled=False))
    assert v["service_area"] == area and v["afs"] == afs and v["enabled"] is False


def test_the_stamp_follows_the_settings(monkeypatch):
    monkeypatch.setattr(bp, "release_images", lambda b: {"senf": "x/senf:1"})
    one = bp.senf_stamp(base())
    assert one == bp.senf_stamp(base())
    assert one != bp.senf_stamp(base(afs=[{"afId": "af-1", "sensingTypes": []}]))
    monkeypatch.setattr(bp, "release_images", lambda b: {"senf": "x/senf:2"})
    assert one != bp.senf_stamp(base())


def test_release_vars_carry_the_senf(monkeypatch):
    import inspect
    assert 'out["senf"] = senf_vars(bp)' in inspect.getsource(bp.release_vars)


def test_the_stamp_follows_its_manifest(monkeypatch, tmp_path):
    monkeypatch.setattr(bp, "release_images", lambda b: {"senf": "x/senf:1"})
    (tmp_path / "deps" / "senf" / "templates").mkdir(parents=True)
    f = tmp_path / "deps" / "senf" / "templates" / "senf.yaml.j2"
    f.write_text("a")
    b = {**base(), "release": {"dir": str(tmp_path)}}
    one = bp.senf_stamp(b)
    f.write_text("b")
    assert bp.senf_stamp(b) != one
