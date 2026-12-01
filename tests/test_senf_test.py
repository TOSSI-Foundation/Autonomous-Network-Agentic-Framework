# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A sensing test from the NMS: the test AF's Job beside the SenF, as an authorized AF, and its output read back (2026-11-28)."""
import pytest
import yaml

from deploy_agent import senf_test

AREA = {"shape": "POINT_UNCERTAINTY_CIRCLE", "point": {"lat": 28.61, "lon": 77.23}, "uncertainty": 3000.0}
SITE = {"service_area": [AREA], "afs": [{"afId": "utm-1", "sensingTypes": ["OBJECT_DETECTION"]},
                                        {"afId": "utm-2", "sensingTypes": ["OBJECT_TRACKING"]}]}


def test_the_af_that_may_track_and_the_service_area_by_default():
    p = senf_test.plan({}, SITE)
    assert (p["af"], p["lat"], p["lon"], p["radius"], p["minutes"]) == ("utm-2", 28.61, 77.23, 3000.0, 3)


def test_refusals():
    with pytest.raises(ValueError, match="no AF may ask"):
        senf_test.plan({}, {"afs": [{"afId": "a", "sensingTypes": ["OBJECT_DETECTION"]}]})
    with pytest.raises(ValueError, match="not an AF"):
        senf_test.plan({"afId": "utm-1"}, SITE)
    with pytest.raises(ValueError, match="1 to 30 minutes"):
        senf_test.plan({"minutes": 90}, SITE)
    with pytest.raises(ValueError, match="no area"):
        senf_test.plan({}, {"afs": SITE["afs"]})


def test_the_job_is_valid_yaml_with_the_core_ca_and_its_own_address():
    j = yaml.safe_load(senf_test.job_yaml(senf_test.plan({"minutes": 2}, SITE), "docker.io/x/senf-af:1", "tossi-core"))
    c = j["spec"]["template"]["spec"]["containers"][0]
    assert j["kind"] == "Job" and j["metadata"]["name"] == "senf-test-af" and j["spec"]["backoffLimit"] == 0
    assert "-senf=https://senf.tossi-core.svc.cluster.local:29545" in c["args"]
    assert "-listen=$(POD_IP):9000" in c["args"] and "-delete-after=2m" in c["args"] and "-af=utm-2" in c["args"]
    assert j["spec"]["template"]["spec"]["volumes"][0]["secret"]["secretName"] == "5g-control-plane-ca"


def test_the_log_read_back():
    log = """POST subscriptions -> 201 https://senf/nsenf-sensing/v1/subscriptions/ab (HTTP/2.0)
09:20:01.123 notification (HTTP/1.1) corr=af-7 report=r1 objects=1
   0a1b2c3d  lat 28.610000 lon 77.230000 alt  120.0 m  +-5.0/3.0 m (95%)   40.0 km/h @090 deg  vert  0.0 km/h LEVEL
09:20:03.123 notification (HTTP/1.1) corr=af-7 report=r2 objects=0
DELETE -> 204"""
    r = senf_test.read_log(log)
    assert r["subscribed"] is True and len(r["notifications"]) == 2 and r["notifications"][0]["objects"] == 1
    assert r["notifications"][0]["positions"][0] == {"obj": "0a1b2c3d", "lat": 28.61, "lon": 77.23, "alt": 120.0,
                                                     "speed_kmh": 40.0, "heading_deg": 90, "vspeed_kmh": 0.0, "vdir": "LEVEL"}
    assert r["ended"].startswith("unsubscribed")
    refused = senf_test.read_log('POST subscriptions -> 403  (HTTP/2.0)\n{"cause":"AF_NOT_AUTHORIZED"}')
    assert refused["subscribed"] is False and "AF_NOT_AUTHORIZED" in refused["errors"][0]


def test_no_area_anywhere_senses_where_the_gnb_does():
    p = senf_test.plan({"gnb_lat": 28.6129409, "gnb_lon": 77.2290487, "gnb_radius_m": 3000}, {"afs": SITE["afs"]})
    assert (p["lat"], p["lon"], p["radius"]) == (28.6129409, 77.2290487, 3000.0)


def test_no_test_while_the_senf_restarts():
    """live 2026-11-28: a test started during the SenF's restart got 201 from the old pod, then nothing"""
    from deploy_agent import api
    svc = object.__new__(api.Service)
    api.Service.senf_rolled = {"state": "running"}
    try:
        code, out = api.Service.senf_test(svc, {})
        assert code == 409 and "restarting" in out["why"]
    finally:
        api.Service.senf_rolled = {"state": "none"}
