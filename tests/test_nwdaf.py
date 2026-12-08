# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""TossiCore's NWDAF as the agents read it (TS 29.520 AnalyticsInfo), from the answers it gave live 2026-10-29: NF_LOAD
for every control-plane NF (the instances a redeploy replaced still listed, with no load sample), and the slice's load
level (1-010203 at 33 %: one session of the three SIMs it is sized for)."""
import io
import json
import os
import sys
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import nwdaf  # noqa: E402
from tossicore_cp_agent import domain  # noqa: E402

NF_LOAD = {"start": "2026-10-29T07:09:26Z", "expiry": "2026-10-29T07:14:26Z", "nfLoadLevelInfos": [
    {"nfType": "AMF", "nfInstanceId": "8f028760", "nfLoadLevelAverage": 0, "nfLoadLevelpeak": 0,
     "nfStatus": {"statusRegistered": 100}},
    {"nfType": "SMF", "nfInstanceId": "07a3bc96", "nfLoadLevelAverage": 12, "nfLoadLevelpeak": 40,
     "nfStatus": {"statusRegistered": 100}},
    {"nfType": "SMF", "nfInstanceId": "dc6fcb63", "nfStatus": {"statusRegistered": 100}}]}     # replaced: no sample
SLICES = {"sliceLoadLevelInfos": [{"loadLevelInformation": 33, "snssais": [{"sst": 1, "sd": "010203"}]}]}


def _answers(monkeypatch, nf=NF_LOAD, sl=SLICES, why=""):
    nwdaf._CACHE.clear()
    monkeypatch.setattr(nwdaf, "analytics", lambda ev, flt=None: ((nf if ev == "NF_LOAD" else sl), why) if nf is not None
                        else (None, why))


def test_instances_without_a_load_sample_are_left_out_and_the_slice_level_is_read(monkeypatch):
    _answers(monkeypatch)
    rows, _ = nwdaf.nf_load()
    assert [(r["nf"], r["avg"]) for r in rows] == [("AMF", 0), ("SMF", 12)]
    assert nwdaf.slice_load()[0] == [{"slice": "1-010203", "level": 33}]


def test_the_core_agent_sees_each_nf_and_slice_load_beside_its_evidence(monkeypatch):
    _answers(monkeypatch)
    by = {f["id"]: f for f in domain._nwdaf_facts()}
    assert by["nwdaf-analytics"]["status"] == "ok"
    assert by["nf-load:SMF"]["status"] == "ok" and "12% (peak 40%)" in by["nf-load:SMF"]["evidence"]
    assert by["slice-load:1-010203"]["status"] == "ok" and by["slice-load:1-010203"]["level"] == 33
    assert domain.nwdaf_nf_load().value == 12.0 and domain.nwdaf_slice_load().value == 33.0


def test_a_full_slice_and_an_overloaded_nf_fail(monkeypatch):
    hot = {"nfLoadLevelInfos": [{"nfType": "AMF", "nfInstanceId": "a", "nfLoadLevelAverage": 95, "nfLoadLevelpeak": 99}]}
    _answers(monkeypatch, nf=hot, sl={"sliceLoadLevelInfos": [{"loadLevelInformation": 100,
                                                                "snssais": [{"sst": 1, "sd": "010203"}]}]})
    by = {f["id"]: f for f in domain._nwdaf_facts()}
    assert by["nf-load:AMF"]["status"] == "fail" and by["slice-load:1-010203"]["status"] == "fail"
    assert domain.nwdaf_slice_load().healthy is False


def test_a_core_without_an_nwdaf_is_not_a_fault(monkeypatch):
    _answers(monkeypatch, nf=None, why="no NWDAF answers at https://nwdaf.tossi-core:29520: [Errno -2] Name not known")
    (f,) = domain._nwdaf_facts()
    assert f["id"] == "nwdaf-analytics" and f["status"] == "n/a" and "no NWDAF answers" in f["evidence"]
    assert domain.nwdaf_nf_load().healthy is None


def test_unavailable_data_is_said_with_the_nwdafs_own_reason(monkeypatch):
    nwdaf._CACHE.clear()
    body = json.dumps({"status": 500, "cause": "UNAVAILABLE_DATA", "detail": "no input covers the period"}).encode()

    def refuse(url, timeout=None, context=None):
        assert "event-id=NF_LOAD" in url and url.startswith(nwdaf.URL + nwdaf.API)
        raise urllib.error.HTTPError(url, 500, "Internal Server Error", {}, io.BytesIO(body))
    monkeypatch.setattr(nwdaf.urllib.request, "urlopen", refuse)
    d, why = nwdaf.analytics("NF_LOAD")
    assert d is None and why == "the NWDAF answered 500 UNAVAILABLE_DATA no input covers the period"


# --- what the NWDAF collects, from its own metrics (live 2026-11-06 on one: BESS DPDK, 1 UE, 40 pings of 1000 B) ---- #
METRICS = """# HELP nwdaf_slice_user_plane_throughput_bps the slice's user-plane throughput
# TYPE nwdaf_slice_user_plane_throughput_bps gauge
nwdaf_slice_user_plane_throughput_bps{direction="downlink",snssai="1-010203"} 10756.270455355036
nwdaf_slice_user_plane_throughput_bps{direction="uplink",snssai="1-010203"} 10756.270455355036
nwdaf_slice_user_plane_sessions{snssai="1-010203"} 1
nwdaf_slice_registered_ues{snssai="1-010203"} 1
nwdaf_ee_subscriptions{kind="AMF_EE",state="ACTIVE"} 1
nwdaf_ee_subscriptions{kind="SMF_EE",state="ACTIVE"} 1
nwdaf_ee_subscriptions{kind="SMF_EE",state="GONE"} 2
nwdaf_ee_subscriptions{kind="UPF_EE",state="ACTIVE"} 1
nwdaf_mongodb_up 1
"""
NSI = {"nsiLoadLevelInfos": [{"loadLevelInformation": 33, "snssai": {"sst": 1, "sd": "010203"}}]}


def _metrics(monkeypatch, text=METRICS, why=""):
    nwdaf._CACHE.clear()
    monkeypatch.setattr(nwdaf, "metrics", lambda: ((nwdaf._parse_metrics(text), "") if text is not None else (None, why)))


def test_the_metrics_text_is_read_with_its_labels():
    m = nwdaf._parse_metrics(METRICS)
    assert m["nwdaf_mongodb_up"] == [({}, 1.0)]
    assert ({"direction": "downlink", "snssai": "1-010203"}, 10756.270455355036) in m["nwdaf_slice_user_plane_throughput_bps"]


def test_each_slice_s_user_plane_ues_and_the_data_sources_are_read(monkeypatch):
    _metrics(monkeypatch)
    assert nwdaf.user_plane()[0] == [{"slice": "1-010203", "dl_bps": 10756.270455355036, "ul_bps": 10756.270455355036,
                                      "sessions": 1}]
    assert nwdaf.registered_ues()[0] == [{"slice": "1-010203", "ues": 1}]
    assert nwdaf.data_sources()[0] == {"AMF": True, "SMF": True, "UPF": True}


def test_the_nsi_load_is_read(monkeypatch):
    _answers(monkeypatch, sl=NSI)
    assert nwdaf.nsi_load()[0] == [{"slice": "1-010203", "level": 33}]


def test_the_core_agent_s_nwdaf_kpis(monkeypatch):
    _metrics(monkeypatch)
    _answers(monkeypatch, sl=NSI)
    monkeypatch.setattr(nwdaf, "metrics", lambda: (nwdaf._parse_metrics(METRICS), ""))
    dl, ues, ses, src, nsi = (domain.nwdaf_slice_dl_bps(), domain.nwdaf_registered_ues(), domain.nwdaf_slice_sessions(),
                              domain.nwdaf_data_sources(), domain.nwdaf_nsi_load())
    assert dl.value == 10756.270455355036 and dl.healthy and "1-010203 10.8 kbit/s" in dl.detail
    assert ues.value == 1 and ses.value == 1 and "1-010203 1" in ses.detail
    assert src.value == 3 and src.healthy and src.detail == "AMF, SMF, UPF report to the NWDAF"
    assert nsi.value == 33 and nsi.healthy and "%" in nsi.detail
    for k in (domain.nwdaf_nsi_load, domain.nwdaf_registered_ues, domain.nwdaf_slice_dl_bps, domain.nwdaf_slice_ul_bps,
              domain.nwdaf_slice_sessions, domain.nwdaf_data_sources):
        assert k in domain.KPIS


def test_a_source_that_stopped_reporting_is_unhealthy(monkeypatch):
    _metrics(monkeypatch, METRICS.replace('kind="UPF_EE",state="ACTIVE"} 1', 'kind="UPF_EE",state="ACTIVE"} 0'))
    k = domain.nwdaf_data_sources()
    assert k.value == 2 and k.healthy is False and "not reporting: UPF" in k.detail


def test_no_nwdaf_metrics_is_no_data_never_a_number(monkeypatch):
    _metrics(monkeypatch, None, "no NWDAF metrics at http://nwdaf.tossi-core:9089/metrics: refused")
    for k in (domain.nwdaf_registered_ues(), domain.nwdaf_slice_dl_bps(), domain.nwdaf_data_sources()):
        assert k.value is None and k.healthy is None and "no NWDAF metrics" in k.detail
    _metrics(monkeypatch, "nwdaf_mongodb_up 1\n")
    assert domain.nwdaf_slice_dl_bps().detail.startswith("idle:")


def test_every_question_names_its_target_ues_as_any_ue(monkeypatch):
    """NWDAF 2.0 refuses NF_LOAD without tgt-ue (TS 29.520): every question asks about any UE."""
    import json as _json
    import urllib.parse as _up
    seen = []

    class _R:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"{}"

    def urlopen(url, timeout=10, context=None):
        seen.append(url)
        return _R()
    monkeypatch.setattr(nwdaf.urllib.request, "urlopen", urlopen)
    nwdaf._CACHE.clear()
    nwdaf.analytics("NF_LOAD")
    q = _up.parse_qs(_up.urlparse(seen[-1]).query)
    assert q["event-id"] == ["NF_LOAD"] and _json.loads(q["tgt-ue"][0]) == {"anyUe": True}
