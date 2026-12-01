# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The LMF follows the gNBs connected to its core (deploy_agent.lmfsite + api.Service.sync_lmf). Live 2026-11-18
(ntn-pos on TossiCore): the LMF had `cells: []`, positioning.ntn off and no lmf-ntn satellite file, and asked the gNB
for rSRP, which OCUDU declines — so no UE could be positioned, not even by Cell ID. The config below is the ntn-pos
gNB's own (OCUDU, 30-bit gNB ID 411, LEO over the rfsimulator)."""
import json
import os
import tempfile

import yaml

GNB = """\
cell_cfg:
  band: 256
  dl_arfcn: 437000
  geo_coordinates:
    high_accuracy: {altitude: 0, latitude: 90, longitude: 0}
  ntn:
    cell_specific_koffset: 40
    ephemeris_info_ecef:
      pos_x: 0
      pos_y: -2.8263232e+06
      pos_z: 6.3567523e+06
      vel_x: 0
      vel_y: 6916.62
      vel_z: 3075.25
    epoch_timestamp: 2026-11-18T05:17:46
    reference_location: {latitude: 90, longitude: 0}
  plmn: "00101"
  tac: 1
cu_cp:
  amf: {addr: 10.0.0.1, port: 38412}
gnb_id: 411
gnb_id_bit_length: 30
ru_sdr:
  device_driver: rfsimulator
"""
PLMN = {"mcc": "001", "mnc": "01"}


def _manifest(text=GNB):
    return yaml.safe_dump({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "ntn-gnb-config"},
                           "data": {"gnb-config.yml": text}})


def test_the_cell_identity_of_a_30_bit_gnb():
    from deploy_agent import lmfsite
    assert lmfsite.cell_id(411, 30) == "0000066c0"
    assert lmfsite.cell_id(411, 22, 1) == "00066c001"


def test_an_ntn_gnb_gives_its_cell_and_its_satellite():
    from deploy_agent import lmfsite
    pl = lmfsite.plan(lmfsite.gnb_configs(_manifest()), PLMN)
    assert pl["cells"] == [{"plmn": PLMN, "nrCellId": "0000066c0", "latitude": 90.0, "longitude": 0.0,
                            "radius": lmfsite.LEO_BEAM_M, "pci": 1, "arfcn": 437000}]
    (sat,) = pl["satellites"]
    assert sat["epoch"] == "2026-11-18T05:17:46Z" and sat["cells"] == ["0000066c0"] and sat["id"] == 0
    assert sat["position"] == [0.0, -2826323.2, 6356752.3] and sat["velocity"] == [0.0, 6916.62, 3075.25]
    assert (sat["rangeInstant"], sat["rttCalibrationNs"], sat["timeOffsetUs"], sat["commonDelayUs"]) == \
        ("uplink", 15.5, 1658, 0)                         # the rfsimulator's channel
    assert pl["ntn"] and not pl["notes"]


def test_a_real_satellite_uses_the_midpoint_and_the_site_can_calibrate_it():
    from deploy_agent import lmfsite
    real = GNB.replace("device_driver: rfsimulator", "device_driver: uhd")
    (sat,) = lmfsite.plan(lmfsite.gnb_configs(_manifest(real)), PLMN)["satellites"]
    assert sat["rangeInstant"] == "midpoint" and sat["rttCalibrationNs"] == 0
    (sat,) = lmfsite.plan(lmfsite.gnb_configs(_manifest(real)), PLMN,
                          {"ntn": {"channel": {"rttCalibrationNs": 9.5}}})["satellites"]
    assert sat["rttCalibrationNs"] == 9.5


def test_the_site_file_position_of_a_cell_wins():
    from deploy_agent import lmfsite
    mine = {"plmn": PLMN, "nrCellId": "0000066c0", "latitude": 28.6, "longitude": 77.2, "radius": 300}
    pl = lmfsite.plan(lmfsite.gnb_configs(_manifest()), PLMN, {"cells": [mine]})
    assert pl["cells"] == [mine]


def test_a_cell_without_a_position_is_said_not_guessed():
    from deploy_agent import lmfsite
    land = GNB.split("  ntn:")[0].replace("  geo_coordinates:\n    high_accuracy: {altitude: 0, latitude: 90, longitude: 0}\n",
                                          "") + "gnb_id: 7\ngnb_id_bit_length: 22\n"
    pl = lmfsite.plan(lmfsite.gnb_configs(_manifest(land)), PLMN)
    assert pl["cells"] == [] and pl["satellites"] == [] and not pl["ntn"]
    assert "no position" in pl["notes"][0] and "lmf.cells" in pl["notes"][0]


def test_repeated_keys_read_as_ocudu_reads_them():
    from deploy_agent import lmfsite
    cfg = lmfsite.load_config("cu_cp:\n  amf:\n    bind_addr: 10.0.0.2\ncu_cp:\n  amf:\n    addr: 10.0.0.1\n"
                              "    bind_addr: 10.9.9.9\n")
    assert cfg["cu_cp"]["amf"] == {"addr": "10.0.0.1", "bind_addr": "10.0.0.2"}


def test_the_lmf_config_keeps_its_own_settings_and_gets_cells_and_positioning():
    from deploy_agent import lmfsite
    cur = yaml.safe_dump({"nfInstanceId": "x", "nrfUri": "https://nrf:29510", "sbi": {"port": 29572},
                          "positioning": {"ecid": {"enabled": True, "quantities": ["cell-ID", "rSRP"]},
                                          "ntn": {"enabled": False}}, "cells": [], "logging": {"level": "info"}})
    pl = lmfsite.plan(lmfsite.gnb_configs(_manifest()), PLMN)
    new = yaml.safe_load(lmfsite.render_lmfcfg(cur, pl))
    assert new["nfInstanceId"] == "x" and new["sbi"] == {"port": 29572} and new["logging"] == {"level": "info"}
    assert new["cells"] == pl["cells"]
    assert new["positioning"]["ecid"]["quantities"] == ["cell-ID", "sS-RSRP"]
    ntn = new["positioning"]["ntn"]
    assert ntn["enabled"] and ntn["satellitesFile"] == "/etc/lmf/ntn/satellites.yaml" and ntn["minRounds"] == 10
    # a TRP answer missed while the gNB starts is asked again (live 2026-11-18: kept for good, Multi-RTT never ran)
    assert new["positioning"]["uplink"] == {"enabled": False, "trpRefreshSeconds": 60}


class FakeCore:
    """The core's server as the deploy agent reaches it: every command kept, the LMF's ConfigMaps simulated."""

    def __init__(self):
        self.cmds, self.cfg = [], yaml.safe_dump({"nfInstanceId": "x", "cells": [], "positioning": {}})
        self.ntn = ""

    def __call__(self, cmd, timeout=60):
        import base64
        import re
        self.cmds.append(cmd)
        m = re.match(r"echo (\S+) \| base64 -d", cmd)
        text = base64.b64decode(m.group(1)).decode() if m else ""
        if "create configmap lmf-ntn" in cmd:
            self.ntn = text
        elif "patch configmap lmf " in cmd:
            self.cfg = json.loads(text)["data"]["lmfcfg.yaml"]
        elif "exec deploy/lmf -- cat" in cmd or "get configmap lmf-ntn" in cmd:
            return 0, self.ntn
        elif "get configmap lmf " in cmd:
            return 0, self.cfg
        return 0, ""


def _service(tmp):
    from deploy_agent import api
    s = api.Service(run=lambda *a, **k: (0, ""), state_dir=tmp)
    core = FakeCore()
    s._where = lambda t: (core, None, tmp)
    return s, core


def test_apply_writes_satellites_first_then_restarts_only_the_lmf_and_keeps_it_for_helm():
    from deploy_agent import blueprint, lmfsite
    tmp = tempfile.mkdtemp()
    s, core = _service(tmp)
    pl = lmfsite.plan(lmfsite.gnb_configs(_manifest()), PLMN)
    said = []
    s._apply_lmf({"name": "host", "host": True}, {}, pl, {}, said.append, lambda _: None)
    order = [c for c in core.cmds                       # the commands that change something, in their order
             if any(w in c for w in ("create configmap lmf-ntn", "annotate", "patch configmap", "rollout"))]
    assert "create configmap lmf-ntn" in order[0] and "annotate pod -l app=lmf" in order[1]
    assert "patch configmap lmf " in order[2] and "rollout restart deployment/lmf" in order[3]
    assert not any("rollout restart" in c and "lmf" not in c for c in core.cmds)   # the LMF alone
    assert "2026-11-18T05:17:46Z" in core.ntn and yaml.safe_load(core.cfg)["cells"][0]["nrCellId"] == "0000066c0"
    rec = json.load(open(os.path.join(tmp, "lmf.json")))
    assert rec["cells"] == pl["cells"] and rec["ntn"]["enabled"]
    # the config it replaced is kept, to roll back by hand (the NTN prompt's rule)
    (kept,) = [f for f in os.listdir(os.path.join(tmp, "lmf-backup")) if f.endswith("lmfcfg.yaml")]
    assert yaml.safe_load(open(os.path.join(tmp, "lmf-backup", kept))) == {"nfInstanceId": "x", "cells": [], "positioning": {}}
    # the next Helm deploy renders the same: the record reaches core.lmf through the blueprint
    lmf = blueprint.lmf_vars({"lmf": {"discovered": rec}})
    assert lmf["cells"] == pl["cells"] and lmf["ntn"]["satellitesFile"] == lmfsite.SATELLITES_FILE
    # the same plan again: nothing written, nothing restarted
    core.cmds.clear()
    s._apply_lmf({"name": "host", "host": True}, {}, pl, {}, said.append, lambda _: None)
    assert not any(w in c for c in core.cmds for w in ("lmf-ntn", "patch configmap", "rollout"))


def test_a_new_epoch_rewrites_the_satellites_without_restarting_the_lmf():
    from deploy_agent import lmfsite
    tmp = tempfile.mkdtemp()
    s, core = _service(tmp)
    s._apply_lmf({"name": "host", "host": True}, {}, lmfsite.plan(lmfsite.gnb_configs(_manifest()), PLMN), {},
                 lambda _: None, lambda _: None)
    core.cmds.clear()
    later = GNB.replace("2026-11-18T05:17:46", "2026-11-18T09:01:02")
    s._apply_lmf({"name": "host", "host": True}, {}, lmfsite.plan(lmfsite.gnb_configs(_manifest(later)), PLMN), {},
                 lambda _: None, lambda _: None)
    assert any("create configmap lmf-ntn" in c for c in core.cmds) and "2026-11-18T09:01:02Z" in core.ntn
    (kept,) = [f for f in os.listdir(os.path.join(tmp, "lmf-backup")) if f.endswith("satellites.yaml")]
    assert "2026-11-18T05:17:46Z" in open(os.path.join(tmp, "lmf-backup", kept)).read()   # the old epoch kept
    assert not any("rollout restart" in c for c in core.cmds)          # the LMF reads the file again by itself


def test_sync_finds_the_gnb_on_this_cores_amf_whatever_the_sd_notation():
    """Live 2026-11-18: the gNB's running config gave SD 010203 (hex), the core's settings 66051 (decimal); the first
    sync compared them as text and applied nothing."""
    from types import SimpleNamespace
    tmp = tempfile.mkdtemp()
    s, _ = _service(tmp)
    core = {"server": "host", "host": True, "amf": "10.0.0.1", "plmn": "00101", "tac": "1", "sst": "1", "sd": "010203",
            "dnn": "internet"}
    mine = {"server": "ctx-ran", "stack": "ntn-pos", "releases": ["default/ntn"], "ue_only": False,
            "now": {"AMF": "10.0.0.1", "PLMN": "00101", "TAC": "1", "SST": "1", "SD": "010203"}}
    other = {**mine, "releases": ["default/other"], "now": {**mine["now"], "AMF": "10.9.9.9"}}
    lk = SimpleNamespace(targets_fn=lambda: [{"name": "host", "host": True, "deployed": True}],
                         rans=lambda bp, errors: [mine, other], cores=lambda ts, errors: [core],
                         manifests={"ctx-ran": {"default/ntn": _manifest(), "default/other": _manifest()}})
    s.linker = lambda: lk
    got = []
    s._apply_lmf = lambda t, bp, pl, site, say, sleep: got.append(pl) or "applied"
    out = s.sync_lmf(say=lambda _: None, sleep=lambda _: None)
    assert out["cores"] == {"host": "applied"}
    (pl,) = got
    assert [c["nrCellId"] for c in pl["cells"]] == ["0000066c0"] and len(pl["satellites"]) == 1   # only this AMF's gNB


def test_a_site_with_an_older_ocudu_keeps_its_own_ecid_quantities():
    from deploy_agent import lmfsite
    assert lmfsite.positioning(False)["ecid"]["quantities"] == ["cell-ID", "sS-RSRP"]
    assert lmfsite.positioning(False, {"ecid_quantities": ["cell-ID", "rSRP"]})["ecid"]["quantities"] == ["cell-ID", "rSRP"]


def test_the_nef_step_is_done_only_when_it_runs_the_pinned_image():
    """Live 2026-11-18: the NEF step checked only that a NEF existed, so a newly pinned NEF image was never rolled out."""
    import yaml as _y
    from deploy_agent import blueprint, engine
    steps = _y.safe_load(open(os.path.join(os.path.dirname(engine.__file__), "defaults", "tossi-core.yaml")))["steps"]
    check = next(s["check"] for s in steps if s["name"] == "nef")
    d = tempfile.mkdtemp()
    open(os.path.join(d, "release.yaml"), "w").write("release:\n  images:\n    nef: reg/nef:2\n")
    bp = {"release": {"dir": d}, "kube": "kubectl", "namespace": "tossi-core"}
    dep = engine.Deployer.__new__(engine.Deployer)
    dep.bp, dep.fp, dep.dir = bp, "fp", d
    cmd = dep._cmd(check)
    assert "= 'reg/nef:2'" in cmd and "test -n 'reg/nef:2'" in cmd and "{image" not in cmd
    assert blueprint.release_images(bp) == {"nef": "reg/nef:2"}
