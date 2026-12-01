# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""OCUDU reads a repeated key as a merge in which the first value of a setting counts. Live 2026-11-18 (ntn-pos): the
TOSSI RAN entrypoint wrote its overrides (bind 192.168.1.113) as a block BEFORE the original one (bind 192.168.70.129,
the AMF address). The gNB bound .113 and reached the AMF; yaml.safe_load kept the later block, and the CU agent opened
two false incidents (cu-binds, cu-gtpu) that stayed open for an hour."""

PROCESSED = """\
cu_up:
  ngu:
    socket:
      - bind_addr: 192.168.1.113
cu_cp:
  amf:
    bind_addr: 192.168.1.113
cell_cfg:
  band: 256
cu_cp:
  amf:
    addr: 192.168.1.111
    bind_addr: 192.168.70.129
    port: 38412
  inactivity_timer: 7200
cu_up:
  ngu:
    socket:
    - bind_addr: 192.168.70.129
gnb_id: 411
"""


def test_the_first_value_of_a_repeated_setting_counts_and_the_rest_merges():
    from TossiANAF_core import ocudu
    cfg = ocudu.load_config(PROCESSED)
    assert cfg["cu_cp"]["amf"]["bind_addr"] == "192.168.1.113"          # what the gNB bound
    assert cfg["cu_cp"]["amf"]["addr"] == "192.168.1.111"               # only in the later block: kept
    assert cfg["cu_cp"]["inactivity_timer"] == 7200
    assert cfg["cu_up"]["ngu"]["socket"] == [{"bind_addr": "192.168.1.113"}]   # a list given twice: the first
    assert cfg["gnb_id"] == 411 and cfg["cell_cfg"]["band"] == 256


def test_a_config_without_repeats_reads_as_before():
    import yaml
    from TossiANAF_core import ocudu
    text = "cu_cp:\n  amf:\n    addr: 10.0.0.1\n    port: 38412\nntn:\n  epoch_timestamp: 2026-11-18T05:17:46\n"
    assert ocudu.load_config(text) == yaml.safe_load(text)
