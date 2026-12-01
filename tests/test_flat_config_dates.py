# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A gNB config with an unquoted timestamp must not blind the RAN agents. Live 2026-11-18: the ntn-pos gNB's config
has `epoch_timestamp: 2026-11-18T05:17:46` (the satellite orbit's epoch); yaml.safe_load reads it as a datetime,
flat_config's json.dumps raised, and every DU/CU fact was lost (du-facts/cu-facts UNKNOWN) — so a UE's radio link
failure was never seen and the core agents repaired the wrong side."""
import yaml


def test_unquoted_timestamp_is_flattened_as_text():
    from TossiANAF_core import ocudu
    doc = yaml.safe_load("ntn:\n  epoch_timestamp: 2026-11-18T05:17:46\n  cell_specific_koffset: 478\n"
                         "  orbit: {semi_major_axis: 6978137, valid_from: 2026-11-18}\n")
    flat = ocudu.flat_config(doc)
    assert flat["ntn.epoch_timestamp"] == '"2026-11-18 05:17:46"'
    assert flat["ntn.orbit.valid_from"] == '"2026-11-18"'
    assert flat["ntn.cell_specific_koffset"] == "478"           # other values as before


def test_same_config_flattens_the_same_twice():
    """A config diff compares two reads: the text form of a date must be stable, or every cycle reports a change."""
    from TossiANAF_core import ocudu
    text = "ntn:\n  epoch_timestamp: 2026-11-18T05:17:46\n"
    assert ocudu.flat_config(yaml.safe_load(text)) == ocudu.flat_config(yaml.safe_load(text))
