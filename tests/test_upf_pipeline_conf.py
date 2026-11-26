# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Which upf.jsonc the BESS pipeline was built from. An image whose pipeline ignores CONF_FILE builds from its own
conf/upf.jsonc (gtppsc:false while the ConfigMap said true — 2026-08-19, 2026-09-30): a real drift. An image whose
parser takes CONF_FILE builds from the ConfigMap itself (live 2026-10-29: its unused default differed, the check
called that a drift, and the repair restarted the UPF and broke the datapath)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from TossiANAF_core import tools  # noqa: E402
from tossicore_upf_agent import domain  # noqa: E402

IMAGE, CONFIGMAP = '{"gtppsc": false, "measure_upf": true}', '{"gtppsc": true, "measure_upf": true}'


def _conf(monkeypatch, reads):
    seen = {}

    def run(ns, pod, container, cmd):
        seen["cmd"] = cmd[-1]
        return f"@@READS@@ {reads}\n{IMAGE}\n@@SPLIT@@\n{CONFIGMAP}\n"
    monkeypatch.setattr(tools, "exec_in", run)
    return domain._pipeline_conf("upf-0", "tossi-core"), seen


def test_a_pipeline_that_ignores_conf_file_runs_the_images_own_switches(monkeypatch):
    c, seen = _conf(monkeypatch, domain.BUILT_CONF)
    assert c["pipeline_conf_drift"] == {"gtppsc": {"built": False, "configured": True}}
    assert "CONF_FILE" in seen["cmd"] and domain.PARSER in seen["cmd"]


def test_a_pipeline_that_reads_conf_file_cannot_drift_from_it(monkeypatch):
    c, _ = _conf(monkeypatch, domain.CONFIGURED_CONF)
    assert c["pipeline_conf_drift"] == {} and c["pipeline_reads"] == domain.CONFIGURED_CONF and c["pipeline_conf_keys"] == 2
