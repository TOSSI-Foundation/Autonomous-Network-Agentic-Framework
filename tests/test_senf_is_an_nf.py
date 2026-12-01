# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The SenF (TS 23.137) is one of the core's network functions to the agents: counted and probed like the NEF."""
from TossiANAF_core import remediation, tools


def test_senf_workload_is_an_nf():
    assert tools.nf_type("senf") == "senf"
    assert tools.nf_type("senf-2") == "senf"   # a numbered instance, as smf-2


def test_senf_sbi_port():
    assert remediation._SBI_PORTS["senf"] == 29545
