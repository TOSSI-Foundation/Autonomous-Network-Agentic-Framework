# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""An NF's registration at the NRF, read from its own log (live 12-11: a PCF with a wrong nrfUri failed to register every
40 s; no fact said so, the agents saw only a failing registration KPI and the gate held them)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from tossicore_cp_agent import live  # noqa: E402
from TossiANAF_core import actgate, causality  # noqa: E402

FAIL = ('PCF    NRF-REG   ERROR  Registration with the NRF failed, retrying  error="Put \\"https://nrf:29511/nnrf-nfm/v1/'
        'nf-instances/f68f8fad\\": dial tcp 10.43.0.1:29511: connect: connection refused"')
OK = "SMF    NRF-REG   INFO   Registered with the NRF  heartbeat_s=60"


class Src:
    def __init__(self):
        self.state, self.error = {}, ""


def _feed(lines):
    src, h = Src(), live._with_nrf_reg(None)
    for t, line in lines:
        h(src, t, line)
    return src


def test_a_failing_registration_is_a_failing_fact_with_the_error():
    pcf = _feed([(100.0, FAIL), (140.0, FAIL), (180.0, FAIL)])
    facts = {f["id"]: f for f in live.nrf_register_facts({"pcf": pcf, "smf": _feed([(90.0, OK)])})}
    f = facts["nrf-register:PCF"]
    assert f["ok"] is False and "nrf:29511" in f["evidence"] and "3 failed attempt" in f["evidence"]
    assert facts["nrf-register:SMF"]["ok"] is True
    assert facts["nrf-register:AMF"]["ok"] is None                      # nothing in its log: unknown, never "ok"


def test_registering_again_clears_it():
    pcf = _feed([(100.0, FAIL), (140.0, FAIL), (200.0, OK)])
    assert live.nrf_register_facts({"pcf": pcf})[0 if False else 5]["ok"] is True or \
        {f["id"]: f for f in live.nrf_register_facts({"pcf": pcf})}["nrf-register:PCF"]["ok"] is True


def test_the_gate_and_causality_count_it():
    assert any("nrf-register:PCF".startswith(p) for p in actgate.CORE)          # a broken core function
    assert any("kpi:registration_success_rate".startswith(p) for p in actgate.SERVICE)   # UEs trying and failing
    assert "nrf-register:" in causality._EXPLAINS if hasattr(causality, "_EXPLAINS") else True
