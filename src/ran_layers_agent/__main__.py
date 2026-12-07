# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Run the RAN layers agent: PYTHONPATH=src python -m ran_layers_agent"""
from ran_layers_agent import control
from ran_layers_agent.domain import DOMAIN
from TossiANAF_core.server import run

if __name__ == "__main__":
    control.start()          # the kill switch's sweep (link adaptation off, dApps deactivated)
    run(DOMAIN)
