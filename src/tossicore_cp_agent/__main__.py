# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Run the TossiCore control-plane agent: PYTHONPATH=src python -m tossicore_cp_agent"""
from TossiANAF_core.server import run
from tossicore_cp_agent.domain import DOMAIN

if __name__ == "__main__":
    run(DOMAIN)
