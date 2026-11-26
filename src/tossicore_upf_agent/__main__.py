# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Run the TossiCore user-plane agent: PYTHONPATH=src python -m tossicore_upf_agent"""
from TossiANAF_core.server import run
from tossicore_upf_agent.domain import DOMAIN

if __name__ == "__main__":
    run(DOMAIN)
