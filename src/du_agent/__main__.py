# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Run the OCUDU DU agent: PYTHONPATH=src python -m du_agent"""
from du_agent.domain import DOMAIN
from TossiANAF_core.server import run

if __name__ == "__main__":
    run(DOMAIN)
