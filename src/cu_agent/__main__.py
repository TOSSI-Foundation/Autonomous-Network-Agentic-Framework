# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Run the OCUDU CU agent: PYTHONPATH=src python -m cu_agent"""
from cu_agent.domain import DOMAIN
from TossiANAF_core.server import run

if __name__ == "__main__":
    run(DOMAIN)
