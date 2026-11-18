# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Run the TossiAN Infrastructure (node) agent: PYTHONPATH=src python -m infra_agent"""
from TossiAN_core.server import run
from infra_agent.domain import DOMAIN

if __name__ == "__main__":
    run(DOMAIN)
