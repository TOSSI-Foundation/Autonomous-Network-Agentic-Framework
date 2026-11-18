# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Run the master agent: PYTHONPATH=src python -m master_agent"""
from master_agent.watcher import loop

if __name__ == "__main__":
    loop()
