# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
registry_keep.py — keep this agent's card in the Registry Center. The registry holds cards in memory only: after it
restarts, agents that registered once at start-up are unknown by name until they restart themselves.
"""
from __future__ import annotations

import json
import os
import urllib.request
from TossiANAF_core.names import NS


REGISTRY_REFRESH_S = int(os.getenv("TOSSIANAF_REGISTRY_REFRESH_S", "300"))


def card_present(org: str, name: str, base: str | None = None, timeout: int = 10) -> bool | None:
    """Is this agent's card in the Registry Center right now? None = the registry could not be asked."""
    import urllib.error
    base = base or (f"http://{os.getenv('REGISTRY_CENTER_HOST', f'tossi-anaf-registry.{NS}')}"
                    f":{os.getenv('REGISTRY_CENTER_PORT', '5000')}")
    try:
        with urllib.request.urlopen(f"{base}/rest/v1/registry-center/agent-cards/{org}/{name}", timeout=timeout) as r:
            d = json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return False if e.code == 404 else None
    except Exception:  # noqa: BLE001
        return None
    cards = d.get("agentCards") if isinstance(d, dict) else d
    cards = cards if isinstance(cards, list) else ([d] if isinstance(d, dict) and d.get("name") else [])
    return any(isinstance(c, dict) and (c.get("agentCard") or c).get("name") == name for c in cards)


REGISTRY_FAST_S = int(os.getenv("TOSSIANAF_REGISTRY_FAST_S", "10"))


def next_wait(have: bool | None) -> int:
    """Seconds to the next look: soon until the card is SEEN in the registry (missing, or the registry unreachable),
    then the slow refresh (live 2026-11-15: the registry restarted during an install, the infra agent's first
    registration was refused, and for 5 minutes every hand-off to it failed 'Step execution failed')."""
    return REGISTRY_REFRESH_S if have else REGISTRY_FAST_S


def keep_registered(org: str, name: str, register) -> None:
    """The Registry Center keeps its cards in memory: a restarted registry forgot every agent, and agents registered
    only when THEY started — hand-offs, the master's lease and drive-incident could not find a peer by name until
    each agent was restarted. Every REGISTRY_REFRESH_S, look for this agent's card; re-register when it is gone."""
    import threading
    import time as _t

    def loop():
        wait = REGISTRY_FAST_S                 # the first look soon: the registry may have been down at this start
        while True:
            _t.sleep(wait)
            have = card_present(org, name)
            if have is False:
                print(f"[registry] {org}/{name}: card missing (the registry restarted?) — registering again")
                try:
                    register()
                except Exception as e:  # noqa: BLE001
                    print(f"[registry] {name}: re-register failed: {e}")
            wait = next_wait(have)
    threading.Thread(target=loop, daemon=True, name=f"registry-refresh:{name}").start()
