# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""An agent whose card is not in the registry looks again within seconds, not minutes (live 2026-11-15)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import registry_keep  # noqa: E402


def test_missing_or_unreachable_is_checked_again_soon_then_slowly():
    assert registry_keep.next_wait(False) == registry_keep.REGISTRY_FAST_S        # missing: register, look again soon
    assert registry_keep.next_wait(None) == registry_keep.REGISTRY_FAST_S         # registry down: look again soon
    assert registry_keep.next_wait(True) == registry_keep.REGISTRY_REFRESH_S      # seen: the slow refresh
    assert registry_keep.REGISTRY_FAST_S < 60 <= registry_keep.REGISTRY_REFRESH_S
