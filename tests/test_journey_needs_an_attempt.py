# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A UE with no attempt in the window gets no failing journey: lookups about it are not an attempt (live 2026-11-27)."""
import time
from tossicore_cp_agent import live


def test_lookups_alone_are_no_failed_attempt(monkeypatch):
    monkeypatch.setattr(live, "configured_imsis", lambda: {"001019000000001"})
    now = time.time()
    live._JOURNEY.clear()
    live._JOURNEY["001019000000001"] = [(now - 5, "2026-11-27 14:03:46.554", "amf", "WARN", "FindBySupi: no document found for supi"),
                                         (now - 4, "2026-11-27 14:03:46.555", "amf", "INFO", "Ue with Supi not found locally and in DB")]
    f = [x for x in live.journey_facts(now) if x["id"] == "ue-journey:001019000000001"][0]
    assert f["ok"] is None


def test_a_real_attempt_with_an_error_still_fails(monkeypatch):
    monkeypatch.setattr(live, "configured_imsis", lambda: {"001019000000001"})
    now = time.time()
    live._JOURNEY.clear()
    live._JOURNEY["001019000000001"] = [(now - 5, "2026-11-27 14:03:46.554", "amf", "INFO", "Handle Registration Request"),
                                         (now - 4, "2026-11-27 14:03:46.555", "amf", "ERROR", "Authentication failure")]
    f = [x for x in live.journey_facts(now) if x["id"] == "ue-journey:001019000000001"][0]
    assert f["ok"] is False
