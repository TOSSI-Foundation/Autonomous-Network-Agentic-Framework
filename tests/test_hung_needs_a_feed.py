# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A quiet log alone is no hang: an NF with no metrics feed is 'cannot measure', not hung (live 2026-11-27)."""
import time
from TossiANAF_core import ocudu


def test_no_feed_quiet_log_is_unknown():
    f = ocudu.hung_fact("cu-hung:x", "cu", "CU x", {"state": "S", "last_log_age": 99999}, {"started": time.time() - 99999}, 99999, 60)
    assert f["ok"] is None


def test_feed_stopped_and_quiet_log_is_hung():
    f = ocudu.hung_fact("cu-hung:x", "cu", "CU x", {"state": "S", "last_log_age": 99999}, {"last_msg": time.time() - 99999}, 99999, 60)
    assert f["ok"] is False


def test_stopped_process_is_still_hung():
    f = ocudu.hung_fact("cu-hung:x", "cu", "CU x", {"state": "T", "last_log_age": 1}, {}, 99999, 60)
    assert f["ok"] is False
