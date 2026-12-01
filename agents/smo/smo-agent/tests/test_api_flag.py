# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A1 choice over the API: 'on' read strictly (a plan step may send text)."""
import unittest

from smo_agent import api


class Flag(unittest.TestCase):
    def test_the_text_false_releases_and_anything_unclear_is_refused(self):
        for v, want in ((True, True), (False, False), ("false", False), (" False ", False), ("true", True), (1, True),
                        (0, False), ("off", False), ("on", True)):
            self.assertIs(api.flag(v), want, v)
        for v in (None, "", "yes please", 2, [], {}, 1.5):
            self.assertIsNone(api.flag(v), v)
