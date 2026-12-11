# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""A function that cannot register at the NRF is a function-layer fault: on the outage path when the service is down
(live 12-11, three: a UDM with a wrong nrfUri left no UE registered; nrf-register:UDM had no layer, so the master held
its investigation back as "not on the path" and nothing was repaired)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from TossiANAF_core import layers  # noqa: E402


class NrfRegisterLayer(unittest.TestCase):
    def test_it_is_a_function_layer_fact(self):
        n = layers.layer("nrf-register:UDM")
        self.assertLess(n, len(layers.LAYERS))
        self.assertEqual(layers.LAYERS[n][0], "nf")

    def test_same_layer_as_the_heartbeat(self):
        self.assertEqual(layers.layer("nrf-register:PCF"), layers.layer("nrf-heartbeat:PCF"))


if __name__ == "__main__":
    unittest.main()
