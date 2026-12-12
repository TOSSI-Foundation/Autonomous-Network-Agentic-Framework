# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

"""The master follows the NMS's servers without TOSSI_NMS_URL (live 12-11, one: agents installed before the variable
was set kept a server removed in the NMS, and the NMS kept showing it)."""
import importlib
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def load(env):
    with mock.patch.dict(os.environ, {}, clear=False):
        for k in ("TOSSI_NMS_URL", "TOSSI_NMS_NAMESPACE"):
            os.environ.pop(k, None)
        os.environ.update(env)
        from master_agent import servers_sync
        return importlib.reload(servers_sync).NMS_URL


class ServersSyncDefault(unittest.TestCase):
    def test_no_variable_is_the_installs_nms(self):
        self.assertEqual(load({}), "http://nms.tossi-nms.svc.cluster.local:5000")

    def test_the_variable_wins(self):
        self.assertEqual(load({"TOSSI_NMS_URL": "http://x:5000/"}), "http://x:5000")

    def test_an_empty_variable_is_unset(self):
        self.assertEqual(load({"TOSSI_NMS_URL": ""}), "http://nms.tossi-nms.svc.cluster.local:5000")


if __name__ == "__main__":
    unittest.main()
