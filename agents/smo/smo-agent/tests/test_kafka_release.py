# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""A clean-up never hangs on Kafka objects Strimzi can no longer delete (its broker down): their hold is released first."""
import types
import unittest

from smo_agent import engine


class Release(unittest.TestCase):
    def test_the_smos_kafka_topics_and_users_let_go_and_nothing_else_is_touched(self):
        ran, logs = [], []

        def sh(cmd, timeout=0):
            ran.append(cmd)
            if cmd.startswith("kubectl get") and "-n onap" in cmd:
                return 0, "kafkatopic.kafka.strimzi.io/acm-ppnt-sync-kt\nkafkauser.kafka.strimzi.io/policy-kafka-user\n"
            return 0, ""
        me = types.SimpleNamespace(sh=sh, KAFKA_KINDS=engine.Deployer.KAFKA_KINDS)
        engine.Deployer._release_kafka_objects(me, types.SimpleNamespace(log=logs.append))
        patches = [c for c in ran if c.startswith("kubectl patch")]
        self.assertEqual(len(patches), 2)
        self.assertTrue(all("-n onap" in c and '{"metadata":{"finalizers":null}}' in c for c in patches))
        self.assertEqual({c.split("-n ")[1].split()[0] for c in ran if c.startswith("kubectl get")}, set(engine.SMO_PV_NAMESPACES))
        self.assertEqual(len(logs), 1)                       # said once, for the namespace that had some


if __name__ == "__main__":
    unittest.main()
