# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
import unittest

from smo_agent import unms


class Unms(unittest.TestCase):
    def test_the_operator_entry_is_the_one_unms_computes(self):
        # the same password and salt hashed by UNMS's own scryptSync (node, in the unms 1.0.0 image), 2026-11-25
        self.assertEqual(unms.operator_entry("admin", "admin", "test-pass-123", salt="00112233445566778899aabbccddeeff"),
                         "admin:admin:00112233445566778899aabbccddeeff:scrypt$e3c78d0441544fcccf0cdbe38ec919f4973ed794e8b7161ebb40d6107fe0e0fc")

    def test_bad_names_roles_and_short_passwords_are_refused(self):
        for args in (("ad:min", "admin", "longenough"), ("admin", "root", "longenough"), ("admin", "admin", "short")):
            with self.assertRaises(ValueError):
                unms.operator_entry(*args)

    def test_the_secret_keeps_its_session_key_and_needs_a_password_once(self):
        first = unms.secret_data({}, "a-good-password")
        self.assertTrue(first["OPERATORS"].startswith("admin:admin:") and len(first["OPERATOR_SESSION_SECRET"]) == 64)
        again = unms.secret_data(first)
        self.assertEqual(again, first)
        self.assertNotEqual(unms.secret_data(first, "another-password")["OPERATORS"], first["OPERATORS"])
        self.assertEqual(unms.secret_data(first, "another-password")["OPERATOR_SESSION_SECRET"], first["OPERATOR_SESSION_SECRET"])
        with self.assertRaises(ValueError):
            unms.secret_data({})

    def test_helm_settings_follow_the_aif_box(self):
        on = unms.helm_args("smo1", aif=True, aif_home="/var/lib/tossi-aif/AgentIdentityFabric")
        self.assertIn("aif.enabled=true", on)
        self.assertIn("image.tag=1.0.0@" + unms.IMAGE.split("@")[1], on)          # pinned: a node with an older 1.0.0 still gets this one
        plain = unms.helm_args("n", image="docker.io/x/y:2.1")
        self.assertEqual([a for a in plain if a.startswith("image.")], ["image.repository=docker.io/x/y", "image.tag=2.1"])
        self.assertIn("aif.enabled=false", unms.helm_args("smo1", aif=False))


class Verify(unittest.TestCase):
    def test_a_password_is_checked_against_its_entry(self):
        e = unms.operator_entry("admin", "admin", "test-pass-123")
        self.assertTrue(unms.verify_password(e, "test-pass-123"))
        self.assertFalse(unms.verify_password(e, "test-pass-124"))
        self.assertFalse(unms.verify_password("garbage", "test-pass-123"))
        self.assertFalse(unms.verify_password("admin:admin:salt:scrypt$zz", "x"))

    def test_the_admin_entry_is_found_among_the_operators(self):
        v = unms.operator_entry("viewer1", "viewer", "viewer-pass-1")
        a = unms.operator_entry("admin", "admin", "test-pass-123")
        self.assertEqual(unms.admin_entry(f"{v},{a}"), a)
        self.assertEqual(unms.admin_entry(v), "")


if __name__ == "__main__":
    unittest.main()
