# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Bring your own xApp (Q205): any registry, public or private (a token kept by the agent only), a form or a descriptor."""
import base64
import json
import unittest

from ric_agent import xapp_onboard as xo


class ParseImage(unittest.TestCase):
    def test_references(self):
        self.assertEqual(xo.parse_image("ghcr.io/you/my-xapp:1.0.0"), {"registry": "ghcr.io", "name": "you/my-xapp", "tag": "1.0.0"})
        self.assertEqual(xo.parse_image("you/my-xapp:2"), {"registry": "docker.io", "name": "you/my-xapp", "tag": "2"})
        self.assertEqual(xo.parse_image("nginx:1.25"), {"registry": "docker.io", "name": "library/nginx", "tag": "1.25"})
        self.assertEqual(xo.parse_image("10.0.0.5:5000/team/x:0.1"), {"registry": "10.0.0.5:5000", "name": "team/x", "tag": "0.1"})

    def test_bad_reference(self):
        for bad in ("", "no-tag", "Upper/Case:1", "x:"):
            with self.assertRaises(ValueError):
                xo.parse_image(bad)


class Form(unittest.TestCase):
    FORM = {"name": "kpi-watch", "version": "1.2.0", "image": "ghcr.io/acme/kpi-watch:1.2.0", "http_port": 8080,
            "rx_messages": "RIC_SUB_RESP, RIC_INDICATION", "tx_messages": ["RIC_SUB_REQ"], "env": "LOG_LEVEL=debug\nMODE=a"}

    def test_the_descriptor_passes_the_standard_check_from_any_registry(self):
        d = xo.descriptor_from_form(self.FORM)
        self.assertEqual(xo.check_descriptor(d, None, registry=""), [])
        self.assertEqual(d["containers"][0]["image"], {"registry": "ghcr.io", "name": "acme/kpi-watch", "tag": "1.2.0"})
        rmr = next(p for p in d["messaging"]["ports"] if p["name"] == "rmrdata")
        self.assertEqual(rmr["rxMessages"], ["RIC_SUB_RESP", "RIC_INDICATION"])
        self.assertEqual(d["appenv"], {"LOG_LEVEL": "debug", "MODE": "a"})

    def test_the_frameworks_readiness_probe_and_name_are_there(self):
        d = xo.descriptor_from_form(self.FORM)
        self.assertEqual(d["name"], "kpi-watch")
        self.assertEqual(d["readinessProbe"]["httpGet"], {"path": "ric/v1/health/ready", "port": 8080})
        self.assertEqual(d["livenessProbe"]["httpGet"], {"path": "ric/v1/health/alive", "port": 8080})
        self.assertNotIn("readinessProbe", xo.descriptor_from_form({**self.FORM, "http_port": None}))

    def test_a_site_can_still_allow_one_registry_only(self):
        d = xo.descriptor_from_form(self.FORM)
        self.assertTrue(xo.check_descriptor(d, None, registry="docker.io/myorg"))


class Pull(unittest.TestCase):
    def test_public_needs_nothing_private_needs_user_and_token(self):
        self.assertEqual(xo.check_pull(None), [])
        self.assertEqual(xo.check_pull({"private": False}), [])
        self.assertEqual(len(xo.check_pull({"private": True})), 2)
        self.assertEqual(xo.check_pull({"private": True, "username": "u", "token": "t"}), [])

    def test_secret_name_matches_the_chart_template(self):
        self.assertEqual(xo.secret_name("ghcr.io"), "ghcr-io")
        self.assertEqual(xo.secret_name("10.0.0.5:5000"), "10-0-0-5-5000")

    def test_docker_hub_credentials_go_under_its_auth_server(self):
        d = json.loads(xo.dockerconfig("docker.io", "me", "pat"))
        self.assertIn("https://index.docker.io/v1/", d["auths"])
        self.assertEqual(base64.b64decode(d["auths"]["https://index.docker.io/v1/"]["auth"]).decode(), "me:pat")
        self.assertIn("ghcr.io", json.loads(xo.dockerconfig("ghcr.io", "me", "t"))["auths"])


if __name__ == "__main__":
    unittest.main()
