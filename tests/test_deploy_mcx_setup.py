# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The TOSSI MCX app's setup code (deploy_agent/mcx_site.setup): what the app's SetupCode reads, never key material."""
from __future__ import annotations

import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from deploy_agent import mcx_site  # noqa: E402

CA = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUY2E=\n-----END CERTIFICATE-----"


def _decode(code: str) -> dict:
    assert code.startswith("TOSSIMCX1.")
    body = code[len("TOSSIMCX1."):]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def test_the_code_holds_what_a_build_for_one_site_had():
    s = mcx_site.setup("10.0.0.5", "001", "01", CA)
    p = _decode(s["code"])
    assert p["sipHost"] == "10.0.0.5" and p["sipPort"] == 5071
    assert p["idmsBaseUrl"] == "https://10.0.0.5:8443/idms" and p["clientId"] == "tossi-mcx-android"
    assert p["redirectUri"] == "org.tossi.mcx:/oauth2redirect"
    assert p["domain"] == "ims.mnc001.mcc001.3gppnetwork.org" and p["mcpttPsi"] == "sip:mcptt@" + p["domain"]
    assert p["groups"] == [] and p["contacts"] == [] and p["caPem"].startswith("-----BEGIN CERTIFICATE-----")
    assert s["link"] == "org.tossi.mcx.setup:v1?c=" + s["code"][len("TOSSIMCX1."):] and not s["link"].endswith("=")


def test_no_code_without_one_public_ca():
    key = CA + "\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
    assert mcx_site.setup("10.0.0.5", "001", "01", key) is None          # key material never goes in a code
    assert mcx_site.setup("10.0.0.5", "001", "01", "") is None
    assert mcx_site.setup("10.0.0.5", "001", "01", CA + "\n" + CA) is None
    assert mcx_site.setup("", "001", "01", CA) is None
