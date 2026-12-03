# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
mcx_site.py — TossiCore MCX on when the operator turns it on (operator 2026-11-28: "run MCX only when someone explicitly
does, give the path to reach it and the usernames and passwords"). The choice is kept in the deploy agent's state folder
(mcx.json) and merged into the blueprint (mcx.enabled). Without a choice yet: on where MCX already runs (a deploy never
removes a running MCX by itself), off everywhere else.

Its users are the MCX server's own (its users file, through its mcx-users tool in the running pod): a password is made
here, given to the operator once, and never kept by the deploy agent or the NMS.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import string

FILE = "mcx.json"
USER = re.compile(r"^[a-z][a-z0-9._-]{1,31}$")
IMSI = re.compile(r"^\d{14,15}$")


def load(state_dir: str) -> bool | None:
    """The operator's choice: True / False, None when none was made yet."""
    try:
        with open(os.path.join(state_dir, FILE)) as fh:
            v = json.load(fh).get("enabled")
        return bool(v) if v is not None else None
    except (OSError, ValueError):
        return None


def save(state_dir: str, enabled: bool) -> None:
    os.makedirs(state_dir, exist_ok=True)
    with open(os.path.join(state_dir, FILE), "w") as fh:
        json.dump({"enabled": bool(enabled)}, fh)


def enabled(state_dir: str, running: bool) -> bool:
    """MCX on for this core: the operator's choice, else whether it already runs."""
    v = load(state_dir)
    return running if v is None else v


def domain(mcc: str, mnc: str) -> str:
    """The IMS domain of a PLMN (TS 23.003 13.2), the MCPTT IDs' domain."""
    mnc = mnc.zfill(3)
    return f"ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org"


def mcptt_id(imsi: str, mcc: str, mnc: str) -> str:
    if not IMSI.match(str(imsi or "")):
        raise ValueError("an MCX user is made for a SIM: its IMSI (14 or 15 digits)")
    return f"sip:{imsi}@{domain(mcc, mnc)}"


def check_user(name: str) -> str:
    name = str(name or "").strip().lower()
    if not USER.match(name):
        raise ValueError("a username is 2-32 characters: a letter first, then letters, digits, dot, dash or underscore")
    return name


def new_password(n: int = 14) -> str:
    """A password for one user, shown to the operator once (letters and digits, no look-alikes)."""
    alphabet = "".join(c for c in string.ascii_letters + string.digits if c not in "0O1lI")
    return "".join(secrets.choice(alphabet) for _ in range(n))


def access(address: str, mcc: str, mnc: str) -> dict:
    """Where a phone's TOSSI MCX app reaches the server (deps/mcx: host network, these ports)."""
    return {"server": address, "sign_in": f"https://{address}:8443/idms", "sip_tls": f"{address}:5071",
            "sip_udp": f"{address}:5070", "domain": domain(mcc, mnc)}


# where the deploy keeps TossiCore MCX's CA (public certificate only) on the core's server
CA_PEM = "/var/lib/tossi/mcx/certs/ca.pem"


def setup(address: str, mcc: str, mnc: str, ca_pem: str) -> dict | None:
    """This site's setup code for the TOSSI MCX app (its SetupCode; the values tools/make-provisioning.sh writes for a
    build for one site), so one app works at every site: {code, link, server}. None without one public CA certificate
    (key material is never put in a code)."""
    pem = (ca_pem or "").strip()
    if not address or "PRIVATE KEY" in pem or pem.count("BEGIN CERTIFICATE") != 1:
        return None
    import base64
    d = domain(mcc, mnc)
    prov = {"sipHost": address, "sipPort": 5071, "idmsBaseUrl": f"https://{address}:8443/idms",
            "clientId": "tossi-mcx-android", "redirectUri": "org.tossi.mcx:/oauth2redirect", "domain": d,
            "mcpttPsi": f"sip:mcptt@{d}", "groups": [], "contacts": [], "caPem": pem + "\n"}
    body = base64.urlsafe_b64encode(json.dumps(prov, separators=(",", ":")).encode()).decode().rstrip("=")
    return {"code": "TOSSIMCX1." + body, "link": "org.tossi.mcx.setup:v1?c=" + body, "server": address}


def parse_list(text: str) -> list[dict]:
    """mcx-users list -> [{username, mcpttId}] (its lines: "<username>  <mcpttId>"; anything else is skipped)."""
    out = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and USER.match(parts[0]) and parts[1].startswith("sip:"):
            out.append({"username": parts[0], "mcpttId": parts[1]})
    return out
