# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""UNMS, the SMO operations portal with its agents (one image: portal, API and agents), deployed by this agent next
to an SMO (the recommended way: the SMO's own server) or on its own, with AIF (the agent identity gateway every UNMS
agent's tool call goes through) on by default.

  operator_entry(name, role, password)   an OPERATORS entry UNMS accepts (its auth.ts: scrypt N=16384 r=8 p=1, 32 bytes,
                                         the salt's hex text as the salt), so no password is ever stored
  secret_data(old, admin_password)       the Secret: OPERATORS (kept unless a new admin password is given) and a session
                                         secret made once
  helm_args(...)                          the chart's settings for one deploy
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from pathlib import Path

CHART = Path(__file__).parent / "charts" / "tossi-unms"
RELEASE = NAMESPACE = "tossi-unms"
SECRET = "tossi-unms"
IMAGE = "docker.io/coranlabs/unms:1.0.0@sha256:91caaa5ffee273af597ae07e72f691141a15281cdcf59c1840761ac639e3d7c9"   # coRAN Labs Docker Hub; tossi-unms 2ffae88 (2026-12-10)
PORT = 3000
TOOL_PORT = 8181
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def operator_entry(name: str, role: str, password: str, salt: str | None = None) -> str:
    if role not in ("admin", "viewer"):
        raise ValueError("role must be admin or viewer")
    if not name or ":" in name or "," in name:
        raise ValueError("an operator name has no ':' or ','")
    if len(password) < 8:
        raise ValueError("the UNMS admin password needs at least 8 characters")
    salt = salt or secrets.token_hex(16)
    h = hashlib.scrypt(password.encode(), salt=salt.encode(), n=16384, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
    return f"{name}:{role}:{salt}:scrypt${h.hex()}"


def verify_password(entry: str, password: str) -> bool:
    parts = entry.split(":", 3)
    if len(parts) != 4 or not parts[3].startswith("scrypt$"):
        return False
    try:
        want = bytes.fromhex(parts[3][len("scrypt$"):])
        h = hashlib.scrypt(password.encode(), salt=parts[2].encode(), n=16384, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
    except ValueError:
        return False
    return hmac.compare_digest(h, want)


def admin_entry(operators: str, name: str = "admin") -> str:
    return next((e for e in operators.split(",") if e.split(":", 1)[0] == name), "")


def rotate_admin(old: dict, new_password: str, admin_name: str = "admin") -> dict:
    entry = operator_entry(admin_name, "admin", new_password)
    kept = [e for e in old.get("OPERATORS", "").split(",") if e and e.split(":", 1)[0] != admin_name]
    return {"OPERATORS": ",".join([entry] + kept), "OPERATOR_SESSION_SECRET": secrets.token_hex(32)}


def secret_data(old: dict, admin_password: str = "", admin_name: str = "admin") -> dict:
    """The UNMS Secret's data (plain strings): OPERATORS from a new admin password, else the one there is; a session
    secret made the first time and kept (a new one would sign every operator out)."""
    ops = operator_entry(admin_name, "admin", admin_password) if admin_password else old.get("OPERATORS", "")
    if not ops:
        raise ValueError("UNMS needs an admin password the first time it is deployed (every sign-in is refused without one)")
    return {"OPERATORS": ops, "OPERATOR_SESSION_SECRET": old.get("OPERATOR_SESSION_SECRET") or secrets.token_hex(32)}


def helm_args(node: str, image: str = IMAGE, aif: bool = True, aif_home: str = "", port: int = PORT,
              smo_secret: str = "", smo_address: str = "") -> list[str]:
    """--set values for the tossi-unms chart (charts/tossi-unms/values.yaml says what each one does). smo_*: the SMO is on
    another server (its cluster's kubeconfig in that Secret, its public address)."""
    ref, _, digest = image.partition("@")              # a digest after the tag stays with it: <repo>:<tag>@sha256:...
    repo, _, tag = ref.rpartition(":")
    tag = f"{tag}@{digest}" if digest else tag
    out = [f"node={node}", f"image.repository={repo}", f"image.tag={tag}", f"secretName={SECRET}", f"port={port}",
           f"aif.enabled={'true' if aif else 'false'}"]
    if aif and aif_home:
        out.append(f"aif.home={aif_home}")
        out.append(f"env.PATH={aif_home}/.tossi-bin:{PATH}")
    if smo_secret:
        out.append(f"smo.kubeconfigSecret={smo_secret}")
    if smo_address:
        out.append(f"smo.address={smo_address}")
    return out
