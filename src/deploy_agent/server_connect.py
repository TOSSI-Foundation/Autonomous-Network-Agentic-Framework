# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
server_connect.py — the deploy agent connects a server the NMS keeps (operator 2026-12-06: "adding servers works
without the agents"). TOSSI's one SSH key (the agents' and the deploy agent's, in targets.SSH_DIR) is put in that
server's authorized_keys with its SSH password, ONCE. The password comes on stdin and reaches ssh through a 0700 askpass
helper that only prints an environment variable: never on a command line, never kept on disk, never logged. Then the key
itself is tried, so "connected" means TOSSI can log in. No TOSSI Agent is needed.
"""
from __future__ import annotations

import ipaddress
import os
import re
import shlex
import subprocess

from deploy_agent import targets

_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$")
_HOST = re.compile(r"^[A-Za-z0-9.:-]{1,253}$")
_USER = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")


def _key() -> str:
    return os.path.join(targets.SSH_DIR, "id_ed25519")


def problem(srv: dict) -> str:
    if not _NAME.match(str(srv.get("name") or "")):
        return "name: lowercase letters, digits and '-'"
    if not _HOST.match(str(srv.get("address") or "")):
        return "address: an IP address or a host name"
    if not _USER.match(str(srv.get("user") or "")):
        return "SSH user: a Linux user name"
    try:
        if not 1 <= int(srv.get("port") or 22) <= 65535:
            return "SSH port: 1 to 65535"
    except (TypeError, ValueError):
        return "SSH port: 1 to 65535"
    return ""


def ensure_key(run=subprocess.run) -> str:
    """TOSSI's key pair, made once (0700 folder, 0600 key): its public key."""
    d, k = targets.SSH_DIR, _key()
    cmd = (f"mkdir -p {shlex.quote(d)} && chmod 700 {shlex.quote(d)} && "
           f"([ -f {shlex.quote(k)} ] || ssh-keygen -q -t ed25519 -N '' -C tossi-anaf -f {shlex.quote(k)}) && "
           f"cat {shlex.quote(k)}.pub")
    p = run(["bash", "-c", cmd], capture_output=True, text=True, timeout=30)
    if p.returncode != 0 or not p.stdout.strip():
        raise OSError(f"TOSSI's SSH key could not be made: {(p.stdout + p.stderr).strip()[-200:]}")
    return p.stdout.strip().splitlines()[-1]


def host_ips(run=subprocess.run) -> list[str]:
    """This host's IPv4 addresses (the from= of TOSSI's key: usable only from here)."""
    try:
        out = run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return []
    ips = []
    for a in out:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if ip.version == 4 and not ip.is_loopback and not ip.is_link_local:
            ips.append(a)
    return ips


def authorized_line(pub: str, ips: list[str]) -> str:
    origin = f'from="{",".join(ips)}",' if ips else ""
    return f"{origin}no-port-forwarding,no-agent-forwarding,no-X11-forwarding {pub.strip()}"


def _opts(srv: dict) -> str:
    return (f"-p {int(srv.get('port') or 22)} -o StrictHostKeyChecking=accept-new "
            f"-o UserKnownHostsFile={shlex.quote(os.path.join(targets.SSH_DIR, 'known_hosts'))} -o ConnectTimeout=8")


def install_command(srv: dict, line: str) -> str:
    """The host command that adds the line once with the password read from stdin (prints @@KEY-INSTALLED)."""
    body = line.split()[-2] if len(line.split()) >= 2 else line
    remote = ("umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && "
              f"(grep -qF {shlex.quote(body)} ~/.ssh/authorized_keys || echo {shlex.quote(line)} >> ~/.ssh/authorized_keys) "
              "&& chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys && echo @@KEY-INSTALLED")
    who = f"{shlex.quote(str(srv['user']))}@{shlex.quote(str(srv['address']))}"
    return ("IFS= read -r TOSSI_PW; export TOSSI_PW; A=$(mktemp); chmod 700 $A; "
            "printf '%s\\n' '#!/bin/sh' 'printf \"%s\\n\" \"$TOSSI_PW\"' > $A; "
            f"SSH_ASKPASS=$A SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w ssh {_opts(srv)} -o BatchMode=no "
            "-o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive "
            f"-o NumberOfPasswordPrompts=1 {who} {shlex.quote(remote)} </dev/null; rc=$?; rm -f $A; unset TOSSI_PW; exit $rc")


def why(out: str, srv: dict) -> str:
    """A failed connect in the operator's words (the output never holds the password: it is never echoed)."""
    name, user = srv.get("address") or srv.get("name"), srv.get("user")
    m = re.search(r"permission denied \(([^)]*)\)", out, re.I)
    if m and not re.search(r"password|keyboard-interactive", m.group(1), re.I):
        return f"{name} accepts SSH keys only, no passwords: put TOSSI's key in ~/.ssh/authorized_keys of {user} there"
    if m or re.search(r"permission denied|authentication failed", out, re.I):
        return f"wrong password, or user {user} does not exist on {name}"
    if re.search(r"connection refused", out, re.I):
        return f"{name} does not answer SSH on port {srv.get('port') or 22}"
    if re.search(r"timed out|no route to host|network is unreachable", out, re.I):
        return f"{name} cannot be reached from this server"
    if re.search(r"could not resolve|name or service not known", out, re.I):
        return f"{name}: no such host name"
    if re.search(r"host key verification failed|REMOTE HOST IDENTIFICATION HAS CHANGED", out, re.I):
        return f"{name} answers with another SSH host key than before (reinstalled?): remove it, then add it again"
    last = [x for x in out.strip().splitlines() if x.strip()]
    return last[-1][:200] if last else "the SSH login did not work"


def connect(srv: dict, password: str, run=subprocess.run) -> tuple[bool, str]:
    """-> (True, "") when TOSSI's key is in place and logs in, else (False, why)."""
    p = problem(srv)
    if p:
        return False, p
    if not password:
        return False, "its SSH password is needed once, to put TOSSI's key there"
    try:
        line = authorized_line(ensure_key(run), host_ips(run))
    except OSError as e:
        return False, str(e)
    got = run(["bash", "-c", install_command(srv, line)], input=password + "\n", capture_output=True, text=True, timeout=60)
    out = (got.stdout or "") + (got.stderr or "")
    if "@@KEY-INSTALLED" not in out:
        return False, why(out, srv)
    who = f"{shlex.quote(str(srv['user']))}@{shlex.quote(str(srv['address']))}"
    test = run(["bash", "-c", f"ssh -i {shlex.quote(_key())} {_opts(srv)} -o BatchMode=yes {who} true"],
               capture_output=True, text=True, timeout=30)
    if test.returncode != 0:
        return False, "the key was put there but logging in with it failed: " + why((test.stdout or "") + (test.stderr or ""), srv)
    return True, ""
