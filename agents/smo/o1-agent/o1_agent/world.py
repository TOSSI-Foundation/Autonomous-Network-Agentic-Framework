# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Everything the agent does to the outside world, in one place: kubectl, HTTP, the gNB's WebSocket.

The engine and the checks only call these methods, so the tests replace this one class with a fake (tests/fakes.py).
"""
from __future__ import annotations

import base64
import ssl
import urllib.error
import urllib.request

from . import wsprobe
from .config import Config
from .runner import Runner


class World:
    def __init__(self, cfg: Config):
        self.cfg = cfg

    # ---- kubectl --------------------------------------------------------------------------------------------------
    def kubectl(self, ran: dict, args: str, input_text: str | None = None, timeout: int = 60) -> tuple[int, str]:
        """kubectl on a RAN's cluster, with the RAN's own kubeconfig, in the agent's namespace. -> (rc, output)."""
        ctx = f" --context {ran['context']}" if ran.get("context") else ""
        cmd = f"kubectl --kubeconfig {ran['kubeconfig']}{ctx} -n {self.cfg.namespace} {args}"
        if input_text is not None:
            cmd = f"printf %s \"$KUBE_INPUT\" | {cmd}"
            return Runner({"KUBE_INPUT": input_text}).run(cmd, timeout)
        return Runner().run(cmd, timeout)

    def smo_kubectl(self, args: str, timeout: int = 60) -> tuple[int, str]:
        """kubectl on this server's own cluster (the SMO): only to restart SDNC as the last resort of the heal."""
        env = {"KUBECONFIG": self.cfg.smo_kubeconfig} if self.cfg.smo_kubeconfig else {}
        return Runner(env).run(f"kubectl {args}", timeout)

    # ---- HTTP -----------------------------------------------------------------------------------------------------
    def http(self, method: str, url: str, user: str | None = None, password: str | None = None, body: str | None = None,
             content_type: str = "application/json", timeout: int = 15) -> tuple[int, str]:
        """-> (status, text). Status 0 when nothing answered: the text then says why."""
        req = urllib.request.Request(url, data=body.encode() if body is not None else None, method=method)
        if body is not None:
            req.add_header("Content-Type", content_type)
        if user is not None:
            req.add_header("Authorization", "Basic " + base64.b64encode(f"{user}:{password or ''}".encode()).decode())
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # the SMO's own collector: a self-signed certificate
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return r.status, r.read().decode("utf8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf8", "replace")
        except (urllib.error.URLError, OSError, ValueError) as e:
            return 0, f"{type(e).__name__}: {getattr(e, 'reason', e)}"

    # ---- the gNB --------------------------------------------------------------------------------------------------
    def gnb(self, host: str, port: int) -> dict:
        return wsprobe.probe(host, port, self.cfg.ws_probe_s)
