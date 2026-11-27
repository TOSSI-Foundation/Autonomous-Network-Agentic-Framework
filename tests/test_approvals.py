# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
Approvals scorecard (offline): every approval request has an id and expires; approving a stale one is refused; a
rejection closes it and holds the same proposal back; every decision records WHO decided (from the operator's
token, never from the request body) and is logged to disk; agents keep their registry card.
Run:  python3 tests/test_approvals.py   (or pytest)
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
os.environ["AGENT_MEMORY_PATH"] = os.path.join(tempfile.mkdtemp(), "skillhub.db")
os.environ["TOSSIANAF_OPERATOR_TOKEN"] = "shared-op"
os.environ["TOSSIANAF_OPERATOR_TOKENS"] = "alice:alice-tok,bob:bob-tok"
os.environ["TOSSIANAF_AGENT_TOKEN"] = "agent-tok"

import TossiANAF_core  # noqa: E402

sys.modules["TossiANAF_core.psop_driver"] = TossiANAF_core.psop_driver = SimpleNamespace(call=lambda *a, **k: None)
from TossiANAF_core import config, registry_keep  # noqa: E402
# config reads these once, when it is first imported: another test file may have imported it first (live 2026-11-13: run
# after test_core_inventory, the decisions went to the real state folder); conftest puts them back after this file
config.AGENT_TOKEN, config.OPERATOR_TOKEN = "agent-tok", "shared-op"
config.MEMORY_PATH = os.environ["AGENT_MEMORY_PATH"]
from master_agent import status_api as sa  # noqa: E402


def reset():
    sa._approvals.clear(); sa._held.clear(); sa._decisions.clear()


def propose(action="purge-amf-ue-context", request="purge the stale AMF UE contexts"):
    sa._add_approval({"ts": time.time(), "agent": "infra-agent", "action": action, "args": {}, "request": request,
                      "fault_id": "fact:amf-stale-ue-context"})
    return sa._approvals[0] if sa._approvals else None


def test_who_decided_comes_from_the_token():
    assert config.operator_identity("Bearer alice-tok") == "alice"
    assert config.operator_identity("Bearer bob-tok") == "bob"
    assert config.operator_identity("Bearer shared-op") == "operator"
    assert config.operator_identity("Bearer agent-tok") is None and config.operator_identity("") is None


def test_a_request_has_an_id_expires_and_a_repeat_only_refreshes_it():
    reset()
    e = propose()
    assert len(e["id"]) == 10 and e["expires_at"] - e["created"] == sa.APPROVAL_TTL_S
    propose()                                                     # the agent proposes it again next cycle
    assert len(sa._approvals) == 1
    e["expires_at"] = time.time() - 1                             # nobody decided in time
    st = sa._status()
    assert st["approvals"] == [] and st["approval_decisions"][0]["decision"] == "expired"


def test_approving_a_stale_request_is_refused():
    reset()
    e = propose()
    e["expires_at"] = time.time() - 1
    r = sa._execute_change({"agent": "infra-agent", "action": e["action"], "approval_id": e["id"], "_by": "alice"})
    assert not r["ok"] and "expired" in r["error"]


def test_a_rejection_closes_it_holds_the_proposal_back_and_is_logged():
    reset()
    e = propose()
    r = sa._reject({"approval_id": e["id"], "reason": "not during the demo", "approver": "Alice K"}, "alice")
    assert r["ok"] and not sa._approvals
    assert r["decision"]["by"] == "alice" and r["decision"]["declared_by"] == "Alice K"
    assert propose() is None and not sa._approvals               # re-proposed right away: held back
    logged = [json.loads(x) for x in open(sa._decisions_path()).read().splitlines()]
    assert logged[-1]["decision"] == "rejected" and logged[-1]["reason"] == "not during the demo"
    assert not sa._reject({"approval_id": e["id"]}, "alice")["ok"]  # already decided


def test_the_routes_take_identity_from_the_token_not_the_body():
    reset()
    e = propose()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), sa._Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"

    def post(path, body, tok):
        req = urllib.request.Request(base + path, json.dumps(body).encode(),
                                     {"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as x:
            return x.code, json.loads(x.read() or b"{}")
    try:
        assert post("/api/v1/agents/reject", {"approval_id": e["id"]}, "agent-tok")[0] == 401   # an agent cannot
        code, r = post("/api/v1/agents/reject", {"approval_id": e["id"], "_by": "mallory"}, "bob-tok")
        assert code == 200 and r["decision"]["by"] == "bob"                                     # not "mallory"
    finally:
        srv.shutdown()


def test_an_agent_registers_again_when_the_registry_forgot_it():
    cards = {"present": False}

    class Reg(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = json.dumps({"agentCards": [{"name": "infra-agent"}] if cards["present"] else []}).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Reg)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        assert registry_keep.card_present("tossicore", "infra-agent", base) is False
        cards["present"] = True
        assert registry_keep.card_present("tossicore", "infra-agent", base) is True
        assert registry_keep.card_present("tossicore", "infra-agent", "http://127.0.0.1:1") is None   # unreachable
    finally:
        srv.shutdown()
    registered = []
    # the first look comes after REGISTRY_FAST_S (the registry may be down at the agent's start), later ones after the refresh
    real = (registry_keep.REGISTRY_REFRESH_S, registry_keep.REGISTRY_FAST_S, registry_keep.card_present)
    registry_keep.REGISTRY_REFRESH_S, registry_keep.REGISTRY_FAST_S, registry_keep.card_present = 0.05, 0.05, lambda org, name: False
    try:
        registry_keep.keep_registered("tossicore", "infra-agent", lambda: registered.append(1))
        time.sleep(0.3)
    finally:
        registry_keep.REGISTRY_REFRESH_S, registry_keep.REGISTRY_FAST_S, registry_keep.card_present = real
    assert registered                                              # the missing card was registered again


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted((k, v) for k, v in dict(globals()).items() if k.startswith("test_")):
        try:
            fn()
            print(f"PASS {name}")
        except Exception as e:  # noqa: BLE001
            fails += 1
            print(f"FAIL {name}: {type(e).__name__}: {e}")
    print("ALL PASS" if not fails else f"{fails} FAILED")
    sys.exit(1 if fails else 0)
