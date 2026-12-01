# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from smo_agent import aif, api, unms
from smo_agent.config import Config
from smo_agent.engine import Deployer

NODE = os.environ.get("NODE") or shutil.which("node") or ""   # any Node.js on the PATH (a server path broke every other server)


def post(port: int, token: str, path: str = aif.SYNC_PATH, body: dict | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", json.dumps(body or {"target": "validate-agents"}).encode(),
                                 {"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


class Sync(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = Deployer(Config(state_dir=Path(self.tmp.name) / "var"), sleep=lambda s: None)
        self.ran = []
        self.d.sh = lambda cmd, timeout=60: (self.ran.append((cmd, timeout)), (3, "a\nb"))[1]
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), api.handler(self.d, "main", "sync"))
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.port = self.srv.server_address[1]

    def test_the_sync_token_works_on_the_sync_route_only(self):
        self.assertEqual(post(self.port, "sync")[0], 200)
        self.assertEqual(post(self.port, "main")[0], 200)
        self.assertEqual(post(self.port, "sync", "/api/smo/unms/restart")[0], 401)
        self.assertEqual(post(self.port, "nope")[0], 401)

    def test_the_commands_run_in_the_aif_home(self):
        self.assertEqual(post(self.port, "sync"), (200, {"rc": 3, "output": "a\nb"}))
        post(self.port, "sync", body={"target": "provision-reprovision"})
        self.assertIn("python3 scripts/validate-agents.py", self.ran[0][0])
        self.assertTrue(self.ran[0][0].startswith(f"cd {aif.HOME} && "))
        self.assertIn(f"{aif.GO} make provision-reprovision ARGS=--yes </dev/null{aif.TO_UNMS}", self.ran[1][0])
        self.assertEqual(self.ran[1][1], 600)
        self.assertEqual(post(self.port, "sync", body={"target": "rm"})[0], 400)

    def test_a_running_job_makes_it_409(self):
        self.d.job = mock.Mock(action="deploy", flavour="x", id="j1")
        self.assertEqual(post(self.port, "sync")[0], 409)
        self.assertEqual(self.ran, [])


class Shim(unittest.TestCase):
    @unittest.skipUnless(NODE, "no Node.js on this server")
    def test_the_shim_files(self):
        with tempfile.TemporaryDirectory() as t:
            subprocess.run(["bash", "-c", aif.shim_cmd(t, "tok", os.getuid())], check=True)
            b = Path(t) / ".tossi-bin"
            self.assertEqual((b / "make").read_text(), aif.SHIM)
            self.assertEqual((b / "make").stat().st_mode & 0o777, 0o755)
            self.assertEqual((b / "token").read_text(), "tok")
            self.assertEqual((b / "token").stat().st_mode & 0o777, 0o600)
            r = subprocess.run([NODE, "--check", str(b / "make")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            r = subprocess.run([NODE, str(b / "make"), "install"], capture_output=True, text=True)
            self.assertEqual((r.returncode, "only validate-agents" in r.stderr), (2, True))

    def test_the_token_is_made_once_and_kept(self):
        with tempfile.TemporaryDirectory() as t:
            a = aif.sync_token(Path(t))
            self.assertGreater(len(a), 20)
            self.assertEqual(aif.sync_token(Path(t)), a)

    def test_unms_gets_the_shim_first_on_its_path(self):
        out = unms.helm_args("n", aif=True, aif_home="/aif")
        self.assertIn(f"env.PATH=/aif/.tossi-bin:{unms.PATH}", out)
        self.assertFalse([x for x in unms.helm_args("n", aif=False) if x.startswith("env.PATH")])
