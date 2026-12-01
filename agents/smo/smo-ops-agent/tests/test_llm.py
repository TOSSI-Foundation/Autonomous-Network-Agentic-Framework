# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The OpenAI-compatible path against a tiny local server (no real model), the key handling, and the circuit breaker."""
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from smo_ops_agent.llm import LLMError, Model, Unavailable


class Srv(BaseHTTPRequestHandler):
    seen = []
    reply = {"choices": [{"message": {"content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "conclude", "arguments": "{\"cause\":\"x\"}"}}]}}]}

    def do_POST(self):  # noqa: N802
        n = int(self.headers["Content-Length"])
        Srv.seen.append((self.headers.get("Authorization"), json.loads(self.rfile.read(n))))
        data = json.dumps(Srv.reply).encode()
        self.send_response(200 if Srv.reply else 500)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


class LLMTests(unittest.TestCase):
    def setUp(self):
        self.srv = HTTPServer(("127.0.0.1", 0), Srv)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.dir = Path(tempfile.mkdtemp())
        self.m = Model(self.dir / "llm.json")

    def tearDown(self):
        self.srv.shutdown()

    def test_tool_call_round_trip_and_key_is_sent_and_never_shown(self):
        v = self.m.save({"provider": "openai", "base_url": f"http://127.0.0.1:{self.srv.server_port}/v1", "model": "q", "api_key": "sekret-key-1234"})
        self.assertNotIn("sekret", json.dumps(v))
        self.assertTrue(v["key_set"])
        r = self.m.complete("sys", [{"role": "user", "text": "hi"}], [{"name": "conclude", "description": "d", "params": {"type": "object"}}])
        self.assertEqual(r["calls"][0]["name"], "conclude")
        self.assertEqual(r["calls"][0]["input"], {"cause": "x"})
        self.assertEqual(Srv.seen[-1][0], "Bearer sekret-key-1234")
        self.assertEqual(oct((self.dir / "llm.json").stat().st_mode & 0o777), "0o600")

    def test_saving_again_without_a_key_keeps_the_key(self):
        self.m.save({"provider": "openai", "base_url": "http://x/v1", "model": "q", "api_key": "k-abcdefghij"})
        self.m.save({"provider": "openai", "base_url": "http://y/v1", "model": "q2"})
        self.assertEqual(json.loads((self.dir / "llm.json").read_text())["api_key"], "k-abcdefghij")

    def test_no_model_is_unavailable_not_a_crash(self):
        self.assertFalse(self.m.available())
        with self.assertRaises(Unavailable):
            self.m.complete("s", [], [])

    def test_the_breaker_opens_after_two_failures(self):
        self.m.save({"provider": "openai", "base_url": "http://127.0.0.1:9/v1", "model": "q"})     # nothing listens on port 9
        for _ in range(2):
            with self.assertRaises(LLMError):
                self.m.complete("s", [{"role": "user", "text": "x"}], [])
        self.assertFalse(self.m.available())
        with self.assertRaises(Unavailable):
            self.m.complete("s", [{"role": "user", "text": "x"}], [])

    def test_bad_settings_are_refused_in_words(self):
        with self.assertRaises(ValueError):
            self.m.save({"provider": "openai", "base_url": "not-a-url", "model": "q"})
        with self.assertRaises(ValueError):
            self.m.save({"provider": "mystery", "model": "q"})
        with self.assertRaises(ValueError):                    # only OpenAI-compatible servers, as the TossiANAF agents and the AI model page
            self.m.save({"provider": "anthropic", "base_url": "https://api.example", "model": "q"})


if __name__ == "__main__":
    unittest.main()


class DefaultsTests(unittest.TestCase):
    def test_default_autonomy_is_l1(self):
        import os
        from smo_ops_agent.config import Config
        os.environ.pop("TOSSI_OPS_AUTONOMY", None)
        self.assertEqual(Config.from_env().default_autonomy, "L1")
        from smo_ops_agent.store import Governance, Store
        g = Governance(Store(Path(tempfile.mkdtemp())), Config.from_env().default_autonomy)
        self.assertEqual(g.get()["autonomy"], "L1")

    def test_the_environment_is_a_source_after_the_agents_own(self):
        import os
        m = Model(Path(tempfile.mkdtemp()) / "llm.json")
        os.environ["TOSSI_OPS_LLM_URL"], os.environ["TOSSI_OPS_LLM_MODEL"] = "http://h:1/v1", "qwen"
        try:
            self.assertEqual(m.cfg()["model"], "qwen")
            m.save({"provider": "openai", "base_url": "http://own/v1", "model": "mine"})
            self.assertEqual(m.cfg()["model"], "mine")
        finally:
            del os.environ["TOSSI_OPS_LLM_URL"], os.environ["TOSSI_OPS_LLM_MODEL"]


class CleanTests(unittest.TestCase):
    def test_leaked_tool_call_markup_is_cut_off(self):
        from smo_ops_agent.investigate import clean
        self.assertEqual(clean("nothing else.\n</parameter>\n</function>\n</tool_call>"), "nothing else.")
        self.assertEqual(clean("a <function=x> b"), "a")
        self.assertEqual(clean("plain text"), "plain text")
