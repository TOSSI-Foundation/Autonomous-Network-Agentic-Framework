# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""The ops agent's own model connection, the same way the other TOSSI agents have theirs.

Resolution (as ran-agents does): the connection set on this agent (POST /api/smo-ops/llm, kept in llm.json, key mode 0600),
else TOSSI_OPS_LLM_URL / _MODEL / _KEY in the environment, else the NMS AI model page's model (the Secret named by TOSSI_AI_MODELS = <context>/<namespace>/<secret>, A2AT_LLM_*, an
OpenAI-compatible server). With neither the agent still works on rules; it only cannot investigate an unknown issue.

Any OpenAI-compatible /chat/completions server (vLLM, Ollama, llama.cpp, ...), as the TossiANAF agents and the NMS AI model page use.
A circuit breaker stops asking a model that does not answer (backoff 60 s up to 300 s).
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path

LLM_WAIT = int(os.environ.get("TOSSI_OPS_LLM_WAIT_S", "300"))


class LLMError(Exception):
    pass


class Unavailable(LLMError):
    """No model is set, or the breaker is open."""


class Busy(LLMError):
    """The model server (the TOSSI AI Gateway) said 429: every model slot is in use. Not a failure of the model: it
    does not open the breaker."""


_AI = {"t": 0.0, "v": None}


def ai_model() -> dict | None:
    ref = os.environ.get("TOSSI_AI_MODELS", "")
    if not ref or ref.count("/") != 2:
        return None
    if time.time() - _AI["t"] < 30:
        return _AI["v"]
    ctx, ns, name = ref.split("/")
    v = None
    try:
        out = subprocess.run(["kubectl", "--context", ctx, "-n", ns, "get", "secret", name, "-o", "jsonpath={.data}"],
                             capture_output=True, text=True, timeout=10).stdout
        d = {k: base64.b64decode(x).decode() for k, x in json.loads(out or "{}").items()}
        url = d.get("A2AT_LLM_BASE_URL", "").strip()
        if url:
            key = d.get("A2AT_LLM_API_KEY", "")
            model = d.get("A2AT_LLM_MODEL", "").strip()
            if not model:
                with urllib.request.urlopen(url.rstrip("/") + "/models", timeout=10) as r:
                    model = json.load(r)["data"][0]["id"]
            v = {"provider": "openai", "base_url": url, "model": model, "api_key": "" if key == "none" else key, "source": "the NMS AI model page"}
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
        v = None
    _AI.update(t=time.time(), v=v)
    return v


class Model:
    def __init__(self, file: Path):
        self.file = file
        self.fails, self.open_until = 0, 0.0

    def _own(self) -> dict | None:
        try:
            c = json.loads(self.file.read_text())
        except (OSError, ValueError):
            return None
        if not c.get("base_url") or not c.get("model"):
            return None
        return {**c, "source": "this agent's own connection"}

    def _env(self) -> dict | None:
        url, model = os.environ.get("TOSSI_OPS_LLM_URL", "").strip(), os.environ.get("TOSSI_OPS_LLM_MODEL", "").strip()
        if not url or not model:
            return None
        key = os.environ.get("TOSSI_OPS_LLM_KEY", "")
        src = ("the TOSSI AI Gateway: the AI model page's model, its time shared with every agent" if url.rstrip("/").endswith("/api/v1/agents/llm/v1")
               else "the agent's environment (TOSSI_OPS_LLM_URL)")
        return {"provider": "openai", "base_url": url, "model": model, "api_key": "" if key == "none" else key, "source": src}

    def cfg(self) -> dict | None:
        return self._own() or self._env() or ai_model()

    def view(self) -> dict:
        c = self.cfg()
        if not c:
            return {"configured": False, "source": "", "breaker_open": False}
        key = c.get("api_key") or ""
        return {"configured": True, "provider": c["provider"], "base_url": c.get("base_url", ""), "model": c["model"], "source": c["source"],
                "key_set": bool(key), "key_hint": f"…{key[-4:]}" if len(key) > 8 else "", "breaker_open": time.time() < self.open_until}

    def save(self, c: dict) -> dict:
        provider = c.get("provider") or "openai"
        if provider != "openai":
            raise ValueError("only an OpenAI-compatible server is supported (vLLM, Ollama, llama.cpp, ...): give its address, model and key")
        if not str(c.get("base_url", "")).startswith(("http://", "https://")):
            raise ValueError("base_url must be the server's http(s) address, e.g. http://host:8084/v1")
        if not str(c.get("model", "")).strip():
            raise ValueError("model is needed")
        old = self._own() or {}
        new = {"provider": provider, "base_url": str(c.get("base_url", "")).strip(), "model": str(c["model"]).strip(),
               "api_key": c.get("api_key") if c.get("api_key") else old.get("api_key", "")}
        fd = os.open(self.file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(new, f)
        self.fails, self.open_until = 0, 0.0
        return self.view()

    def clear(self) -> None:
        try:
            self.file.unlink()
        except OSError:
            pass

    def available(self) -> bool:
        return bool(self.cfg()) and time.time() >= self.open_until

    def complete(self, system: str, items: list[dict], tools: list[dict]) -> dict:
        c = self.cfg()
        if not c:
            raise Unavailable("no model is set: PUT /api/smo-ops/llm, or save one on the NMS AI model page")
        if time.time() < self.open_until:
            raise Unavailable("the model did not answer a moment ago; not asking again yet")
        try:
            out = _openai(c, system, items, tools)
        except Busy:
            raise
        except LLMError:
            self.fails += 1
            if self.fails >= 2:
                self.open_until = time.time() + min(300, 60 * self.fails)
            raise
        self.fails = 0
        return out

    def test(self) -> dict:
        r = self.complete("Reply with the single word: ok", [{"role": "user", "text": "ping"}], [])
        return {"ok": True, "reply": r["text"][:80]}


def _openai(cfg: dict, system: str, items: list[dict], tools: list[dict]) -> dict:
    messages: list[dict] = [{"role": "system", "content": system}]
    for it in items:
        if it["role"] == "user":
            messages.append({"role": "user", "content": it["text"]})
        elif it["role"] == "assistant":
            m: dict = {"role": "assistant", "content": it["text"] or None}
            if it["calls"]:
                m["tool_calls"] = [{"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": json.dumps(c["input"])}} for c in it["calls"]]
            messages.append(m)
        else:
            messages.append({"role": "tool", "tool_call_id": it["id"], "content": it["result"]})
    body: dict = {"model": cfg["model"], "messages": messages, "max_tokens": 4000, "temperature": 0.1}
    if tools:
        body["tools"] = [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["params"]}} for t in tools]
    url = (cfg.get("base_url") or "").rstrip("/") + "/chat/completions"
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
        "Content-Type": "application/json", **({"Authorization": f"Bearer {cfg['api_key']}"} if cfg.get("api_key") else {})})
    try:
        with urllib.request.urlopen(req, timeout=LLM_WAIT) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise Busy(f"the model is busy (every slot of {url} is in use); asked again later") from e
        raise LLMError(f"{url}: HTTP {e.code} {e.read()[:300].decode(errors='replace')}") from e
    except TimeoutError as e:
        raise LLMError(f"the model server at {url} gave no answer in {LLM_WAIT} s") from e
    except (urllib.error.URLError, ValueError, OSError) as e:
        raise LLMError(f"{url}: {e}") from e
    msg = ((data.get("choices") or [{}])[0]).get("message") or {}
    calls = []
    for i, c in enumerate(msg.get("tool_calls") or []):
        try:
            args = json.loads(c["function"].get("arguments") or "{}")
        except ValueError:
            args = {"_unparsed": c["function"].get("arguments")}
        calls.append({"id": c.get("id") or f"call_{i}", "name": c["function"]["name"], "input": args})
    return {"text": msg.get("content") or "", "calls": calls}
