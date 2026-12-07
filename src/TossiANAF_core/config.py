# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""config.py — all runtime knobs (env-driven), shared by every agent."""
from __future__ import annotations

import json
import os
import time
import urllib.request
from TossiANAF_core.names import NS as AGENTS_NS, STATE_DIR

STARTED = time.time()        # this process: a peer that restarted no longer holds the work it was handed

NS = os.getenv("TOSSICORE_NS", "aether-5gc")
PROM_URL = os.getenv("PROM_URL", "http://prometheus-operated.monitoring:9090")
LOKI_URL = os.getenv("LOKI_URL", "")

# Primary LLM — FAST disambiguation + tool-calling/structured JSON (Qwen on our box).
LLM_BASE_URL = os.getenv("A2AT_LLM_BASE_URL", "")
LLM_MODEL = os.getenv("A2AT_LLM_MODEL", "qwen2.5-32b")
LLM_KEY = os.getenv("A2AT_LLM_API_KEY", "")

# Deep-RCA reasoner — a telecom-specialised REASONING model (TelecomGPT-R1) used ONLY on the
# ambiguous / novel branch to produce an evidence-grounded root-cause narrative. Falls back to
# the primary LLM if unset. (Matches the "reasoning-LM-for-RCA" telecom literature.)
DIAG_LLM_BASE_URL = os.getenv("DIAG_LLM_BASE_URL", "")
DIAG_LLM_MODEL = os.getenv("DIAG_LLM_MODEL", "")
DIAG_LLM_KEY = os.getenv("DIAG_LLM_API_KEY", "") or LLM_KEY

# guardian / autonomy policy
AUTONOMY = os.getenv("AGENT_AUTONOMY", "L4")            # L2 advise | L3 known | L4 broad
MIN_CONFIDENCE = float(os.getenv("AGENT_MIN_CONFIDENCE", "0.7"))
ACTION_COOLDOWN_S = int(os.getenv("AGENT_ACTION_COOLDOWN_S", "120"))
HUMAN_APPROVAL_SKILLS = set(filter(None, os.getenv("AGENT_HUMAN_APPROVAL_SKILLS", "").split(",")))

# memory (skill-hub) store: file | sqlite | http
MEMORY_BACKEND = os.getenv("AGENT_MEMORY_BACKEND", "sqlite")
MEMORY_PATH = os.getenv("AGENT_MEMORY_PATH", f"{STATE_DIR}/skillhub.db")
MEMORY_HTTP_URL = os.getenv("AGENT_MEMORY_HTTP_URL", "")   # e.g. shared skill-hub / registry KG

# the TossiANAF build this agent runs (the agents image's tag, set by the release), and since when it runs here: what an
# OLDER build tried is not evidence about this one — the code behind a tool may have changed (live 2026-10-29: a fixer
# shipped with a bug failed; the corrected one was never tried again because the failure was remembered)
BUILD = os.getenv("TOSSIANAF_BUILD", "")
_BUILD_SINCE: dict = {}


def build_since() -> float:
    """When THIS build first started on this host (kept in the state folder across restarts of the same build); 0 when
    the build is unknown."""
    if not BUILD:
        return 0.0
    if "t" not in _BUILD_SINCE:
        import json
        path = os.path.join(STATE_DIR, f"build-{os.getenv('AGENT_NAME', 'agent')}.json")
        try:
            with open(path) as fh:
                rec = json.load(fh)
        except (OSError, ValueError):
            rec = {}
        if rec.get("build") != BUILD:
            rec = {"build": BUILD, "since": time.time()}
            try:
                with open(path, "w") as fh:
                    json.dump(rec, fh)
            except OSError:
                pass
        _BUILD_SINCE["t"] = float(rec.get("since") or time.time())
    return _BUILD_SINCE["t"]

AUDIT_LOG = os.getenv("AGENT_AUDIT_LOG", f"{STATE_DIR}/audit.jsonl")

# host-exec (for datapath ops that live on the node, e.g. UPF routes/ARP)
HOST_SSH = os.getenv("AGENT_HOST_SSH", "")   # "user@host" or empty (=local/in-pod)


# per-stage ANSI colour (tag only; message stays default) — distinct + professional, no emojis.
_LOG_COLORS = {
    "PERCEIVE": "36", "DIAGNOSE": "34", "CONFIDENT": "32", "AMBIGUOUS": "33", "NOVEL": "35",
    "LLM:QWEN": "94", "LLM:TELECOMGPT": "95", "RAG": "36", "REMEDIATE": "33", "GUARDIAN": "33",
    "VERIFY": "32", "ESCALATE": "31", "LEARN": "32", "AUTO-HEAL": "92", "DETECTED": "91",
    "CONTEXT": "36", "MONITOR": "90",
}
_LOG_COLOR = os.getenv("AGENT_LOG_COLOR", "on").lower() in ("on", "1", "true", "yes")


def log(tag: str, msg: str) -> None:
    """Distinct, greppable, colour-tagged stage log: [TAG] msg. Tags: PERCEIVE, DIAGNOSE, CONFIDENT,
    AMBIGUOUS, NOVEL, LLM:QWEN, LLM:TELECOMGPT, RAG, REMEDIATE, GUARDIAN, VERIFY, ESCALATE, LEARN,
    AUTO-HEAL, DETECTED. Lets an operator follow the agent's reasoning live in the pod logs. Every line is also
    written as JSON (with the trace id) to the agent's rotating log file for machines (jq, a log shipper)."""
    if LOG_FORMAT == "json":
        print(json.dumps(_log_record(tag, msg), default=str), flush=True)
    elif _LOG_COLOR:
        c = _LOG_COLORS.get(tag, "37")
        print(f"\033[1;{c}m[{tag}]\033[0m {msg}", flush=True)
    else:
        print(f"[{tag}] {msg}", flush=True)
    lg = _json_logger()
    if lg:
        try:
            lg.info(json.dumps(_log_record(tag, msg), default=str))
        except Exception:  # noqa: BLE001 — logging never breaks the agent
            pass


# structured logs: stdout stays human (colour) unless TOSSIANAF_LOG_FORMAT=json; the JSON copy goes to
# <state dir>/logs/<agent>.jsonl (20 MB x 4 rotating), TOSSIANAF_JSON_LOG=<path> to move it, =off to disable
LOG_FORMAT = os.getenv("TOSSIANAF_LOG_FORMAT", "text").lower()
_WARN_TAGS = {"HARM", "ROLLBACK", "ESCALATE", "GUARD", "GATEWAY", "ERROR", "WARN"}
_JLOG: dict = {}


def _log_record(tag: str, msg: str) -> dict:
    t = _time.time()
    return {"ts": _time.strftime("%Y-%m-%dT%H:%M:%S", _time.gmtime(t)) + f".{int(t % 1 * 1000):03d}Z",
            "level": "warn" if tag.upper() in _WARN_TAGS else "info", "agent": os.getenv("AGENT_NAME", ""),
            "tag": tag, "trace": current_corr(), "msg": str(msg)}


def _json_logger():
    if "lg" in _JLOG:
        return _JLOG["lg"]
    import logging
    import logging.handlers
    path = os.getenv("TOSSIANAF_JSON_LOG") or os.path.join(os.path.dirname(MEMORY_PATH) or ".", "logs",
                                                        f"{os.getenv('AGENT_NAME', 'agent')}.jsonl")
    lg = None
    if path.lower() != "off":
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            h = logging.handlers.RotatingFileHandler(path, maxBytes=20 * 1024 * 1024, backupCount=3)
            h.setFormatter(logging.Formatter("%(message)s"))
            lg = logging.getLogger("tossi-anaf.json")
            lg.handlers[:] = [h]
            lg.propagate, lg.level = False, logging.INFO
        except OSError:
            lg = None
    _JLOG["lg"] = lg
    return lg


# report executed actions to the TossiANAF portal's activity feed (so a human always sees what an agent
# ran). Set on agents that ACT out-of-band of the master loop (e.g. the infrastructure agent).
ACTION_REPORT_URL = os.getenv("ACTION_REPORT_URL", "")

# Authentication (operator 2026-09-26, "token auth now"). AGENT_TOKEN authenticates the agents to each other, to
# the status API and to the tool gateway. OPERATOR_TOKEN is NOT given to the domain agents: only the portal (via
# its proxy), the status API and the gateway hold it — an operator approval is valid only when it carries it,
# so no agent can claim an approval it did not get.
AGENT_TOKEN = os.getenv("TOSSIANAF_AGENT_TOKEN", "")
OPERATOR_TOKEN = os.getenv("TOSSIANAF_OPERATOR_TOKEN", "")


def auth_headers(token: str | None = None) -> dict:
    """JSON headers carrying a bearer token (the agent token unless another is given)."""
    h = {"Content-Type": "application/json"}
    t = AGENT_TOKEN if token is None else token
    if t:
        h["Authorization"] = f"Bearer {t}"
    return h


import contextvars as _cv
_APPROVAL: _cv.ContextVar[str] = _cv.ContextVar("tossi_anaf_approval", default="")


_CORR = _cv.ContextVar("tossi_anaf_corr", default="")


def current_corr() -> str:
    """The correlation id of the work in progress (an incident / investigation / hand-off), '' when none."""
    return _CORR.get()


class correlation:  # noqa: N801 — `with config.correlation(id):` ties logs, LLM calls and A2A-T hand-offs together
    def __init__(self, cid: str | None):
        self._c, self._tok = cid or "", None

    def __enter__(self):
        self._tok = _CORR.set(self._c)
        return self

    def __exit__(self, *exc):
        _CORR.reset(self._tok)
        return False


def current_approval() -> str:
    """The operator token of the approved request being served right now ('' = none): held only for that request."""
    return _APPROVAL.get()


def operator_requested() -> bool:
    """Is the work in progress the OPERATOR's (an intent step / execute request in the operator lane, or a portal
    approval) rather than an autonomous repair? Actions that start or stop a service on purpose require it."""
    return bool(_OPERATOR_LANE.get() or _APPROVAL.get())


class approval:  # noqa: N801 — used as `with config.approval(token):`
    """Scope an operator approval to one request (the executor never stores the operator token)."""
    def __init__(self, token: str | None):
        self._t, self._tok = token or "", None

    def __enter__(self):
        self._tok = _APPROVAL.set(self._t)
        return self

    def __exit__(self, *exc):
        _APPROVAL.reset(self._tok)
        return False


def token_ok(presented: str | None, *valid: str) -> bool:
    """Constant-time check of a presented token against the configured ones. With NO token configured anywhere
    (dev/test), every request passes — production manifests always set them."""
    import hmac
    want = [v for v in valid if v]
    if not want:
        return True
    got = (presented or "").removeprefix("Bearer ").strip()
    return bool(got) and any(hmac.compare_digest(got, v) for v in want)


def _named_operator_tokens() -> dict[str, str]:
    """TOSSIANAF_OPERATOR_TOKENS="alice:<token>,bob:<token>" — one token per operator, so a decision says WHO decided."""
    out = {}
    for item in os.getenv("TOSSIANAF_OPERATOR_TOKENS", "").split(","):
        name, _, tok = item.strip().partition(":")
        if name and tok:
            out[name.strip()] = tok.strip()
    return out


def operator_identity(presented: str | None) -> str | None:
    """Who is acting as the operator: the name of the named token presented; "operator" for the shared operator
    token; "dev" when no operator token is configured anywhere (dev/test); None when the token is not an operator's."""
    import hmac
    got = (presented or "").removeprefix("Bearer ").strip()
    named = _named_operator_tokens()
    for name, tok in named.items():
        if got and hmac.compare_digest(got, tok):
            return name
    if OPERATOR_TOKEN:
        return "operator" if got and hmac.compare_digest(got, OPERATOR_TOKEN) else None
    return None if named else "dev"


def report_action(kind: str, agent: str, detail: str, extra: dict | None = None) -> None:
    """POST one executed action to the portal activity feed (best-effort; no-op if unset)."""
    if not ACTION_REPORT_URL:
        return
    try:
        body = json.dumps({"kind": kind, "agent": agent, "detail": detail, **(extra or {})}).encode()
        req = urllib.request.Request(ACTION_REPORT_URL, body, auth_headers())
        urllib.request.urlopen(req, timeout=5).close()
    except Exception:  # noqa: BLE001
        pass


def llm_enabled() -> bool:
    return bool(LLM_BASE_URL and LLM_KEY)


def diag_llm_enabled() -> bool:
    """Deep-RCA reasoner available? (falls back to the primary LLM endpoint if DIAG unset)."""
    return bool(DIAG_LLM_BASE_URL) or llm_enabled()


# ---- the one door to a model -------------------------------------------------------------------------------
# Every LLM call: the agent's constitution as the SYSTEM message (prompts.py), a bounded number of concurrent calls
# per agent (the agents' parallel investigations shared ONE model server and queued each other into 60-90 s
# timeouts), and a record of the call — prompt size, the server's real token counts and prefill/generation time,
# the queue wait, the response and the prompt version — so a decision can be replayed and latency explained.
import threading as _th
import time as _time

# TWO LANES per agent and model server. Background work (the agent's own investigations, reviews, repairs) gets
# LLM_MAX_CONCURRENCY calls at once; work the OPERATOR is waiting for (an intent's plan steps, an intent's change,
# its answer) gets its own lane and never queues behind background work. With 3 agents x 1 background call, one of
# the model server's 4 slots stays free for the operator and the Orchestration Center's planner (2026-09-28: 3
# agents x 2 background calls held all 4 slots and the operator's intent timed out in the planner).
import contextlib as _ctx

LLM_MAX_CONCURRENCY = int(os.getenv("TOSSIANAF_LLM_MAX_CONCURRENCY", "1"))
LLM_OPERATOR_CONCURRENCY = int(os.getenv("TOSSIANAF_LLM_OPERATOR_CONCURRENCY", "1"))
_LLM_SLOTS: dict = {}                    # per model server + lane: two models on two servers do not queue each other
_OPERATOR_LANE = _cv.ContextVar("tossi_anaf_operator_lane", default=False)


@_ctx.contextmanager
def operator_lane(on: bool = True):
    """LLM calls made inside run in the operator lane (the operator is waiting for them)."""
    tok = _OPERATOR_LANE.set(bool(on))
    try:
        yield
    finally:
        _OPERATOR_LANE.reset(tok)


def _slots(base_url: str, pooled: bool = False):
    """This agent's own bound per model server and lane. With the master's pool the pool is the limit and an agent
    may run up to LLM_AGENT_MAX calls at once (several faults in parallel); without it, LLM_MAX_CONCURRENCY."""
    op = _OPERATOR_LANE.get()
    lane = "operator" if op else ("background-pooled" if pooled else "background")
    n = LLM_OPERATOR_CONCURRENCY if op else (LLM_AGENT_MAX if pooled else LLM_MAX_CONCURRENCY)
    return _LLM_SLOTS.setdefault((base_url, lane), _th.BoundedSemaphore(max(1, n)))


# The MASTER's pool of model slots (master_agent/llm_budget.slot): every call takes one, by lane — the operator's work
# any free slot, a live / core fault all but the operator's reserve, background the rest. Without the master (down, or
# an older one) calls fall back to this agent's own bound of LLM_MAX_CONCURRENCY — never stuck on the master.
MODEL_POOL = os.getenv("TOSSIANAF_MODEL_POOL", "on").lower() in ("on", "1", "true", "yes")
LLM_AGENT_MAX = int(os.getenv("TOSSIANAF_LLM_AGENT_MAX", "3"))     # one agent's calls at once while the pool rations
_LIVE_LANE = _cv.ContextVar("tossi_anaf_live_lane", default=False)
_POOL_DOWN = {"until": 0.0, "said": 0.0}


@_ctx.contextmanager
def live_lane(on: bool = True):
    """LLM calls made inside serve a LIVE fault (a UE / gNB service or a core function down): the pool's live lane."""
    tok = _LIVE_LANE.set(bool(on))
    try:
        yield
    finally:
        _LIVE_LANE.reset(tok)


def llm_lane() -> str:
    return "operator" if _OPERATOR_LANE.get() else "live" if _LIVE_LANE.get() else "background"


def _pool_call(body: dict) -> dict:
    if os.getenv("AGENT_NAME", "") == os.getenv("TOSSIANAF_MASTER_AGENT", "master-agent"):
        from master_agent import llm_budget          # the master's own calls: the pool in-process
        return llm_budget.slot(body)
    url = os.getenv("STATUS_API_URL", f"http://master-agent.{AGENTS_NS}:8090").rstrip("/") + "/api/v1/agents/model-slot"
    req = urllib.request.Request(url, json.dumps(body).encode(), auth_headers(), method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


class _Lease:
    def __init__(self, ok: bool, why: str = "", release=None, where: str = ""):
        self.ok, self.why, self.where, self._release = ok, why, where, release

    def release(self) -> None:
        if self._release:
            r, self._release = self._release, None
            r()


def _model_slot(base_url: str, timeout: float) -> _Lease:
    """A slot for one call on this model server: from the master's pool (waiting for it up to `timeout`), else the local
    bound when the pool cannot be reached."""
    t0, lane = _time.time(), llm_lane()
    pooled = MODEL_POOL and _time.time() >= _POOL_DOWN["until"]
    local = _slots(base_url, pooled)
    if not local.acquire(timeout=timeout):
        return _Lease(False, f"this agent's {lane} calls on {base_url} are all in use")
    if not pooled:
        return _Lease(True, release=local.release, where="local")
    import uuid
    sid = uuid.uuid4().hex
    body = {"op": "acquire", "id": sid, "model": base_url.rstrip("/"), "lane": lane,
            "holder": os.getenv("AGENT_NAME", ""), "started": STARTED}
    while True:
        try:
            r = _pool_call(body)
            if not isinstance(r, dict) or "granted" not in r:   # not the pool's answer (an older master, a proxy)
                raise ValueError(f"not a model-slot answer: {str(r)[:60]}")
        except Exception as e:  # noqa: BLE001 — the master away (or older): the local bound, for a minute
            local.release()
            _POOL_DOWN["until"] = _time.time() + 60
            if _time.time() - _POOL_DOWN["said"] > 600:
                _POOL_DOWN["said"] = _time.time()
                log("LLM", f"the master's model-slot pool is not reachable ({type(e).__name__}: {str(e)[:80]}) — "
                           f"this agent keeps to its own bound of {LLM_MAX_CONCURRENCY} call(s) per model meanwhile")
            return _model_slot(base_url, max(1.0, timeout - (_time.time() - t0)))
        if r.get("granted"):
            def _done(sid=sid, model=body["model"]):
                local.release()
                try:
                    _pool_call({"op": "release", "id": sid, "model": model})
                except Exception:  # noqa: BLE001 — the master frees it after its TTL
                    pass
            return _Lease(True, release=_done, where="pool")
        if _time.time() - t0 >= timeout:
            local.release()
            return _Lease(False, str(r.get("reason") or "no free model slot"))
        _time.sleep(min(1.0, max(0.1, timeout - (_time.time() - t0))))


# ── which model takes a call (operator 2026-10-17: "some use the RCA model, some Qwen") ─────────────────────────────
# Investigation rounds and root-cause analysis may run on either model; when the primary's slots for this call's lane are
# all taken and the RCA model is up with room, the round goes to the RCA model instead of waiting. The fix decision stays
# on the primary (native tool calls).
ROUTE_BY_LOAD = os.getenv("TOSSIANAF_ROUTE_BY_LOAD", "on").lower() in ("on", "1", "true", "yes")
_POOL_PEEK: dict = {"at": 0.0, "pool": None}


def model_free(base_url: str) -> bool | None:
    """Has this model server a free slot for this call's lane in the master's pool right now? None = unknown."""
    if not (MODEL_POOL and base_url) or _time.time() < _POOL_DOWN["until"]:
        return None
    try:
        if _time.time() - _POOL_PEEK["at"] > 2 or _POOL_PEEK["pool"] is None:
            r = _pool_call({"op": "peek"})
            _POOL_PEEK.update(at=_time.time(), pool=(r or {}).get("pool"))
        pool = _POOL_PEEK["pool"] or {}
        used = len((pool.get("servers") or {}).get(base_url.rstrip("/"), []))
        limit = int((pool.get("limits") or {}).get(llm_lane(), pool.get("slots") or 1))
        return used < limit
    except Exception:  # noqa: BLE001 — the master away: no routing by load for a minute (as the slots do)
        _POOL_DOWN["until"] = _time.time() + 60
        return None


def route(task: str, second_first: bool = False) -> tuple[str, str, str, bool]:
    """(base, model, key, is_second) for an investigation round / an RCA call. second_first: the ladder already chose
    the RCA model for this round. Load routing applies only to the tasks that may run on either model."""
    second_ok = bool(DIAG_LLM_BASE_URL) and llm_available(DIAG_LLM_BASE_URL)[0]
    sec = (DIAG_LLM_BASE_URL, DIAG_LLM_MODEL or LLM_MODEL, DIAG_LLM_KEY, True)
    if second_first and second_ok:
        return sec
    if ROUTE_BY_LOAD and second_ok and task in ("investigate", "rca") \
            and model_free(LLM_BASE_URL) is False and model_free(DIAG_LLM_BASE_URL) is True:
        log("LLM", f"{task}: the primary model's slots are all in use — this call goes to the RCA model (free)")
        return sec
    return LLM_BASE_URL, LLM_MODEL, LLM_KEY, False


def _llm_log_path() -> str:
    return os.getenv("TOSSIANAF_LLM_IO_LOG") or os.path.join(os.path.dirname(MEMORY_PATH) or ".",
                                                          f"llm-io-{os.getenv('AGENT_NAME', 'agent')}.jsonl")


def _llm_record(rec: dict) -> None:
    path = _llm_log_path()
    try:
        if os.path.exists(path) and os.path.getsize(path) > 50 * 1024 * 1024:
            os.replace(path, path + ".1")
        with open(path, "a") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
    except OSError:
        pass


# room for a reasoning model (TelecomGPT-R1) to finish thinking AND answer: without a limit the server's default
# (512 on the MLX server) cut R1 off mid-thought and the half-thought came back as the answer
LLM_MAX_TOKENS = int(os.getenv("TOSSIANAF_LLM_MAX_TOKENS", "8192"))


def _answer_only(msg: dict, finish: str | None) -> str:
    """The model's answer without its reasoning: text after </think> when the reasoning came inline; '' when the
    model was cut off while still thinking (no answer yet — the caller falls back, never parses a half-thought)."""
    content = msg.get("content") or ""
    if "</think>" in content:
        return content.rsplit("</think>", 1)[1].strip()
    if finish == "length" and not msg.get("reasoning") and (content.lstrip().startswith(("Thinking", "<think>"))):
        return ""
    return content


def _close_partial(s: str) -> str:
    """Close an answer cut off mid-JSON: the open string, then every open array/object, innermost first."""
    stack, in_str, esc = [], False, False
    for ch in s:
        if in_str:
            esc, in_str = (False, in_str) if esc else (ch == "\\", ch != '"')
        elif ch == '"':
            in_str = True
        elif ch in "{[":
            stack.append("}" if ch == "{" else "]")
        elif ch in "}]" and stack:
            stack.pop()
    s = s + '"' if in_str else s.rstrip().rstrip(",")
    return s + "".join(reversed(stack))


def json_object(txt: str) -> dict:
    """The JSON object in an LLM answer, repaired where a small model breaks it. Live 2026-09-29, TelecomGPT 4-bit broke
    ~1 answer in 3 (an attempt on a live fault then ended "LLM unavailable"): a stray '}', a log line's quote copied
    unescaped into a string, a second object after the first. The FIRST complete object counts (text after it is
    ignored); a stray closer is dropped, an early-closing quote escaped, a trailing comma removed, a cut-off end closed.
    Raises ValueError when nothing usable is there — never invents content."""
    import re as _re
    t = _re.sub(r"<think>.*?</think>", "", str(txt or ""), flags=_re.S)
    i = t.find("{")
    if i < 0:
        raise ValueError("no JSON object in the answer")
    s, dec, err = t[i:], json.JSONDecoder(strict=False), None
    for _ in range(60):
        try:
            obj = dec.raw_decode(s)[0]
        except json.JSONDecodeError as e:
            err, p = e, e.pos
            before = s[:p].rstrip()
            if p < len(s) and s[p] in "}]" and e.msg.startswith(("Expecting ',' delimiter", "Expecting ':'")):
                s = s[:p] + s[p + 1:]                          # a closer where none belongs
            elif e.msg.startswith(("Expecting ',' delimiter", "Expecting ':' delimiter")) and before.endswith('"') \
                    and p < len(s.rstrip()):
                q = len(before) - 1                            # a quote ended the string early: it was text
                s = s[:q] + "\\" + s[q:]
            elif e.msg.startswith(("Expecting property name", "Expecting value")) and before.endswith(",") \
                    and p < len(s) and s[p] in "}]":
                s = before[:-1] + s[p:]                        # a trailing comma
            elif e.msg.startswith("Expecting property name") and before.endswith(",") \
                    and before[:-1].rstrip().endswith('"'):
                q = len(before[:-1].rstrip()) - 1              # '..."AMF", \"category"': that quote was text too
                s = s[:q] + "\\" + s[q:]
            elif e.msg.startswith("Expecting value") and before.endswith(":") and p < len(s) and s[p].isalpha() \
                    and s[p:p + 4] not in ("true", "null") and s[p:p + 5] != "false" and s.rfind("}") > p:
                end = s.rfind("}")                             # "why": The observation... — text without quotes
                s = s[:p] + '"' + s[p:end].rstrip().replace('"', '\\"') + '"' + s[end:]
            elif p >= len(s.rstrip()) - 1 or e.msg.startswith("Unterminated string"):
                fixed = _close_partial(s)
                if fixed == s:
                    break
                s = fixed                                      # cut off: close what is open
            else:
                break
            continue
        if isinstance(obj, dict):
            return obj
        raise ValueError(f"the answer's JSON is a {type(obj).__name__}, not an object")
    raise ValueError(f"unreadable JSON ({err.msg if err else '?'} at char {err.pos if err else '?'})")


# Circuit breaker per model server. Live 2026-10-13: with the model server down, one agent re-sent the same explain
# prompt 7,123 times (each cycle, connection refused). After BREAKER_FAILS consecutive unreachable errors the circuit
# OPENS: every caller fails at once for BREAKER_MIN_S, doubling up to BREAKER_MAX_S, without touching the network or
# the call log; the first call after the window is the probe — success closes the circuit, failure re-opens it longer.
BREAKER_FAILS = int(os.getenv("TOSSIANAF_LLM_BREAKER_FAILS", "2"))
BREAKER_MIN_S = int(os.getenv("TOSSIANAF_LLM_BREAKER_MIN_S", "60"))
BREAKER_MAX_S = int(os.getenv("TOSSIANAF_LLM_BREAKER_MAX_S", "300"))
_BREAKER: dict[str, dict] = {}


class LLMUnavailable(ConnectionError):
    """The model server is known to be unreachable (circuit open): the call was not attempted."""


def _unreachable(e: Exception) -> bool:
    import http.client
    import socket
    import urllib.error
    if isinstance(e, urllib.error.HTTPError):
        return e.code in (502, 503, 504)
    return isinstance(e, (urllib.error.URLError, ConnectionError, socket.timeout, TimeoutError,
                          http.client.RemoteDisconnected))


def llm_available(base_url: str | None = None) -> tuple[bool, str]:
    """(usable now, why not) — False while the circuit for this model server is open."""
    b = _BREAKER.get(base_url or LLM_BASE_URL)
    if b and _time.time() < b["until"]:
        return False, f"LLM {base_url or LLM_BASE_URL} unreachable ({b['reason']}); next try in {int(b['until'] - _time.time())}s"
    return True, ""


def _breaker_fail(base_url: str, why: str) -> None:
    b = _BREAKER.setdefault(base_url, {"fails": 0, "until": 0.0, "backoff": 0.0, "reason": ""})
    b["fails"] += 1
    b["reason"] = why[:120]
    if b["fails"] >= BREAKER_FAILS:
        b["backoff"] = min(BREAKER_MAX_S, b["backoff"] * 2 if b["backoff"] else BREAKER_MIN_S)
        b["until"] = _time.time() + b["backoff"]
        log("LLM", f"circuit OPEN for {base_url} for {int(b['backoff'])}s after {b['fails']} failed calls: {why[:120]}")


def _breaker_ok(base_url: str) -> None:
    if _BREAKER.pop(base_url, None):
        log("LLM", f"circuit CLOSED for {base_url}: the model server answers again")


def model_label(served_id: str) -> str:
    """How a served model is named to a person and kept in the settings: its last path part (a model server may publish
    a model by its file path on that machine, e.g. /Users/<someone>/models/TelecomGPT-R1-MLX-4bit)."""
    return str(served_id or "").rstrip("/").rsplit("/", 1)[-1]


def match_model(want: str, served: list[str]) -> str | None:
    """The id the model server serves for `want` (an id it lists, or a name a person gave it), else None."""
    # 1) the server lists exactly this name: use it as it is
    if want in served:
        return want
    # 2) else: the served names whose short name (the part after the last "/") is the name we were given
    same = [s for s in served if model_label(s) == want]
    # 3) exactly one such name: that is the one meant; none or several: we cannot tell, so no answer
    if len(same) == 1:
        return same[0]
    return None


_SERVED: dict = {}                       # base_url -> (when read, the model ids it serves)
_SERVED_TTL_S = 600


def served_id(base_url: str, model: str, key: str = "") -> str:
    """What to send as `model`: the server's own id for the name kept in the settings (read from <base_url>/models,
    remembered 10 min); the name as given when the server does not list it."""
    now = _time.time()
    got = _SERVED.get(base_url)
    if not got or now - got[0] > _SERVED_TTL_S:
        try:
            req = urllib.request.Request(base_url.rstrip("/") + "/models", headers={"Authorization": f"Bearer {key or 'none'}"})
            with urllib.request.urlopen(req, timeout=5) as r:
                ids = [str(m.get("id")) for m in json.loads(r.read()).get("data") or [] if isinstance(m, dict) and m.get("id")]
            got = _SERVED[base_url] = (now, ids)
        except Exception:  # noqa: BLE001 — the call itself says what is wrong with the server
            return model
    return match_model(model, got[1]) or model


def llm(base_url: str, model: str, key: str, prompt: str, timeout: int = 90, *, system: str | None = None,
        tools: list | None = None, purpose: str = "") -> dict:
    """One chat completion -> {"content", "tool_calls", "usage", "timings"}. system=None -> this agent's constitution;
    system="" -> none. tools -> native function calling (the model answers with structured tool calls)."""
    import hashlib
    import sys as _sys
    from TossiANAF_core import prompts
    sysmsg = prompts.system_for() if system is None else system
    msgs = ([{"role": "system", "content": sysmsg}] if sysmsg else []) + [{"role": "user", "content": prompt}]
    payload: dict = {"model": served_id(base_url, model, key), "temperature": 0, "messages": msgs,
                     "max_tokens": LLM_MAX_TOKENS}
    if tools:
        payload["tools"], payload["tool_choice"] = tools, "auto"
    rec = {"ts": round(_time.time(), 3), "agent": os.getenv("AGENT_NAME", ""),
           "purpose": purpose or _sys._getframe(1).f_code.co_name, "corr": current_corr(), "model": model,
           "prompt_version": prompts.PROMPT_VERSION, "prompt_sha": hashlib.sha256(prompt.encode()).hexdigest()[:16],
           "prompt_chars": len(prompt) + len(sysmsg or ""), "prompt_tokens_est": prompts.tokens(prompt + (sysmsg or "")),
           "tools": [t.get("function", {}).get("name") for t in tools or []],
           "lane": llm_lane()}
    if not str(base_url or "").strip():      # no model chosen at all: said as that, at once (live 2026-11-14: "no free
        raise LLMUnavailable("no AI model is configured: choose one on the NMS AI model page")   # LLM slot within 90s")
    up, why_not = llm_available(base_url)
    if not up:                               # known down: fail at once — no slot, no network, no call-log line
        from TossiANAF_core import metrics
        metrics.inc("tossi_anaf_llm_requests_total", model=model, purpose=rec["purpose"], outcome="circuit-open")
        raise LLMUnavailable(why_not)
    t0 = _time.time()
    slots = _model_slot(base_url, timeout)
    if not slots.ok:
        rec.update(error=f"no free LLM slot: {slots.why}", queue_s=round(_time.time() - t0, 2))
        _llm_record(rec)
        raise TimeoutError(f"no free LLM slot within {timeout}s — {slots.why}")
    rec["queue_s"], rec["slot"] = round(_time.time() - t0, 2), slots.where
    t1 = _time.time()
    try:
        req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", json.dumps(payload).encode(),
                                     {"Content-Type": "application/json", "Authorization": f"Bearer {key or 'none'}"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            resp = json.loads(r.read())
        msg, finish = resp["choices"][0]["message"], resp["choices"][0].get("finish_reason")
        out = {"content": _answer_only(msg, finish), "tool_calls": msg.get("tool_calls") or [],
               "usage": resp.get("usage") or {}, "timings": resp.get("timings") or {}}
        if finish == "length":
            rec["truncated"] = True
        tm = out["timings"]
        prompts.calibrate(rec["prompt_chars"], out["usage"].get("prompt_tokens"))
        rec.update(latency_s=round(_time.time() - t1, 2), usage=out["usage"],
                   prefill_ms=tm.get("prompt_ms"), generate_ms=tm.get("predicted_ms"),
                   response=out["content"][:4000], tool_calls=out["tool_calls"][:3])
        _breaker_ok(base_url)
        return out
    except Exception as e:  # noqa: BLE001 — recorded, then raised to the caller as before
        rec.update(latency_s=round(_time.time() - t1, 2), error=f"{type(e).__name__}: {str(e)[:200]}")
        if _unreachable(e):
            _breaker_fail(base_url, f"{type(e).__name__}: {str(e)[:120]}")
        raise
    finally:
        slots.release()
        _llm_record(rec)
        _llm_metrics(rec)


def _llm_metrics(rec: dict) -> None:
    from TossiANAF_core import metrics
    m = rec.get("model") or ""
    metrics.inc("tossi_anaf_llm_requests_total", model=m, purpose=rec.get("purpose"),
                outcome="error" if rec.get("error") else "ok")
    u = rec.get("usage") or {}
    for kind in ("prompt", "completion"):
        if u.get(f"{kind}_tokens"):
            metrics.inc("tossi_anaf_llm_tokens_total", u[f"{kind}_tokens"], model=m, kind=kind)
    if rec.get("latency_s") is not None:
        metrics.observe("tossi_anaf_llm_latency_seconds", rec["latency_s"], model=m)
    metrics.observe("tossi_anaf_llm_queue_seconds", rec.get("queue_s") or 0.0, model=m)


def chat(base_url: str, model: str, key: str, prompt: str, timeout: int = 90, *, system: str | None = None,
         purpose: str = "") -> str:
    """One chat completion's text (callers that parse JSON from it)."""
    import sys as _sys
    return llm(base_url, model, key, prompt, timeout, system=system,
               purpose=purpose or _sys._getframe(1).f_code.co_name)["content"]


# Perception-only mode: every agent keeps perceiving, diagnosing and publishing facts, but NOTHING acts —
# no runbook, no LLM action, no delegation, no operator intent. Used while perception is being built so an
# unfinished action layer cannot change the network (2026-09-25: an LLM fallback deleted host routes).
ACTIONS_FROZEN = os.getenv("TOSSIANAF_FREEZE_ACTIONS", "off").lower() in ("on", "1", "true", "yes")
# an agent run beside the one it will replace (operator 2026-12-07: the RAN layers agent beside the CU and DU agents): it
# perceives and publishes its facts (the master merges equal facts by id) but hands the master no diagnosis, so no
# second incident opens; with TOSSIANAF_FREEZE_ACTIONS it changes nothing either
SHADOW = os.getenv("TOSSIANAF_SHADOW", "off").lower() in ("on", "1", "true", "yes")
# LLM repairs use TYPED actions only: a generic tool (kubectl / node / host / bessctl / patch-config) runs only
# when the command is read-only. 2026-09-24 an LLM with a root shell deleted the host's UPF routes when its
# proper fix was denied — generic writes are never an LLM repair again.
LLM_TYPED_ONLY = os.getenv("TOSSIANAF_LLM_TYPED_ONLY", "on").lower() in ("on", "1", "true", "yes")
# agents that EXECUTE repairs for roots any agent perceives (they hold the privileges); the others diagnose
EXECUTORS = {x.strip() for x in os.getenv("TOSSIANAF_EXECUTORS", "infra-agent").split(",") if x.strip()}
# agent-to-agent over A2A-T: the agent that PROVED a cause hands it to the executor (Task-T), instead of the
# executor re-diagnosing the others' roots from their published facts
A2AT_HANDOFF = os.getenv("TOSSIANAF_A2AT_HANDOFF", "on").lower() in ("on", "1", "true", "yes")
# ...except these fault ids: their ENGINEERED / operator-proven runbook may run while frozen (runbook only —
# never a learned runbook, the LLM fallback or a delegation). Comma-separated.
FREEZE_ALLOW = {x.strip() for x in os.getenv("TOSSIANAF_FREEZE_ALLOW", "").split(",") if x.strip()}

import contextlib as _ctx
import threading as _th

_frozen_scope = _th.local()


@_ctx.contextmanager
def frozen_allow():
    """While frozen, lets exactly the allow-listed runbook being run pass the tool-gateway (this thread only)."""
    _frozen_scope.on = True
    try:
        yield
    finally:
        _frozen_scope.on = False


def frozen_allowed() -> bool:
    return bool(getattr(_frozen_scope, "on", False))
