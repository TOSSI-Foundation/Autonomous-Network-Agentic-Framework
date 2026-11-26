# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
metrics.py — the agent's own metrics in Prometheus text format (GET /metrics): what it spends on the LLM, what it
changes and what the gates decide, how its investigations end, what it hands off, rolls back and perceives. In-process
and dependency-free; a counter lives as long as the process (Prometheus handles the resets).
"""
from __future__ import annotations

import os
import threading
import time

_LOCK = threading.Lock()
_VALUES: dict[tuple[str, tuple], float] = {}          # (name, sorted label items) -> value
_GAUGES: set[str] = set()
_HELP = {
    "tossi_anaf_llm_requests_total": ("counter", "LLM calls by model, purpose and outcome"),
    "tossi_anaf_llm_tokens_total": ("counter", "LLM tokens by model and kind (prompt/completion)"),
    "tossi_anaf_llm_latency_seconds": ("summary", "LLM call latency (after the slot was granted)"),
    "tossi_anaf_llm_queue_seconds": ("summary", "time waiting for a free LLM slot"),
    "tossi_anaf_actions_total": ("counter", "tool calls by tool, kind (read/change) and outcome"),
    "tossi_anaf_rollbacks_total": ("counter", "rollbacks of harmful changes by outcome"),
    "tossi_anaf_investigations_total": ("counter", "finished investigations by status and model role"),
    "tossi_anaf_investigation_seconds": ("summary", "investigation duration"),
    "tossi_anaf_handoffs_total": ("counter", "proven diagnoses handed to an executor, by route and result"),
    "tossi_anaf_facts": ("gauge", "facts of the last perception cycle by status"),
    "tossi_anaf_repairs_driven_total": ("counter", "incident repairs the master drove, by executor and result"),
    "tossi_anaf_agent_start_time_seconds": ("gauge", "when this agent process started"),
}
_COLLECTORS: list = []                                 # fn() -> [(name, labels, value)] computed at scrape time


def _key(name: str, labels: dict) -> tuple[str, tuple]:
    return name, tuple(sorted((k, str(v)) for k, v in labels.items() if v is not None))


def inc(name: str, value: float = 1.0, **labels) -> None:
    with _LOCK:
        k = _key(name, labels)
        _VALUES[k] = _VALUES.get(k, 0.0) + float(value)


def observe(name: str, value: float, **labels) -> None:
    """A summary: <name>_sum and <name>_count."""
    inc(name + "_sum", value, **labels)
    inc(name + "_count", 1, **labels)


def gauge(name: str, value: float, **labels) -> None:
    with _LOCK:
        _GAUGES.add(name)
        _VALUES[_key(name, labels)] = float(value)


def set_gauges(name: str, rows: list[tuple[dict, float]]) -> None:
    """Replace every series of a gauge at once (so a status that disappeared does not linger)."""
    with _LOCK:
        _GAUGES.add(name)
        for k in [k for k in _VALUES if k[0] == name]:
            del _VALUES[k]
        for labels, v in rows:
            _VALUES[_key(name, labels)] = float(v)


def collector(fn) -> None:
    """Register fn() -> [(name, labels, value)], evaluated at every scrape (state kept elsewhere, e.g. incidents)."""
    _COLLECTORS.append(fn)


def _esc(v: str) -> str:
    return v.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _line(name: str, labels, value: float) -> str:
    lab = ",".join(f'{k}="{_esc(str(v))}"' for k, v in (labels.items() if isinstance(labels, dict) else labels))
    return f"{name}{{{lab}}} {value:g}" if lab else f"{name} {value:g}"


def render() -> str:
    agent = os.getenv("AGENT_NAME", "agent")
    with _LOCK:
        items = sorted(_VALUES.items())
    extra = []
    for fn in list(_COLLECTORS):
        try:
            extra.extend(fn())
        except Exception:  # noqa: BLE001 — a broken collector must not break the scrape
            pass
    out, seen = [], set()
    for (name, labels), v in items + [((n, tuple(sorted((k, str(x)) for k, x in lab.items()))), val)
                                      for n, lab, val in extra]:
        base = name[:-4] if name.endswith("_sum") else name[:-6] if name.endswith("_count") else name
        if base not in seen:
            seen.add(base)
            kind, text = _HELP.get(base, ("gauge" if base in _GAUGES else "untyped", base))
            out += [f"# HELP {base} {text}", f"# TYPE {base} {kind}"]
        out.append(_line(name, (("agent", agent),) + tuple(labels), v))
    return "\n".join(out) + "\n"


gauge("tossi_anaf_agent_start_time_seconds", time.time())
