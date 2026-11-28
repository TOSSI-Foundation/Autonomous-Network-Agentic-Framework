# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
nflog.py — read one TossiCore NF log line, in either shape an NF writes:

  TossiCore (NFs from 2026-11-04):
    2026-11-03 10:05:38.362  AMF    NGAP      INFO   handle NG Setup request  ran_addr=192.168.1.111:61517
    2026-11-03 13:42:03.410  UDM    UEAU      ERROR  [ConfirmAuth] context deadline exceeded  supi=imsi-1  (producer/x.go:124)
    2026-11-03 13:42:05.118  NRF    SBI       INFO   GET /nnrf-disc/v1/nf-instances  status=200 client=10.42.0.7 took=89µs
  the upstream zap JSON (NFs not yet updated):
    2026-11-03T10:05:38.362Z<TAB>INFO<TAB>ngap/handler.go:589<TAB>handle NG Setup request<TAB>{"component": "AMF", ...}
    ...<TAB>| 200 |       10.42.0.7 | GET     | /nnrf-disc/v1/nf-instances |

parse() gives both shapes the same form and sbi() reads a web (SBI) request line in both, so every agent reads old
and new NFs alike while a core is being updated. A `kubectl logs --timestamps` prefix in front is allowed.
"""
from __future__ import annotations

import json
import re
from typing import NamedTuple


class NfLine(NamedTuple):
    ts: str          # ISO 8601 UTC, "2026-11-03T10:05:38.362Z"
    level: str       # DEBUG INFO WARN ERROR PANIC FATAL (zap's DPANIC reads as PANIC)
    nf: str          # "AMF"; "" when the line does not say
    category: str    # "NGAP" as the line writes it; "" when it does not say
    caller: str      # "ngap/handler.go:589"; "" when the line has none (TossiCore names it from WARN up)
    msg: str
    fields: dict     # the line's key=value (TossiCore) or JSON (upstream zap) fields, component and category included
    shape: str       # "tossi" or "zap"


class SbiLine(NamedTuple):
    status: int
    method: str
    path: str        # with the query string when the NF logged one
    client: str      # the caller's IP address


_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")             # terminal colour codes (an NF with a tty)
_KUBE_TS = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z (?=\d{4}-\d\d-\d\d[ T])")
_TOSSI = re.compile(r"^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d\.\d{3})  (\S+)\s+(\S+)\s+(DEBUG|INFO |WARN |ERROR|PANIC|FATAL)  (.*)$")
_ZAP = re.compile(r"^(\S+)\t(DEBUG|INFO|WARN|ERROR|DPANIC|PANIC|FATAL)\t(\S+)\t([^\t]*?)\s*(?:\t(\{.*\}))?\s*$")
_CALLER = re.compile(r"  \(([^()\s]+:\d+)\)$")
_VALUE = r'(?:"(?:[^"\\]|\\.)*"|[^\s"]*)'
_PAIR = re.compile(r'([A-Za-z_][\w.-]*)=(' + _VALUE + r')')
_PAIRS = re.compile(r'[A-Za-z_][\w.-]*=' + _VALUE + r'(?: [A-Za-z_][\w.-]*=' + _VALUE + r')*')
_SBI_TOSSI = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (/\S*)  status=(\d{3}) client=([\w.:]+)")
_SBI_ZAP = re.compile(r"\|\s*(\d{3})\s*\|\s*([\d.:a-f]+)\s*\|\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s*\|\s*(\S+)\s*\|")


def parse(line: str) -> NfLine | None:
    """The parts of one NF log line in either shape; None for anything else (stack frames, banners, other tools)."""
    s = _KUBE_TS.sub("", _ANSI.sub("", line or "").rstrip("\r\n"), count=1)
    m = _TOSSI.match(s)
    if m:
        day, clock, nf, category, level, rest = m.groups()
        caller = ""
        c = _CALLER.search(rest)
        if c:
            caller, rest = c.group(1), rest[:c.start()]
        msg, fields = _split(rest)
        nf, category = ("" if nf == "-" else nf), ("" if category == "-" else category)
        return NfLine(f"{day}T{clock}Z", level.strip(), nf, category, caller, msg,
                      {"component": nf, "category": category, **fields}, "tossi")
    m = _ZAP.match(s)
    if m:
        ts, level, caller, msg, raw = m.groups()
        try:
            fields = json.loads(raw) if raw else {}
        except ValueError:
            fields = {}
        if not isinstance(fields, dict):
            fields = {}
        return NfLine(ts, "PANIC" if level == "DPANIC" else level, str(fields.get("component", "")),
                      str(fields.get("category", "")), caller, msg, fields, "zap")
    return None


def _split(rest: str) -> tuple[str, dict]:
    """A TossiCore line's message and its key=value fields: the fields follow the message's last double space."""
    i = rest.rfind("  ")
    if i < 0 or not _PAIRS.fullmatch(rest[i + 2:]):
        return rest, {}
    return rest[:i], {k: _unquote(v) for k, v in _PAIR.findall(rest[i + 2:])}


def _unquote(v: str):
    if v.startswith('"'):
        try:
            return json.loads(v)
        except ValueError:
            return v[1:-1]
    return v


def sbi(line: str) -> SbiLine | None:
    """A web (SBI) request line in either shape: its status, method, path and the caller's IP."""
    line = _ANSI.sub("", line or "")
    m = _SBI_TOSSI.search(line)
    if m:
        return SbiLine(int(m.group(3)), m.group(1), m.group(2), m.group(4))
    m = _SBI_ZAP.search(line)
    if m:
        return SbiLine(int(m.group(1)), m.group(3), m.group(4), m.group(2))
    return None


def is_error(line: str) -> bool:
    """True for an NF line at ERROR, PANIC or FATAL level, in either shape."""
    p = parse(line)
    return bool(p) and p.level in ("ERROR", "PANIC", "FATAL")
