# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""Is the gNB running and serving metrics? Asked of the gNB itself, over its remote-control WebSocket (RFC 6455, no library).

This is the ground truth for "the RAN is running": it holds however the gNB was started (a helm pod, a container, a plain
binary), and it is the interface the O1 adapter works through.
"""
from __future__ import annotations

import base64
import json
import os
import socket
import struct
import time


def _frame(payload: bytes) -> bytes:
    """One masked text frame (a client must mask)."""
    key = os.urandom(4)
    n = len(payload)
    head = b"\x81" + (bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n))
    return head + key + bytes(b ^ key[i % 4] for i, b in enumerate(payload))


def _read(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("the gNB closed the connection")
        buf += chunk
    return buf


def _read_frame(sock: socket.socket) -> tuple[int, bytes]:
    b1, b2 = _read(sock, 2)
    n = b2 & 0x7F
    if n == 126:
        n = struct.unpack(">H", _read(sock, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", _read(sock, 8))[0]
    if b2 & 0x80:
        key = _read(sock, 4)
        data = _read(sock, n)
        data = bytes(b ^ key[i % 4] for i, b in enumerate(data))
    else:
        data = _read(sock, n)
    return b1 & 0x0F, data


def probe(host: str, port: int, timeout: float = 8.0) -> dict:
    """-> {ok, stage, reason, keys, first_frame_s}. stage: where it stopped: connect | handshake | subscribe | metrics | ok."""
    t0 = time.time()
    try:
        sock = socket.create_connection((host, port), timeout=min(timeout, 5))
    except OSError as e:
        kind = "refused" if isinstance(e, ConnectionRefusedError) else "timeout" if isinstance(e, (socket.timeout, TimeoutError)) else "unreachable"
        return {"ok": False, "stage": "connect", "reason": f"{kind}: {e}"}
    try:
        sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        sock.sendall((f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head and len(head) < 8192:
            chunk = sock.recv(1024)
            if not chunk:
                break
            head += chunk
        status = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
        if " 101 " not in status + " ":
            return {"ok": False, "stage": "handshake", "reason": f"not a WebSocket server: {status[:80] or 'no answer'}"}
        sock.sendall(_frame(json.dumps({"cmd": "metrics_subscribe"}).encode()))
        seen_ack = False
        end = t0 + timeout
        while time.time() < end:
            sock.settimeout(max(0.2, end - time.time()))
            try:
                op, data = _read_frame(sock)
            except socket.timeout:
                break
            if op == 9:      # ping: the gNB wants a pong, or it closes
                sock.sendall(b"\x8a\x80" + os.urandom(4))
                continue
            if op != 1:
                continue
            try:
                msg = json.loads(data)
            except ValueError:
                continue
            if "cmd" in msg and len(msg) <= 2:
                seen_ack = True
                continue
            keys = sorted(k for k in msg if k != "timestamp")
            return {"ok": True, "stage": "ok", "reason": "", "keys": keys, "first_frame_s": round(time.time() - t0, 1)}
        return {"ok": False, "stage": "metrics" if seen_ack else "subscribe",
                "reason": "the gNB answered but sent no metrics" if seen_ack else "the gNB did not answer the subscription"}
    except (OSError, ConnectionError) as e:
        return {"ok": False, "stage": "handshake", "reason": f"{type(e).__name__}: {e}"}
    finally:
        sock.close()
