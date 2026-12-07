# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
"""
pull.py — every image of the choice on the SMO's server BEFORE the install scripts run, from Docker Hub, a few at a time.

Without it the cluster's kubelet asks Docker Hub for every image at once, and again for each one that failed: Docker Hub
answers a burst of anonymous requests from one internet address with 401/429 for a while, and the install scripts then
wait out 60 retries per missing image (Kafka missing: 10 min, then 10 more for its users). Here the server's own
containerd pulls them (crictl, no login: the images are public), one by one; Docker Hub's "slow down" (429, 401,
failed to authorize) and every network error (a TLS handshake timeout, a dropped connection, a 5xx) are waited out
(30 s, 1, 2, 4 min) and asked again; only an image that is not there stops at once. What still cannot be pulled
stops the deploy before anything is installed, with the reason. PARALLEL images are pulled at the same time
(TOSSI_PULL_PARALLEL on the server overrides it): a few connections fill a line one connection cannot, on a slow line and a
fast one alike; each image is still asked for once, so Docker Hub sees no more requests than before.

  script(refs)        the script for the server: one line per image ("<ref>: here" / "pulled" / "waiting" / "NOT PULLED")
  parse(out)          -> (pulled, here, failed: {ref: why})
"""
from __future__ import annotations

import re
import shlex

REF = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}/[a-z0-9][a-z0-9._-]{0,127}:[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
WAITS = "30 60 120 240"                  # s: Docker Hub's "slow down" waited out before each new try
TIMEOUT_S = 4 * 3600                     # the whole pull (~10 GB at ~1 MB/s is under 3 h)
PARALLEL = 3                             # images pulled at the same time


def script(refs: list[str], parallel: int | None = None) -> str:
    refs = [r for r in refs if REF.fullmatch(r)]
    total = len(refs)
    return f"""set -u
command -v crictl >/dev/null 2>&1 || {{ echo "@@NOCRICTL"; exit 0; }}
waits=${{TOSSI_PULL_WAITS:-{WAITS}}}
par=${{TOSSI_PULL_PARALLEL:-{parallel or PARALLEL}}}
one() {{
  local ref=$1 n=$2 t0 ok=0 out="" try=0 w why=""
  if crictl inspecti -q "docker.io/$ref" >/dev/null 2>&1; then echo "@@HERE $ref ($n of {total})"; return; fi
  t0=$(date +%s)
  for w in 0 $waits; do
    try=$((try+1))
    if [ "$try" -gt 1 ]; then echo "@@WAIT $ref: $why, asking again in $w s"; sleep "$w"; fi
    out=$(crictl pull "docker.io/$ref" 2>&1) && {{ ok=1; break; }}
    # the image is not there: asking again changes nothing. Anything else (a TLS handshake or DNS timeout, a dropped
    # connection, a 5xx, Docker Hub's "slow down") is the line or Docker Hub for a moment: waited out and asked again
    case "$out" in *"not found"*|*"manifest unknown"*|*"invalid reference"*) break;; esac
    case "$out" in *429*|*"Too Many Requests"*|*toomanyrequests*|*401*|*"failed to authorize"*) why="Docker Hub asked to slow down";;
      *) why="Docker Hub did not answer ($(printf '%s' "$out" | tail -1 | sed 's/.*: //' | tr -d '\\r' | cut -c1-60))";; esac
  done
  if [ "$ok" = 1 ]; then echo "@@PULLED $ref ($n of {total}, $(( $(date +%s) - t0 )) s)"
  else echo "@@FAILED $ref $(printf '%s' "$out" | tail -1 | tr -d '\\r' | cut -c1-220)"; fi
}}
n=0; running=0
for ref in {' '.join(shlex.quote(r) for r in refs)}; do
  n=$((n+1))
  one "$ref" "$n" &
  running=$((running+1))
  if [ "$running" -ge "$par" ]; then wait -n; running=$((running-1)); fi
done
wait
"""


def parse(out: str) -> tuple[list[str], list[str], dict[str, str]]:
    pulled, here, failed = [], [], {}
    for ln in (out or "").splitlines():
        p = ln.split(" ", 2)
        if len(p) < 2 or not REF.fullmatch(p[1]):
            continue
        if p[0] == "@@PULLED":
            pulled.append(p[1])
        elif p[0] == "@@HERE":
            here.append(p[1])
        elif p[0] == "@@FAILED":
            failed[p[1]] = p[2] if len(p) > 2 else ""
    return pulled, here, failed


def missing(why: str) -> bool:
    """The image is not on the hub: asking again changes nothing (any other failure is the line or the hub for a moment)."""
    return any(w in (why or "") for w in ("not found", "manifest unknown", "invalid reference", "NOT FOUND"))


def no_crictl(out: str) -> bool:
    return "@@NOCRICTL" in (out or "")
