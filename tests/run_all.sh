#!/bin/bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
# run_all.sh — every test file in its OWN process. The files set their environment (memory path, tokens, master
# lease) at import, which the agent modules read once: in a single pytest process the first file to import wins for
# all of them. Usage: tests/run_all.sh [pytest args]   (PYTHON=... to pick the interpreter)
cd "$(dirname "$0")/.." || exit 1
PY=${PYTHON:-python3}
fail=0; total_p=0; total_f=0
for f in tests/test_*.py; do
  # pytest's summary line, not the last line: a background thread may log after it (that hid two files' counts)
  out=$(PYTHONPATH=src $PY -m pytest "$f" -q -p no:cacheprovider -c /dev/null --rootdir=. "$@" 2>&1 \
        | grep -E "[0-9]+ (passed|failed|error)" | tail -1)
  p=$(echo "$out" | grep -oE "[0-9]+ passed" | grep -oE "[0-9]+"); q=$(echo "$out" | grep -oE "[0-9]+ (failed|error)" | grep -oE "[0-9]+")
  total_p=$((total_p + ${p:-0})); total_f=$((total_f + ${q:-0}))
  if [ -z "$out" ]; then fail=1; echo "FAIL $f: no pytest summary (crashed?)"
  elif [ -n "$q" ]; then fail=1; echo "FAIL $f: $out"
  else echo "ok   $f: $out"; fi
done
echo "TOTAL: $total_p passed, $total_f failed"
exit $fail
