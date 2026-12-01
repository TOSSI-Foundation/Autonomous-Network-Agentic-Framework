#!/bin/bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
# one case, N times, detached: .one.sh <case> <n> <label>
cd "$(dirname "$0")/../../.."
echo $$ > tests/bench/results/.one.pid
for i in $(seq 1 "$2"); do
  PYTHONPATH=src timeout 1500 python3 -u tests/bench/run_bench.py --model primary --case "$1" 2>&1 \
    | grep --line-buffered "primary \|    ->\|falsification (" | sed -u "s/\x1b\[[0-9;]*m//g" | sed -u "s/^/run $i: /"
done > "tests/bench/results/$3.log"
rm -f tests/bench/results/.one.pid
