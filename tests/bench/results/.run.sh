#!/bin/bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
# runs the benchmark detached; its PID is in .bench.pid, the filtered log and JSON beside it
cd "$(dirname "$0")/../../.."
echo $$ > tests/bench/results/.bench.pid
PYTHONPATH=src timeout 9000 python3 -u tests/bench/run_bench.py --model primary --jobs ${JOBS:-1} --json "tests/bench/results/$1.json" 2>&1 \
  | grep --line-buffered "primary \|    ->\|falsification (\|summary\|accuracy\|proven_rate\|false_proof\|errors\|ERROR" \
  | sed -u "s/\x1b\[[0-9;]*m//g" > "tests/bench/results/$1.log"
rm -f tests/bench/results/.bench.pid
