#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
# Render the chart with a site's values and let OCUDU itself check the CU and DU configs (`--dryrun`: parse +
# validate, no radio, no network) — OCUDU rejects unknown keys, so this catches a bad site file before any pod starts.
#   deploy/ocudu/validate.sh <image> -f site.yaml [-f more.yaml ...]
#   e.g. deploy/ocudu/validate.sh ocudu/ocudu:dev-a91a0f8e5 -f my-site.yaml
# Needs helm, python3 (PyYAML) and docker (or set RUNTIME=podman / nerdctl).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
image=${1:?usage: validate.sh <image> -f values.yaml ...}; shift
runtime=${RUNTIME:-docker}
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

helm template validate "$here/ocudu-split" "$@" > "$work/all.yaml"
python3 - "$work" <<'EOF'
import sys, yaml
work = sys.argv[1]
for doc in yaml.safe_load_all(open(f"{work}/all.yaml")):
    if doc and doc.get("kind") == "ConfigMap":
        for key, text in (doc.get("data") or {}).items():
            if key in ("cu.yml", "du.yml"):
                # the pod fills in its own IP at start; any valid address will do for a parse check
                open(f"{work}/{key}", "w").write(text.replace("__POD_IP__", "127.0.0.1"))
EOF

rc=0
for nf in cu:ocu du:odu; do
  file=${nf%%:*}.yml bin=${nf##*:}
  [ -f "$work/$file" ] || continue
  if "$runtime" run --rm -v "$work/$file:/$file:ro" --entrypoint "$bin" "$image" -c "/$file" --dryrun > "$work/$bin.out" 2>&1; then
    echo "OK    $bin  $file"
  else
    echo "FAIL  $bin  $file"; sed 's/^/      /' "$work/$bin.out"; rc=1
  fi
done
exit $rc
