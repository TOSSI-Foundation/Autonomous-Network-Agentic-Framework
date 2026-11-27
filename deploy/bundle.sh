#!/bin/sh
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
#
# The TossiANAF part of a TossiCore release bundle, written into the release folder's bundle/ (what ./tossi install reads):
#   tossi-deploy-agent.tar.gz           the deploy agent (its version and checksum written into release.yaml)
#   tossi-anaf-agents-<version>.tar       the agents' image
#   tossi-anaf-registry / tossi-anaf-orchestration images, when their sources are given (the A2A-T spine)
# Every image is named and tagged exactly as the release's release.yaml pins it (TossiANAF_agents, registry_center,
# orchestration_center).
#
#   deploy/bundle.sh <release folder>
#   REGISTRY_CENTER_SRC=... ORCHESTRATION_CENTER_SRC=... deploy/bundle.sh ../tossi-deploy
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
rel=${1:?usage: deploy/bundle.sh <release folder>}
out=$rel/bundle
mkdir -p "$out"

pinned() {	# the image release.yaml pins under this key
	img=$(sed -n "s|^ *$1: *\([^ #]*\).*|\1|p" "$rel/release.yaml" | head -1)
	[ -n "$img" ] || { echo "release.yaml pins no $1 image" >&2; exit 1; }
	echo "$img"
}

save() {	# image, source folder, Dockerfile
	file=$out/$(basename "${1%%:*}")-${1##*:}.tar
	docker build -q -t "$1" -f "$3" "$2"
	docker save -o "$file" "$1"
	echo "$1 -> $file"
}

# AGENT_OUT: where the deploy agent's package goes (default: the release's bundle). A release folder a running deploy agent
# serves installs from that file at once (selfupdate.py), so a build for later is written elsewhere and copied in at install
agent_tgz="${AGENT_OUT:-$out}/tossi-deploy-agent.tar.gz"
mkdir -p "$(dirname "$agent_tgz")"
tar czf "$agent_tgz" -C "$here/src" --exclude=__pycache__ deploy_agent
echo "deploy agent -> $agent_tgz"
# pinned in release.yaml (version = the agents' tag, its checksum): ./tossi install takes only this tarball
agents=$(pinned TossiANAF_agents)
if [ -f "$rel/tools/deploy_agent_source.py" ]; then
	python3 "$rel/tools/deploy_agent_source.py" pin "$rel/release.yaml" "${agents##*:}" "$agent_tgz"
else
	echo "$rel has no tools/deploy_agent_source.py (a release from before the pin): deploy agent not pinned"
fi

save "$(pinned TossiANAF_agents)" "$here" "$here/deploy/Dockerfile"

for spine in registry_center:${REGISTRY_CENTER_SRC:-} orchestration_center:${ORCHESTRATION_CENTER_SRC:-}; do
	key=${spine%%:*} src=${spine#*:}
	if [ -n "$src" ]; then save "$(pinned "$key")" "$src" "$src/Dockerfile"
	else
		# no source: the pinned image as this host has it, so an install never misses it (live 2026-11-26: renamed center
		# images that only Docker had stopped ./tossi install at Images)
		img=$(pinned "$key"); f="$out/$(basename "${img%%:*}")-${img##*:}.tar"
		if [ -f "$f" ]; then echo "$key: $f already in the bundle"
		elif docker image inspect "$img" >/dev/null 2>&1; then docker save -o "$f" "$img" && echo "$img -> $f"
		else echo "$key: no source given and no local $img (REGISTRY_CENTER_SRC / ORCHESTRATION_CENTER_SRC): the install pulls it"; fi
	fi
done
