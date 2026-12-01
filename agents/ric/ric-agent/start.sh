#!/bin/bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
#
# Starts the TOSSI Near-RT RIC deploy agent as a systemd service, the way TOSSI-DEPLOY installs the other agents (as root, token required).
# It only STARTS the agent: nothing is deployed until a deploy is asked for (the NMS, or POST /api/ric/deploy).
#
#   sudo ./start.sh            start it (or say it already runs)
#   sudo systemctl stop tossi-ric-deploy      stop it
#   journalctl -u tossi-ric-deploy -f         its log
#
# The token is made once: /etc/tossi/ric-deploy.env (root only) and, for the person who ran sudo, a copy in
# ~/.local/state/tossi-ric/token so they (or a script of theirs) can call the API.
# The servers: TOSSI_RIC_MASTER_URL / TOSSI_RIC_MASTER_TOKEN in /etc/tossi/ric-deploy.env (the TossiANAF master), else
# /var/lib/tossi/ric-agent/servers.json. This server's cluster is found the same way as another's (KUBECONFIG, else /root/.kube/config,
# /etc/kubernetes/admin.conf, RKE2, K3s).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run it with sudo: sudo $0" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
unit=tossi-ric-deploy
if systemctl is-active -q "$unit"; then echo "$unit is already running"; systemctl --no-pager -n 3 status "$unit" | head -8; exit 0; fi
command -v python3 >/dev/null || { echo "python3 is needed" >&2; exit 1; }
python3 -c "import yaml" 2>/dev/null || { echo "python3-yaml is needed: apt install python3-yaml" >&2; exit 1; }

install -d -m 700 /etc/tossi /var/lib/tossi/ric-agent
env=/etc/tossi/ric-deploy.env
if ! grep -q '^TOSSI_RIC_DEPLOY_TOKEN=' "$env" 2>/dev/null; then
  (umask 077; echo "TOSSI_RIC_DEPLOY_TOKEN=$(openssl rand -hex 32)" > "$env")
fi
if [ -n "${SUDO_USER:-}" ]; then
  home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
  runuser -u "$SUDO_USER" -- mkdir -p -m 700 "$home/.local/state/tossi-ric"
  grep '^TOSSI_RIC_DEPLOY_TOKEN=' "$env" | cut -d= -f2- > "$home/.local/state/tossi-ric/token"
  chown "$SUDO_USER:$SUDO_USER" "$home/.local/state/tossi-ric/token"; chmod 600 "$home/.local/state/tossi-ric/token"
fi

systemd-run --unit="$unit" --collect --description="TOSSI Near-RT RIC deploy agent" \
  -p Restart=on-failure -p RestartSec=5 -p WorkingDirectory="$here" -p EnvironmentFile="$env" \
  -E TOSSI_RIC_AGENT_ADDR=127.0.0.1:8102 -E TOSSI_RIC_VAR=/var/lib/tossi/ric-agent \
  -E TOSSI_RIC_DEP_DIR=/opt/tossi/ric-agent/ric-dep -E TOSSI_RIC_SSH_DIR=/var/lib/tossi-anaf/ssh -E HOME=/root -E PYTHONUNBUFFERED=1 \
  python3 -m ric_agent
sleep 2
systemctl --no-pager -n 5 status "$unit" | head -10
echo
echo "The agent answers on http://127.0.0.1:8102/api/ric (token: ${home:-/etc/tossi}/.local/state/tossi-ric/token)"
