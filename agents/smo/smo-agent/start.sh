#!/bin/bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
#
# Starts the TOSSI SMO deploy agent as a systemd service, the way TOSSI-DEPLOY installs it (as root, token required).
# It only STARTS the agent: nothing is deployed until a deploy is asked for (the NMS TOSSI SMO page, or POST /api/smo/deploy).
#
#   sudo ./start.sh            start it (or say it already runs)
#   sudo systemctl stop tossi-smo-deploy      stop it
#   journalctl -u tossi-smo-deploy -f         its log
#
# The token is made once: /etc/tossi/smo-deploy.env (root only) and, for the person who ran sudo, a copy in
# ~/.local/state/tossi-smo/token so they (or a script of theirs) can call the API.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run it with sudo: sudo $0" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
unit=tossi-smo-deploy
if systemctl is-active -q "$unit"; then echo "$unit is already running"; systemctl --no-pager -n 3 status "$unit" | head -8; exit 0; fi
command -v python3 >/dev/null || { echo "python3 is needed" >&2; exit 1; }
python3 -c "import yaml" 2>/dev/null || { echo "python3-yaml is needed: apt install python3-yaml" >&2; exit 1; }

install -d -m 700 /etc/tossi /var/lib/tossi/smo-agent
env=/etc/tossi/smo-deploy.env
if ! grep -q '^TOSSI_SMO_DEPLOY_TOKEN=' "$env" 2>/dev/null; then
  (umask 077; echo "TOSSI_SMO_DEPLOY_TOKEN=$(openssl rand -hex 32)" > "$env")
fi
if [ -n "${SUDO_USER:-}" ]; then
  home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
  runuser -u "$SUDO_USER" -- mkdir -p -m 700 "$home/.local/state/tossi-smo"   # as the user: install -d would leave the parent folders root's
  grep '^TOSSI_SMO_DEPLOY_TOKEN=' "$env" | cut -d= -f2- > "$home/.local/state/tossi-smo/token"
  chown "$SUDO_USER:$SUDO_USER" "$home/.local/state/tossi-smo/token"; chmod 600 "$home/.local/state/tossi-smo/token"
fi

systemd-run --unit="$unit" --collect --description="TOSSI SMO deploy agent" \
  -p Restart=on-failure -p RestartSec=5 -p WorkingDirectory="$here" -p EnvironmentFile="$env" \
  -E TOSSI_SMO_AGENT_ADDR=127.0.0.1:8097 -E TOSSI_SMO_VAR=/var/lib/tossi/smo-agent \
  -E TOSSI_SMO_DEP_DIR=/opt/tossi/smo-agent/it-dep -E HOME=/root -E PYTHONUNBUFFERED=1 \
  python3 -m smo_agent
sleep 2
systemctl --no-pager -n 5 status "$unit" | head -10
echo
echo "The agent answers on http://127.0.0.1:8097/api/smo (token: ${home:-/etc/tossi}/.local/state/tossi-smo/token)"
