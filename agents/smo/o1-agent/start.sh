#!/bin/bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
#
# Starts the TOSSI O1 integration agent as a systemd service on the SMO server (as root, token required).
# It only STARTS the agent: no RAN is touched until a deploy is asked for (the NMS page, or POST /api/o1/rans/<name>/deploy).
#
#   sudo ./start.sh            start it (or say it already runs)
#   sudo systemctl stop tossi-o1-agent        stop it
#   journalctl -u tossi-o1-agent -f           its log
#
# Settings (a file /etc/tossi/o1-agent.env, root only, made on the first start; edit it, then restart):
#   TOSSI_O1_TOKEN          the agent's token (made)            TOSSI_O1_SDNC_PASSWORD   SDNC's password (the SMO's)
#   TOSSI_O1_VES_HOST       this server's address the RANs reach it by (the first non-loopback address, guessed)
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run it with sudo: sudo $0" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
unit=tossi-o1-agent
if systemctl is-active -q "$unit"; then echo "$unit is already running"; systemctl --no-pager -n 3 status "$unit" | head -8; exit 0; fi
command -v python3 >/dev/null || { echo "python3 is needed" >&2; exit 1; }
command -v kubectl >/dev/null || { echo "kubectl is needed" >&2; exit 1; }

install -d -m 700 /etc/tossi /var/lib/tossi/o1-agent
env=/etc/tossi/o1-agent.env
if ! grep -q '^TOSSI_O1_TOKEN=' "$env" 2>/dev/null; then
  (umask 077; echo "TOSSI_O1_TOKEN=$(openssl rand -hex 32)" >> "$env")
fi
grep -q '^TOSSI_O1_VES_HOST=' "$env" || echo "TOSSI_O1_VES_HOST=$(hostname -I | tr ' ' '\n' | grep -E '^192\.168\.|^10\.' | grep -v '^10\.244\.' | head -1)" >> "$env"
grep -q '^TOSSI_O1_SDNC_PASSWORD=' "$env" || echo "TOSSI_O1_SDNC_PASSWORD=" >> "$env"
if [ -n "${SUDO_USER:-}" ]; then
  home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
  runuser -u "$SUDO_USER" -- mkdir -p -m 700 "$home/.local/state/tossi-o1"   # as the user: install -d would leave the parent folders root's
  grep '^TOSSI_O1_TOKEN=' "$env" | cut -d= -f2- > "$home/.local/state/tossi-o1/token"
  chown "$SUDO_USER:$SUDO_USER" "$home/.local/state/tossi-o1/token"; chmod 600 "$home/.local/state/tossi-o1/token"
fi

systemd-run --unit="$unit" --collect --description="TOSSI O1 integration agent" \
  -p Restart=on-failure -p RestartSec=5 -p WorkingDirectory="$here" -p EnvironmentFile="$env" \
  -E TOSSI_O1_ADDR=127.0.0.1:8098 -E TOSSI_O1_VAR=/var/lib/tossi/o1-agent -E HOME=/root -E PYTHONUNBUFFERED=1 \
  python3 -m o1_agent
sleep 2
systemctl --no-pager -n 5 status "$unit" | head -10
echo
echo "The agent answers on http://127.0.0.1:8098/api/o1 (token: ${home:-/etc/tossi}/.local/state/tossi-o1/token)"
