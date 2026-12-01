#!/bin/bash
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0
#
# Starts the TOSSI SMO ops agent as a systemd service (as root, token required), next to the SMO deploy agent.
# It only STARTS the agent, at autonomy L1: it watches, investigates and proposes, and changes nothing. Raise it on the NMS
# page (L2: only what the operator approves; L3: a known fix also proceeds once its notice stood 10 minutes unanswered).
# The model:  TOSSI_OPS_LLM_URL=http://host:8084/v1 TOSSI_OPS_LLM_MODEL=<model>   (else the NMS AI model page, or set it on the page)
# ONAP logins: TOSSI_OPS_SMO_LOGINS=1 lets the agent read the ONAP API users' Secrets (ACM, SDNC, Policy API, PAP) for an
#              authenticated GET and for ACM changes. Off unless set.
#
#   sudo ./start.sh                     start it (or say it already runs)
#   sudo systemctl stop tossi-smo-ops   stop it       journalctl -u tossi-smo-ops -f   its log
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run it with sudo: sudo $0" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
unit=tossi-smo-ops
if systemctl is-active -q "$unit"; then echo "$unit is already running"; systemctl --no-pager -n 3 status "$unit" | head -8; exit 0; fi
command -v python3 >/dev/null || { echo "python3 is needed" >&2; exit 1; }
command -v kubectl >/dev/null || { echo "kubectl is needed" >&2; exit 1; }

install -d -m 700 /etc/tossi /var/lib/tossi/smo-ops-agent
env=/etc/tossi/smo-ops.env
if ! grep -q '^TOSSI_OPS_TOKEN=' "$env" 2>/dev/null; then
  (umask 077; echo "TOSSI_OPS_TOKEN=$(openssl rand -hex 32)" > "$env")
fi
if [ -n "${SUDO_USER:-}" ]; then
  home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
  runuser -u "$SUDO_USER" -- mkdir -p -m 700 "$home/.local/state/tossi-smo-ops"
  grep '^TOSSI_OPS_TOKEN=' "$env" | cut -d= -f2- > "$home/.local/state/tossi-smo-ops/token"
  chown "$SUDO_USER:$SUDO_USER" "$home/.local/state/tossi-smo-ops/token"; chmod 600 "$home/.local/state/tossi-smo-ops/token"
fi

systemd-run --unit="$unit" --collect --description="TOSSI SMO ops agent" \
  -p Restart=on-failure -p RestartSec=5 -p WorkingDirectory="$here" -p EnvironmentFile="$env" \
  -E TOSSI_OPS_ADDR=127.0.0.1:8101 -E TOSSI_OPS_VAR=/var/lib/tossi/smo-ops-agent -E TOSSI_SMO_VAR=/var/lib/tossi/smo-agent \
  -E TOSSI_OPS_AUTONOMY="${TOSSI_OPS_AUTONOMY:-L1}" ${TOSSI_AI_MODELS:+-E TOSSI_AI_MODELS="$TOSSI_AI_MODELS"} \
  ${TOSSI_OPS_LLM_URL:+-E TOSSI_OPS_LLM_URL="$TOSSI_OPS_LLM_URL"} ${TOSSI_OPS_LLM_MODEL:+-E TOSSI_OPS_LLM_MODEL="$TOSSI_OPS_LLM_MODEL"} \
  ${TOSSI_OPS_SMO_LOGINS:+-E TOSSI_OPS_SMO_LOGINS="$TOSSI_OPS_SMO_LOGINS"} \
  -E HOME=/root -E PYTHONUNBUFFERED=1 \
  python3 -m smo_ops_agent
sleep 2
systemctl --no-pager -n 5 status "$unit" | head -10
echo
echo "The agent answers on http://127.0.0.1:8101/api/smo-ops (token: ${home:-/etc/tossi}/.local/state/tossi-smo-ops/token)"
