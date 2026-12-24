#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "must run as root"; exit 1; }
systemctl disable --now hostguard-agent 2>/dev/null || true
rm -f /etc/systemd/system/hostguard-agent.service
systemctl daemon-reload
rm -f /opt/hostguard/bin/hostguard-agent
rm -f /etc/falco/rules.d/hostguard_*.yaml
if [ "${1:-}" = "--purge" ]; then
  rm -rf /etc/hostguard /var/lib/hostguard /var/log/hostguard
fi
echo "hostguard-agent removed (falco left untouched)"
