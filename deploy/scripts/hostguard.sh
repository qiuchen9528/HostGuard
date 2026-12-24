#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_DIR="$ROOT/deploy/docker"
COMPOSE=(docker compose -f "$COMPOSE_DIR/docker-compose.yml" --project-directory "$COMPOSE_DIR")
HOST_UNITS=(falco-modern-bpf hostguard-agent)

SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

log() { printf '\033[1;34m[hostguard]\033[0m %s\n' "$*"; }

unit_exists() { systemctl list-unit-files "$1.service" --no-legend 2>/dev/null | grep -q "$1"; }

host_units() {
  local action=$1
  for u in "${HOST_UNITS[@]}"; do
    if unit_exists "$u"; then
      log "$action $u"
      $SUDO systemctl "$action" "$u" || log "WARN: $action $u failed"
    fi
  done
}

wait_api() {
  log "waiting for services to become healthy..."
  for _ in $(seq 1 60); do
    if ! "${COMPOSE[@]}" ps --format '{{.Health}}' 2>/dev/null | grep -qE 'starting|unhealthy'; then
      return 0
    fi
    sleep 3
  done
  log "WARN: some services are not healthy yet"
}

start() {
  log "starting server stack"
  "${COMPOSE[@]}" up -d ${BUILD:+--build}
  wait_api
  host_units start
  status
}

stop() {
  host_units stop
  log "stopping server stack"
  "${COMPOSE[@]}" stop
}

restart() {
  stop
  start
}

status() {
  "${COMPOSE[@]}" ps
  for u in "${HOST_UNITS[@]}"; do
    unit_exists "$u" && printf '%-20s %s\n' "$u" "$(systemctl is-active "$u" || true)"
  done
}

usage() {
  cat <<EOF
Usage: $0 {start|stop|restart|status|logs [service]} [--build]
  start    start containers, then falco + hostguard-agent
  stop     stop falco + hostguard-agent, then containers (data kept)
  restart  stop then start
  status   show status
  logs     follow container logs
  --build  rebuild images on start/restart
EOF
}

cmd=${1:-}
shift || true
for a in "$@"; do [ "$a" = "--build" ] && BUILD=1; done
set -- "${@/--build/}"

case "$cmd" in
  start) start ;;
  stop) stop ;;
  restart) restart ;;
  status) status ;;
  logs) "${COMPOSE[@]}" logs -f --tail=200 $@ ;;
  *) usage; exit 1 ;;
esac
