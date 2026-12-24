#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SERVER="${1:-https://hostguard.example.com:8443}"
VER="${HG_VERSION:-$(date +%Y%m%d)}"
cd "$ROOT"
make agent
OUT="$ROOT/dist"; STAGE="$(mktemp -d "$ROOT/.build.XXXXXX")"; P="$STAGE/hg-agent"
mkdir -p "$P" "$OUT"
cp agent/packaging/install.sh agent/packaging/uninstall.sh agent/packaging/agent.yaml.example agent/packaging/hostguard-agent.service "$P/"
cp bin/hostguard-agent-amd64 bin/hostguard-agent-arm64 "$P/"
cp deploy/docker/secrets/agent_tls.crt "$P/ca.crt"
printf '%s\n' "$SERVER" > "$P/server.url"
chmod 0755 "$P"/*.sh "$P"/hostguard-agent-*
(cd "$P" && sha256sum hostguard-agent-* ca.crt install.sh > SHA256SUMS)
tar czf "$OUT/hg-agent-$VER.tar.gz" -C "$STAGE" hg-agent
ln -sf "hg-agent-$VER.tar.gz" "$OUT/hg-agent.tar.gz"
rm -rf "$STAGE"
echo "$OUT/hg-agent-$VER.tar.gz (server: $SERVER)"
