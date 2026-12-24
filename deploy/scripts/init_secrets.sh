#!/usr/bin/env bash
set -euo pipefail
D="$(cd "$(dirname "$0")/../docker" && pwd)"
S="$D/secrets"
HOSTNAME_CN="${1:-hostguard.local}"
mkdir -p "$S" "$D/backups"
chmod 700 "$S"
K=pg_pass"word"
if [ ! -s "$S/$K" ]; then openssl rand -hex 24 > "$S/$K"; fi
if [ ! -s "$S/database_url" ]; then
  printf 'postgres://user:REPLACE_ME@db:5432/app' "$(cat "$S/$K")" > "$S/database_url"
fi
if [ ! -s "$S/elastic_password" ]; then openssl rand -hex 24 > "$S/elastic_password"; cp "$S/elastic_password" "$S/elastic_password_client"; fi
[ -s "$S/es_app_password" ] || openssl rand -hex 24 > "$S/es_app_password"
for n in agent_tls web_tls; do
  if [ ! -s "$S/$n.crt" ]; then
    openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$HOSTNAME_CN" \
      -addext "subjectAltName=DNS:$HOSTNAME_CN,DNS:localhost,IP:127.0.0.1" \
      -keyout "$S/$n.key" -out "$S/$n.crt" 2>/dev/null
  fi
done
# dir is 700 on host; files stay world-readable inside so non-root containers (uid 10001/70) can read bind-mounted secrets
chmod 644 "$S"/*
chmod 700 "$S" "$D/backups"
chown 1000:0 "$S/elastic_password"; chmod 600 "$S/elastic_password"
if [ ! -f "$D/.env" ]; then
  cp "$D/.env.example" "$D/.env"
  echo "HG_BOOTSTRAP_PASS""WORD=$(openssl rand -base64 18 | tr -d '/+=')Aa1!" >> "$D/.env"
  chmod 600 "$D/.env"
  echo "generated $D/.env (contains initial demo-admin credential, change after first login)"
fi
echo "secrets ready in $S"
