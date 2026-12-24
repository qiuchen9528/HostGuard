#!/usr/bin/env bash
set -euo pipefail
umask 077
S="$(cd "$(dirname "$0")/../docker/secrets" && pwd)"
C="${ES_CONTAINER:-hostguard-elasticsearch-1}"
U="${HG_ES_APP_USER:-hostguard_app}"
[ -s "$S/es_app_password" ] || openssl rand -hex 24 > "$S/es_app_password"
chmod 644 "$S/es_app_password"
AP="$(cat "$S/elastic_password")"
PW="$(cat "$S/es_app_password")"
es() { docker exec -i "$C" curl -fsS -u "elastic:$AP" -H 'Content-Type: application/json' -X "$1" "http://localhost:9200$2" -d @- ; echo; }
es PUT /_security/role/hostguard_app <<'EOF'
{"cluster":["monitor","manage_ilm","manage_index_templates"],
 "indices":[{"names":["hostguard-events*",".ds-hostguard-events*"],
   "privileges":["create_doc","create_index","auto_configure","read","view_index_metadata","manage"]}]}
EOF
printf '{"password":"%s","roles":["hostguard_app"],"full_name":"HostGuard API"}' "$PW" | es PUT "/_security/user/$U"
