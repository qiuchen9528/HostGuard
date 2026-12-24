#!/bin/sh
set -eu
umask 077
printf '%s:5432:%s:%s:%s\n' "$PGHOST" "$PGDATABASE" "$PGUSER" "$(cat /run/secrets/pg_password)" > /tmp/.pgpass
chmod 600 /tmp/.pgpass
while true; do
  f=/backups/hostguard-$(date -u +%Y%m%dT%H%M%SZ).dump
  if pg_dump -Fc -f "$f.tmp"; then mv "$f.tmp" "$f"; echo "backup ok $f"; else rm -f "$f.tmp"; echo "backup failed" >&2; fi
  find /backups -name 'hostguard-*.dump' -mtime +"${BACKUP_KEEP_DAYS:-14}" -delete
  sleep 86400
done
