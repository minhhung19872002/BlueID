#!/bin/sh
# Backup of the BlueID database (docs/03): pg_dump custom format from the postgres container, plus a SHA-256 file.
# The master key (BID_MASTER_KEY) is NOT in the dump and must be kept separately: without it signing keys, TOTP secrets,
# federation secrets and the cookie key ring cannot be read (docs/03 "Mất khoá chủ").
# Usage: scripts/ops/backup.sh <postgres-container> <db-user> <db-name> <out-dir>
#   e.g. scripts/ops/backup.sh blueid-postgres-1 blueid blueid /srv/backups
# The time is noted in the database (its comment), so that operators see in the portal when backups stop (docs/00 D153).
set -eu
container=$1; user=$2; db=$3; out=$4
mkdir -p "$out"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
file="$out/blueid-$(date -u +%Y%m%dT%H%M%SZ).dump"
MSYS_NO_PATHCONV=1 docker exec "$container" pg_dump -U "$user" -d "$db" -Fc --no-owner --no-privileges > "$file.partial"
# A dump that pg_restore cannot list is not a backup; until then it keeps the name .partial.
MSYS_NO_PATHCONV=1 docker exec -i "$container" pg_restore --list < "$file.partial" > /dev/null
mv "$file.partial" "$file"
(cd "$out" && sha256sum "$(basename "$file")" > "$(basename "$file").sha256")
# The backup is good even when the note fails; say so and go on.
MSYS_NO_PATHCONV=1 docker exec "$container" psql -U "$user" -d "$db" -q -v ON_ERROR_STOP=1 -c \
  "DO \$\$ BEGIN EXECUTE format('COMMENT ON DATABASE %I IS %L', current_database(), 'blueid-backup $started'); END \$\$" >&2 ||
  echo "backup is good, but its time could not be noted in $db" >&2
echo "$file"
