#!/bin/sh
# Backup of the BlueID database (docs/03): pg_dump custom format from the postgres container, plus a SHA-256 file.
# The master key (BID_MASTER_KEY) is NOT in the dump and must be kept separately: without it signing keys, TOTP secrets,
# federation secrets and the cookie key ring cannot be read (docs/03 "Mất khoá chủ").
# Usage: scripts/ops/backup.sh <postgres-container> <db-user> <db-name> <out-dir>
#   e.g. scripts/ops/backup.sh blueid-postgres-1 blueid blueid /srv/backups
set -eu
container=$1; user=$2; db=$3; out=$4
mkdir -p "$out"
file="$out/blueid-$(date -u +%Y%m%dT%H%M%SZ).dump"
MSYS_NO_PATHCONV=1 docker exec "$container" pg_dump -U "$user" -d "$db" -Fc --no-owner --no-privileges > "$file.partial"
# A dump that pg_restore cannot list is not a backup; until then it keeps the name .partial.
MSYS_NO_PATHCONV=1 docker exec -i "$container" pg_restore --list < "$file.partial" > /dev/null
mv "$file.partial" "$file"
(cd "$out" && sha256sum "$(basename "$file")" > "$(basename "$file").sha256")
echo "$file"
