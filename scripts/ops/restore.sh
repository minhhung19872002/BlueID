#!/bin/sh
# Restore a BlueID backup into a NEW, empty database (docs/03): never over the live one. Checks the SHA-256 first.
# Then point BlueID at it (BID_DB_NAME) with the SAME master key the backup was taken with, and start web first.
# Usage: scripts/ops/restore.sh <postgres-container> <db-user> <new-db-name> <dump-file>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
container=$1; user=$2; db=$3; file=$4
(cd "$(dirname "$file")" && sha256sum -c "$(basename "$file").sha256")
MSYS_NO_PATHCONV=1 docker exec "$container" psql -U "$user" -d postgres -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"$db\""
MSYS_NO_PATHCONV=1 docker exec "$container" psql -U "$user" -d "$db" -v ON_ERROR_STOP=1 -c "CREATE EXTENSION IF NOT EXISTS citext"
MSYS_NO_PATHCONV=1 docker exec -i "$container" pg_restore -U "$user" -d "$db" --no-owner --no-privileges --exit-on-error < "$file"
# Numbers of events and changes jump past those products saw after the backup (BUG-181).
MSYS_NO_PATHCONV=1 docker exec -i "$container" psql -U "$user" -d "$db" -q -v ON_ERROR_STOP=1 -1 < "$here/after-restore.sql"
echo "restored into $db"
