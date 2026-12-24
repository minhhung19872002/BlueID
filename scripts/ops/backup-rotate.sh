#!/bin/sh
# Scheduled backup of the BlueID database (docs/03): one checked dump now (backup.sh), then pruning. Kept: every dump of the last 48 hours,
# the newest of each day for 35 days, the newest of each month for 12 months. Nothing is pruned unless the new dump is good, and only files named
# blueid-<time>.dump in that directory are ever touched. BID_BACKUP_HOURS / _DAYS / _MONTHS change the numbers;
# BID_BACKUP_NOW (epoch seconds) is for the check, backup-rotate-check.sh.
# Usage (cron, every hour): scripts/ops/backup-rotate.sh <postgres-container> <db-user> <db-name> <out-dir>
set -eu
umask 077
here=$(cd "$(dirname "$0")" && pwd)
out=$4
mkdir -p "$out"

# One run at a time: a lock left by a run that was killed is taken over after two hours.
lock="$out/.backup.lock"
find "$out" -maxdepth 1 -name .backup.lock -mmin +120 -exec rmdir {} \;
mkdir "$lock" 2>/dev/null || { echo "another backup is running" >&2; exit 1; }
trap 'rmdir "$lock"' EXIT

file=$(sh "$here/backup.sh" "$1" "$2" "$3" "$out")
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) wrote $file ($(wc -c < "$file") bytes)"

find "$out" -maxdepth 1 -type f -name 'blueid-*.dump.partial' -mmin +1440 -exec rm -f {} \;

now=${BID_BACKUP_NOW:-$(date -u +%s)}
recent=$(date -u -d "@$((now - ${BID_BACKUP_HOURS:-48} * 3600))" +%Y%m%d%H%M%S)
daily=$(date -u -d "@$((now - ${BID_BACKUP_DAYS:-35} * 86400))" +%Y%m%d%H%M%S)
monthly=$(date -u -d "@$((now - ${BID_BACKUP_MONTHS:-12} * 31 * 86400))" +%Y%m%d%H%M%S)

# Newest first; the first of a day or month is the one to keep.
find "$out" -maxdepth 1 -type f -name 'blueid-????????T??????Z.dump' | sort -r | awk -v recent="$recent" -v daily="$daily" -v monthly="$monthly" '
{
    stamp = $0; sub(/.*blueid-/, "", stamp); sub(/Z\.dump$/, "", stamp); sub(/T/, "", stamp)
    day = substr(stamp, 1, 8); month = substr(stamp, 1, 6)
    keep = (stamp >= recent) || (stamp >= daily && !(day in days)) || (stamp >= monthly && !(month in months))
    days[day] = 1; months[month] = 1
    if (!keep) print
}' | while IFS= read -r old; do
    rm -f -- "$old" "$old.sha256"
    echo "pruned $(basename "$old")"
done
