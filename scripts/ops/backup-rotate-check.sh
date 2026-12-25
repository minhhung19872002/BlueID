#!/bin/sh
# Check of backup-rotate.sh against a running BlueID database: 400 days of made-up hourly dumps are pruned to the documented set, a failed dump
# prunes nothing, a second run at the same time is refused, other files stay. The database is read; only the note of
# the last backup changes.
# Usage: scripts/ops/backup-rotate-check.sh <postgres-container> <db-user> <db-name>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
fail=0
check() { if [ "$1" = "$2" ]; then echo "ok   $3 ($1)"; else echo "FAIL $3: $1, expected $2"; fail=1; fi; }

now=$(date -u +%s)
# Every hour for three days, then every twelve hours for 400 days.
awk -v now="$now" 'BEGIN { for (h = 1; h <= 72; h++) print now - h * 3600; for (h = 84; h <= 9600; h += 12) print now - h * 3600 }' |
    while read -r t; do echo "@$t"; done > "$dir/times"
mkdir "$dir/out"
date -u -f "$dir/times" +%Y%m%dT%H%M%SZ | while read -r s; do : > "$dir/out/blueid-$s.dump"; : > "$dir/out/blueid-$s.dump.sha256"; done
: > "$dir/out/keep-me.txt"; mkdir "$dir/out/upgrade-1"
before=$(find "$dir/out" -name '*.dump' | wc -l | tr -d ' ')

if sh "$here/backup-rotate.sh" "$1" "$2" no_such_database "$dir/out" > /dev/null 2>&1; then r=accepted; else r=refused; fi
check "$r" refused "a dump that fails ends with an error"
check "$(find "$dir/out" -name '*.dump' | wc -l | tr -d ' ')" "$before" "and prunes nothing"

# A docker that loses the end of a dump and reports success (BUG-210): once, then always.
mkdir "$dir/bin" "$dir/cut"
cat > "$dir/bin/docker" <<SHIM
#!/bin/sh
case " \$* " in *" pg_dump "*) [ -e "$dir/whole" ] || { [ -e "$dir/always" ] || : > "$dir/whole"; "$(command -v docker)" "\$@" | head -c -1000; exit; } ;; esac
exec "$(command -v docker)" "\$@"
SHIM
chmod +x "$dir/bin/docker"
if PATH="$dir/bin:$PATH" sh "$here/backup.sh" "$1" "$2" "$3" "$dir/cut" > "$dir/log" 2> "$dir/err"; then r=accepted; else r=refused; fi
check "$r, $(grep -c 'trying again' "$dir/err")" "accepted, 1" "a dump cut short once is taken again"
rm -rf "$dir/whole" "$dir/cut"; : > "$dir/always"
if PATH="$dir/bin:$PATH" sh "$here/backup.sh" "$1" "$2" "$3" "$dir/cut" > /dev/null 2>&1; then r=accepted; else r=refused; fi
check "$r, $(find "$dir/cut" -name '*.dump' | wc -l | tr -d ' ')" "refused, 0" "one that is always cut short is no backup"

mkdir "$dir/out/.backup.lock"
if sh "$here/backup-rotate.sh" "$1" "$2" "$3" "$dir/out" > /dev/null 2>&1; then r=accepted; else r=refused; fi
check "$r" refused "a second run at the same time"
rmdir "$dir/out/.backup.lock"

BID_BACKUP_NOW=$now sh "$here/backup-rotate.sh" "$1" "$2" "$3" "$dir/out" > "$dir/log"
head -1 "$dir/log"
stamps() { find "$dir/out" -name 'blueid-*.dump' | sed 's/.*blueid-//; s/T/ /; s/Z.dump//' | sort -r; }
recent=$(date -u -d "@$((now - 48 * 3600))" +'%Y%m%d %H%M%S')
check "$(stamps | awk -v r="$recent" '$0 >= r' | wc -l | tr -d ' ')" 49 "the last 48 hours are whole, with the new dump"
check "$(stamps | awk -v r="$recent" '$0 < r { print $1 }' | sort | uniq -d | wc -l | tr -d ' ')" 0 "older days keep one dump"
days=$(stamps | cut -d' ' -f1 | sort -u | wc -l | tr -d ' ')
[ "$days" -ge 44 ] && [ "$days" -le 48 ] && r=yes || r="no"
check "$r" yes "about 36 days and 12 months remain ($days dates)"
check "$(find "$dir/out" -name '*.sha256' | wc -l | tr -d ' ')" "$(find "$dir/out" -name '*.dump' | wc -l | tr -d ' ')" "checksums go with their dumps"
check "$(ls -d "$dir/out/keep-me.txt" "$dir/out/upgrade-1" | wc -l | tr -d ' ')" 2 "other files stay"
new=$(find "$dir/out" -name '*.dump' -size +1k)
(cd "$dir/out" && sha256sum -c "$(basename "$new").sha256" > /dev/null) && r=yes || r=no
check "$r" yes "the new dump matches its checksum"
[ "$fail" = 0 ] && echo "BACKUP ROTATE CHECK: PASS" || { echo "BACKUP ROTATE CHECK: FAIL"; exit 1; }
