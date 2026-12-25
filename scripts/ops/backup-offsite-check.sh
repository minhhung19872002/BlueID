#!/bin/sh
# Check of backup-offsite.sh with made-up dumps in a temporary directory; no server, no database, nothing leaves the machine.
# Usage: scripts/ops/backup-offsite-check.sh
set -eu
tool="$(cd "$(dirname "$0")" && pwd)/backup-offsite.sh"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
fail=0
check() { if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3: '$1', expected '$2'"; fail=1; fi; }
result() { if "$@" > "$dir/out" 2> "$dir/err"; then echo accepted; else echo refused; fi; }
count() { find "$dir/there" -type f | wc -l | tr -d ' '; }

export BID_BACKUP_KEY_OPTIONS=-nodes
sh "$tool" keys "$dir/keys" > /dev/null 2>&1
sh "$tool" keys "$dir/other" > /dev/null 2>&1
cert="$dir/keys/backup-certificate.pem"
mkdir "$dir/here" "$dir/there"
dump() { head -c 300000 /dev/urandom > "$dir/here/$1"; (cd "$dir/here" && sha256sum "$1" > "$1.sha256"); }
old=blueid-20260101T000000Z.dump; new=blueid-20260102T000000Z.dump; last=blueid-20260103T000000Z.dump

check "$(result sh "$tool" send "$dir/here" "$cert" "$dir/there")" refused "no backup yet"
dump $old; dump $new
check "$(result sh "$tool" send "$dir/here" "$cert" "$dir/there")" accepted "to a mounted directory"
check "$(ls -A "$dir/there")" "$new.cms" "only the newest, under its name"
check "$(result grep -q PRIVATE "$cert")" refused "the server's file holds no private key"
kept=$(sha256sum < "$dir/there/$new.cms")
check "$(result sh "$tool" send "$dir/here" "$cert" "$dir/there")" accepted "the same again is fine"
check "$(sha256sum < "$dir/there/$new.cms")" "$kept" "and replaces nothing"

sh "$tool" open "$dir/there/$new.cms" "$dir/keys/backup-private.pem" "$dir/back" > /dev/null
check "$(cat "$dir/back/$new.sha256")" "$(cat "$dir/here/$new.sha256")" "opened with the private key it is the same dump"
check "$(result sh "$tool" open "$dir/there/$new.cms" "$dir/other/backup-private.pem" "$dir/wrong")" refused "another key opens nothing"
mkdir "$dir/bad"; cp "$dir/there/$new.cms" "$dir/bad/"
printf 'XXXX' | dd of="$dir/bad/$new.cms" bs=1 seek=150000 conv=notrunc 2> /dev/null
check "$(result sh "$tool" open "$dir/bad/$new.cms" "$dir/keys/backup-private.pem" "$dir/wrong")" refused "a changed copy is noticed"
check "$(ls -A "$dir/wrong")" "" "and leaves no file"

# ssh with the forced command of docs/03: what the server asks for is only a name and a checksum.
cat > "$dir/ssh" <<SSH
#!/bin/sh
[ -z "\${CUT:-}" ] || { head -c 1000 | SSH_ORIGINAL_COMMAND="\$2" sh "$tool" receive "$dir/there"; exit; }
SSH_ORIGINAL_COMMAND="\$2" sh "$tool" receive "$dir/there"
SSH
export BID_BACKUP_SSH="sh $dir/ssh"
dump $last
CUT=1; export CUT
check "$(result sh "$tool" send "$dir/here" "$cert" ssh:keeper@example)" refused "a connection that breaks"
check "$(count)" 1 "leaves no half copy"
unset CUT
check "$(result sh "$tool" send "$dir/here" "$cert" ssh:keeper@example)" accepted "over ssh"
check "$(count)" 2 "is stored"
for bad in "" "id" "../x abc" "blueid-20260104T000000Z.dump.cms" "blueid-20260104T000000Z.dump.cms a b" "../blueid-20260104T000000Z.dump.cms abc" "*.cms abc" "$last.cms;id abc"; do
    check "$(result env SSH_ORIGINAL_COMMAND="$bad" sh "$tool" receive "$dir/there" < /dev/null)" refused "the ssh key cannot do: '$bad'"
done
check "$(count)" 2 "and nothing changed"
export BID_BACKUP_SSH="echo hello"
check "$(result sh "$tool" send "$dir/here" "$cert" ssh:keeper@example)" refused "a machine that answers something else"
unset BID_BACKUP_SSH

# The note for the portal, with a docker that only writes down what it is asked.
mkdir "$dir/bin"
printf '#!/bin/sh\necho "$*" >> "%s"\n' "$dir/asked" > "$dir/bin/docker"
chmod +x "$dir/bin/docker"
check "$(PATH="$dir/bin:$PATH" BID_BACKUP_DB="pg blueid ids" result sh "$tool" send "$dir/here" "$cert" "$dir/there")" accepted "with a note in the database"
check "$(grep -c "exec pg psql -U blueid -d ids .*blueid.offsite_backup = %L.*'2026-01-03T00:00:00Z'" "$dir/asked")" 1 "of the time the backup was taken"

echo damaged >> "$dir/here/$last"
check "$(result sh "$tool" send "$dir/here" "$cert" "$dir/there")" refused "a dump that no longer matches its checksum"
dump $last; touch -d '3 days ago' "$dir/here/$last"
check "$(result sh "$tool" send "$dir/here" "$cert" "$dir/there")" refused "backups that stopped three days ago"
rm "$dir/there/$last.cms"
check "$(BID_BACKUP_LATE_HOURS=0 result sh "$tool" send "$dir/here" "$cert" "$dir/there")" accepted "unless nobody wants to be told"
[ "$fail" = 0 ] && echo "OFFSITE CHECK: PASS"
exit "$fail"
