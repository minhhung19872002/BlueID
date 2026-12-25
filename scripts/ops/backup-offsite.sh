#!/bin/sh
# An encrypted copy of the newest BlueID backup on another machine (docs/03 section 2a, docs/00 D162).
# Usage:
#   backup-offsite.sh keys <new-dir>                                   owner's machine: private key (asks for a passphrase) and certificate
#   backup-offsite.sh send <backup-dir> <certificate.pem> <target>     server, from cron; target = ssh:user@host or a mounted /directory
#   backup-offsite.sh receive <dir> [<name> <sha256>]                  other machine: the forced command of the server's ssh key
#   backup-offsite.sh open <file.dump.cms> <private-key.pem> <out-dir> owner's machine: the dump and its .sha256, ready for restore.sh
# The server holds only the certificate (a public key): neither it nor the place that keeps the copies can read them. Copies are only ever
# added, so whoever takes the server over cannot order the old ones away. BID_BACKUP_SSH = ssh command with options. Needs OpenSSL 3.
# BID_BACKUP_DB="<postgres-container> <db-user> <db-name>" lets send note the time in the database: the portal warns when copies stop (D163).
set -eu
umask 077
usage() { sed -n '4,7p' "$0" | cut -c5- >&2; exit 2; }
refuse() { echo "$1" >&2; exit "${2:-1}"; }
copy_name() {
    case $1 in blueid-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z.dump.cms) ;; *) refuse "not a backup copy: $1" 2 ;; esac
}
digest() { sha256sum < "$1" | cut -d' ' -f1; }

# The copy comes on standard input and gets its name only when it arrived whole. One that is already there stays as it is.
receive() {
    copy_name "$2"
    [ -d "$1" ] || refuse "no directory $1"
    if [ -e "$1/$2" ]; then cat > /dev/null; echo "already there: $2"; return; fi
    part="$1/.$2.$$.partial"
    trap 'rm -f "$part"' EXIT
    cat > "$part"
    [ "$(digest "$part")" = "$3" ] || refuse "arrived damaged: $2"
    mv -n "$part" "$1/$2"
    echo "stored $2"
}

case ${1:-} in
keys)
    [ $# = 2 ] || usage
    mkdir "$2"
    # shellcheck disable=SC2086
    (cd "$2" && MSYS_NO_PATHCONV=1 openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -subj /CN=blueid-backup ${BID_BACKUP_KEY_OPTIONS:-} \
        -keyout backup-private.pem -out backup-certificate.pem)
    echo "Keep $2/backup-private.pem and its passphrase away from the server; only $2/backup-certificate.pem goes there."
    ;;
send)
    [ $# = 4 ] || usage
    file=$(find "$2" -maxdepth 1 -type f -name 'blueid-????????T??????Z.dump' | sort | tail -n 1)
    [ -n "$file" ] || refuse "no backup in $2"
    # Sending an old dump again would look like a working copy: say that the backup itself has stopped (0 = not watched, as in the portal).
    [ "${BID_BACKUP_LATE_HOURS:-26}" = 0 ] || [ -n "$(find "$file" -mmin "-$((${BID_BACKUP_LATE_HOURS:-26} * 60))")" ] || refuse "the newest backup is too old: $file"
    (cd "$2" && sha256sum -c "$(basename "$file").sha256" > /dev/null)
    name="$(basename "$file").cms"
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    openssl cms -encrypt -binary -aes-256-gcm -outform DER -in "$file" -out "$work/$name" -recip "$3" -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256
    sum=$(digest "$work/$name")
    case $4 in
    ssh:-*) refuse "not a target: $4" 2 ;;
    # shellcheck disable=SC2086
    ssh:?*) answer=$(${BID_BACKUP_SSH:-ssh -o BatchMode=yes} "${4#ssh:}" "$name $sum" < "$work/$name") ;;
    /*) answer=$(sh "$0" receive "$4" "$name" "$sum" < "$work/$name") ;;
    *) refuse "not a target: $4" 2 ;;
    esac
    # Anything else is another program answering, for example a key without the forced command.
    case $answer in "stored $name" | "already there: $name") ;; *) refuse "unexpected answer: $answer" ;; esac
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $answer"
    if [ -n "${BID_BACKUP_DB:-}" ]; then
        # shellcheck disable=SC2086
        set -- $BID_BACKUP_DB
        [ $# = 3 ] || refuse "BID_BACKUP_DB needs: <postgres-container> <db-user> <db-name>" 2
        # The time of the backup, from its name: what a restore from there would bring back.
        taken=$(echo "$name" | sed -E 's/^blueid-(....)(..)(..)T(..)(..)(..)Z.*/\1-\2-\3T\4:\5:\6Z/')
        MSYS_NO_PATHCONV=1 docker exec "$1" psql -U "$2" -d "$3" -q -v ON_ERROR_STOP=1 -c \
            "DO \$\$ BEGIN EXECUTE format('ALTER DATABASE %I SET blueid.offsite_backup = %L', current_database(), '$taken'); END \$\$" >&2 ||
            echo "the copy is good, but its time could not be noted in $3" >&2
    fi
    ;;
receive)
    if [ $# = 2 ]; then
        # shellcheck disable=SC2086
        set -f; set -- "$1" "$2" ${SSH_ORIGINAL_COMMAND:-}; set +f
    fi
    [ $# = 4 ] || usage
    receive "$2" "$3" "$4"
    ;;
open)
    [ $# = 4 ] || usage
    name=$(basename "$2")
    copy_name "$name"
    mkdir -p "$4"
    out="$4/${name%.cms}"
    [ ! -e "$out" ] || refuse "$out exists"
    # A changed copy is noticed only at its end: until then the dump keeps the name .partial.
    openssl cms -decrypt -binary -inform DER -in "$2" -inkey "$3" -out "$out.partial" || { rm -f "$out.partial"; refuse "cannot be opened: wrong key or damaged copy"; }
    mv "$out.partial" "$out"
    (cd "$4" && sha256sum "$(basename "$out")" > "$(basename "$out").sha256")
    echo "$out"
    ;;
*) usage ;;
esac
