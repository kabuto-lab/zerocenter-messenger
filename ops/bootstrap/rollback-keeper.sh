#!/usr/bin/env bash
# Undo an install-keeper.sh upgrade of 46: previous program, previous unit file and,
# if the new program has moved the database schema forward, the saved messages.db.
# usage: rollback-keeper.sh BACKUP_DIRECTORY [--apply]     (printed by install-keeper.sh)
#
# Without --apply nothing is changed. Identity, DEK and keeper.db (messages waiting
# for offline people) are never replaced. messages.db is replaced only while it
# holds no conversations: a relay has none, a personal profile must not be rewound.
set -euo pipefail
umask 077
backup=$(readlink -f -- "${1:?backup directory}")
[[ ${2:-} == '' || $2 == --apply ]] || { echo 'the second argument may only be --apply' >&2; exit 2; }
die() { printf 'STOP: %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && $backup == /var/backups/me55/p12-* ]] || die 'root and a /var/backups/me55/p12-... directory are needed'
service=me55-relay@standby.service unit=/etc/systemd/system/me55-relay@.service
profile=$(<"$backup/profile-path") previous=$(<"$backup/previous-target") before=$(<"$backup/schema-before")
[[ $profile == /var/lib/me55-standby/ME55/relay-standby && -f $profile/identity.json ]] || die 'this backup is not of the standby profile'
[[ -x $previous/ME55 && -f $backup/unit && -f $backup/profile.tar ]] || die 'the backup is incomplete'
sha256sum -c --status "$backup/dek.sha256" || die 'the DEK has changed since the backup'
schema() { python3 -c 'import sqlite3,sys;print(sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute("PRAGMA user_version").fetchone()[0])' "$1"; }
now=$(schema "$profile/messages.db")
printf 'program: %s\nschema:  %s now, %s in the backup\n' "$previous" "$now" "$before"
if ((now > before)); then
    rows=$(python3 - "$profile/messages.db" <<'PY'
import sqlite3,sys
db=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True)
print(sum(db.execute('SELECT count(*) FROM '+t).fetchone()[0] for t in ('messages','outbox','ratchet_sessions')))
PY
    )
    [[ $rows == 0 ]] || die "messages.db holds $rows rows of conversations: use a newer compatible program instead"
    echo 'messages.db will be taken from the backup, the current one stays next to it'
fi
[[ ${2:-} == --apply ]] || { echo 'Nothing was changed. Add --apply to do it.'; exit 0; }
systemctl stop "$service"
if ((now > before)); then
    aside=$profile/messages.db.schema$now.$(date -u +%Y%m%dT%H%M%SZ)
    mv -- "$profile/messages.db" "$aside"
    # An unfinished write of the newer program belongs to its file, never to the restored one.
    [[ ! -f $profile/messages.db-journal ]] || mv -- "$profile/messages.db-journal" "$aside-journal"
    rm -f -- "$profile/messages.db-wal" "$profile/messages.db-shm"
    tar -C "$(dirname "$profile")" -xpf "$backup/profile.tar" "$(basename "$profile")/messages.db"
    tar -C "$(dirname "$profile")" -xpf "$backup/profile.tar" "$(basename "$profile")/messages.db-journal" 2>/dev/null || true
    [[ $(schema "$profile/messages.db") == "$before" ]] || die "unexpected schema in the backup; the newer file is $aside"
fi
cp -a -- "$backup/unit" "$unit"
ln -sfn -- "$previous" /opt/me55/.rollback
mv -Tf /opt/me55/.rollback /opt/me55/current
systemctl daemon-reload
systemctl start "$service"
sleep 5
systemctl is-active --quiet "$service" || die "the previous program does not stay up: journalctl -u $service -n 50"
pid=$(systemctl show "$service" --property=MainPID --value)
[[ $(readlink "/proc/$pid/exe") == "$previous/ME55" ]] || die 'another program is running'
sha256sum -c --status "$backup/dek.sha256"
echo "DONE. $service runs the previous program with the same identity."
