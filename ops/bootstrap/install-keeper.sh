#!/usr/bin/env bash
# Owner-approved P12 upgrade; preserve each existing profile, identity and DEK.
set -euo pipefail
umask 077
stage=$(readlink -f -- "${1:?staging directory}")
role=${2:?primary or standby}
version=${3:?source SHA256}
binary_sha=${4:?binary SHA256}
unit_sha=${5:?unit SHA256}
expected_old=${6:?expected running binary SHA256}
[[ $EUID == 0 && $stage == /tmp/me55-p12.* ]]
[[ $(stat -c '%u:%a' "$stage") == 0:700 ]]
for digest in "$version" "$binary_sha" "$unit_sha" "$expected_old"; do
    [[ $digest =~ ^[a-f0-9]{64}$ ]]
done
case "$role" in
primary)
    service=me55-bootstrap.service
    unit=/etc/systemd/system/me55-bootstrap.service
    candidate=$stage/me55-primary.service
    profile=/var/lib/me55/.local/share/ME55/relay-server
    peer=12D3KooWQ643AEmTK2CHDmhLAgXQ1oCZ12pNZHVvGgrrUTEVcPD9
    ;;
standby)
    service=me55-relay@standby.service
    unit=/etc/systemd/system/me55-relay@.service
    candidate=$stage/me55-relay@.service
    profile=/var/lib/me55-standby/ME55/relay-standby
    peer=12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1
    ;;
*) exit 2;;
esac
[[ -f $unit && -d $profile && -f $profile/identity.json && -f $profile/dek.key ]]
printf '%s  %s\n' "$binary_sha" "$stage/ME55" | sha256sum -c -
printf '%s  %s\n' "$unit_sha" "$candidate" | sha256sum -c -
pid=$(systemctl show "$service" --property=MainPID --value)
[[ $pid =~ ^[1-9][0-9]*$ ]]
printf '%s  %s\n' "$expected_old" "/proc/$pid/exe" | sha256sum -c -
chmod 0755 "$stage/ME55"
"$stage/ME55" --help | grep -F -- '--mailbox-keeper' >/dev/null
install -d -m 0700 /var/backups/me55
backup=$(mktemp -d /var/backups/me55/p12-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX)
cp -a "$unit" "$backup/unit"
previous=$(readlink -f /opt/me55/current || true)
printf '%s\n' "$previous" >"$backup/previous-target"
printf '%s\n' "$profile" >"$backup/profile-path"
sha256sum "$profile/dek.key" >"$backup/dek.sha256"
python3 - "$profile/messages.db" >"$backup/schema-before" <<'PY'
import sqlite3,sys
with sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True) as db:
    print(db.execute('PRAGMA user_version').fetchone()[0])
PY
rollback() {
    trap - ERR
    systemctl stop "$service" || true
    cp -a "$backup/unit" "$unit"
    if [[ -n $previous && -x $previous/ME55 ]]; then
        ln -sfn "$previous" /opt/me55/.rollback
        mv -Tf /opt/me55/.rollback /opt/me55/current
    fi
    # Never restore stale ratchet/receipt state after traffic may have landed.
    # An advanced schema requires a compatible roll-forward, with current data intact.
    current_schema=$(python3 - "$profile/messages.db" <<'PY'
import sqlite3,sys
with sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True) as db:
    print(db.execute('PRAGMA user_version').fetchone()[0])
PY
    ) || current_schema=999
    previous_schema=$(cat "$backup/schema-before")
    systemctl daemon-reload
    if [[ $current_schema =~ ^[0-9]+$ && $current_schema -le $previous_schema ]]; then
        systemctl start "$service" || true
    else
        printf 'Schema advanced: profile preserved, service stopped; deploy a compatible roll-forward binary.\n' >&2
    fi
    printf 'Deployment failed; old unit/binary restored, current profile preserved. Backup: %s\n' "$backup" >&2
}
trap rollback ERR
systemctl stop "$service"
tar --acls --xattrs -C "$(dirname "$profile")" -cpf "$backup/profile.tar" "$(basename "$profile")"
target=/opt/me55/versions/$version
install -d -m 0755 /opt/me55 /opt/me55/versions "$target"
if [[ -e $target/ME55 ]]; then
    printf '%s  %s\n' "$binary_sha" "$target/ME55" | sha256sum -c -
else
    install -m 0755 "$stage/ME55" "$target/ME55"
fi
chmod 0700 "$profile"
for file in identity.json dek.key messages.db; do
    [[ ! -e $profile/$file ]] || chmod 0600 "$profile/$file"
done
ln -sfn "$target" /opt/me55/.next
mv -Tf /opt/me55/.next /opt/me55/current
install -m 0644 "$candidate" "$unit"
systemd-analyze verify "$unit"
systemctl daemon-reload
since=$(date +%s)
systemctl start "$service"
healthy=0
for attempt in $(seq 1 30); do
    pid=$(systemctl show "$service" --property=MainPID --value)
    if [[ $pid =~ ^[1-9][0-9]*$ ]] && systemctl is-active --quiet "$service" &&
       journalctl -q --no-pager -o cat "_SYSTEMD_UNIT=$service" "_PID=$pid" --since="@$since" | grep -F "Peer ID: $peer" >/dev/null &&
       [[ -f $profile/keeper.db ]]; then
        healthy=1; break
    fi
    sleep 1
done
[[ $healthy == 1 ]]
ss -H -ltnp 'sport = :4001' | grep -F "pid=$pid," >/dev/null
sleep 2
[[ $(systemctl show "$service" --property=MainPID --value) == "$pid" ]]
systemctl is-active --quiet "$service"
printf '%s  %s\n' "$binary_sha" "/proc/$pid/exe" | sha256sum -c -
sha256sum -c --status "$backup/dek.sha256"
python3 - "$profile" <<'PY'
import pathlib,sqlite3,sys
p=pathlib.Path(sys.argv[1])
for name,version in [('messages.db',10),('keeper.db',1)]:
    with sqlite3.connect('file:'+str(p/name)+'?mode=ro',uri=True) as db:
        assert db.execute('PRAGMA user_version').fetchone()[0]==version,(name,'schema mismatch')
PY
trap - ERR
printf 'Installed role=%s source=%s binary=%s peer=%s backup=%s\n' "$role" "$version" "$binary_sha" "$peer" "$backup"
