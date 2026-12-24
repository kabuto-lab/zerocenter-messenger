#!/usr/bin/env bash
# Rehearses the upgrade of 46 and its undo INSIDE a disposable systemd container.
# Started by ops/https/test-provision-docker.sh; never run on a real server.
# usage: test-install-keeper.sh REPOSITORY OLD_BINARY NEW_BINARY
set -euo pipefail
[[ -f /run/me55-disposable-test ]] || { echo 'refusing: this is not the disposable test container' >&2; exit 2; }
ops=$1/ops/bootstrap old=$2 new=$3
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; journalctl -u me55-relay@standby -n 15 --no-pager -o cat || true; exit 1; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
schema() { python3 -c 'import sqlite3,sys;print(sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute("PRAGMA user_version").fetchone()[0])' "$1"; }
service=me55-relay@standby profile=/var/lib/me55-standby/ME55/relay-standby
systemctl stop me55-edge 2>/dev/null || true
rm -rf /opt/me55/current
stage() { local dir; dir=$(mktemp -d "/tmp/me55-$1.XXXXXX"); cp "$2" "$dir/ME55"; cp "$ops/me55-relay@.service" "$dir/"; echo "$dir"; }
wait_peer() { for _ in $(seq 1 30); do peer=$(journalctl -q -o cat -u $service "_PID=$(systemctl show $service -p MainPID --value)" | sed -n 's/^.*Peer ID: \(12D3KooW[A-Za-z0-9]*\).*/\1/p' | head -1); [[ -n $peer ]] && return 0; sleep 1; done; fail 'no PeerId in the journal'; }

dir=$(stage p10 "$old")
bash "$ops/install-standby.sh" "$dir" "$(sha "$old")" "$(sha "$old")" "$(sha "$dir/me55-relay@.service")" >install1.log 2>&1 || { cat install1.log; fail 'old installation'; }
wait_peer; first=$peer
for _ in $(seq 1 20); do [[ -f $profile/keeper.db ]] && break; sleep 1; done
before=$(schema $profile/messages.db)
dek=$(sha $profile/dek.key)
pass "server like 46 with the old program: schema $before, $first"

# The script pins the identity of the real 46; here it is another one.
sed "s/12D3KooWAqzmvjDu9UC9y5UEkou42yP5PqWeN21dzdrjUfJGRGW1/$first/" "$ops/install-keeper.sh" >/root/install-keeper.sh
dir=$(stage p12 "$new")
bash /root/install-keeper.sh "$dir" standby "$(sha "$new")" "$(sha "$new")" "$(sha "$dir/me55-relay@.service")" "$(sha "$old")" >install2.log 2>&1 || { cat install2.log; fail 'upgrade'; }
backup=$(sed -n 's/^Installed .*backup=//p' install2.log)
wait_peer
[[ $peer == "$first" && $(sha $profile/dek.key) == "$dek" ]] || fail 'the upgrade changed the identity'
after=$(schema $profile/messages.db)
pass "upgrade: same identity, schema $before -> $after"
if ! bash "$ops/install-keeper.sh" "$dir" primary a a a a >/dev/null 2>&1; then pass 'the former primary cannot be upgraded'; else fail 'primary accepted'; fi

if ((after > before)); then
    systemctl stop $service
    ln -sfn "/opt/me55/versions/$(sha "$old")" /opt/me55/current
    systemctl start $service; sleep 4
    if systemctl is-active --quiet $service && [[ $(systemctl show $service -p NRestarts --value) == 0 ]]; then
        echo 'note  the old program accepted the newer schema'
    else pass 'switching the program back alone is not enough: the old one refuses the newer schema'; fi
    systemctl stop $service; systemctl reset-failed $service 2>/dev/null || true
    ln -sfn "/opt/me55/versions/$(sha "$new")" /opt/me55/current; systemctl start $service; sleep 2
fi
kept=$(stat -c %i $profile/keeper.db)
bash "$ops/rollback-keeper.sh" "$backup" >plan.log 2>&1 || { cat plan.log; fail 'plan of the undo'; }
grep -q 'Nothing was changed' plan.log && [[ $(schema $profile/messages.db) == "$after" ]] || fail 'the plan changed something'
bash "$ops/rollback-keeper.sh" "$backup" --apply >undo.log 2>&1 || { cat undo.log; fail 'undo'; }
wait_peer
[[ $peer == "$first" && $(sha $profile/dek.key) == "$dek" && $(stat -c %i $profile/keeper.db) == "$kept" ]] || fail 'the undo changed the identity or the mailbox'
[[ $(sha "/proc/$(systemctl show $service -p MainPID --value)/exe") == $(sha "$old") ]] || fail 'the old program is not running'
pass 'undo: old program, same identity, waiting messages kept'
echo 'UPGRADE OF 46: ALL PASS'
