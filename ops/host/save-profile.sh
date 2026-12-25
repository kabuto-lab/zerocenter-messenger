#!/usr/bin/env bash
# Before a reinstall of 46: stop the relay and pack its profile (identity, database
# key, waiting messages) into /root/me55-profile.tgz. Piped over SSH, leaves only that file.
# Undo: systemctl start me55-relay@standby
set -euo pipefail
umask 077
service=me55-relay@standby profile=/var/lib/me55-standby/ME55/relay-standby out=/root/me55-profile.tgz
[[ $EUID == 0 ]] || { echo 'STOP: run as root' >&2; exit 1; }
cd "$profile"
[[ -s identity.json && -s dek.key ]] || { echo 'STOP: no identity here' >&2; exit 1; }
systemctl stop "$service"
files=()
for file in identity.json dek.key messages.db messages.db-journal messages.db-wal messages.db-shm keeper.db keeper.db-wal keeper.db-shm; do
    [[ ! -f $file ]] || files+=("$file")
done
tar -czf "$out" "${files[@]}"
printf 'relay:  %s\nfiles:  %s\nsha256: %s\n' "$(systemctl is-active "$service" || true)" "${files[*]}" "$(sha256sum <"$out" | cut -d' ' -f1)"
