#!/usr/bin/env bash
# Put a new program on 46 without a reinstall: prepares the folder that
# install-keeper.sh wants and runs it. Undo: rollback-keeper.sh BACKUP --apply
# usage: upgrade-46.sh FILE SHA256 SHA256_OF_THE_RUNNING_PROGRAM
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo 'STOP: run as root' >&2; exit 1; }
binary=$(readlink -f -- "${1:?program}") sha=${2:?its SHA-256} running=${3:?SHA-256 of the running program}
here=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
stage=$(mktemp -d /tmp/me55-p12.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
cp -- "$binary" "$stage/ME55"
cp -- "$here/me55-relay@.service" "$stage/"
bash "$here/install-keeper.sh" "$stage" standby "$sha" "$sha" "$(sha256sum <"$here/me55-relay@.service" | cut -d' ' -f1)" "$running"
