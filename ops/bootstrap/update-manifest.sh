#!/usr/bin/env bash
# P12: replace the public signed pair; existing nginx routes remain unchanged.
# On a new mirror that has never published anything pass "none" as the fourth argument.
set -euo pipefail
umask 077
stage=$(readlink -f -- "${1:?staging directory}")
manifest_sha=${2:?manifest SHA256}
sig_sha=${3:?signature SHA256}
expected_current=${4:?currently published manifest SHA256, or none}
[[ $EUID == 0 && $stage == /tmp/me55-p12.* ]]
[[ $(stat -c '%u:%a' "$stage") == 0:700 ]]
[[ $expected_current == none ]] || [[ $expected_current =~ ^[a-f0-9]{64}$ ]]
for digest in "$manifest_sha" "$sig_sha"; do [[ $digest =~ ^[a-f0-9]{64}$ ]]; done
printf '%s  %s\n' "$manifest_sha" "$stage/manifest.json" | sha256sum -c -
printf '%s  %s\n' "$sig_sha" "$stage/manifest.json.sig" | sha256sum -c -
[[ $(stat -c %s "$stage/manifest.json.sig") == 64 ]]
if [[ $expected_current == none ]]; then
    [[ ! -e /srv/me55-bootstrap/current && ! -L /srv/me55-bootstrap/current ]]
else
    printf '%s  %s\n' "$expected_current" /srv/me55-bootstrap/current/manifest.json | sha256sum -c -
fi
python3 - "$stage" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1])/'maintainer-public.der'
p.write_bytes(bytes.fromhex('302a300506032b6570032100bb3a2bf77ac4b9c797ca0d1db5d17c8deacb479a0de5b3e467ff94f50963977b'))
PY
openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$stage/maintainer-public.der" -in "$stage/manifest.json" -sigfile "$stage/manifest.json.sig"
previous=none
if [[ $expected_current != none ]]; then
    previous=$(readlink -f /srv/me55-bootstrap/current)
    [[ $previous == /srv/me55-bootstrap/versions/* && -f $previous/manifest.json ]]
fi
install -d -m 0700 /var/backups/me55
backup=$(mktemp -d "/var/backups/me55/manifest-p12-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
printf '%s\n' "$previous" >"$backup/previous-target"
rollback() {
    if [[ $previous == none ]]; then
        rm -f /srv/me55-bootstrap/current
    else
        ln -sfn "$previous" /srv/me55-bootstrap/.rollback
        mv -Tf /srv/me55-bootstrap/.rollback /srv/me55-bootstrap/current
    fi
    printf 'Manifest rollback: %s\n' "$backup" >&2
}
trap rollback ERR
release=/srv/me55-bootstrap/versions/$manifest_sha
install -d -m 0755 /srv/me55-bootstrap /srv/me55-bootstrap/versions "$release"
install -m 0644 "$stage/manifest.json" "$release/manifest.json"
install -m 0644 "$stage/manifest.json.sig" "$release/manifest.json.sig"
ln -sfn "$release" /srv/me55-bootstrap/.next
mv -Tf /srv/me55-bootstrap/.next /srv/me55-bootstrap/current
trap - ERR
printf 'Updated manifest=%s backup=%s\n' "$manifest_sha" "$backup"
