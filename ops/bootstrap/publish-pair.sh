#!/usr/bin/env bash
# Publish a signed manifest that was copied to this server, from any folder.
#   publish-pair.sh                                      what is published now
#   publish-pair.sh DIR MANIFEST_SHA SIGNATURE_SHA NOW   publish DIR/manifest.json and .sig
#   publish-pair.sh --back VERSION_DIR                   return to an earlier version
# NOW is the fingerprint printed by the first form, or none. Everything else is
# checked by update-manifest.sh: fingerprints, the owner's signature, the old state.
set -euo pipefail
here=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")") root=/srv/me55-bootstrap
if (($# == 0)); then
    if [[ ! -e $root/current/manifest.json ]]; then echo 'NOW none'; exit 0; fi
    printf 'NOW  %s\nBACK %s\n' "$(sha256sum <"$root/current/manifest.json" | cut -d' ' -f1)" "$(readlink -f "$root/current")"
    exit 0
fi
[[ $EUID == 0 ]] || { echo 'run as root or through sudo' >&2; exit 1; }
if [[ $1 == --back ]]; then
    dir=$(readlink -f -- "${2:?version directory}")
    [[ $dir == $root/versions/* && -f $dir/manifest.json && -f $dir/manifest.json.sig ]] || { echo 'not a published version' >&2; exit 1; }
    ln -sfn -- "$dir" $root/.next && mv -Tf $root/.next $root/current
    echo "DONE. Published again: $dir"; exit 0
fi
(($# == 4)) || { sed -n '2,6s/^# *//p' "${BASH_SOURCE[0]}" >&2; exit 2; }
stage=$(mktemp -d /tmp/me55-p12.XXXXXX)
trap 'rm -rf -- "$stage"' EXIT
install -m 0600 -- "$1/manifest.json" "$1/manifest.json.sig" "$stage/"
bash "$here/update-manifest.sh" "$stage" "$2" "$3" "$4"
