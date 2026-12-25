#!/usr/bin/env bash
# 46 without a reinstall: the tunnel address stops answering 426 and looks like any
# missing page. Only three nginx files change; ME55 and open connections stay.
#   hide-path-46.sh            what is there now, changes nothing
#   hide-path-46.sh --apply    save the three files, replace them, reload nginx
#   hide-path-46.sh --back     put the saved files back
set -euo pipefail
umask 022
ops=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/.. service=me55-relay@standby port=19443
saved=/var/backups/me55/edge
files=(/etc/nginx/conf.d/me55-https-limits.conf /etc/nginx/snippets/me55-transport.conf /etc/nginx/snippets/me55-bootstrap.conf)
die() { printf 'STOP: %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && $# -le 1 ]] || die 'run as root with at most one option'
back() { local file; for file in "${files[@]}"; do cp -a -- "$saved/${file##*/}" "$file"; done; nginx -t && systemctl reload nginx; }
case ${1:-} in
'' | --apply)
    for file in "${files[@]}"; do [[ -f $file ]] || die "$file is missing: this server is set up differently"; done
    version=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')
    [[ $(printf '%s\n1.17.6\n' "$version" | sort -V | head -n1) == 1.17.6 ]] || die "nginx $version is too old, 1.17.6 is needed"
    nginx -t 2>/dev/null || die 'nginx -t fails already now'
    systemctl is-active --quiet "$service" || die "$service is not running"
    [[ -n $(ss -H -ltn "src 127.0.0.1 and sport = :$port") ]] || die "nothing listens on 127.0.0.1:$port"
    printf 'nginx %s, %s is running, backend 127.0.0.1:%s\n' "$version" "$service" "$port"
    [[ ${1:-} == --apply ]] || { echo 'Nothing was changed. Add --apply to do it.'; exit 0; }
    install -d -m 0700 "$saved"
    # A second run must not replace the original copy.
    for file in "${files[@]}"; do [[ -e $saved/${file##*/} ]] || cp -a -- "$file" "$saved/"; done
    trap 'back || true; echo "FAILED. The previous files are back." >&2' ERR
    install -m 0644 "$ops/https/nginx-http-limits.conf" "${files[0]}"
    sed "s/ME55_WS_PORT/$port/" "$ops/https/nginx-transport.conf" >"${files[1]}"
    install -m 0644 "$ops/bootstrap/nginx-manifest.conf" "${files[2]}"
    nginx -t
    systemctl reload nginx
    sleep 2
    systemctl is-active --quiet nginx
    systemctl is-active --quiet "$service"
    trap - ERR
    echo "DONE. Previous files: $saved" ;;
--back)
    for file in "${files[@]}"; do [[ -f $saved/${file##*/} ]] || die "no saved copy in $saved"; done
    back
    echo 'DONE. The previous files are back.' ;;
*) die "unknown option: $1" ;;
esac
