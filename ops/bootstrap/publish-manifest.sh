#!/usr/bin/env bash
# Publish only the already signed public pair; signing key never leaves the PC.
set -euo pipefail
umask 077
stage=$(readlink -f -- "${1:?staging directory}")
manifest_sha=${2:?manifest SHA256}
sig_sha=${3:?signature SHA256}
config_sha=${4:?expected existing vhost SHA256}
snippet_sha=${5:?snippet SHA256}
[[ $EUID == 0 && $stage == /tmp/me55-p10.* ]]
[[ $(stat -c '%u:%a' "$stage") == 0:700 ]]
for digest in "$manifest_sha" "$sig_sha" "$config_sha" "$snippet_sha"; do
    [[ $digest =~ ^[a-f0-9]{64}$ ]]
done
printf '%s  %s\n' "$manifest_sha" "$stage/manifest.json" | sha256sum -c -
printf '%s  %s\n' "$sig_sha" "$stage/manifest.json.sig" | sha256sum -c -
printf '%s  %s\n' "$snippet_sha" "$stage/nginx-manifest.conf" | sha256sum -c -
[[ $(stat -c %s "$stage/manifest.json.sig") == 64 ]]
config=$(readlink -f /etc/nginx/sites-enabled/etoii.conf)
printf '%s  %s\n' "$config_sha" "$config" | sha256sum -c -
snippet=/etc/nginx/snippets/me55-bootstrap.conf
if [[ -e $snippet ]]; then
    printf '%s  %s\n' "$snippet_sha" "$snippet" | sha256sum -c -
fi
backup=/var/backups/me55/manifest-$(date -u +%Y%m%dT%H%M%SZ)
install -d -m 0700 "$backup"
cp -a "$config" "$backup/etoii.conf"
previous=$(readlink -f /srv/me55-bootstrap/current || true)
printf '%s\n' "$previous" >"$backup/previous-target"
rollback() {
    cp -a "$backup/etoii.conf" "$config"
    if [[ -n $previous && -d $previous ]]; then
        ln -sfn "$previous" /srv/me55-bootstrap/.rollback
        mv -Tf /srv/me55-bootstrap/.rollback /srv/me55-bootstrap/current
    fi
    nginx -t && systemctl reload nginx
    echo "Publication failed; backup: $backup" >&2
}
trap rollback ERR
release=/srv/me55-bootstrap/versions/$manifest_sha
install -d -m 0755 /srv/me55-bootstrap /srv/me55-bootstrap/versions "$release"
install -m 0644 "$stage/manifest.json" "$release/manifest.json"
install -m 0644 "$stage/manifest.json.sig" "$release/manifest.json.sig"
install -m 0644 "$stage/nginx-manifest.conf" "$snippet"
ln -sfn "$release" /srv/me55-bootstrap/.next
mv -Tf /srv/me55-bootstrap/.next /srv/me55-bootstrap/current
python3 - "$config" "$config_sha" <<'PY'
import hashlib,os,pathlib,sys
p=pathlib.Path(sys.argv[1]);data=p.read_bytes()
assert hashlib.sha256(data).hexdigest()==sys.argv[2], 'concurrent vhost change'
marker=b'    include snippets/neiro-rule1.conf;'
addition=b'\n    include /etc/nginx/snippets/me55-bootstrap.conf;'
assert data.count(marker)==1, 'unexpected vhost layout'
assert b'/etc/nginx/snippets/me55-bootstrap.conf' not in data, 'already installed: review expected hash'
candidate=p.with_name(p.name+'.me55-next')
with open(candidate,'xb') as f:
    os.fchmod(f.fileno(),0o644)
    f.write(data.replace(marker,marker+addition));f.flush();os.fsync(f.fileno())
assert hashlib.sha256(p.read_bytes()).hexdigest()==sys.argv[2], 'concurrent vhost change'
os.replace(candidate,p)
PY
nginx -t
systemctl reload nginx
printf 'Published manifest=%s backup=%s\n' "$manifest_sha" "$backup"
