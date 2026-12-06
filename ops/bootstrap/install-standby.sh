#!/usr/bin/env bash
# Run as root from an owner-approved, root-owned 0700 staging directory.
set -euo pipefail
umask 077
stage=$(readlink -f -- "${1:?staging directory}")
version=${2:?canonical source SHA256}
binary_sha=${3:?binary SHA256}
unit_sha=${4:?unit SHA256}
[[ $EUID == 0 && $stage == /tmp/me55-p10.* ]]
[[ $(stat -c '%u:%a' "$stage") == 0:700 ]]
[[ $version =~ ^[a-f0-9]{64}$ && $binary_sha =~ ^[a-f0-9]{64}$ && $unit_sha =~ ^[a-f0-9]{64}$ ]]
printf '%s  %s\n' "$binary_sha" "$stage/ME55" | sha256sum -c -
printf '%s  %s\n' "$unit_sha" "$stage/me55-relay@.service" | sha256sum -c -
chmod 0755 "$stage/ME55"
"$stage/ME55" --help >/dev/null
target=/opt/me55/versions/$version
backup=/var/backups/me55/p10-$(date -u +%Y%m%dT%H%M%SZ)
install -d -m 0700 "$backup"
previous=$(readlink -f /opt/me55/current || true)
was_active=0
if [[ -f /etc/systemd/system/me55-relay@.service ]]; then
    cp -a /etc/systemd/system/me55-relay@.service "$backup/unit"
fi
printf '%s\n' "$previous" >"$backup/previous-target"
rollback() {
    systemctl stop me55-relay@standby || true
    if [[ -f $backup/unit ]]; then
        cp -a "$backup/unit" /etc/systemd/system/me55-relay@.service
    fi
    if [[ -n $previous && -x $previous/ME55 ]]; then
        ln -sfn "$previous" /opt/me55/.rollback
        mv -Tf /opt/me55/.rollback /opt/me55/current
        systemctl daemon-reload
        if [[ $was_active == 1 ]]; then systemctl start me55-relay@standby; fi
    fi
    echo "Deployment failed; backup: $backup" >&2
}
trap rollback ERR
if systemctl is-active --quiet me55-relay@standby; then
    was_active=1
    systemctl stop me55-relay@standby
fi
if [[ -d /var/lib/me55-standby ]]; then
    tar -C /var/lib -czf "$backup/profile.tar.gz" me55-standby
fi
if ! getent passwd me55 >/dev/null; then
    useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin me55
fi
install -d -m 0755 /opt/me55 /opt/me55/versions "$target"
if [[ -e $target/ME55 ]]; then
    printf '%s  %s\n' "$binary_sha" "$target/ME55" | sha256sum -c -
else
    install -m 0755 "$stage/ME55" "$target/ME55"
fi
install -m 0644 "$stage/me55-relay@.service" /etc/systemd/system/me55-relay@.service
ln -sfn "$target" /opt/me55/.next
mv -Tf /opt/me55/.next /opt/me55/current
systemd-analyze verify /etc/systemd/system/me55-relay@.service
systemctl daemon-reload
systemctl enable --now me55-relay@standby
systemctl is-active --quiet me55-relay@standby
printf 'Installed source=%s binary=%s backup=%s\n' "$version" "$binary_sha" "$backup"
